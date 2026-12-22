//! The days index against chain-exec's own counting: the index fed from
//! blocks equals the one a full walk of the head's state gives, over random
//! blocks, forks and reorgs; applied days outlive the chain's clean-up and
//! a restart; and every bound has its test.

use std::collections::HashMap;

use chain_exec::attest::{apply_attests, AttestCx, TDH_AGREE_RULE_VERSION};
use chain_exec::consensus::{Bls, Counted, RosterLists};
use chain_exec::params::Params;
use chain_exec::typed::put;
use chain_exec::ExecError;
use chain_state::State;

use super::*;
use crate::driver::attest::DayView;

const NID: B32 = [7; 32];
/// The activation day: the first TDH day.
const A: u32 = 20_000;
const SLOTS: u64 = DAY_MS / 30_000;
/// Roster(round)'s root: each round its own list.
fn roster_root(round: u32) -> B32 {
    let mut r = [0x77; 32];
    r[..4].copy_from_slice(&round.to_be_bytes());
    r
}

fn rules() -> Rules {
    Rules { version: TDH_AGREE_RULE_VERSION, tdh_agree_mode: 1, tdh_apply_from_ms: 0, ..Rules::v1(NID) }
}

fn key(i: u32) -> B32 {
    let mut k = [0u8; 32];
    k[..4].copy_from_slice(&(i + 1).to_be_bytes());
    k
}

fn acct(i: u32) -> B32 {
    let mut a = [0xa0u8; 32];
    a[28..].copy_from_slice(&i.to_be_bytes());
    a
}

fn entry(i: u32, account: u32, weight: u64, active: bool) -> RosterEntry {
    RosterEntry { key_id: key(i), pubkey: [0; 48], account: acct(account), weight, first: false, active }
}

/// A day root by salt.
fn root(salt: u8) -> B32 {
    [salt; 32]
}

/// A BLS that verifies every non-empty set: the index never checks one.
struct Yes;

impl Bls for Yes {
    fn decodes_pubkey(&self, _: &[u8; 48]) -> bool {
        true
    }
    fn decodes_signature(&self, _: &[u8; 96]) -> bool {
        true
    }
    fn verify_pop(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> bool {
        true
    }
    fn verify_counted(&self, _: &B32, keys: &[(&[u8; 48], u16)], _: &[u8; 96]) -> Counted {
        if keys.is_empty() {
            Counted::Fails
        } else {
            Counted::Verifies
        }
    }
    fn key_sum(&self, _: Option<[u8; 48]>, _: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        None
    }
    fn verify_sum(&self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> Counted {
        Counted::Fails
    }
    fn keep_roster(&self, _: &[[u8; 48]]) {}
    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}

struct Ros<'a>(&'a BTreeMap<u32, Vec<RosterEntry>>);

impl RosterLists for Ros<'_> {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        Ok(self.0.get(&day).map_or(0, Vec::len) as u32)
    }
    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
        self.0.get(&day).and_then(|l| l.get(i as usize)).copied().ok_or(ExecError::Invariant("past the list"))
    }
}

struct Blk {
    parent: B32,
    height: u64,
    slot: u64,
    attests: Vec<TdhAttest>,
    applies: Vec<(u32, B32)>,
    state: State,
    /// Days applied up to it: its `tdhExportAcc` length.
    export: u64,
}

/// A chain of blocks whose states chain-exec wrote, each round under its
/// own roster list.
struct Fake {
    blocks: HashMap<B32, Blk>,
    genesis: B32,
    head: B32,
    lists: BTreeMap<u32, Vec<RosterEntry>>,
    rules: Rules,
    made: u64,
    /// The finalized block's height on the head's chain: the tree holds
    /// the blocks above it only.
    final_height: u64,
    /// The award days the award rule doesn't cover.
    uncovered: BTreeSet<u32>,
}

impl Fake {
    /// Genesis at day A's first slot, with `days` days' Roster records,
    /// each over `list`.
    fn new(list: Vec<RosterEntry>, days: u32) -> Fake {
        Fake::with_lists((A..A + days).map(|r| (r, list.clone())).collect())
    }

    /// Genesis at day A's first slot, with a Roster record for each round
    /// `lists` holds, over its list.
    fn with_lists(lists: BTreeMap<u32, Vec<RosterEntry>>) -> Fake {
        let mut s = State::new();
        for (r, list) in &lists {
            let w: u64 = list.iter().map(|e| e.weight).sum();
            let x: u64 = list.iter().filter(|e| e.active).map(|e| e.weight).sum();
            let rec = Roster { roster_root: roster_root(*r), w, x, f: 0, ..Roster::default() };
            put(&mut s, &keys::roster(*r), &rec).unwrap();
        }
        let genesis = [0xee; 32];
        let g = Blk {
            parent: [0; 32],
            height: 0,
            slot: u64::from(A) * SLOTS,
            attests: Vec::new(),
            applies: Vec::new(),
            state: s,
            export: 0,
        };
        Fake {
            blocks: HashMap::from([(genesis, g)]),
            genesis,
            head: genesis,
            lists,
            rules: rules(),
            made: 0,
            final_height: 0,
            uncovered: BTreeSet::new(),
        }
    }

    /// Roster(round)'s list.
    fn list(&self, round: u32) -> &[RosterEntry] {
        self.lists.get(&round).map_or(&[], Vec::as_slice)
    }

    fn current(&self, at: &B32) -> u32 {
        typed::get::<Meta, _>(&self.blocks[at].state, &keys::meta()).unwrap().tdh_cycle_current
    }

    /// A block on `parent` at `slot`: the clean-up, then each of `cands`
    /// that chain-exec takes, then the next day's apply once a root passed
    /// in the round. The head moves to it.
    fn build(&mut self, parent: B32, slot: u64, cands: Vec<TdhAttest>, units: u32) -> B32 {
        let p = &self.blocks[&parent];
        let (height, export) = (p.height + 1, p.export);
        let mut s = p.state.fork();
        let time = slot * 30_000;
        let round = attest::round_of(time);
        attest::clean(&mut s, &self.rules, round, u64::MAX, units).unwrap();
        let params = Params { activation_day: A, ..Params::new(self.rules.clone()) };
        let ros = Ros(&self.lists);
        let cx = AttestCx { params: &params, time_ms: time, bls: &Yes, rosters: &ros };
        let mut kept = Vec::new();
        for c in cands {
            let mut t = s.fork();
            if let Ok(Ok(_)) = apply_attests(&mut t, std::slice::from_ref(&c), &cx) {
                s = t;
                kept.push(c);
            }
        }
        let current = typed::get::<Meta, _>(&s, &keys::meta()).unwrap().tdh_cycle_current;
        let next = if current == 0 { A } else { current + 1 };
        let mut applies = Vec::new();
        if let Some(p) = attest::passing(&s, next, round).unwrap() {
            put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: next }).unwrap();
            applies.push((next, p.day_root));
        }
        self.made += 1;
        let mut r = [0u8; 32];
        r[..8].copy_from_slice(&self.made.to_be_bytes());
        r[31] = 0x01;
        let export = export + applies.len() as u64;
        self.blocks.insert(r, Blk { parent, height, slot, attests: kept, applies, state: s, export });
        self.head = r;
        r
    }

    /// An attestation of `day` in the round of `slot` by roster indices.
    fn att(&self, day: u32, slot: u64, day_root: B32, class: u8, idx: &[u32]) -> TdhAttest {
        TdhAttest {
            day,
            round: attest::round_of(slot * 30_000),
            day_root,
            history_root: ZERO32,
            history_count: 0,
            source_class: class,
            signers: attest::signers(self.list(attest::round_of(slot * 30_000)).len() as u32, idx).unwrap(),
            aggregate: [1; 96],
        }
    }
}

impl DaysChain for Fake {
    fn head(&self) -> (B32, u64, u64) {
        let b = &self.blocks[&self.head];
        (self.head, b.height, b.slot)
    }
    fn head_state(&self) -> &dyn StateView {
        &self.blocks[&self.head].state
    }
    fn finalized(&self) -> (B32, u64) {
        self.export_at(self.final_height).map_or((self.genesis, 0), |(r, _, _)| (r, self.final_height))
    }
    fn block(&self, root: &B32) -> Option<Fed<'_>> {
        let b = self.blocks.get(root)?;
        if *root == self.genesis || b.height <= self.final_height {
            return None;
        }
        Some(Fed {
            root: *root,
            parent: b.parent,
            height: b.height,
            slot: b.slot,
            time_ms: b.slot * 30_000,
            attests: &b.attests,
            applies: b.applies.clone(),
        })
    }
    fn roster_list(&self, day: u32, root: &B32) -> Option<&[RosterEntry]> {
        self.lists.get(&day).filter(|_| *root == roster_root(day)).map(Vec::as_slice)
    }
    fn rules_at(&self, _: u64) -> Option<&Rules> {
        Some(&self.rules)
    }
    fn slot_ms(&self, slot: u64) -> u64 {
        slot * 30_000
    }
    fn agree_at(&self, _: u64) -> bool {
        true
    }
    fn activation_day(&self) -> u32 {
        A
    }
    fn award_covers(&self, day: u32) -> bool {
        !self.uncovered.contains(&day)
    }
    fn export_at(&self, height: u64) -> Option<(B32, u64, u64)> {
        let mut at = self.head;
        loop {
            let b = self.blocks.get(&at)?;
            if b.height == height {
                return Some((at, b.slot, b.export));
            }
            if b.height < height {
                return None;
            }
            at = b.parent;
        }
    }
}

/// xorshift64*: the tests' own draws.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n.max(1)
    }
}

/// An index stepped at the chain's head until its rebuild is done and the
/// search for applied days below the finalized block has nothing left
/// (one day a pass): the read stops changing.
fn settled(ix: &mut DaysIndex, chain: &Fake, own: &[B32]) -> Arc<DaysRead> {
    let mut r = ix.step(chain, own, None, 0);
    for _ in 0..64 {
        let next = ix.step(chain, own, None, 0);
        if !ix.building() && next == r {
            return next;
        }
        r = next;
    }
    panic!("the index didn't settle: {r:?}");
}

/// The pending days and each applied day's block, as two reads must agree
/// on them: applied days' tallies are left out, since a fresh walk can't
/// see a pair the chain deleted.
fn comparable(r: &DaysRead) -> (Vec<DayRead>, Vec<(u32, Option<AppliedRead>)>) {
    let pending = r.days.iter().filter(|d| d.applied.is_none()).cloned().collect();
    let applied = r.days.iter().filter(|d| d.applied.is_some()).map(|d| (d.day, d.applied)).collect();
    (pending, applied)
}

/// The plan's test: over random blocks with forks and reorgs, the index
/// fed block by block equals the one a full walk of the head's state
/// gives, pairs, tallies, passes and the read alike. Each round has its
/// own roster (another set of keys, in another order, with other weights
/// and active flags); a step brings 1 to 5 blocks; some steps read with a
/// finalized block above genesis, so the tree holds only the blocks above
/// it and applied days below it are found by their export count. ABSTAIN
/// overwritten by a root, inactive keys, late signatures after an apply,
/// two roots in one round, and the clean-up's partial passes all come up.
#[test]
fn the_index_from_blocks_equals_a_full_walk_over_forks_and_reorgs() {
    for seed in [1u64, 7, 29, 4_242] {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        // Each round: 8 to 18 of 20 keys, ascending by keyId as a roster
        // list is, their weights and active flags drawn anew.
        let mut lists: BTreeMap<u32, Vec<RosterEntry>> = BTreeMap::new();
        for r in A..A + 8 {
            let mut list = Vec::new();
            for i in 0..20u32 {
                if rng.below(10) < 7 {
                    list.push(entry(i, i / 3, 1 + rng.below(9), rng.below(7) != 0));
                }
            }
            while list.len() < 8 {
                let i = 20 + list.len() as u32;
                list.push(entry(i, i / 3, 1 + rng.below(9), true));
            }
            lists.insert(r, list);
        }
        let mut c = Fake::with_lists(lists);
        let mut ix = DaysIndex::new();
        let own = [key(0), key(5)];
        let mut tips = vec![c.genesis];
        let (mut reorgs, mut fed_applies, mut finals) = (0, 0, 0);
        for step in 0..200 {
            c.final_height = 0;
            let before = c.head;
            // Mostly the head; now and then an older block, a fork.
            let mut parent = if rng.below(9) == 0 { tips[rng.below(tips.len() as u64) as usize] } else { c.head };
            for _ in 0..1 + rng.below(5) {
                let slot = c.blocks[&parent].slot + 1 + rng.below(70);
                let round = attest::round_of(slot * 30_000);
                let current = c.current(&parent);
                let next = if current == 0 { A } else { current + 1 };
                let n = c.list(round).len() as u64;
                let mut cands = Vec::new();
                for _ in 0..rng.below(3) {
                    let day = (current.max(A)..=round.min(next + 2)).nth(rng.below(4) as usize).unwrap_or(next);
                    let r = match rng.below(6) {
                        0 => ZERO32,
                        1 => root(0x22),
                        _ => root(0x11),
                    };
                    let k = 1 + rng.below(6) as usize;
                    let mut idx: Vec<u32> = (0..k).map(|_| rng.below(n) as u32).collect();
                    idx.sort_unstable();
                    idx.dedup();
                    cands.push(c.att(day, slot, r, 1 + rng.below(2) as u8, &idx));
                }
                let b = c.build(parent, slot, cands, 1 + rng.below(3) as u32);
                fed_applies += c.blocks[&b].applies.len();
                tips.push(b);
                if tips.len() > 24 {
                    tips.remove(0);
                }
                parent = b;
            }
            if !chain_on(&c, &before) {
                reorgs += 1;
            }
            // A finalized block a few heights below the head now and then.
            if rng.below(4) == 0 {
                c.final_height = c.blocks[&c.head].height.saturating_sub(rng.below(6));
                finals += 1;
            }
            let fed = settled(&mut ix, &c, &own);
            let mut walk = DaysIndex::new();
            let full = settled(&mut walk, &c, &own);
            assert_eq!(ix.shape(), walk.shape(), "seed {seed}, step {step}: the pairs");
            let (fp, fa) = comparable(&fed);
            let (wp, wa) = comparable(&full);
            // A walk knows no heights for the keys it reads: the own
            // attestation's block is the fed index's alone.
            let strip =
                |v: Vec<DayRead>| v.into_iter().map(|d| DayRead { attest_block: None, ..d }).collect::<Vec<_>>();
            assert_eq!(strip(fp), strip(wp), "seed {seed}, step {step}: the pending days");
            assert_eq!(fa, wa, "seed {seed}, step {step}: the applied days' blocks");
            assert_eq!((fed.next_day, fed.active), (full.next_day, full.active));
        }
        assert!(
            reorgs > 5 && fed_applies > 0 && finals > 20,
            "seed {seed}: forks {reorgs}, applies {fed_applies}, steps with a finalized block {finals}"
        );
    }
}

/// Whether block `root` is on the head's chain.
fn chain_on(c: &Fake, root: &B32) -> bool {
    let mut at = c.head;
    loop {
        if at == *root {
            return true;
        }
        match c.blocks.get(&at) {
            Some(b) if at != c.genesis => at = b.parent,
            _ => return false,
        }
    }
}

/// A chain where each day d from A applies in its own round, every active
/// key attesting root(d) in one block at the day's slot 10.
fn day_by_day(c: &mut Fake, days: u32) {
    for d in A..A + days {
        let slot = u64::from(d) * SLOTS + 10;
        let idx: Vec<u32> = (0..c.list(d).len() as u32).filter(|i| c.list(d)[*i as usize].active).collect();
        let cands = vec![c.att(d, slot, root(d as u8), 2, &idx)];
        let head = c.head;
        c.build(head, slot, cands, 64);
        assert_eq!(c.current(&c.head), d, "day {d} applies in its round");
    }
}

/// The chain deletes a day's records once the next day applies; the index
/// keeps the day's tally, abstaining and withholding, and its block, in its
/// file. A new index over the same folder reads them back after a restart,
/// keeps the newest seven, and says each final once the finalized block's
/// state holds it.
#[test]
fn applied_days_outlive_the_clean_up_and_a_restart() {
    let dir = std::env::temp_dir().join(format!("days-restart-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let list: Vec<RosterEntry> = (0..10).map(|i| entry(i, i, 10, i != 9)).collect();
    let mut c = Fake::new(list, 12);
    let mut ix = DaysIndex::in_dir(&dir);
    let own = [key(1)];
    for d in 0..9u32 {
        day_by_day_one(&mut c, A + d, &[2]);
        ix.step(&c, &own, None, A + 3);
    }
    // Day A + 8's next round: its pair dies with the round.
    let head = c.head;
    c.build(head, u64::from(A + 9) * SLOTS + 5, Vec::new(), 64);
    let r = ix.step(&c, &own, None, A + 3);
    let applied: Vec<u32> = r.days.iter().filter(|d| d.applied.is_some()).map(|d| d.day).collect();
    assert_eq!(applied, (A + 2..A + 9).rev().collect::<Vec<_>>(), "the newest seven");
    let state = c.head_state();
    assert!(
        !chain_state::records::exists(state, &keys::tdh_round(A + 3, A + 3)).unwrap(),
        "the chain deleted day A + 3's records"
    );
    // Nine active keys of 10, key 2 on ABSTAIN, key 9 inactive.
    let a3 = r.days.iter().find(|d| d.day == A + 3).unwrap().clone();
    let t = a3.tally.expect("its tally kept");
    assert_eq!((t.root, t.weight, t.passed, t.needed), (root((A + 3) as u8), 80, true, 61));
    assert_eq!((a3.abstaining, a3.withholding_weight, a3.withholding.len()), (10, 0, 0));
    assert_eq!((a3.attest, a3.attest_keys), (AttestStep::Included, 1));
    let a3_block = c.blocks.values().find(|b| b.applies.iter().any(|(d, _)| *d == A + 3)).unwrap();
    assert_eq!(a3.applied.map(|x| (x.height, x.slot)), Some((a3_block.height, a3_block.slot)));
    assert!(a3.final_, "the finalized block's state holds A + 3");
    assert!(!r.days.iter().find(|d| d.day == A + 4).unwrap().final_, "past the finalized block's day");
    // A restart: the file gives them back, with the head's chain unchanged.
    drop(ix);
    let mut again = DaysIndex::in_dir(&dir);
    settled(&mut again, &c, &own);
    let back = again.step(&c, &own, None, A + 3);
    assert_eq!(
        back.days.iter().filter(|d| d.applied.is_some()).cloned().collect::<Vec<_>>(),
        r.days.iter().filter(|d| d.applied.is_some()).cloned().collect::<Vec<_>>(),
        "the same applied days after a restart"
    );
    // A damaged file is written again; the days the chain still names come
    // back from the blocks.
    std::fs::write(dir.join(APPLIED_FILE), b"not the file").unwrap();
    let mut fresh = DaysIndex::in_dir(&dir);
    let r = settled(&mut fresh, &c, &own);
    assert!(r.days.iter().filter(|d| d.applied.is_some()).count() >= 1);
    let _ = std::fs::remove_dir_all(&dir);
}

/// One day of [`day_by_day`].
fn day_by_day_one(c: &mut Fake, d: u32, abstain: &[u32]) {
    let slot = u64::from(d) * SLOTS + 10;
    let idx: Vec<u32> =
        (0..c.list(d).len() as u32).filter(|i| c.list(d)[*i as usize].active && !abstain.contains(i)).collect();
    let cands = vec![c.att(d, slot, ZERO32, 1, abstain), c.att(d, slot, root(d as u8), 2, &idx)];
    let head = c.head;
    c.build(head, slot, cands, 64);
    assert_eq!(c.current(&c.head), d, "day {d} applies in its round");
}

/// A day applied before this node followed (a start after it) is found on
/// the head's chain by its export count: the block, its height and time.
#[test]
fn a_day_applied_before_the_start_is_found_by_its_export_count() {
    let list: Vec<RosterEntry> = (0..6).map(|i| entry(i, i, 5, true)).collect();
    let mut c = Fake::new(list, 6);
    day_by_day(&mut c, 3);
    for k in 0..5u64 {
        let head = c.head;
        let slot = c.blocks[&head].slot + 1 + k;
        c.build(head, slot, Vec::new(), 64);
    }
    // Every block that applied a day is final: the tree holds none of
    // them, and the index, starting at the head, must find them.
    c.final_height = 6;
    let mut ix = DaysIndex::new();
    let mut r = settled(&mut ix, &c, &[]);
    for _ in 0..4 {
        r = ix.step(&c, &[], None, 0);
    }
    for d in A..A + 3 {
        let want = u64::from(d) * SLOTS + 10;
        let got = r.days.iter().find(|x| x.day == d).and_then(|x| x.applied).expect("found");
        assert_eq!((got.slot, got.time_ms), (want, want * 30_000), "day {d}");
    }
}

/// The rebuild reads at most REBUILD_CHUNK keys a pass, and says it is
/// building until done; the read meanwhile lists nothing new.
#[test]
fn a_rebuild_reads_a_chunk_a_pass() {
    let n = 5_000u32;
    let list: Vec<RosterEntry> = (0..n).map(|i| entry(i, i / 4, 1, true)).collect();
    let mut c = Fake::new(list, 3);
    let slot = u64::from(A) * SLOTS + 10;
    let half: Vec<u32> = (0..n / 2).collect();
    let cands = vec![c.att(A, slot, root(1), 2, &half)];
    let g = c.genesis;
    c.build(g, slot, cands, 64);
    let mut ix = DaysIndex::new();
    let mut passes = 0;
    let mut read = ix.step(&c, &[], None, 0);
    passes += 1;
    assert!(read.building && read.days.is_empty(), "a start: nothing listed while building");
    while ix.building() {
        read = ix.step(&c, &[], None, 0);
        passes += 1;
    }
    assert_eq!(passes, (n / 2).div_ceil(REBUILD_CHUNK) as usize, "2,500 keys: two chunks");
    let d = read.days.iter().find(|d| d.day == A).unwrap();
    assert_eq!(d.tally.map(|t| t.weight), Some(u64::from(n / 2)));
    assert!(!read.building);
    // A reorg: a block on genesis beside the first, its own half. The
    // rebuild takes two passes again; the last whole answer stands
    // meanwhile, not said as catching up: a reorg doesn't put the node
    // behind.
    let g = c.genesis;
    let mut other: Vec<u32> = (n / 2..n).chain(0..10).collect();
    other.sort_unstable();
    let cands = vec![c.att(A, slot + 1, root(2), 1, &other)];
    c.build(g, slot + 1, cands, 64);
    let during = ix.step(&c, &[], None, 0);
    assert!(ix.building(), "the reorg's rebuild under way");
    assert!(!during.building, "not said as catching up");
    assert_eq!(during.days, read.days, "the last whole answer stands");
    let after = settled(&mut ix, &c, &[]);
    let t = after.days.iter().find(|d| d.day == A).and_then(|d| d.tally).unwrap();
    assert_eq!((t.root, t.weight), (root(2), u64::from(n / 2 + 10)));
}

/// A block fed while a rebuild of several passes is under way, into a pair
/// it hasn't read yet, may name again a key the chain counted before the
/// day applied: it isn't taken as not counted, so the list keeps its
/// account. A key new in that block, after the apply, still isn't listed:
/// the list weighs the tally's whole weight.
#[test]
fn a_key_fed_before_the_rebuild_reads_it_still_counts() {
    let n = 5_000u32;
    let list: Vec<RosterEntry> = (0..n).map(|i| entry(i, i / 4, 1, true)).collect();
    let mut c = Fake::new(list, 3);
    let slot = u64::from(A) * SLOTS + 10;
    let first: Vec<u32> = (0..4_000).collect();
    let cands = vec![c.att(A, slot, root(1), 2, &first)];
    let g = c.genesis;
    c.build(g, slot, cands, 64);
    assert_eq!(c.current(&c.head), A, "4,000 of 5,000 passes the bar");
    let mut ix = DaysIndex::new();
    ix.step(&c, &[], None, 0);
    assert!(ix.building(), "the first of three chunks read");
    // Key 3,000 again (counted, not read yet) with key 4,000 (late).
    let head = c.head;
    let again = vec![c.att(A, slot + 1, root(1), 2, &[3_000, 4_000])];
    c.build(head, slot + 1, again, 64);
    let r = settled(&mut ix, &c, &[]);
    let d = r.days.iter().find(|d| d.day == A).unwrap();
    assert_eq!((d.signing_weight, d.tally.map(|t| t.weight)), (4_000, Some(4_000)));
}

/// A chain that counts its `export_at` walks.
struct Counting(Fake, std::cell::Cell<u32>);

impl DaysChain for Counting {
    fn head(&self) -> (B32, u64, u64) {
        self.0.head()
    }
    fn head_state(&self) -> &dyn StateView {
        self.0.head_state()
    }
    fn finalized(&self) -> (B32, u64) {
        self.0.finalized()
    }
    fn block(&self, root: &B32) -> Option<Fed<'_>> {
        self.0.block(root)
    }
    fn roster_list(&self, d: u32, root: &B32) -> Option<&[RosterEntry]> {
        self.0.roster_list(d, root)
    }
    fn rules_at(&self, s: u64) -> Option<&Rules> {
        self.0.rules_at(s)
    }
    fn slot_ms(&self, s: u64) -> u64 {
        self.0.slot_ms(s)
    }
    fn agree_at(&self, s: u64) -> bool {
        self.0.agree_at(s)
    }
    fn activation_day(&self) -> u32 {
        A
    }
    fn award_covers(&self, day: u32) -> bool {
        self.0.award_covers(day)
    }
    fn export_at(&self, h: u64) -> Option<(B32, u64, u64)> {
        self.1.set(self.1.get() + 1);
        self.0.export_at(h)
    }
}

/// A day at or below the finalized block is checked against the head's
/// chain once: the next rebuilds (a long catch-up, forks above the
/// finalized block) don't walk for it again.
#[test]
fn a_restored_day_below_the_finalized_block_is_checked_once() {
    let list: Vec<RosterEntry> = (0..6).map(|i| entry(i, i, 5, true)).collect();
    let mut c = Fake::new(list, 6);
    day_by_day(&mut c, 3);
    let h3 = c.head;
    let slot = c.blocks[&h3].slot + 1;
    let x = c.build(h3, slot, Vec::new(), 64);
    let y = c.build(h3, slot + 1, Vec::new(), 64);
    let mut w = Counting(c, std::cell::Cell::new(0));
    let mut ix = DaysIndex::new();
    for _ in 0..4 {
        ix.step(&w, &[], None, 0);
    }
    assert_eq!(ix.applied.len(), 3, "the applies, from the tree's blocks");
    // The three applies final, the two forks above them.
    w.0.final_height = 3;
    for (head, walks) in [(x, 3), (y, 0), (x, 0)] {
        w.0.head = head;
        w.1.set(0);
        ix.step(&w, &[], None, 0);
        assert!(!ix.building());
        assert_eq!((w.1.get(), ix.applied.len()), (walks, 3), "a rebuild at {head:?}");
    }
}

/// What the file held is checked against the head's chain at a start: a
/// day whose block isn't the head's chain's block at its height (another
/// chain's, or a fork's the finalized chain left) is found again on the
/// head's chain, with its block.
#[test]
fn restored_days_are_checked_against_the_finalized_chain() {
    let dir = std::env::temp_dir().join(format!("days-check-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let list: Vec<RosterEntry> = (0..6).map(|i| entry(i, i, 5, true)).collect();
    // One chain's days in the file.
    let mut first = Fake::new(list.clone(), 6);
    day_by_day(&mut first, 3);
    let mut ix = DaysIndex::in_dir(&dir);
    settled(&mut ix, &first, &[]);
    drop(ix);
    // Another chain: its blocks have other roots, and an empty block first
    // puts each day's apply one height up.
    let mut second = Fake::new(list, 6);
    second.made += 100;
    let g = second.genesis;
    second.build(g, u64::from(A) * SLOTS + 1, Vec::new(), 64);
    day_by_day(&mut second, 3);
    second.final_height = second.blocks[&second.head].height;
    let mut again = DaysIndex::in_dir(&dir);
    let r = settled(&mut again, &second, &[]);
    for d in A..A + 3 {
        let want = second.blocks.iter().find(|(_, b)| b.applies.iter().any(|(x, _)| *x == d)).map(|(_, b)| b).unwrap();
        let got = r.days.iter().find(|x| x.day == d).and_then(|x| x.applied).expect("found again");
        assert_eq!((got.height, got.slot), (want.height, want.slot), "day {d}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// A write of the file that fails keeps what is unsaved, says it once and
/// tries again after the throttle's time; a temporary file a crash left
/// beside it goes at the next start.
#[test]
fn a_failed_write_is_tried_again_and_stray_files_go() {
    let dir = std::env::temp_dir().join(format!("days-fail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join(format!("{APPLIED_FILE}.1.2.ab.tmp")), b"torn").unwrap();
    let list: Vec<RosterEntry> = (0..6).map(|i| entry(i, i, 5, true)).collect();
    let mut c = Fake::new(list, 6);
    let mut ix = DaysIndex::in_dir(&dir);
    assert!(!dir.join(format!("{APPLIED_FILE}.1.2.ab.tmp")).exists(), "the stray temporary file went");
    // The folder gone: the write fails, and the day stays unsaved.
    std::fs::remove_dir_all(&dir).unwrap();
    day_by_day(&mut c, 1);
    settled(&mut ix, &c, &[]);
    assert!(ix.unsaved && ix.save_failing);
    // The folder back: the next try waits the throttle's time.
    std::fs::create_dir_all(&dir).unwrap();
    let head = c.head;
    let slot = c.blocks[&head].slot + 1;
    c.build(head, slot, Vec::new(), 64);
    ix.step(&c, &[], None, 0);
    assert!(!dir.join(APPLIED_FILE).exists(), "not tried again at once");
    let head = c.head;
    let slot = c.blocks[&head].slot + SAVE_PARTS_EVERY_MS / 30_000 + 1;
    c.build(head, slot, Vec::new(), 64);
    ix.step(&c, &[], None, 0);
    assert!(dir.join(APPLIED_FILE).exists() && !ix.unsaved && !ix.save_failing, "written after it");
    let back = DaysIndex::in_dir(&dir);
    assert!(back.applied.contains_key(&A));
    let _ = std::fs::remove_dir_all(&dir);
}

/// At most WITHHOLDING_MOST accounts, heaviest first, the weight of all of
/// them in the total; and at most PENDING_MOST pending days, the window's.
#[test]
fn withholding_and_the_window_are_bounded() {
    let list: Vec<RosterEntry> = (0..300).map(|i| entry(i, i, 1 + u64::from(i % 17), true)).collect();
    let total: u64 = list.iter().map(|e| e.weight).sum();
    let mut c = Fake::new(list.clone(), 12);
    // Nine days on, nothing attested: the window's seven days pending.
    let g = c.genesis;
    c.build(g, u64::from(A + 9) * SLOTS + 3, Vec::new(), 64);
    let mut ix = DaysIndex::new();
    let r = settled(&mut ix, &c, &[]);
    assert!(r.days.len() <= PENDING_MOST);
    assert_eq!(r.days.iter().map(|d| d.day).collect::<Vec<_>>(), (A..=A + 6).rev().collect::<Vec<_>>());
    let d = &r.days[0];
    assert_eq!(d.withholding.len(), WITHHOLDING_MOST);
    assert_eq!(d.withholding_weight, total, "every account's weight counted");
    assert!(d.withholding.windows(2).all(|w| w[0].weight >= w[1].weight), "heaviest first");
    assert_eq!(d.withholding[0].weight, 17);
    assert!(ix.rosters_kept() <= 2, "the newest two rounds' rosters");
}

/// The summary at the largest roster, 13,796 keys, in memory: timed, and
/// well under a pass's budget even in a debug build.
#[test]
fn a_recompute_at_the_largest_roster_is_quick() {
    let n = 13_796u32;
    let list: Vec<RosterEntry> = (0..n).map(|i| entry(i, i / 3, 1 + u64::from(i % 5), true)).collect();
    let mut pair = Pair::default();
    for i in (0..n).step_by(2) {
        pair.keys.insert(key(i), Rec { root: root(1), class: 2, height: Some(1), counted: Some(true) });
    }
    pair.tallies.insert(root(1), Tally { weight: 1_000, class1: 0, class2: 1_000 });
    let w: u64 = list.iter().map(|e| e.weight).sum();
    let ros = RoundRoster { list: Arc::new(list), weights: Weights { w, x: w, f: 0 } };
    let t0 = std::time::Instant::now();
    let part = part_of(Some(&pair), &ros, AgreeRules::of(&rules()), &[key(0)], A);
    let took = t0.elapsed();
    assert_eq!(part.withholding.len(), WITHHOLDING_MOST);
    assert_eq!(part.own.keys, 1);
    assert!(took.as_millis() < 500, "{took:?}");
}

/// This computer's part: its own result from the attester's view, its
/// attestation signed (the view) then included (a block recorded its
/// keys, at that block's height), and the list wait.
#[test]
fn own_result_and_attestation_come_from_the_view_then_the_chain() {
    let list: Vec<RosterEntry> = (0..6).map(|i| entry(i, i, 5, true)).collect();
    let mut c = Fake::new(list, 3);
    let g = c.genesis;
    c.build(g, u64::from(A) * SLOTS + 2, Vec::new(), 64);
    let own = [key(0), key(1)];
    let mut ix = DaysIndex::new();
    let view = AttestView {
        in_force: true,
        round: A,
        days: vec![DayView { day: A, own_root: Some(root(1)), signed_ms: Some(5), keys: 2, ..DayView::default() }],
        ..AttestView::default()
    };
    let r = ix.step(&c, &own, Some(&view), 0);
    let r = if ix.building() { ix.step(&c, &own, Some(&view), 0) } else { r };
    let d = r.days.iter().find(|d| d.day == A).unwrap();
    assert_eq!((d.own, d.own_root, d.attest, d.attest_keys), (OwnStep::Computed, Some(root(1)), AttestStep::Signed, 2));
    let head = c.head;
    let slot = c.blocks[&head].slot + 1;
    let cands = vec![c.att(A, slot, root(1), 1, &[0, 1, 2])];
    let b = c.build(head, slot, cands, 64);
    let r = ix.step(&c, &own, Some(&view), 0);
    let d = r.days.iter().find(|d| d.day == A).unwrap();
    assert_eq!((d.attest, d.attest_block, d.attest_keys), (AttestStep::Included, Some(c.blocks[&b].height), 2));
    // A list wait on the day before: the next day's own result waits.
    let wait = AttestView { lists_wait: Some((A, 9)), ..AttestView::default() };
    assert_eq!(own_of(Some(&wait), A + 1, None, false), (OwnStep::ListsWait, None));
    let abstained = AttestView {
        days: vec![DayView { day: A, abstained: true, signed_ms: Some(1), ..DayView::default() }],
        ..AttestView::default()
    };
    assert_eq!(own_of(Some(&abstained), A, None, false), (OwnStep::Abstain, None));
    assert_eq!(own_of(None, A, None, false), (OwnStep::Waiting, None));
}

/// Before rule version 5 is in force at the head's next slot: inactive,
/// nothing kept.
#[test]
fn before_the_rule_version_nothing_is_listed() {
    struct Off(Fake);
    impl DaysChain for Off {
        fn head(&self) -> (B32, u64, u64) {
            self.0.head()
        }
        fn head_state(&self) -> &dyn StateView {
            self.0.head_state()
        }
        fn finalized(&self) -> (B32, u64) {
            self.0.finalized()
        }
        fn block(&self, root: &B32) -> Option<Fed<'_>> {
            self.0.block(root)
        }
        fn roster_list(&self, d: u32, root: &B32) -> Option<&[RosterEntry]> {
            self.0.roster_list(d, root)
        }
        fn rules_at(&self, s: u64) -> Option<&Rules> {
            self.0.rules_at(s)
        }
        fn slot_ms(&self, s: u64) -> u64 {
            self.0.slot_ms(s)
        }
        fn agree_at(&self, _: u64) -> bool {
            false
        }
        fn activation_day(&self) -> u32 {
            A
        }
        fn award_covers(&self, _: u32) -> bool {
            false
        }
        fn export_at(&self, h: u64) -> Option<(B32, u64, u64)> {
            self.0.export_at(h)
        }
    }
    let off = Off(Fake::new(vec![entry(0, 0, 1, true)], 2));
    let mut ix = DaysIndex::new();
    let r = ix.step(&off, &[], None, 0);
    assert!(!r.active && r.days.is_empty() && r.next_day.is_none());
}

/// The file's form round-trips, and one cut short reads as none.
#[test]
fn the_applied_file_round_trips() {
    let part = ChainPart {
        round: A,
        tally: Some(TallyRead { root: root(3), weight: 9, class1: 4, class2: 5, needed: 7, passed: true }),
        disagreeing: 1,
        abstaining: 2,
        withholding: vec![HeldBack { account: acct(1), keys: 2, weight: 3 }],
        withholding_weight: 3,
        own: OwnOnChain { keys: 1, abstain: false, height: Some(44) },
        ..ChainPart::default()
    };
    let a = AppliedDay {
        day_root: root(3),
        block: [9; 32],
        at: AppliedRead { height: 45, slot: 46, time_ms: 47 },
        round: A,
        part: Some(part),
        own_root: Some(root(3)),
        own_abstain: false,
    };
    let b = AppliedDay { part: None, own_root: None, own_abstain: true, ..a.clone() };
    let m = BTreeMap::from([(A, a), (A + 1, b)]);
    let bytes = encode(&m);
    assert_eq!(decode(&bytes), Some(m));
    assert_eq!(decode(&bytes[..bytes.len() - 1]), None);
}

/// Each listed day's award: this computer's keys whose day depends on a
/// mark `KeyAttest[(d, keyId)]` at the head (on the head's day, every key
/// its roster lists, active or not; on an earlier day, the keys that
/// earned then; and any key with a mark); waiting until TDH day d + 1
/// applies, then too late or recorded; abstain with no mark after an
/// ABSTAIN; after the day's walk starts and deletes the marks, the counts
/// read once d + 1 had applied; read fresh after a restart, the day's
/// KeyDay records the walk kept or zeroed; settled once those are gone;
/// not covered where the rule set doesn't run the award rule; and a
/// reorg's rebuild drops the counts kept.
#[test]
fn each_days_award_reads_the_marks_then_what_the_walk_left() {
    use chain_exec::typed::{AttestDay, KeyDay, SettleCursorRecord};
    let list = vec![entry(0, 0, 10, true), entry(1, 0, 10, true), entry(2, 1, 10, true), entry(3, 0, 10, false)];
    let mut chain = Fake::new(list, 4);
    // Keys 0 and 1 active on the head day's list, key 3 on it but not
    // active (it earns all the same), key 9 not on it.
    let own = vec![key(0), key(1), key(3), key(9)];
    let fresh = |head: u32| {
        let mut ix = DaysIndex::new();
        (ix.own_keys, ix.head_round) = (own.clone(), head);
        ix
    };
    let award = |ix: &mut DaysIndex, chain: &Fake, d: &DayRead| {
        let mut v = vec![d.clone()];
        ix.awards(chain, &mut v);
        v[0].award.expect("an award")
    };
    let counts = |step, keys: u32, recorded: u32, by: Option<u64>| AwardRead {
        step,
        keys: Some(keys),
        recorded: Some(recorded),
        by_applied_ms: by,
    };
    fn state(chain: &mut Fake) -> &mut State {
        let head = chain.head;
        &mut chain.blocks.get_mut(&head).unwrap().state
    }
    let mark = |chain: &mut Fake, day: u32, k: u32| {
        chain_exec::awards::mark_attested(state(chain), day, &key(k)).unwrap();
    };
    // The head's day: its roster's three keys of this computer.
    let day = A;
    let today = DayRead { day, round: A, ..DayRead::default() };
    let mut ix = fresh(A);
    assert_eq!(award(&mut ix, &chain, &today), counts(AwardStep::Waiting, 3, 0, None));
    mark(&mut chain, day, 0);
    assert_eq!(award(&mut ix, &chain, &today), counts(AwardStep::Waiting, 3, 1, None));
    // d + 1 in the index but not applied on the head's chain: no time yet.
    let at = AppliedRead { height: 9, slot: 9, time_ms: 777 };
    ix.applied.insert(day + 1, AppliedDay { at, ..AppliedDay::default() });
    assert_eq!(award(&mut ix, &chain, &today), counts(AwardStep::Waiting, 3, 1, None));
    // TDH day d + 1 applied, at 777: too late, by its block's time.
    ix.current = day + 1;
    assert_eq!(award(&mut ix, &chain, &today), counts(AwardStep::TooLate, 3, 1, Some(777)));
    mark(&mut chain, day, 1);
    mark(&mut chain, day, 3);
    assert_eq!(award(&mut ix, &chain, &today), counts(AwardStep::Recorded, 3, 3, Some(777)));
    // A key off the list that holds a mark counts too: keys never fall
    // below the marked ones.
    mark(&mut chain, day, 9);
    assert_eq!(award(&mut ix, &chain, &today), counts(AwardStep::Recorded, 4, 4, Some(777)));
    // A day before the head's: the keys that earned on it, not the list.
    let before = DayRead { day: A - 1, round: A - 1, ..DayRead::default() };
    put(state(&mut chain), &keys::key_day(A - 1, &key(1)), &KeyDay { account: acct(0), blocks: 2, votes: 0, index: 0 })
        .unwrap();
    assert_eq!(award(&mut fresh(A), &chain, &before), counts(AwardStep::Waiting, 1, 0, None));
    // Nothing earned and no mark: no key, nothing to earn.
    let none = DayRead { day: A - 2, round: A - 2, ..DayRead::default() };
    assert_eq!(award(&mut fresh(A), &chain, &none), counts(AwardStep::Waiting, 0, 0, None));
    // No mark at all and an ABSTAIN: abstain.
    let abstained = DayRead { attest: AttestStep::Abstain, ..before.clone() };
    assert_eq!(award(&mut fresh(A), &chain, &abstained), counts(AwardStep::Abstain, 1, 0, None));
    // The walk of day d starts: its marks go (key 0's weights kept, key
    // 1's zeroed, as a walk would for a key with no mark); the counts read
    // once d + 1 had applied stand.
    {
        let st = state(&mut chain);
        for k in [0, 1, 3, 9] {
            chain_state::records::remove(st, &keys::key_attest(day, &key(k))).unwrap();
        }
        put(st, &keys::attest_day(day), &AttestDay { keys: 0 }).unwrap();
        put(st, &keys::settle_cursor(), &SettleCursorRecord { finished_day: day, ..SettleCursorRecord::default() })
            .unwrap();
        put(st, &keys::key_day(day, &key(0)), &KeyDay { account: acct(0), blocks: 3, votes: 7, index: 0 }).unwrap();
        put(st, &keys::key_day(day, &key(1)), &KeyDay { account: acct(0), blocks: 0, votes: 0, index: 1 }).unwrap();
    }
    assert_eq!(award(&mut ix, &chain, &today), counts(AwardStep::Recorded, 4, 4, Some(777)));
    // A reorg's rebuild drops them: read again, from the KeyDays.
    ix.start_rebuild(&chain);
    assert!(ix.award_marks.is_empty(), "the rebuild drops the counts kept");
    // A restart after the walk started: the KeyDays, key 0's weights kept,
    // key 1's zeroed for want of a mark.
    let mut ix = fresh(A + 1);
    ix.current = day + 1;
    assert_eq!(award(&mut ix, &chain, &today), counts(AwardStep::TooLate, 2, 1, None));
    // Its buckets paid, the KeyDays gone: settled, no counts.
    for k in [0, 1] {
        chain_state::records::remove(state(&mut chain), &keys::key_day(day, &key(k))).unwrap();
    }
    let settled = AwardRead { step: AwardStep::Settled, keys: None, recorded: None, by_applied_ms: None };
    assert_eq!(award(&mut fresh(A + 1), &chain, &today), settled);
    // A day the award rule doesn't cover.
    chain.uncovered.insert(day);
    assert_eq!(award(&mut fresh(A), &chain, &today), counts(AwardStep::NotCovered, 0, 0, None));
    // Counts are kept once d + 1 has applied, and only the listed days'.
    let mut ix = fresh(A);
    let mut v = vec![DayRead { day: A + 1, round: A + 1, ..DayRead::default() }];
    ix.award_marks.insert(day, (1, 1));
    ix.awards(&chain, &mut v);
    assert!(ix.award_marks.is_empty(), "day d no longer listed, its next day's not applied");
    ix.current = A + 2;
    ix.awards(&chain, &mut v);
    assert_eq!(ix.award_marks.keys().copied().collect::<Vec<_>>(), [A + 1]);
}

/// Who signed the day's result, from the blocks: the active keys that
/// signed the leading root and counted toward its tally, by account,
/// heaviest first, an account holding this computer's key marked as its
/// own. A key on another root, on ABSTAIN, an inactive one and a late one
/// (after the day applied, so not in the tally) aren't listed, and the
/// list's weight is the tally's.
#[test]
fn the_days_signers_are_the_counted_keys_of_its_root_by_account() {
    let list = vec![
        entry(0, 0, 20, true),
        entry(1, 0, 20, true),
        entry(2, 1, 60, true),
        entry(3, 2, 10, true),
        entry(4, 3, 5, true),
        entry(5, 4, 15, true),
        entry(6, 5, 10, false),
        entry(7, 6, 5, true),
    ];
    let mut c = Fake::new(list, 3);
    let slot = u64::from(A) * SLOTS + 10;
    let cands = vec![
        c.att(A, slot, root(1), 2, &[0, 1, 2, 6]),
        c.att(A, slot, root(9), 2, &[3]),
        c.att(A, slot, ZERO32, 1, &[4]),
    ];
    let g = c.genesis;
    c.build(g, slot, cands, 64);
    assert_eq!(c.current(&c.head), A, "100 of 135 active passes the bar");
    // The index is at this head before the late block, so it takes that
    // block as it comes rather than reading its key back from the state.
    let mut ix = DaysIndex::new();
    settled(&mut ix, &c, &[key(0)]);
    let late = vec![c.att(A, slot + 1, root(1), 2, &[5])];
    let head = c.head;
    c.build(head, slot + 1, late, 64);
    let r = settled(&mut ix, &c, &[key(0)]);
    let d = r.days.iter().find(|d| d.day == A).unwrap();
    let t = d.tally.unwrap();
    assert_eq!((t.root, t.weight, t.passed), (root(1), 100, true));
    assert_eq!(
        d.signing,
        vec![
            Signer { account: acct(1), keys: 1, weight: 60, ..Signer::default() },
            Signer { account: acct(0), keys: 2, weight: 40, own: true, own_keys: vec![key(0)] },
        ]
    );
    assert_eq!(d.signing_weight, t.weight, "the tally's weight, no late key");
    assert_eq!((d.disagreeing, d.abstaining, d.withholding_weight), (10, 5, 5));
    assert_eq!(d.withholding, vec![HeldBack { account: acct(6), keys: 1, weight: 5 }]);
    // Two identities here: each signer names this computer's keys that are
    // its own.
    let two = settled(&mut ix, &c, &[key(0), key(2)]);
    let d = two.days.iter().find(|d| d.day == A).unwrap();
    let own: Vec<(B32, bool, Vec<B32>)> = d.signing.iter().map(|s| (s.account, s.own, s.own_keys.clone())).collect();
    assert_eq!(own, vec![(acct(1), true, vec![key(2)]), (acct(0), true, vec![key(0)])]);
}

/// At most SIGNING_MOST accounts, heaviest first then by account, the
/// weight of all of them in the total.
#[test]
fn the_signers_are_bounded() {
    let list: Vec<RosterEntry> = (0..300).map(|i| entry(i, i, 1 + u64::from(i % 17), true)).collect();
    let total: u64 = list.iter().map(|e| e.weight).sum();
    let mut c = Fake::new(list.clone(), 3);
    day_by_day(&mut c, 1);
    let mut ix = DaysIndex::new();
    let r = settled(&mut ix, &c, &[]);
    let d = r.days.iter().find(|d| d.day == A).unwrap();
    assert_eq!((d.signing.len(), d.signing_weight, d.tally.unwrap().weight), (SIGNING_MOST, total, total));
    assert!(d.signing.windows(2).all(|w| (w[0].weight, w[1].account) >= (w[1].weight, w[0].account)));
    assert_eq!(d.signing[0].weight, 17);
    // The 50 are the heaviest: no account left out weighs more than the
    // last one listed (an account a key here).
    let last = d.signing[SIGNING_MOST - 1].weight;
    let listed: BTreeSet<B32> = d.signing.iter().map(|s| s.account).collect();
    let out: Vec<u64> = list.iter().filter(|e| !listed.contains(&e.account)).map(|e| e.weight).collect();
    assert_eq!(out.len(), 300 - SIGNING_MOST);
    assert!(out.iter().all(|w| *w <= last), "left out above {last}");
}

/// A temporary folder of its own for a test.
fn test_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("days-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A day applied with a list of signers, as the index keeps it.
fn kept_day(day: u32, block: u8, list: Vec<Signer>) -> AppliedDay {
    let weight = list.iter().map(|s| s.weight).sum();
    AppliedDay {
        day_root: root(day as u8),
        block: [block; 32],
        at: AppliedRead { height: u64::from(day - A) + 1, slot: 2, time_ms: 3 },
        round: day,
        part: Some(ChainPart {
            round: day,
            tally: Some(TallyRead { root: root(day as u8), weight, needed: 1, passed: true, ..TallyRead::default() }),
            signing: list,
            signing_weight: weight,
            ..ChainPart::default()
        }),
        own_root: None,
        own_abstain: false,
    }
}

/// The applied days' file as 0.31.6 opens it (read/days.rs:437-439 at
/// release 0.31.6): VERSION 1 only, and a payload that decodes whole.
fn open_as_0316(dir: &Path) -> Option<BTreeMap<u32, AppliedDay>> {
    match crate::store::file::read_checked(&dir.join("tdh_days.bin"), b"6529tdhd") {
        Ok(Some((1, payload))) => decode(&payload),
        _ => None,
    }
}

/// The applied days' file keeps 0.31.6's layout byte for byte, whether or
/// not the days have signers: they go to a file of their own, which 0.31.6
/// never opens. 0.31.6's open reads the file the index writes, and the
/// index reads both back.
#[test]
fn the_applied_file_stays_as_0316_reads_it() {
    let s = Signer { account: acct(2), keys: 1, weight: 9, own: true, own_keys: vec![key(4), key(5)] };
    let mut a = kept_day(A, 9, vec![s]);
    a.at = AppliedRead { height: 45, slot: 46, time_ms: 47 };
    a.own_root = Some(root(3));
    if let Some(p) = a.part.as_mut() {
        p.tally = Some(TallyRead { root: root(A as u8), weight: 9, class1: 4, class2: 5, needed: 7, passed: true });
        p.disagreeing = 1;
        p.abstaining = 2;
        p.withholding = vec![HeldBack { account: acct(1), keys: 2, weight: 3 }];
        p.withholding_weight = 3;
        p.own = OwnOnChain { keys: 1, abstain: false, height: None };
    }
    // 0.31.6's layout, field by field (its encode).
    let mut want = Vec::new();
    let w32 = |o: &mut Vec<u8>, v: u32| o.extend_from_slice(&v.to_be_bytes());
    let w64 = |o: &mut Vec<u8>, v: u64| o.extend_from_slice(&v.to_be_bytes());
    w32(&mut want, 1);
    w32(&mut want, A);
    want.extend_from_slice(&root(A as u8));
    want.extend_from_slice(&[9; 32]);
    for v in [45, 46, 47] {
        w64(&mut want, v);
    }
    w32(&mut want, A);
    want.extend_from_slice(&[0, 1]);
    want.extend_from_slice(&root(3));
    want.push(1);
    w32(&mut want, A);
    want.push(1);
    want.extend_from_slice(&root(A as u8));
    for v in [9, 4, 5, 7] {
        w64(&mut want, v);
    }
    want.push(1);
    for v in [1, 2, 3] {
        w64(&mut want, v);
    }
    w32(&mut want, 1);
    want.extend_from_slice(&acct(1));
    w32(&mut want, 2);
    w64(&mut want, 3);
    w32(&mut want, 1);
    want.push(0);
    w64(&mut want, u64::MAX);
    let with = BTreeMap::from([(A, a)]);
    let mut bare = with.clone();
    if let Some(p) = bare.get_mut(&A).and_then(|a| a.part.as_mut()) {
        (p.signing, p.signing_weight) = (Vec::new(), 0);
    }
    assert_eq!(encode(&with), want, "0.31.6's bytes");
    assert_eq!(encode(&bare), want, "the signers change nothing in it");
    // Written by the index, opened as 0.31.6 opens it.
    let dir = test_dir("as-0316");
    let mut ix = DaysIndex::in_dir(&dir);
    ix.applied = with.clone();
    ix.unsaved = true;
    ix.save(0);
    assert_eq!(open_as_0316(&dir), Some(bare), "0.31.6 reads its days, no signers");
    assert!(dir.join(SIGNING_FILE).exists());
    assert_eq!(DaysIndex::in_dir(&dir).applied, with, "the index reads both back");
    let _ = std::fs::remove_dir_all(&dir);
}

/// A kept list goes back on its day only where the day, the block that
/// applied it, its round and its root all match: an entry of another
/// chain, of a block a reorg left, of another round or another root is no
/// list. A file that doesn't read gives no lists and stops nothing, and a
/// torn temporary file beside it goes.
#[test]
fn a_kept_list_goes_back_only_on_its_own_day() {
    let s = |i: u32, weight: u64| Signer { account: acct(i), keys: 1, weight, ..Signer::default() };
    let applied: BTreeMap<u32, AppliedDay> =
        (0..5).map(|i| (A + i, kept_day(A + i, 10 + i as u8, vec![s(i, 7), s(i + 1, 3)]))).collect();
    let dir = test_dir("kept-key");
    let mut ix = DaysIndex::in_dir(&dir);
    ix.applied = applied.clone();
    ix.unsaved = true;
    ix.save(0);
    let mut kept = kept_signing(&applied);
    assert_eq!(kept.len(), 5);
    kept[1].block = [0x55; 32];
    kept[2].round += 1;
    kept[3].root = root(0x66);
    kept[4].day = A + 9;
    let bytes = encode_signing(&kept);
    crate::store::file::write_checked(&dir.join(SIGNING_FILE), SIGNING_MAGIC, SIGNING_VERSION, &bytes).unwrap();
    let back = DaysIndex::in_dir(&dir).applied;
    let lists: Vec<usize> = back.values().map(|a| a.part.as_ref().unwrap().signing.len()).collect();
    assert_eq!(lists, vec![2, 0, 0, 0, 0], "only day A's key matches");
    assert_eq!(back[&A], applied[&A]);
    // Torn, or not the file: the days without lists, and the node goes on.
    for junk in [&bytes[..bytes.len() / 2], b"not the file".as_slice()] {
        std::fs::write(dir.join(SIGNING_FILE), junk).unwrap();
        std::fs::write(dir.join(format!("{SIGNING_FILE}.1.2.ab.tmp")), b"torn").unwrap();
        let back = DaysIndex::in_dir(&dir);
        assert!(!dir.join(format!("{SIGNING_FILE}.1.2.ab.tmp")).exists(), "the stray temporary file went");
        assert_eq!(back.applied.len(), 5, "the applied days' file still reads");
        assert!(back.applied.values().all(|a| a.part.as_ref().unwrap().signing.is_empty()));
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Each day's signers as a read lists them.
fn signers_of(r: &DaysRead) -> Vec<(u32, Vec<Signer>, u64)> {
    r.days.iter().map(|d| (d.day, d.signing.clone(), d.signing_weight)).collect()
}

/// A restart, each way: with the day's pair still on the chain, the list
/// comes from the pair read back from the state, the same as before; with
/// the pair gone, from the signers' file, which holds the days the applied
/// days' file holds, at most APPLIED_MOST. A late key read back from the
/// state can't be told from one that counted: it is listed, and the list's
/// weight goes above the tally's.
#[test]
fn the_signers_outlive_a_restart_from_the_state_or_the_file() {
    let dir = test_dir("signers-restart");
    // Five accounts of two keys; key 8 doesn't sign, key 9 is inactive.
    let list: Vec<RosterEntry> = (0..10).map(|i| entry(i, i / 2, 10, i != 9)).collect();
    let mut c = Fake::new(list, 12);
    let own = [key(1)];
    let mut ix = DaysIndex::in_dir(&dir);
    for d in A..A + 9 {
        let slot = u64::from(d) * SLOTS + 10;
        let cands = vec![c.att(d, slot, root(d as u8), 2, &[0, 1, 2, 3, 4, 5, 6, 7])];
        let head = c.head;
        c.build(head, slot, cands, 64);
        assert_eq!(c.current(&c.head), d, "day {d} applies in its round");
        ix.step(&c, &own, None, 0);
    }
    // Day A + 8's pair lives: its round goes on.
    let r = settled(&mut ix, &c, &own);
    assert!(ix.pairs.contains_key(&(A + 8, A + 8)) && ix.pairs.len() == 1);
    let a8 = r.days.iter().find(|d| d.day == A + 8).unwrap().clone();
    let s = |i: u32| Signer {
        account: acct(i),
        keys: 2,
        weight: 20,
        own: i == 0,
        own_keys: [key(1)].into_iter().filter(|_| i == 0).collect(),
    };
    assert_eq!((a8.signing, a8.signing_weight), (vec![s(0), s(1), s(2), s(3)], 80));
    drop(ix);
    let mut again = DaysIndex::in_dir(&dir);
    let back = settled(&mut again, &c, &own);
    assert_eq!(signers_of(&back), signers_of(&r), "the same, the live pair read back from the state");
    // Key 8 signs late, after the apply: not in the tally, not listed.
    let head = c.head;
    let slot = c.blocks[&head].slot + 1;
    let late = vec![c.att(A + 8, slot, root((A + 8) as u8), 2, &[8])];
    c.build(head, slot, late, 64);
    let fed = settled(&mut again, &c, &own);
    let a8 = fed.days.iter().find(|d| d.day == A + 8).unwrap();
    assert_eq!((a8.signing.len(), a8.signing_weight, a8.tally.unwrap().weight), (4, 80, 80));
    // Read back from the state, it can't be told from a counted key.
    let read_back = settled(&mut DaysIndex::new(), &c, &own);
    let a8 = read_back.days.iter().find(|d| d.day == A + 8).unwrap();
    assert_eq!((a8.signing.len(), a8.signing_weight, a8.tally.unwrap().weight), (5, 90, 80));
    // Restarted from the files with the pair alive and the late key in the
    // state: the kept list, whole for the tally's root, stays (and is what
    // the file keeps when the pair goes, below).
    drop(again);
    let mut again = DaysIndex::in_dir(&dir);
    let back = settled(&mut again, &c, &own);
    let a8 = back.days.iter().find(|d| d.day == A + 8).unwrap();
    assert_eq!((a8.signing.clone(), a8.signing_weight), (vec![s(0), s(1), s(2), s(3)], 80));
    // With other keys of this computer's, its marks as they are now.
    let back = settled(&mut again, &c, &[key(2)]);
    let a8 = back.days.iter().find(|d| d.day == A + 8).unwrap();
    let marks: Vec<(B32, Vec<B32>)> = a8.signing.iter().map(|x| (x.account, x.own_keys.clone())).collect();
    assert_eq!(marks, vec![(acct(0), vec![]), (acct(1), vec![key(2)]), (acct(2), vec![]), (acct(3), vec![])]);
    assert_eq!(a8.signing_weight, 80);
    settled(&mut again, &c, &own);
    // The next round: every pair gone, the lists kept.
    let head = c.head;
    c.build(head, u64::from(A + 9) * SLOTS + 5, Vec::new(), 64);
    let r = settled(&mut again, &c, &own);
    assert!(again.pairs.is_empty());
    let applied: Vec<&DayRead> = r.days.iter().filter(|d| d.applied.is_some()).collect();
    assert_eq!(applied.len(), APPLIED_MOST);
    assert!(applied.iter().all(|d| d.signing.len() == 4 && d.signing_weight == d.tally.unwrap().weight));
    drop(again);
    let payload = match crate::store::file::read_checked(&dir.join(SIGNING_FILE), SIGNING_MAGIC) {
        Ok(Some((SIGNING_VERSION, p))) => p,
        other => panic!("the signers' file: {other:?}"),
    };
    let kept = decode_signing(&payload).unwrap();
    assert_eq!(kept.iter().map(|k| k.day).collect::<Vec<_>>(), (A + 2..A + 9).collect::<Vec<_>>(), "the kept days");
    // A restart with the pairs gone: the lists from the file.
    let mut third = DaysIndex::in_dir(&dir);
    let back = settled(&mut third, &c, &own);
    assert_eq!(signers_of(&back), signers_of(&r), "the same, from the file");
    let _ = std::fs::remove_dir_all(&dir);
}

mod signed_days;
