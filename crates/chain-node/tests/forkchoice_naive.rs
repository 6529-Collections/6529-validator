//! Fork choice against a second, naive store (CHAIN-SPEC 8.8).
//!
//! `Naive` is 8.8 rule for rule, as the spec's Python reference writes it,
//! with the clauses the spec lane adds to 8.8 (bestJustified, the store's
//! unrealized pair and a new finalized each on finalized's chain) and its
//! ruling on evidence read in a dropped list: no caches, every weight a
//! walk from each latest vote's head, viability by recursion, every slot of
//! a tick stepped, its own reading of each item of evidence. Random traces
//! (forks, reorgs, late and early blocks, duplicates, equivocations over
//! two days' roster lists, accounts and dropped lists, held bundles of a
//! few days, their letting go and the days leaving the window, votes for missing blocks, ticks across epochs, a
//! release checkpoint with its release chain, finality that prunes, and
//! restarts, some to an earlier clock, some after a long downtime under
//! 2.7's age, or from a store that lost a block or a held bundle's bytes)
//! run on both, and after every step the head, the checkpoints, the
//! boost, the held blocks with their weights, the latest votes, the
//! equivocators, the outcome and the alerts must agree.

mod forkchoice_common;

use chain_node::sm::forkchoice::trace::TraceBundle;
use chain_node::sm::forkchoice::trace::{Evidence, TraceRoster};
use chain_node::sm::forkchoice::{
    ChainCheckpoint, Event, FixedClock, NewBlock, Options, Release, Roster, Values, Vote,
};
use forkchoice_common::{bundle_id, r, Case, Runner, TraceStep, B32};
use proptest::prelude::*;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

type Cp = (u64, B32);
const ZERO: B32 = [0; 32];

fn cp(c: ChainCheckpoint) -> Cp {
    (c.epoch, c.root)
}

fn hex(b: &B32) -> String {
    let mut s = String::from("0x");
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

fn cpj(c: Cp) -> Value {
    json!({"epoch": c.0, "root": hex(&c.1)})
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Src {
    Block(B32),
    Chain,
    Net(u64),
    Union(u64),
}

/// 8.8's store with nothing cached.
struct Naive {
    c: FixedClock,
    anchor: B32,
    time: u64,
    j: Cp,
    f: Cp,
    uj: Cp,
    uf: Cp,
    boost: B32,
    marks: Vec<(B32, Src)>,
    blocks: BTreeMap<B32, NewBlock>,
    archive: BTreeMap<B32, NewBlock>,
    latest: BTreeMap<B32, (u64, B32)>,
    rosters: Vec<TraceRoster>,
    release: Option<Release>,
    /// The clock as the machine last wrote it, at each event that moved
    /// its slot or changed a checkpoint or a mark: 8.8 leaves to the node
    /// when it writes, and 2.7's age at a restart reads what is on disk.
    disk: u64,
    /// The held bundles' bytes, by id.
    bundles: BTreeMap<B32, Vec<u8>>,
}

impl Naive {
    fn new(c: FixedClock, anchor: B32, start: u64, rosters: Vec<TraceRoster>, release: Option<Release>) -> Naive {
        let a = (0, anchor);
        let info = NewBlock { root: anchor, arrival_ms: c.genesis_ms, ..NewBlock::default() };
        Naive {
            c,
            anchor,
            time: start,
            j: a,
            f: a,
            uj: a,
            uf: a,
            boost: ZERO,
            marks: Vec::new(),
            blocks: BTreeMap::from([(anchor, info.clone())]),
            archive: BTreeMap::from([(anchor, info)]),
            latest: BTreeMap::new(),
            rosters,
            release,
            disk: start,
            bundles: BTreeMap::new(),
        }
    }

    fn norm(&self, c: Cp) -> Cp {
        if c == (0, ZERO) {
            (0, self.anchor)
        } else {
            c
        }
    }

    fn slot_at(&self, t: u64) -> u64 {
        (t - self.c.genesis_ms) / self.c.slot_ms
    }

    fn start(&self, s: u64) -> u64 {
        self.c.genesis_ms + s * self.c.slot_ms
    }

    fn epoch(&self, s: u64) -> u64 {
        s / self.c.slots_per_epoch
    }

    fn first(&self, e: u64) -> u64 {
        e * self.c.slots_per_epoch
    }

    fn cs(&self) -> u64 {
        self.slot_at(self.time)
    }

    fn ce(&self) -> u64 {
        self.epoch(self.cs())
    }

    fn anc_in(blocks: &BTreeMap<B32, NewBlock>, mut r: B32, slot: u64) -> B32 {
        loop {
            match blocks.get(&r) {
                Some(b) if b.slot > slot => r = b.parent,
                _ => return r,
            }
        }
    }

    fn anc(&self, r: B32, slot: u64) -> B32 {
        Naive::anc_in(&self.blocks, r, slot)
    }

    fn cpb(&self, r: B32, e: u64) -> B32 {
        self.anc(r, self.first(e))
    }

    fn descends(&self, a: B32, r: B32) -> bool {
        self.blocks.get(&a).is_some_and(|b| self.anc(r, b.slot) == a)
    }

    fn on_chain(&self, c: Cp, f: Cp) -> bool {
        self.blocks.contains_key(&c.1) && self.cpb(c.1, f.0) == f.1
    }

    fn roster(&self) -> &Roster {
        &self.rosters.iter().rev().find(|r| r.from_epoch <= self.j.0).unwrap().roster
    }

    /// Epoch e's roster list as key -> account, `None` once dropped.
    fn list(&self, e: u64) -> Option<BTreeMap<B32, B32>> {
        let r = self.rosters.iter().rfind(|r| r.from_epoch <= e)?;
        if r.dropped_from.is_some_and(|d| self.ce() >= d) {
            return None;
        }
        Some(r.roster.slices.keys().map(|k| (*k, r.account(k))).collect())
    }

    /// The keys an item of evidence marks now: the keys both votes signed,
    /// a signer being a key its vote's list carries, then in both lists the
    /// keys of each account a proven key has in either. Nothing when either
    /// list is gone.
    fn marks_of(&self, x: &Evidence, default: u64) -> BTreeSet<B32> {
        let (ea, eb) = x.epochs.unwrap_or((default, default));
        let (Some(la), Some(lb)) = (self.list(ea), self.list(eb)) else {
            return BTreeSet::new();
        };
        let proven: BTreeSet<B32> =
            x.a.iter().filter(|k| la.contains_key(*k) && lb.contains_key(*k) && x.b.contains(k)).copied().collect();
        let mut out = proven.clone();
        for k in &proven {
            for acct in [la[k], lb[k]] {
                for l in [&la, &lb] {
                    out.extend(l.iter().filter(|(_, a)| **a == acct).map(|(k2, _)| *k2));
                }
            }
        }
        out
    }

    fn mark_set(&self) -> BTreeSet<(B32, Src)> {
        self.marks.iter().copied().collect()
    }

    fn eq(&self) -> BTreeSet<B32> {
        self.marks.iter().map(|m| m.0).collect()
    }

    fn weight(&self, r: B32) -> u128 {
        let ros = self.roster();
        let s = self.blocks[&r].slot;
        let eq = self.eq();
        let mut w = 0u128;
        for (k, (_, h)) in &self.latest {
            if eq.contains(k) {
                continue;
            }
            if let Some(&slice) = ros.slices.get(k) {
                if self.anc(*h, s) == r {
                    w += u128::from(slice);
                }
            }
        }
        if self.boost != ZERO && self.blocks.contains_key(&self.boost) && self.anc(self.boost, s) == r {
            w += u128::from(ros.w / ros.slots_per_epoch) * u128::from(self.c.values.proposer_boost_pct) / 100;
        }
        w
    }

    fn leaf_ok(&self, r: B32) -> bool {
        let b = &self.blocks[&r];
        let ce = self.ce();
        let vs =
            if ce > self.epoch(b.slot) { self.norm(cp(b.unrealized_justified)) } else { self.norm(cp(b.justified)) };
        let je = self.j.0;
        let cj = je == 0 || vs.0 == je || vs.0 + 2 >= ce;
        let cf = self.f.0 == 0 || self.cpb(r, self.f.0) == self.f.1;
        cj && cf
    }

    fn children(&self, r: B32) -> Vec<B32> {
        self.blocks.iter().filter(|(_, b)| b.parent == r).map(|(c, _)| *c).collect()
    }

    fn viable(&self, r: B32) -> bool {
        let kids = self.children(r);
        if kids.is_empty() {
            self.leaf_ok(r)
        } else {
            kids.iter().any(|c| self.viable(*c))
        }
    }

    fn head(&self) -> B32 {
        let mut h = self.j.1;
        loop {
            let kids: Vec<B32> = self.children(h).into_iter().filter(|c| self.viable(*c)).collect();
            match kids.into_iter().max_by_key(|c| (self.weight(*c), *c)) {
                Some(c) => h = c,
                None => return h,
            }
        }
    }

    fn best_justified(&self, f: Cp) -> Cp {
        let mut best = f;
        let ce = self.ce();
        for (r, b) in &self.blocks {
            let e = self.epoch(b.slot);
            if !self.on_chain((e, *r), f) {
                continue;
            }
            let mut cands = vec![self.norm(cp(b.justified))];
            if e < ce {
                cands.push(self.norm(cp(b.unrealized_justified)));
            }
            for c in cands {
                if !self.on_chain(c, f) {
                    continue;
                }
                if c.0 > best.0 || (c.0 == best.0 && c.1 > best.1) {
                    best = c;
                }
            }
        }
        best
    }

    /// `releaseFinOk(c)`: while finalized's block is before the release
    /// block's slot, a new finalized whose block is before it is the
    /// release chain's checkpoint at its epoch; one at or after it has the
    /// release block as its ancestor there, through the held blocks.
    fn release_fin_ok(&self, c: Cp) -> bool {
        let fin_slot = self.blocks.get(&self.f.1).map_or(0, |b| b.slot);
        match self.release.as_ref().filter(|rel| fin_slot < rel.slot) {
            None => true,
            Some(rel) => match self.blocks.get(&c.1) {
                Some(b) if b.slot >= rel.slot => self.anc(c.1, rel.slot) == rel.root,
                Some(_) => c.1 == rel.checkpoint_at(self.anchor, self.first(c.0)),
                None => false,
            },
        }
    }

    fn update(&mut self, j: Cp, f: Cp) {
        let (j, f) = (self.norm(j), self.norm(f));
        let at_first = self.blocks.get(&f.1).is_some_and(|b| b.slot <= self.first(f.0));
        if f.0 > self.f.0 && self.on_chain(f, self.f) && at_first && self.release_fin_ok(f) {
            self.f = f;
        }
        let fin = self.f;
        if self.on_chain(self.j, fin) {
            if self.on_chain(j, fin) && j.0 > self.j.0 {
                self.j = j;
            }
        } else {
            let b = self.best_justified(fin);
            self.j = if self.on_chain(j, fin) && j.0 >= b.0 { j } else { b };
        }
    }

    fn tick(&mut self, t: u64) {
        if t <= self.time {
            return;
        }
        let end = self.slot_at(t);
        while self.cs() < end {
            let s = self.cs() + 1;
            self.time = self.start(s);
            self.boost = ZERO;
            if s.is_multiple_of(self.c.slots_per_epoch) {
                self.update(self.uj, self.uf);
            }
        }
        self.time = t;
    }

    fn new_anc(&self, b: &NewBlock, slot: u64) -> B32 {
        if b.slot <= slot {
            b.root
        } else {
            self.anc(b.parent, slot)
        }
    }

    fn check(&self, b: &NewBlock) -> Option<&'static str> {
        if self.blocks.contains_key(&b.root) {
            return Some("duplicate");
        }
        let Some(par) = self.blocks.get(&b.parent) else {
            return Some("unknown-parent");
        };
        if b.slot <= par.slot {
            return Some("slot-not-above-parent");
        }
        if b.slot > self.cs() {
            return Some("future-slot");
        }
        if self.new_anc(b, self.first(self.f.0)) != self.f.1 {
            return Some("off-finalized");
        }
        // Reason 6 only while finalized's block is before the release
        // block's slot.
        let fin_slot = self.blocks.get(&self.f.1).map_or(0, |b| b.slot);
        if let Some(rel) = self.release.as_ref().filter(|rel| fin_slot < rel.slot) {
            let on = if b.slot >= rel.slot {
                self.new_anc(b, rel.slot) == rel.root
            } else {
                rel.chain.contains_key(&b.root)
            };
            if !on {
                return Some("release");
            }
        }
        None
    }

    fn add(&mut self, b: &NewBlock, faults: &[Evidence]) -> Vec<(&'static str, Option<&'static str>)> {
        let s = b.slot;
        let arrival = b.arrival_ms.max(self.start(s));
        let mut info = b.clone();
        info.arrival_ms = arrival;
        self.blocks.insert(b.root, info.clone());
        self.archive.insert(b.root, info);
        if s == self.cs() && self.boost == ZERO && arrival - self.start(s) < self.c.values.window_ms() {
            self.boost = b.root;
        }
        self.update(cp(b.justified), cp(b.finalized));
        let (uj, uf) = (self.norm(cp(b.unrealized_justified)), self.norm(cp(b.unrealized_finalized)));
        if uj.0 > self.uj.0 && self.on_chain(uj, self.f) {
            self.uj = uj;
        }
        if uf.0 > self.uf.0 && self.on_chain(uf, self.f) {
            self.uf = uf;
        }
        if self.epoch(s) < self.ce() {
            self.update(uj, uf);
        }
        for x in faults {
            for k in self.marks_of(x, self.epoch(s)) {
                self.marks.push((k, Src::Block(b.root)));
            }
        }
        let out = b.votes.iter().map(|v| self.vote(v, true)).collect();
        if let Some(c) = self.release.as_ref().filter(|r| r.root == b.root).map(|r| (r.epoch, b.root)) {
            self.update(c, c);
        }
        out
    }

    fn vote(&mut self, v: &Vote, from_block: bool) -> (&'static str, Option<&'static str>) {
        let t = self.norm(cp(v.vote.target));
        let ce = self.ce();
        if !from_block && t.0 != ce && t.0 + 1 != ce {
            return ("refused", Some("epoch-window"));
        }
        if !self.blocks.contains_key(&t.1) || !self.blocks.contains_key(&v.vote.head) {
            return if from_block { ("skipped", None) } else { ("waits", Some("unknown-root")) };
        }
        if self.blocks[&v.vote.head].slot > v.vote.slot {
            return ("refused", Some("head-after-slot"));
        }
        if self.cpb(v.vote.head, t.0) != t.1 {
            return ("refused", Some("head-off-target"));
        }
        if v.vote.slot >= self.cs() {
            return if from_block { ("refused", Some("own-slot")) } else { ("waits", Some("own-slot")) };
        }
        let eq = self.eq();
        for k in &v.keys {
            if eq.contains(k) {
                continue;
            }
            if self.latest.get(k).is_none_or(|l| t.0 > l.0) {
                self.latest.insert(*k, (t.0, v.vote.head));
            }
        }
        ("applied", None)
    }

    fn end_event(&mut self, j0: Cp, f0: Cp) -> Vec<&'static str> {
        let mut alerts = Vec::new();
        if self.j != j0 && !self.descends(j0.1, self.j.1) {
            alerts.push("justified-branch");
        }
        if self.f != f0 {
            self.prune();
            self.recompute();
        }
        alerts
    }

    fn prune(&mut self) {
        self.prune_with(&BTreeSet::new());
    }

    /// The prune, removing the blocks of `drop` too: a restart's release
    /// drop.
    fn prune_with(&mut self, drop: &BTreeSet<B32>) {
        let f = self.f;
        let fslot = self.blocks[&f.1].slot;
        let keep: BTreeSet<B32> =
            self.blocks.keys().filter(|r| self.anc(**r, fslot) == f.1 && !drop.contains(*r)).copied().collect();
        let ce = self.ce();
        let mut marks = std::mem::take(&mut self.marks);
        for m in &mut marks {
            if let Src::Block(src) = m.1 {
                if !keep.contains(&src) {
                    m.1 = if self.anc(f.1, self.blocks[&src].slot) == src { Src::Chain } else { Src::Net(ce) };
                }
            }
        }
        marks.retain(|m| !matches!(m.1, Src::Net(made) if f.0 >= made + 4));
        self.marks = marks;
        self.blocks.retain(|r, _| keep.contains(r));
    }

    fn recompute(&mut self) {
        let f = self.f;
        for which in [true, false] {
            let c = if which { self.uj } else { self.uf };
            if self.on_chain(c, f) {
                continue;
            }
            let mut best: Option<Cp> = None;
            for b in self.blocks.values() {
                let x = self.norm(cp(if which { b.unrealized_justified } else { b.unrealized_finalized }));
                if self.on_chain(x, f) && best.is_none_or(|y| x > y) {
                    best = Some(x);
                }
            }
            let v = best.unwrap_or(f);
            if which {
                self.uj = v;
            } else {
                self.uf = v;
            }
        }
    }

    /// 2.7's age: refused only when down for the bound or more, against the
    /// clock on disk, on a start, the later of finalized's block and the
    /// release checkpoint's, that old against the clock it would start with.
    fn too_old(&self, t: u64) -> bool {
        let Some(bound) = self.c.values.restart_age_bound_ms else {
            return false;
        };
        // From the start of the slot of the clock on disk.
        let written = self.start(self.slot_at(self.disk));
        if t < written || t - written < bound {
            return false;
        }
        let fin = self.archive.get(&self.f.1).map(|b| b.slot);
        let start = fin.into_iter().chain(self.release.as_ref().map(|r| r.slot)).max();
        let now = t.max(self.time);
        start.is_none_or(|s| now >= self.start(s) + bound)
    }

    /// 8.8's release check at a restart: under a release whose block's
    /// slot is at or before finalized's block's, finalized's ancestor at
    /// that slot, walked through every block added less the lost ones
    /// (finalized's excepted), is the release block.
    fn off_release(&self, lost: &[B32]) -> bool {
        let Some(rel) = &self.release else {
            return false;
        };
        let disk: BTreeMap<B32, NewBlock> = self
            .archive
            .iter()
            .filter(|(r, _)| **r == self.f.1 || !lost.contains(r))
            .map(|(r, b)| (*r, b.clone()))
            .collect();
        match disk.get(&self.f.1) {
            Some(f) if rel.slot <= f.slot => Naive::anc_in(&disk, self.f.1, rel.slot) != rel.root,
            Some(_) => self.f.1 != rel.checkpoint_at(self.anchor, self.first(self.f.0)),
            None => false,
        }
    }

    /// A restart; its refusal when the age or the release refuses it, the
    /// store untouched. `corrupt` are held bundles whose stored bytes the
    /// damage changed.
    fn restart(&mut self, t: u64, lost: &[B32], corrupt: &[B32]) -> Option<&'static str> {
        if self.too_old(t) {
            return Some("too-old");
        }
        if self.off_release(lost) {
            return Some("off-release");
        }
        for id in corrupt {
            if let Some(b) = self.bundles.get_mut(id).and_then(|b| b.last_mut()) {
                *b ^= 1;
            }
        }
        // A damaged bundle's bytes go, to be fetched again; its keys stay
        // in their day's union.
        self.bundles.retain(|id, b| bundle_id(b) == *id);
        for r in lost {
            self.archive.remove(r);
            self.blocks.remove(r);
        }
        let mut chain = BTreeMap::new();
        let mut at = self.f.1;
        while let Some(b) = self.archive.get(&at) {
            chain.insert(at, b.clone());
            at = b.parent;
        }
        for (r, b) in &self.blocks {
            chain.insert(*r, b.clone());
        }
        self.time = self.time.max(t);
        self.boost = ZERO;
        self.latest.clear();
        self.blocks = chain.clone();
        // The marks as written, a gone block's turned into the network's.
        let ce = self.ce();
        for m in &mut self.marks {
            if matches!(m.1, Src::Block(src) if !chain.contains_key(&src)) {
                m.1 = Src::Net(ce);
            }
        }
        let mut order: Vec<&NewBlock> = chain.values().collect();
        order.sort_by_key(|b| (b.slot, b.root));
        for b in order {
            for v in &b.votes {
                self.vote(v, true);
            }
        }
        // Under a release whose block is after finalized's slot, the held
        // blocks at or after that slot whose ancestor there, walked through
        // the blocks on disk, isn't the release block go with the prune.
        let drop: BTreeSet<B32> = match self.release.as_ref() {
            Some(rel) if self.blocks.get(&self.f.1).is_some_and(|f| f.slot < rel.slot) => self
                .blocks
                .iter()
                .filter(|(r, b)| b.slot >= rel.slot && Naive::anc_in(&self.archive, **r, rel.slot) != rel.root)
                .map(|(r, _)| *r)
                .collect(),
            _ => BTreeSet::new(),
        };
        self.prune_with(&drop);
        // The persisted checkpoints, checked last: justified falls back to
        // bestJustified, and the unrealized pair as at the end of an event.
        if !self.on_chain(self.j, self.f) {
            self.j = self.best_justified(self.f);
        }
        self.recompute();
        None
    }

    /// Day `day` leaves the fault window: its union's marks go.
    fn union_out(&mut self, day: u64) {
        self.marks.retain(|m| m.1 != Src::Union(day));
    }

    /// One step, and what the store holds after it, as the traces write it.
    fn run(&mut self, s: &TraceStep) -> Value {
        let (j0, f0) = (self.j, self.f);
        let written = ((self.j, self.f, self.uj, self.uf), self.mark_set());
        let (outcome, reason, votes, alerts): (&str, Option<&str>, Vec<_>, Vec<&str>) = match s {
            TraceStep::Restart { time_ms, lost, release: None, corrupt } => {
                match self.restart(*time_ms, lost, corrupt) {
                    None => ("done", None, vec![], vec![]),
                    Some(why) => ("refused", Some(why), vec![], vec![]),
                }
            }
            TraceStep::Event(Event::Tick { time_ms }) => {
                self.tick(*time_ms);
                ("done", None, vec![], self.end_event(j0, f0))
            }
            TraceStep::Event(Event::Vote(v)) => {
                let (o, r) = self.vote(v, false);
                (o, r, vec![], vec![])
            }
            TraceStep::Evidence(x) => {
                let ce = self.ce();
                let keys = self.marks_of(x, ce);
                self.marks.extend(keys.iter().map(|k| (*k, Src::Net(ce))));
                ("done", None, vec![], vec![])
            }
            TraceStep::Bundle(b) => {
                let keys = self.marks_of(&b.evidence, self.ce());
                self.marks.extend(keys.iter().map(|k| (*k, Src::Union(b.day))));
                self.bundles.insert(b.id, b.bytes.clone());
                ("done", None, vec![], vec![])
            }
            TraceStep::LetGo(id) => {
                self.bundles.remove(id);
                ("done", None, vec![], vec![])
            }
            TraceStep::Event(Event::UnionOut { day }) => {
                self.union_out(*day);
                ("done", None, vec![], vec![])
            }
            TraceStep::Block(b, faults) => match self.check(b) {
                Some(why) => {
                    let bf = self.norm(cp(b.finalized));
                    let alerts = if why == "off-finalized" && bf.0 >= self.f.0 && bf != self.f {
                        vec!["another-chain-finalized"]
                    } else {
                        vec![]
                    };
                    ("refused", Some(why), vec![], alerts)
                }
                None => {
                    let votes = self.add(b, faults);
                    ("added", None, votes, self.end_event(j0, f0))
                }
            },
            TraceStep::Event(other) => panic!("not a trace event: {other:?}"),
            TraceStep::Restart { release: Some(_), .. } => panic!("the random traces keep their release"),
        };
        if ((self.j, self.f, self.uj, self.uf), self.mark_set()) != written
            || self.slot_at(self.time) != self.slot_at(self.disk)
        {
            self.disk = self.time;
        }
        let blocks: Vec<B32> = self.blocks.keys().copied().collect();
        json!({
            "outcome": outcome,
            "reason": reason,
            "votes": votes.iter().map(|(o, r)| json!({"outcome": o, "reason": r})).collect::<Vec<_>>(),
            "alerts": alerts,
            "head": hex(&self.head()),
            "justified": cpj(self.j),
            "finalized": cpj(self.f),
            "unrealizedJustified": cpj(self.uj),
            "unrealizedFinalized": cpj(self.uf),
            "boostRoot": hex(&self.boost),
            "blocks": blocks.iter().map(hex).collect::<Vec<_>>(),
            "weights": blocks.iter().map(|b| json!({"root": hex(b), "weight": self.weight(*b) as u64})).collect::<Vec<_>>(),
            "latest": self.latest.iter().map(|(k, (e, h))| json!({"key": hex(k), "epoch": e, "head": hex(h)})).collect::<Vec<_>>(),
            "equivocators": self.eq().iter().map(hex).collect::<Vec<_>>(),
        })
    }
}

// ---------------------------------------------------------------- traces

const KEYS: [u64; 6] = [101, 102, 103, 104, 105, 999];

fn clock(bps: u16, age_bound: Option<u64>) -> FixedClock {
    FixedClock {
        genesis_ms: 0,
        slot_ms: 30_000,
        slots_per_epoch: 2,
        values: Values {
            vote_deadline_ms: 17_000,
            proposer_boost_window_bps: bps,
            proposer_boost_pct: 40,
            restart_age_bound_ms: age_bound,
            backup_delay_ms: 0,
            block_send_ms: 0,
        },
    }
}

/// Three days' rosters. Keys 101 and 102 are account 201's on the first
/// day; on the second 102 and 104 are account 202's and 101 is account
/// 301's. The first day's list is dropped from epoch 5, the second's from
/// epoch 9. Key 999 is in no roster.
fn rosters() -> Vec<TraceRoster> {
    let ros = |from: u64, w: u64, s: &[(u64, u64)], accounts: &[(u64, u64)], dropped_from: Option<u64>| TraceRoster {
        from_epoch: from,
        roster: Roster { w, slots_per_epoch: 2, slices: s.iter().map(|(k, v)| (r(*k), *v)).collect() },
        accounts: accounts.iter().map(|(k, a)| (r(*k), r(*a))).collect(),
        dropped_from,
    };
    vec![
        ros(0, 150, &[(101, 10), (102, 20), (103, 30), (104, 40), (105, 50)], &[(101, 201), (102, 201)], Some(5)),
        ros(3, 300, &[(101, 100), (102, 20), (103, 30), (104, 150)], &[(102, 202), (104, 202), (101, 301)], Some(9)),
        ros(6, 5, &[(101, 1), (105, 4)], &[], None),
    ]
}

/// Turns a list of random choices into events, reading the naive store
/// for the blocks that exist, so that checkpoints and votes name real
/// chains most of the time.
struct Gen<'a> {
    choices: &'a [u32],
    at: usize,
    next_root: u64,
    /// The release chain's blocks, each root's parent and slot: they come
    /// in order, the checkpoint's block last at its slot.
    plan: BTreeMap<B32, (B32, u64)>,
    /// How many bundles' bytes it has handed out.
    bundles: u32,
    /// The earliest day still in the window: days leave in order, as the
    /// clock moves.
    first_day: u64,
}

impl Gen<'_> {
    fn pick(&mut self, n: u32) -> u32 {
        let c = self.choices.get(self.at).copied().unwrap_or(0);
        self.at += 1;
        if n == 0 {
            0
        } else {
            c % n
        }
    }

    fn any_root(&mut self, nv: &Naive) -> B32 {
        let roots: Vec<B32> = nv.archive.keys().copied().collect();
        if self.pick(12) == 0 {
            return r(9_999);
        }
        roots[self.pick(roots.len() as u32) as usize]
    }

    /// A checkpoint on `root`'s chain at an epoch at or below `top`, or the
    /// anchor stub, or now and then any block.
    fn checkpoint(&mut self, nv: &Naive, root: B32, top: u64) -> ChainCheckpoint {
        match self.pick(8) {
            0 => ChainCheckpoint::default(),
            1 => {
                let x = self.any_root(nv);
                ChainCheckpoint { epoch: u64::from(self.pick(top as u32 + 2)), root: x }
            }
            _ => {
                let e = u64::from(self.pick(top as u32 + 1));
                ChainCheckpoint { epoch: e, root: Naive::anc_in(&nv.archive, root, nv.first(e)) }
            }
        }
    }

    fn vote(&mut self, nv: &Naive, below_slot: u64) -> Vote {
        let head = self.any_root(nv);
        let hslot = nv.archive.get(&head).map_or(0, |b| b.slot);
        let slot = if self.pick(6) == 0 { hslot.saturating_sub(1) } else { hslot + u64::from(self.pick(4)) };
        let slot = slot.min(below_slot.max(1) - 1).max(if self.pick(5) == 0 { below_slot + 1 } else { 0 });
        let e = nv.epoch(slot);
        let target = if self.pick(7) == 0 {
            ChainCheckpoint { epoch: e, root: self.any_root(nv) }
        } else {
            ChainCheckpoint { epoch: e, root: Naive::anc_in(&nv.archive, head, nv.first(e)) }
        };
        let keys = (0..1 + self.pick(3)).map(|_| r(KEYS[self.pick(6) as usize])).collect();
        Vote { vote: chain_node::sm::forkchoice::ChainVote { slot, head, target, ..Default::default() }, keys }
    }

    fn keys(&mut self) -> Vec<B32> {
        (0..1 + self.pick(2)).map(|_| r(KEYS[self.pick(6) as usize])).collect()
    }

    /// An item of evidence, its votes now and then of earlier epochs than
    /// `e`, or with no epochs.
    fn evidence(&mut self, e: u64) -> Evidence {
        let a = self.keys();
        let b = if self.pick(3) == 0 { self.keys() } else { a.clone() };
        let epochs = match self.pick(3) {
            0 => None,
            _ => Some((e.saturating_sub(u64::from(self.pick(4))), e.saturating_sub(u64::from(self.pick(4))))),
        };
        Evidence { a, b, epochs }
    }

    fn event(&mut self, nv: &Naive) -> TraceStep {
        let cs = nv.cs();
        match self.pick(24) {
            0..=4 => {
                let jump = match self.pick(10) {
                    0 => 30_000 * u64::from(self.pick(24)),
                    1 => 0,
                    _ => u64::from(self.pick(40_000)),
                };
                TraceStep::Event(Event::Tick { time_ms: nv.time + jump })
            }
            5..=12 => {
                // The next release-chain block waits for its slot.
                if let Some(&(_, at)) = self.plan.get(&r(self.next_root + 1)).filter(|(_, at)| *at > cs) {
                    return TraceStep::Event(Event::Tick { time_ms: nv.start(at) + 500 });
                }
                let parent = self.any_root(nv);
                let pslot = nv.archive.get(&parent).map_or(0, |b| b.slot);
                let slot = match self.pick(10) {
                    0 => pslot,
                    1 => cs + 1,
                    _ => (pslot + 1 + u64::from(self.pick(3))).min(cs.max(pslot + 1)),
                };
                // A root used again is a held block's: a block root is the
                // hash of the block, so a pruned block never comes back
                // under another parent.
                let held: Vec<B32> = nv.blocks.keys().copied().collect();
                let root = if self.pick(15) == 0 {
                    held[self.pick(held.len() as u32) as usize]
                } else {
                    self.next_root += 1;
                    r(self.next_root)
                };
                let (parent, slot) = self.plan.get(&root).copied().unwrap_or((parent, slot));
                let e = nv.epoch(slot);
                let j = self.checkpoint(nv, parent, e);
                let f = self.checkpoint(nv, j.root, j.epoch);
                let uj = if self.pick(2) == 0 { j } else { self.checkpoint(nv, parent, e) };
                let uf = if self.pick(2) == 0 { f } else { self.checkpoint(nv, parent, uj.epoch) };
                let start = nv.start(slot);
                let arrival = match self.pick(6) {
                    0 => start.saturating_sub(u64::from(self.pick(3_000))),
                    1 => start + 16_999 + u64::from(self.pick(3)),
                    _ => start + u64::from(self.pick(30_000)),
                };
                let faults = (0..self.pick(4) / 3).map(|_| self.evidence(e)).collect();
                let votes = (0..self.pick(3)).map(|_| self.vote(nv, slot)).collect();
                let block = NewBlock {
                    root,
                    slot,
                    parent,
                    arrival_ms: arrival,
                    justified: j,
                    finalized: f,
                    unrealized_justified: uj,
                    unrealized_finalized: uf,
                    votes,
                    ..NewBlock::default()
                };
                TraceStep::Block(Box::new(block), faults)
            }
            13..=16 => TraceStep::Event(Event::Vote(self.vote(nv, cs + 1))),
            17 | 18 => TraceStep::Evidence(self.evidence(nv.ce())),
            // A bundle, its bytes a new one's or now and then a held one's.
            19 | 20 => {
                self.bundles += 1;
                let n = if self.pick(4) == 0 { self.pick(self.bundles) } else { self.bundles };
                let bytes = format!("6529 bundle {n}").into_bytes();
                let day = self.first_day + u64::from(self.pick(3));
                TraceStep::Bundle(TraceBundle { id: bundle_id(&bytes), bytes, evidence: self.evidence(nv.ce()), day })
            }
            // Letting a held bundle go, or now and then one not held.
            21 => {
                let held: Vec<B32> = nv.bundles.keys().copied().collect();
                let id = if held.is_empty() || self.pick(5) == 0 {
                    bundle_id(format!("6529 bundle {}", self.pick(self.bundles + 1)).as_bytes())
                } else {
                    held[self.pick(held.len() as u32) as usize]
                };
                TraceStep::LetGo(id)
            }
            // The earliest day in the window leaves it.
            22 => {
                self.first_day += 1;
                TraceStep::Event(Event::UnionOut { day: self.first_day - 1 })
            }
            // A restart, now and then to a time before the store's clock,
            // after a long downtime, or just past ten slots down from the
            // clock on disk, and now and then from a damaged store that
            // lost a held block other than finalized's.
            _ => {
                let t = nv.time + u64::from(self.pick(20_000));
                let t = match self.pick(5) {
                    0 => t + 30_000 * u64::from(self.pick(24)),
                    1 => t.saturating_sub(45_000),
                    2 => nv.disk + 300_000 + u64::from(self.pick(60_000)),
                    _ => t,
                };
                let held: Vec<B32> = nv.blocks.keys().copied().filter(|b| *b != nv.f.1).collect();
                let lost = if self.pick(3) == 0 && !held.is_empty() {
                    vec![held[self.pick(held.len() as u32) as usize]]
                } else {
                    vec![]
                };
                let bundles: Vec<B32> = nv.bundles.keys().copied().collect();
                let corrupt = if self.pick(3) == 0 && !bundles.is_empty() {
                    vec![bundles[self.pick(bundles.len() as u32) as usize]]
                } else {
                    vec![]
                };
                TraceStep::Restart { time_ms: t, lost, release: None, corrupt }
            }
        }
    }
}

/// A random trace's clock, age bound and release checkpoint, from its first
/// choice, with the release chain's plan. One trace in two has 2.7's age
/// bound, ten slots. One trace in four has a release checkpoint: the first
/// roots the generator hands out make its chain from the anchor, a block a
/// slot, the checkpoint's block last at its slot.
fn world(choices: &[u32]) -> (FixedClock, Option<Release>, BTreeMap<B32, (B32, u64)>) {
    let first = u64::from(choices.first().copied().unwrap_or(0));
    let bps = if first % 3 == 0 { 3_333 } else { 10_000 };
    let bound = (first / 7 % 2 == 0).then_some(300_000);
    let mut plan = BTreeMap::new();
    let release = (first % 4 == 1).then(|| {
        let slot = first / 4 % 10 + 1;
        let n = 1 + first / 48 % slot;
        let mut parent = r(1);
        for i in 0..n {
            let root = r(2 + i);
            plan.insert(root, (parent, slot + 1 - n + i));
            parent = root;
        }
        Release {
            epoch: slot / 2 + first / 24 % 2,
            root: parent,
            slot,
            chain: plan.iter().map(|(r, (_, s))| (*r, *s)).collect(),
        }
    });
    (clock(bps, bound), release, plan)
}

/// Runs one random trace on both stores; returns the first step where they
/// differ.
fn differ(choices: &[u32], steps: usize) -> Option<String> {
    let (c, release, plan) = world(choices);
    let case = Case {
        id: "random".into(),
        about: String::new(),
        clock: c.into(),
        anchor: r(1),
        start_ms: 0,
        rosters: rosters(),
        release: release.clone(),
        options: Options::default(),
        marks_stored: false,
        bundles_stored: false,
        steps: vec![],
    };
    let mut run = Runner::new(&case, Options::default());
    let mut nv = Naive::new(c, r(1), 0, rosters(), release);
    let mut g = Gen { choices, at: 1, next_root: 1, plan, bundles: 0, first_day: 0 };
    let mut done = Vec::new();
    for i in 0..steps {
        let s = g.event(&nv);
        let want = nv.run(&s);
        let got = run.run(&s);
        done.push(format!("{s:?}"));
        if want != got {
            let fields: Vec<String> = want
                .as_object()
                .unwrap()
                .keys()
                .filter(|k| want[k.as_str()] != got[k.as_str()])
                .map(|k| format!("{k}: naive {} machine {}", want[k.as_str()], got[k.as_str()]))
                .collect();
            return Some(format!("step {i} of\n{}\n{}", done.join("\n"), fields.join("\n")));
        }
    }
    None
}

proptest! {
    // FORKCHOICE_CASES sets the number of traces for a longer run.
    #![proptest_config(ProptestConfig {
        cases: std::env::var("FORKCHOICE_CASES").ok().and_then(|v| v.parse().ok()).unwrap_or(256),
        ..ProptestConfig::default()
    })]

    #[test]
    fn the_machine_and_the_naive_store_agree(choices in proptest::collection::vec(any::<u32>(), 1_500)) {
        if let Some(why) = differ(&choices, 120) {
            prop_assert!(false, "{}", why);
        }
    }
}

#[test]
fn the_random_traces_reach_every_outcome() {
    // The generator is only useful if its traces reach the rules: count the
    // outcomes and alerts over a fixed set of seeds.
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    let mut x: u64 = 0x6529;
    for _ in 0..200 {
        let choices: Vec<u32> = (0..1_500)
            .map(|_| {
                x = x.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
                (x >> 33) as u32
            })
            .collect();
        let (c, release, plan) = world(&choices);
        let mut nv = Naive::new(c, r(1), 0, rosters(), release.clone());
        let mut g = Gen { choices: &choices, at: 1, next_root: 1, plan, bundles: 0, first_day: 0 };
        for _ in 0..120 {
            let s = g.event(&nv);
            let (f0, j0, t0) = (nv.f, nv.j, nv.time);
            if matches!(s, TraceStep::Restart { time_ms, .. } if time_ms < t0) {
                *seen.entry("restart to an earlier clock".into()).or_default() += 1;
            }
            let written = nv.start(nv.slot_at(nv.disk));
            let down = match &s {
                TraceStep::Restart { time_ms, .. } => {
                    c.values.restart_age_bound_ms.is_some_and(|b| *time_ms >= written + b)
                }
                _ => false,
            };
            let damaged = match &s {
                TraceStep::Restart { corrupt, .. } => !corrupt.is_empty() && !nv.marks.is_empty(),
                _ => false,
            };
            let let_go = matches!(&s, TraceStep::LetGo(id) if nv.bundles.contains_key(id))
                && nv.marks.iter().any(|m| matches!(m.1, Src::Union(_)));
            let union_out = match &s {
                TraceStep::Event(Event::UnionOut { day }) => nv.marks.iter().any(|m| m.1 == Src::Union(*day)),
                _ => false,
            };
            let bundles0 = nv.bundles.len();
            let eq0 = nv.eq();
            let items: Vec<(Evidence, u64)> = match &s {
                TraceStep::Evidence(x) => vec![(x.clone(), nv.ce())],
                TraceStep::Bundle(b) => vec![(b.evidence.clone(), nv.ce())],
                TraceStep::Block(b, faults) if nv.check(b).is_none() => {
                    faults.iter().map(|x| (x.clone(), nv.epoch(b.slot))).collect()
                }
                _ => vec![],
            };
            for (x, e) in &items {
                let named: BTreeSet<B32> = x.a.iter().filter(|k| x.b.contains(k)).copied().collect();
                let marked = nv.marks_of(x, *e);
                if marked.iter().any(|k| !named.contains(k)) {
                    *seen.entry("a mark through an account".into()).or_default() += 1;
                }
                if marked.is_empty() && named.iter().any(|k| *k != r(999)) {
                    *seen.entry("named keys that mark nothing".into()).or_default() += 1;
                }
            }
            let lost_justified = matches!(&s, TraceStep::Restart { lost, .. } if lost.contains(&nv.j.1));
            let v = nv.run(&s);
            if damaged && v["outcome"] == "done" && nv.bundles.len() < bundles0 && nv.eq() == eq0 {
                *seen.entry("a damaged bundle's bytes dropped, its keys kept".into()).or_default() += 1;
            }
            if let_go && nv.eq() == eq0 {
                *seen.entry("a bundle let go, its keys kept".into()).or_default() += 1;
            }
            if union_out && nv.eq().len() < eq0.len() {
                *seen.entry("a key unmarked when its day left the window".into()).or_default() += 1;
            }
            if down && v["outcome"] == "done" {
                *seen.entry("down for the bound, started".into()).or_default() += 1;
            }
            if lost_justified && nv.j != j0 {
                *seen.entry("restart without justified's block".into()).or_default() += 1;
            }
            if release.as_ref().is_some_and(|rel| nv.f == (rel.epoch, rel.root) && f0 != nv.f) {
                *seen.entry("release checkpoint taken".into()).or_default() += 1;
            }
            *seen.entry(format!("{} {}", v["outcome"], v["reason"])).or_default() += 1;
            for a in v["alerts"].as_array().unwrap() {
                *seen.entry(format!("alert {a}")).or_default() += 1;
            }
            if nv.f != f0 {
                *seen.entry("finalized moved".into()).or_default() += 1;
            }
            if nv.j.0 < j0.0 {
                *seen.entry("justified moved back".into()).or_default() += 1;
            }
            for vo in v["votes"].as_array().unwrap() {
                *seen.entry(format!("block vote {}", vo["outcome"])).or_default() += 1;
            }
        }
    }
    let want = [
        "\"added\" null",
        "\"refused\" \"duplicate\"",
        "\"refused\" \"unknown-parent\"",
        "\"refused\" \"slot-not-above-parent\"",
        "\"refused\" \"future-slot\"",
        "\"refused\" \"off-finalized\"",
        "\"refused\" \"release\"",
        "release checkpoint taken",
        "restart to an earlier clock",
        "restart without justified's block",
        "\"refused\" \"too-old\"",
        "down for the bound, started",
        "a mark through an account",
        "named keys that mark nothing",
        "a bundle let go, its keys kept",
        "a damaged bundle's bytes dropped, its keys kept",
        "a key unmarked when its day left the window",
        "\"applied\" null",
        "\"waits\" \"unknown-root\"",
        "\"waits\" \"own-slot\"",
        "\"refused\" \"epoch-window\"",
        "\"refused\" \"head-after-slot\"",
        "\"refused\" \"head-off-target\"",
        "alert \"justified-branch\"",
        "alert \"another-chain-finalized\"",
        "finalized moved",
        "justified moved back",
        "block vote \"applied\"",
        "block vote \"skipped\"",
    ];
    let missing: Vec<&&str> = want.iter().filter(|w| !seen.contains_key(**w)).collect();
    assert!(missing.is_empty(), "never reached: {missing:?}\nseen: {seen:?}");
}
