//! The mempool machine against a small naive model of CHAIN-SPEC 6.5 and
//! the validator's bounds, over random event sequences: the same effects
//! (forwards, refusals, drops, re-judgings, selections) and the same held
//! state after every event.
//!
//! The model keeps one flat list and works everything out from it again
//! at each event. It finds the versions of a nonce by filtering the list,
//! tries eviction on a copy, and selects by scanning every namespace for
//! its next candidate. It shares only chain-tx's `beats` and `rank` with the
//! machine.

mod mempool_util;

use std::cmp::Reverse;
use std::collections::BTreeMap;

use chain_node::sm::mempool::{
    Budget, Cfg, Dropped, Effect, Event, Head, Illegal, Mempool, Namespace, Rules, Source, Tx,
};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::B32;
use chain_tx::mempool::Version;
use mempool_util::*;
use proptest::prelude::*;

#[derive(Clone, Debug, PartialEq, Eq)]
struct MHeld {
    tx: Tx,
    own: bool,
    since: Option<u64>,
    wait: u32,
}

/// 6.3's `worst`, None past u128.
fn worst(t: &Tx, b1: u128, b2: u128) -> Option<u128> {
    let bytes = u128::from(t.bytes).checked_mul(b1)?;
    let work = u128::from(t.max_work).checked_mul(b2)?;
    bytes.checked_add(work)
}

impl MHeld {
    fn version(&self) -> Version {
        Version { tx_id: self.tx.tx_id, max_fee: self.tx.max_fee, tip_per_ru: self.tx.tip_per_ru }
    }

    fn tip(&self, b1: u128, b2: u128) -> u128 {
        match worst(&self.tx, b1, b2) {
            Some(w) if self.tx.max_fee >= w && self.tx.max_work > 0 => {
                self.tx.tip_per_ru.min((self.tx.max_fee - w) / u128::from(self.tx.max_work))
            }
            _ => 0,
        }
    }

    /// Selection takes the greatest first.
    fn rank(&self, b1: u128, b2: u128) -> (u128, Reverse<u64>, Reverse<B32>) {
        let clock = self.since.map_or(u64::MAX, |s| s.saturating_add(u64::from(self.wait)));
        (self.tip(b1, b2), Reverse(clock), Reverse(self.tx.tx_id))
    }
}

#[derive(Clone, Debug)]
struct Model {
    cfg: Cfg,
    rules: Rules,
    b1: u128,
    b2: u128,
    held: Vec<MHeld>,
    nexts: BTreeMap<Namespace, u64>,
    accepted: BTreeMap<(Namespace, u64), usize>,
}

impl Model {
    fn new(cfg: Cfg, rules: Rules, b1: u128, b2: u128) -> Model {
        Model { cfg, rules, b1, b2, held: vec![], nexts: BTreeMap::new(), accepted: BTreeMap::new() }
    }

    fn at(&self, ns: Namespace, nonce: u64) -> Vec<Version> {
        let mut v: Vec<Version> =
            self.held.iter().filter(|h| h.tx.ns == ns && h.tx.nonce == nonce).map(MHeld::version).collect();
        v.sort_by(Version::rank);
        v
    }

    fn over(&self) -> bool {
        self.held.len() > self.cfg.max_txs
            || self.held.iter().map(|h| u64::from(h.tx.bytes)).sum::<u64>() > self.cfg.max_bytes
    }

    /// Takes one transaction out, and its nonce's count and its namespace
    /// when it was their last.
    fn take_out(&mut self, id: &B32) {
        let i = self.held.iter().position(|h| h.tx.tx_id == *id).unwrap();
        let h = self.held.remove(i);
        if !self.held.iter().any(|x| x.tx.ns == h.tx.ns && x.tx.nonce == h.tx.nonce) {
            self.accepted.remove(&(h.tx.ns, h.tx.nonce));
        }
        if !self.held.iter().any(|x| x.tx.ns == h.tx.ns) {
            self.nexts.remove(&h.tx.ns);
        }
    }

    /// The namespace eviction takes next, with its highest nonce, by
    /// scanning them all. Those holding a contested nonce, or whose nonces
    /// do not run unbroken from next, go first; then the rest by the top
    /// nonce's best version. A top nonce with own
    /// versions may go only while that leaves the own exemption whole.
    fn victim(&self) -> Option<(Namespace, u64)> {
        let own = self.held.iter().filter(|h| h.own).count();
        let mut best = None;
        for ns in self.nexts.keys() {
            let mine: Vec<&MHeld> = self.held.iter().filter(|h| h.tx.ns == *ns).collect();
            let top = mine.iter().map(|h| h.tx.nonce).max().unwrap();
            let at_top: Vec<&&MHeld> = mine.iter().filter(|h| h.tx.nonce == top).collect();
            let k = at_top.iter().filter(|h| h.own).count();
            if k > 0 && own < self.cfg.own_exempt + k {
                continue;
            }
            let nonces: std::collections::BTreeSet<u64> = mine.iter().map(|h| h.tx.nonce).collect();
            let next = self.nexts[ns];
            let unbroken = nonces.iter().enumerate().all(|(i, n)| u128::from(*n) == u128::from(next) + i as u128);
            let open = unbroken && mine.iter().all(|h| mine.iter().filter(|x| x.tx.nonce == h.tx.nonce).count() < 2);
            let rank = at_top.iter().map(|h| h.rank(self.b1, self.b2)).max().unwrap();
            let key = (open, rank, *ns);
            if best.as_ref().is_none_or(|(b, _)| key < *b) {
                best = Some((key, top));
            }
        }
        best.map(|((_, _, ns), top)| (ns, top))
    }

    fn offer(&mut self, tx: Tx, next: u64, verdict: Result<(), Reject>, from: Source, now: u64) -> Vec<Effect> {
        if let Some(h) = self.held.iter_mut().find(|h| h.tx.tx_id == tx.tx_id) {
            if from != Source::Inbound && h.since.is_none() {
                h.since = Some(now);
            }
            h.own |= from == Source::Own;
            return vec![];
        }
        let refuse = |reject| vec![Effect::Refuse { tx_id: tx.tx_id, reject }];
        if let Some(n) = self.nexts.get(&tx.ns).filter(|n| **n != next) {
            return vec![Effect::Illegal(Illegal::NextDiffers { ns: tx.ns, held: *n, given: next })];
        }
        if tx.nonce < next {
            return refuse(Reject::header(codes::NONCE, 7));
        }
        if u128::from(tx.nonce) >= u128::from(next) + u128::from(self.rules.nonce_window) {
            return refuse(Reject::header(codes::NONCE_WINDOW, 7));
        }
        if let Err(r) = verdict {
            return refuse(r);
        }
        let underpriced = Reject::new(codes::REPLACEMENT_UNDERPRICED);
        let versions = self.at(tx.ns, tx.nonce);
        let new = Version { tx_id: tx.tx_id, max_fee: tx.max_fee, tip_per_ru: tx.tip_per_ru };
        if versions.iter().any(|v| v.beats(&new, self.b2)) {
            return refuse(underpriced);
        }
        let mut kept: Vec<Version> = versions.iter().filter(|v| !new.beats(v, self.b2)).copied().collect();
        kept.push(new);
        kept.sort_by(Version::rank);
        kept.truncate(4);
        if !kept.contains(&new) || self.accepted.get(&(tx.ns, tx.nonce)).copied().unwrap_or(0) >= 8 {
            return refuse(underpriced);
        }
        let replaced: Vec<B32> = versions.iter().filter(|v| !kept.contains(v)).map(|v| v.tx_id).collect();
        // Try it on a copy.
        let mut copy = self.clone();
        copy.held.retain(|h| !replaced.contains(&h.tx.tx_id));
        copy.held.push(MHeld {
            tx,
            own: from == Source::Own,
            since: (from != Source::Inbound).then_some(now),
            wait: wait_by_halves(&self.cfg.secret, &tx.tx_id, self.rules.hold_random_wait_ms),
        });
        *copy.accepted.entry((tx.ns, tx.nonce)).or_insert(0) += 1;
        copy.nexts.entry(tx.ns).or_insert(next);
        let mut evicted = vec![];
        while copy.over() {
            match copy.victim() {
                Some((ns, top)) if !(ns == tx.ns && top == tx.nonce) => {
                    for v in copy.at(ns, top) {
                        copy.take_out(&v.tx_id);
                        evicted.push(v.tx_id);
                    }
                }
                _ => return refuse(Reject::new(codes::PENDING_CAP)),
            }
        }
        let top_before = versions.first().map(|v| v.tx_id);
        *self = copy;
        let mut fx = vec![Effect::Forward(tx.tx_id)];
        fx.extend(replaced.into_iter().map(|tx_id| Effect::Drop { tx_id, why: Dropped::Replaced }));
        fx.extend(evicted.into_iter().map(|tx_id| Effect::Drop { tx_id, why: Dropped::Evicted }));
        let top_after = self.at(tx.ns, tx.nonce).first().map(|v| v.tx_id);
        if top_after != top_before && self.held.iter().any(|h| h.tx.ns == tx.ns && h.tx.nonce > tx.nonce) {
            fx.push(Effect::Rejudge { ns: tx.ns, above: tx.nonce });
        }
        fx
    }

    fn head(&mut self, h: &Head) -> Vec<Effect> {
        self.b1 = h.b1;
        self.b2 = h.b2;
        self.rules = h.rules;
        let given: BTreeMap<Namespace, u64> = h.nexts.iter().copied().collect();
        let mut fx = vec![];
        for (ns, next) in self.nexts.iter_mut() {
            match given.get(ns) {
                Some(n) => *next = *n,
                None => fx.push(Effect::Illegal(Illegal::NextMissing { ns: *ns })),
            }
        }
        let bad: BTreeMap<B32, Reject> = h.inadmissible.iter().copied().collect();
        let window = u128::from(self.rules.nonce_window);
        self.leave(fx, |x, next| {
            if next > x.tx.nonce {
                Some(Dropped::NextPassed)
            } else if h.slot_ms >= x.tx.expires_at {
                Some(Dropped::Expired)
            } else if let Some(r) = bad.get(&x.tx.tx_id) {
                Some(Dropped::Inadmissible(*r))
            } else {
                (u128::from(x.tx.nonce) >= u128::from(next) + window).then_some(Dropped::OutsideWindow)
            }
        })
    }

    fn leave(&mut self, mut fx: Vec<Effect>, why: impl Fn(&MHeld, u64) -> Option<Dropped>) -> Vec<Effect> {
        let mut by_id = self.held.clone();
        by_id.sort_by_key(|h| h.tx.tx_id);
        let gone: Vec<(B32, Dropped)> =
            by_id.iter().filter_map(|x| why(x, self.nexts[&x.tx.ns]).map(|w| (x.tx.tx_id, w))).collect();
        for (tx_id, why) in gone {
            self.take_out(&tx_id);
            fx.push(Effect::Drop { tx_id, why });
        }
        fx
    }

    fn select(&self, now: u64, slot: u64, budget: Budget) -> Vec<B32> {
        let mut cursor = self.nexts.clone();
        let (mut items, mut bytes, mut ru) = (0u128, 0u128, 0u128);
        let mut out = vec![];
        loop {
            let mut best: Option<&MHeld> = None;
            for (ns, c) in &cursor {
                let at: Vec<&MHeld> = self.held.iter().filter(|h| h.tx.ns == *ns && h.tx.nonce == *c).collect();
                let [h] = at.as_slice() else { continue };
                let Some(s) = h.since else { continue };
                let eligible = s.saturating_add(u64::from(h.wait)).saturating_add(u64::from(self.rules.hold_ms));
                let covered = worst(&h.tx, self.b1, self.b2).is_some_and(|w| h.tx.max_fee >= w);
                if eligible <= now
                    && slot < h.tx.expires_at
                    && covered
                    && best.is_none_or(|b| h.rank(self.b1, self.b2) > b.rank(self.b1, self.b2))
                {
                    best = Some(h);
                }
            }
            let Some(b) = best else { break };
            let fits = items < u128::from(budget.items)
                && bytes + u128::from(b.tx.bytes) <= u128::from(budget.bytes)
                && ru + u128::from(b.tx.max_work) <= u128::from(budget.ru);
            if fits {
                items += 1;
                bytes += u128::from(b.tx.bytes);
                ru += u128::from(b.tx.max_work);
                out.push(b.tx.tx_id);
                match b.tx.nonce.checked_add(1) {
                    Some(n) => cursor.insert(b.tx.ns, n),
                    None => cursor.remove(&b.tx.ns),
                };
            } else {
                cursor.remove(&b.tx.ns);
            }
        }
        out
    }

    fn apply(&mut self, e: &Event) -> Vec<Effect> {
        match e {
            Event::Tx { tx, next, verdict, from, now_ms } => self.offer(*tx, *next, *verdict, *from, *now_ms),
            Event::Head(h) => self.head(h),
            Event::Inadmissible(list) => {
                let bad: BTreeMap<B32, Reject> = list.iter().copied().collect();
                let firsts: Vec<(Namespace, u64, Option<B32>)> = self
                    .held
                    .iter()
                    .filter(|h| bad.contains_key(&h.tx.tx_id))
                    .map(|h| (h.tx.ns, h.tx.nonce, self.at(h.tx.ns, h.tx.nonce).first().map(|v| v.tx_id)))
                    .collect();
                let mut fx = self.leave(vec![], |x, _| bad.get(&x.tx.tx_id).map(|r| Dropped::Inadmissible(*r)));
                // Per namespace, the lowest nonce whose first version changed,
                // when it holds a nonce above.
                let mut lowest: BTreeMap<Namespace, u64> = BTreeMap::new();
                for (ns, n, was) in firsts {
                    if self.at(ns, n).first().map(|v| v.tx_id) != was {
                        let e = lowest.entry(ns).or_insert(n);
                        *e = (*e).min(n);
                    }
                }
                for (ns, n) in lowest {
                    if self.held.iter().any(|h| h.tx.ns == ns && h.tx.nonce > n) {
                        fx.push(Effect::Rejudge { ns, above: n });
                    }
                }
                fx
            }
            Event::Tick { slot_ms } => {
                self.leave(vec![], |x, _| (*slot_ms >= x.tx.expires_at).then_some(Dropped::Expired))
            }
            Event::Block { now_ms, slot_ms, budget } => vec![Effect::Block(self.select(*now_ms, *slot_ms, *budget))],
        }
    }
}

/// The machine's state and the model's agree.
fn same(m: &Mempool, model: &Model) -> Result<(), String> {
    m.check()?;
    let mut mine: Vec<MHeld> =
        m.held().map(|h| MHeld { tx: h.tx, own: h.own, since: h.since_ms, wait: h.wait_ms }).collect();
    let mut theirs = model.held.clone();
    theirs.sort_by_key(|h| h.tx.tx_id);
    mine.sort_by_key(|h| h.tx.tx_id);
    if mine != theirs {
        return Err(format!("held: machine {mine:?}, model {theirs:?}"));
    }
    let nexts: BTreeMap<Namespace, u64> = m.namespaces().map(|n| (*n, m.next(n).unwrap())).collect();
    if nexts != model.nexts {
        return Err("nexts".into());
    }
    for h in &model.held {
        let nv = m.versions(&h.tx.ns, h.tx.nonce).unwrap();
        if nv.held != model.at(h.tx.ns, h.tx.nonce) || nv.accepted != model.accepted[&(h.tx.ns, h.tx.nonce)] {
            return Err(format!("versions of {:?} {}", h.tx.ns, h.tx.nonce));
        }
    }
    if (m.b1(), m.b2(), m.rules(), m.own())
        != (model.b1, model.b2, model.rules, theirs.iter().filter(|h| h.own).count())
    {
        return Err("fees, rules or the own count".into());
    }
    Ok(())
}

const FEES: [u128; 8] = [0, 110, 1_000_000, 1_100_000, 10_000_000, 1_000_000_000, 1 << 100, u128::MAX];
const TIPS: [u128; 6] = [0, 1, 2, 10, 11, 100];
const B1S: [u128; 3] = [0, 1, 1_000];
const B2S: [u128; 3] = [0, 10, 20];
const SIZES: [u32; 4] = [100, 300, 1_000, 2_500];
const WORKS: [u64; 3] = [1, 1_000, 100_000];
const LIVES: [u64; 3] = [1_000, 60_000, 10_000_000];
const WINDOWS: [u16; 3] = [2, 4, 16];
const HOLDS: [u32; 3] = [0, 1_000, 20_000];
const WAITS: [u32; 3] = [0, 500, 20_000];

#[derive(Clone, Debug)]
enum Op {
    Tx {
        ns: usize,
        nonce: u64,
        fee: usize,
        tip: usize,
        size: usize,
        work: usize,
        life: usize,
        salt: u64,
        /// A next other than the namespace's: an illegal move when held.
        next: Option<u64>,
        bad: bool,
        from: usize,
        dt: u64,
    },
    Head {
        moves: Vec<i64>,
        omit: bool,
        b1: usize,
        b2: usize,
        ahead: u64,
        window: usize,
        hold: usize,
        wait: usize,
        bad: Vec<usize>,
    },
    Inadmissible {
        bad: Vec<usize>,
    },
    Tick {
        ahead: u64,
    },
    Block {
        dt: u64,
        ahead: u64,
        items: u32,
        bytes: u64,
        ru: u64,
    },
}

fn op() -> impl Strategy<Value = Op> {
    let tx = (
        (0..3usize, 0..8u64, 0..FEES.len(), 0..TIPS.len(), 0..SIZES.len(), 0..WORKS.len(), 0..LIVES.len()),
        (0..2u64, prop::option::weighted(0.1, 0..4u64), prop::bool::weighted(0.1), 0..3usize, 0..30_000u64),
    )
        .prop_map(|((ns, nonce, fee, tip, size, work, life), (salt, next, bad, from, dt))| Op::Tx {
            ns,
            nonce,
            fee,
            tip,
            size,
            work,
            life,
            salt,
            next,
            bad,
            from,
            dt,
        });
    let head = (
        prop::collection::vec(-1..3i64, 1..4),
        prop::bool::weighted(0.05),
        (0..B1S.len(), 0..B2S.len()),
        0..60_000u64,
        (0..WINDOWS.len(), 0..HOLDS.len(), 0..WAITS.len()),
        prop::collection::vec(0..16usize, 0..3),
    )
        .prop_map(|(moves, omit, (b1, b2), ahead, (window, hold, wait), bad)| Op::Head {
            moves,
            omit,
            b1,
            b2,
            ahead,
            window,
            hold,
            wait,
            bad,
        });
    let rejudged = prop::collection::vec(0..16usize, 1..3).prop_map(|bad| Op::Inadmissible { bad });
    let tick = (0..60_000u64).prop_map(|ahead| Op::Tick { ahead });
    let block = (0..30_000u64, 0..60_000u64, 0..6u32, 0..6_000u64, 0..250_000u64)
        .prop_map(|(dt, ahead, items, bytes, ru)| Op::Block { dt, ahead, items, bytes, ru });
    prop_oneof![6 => tx, 2 => head, 1 => rejudged, 1 => tick, 2 => block]
}

/// The namespaces the sequences use: two lanes of one wallet and another
/// wallet.
fn spaces() -> [Namespace; 3] {
    [ns("M0", 0), ns("M0", 1), ns("M1", 0)]
}

/// The held txIds `bad` picks, each with 0x0305.
fn pick(model: &Model, bad: &[usize]) -> Vec<(B32, Reject)> {
    let mut ids: Vec<B32> = model.held.iter().map(|h| h.tx.tx_id).collect();
    ids.sort();
    if ids.is_empty() {
        return vec![];
    }
    bad.iter().map(|i| (ids[i % ids.len()], Reject::new(codes::FEE_UNCOVERED))).collect()
}

/// Turns one generated op into an event, reading the model for what a
/// shell would read from state.
fn event(o: &Op, model: &Model, now: &mut u64) -> Event {
    let spaces = spaces();
    match o {
        Op::Tx { ns, nonce, fee, tip, size, work, life, salt, next, bad, from, dt } => {
            *now += dt;
            let n = spaces[*ns];
            let mut t = Tx {
                tx_id: [0; 32],
                ns: n,
                nonce: *nonce,
                max_fee: FEES[*fee],
                tip_per_ru: TIPS[*tip],
                bytes: SIZES[*size],
                max_work: WORKS[*work],
                expires_at: 1_000_000 + LIVES[*life] * (1 + nonce % 3),
            };
            t.tx_id = id_of(&t, *salt);
            let held = model.nexts.get(&n).copied();
            let next = match (held, next) {
                (Some(h), None) => h,
                (_, Some(x)) => *x,
                (None, None) => nonce % 3,
            };
            let verdict = if *bad { Err(Reject::new(codes::FEE_UNCOVERED)) } else { Ok(()) };
            let from = [Source::Chosen, Source::Inbound, Source::Own][*from];
            Event::Tx { tx: t, next, verdict, from, now_ms: *now }
        }
        Op::Head { moves, omit, b1, b2, ahead, window, hold, wait, bad } => {
            let mut nexts: Vec<(Namespace, u64)> = model
                .nexts
                .iter()
                .zip(moves.iter().cycle())
                .map(|((n, x), d)| (*n, x.saturating_add_signed(*d)))
                .collect();
            if *omit && !nexts.is_empty() {
                nexts.remove(0);
            }
            Event::Head(Head {
                nexts,
                b1: B1S[*b1],
                b2: B2S[*b2],
                slot_ms: *now + ahead,
                rules: Rules {
                    nonce_window: WINDOWS[*window],
                    hold_ms: HOLDS[*hold],
                    hold_random_wait_ms: WAITS[*wait],
                },
                inadmissible: pick(model, bad),
            })
        }
        Op::Inadmissible { bad } => Event::Inadmissible(pick(model, bad)),
        Op::Tick { ahead } => Event::Tick { slot_ms: *now + ahead },
        Op::Block { dt, ahead, items, bytes, ru } => {
            *now += dt;
            Event::Block {
                now_ms: *now,
                slot_ms: *now + ahead,
                budget: Budget { items: *items, bytes: *bytes, ru: *ru },
            }
        }
    }
}

/// Six transactions, 4,000 bytes and an own exemption of 2, so eviction,
/// contested nonces and the exemption's bound all come up often.
fn small() -> (Cfg, Rules) {
    (
        Cfg { max_txs: 6, max_bytes: 4_000, own_exempt: 2, ..cfg() },
        Rules { nonce_window: 4, hold_ms: 1_000, hold_random_wait_ms: 500 },
    )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    /// Random sequences of transactions, heads, re-judgings, ticks and
    /// block requests under small bounds.
    #[test]
    fn the_machine_matches_a_naive_model(ops in prop::collection::vec(op(), 1..100)) {
        let (cfg, rules) = small();
        let mut m = Mempool::new(cfg, rules, 0, 10);
        let mut model = Model::new(cfg, rules, 0, 10);
        let mut now = 1_000_000u64;
        for (i, o) in ops.iter().enumerate() {
            let e = event(o, &model, &mut now);
            let got = m.apply(e.clone());
            let want = model.apply(&e);
            prop_assert_eq!(&got, &want, "event {}: {:?}", i, e);
            if let Err(why) = same(&m, &model) {
                return Err(TestCaseError::fail(format!("event {i}: {e:?}: {why}")));
            }
        }
    }
}

/// The sequences reach every kind of effect, so the property above is not
/// empty: a fixed run of generated ops counts them.
#[test]
fn the_sequences_reach_every_effect() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::TestRunner;
    let mut runner = TestRunner::deterministic();
    let (cfg, rules) = small();
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for _ in 0..200 {
        let ops = prop::collection::vec(op(), 50..100).new_tree(&mut runner).unwrap().current();
        let mut m = Mempool::new(cfg, rules, 0, 10);
        let mut now = 1_000_000u64;
        let mut model = Model::new(cfg, rules, 0, 10);
        for o in &ops {
            let e = event(o, &model, &mut now);
            model.apply(&e);
            let before = m.clone();
            for f in m.apply(e) {
                let kind = match f {
                    Effect::Forward(_) => "forward".to_string(),
                    Effect::Refuse { reject, .. } => format!("refuse {:04x}", reject.code),
                    Effect::Drop { why: Dropped::Evicted, tx_id } => {
                        let h = before.get(&tx_id).unwrap();
                        let nv = before.versions(&h.tx.ns, h.tx.nonce).unwrap();
                        format!(
                            "evict {}",
                            if nv.contested() {
                                "contested"
                            } else if h.own {
                                "own"
                            } else {
                                "one"
                            }
                        )
                    }
                    Effect::Drop { why, .. } => format!("drop {}", why.why()),
                    Effect::Rejudge { .. } => "rejudge".to_string(),
                    Effect::Block(v) if v.len() > 1 => "block of several".to_string(),
                    Effect::Block(v) => format!("block of {}", v.len()),
                    Effect::Illegal(i) => format!("illegal {}", matches!(i, Illegal::NextMissing { .. })),
                };
                *seen.entry(kind).or_insert(0) += 1;
            }
            if let Some(nv) = m.namespaces().next().and_then(|n| m.versions(n, m.next(n).unwrap())) {
                if nv.contested() {
                    *seen.entry("contested".into()).or_insert(0) += 1;
                }
            }
        }
    }
    for kind in [
        "forward",
        "refuse 0301",
        "refuse 0381",
        "refuse 0305",
        "refuse 0383",
        "refuse 0382",
        "evict contested",
        "evict own",
        "evict one",
        "rejudge",
        "block of 0",
        "block of 1",
        "block of several",
        "illegal true",
        "illegal false",
        "contested",
    ] {
        assert!(seen.get(kind).copied().unwrap_or(0) > 0, "{kind}: {seen:?}");
    }
    for why in [
        Dropped::NextPassed,
        Dropped::Expired,
        Dropped::Inadmissible(Reject::new(0)),
        Dropped::Replaced,
        Dropped::OutsideWindow,
    ] {
        let kind = format!("drop {}", why.why());
        assert!(seen.get(&kind).copied().unwrap_or(0) > 0, "{kind}: {seen:?}");
    }
}
