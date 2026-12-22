//! P26 §6.2-§6.5: consolidation pair state, clusters and identity keys.

use std::collections::{BTreeMap, BTreeSet};

use crate::decode::{DelegationEvent, DelegationKind};
use crate::primitives::Address;
use crate::registry::Registry;

/// An event position `(block, txIndex, logIndex)`.
pub type Position = (u64, u64, u64);

/// One pair row `(w1, w2, position, confirmed, t1, t2)` (P26 §6.2).
///
/// `w1` registered its direction first and `w2` second; `position` is that
/// of the event that last set the row. `t1` and `t2` are the times of
/// `w1`'s and `w2`'s registrations as §6.2 keeps them, the header
/// timestamps of their blocks; `None` is no time, which counts as before
/// activation (§6.3). `t2` is `None` while the row is not confirmed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PairRow {
    pub w1: Address,
    pub w2: Address,
    pub position: Position,
    pub confirmed: bool,
    pub t1: Option<u64>,
    pub t2: Option<u64>,
}

impl PairRow {
    /// The row's block, by which P26 §6.3 orders the queue.
    pub fn block(&self) -> u64 {
        self.position.0
    }
}

/// A pair's key: its two addresses, lower first. Ordered as tuples of
/// 20-byte values, keys order as P26 §6.3's pair keys, the two lowercase
/// addresses sorted and joined with `-`: every address has one length, and
/// lowercase hex digits order as the bytes they spell.
pub fn pair_key(a: Address, b: Address) -> (Address, Address) {
    if a < b {
        (a, b)
    } else {
        (b, a)
    }
}

/// Applies kept events, in canonical order, to the pair state of P26 §6.2.
/// Returns at most one row per unordered pair, keyed by `(lower, higher)`.
///
/// ```text
/// REGISTER(a, b) at t:
///   no row                       -> row (a, b, pos, false, t, -)
///   row (a, b, p, c, _, t2)      -> row (a, b, p, c, t, t2)       # a again: its time only,
///                                                                 #   and no change if t is empty
///   row (b, a, _, _, t1, _)      -> row (b, a, pos, true, t1, t)  # a confirms, or a (second) again
/// REVOKE(a, b):
///   no row                       -> unchanged
///   row (a, b, _, true, _, t2)   -> row (b, a, pos, false, t2, -)
///   row (a, b, _, false, _, _)   -> delete
///   row (b, a, _, _, t1, _)      -> row (b, a, pos, false, t1, -)
/// ```
///
/// Times follow the wallets, not the row's columns: when a revocation turns
/// a row round, the wallet whose direction remains keeps its time, now as
/// `t1` (vector 93). An event without a time gives a new or confirming
/// direction none (vector 99). If the first registrant registers again
/// without a time, its original time remains. The second registrant's
/// untimed registration moves the row and clears that side's time (vector 104).
pub fn pair_state<'a, I>(kept_events_in_order: I) -> BTreeMap<(Address, Address), PairRow>
where
    I: IntoIterator<Item = &'a DelegationEvent>,
{
    let mut rows: BTreeMap<(Address, Address), PairRow> = BTreeMap::new();
    for ev in kept_events_in_order {
        let (a, b, position, t) = (ev.w1, ev.w2, ev.position(), ev.timestamp);
        let key = pair_key(a, b);
        let existing = rows.get(&key).copied();
        match ev.kind {
            DelegationKind::Register => match existing {
                None => {
                    rows.insert(key, PairRow { w1: a, w2: b, position, confirmed: false, t1: t, t2: None });
                }
                // row (a, b, ...): a registers again; only its time moves,
                // and an event without a time leaves the row as it is
                Some(r) if r.w1 == a => {
                    if t.is_some() {
                        rows.insert(key, PairRow { t1: t, ..r });
                    }
                }
                // row (b, a, ...): a confirms, or the second registrant
                // registers again; the row takes the event's position
                Some(r) => {
                    rows.insert(key, PairRow { w1: b, w2: a, position, confirmed: true, t1: r.t1, t2: t });
                }
            },
            DelegationKind::Revoke => match existing {
                None => {}
                // b's direction remains, with its time, as the first
                Some(r) if r.w1 == a && r.confirmed => {
                    rows.insert(key, PairRow { w1: b, w2: a, position, confirmed: false, t1: r.t2, t2: None });
                }
                Some(r) if r.w1 == a => {
                    rows.remove(&key);
                }
                Some(r) => {
                    rows.insert(key, PairRow { w1: b, w2: a, position, confirmed: false, t1: r.t1, t2: None });
                }
            },
        }
    }
    rows
}

/// P26 §6.3's three registry values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClusterRules {
    /// `consolidation_max_wallets`: no group grows past it.
    pub max_wallets: usize,
    /// `consolidation_ungated_max_wallets`: a group grows past it only
    /// through the gate.
    pub ungated_max_wallets: usize,
    /// `consolidation_gate_activation_s`: a registration at or after it is
    /// fresh.
    pub gate_activation_s: u64,
}

impl ClusterRules {
    /// The registry's values. Each is a `uint32` or `uint64`, so it fits.
    pub fn of(reg: &Registry) -> ClusterRules {
        ClusterRules {
            max_wallets: reg.consolidation_max_wallets as usize,
            ungated_max_wallets: reg.consolidation_ungated_max_wallets as usize,
            gate_activation_s: reg.consolidation_gate_activation_s,
        }
    }
}

/// `Q`: the confirmed rows, newest block first; within one block, by
/// ascending pair key (P26 §6.3, D136).
fn queue(rows: &BTreeMap<(Address, Address), PairRow>) -> Vec<PairRow> {
    // the map iterates in ascending pair key, and the sort is stable
    let mut q: Vec<PairRow> = rows.values().filter(|r| r.confirmed).copied().collect();
    q.sort_by_key(|r| core::cmp::Reverse(r.block()));
    q
}

/// A row's two times, `(t1, t2)`.
type Times = (Option<u64>, Option<u64>);

/// P (the confirmed pairs) with each pair's two times, and P26 §6.3's
/// `canJoin`.
struct Links {
    /// Pair key to `(t1, t2)` of every confirmed row.
    times: BTreeMap<(Address, Address), Times>,
    rules: ClusterRules,
}

impl Links {
    fn new(q: &[PairRow], rules: ClusterRules) -> Links {
        Links { times: q.iter().map(|r| (pair_key(r.w1, r.w2), (r.t1, r.t2))).collect(), rules }
    }

    /// `{x, y}` in P.
    fn linked(&self, x: Address, y: Address) -> bool {
        self.times.contains_key(&pair_key(x, y))
    }

    /// `fresh(x, y)`: `{x, y}` in P, and both of its times are at or after
    /// the activation time. A missing time is never fresh.
    fn fresh(&self, x: Address, y: Address) -> bool {
        let at_or_after = |t: Option<u64>| t.is_some_and(|t| t >= self.rules.gate_activation_s);
        self.times.get(&pair_key(x, y)).is_some_and(|&(t1, t2)| at_or_after(t1) && at_or_after(t2))
    }

    /// The gate on `C + [n]`: some member `m`, `n` or a wallet of `C`, has
    /// `fresh(m, x)` for every other member `x`.
    fn gate(&self, c: &[Address], n: Address) -> bool {
        let group = || c.iter().copied().chain([n]);
        group().any(|m| group().all(|x| x == m || self.fresh(m, x)))
    }

    /// `canJoin(C, n)`: `{x, n}` in P for every `x` in `C`, and either
    /// `|C|` is below the ungated maximum or the gate passes.
    fn can_join(&self, c: &[Address], n: Address) -> bool {
        c.iter().all(|&x| self.linked(x, n)) && (c.len() < self.rules.ungated_max_wallets || self.gate(c, n))
    }
}

/// P26 §6.3: greedy groups of at most `max_wallets`, seeded by the newest
/// confirmed pair, a group growing past `ungated_max_wallets` only through
/// the gate. Returns the emitted clusters in emission order, each in the
/// order wallets joined, then the singleton clusters of wallets of
/// confirmed pairs that joined none, ascending.
///
/// P26 states the pass as a rescan of the queue `Q` for every wallet added,
/// which is quadratic in confirmed pairs (P52 §3.4). This is the same pass
/// with an index, and gives identical output:
///
/// - Q is the confirmed rows, newest block first and by ascending pair key
///   within a block; let `rank` be a row's index in it. A row leaves Q when
///   it is popped as a seed or removed after adding a wallet. Either way it
///   then has a used wallet, or soon will: a popped seed was skipped for a
///   used wallet or emitted a cluster holding both, and a removed row joined
///   two wallets of the growing cluster. A row with a used wallet never
///   qualifies again, so it is enough to skip used seeds and to treat every
///   row linking two unused wallets as still in Q.
/// - A pass adds `n` through the first row of Q, in rank order, that links a
///   member of C to a wallet `n` outside C and `used` with `canJoin(C, n)`.
///   `canJoin` depends on `C` and `n` only, not on the row, and requires `{x,
///   n}` in P for every member `x`: such an `n` is a confirmed partner of
///   every member, in particular of the member with the fewest partners, and
///   the rows linking it to C are the rows `{x, n}`, all in Q by the above.
///   So the pass adds the candidate `n`, among that member's partners, that
///   passes `canJoin` and whose least rank over the rows `{x, n}` is
///   smallest. A candidate that fails is skipped, as the rescan skips its
///   rows; the next pass asks again with the larger `C`.
///
/// Each emitted cluster's passes cost the partners of one of its seed's
/// wallets, times the gate's `|C|^2` lookups past the ungated size, and
/// clusters are disjoint, so the work is linear in the pairs up to
/// logarithmic factors and the registry's group size.
pub fn clusters(rows: &BTreeMap<(Address, Address), PairRow>, rules: ClusterRules) -> Vec<Vec<Address>> {
    let q = queue(rows);
    let links = Links::new(&q, rules);
    let mut rank: BTreeMap<(Address, Address), usize> = BTreeMap::new();
    let mut partners: BTreeMap<Address, Vec<Address>> = BTreeMap::new();
    for (i, r) in q.iter().enumerate() {
        rank.insert(pair_key(r.w1, r.w2), i);
        partners.entry(r.w1).or_default().push(r.w2);
        partners.entry(r.w2).or_default().push(r.w1);
    }
    let no_partners = Vec::new();
    let partners_of = |w: &Address| partners.get(w).unwrap_or(&no_partners);
    let mut used: BTreeSet<Address> = BTreeSet::new();
    let mut out = Vec::new();
    for seed in &q {
        if used.contains(&seed.w1) || used.contains(&seed.w2) {
            continue;
        }
        let mut c = vec![seed.w1, seed.w2];
        while c.len() < rules.max_wallets {
            let pivot = c.iter().min_by_key(|w| partners_of(w).len()).expect("a cluster has members");
            // (least rank of a row linking n to C, n)
            let mut best: Option<(usize, Address)> = None;
            for &n in partners_of(pivot) {
                if c.contains(&n) || used.contains(&n) {
                    continue;
                }
                // `None` unless n is a confirmed partner of every member
                let first = c.iter().try_fold(usize::MAX, |least, x| rank.get(&pair_key(*x, n)).map(|&i| least.min(i)));
                let Some(i) = first else { continue };
                if best.is_some_and(|(b, _)| b < i) {
                    continue;
                }
                if links.can_join(&c, n) {
                    best = Some((i, n));
                }
            }
            match best {
                Some((_, n)) => c.push(n),
                None => break,
            }
        }
        used.extend(c.iter().copied());
        out.push(c);
    }
    let singles: BTreeSet<Address> = partners.keys().filter(|w| !used.contains(w)).copied().collect();
    out.extend(singles.into_iter().map(|w| vec![w]));
    out
}

/// P26 §6.3 exactly as written: every pass rescans the queue. Quadratic in
/// confirmed pairs; kept as the executable statement that [`clusters`] is
/// checked against, never used by [`crate::tdh::compute_cycle`].
pub fn clusters_by_rescan(rows: &BTreeMap<(Address, Address), PairRow>, rules: ClusterRules) -> Vec<Vec<Address>> {
    let q = queue(rows);
    let links = Links::new(&q, rules);
    let mut used: BTreeSet<Address> = BTreeSet::new();
    let mut out = Vec::new();
    let mut q: std::collections::VecDeque<PairRow> = q.into();
    while let Some(seed) = q.pop_front() {
        if used.contains(&seed.w1) || used.contains(&seed.w2) {
            continue;
        }
        let mut c = vec![seed.w1, seed.w2];
        let mut added = true;
        while c.len() < rules.max_wallets && added {
            added = false;
            for idx in 0..q.len() {
                let (c1, c2) = (q[idx].w1, q[idx].w2);
                let n = if c.contains(&c1) && !c.contains(&c2) && !used.contains(&c2) {
                    Some(c2)
                } else if c.contains(&c2) && !c.contains(&c1) && !used.contains(&c1) {
                    Some(c1)
                } else {
                    None
                };
                if let Some(n) = n {
                    if links.can_join(&c, n) {
                        c.push(n);
                        q.remove(idx);
                        added = true;
                        break; // restart the pass
                    }
                }
            }
        }
        used.extend(c.iter().copied());
        out.push(c);
    }
    let mut singles: BTreeSet<Address> = BTreeSet::new();
    for (a, b) in links.times.keys() {
        for w in [a, b] {
            if !used.contains(w) {
                singles.insert(*w);
            }
        }
    }
    out.extend(singles.into_iter().map(|w| vec![w]));
    out
}

/// The identity key of P26 §6.5: lowercase addresses, sorted, joined with `-`.
pub fn identity_key(wallets: &[Address]) -> String {
    let mut w = wallets.to_vec();
    w.sort();
    w.iter().map(Address::to_hex).collect::<Vec<_>>().join("-")
}

/// Wallet to cluster lookup. Wallets outside every cluster are their own identity.
#[derive(Clone, Debug, Default)]
pub struct ClusterMap {
    /// Every cluster with its wallets ascending.
    pub clusters: Vec<Vec<Address>>,
    index: BTreeMap<Address, usize>,
}

impl ClusterMap {
    /// Builds the lookup from P26 §6.3's clusters.
    pub fn new(clusters: Vec<Vec<Address>>) -> ClusterMap {
        let mut index = BTreeMap::new();
        let mut sorted = Vec::with_capacity(clusters.len());
        for (i, mut c) in clusters.into_iter().enumerate() {
            c.sort();
            for w in &c {
                index.insert(*w, i);
            }
            sorted.push(c);
        }
        ClusterMap { clusters: sorted, index }
    }

    /// The wallets of `w`'s identity, ascending.
    pub fn identity_of(&self, w: &Address) -> Vec<Address> {
        match self.index.get(w) {
            Some(&i) => self.clusters[i].clone(),
            None => vec![*w],
        }
    }

    /// Whether two wallets are in one identity.
    pub fn same(&self, a: &Address, b: &Address) -> bool {
        if a == b {
            return true;
        }
        matches!((self.index.get(a), self.index.get(b)), (Some(x), Some(y)) if x == y)
    }

    /// The size of `w`'s identity.
    pub fn size_of(&self, w: &Address) -> usize {
        self.index.get(w).map_or(1, |&i| self.clusters[i].len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::u256::U256;

    /// xorshift64*, deterministic.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }
        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// Wallet `i`: the index in the low bytes and a scrambled high byte, so
    /// address order is not index order.
    fn wallet(i: u64) -> Address {
        let mut a = [0u8; 20];
        a[0] = (i.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> 56) as u8;
        a[12..].copy_from_slice(&i.to_be_bytes());
        Address(a)
    }

    /// The activation time of the tests' rules.
    const ACT: u64 = 1_000;

    /// `tdh-v1.4`'s sizes (4, ungated 3) with the activation at [`ACT`].
    const V1_4: ClusterRules = ClusterRules { max_wallets: 4, ungated_max_wallets: 3, gate_activation_s: ACT };

    /// Fresh times for a row: both directions at or after [`ACT`].
    const FRESH: Times = (Some(ACT), Some(ACT + 1));

    /// Old times: both directions before [`ACT`].
    const OLD: Times = (Some(ACT - 1), Some(0));

    /// Rows `(a, b, rank, confirmed)`: `rank` orders positions, larger is
    /// newer; each in its own block, so block order is rank order. Old times.
    fn rows(pairs: &[(u64, u64, u64, bool)]) -> BTreeMap<(Address, Address), PairRow> {
        timed(&pairs.iter().map(|&(a, b, rank, confirmed)| (a, b, rank, confirmed, OLD)).collect::<Vec<_>>())
    }

    /// Rows `(a, b, block, confirmed, (t1, t2))`.
    fn timed(pairs: &[(u64, u64, u64, bool, Times)]) -> BTreeMap<(Address, Address), PairRow> {
        let mut out = BTreeMap::new();
        for &(a, b, block, confirmed, (t1, t2)) in pairs {
            let (w1, w2) = (wallet(a), wallet(b));
            let position = (block, block % 7, block);
            out.insert(pair_key(w1, w2), PairRow { w1, w2, position, confirmed, t1, t2 });
        }
        out
    }

    fn check_with(name: &str, r: &BTreeMap<(Address, Address), PairRow>, rules: ClusterRules) {
        assert_eq!(clusters(r, rules), clusters_by_rescan(r, rules), "{name}, {rules:?}");
    }

    /// `tdh-v1.4`'s sizes, and every maximum with an ungated size below, at
    /// or above it and an activation that makes no time, some times or every
    /// time fresh, each drawn per table.
    fn check(name: &str, r: &BTreeMap<(Address, Address), PairRow>, rng: &mut Rng) {
        check_with(name, r, V1_4);
        for max in [2, 3, 4, 5, 8] {
            let ungated = [2, 3, 4, 9][rng.below(4) as usize];
            let act = [0, ACT, u64::MAX][rng.below(3) as usize];
            check_with(
                name,
                r,
                ClusterRules { max_wallets: max, ungated_max_wallets: ungated, gate_activation_s: act },
            );
        }
    }

    /// A random time around [`ACT`]: none, before, at or after it.
    fn time(rng: &mut Rng) -> Option<u64> {
        match rng.below(8) {
            0 => None,
            1 | 2 => Some(ACT - 1 - rng.below(3)),
            3 => Some(ACT),
            _ => Some(ACT + rng.below(3)),
        }
    }

    /// The indexed pass equals P26 §6.3 as written on random pair tables:
    /// few wallets and many pairs (dense), many wallets and few pairs
    /// (sparse), unconfirmed rows mixed in, every orientation, several rows
    /// in one block, and times before, at and after activation or none.
    #[test]
    fn indexed_pass_equals_rescan_on_random_tables() {
        let mut rng = Rng(0x6529_0603_6529_0603);
        // tables with a group of four under tdh-v1.4's sizes, and tables on
        // which the gate decides (no gate gives other clusters)
        let (mut fours, mut decided) = (0, 0);
        for case in 0..6_000 {
            let k = 2 + rng.below(if case % 3 == 0 { 30 } else { 9 });
            let n_rows = rng.below(k * k / 2 + 2) + 1;
            // blocks from a small range, so that several rows share one
            let span = 1 + rng.below(n_rows * 2);
            let mut seen = BTreeSet::new();
            let mut pairs = Vec::new();
            for _ in 0..n_rows {
                let (a, b) = (rng.below(k), rng.below(k));
                if a == b || !seen.insert((a.min(b), a.max(b))) {
                    continue;
                }
                let confirmed = rng.below(5) != 0;
                let times = (time(&mut rng), if confirmed { time(&mut rng) } else { None });
                pairs.push((a, b, rng.below(span), confirmed, times));
            }
            let r = timed(&pairs);
            check(&format!("case {case}"), &r, &mut rng);
            let v1_4 = clusters(&r, V1_4);
            fours += usize::from(v1_4.iter().any(|c| c.len() == 4));
            decided += usize::from(v1_4 != clusters(&r, ClusterRules { ungated_max_wallets: 4, ..V1_4 }));
        }
        println!("{fours} tables with a group of four, {decided} decided by the gate");
        assert!(fours > 300 && decided > 300, "the tables exercise the gate: {fours} with four, {decided} decided");
    }

    fn matching(m: u64) -> Vec<(u64, u64, u64, bool)> {
        (0..m).map(|i| (2 * i, 2 * i + 1, i, true)).collect()
    }

    fn star(m: u64) -> Vec<(u64, u64, u64, bool)> {
        (1..=m).map(|i| (0, i, i, true)).collect()
    }

    fn clique(k: u64, rng: &mut Rng) -> Vec<(u64, u64, u64, bool)> {
        let mut out = Vec::new();
        for a in 0..k {
            for b in a + 1..k {
                out.push((a, b, rng.next() >> 1, true));
            }
        }
        out
    }

    /// Flood shapes of P52 §3.4 at sizes the rescan can still check: a
    /// perfect matching (every seed emits), a star (one hub), a clique (every
    /// pass finds candidates), a chain, fans around a few hubs, and a random
    /// dense table; each with old times, so that the gate refuses every
    /// fourth wallet, and with fresh ones.
    #[test]
    fn indexed_pass_equals_rescan_on_floods() {
        let mut rng = Rng(0xf100_d5ee_d000_0001);
        let chain: Vec<_> = (0..1_500).map(|i| (i, i + 1, rng.next() >> 1, true)).collect();
        let fans: Vec<_> =
            (10..1_000).flat_map(|i| [(i, i % 4, 2 * i, true), (i, (i + 1) % 4, 2 * i + 1, true)]).collect();
        let mut dense = Vec::new();
        let mut seen = BTreeSet::new();
        while dense.len() < 1_500 {
            let (a, b) = (rng.below(70), rng.below(70));
            if a != b && seen.insert((a.min(b), a.max(b))) {
                dense.push((a, b, rng.next() >> 1, rng.below(10) != 0));
            }
        }
        let shapes = [
            ("matching", matching(1_500)),
            ("star", star(1_500)),
            ("clique", clique(45, &mut rng)),
            ("chain", chain),
            ("fans", fans),
            ("dense", dense),
        ];
        for (name, shape) in shapes {
            for times in [OLD, FRESH] {
                let r = timed(&shape.iter().map(|&(a, b, k, c)| (a, b, k, c, times)).collect::<Vec<_>>());
                for rules in [V1_4, ClusterRules { max_wallets: 3, ..V1_4 }, ClusterRules { max_wallets: 6, ..V1_4 }] {
                    check_with(name, &r, rules);
                }
            }
        }
    }

    /// P52 §3.4: pair spam must not make the cluster pass quadratic. A
    /// matching of 250,000 confirmed pairs makes the rescan inspect about
    /// 3 * 10^10 rows (many minutes); the indexed pass takes seconds. The
    /// deadline is generous so that a slow machine does not fail it.
    #[test]
    fn pair_spam_floods_are_not_quadratic() {
        use std::sync::mpsc;
        use std::time::Duration;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let m = 250_000u64;
            let out = clusters(&rows(&matching(m)), V1_4);
            let matching_ok = out.len() == m as usize
                && out.iter().enumerate().all(|(j, c)| {
                    let i = m - 1 - j as u64; // newest first
                    *c == vec![wallet(2 * i), wallet(2 * i + 1)]
                });
            let out = clusters(&rows(&star(m)), V1_4);
            let star_ok = out.len() == m as usize
                && out[0] == vec![wallet(0), wallet(m)]
                && out[1..].iter().all(|c| c.len() == 1);
            tx.send((matching_ok, star_ok)).expect("receiver alive");
        });
        let (matching_ok, star_ok) =
            rx.recv_timeout(Duration::from_secs(120)).expect("the cluster pass is not linear in the pairs");
        assert!(matching_ok, "matching: one cluster per pair, newest first");
        assert!(star_ok, "star: the hub and its newest spoke, then singletons");
    }

    #[test]
    fn no_pairs_no_clusters() {
        assert!(clusters(&BTreeMap::new(), V1_4).is_empty());
        let unconfirmed = rows(&[(1, 2, 5, false), (2, 3, 6, false)]);
        assert!(clusters(&unconfirmed, V1_4).is_empty());
    }

    fn sorted(mut c: Vec<Vec<Address>>) -> BTreeSet<Vec<Address>> {
        c.iter_mut().for_each(|c| c.sort());
        c.into_iter().collect()
    }

    fn group(ids: &[u64]) -> Vec<Address> {
        let mut c: Vec<Address> = ids.iter().map(|&i| wallet(i)).collect();
        c.sort();
        c
    }

    /// The six links of four wallets 0-3, each with `times(a, b)`, newest
    /// last: (0,1) (0,2) (0,3) (1,2) (1,3) (2,3).
    fn mesh(times: impl Fn(u64, u64) -> Times) -> BTreeMap<(Address, Address), PairRow> {
        let links = [(0, 1), (0, 2), (0, 3), (1, 2), (1, 3), (2, 3)];
        timed(
            &links.iter().enumerate().map(|(i, &(a, b))| (a, b, 10 + i as u64, true, times(a, b))).collect::<Vec<_>>(),
        )
    }

    /// P26 §6.3's gate on four wallets: fresh links group four; old links stop
    /// at three, the wallet left out an older one (the newest link seeds);
    /// `m` may be any member, the fourth or an older one; four fresh links
    /// of six are not enough; a missing time is never fresh; activation is
    /// inclusive.
    #[test]
    fn the_gate_on_a_fourth_wallet() {
        let run = |r: &BTreeMap<(Address, Address), PairRow>| sorted(clusters(r, V1_4));
        let want = |gs: &[&[u64]]| gs.iter().map(|g| group(g)).collect::<BTreeSet<_>>();
        // all fresh: one group of four
        assert_eq!(run(&mesh(|_, _| FRESH)), want(&[&[0, 1, 2, 3]]));
        // all old: (2,3) seeds, (1,3) adds 1, and 0 is refused
        assert_eq!(run(&mesh(|_, _| OLD)), want(&[&[1, 2, 3], &[0]]));
        // m = 0, the wallet that joins fourth: its three links fresh
        assert_eq!(run(&mesh(|a, _| if a == 0 { FRESH } else { OLD })), want(&[&[0, 1, 2, 3]]));
        // m = 3, an older member
        assert_eq!(run(&mesh(|a, b| if a == 3 || b == 3 { FRESH } else { OLD })), want(&[&[0, 1, 2, 3]]));
        // four fresh links of six, every wallet with one old link: no m
        let four = |a, b| if (a, b) == (0, 3) || (a, b) == (1, 2) { OLD } else { FRESH };
        assert_eq!(run(&mesh(four)), want(&[&[1, 2, 3], &[0]]));
        // one direction without a time, or a second early: not fresh
        for t in [(Some(ACT), None), (None, Some(ACT)), (Some(ACT - 1), Some(ACT))] {
            let r = mesh(|a, b| {
                if (a, b) == (0, 3) {
                    t
                } else if a == 0 || b == 0 {
                    FRESH
                } else {
                    OLD
                }
            });
            assert_eq!(run(&r), want(&[&[1, 2, 3], &[0]]), "{t:?}");
        }
        // exactly at activation: fresh
        let r = mesh(|a, b| if a == 0 || b == 0 { (Some(ACT), Some(ACT)) } else { OLD });
        assert_eq!(run(&r), want(&[&[0, 1, 2, 3]]));
        // the ungated maximum at or above the maximum: no wallet is gated
        let ungated = ClusterRules { ungated_max_wallets: 4, ..V1_4 };
        assert_eq!(sorted(clusters(&mesh(|_, _| OLD), ungated)), want(&[&[0, 1, 2, 3]]));
        // an activation of 0: every time is fresh, no time still is not
        let zero = ClusterRules { gate_activation_s: 0, ..V1_4 };
        assert_eq!(sorted(clusters(&mesh(|_, _| OLD), zero)), want(&[&[0, 1, 2, 3]]));
        assert_eq!(sorted(clusters(&mesh(|_, _| (None, None)), zero)), want(&[&[1, 2, 3], &[0]]));
    }

    /// P26 §6.3: a candidate that fails `canJoin` is skipped and the scan goes
    /// on; under a larger maximum, one refused at four can join at five once
    /// a wallet that is fresh with every member has joined, as the rescan's
    /// restarted pass would find it.
    #[test]
    fn a_refused_candidate_is_asked_again() {
        // 4 linked fresh with 0-3 (oldest), 3 linked old with 0-2, and the
        // old triangle 0, 1, 2 newest
        let mut links = vec![(3, 4, 1, true, FRESH), (0, 4, 2, true, FRESH), (1, 4, 3, true, FRESH)];
        links.extend([(2, 4, 4, true, FRESH), (0, 3, 5, true, OLD), (1, 3, 6, true, OLD), (2, 3, 7, true, OLD)]);
        links.extend([(0, 1, 8, true, OLD), (0, 2, 9, true, OLD), (1, 2, 10, true, OLD)]);
        let r = timed(&links);
        // (1,2) seeds and (0,2) adds 0. Then 3, through (2,3), the first
        // candidate, is refused: no link of {0, 1, 2, 3} is fresh. 4, through
        // (2,4), joins: it is m. Under a maximum of 4 that ends the group.
        assert_eq!(sorted(clusters(&r, V1_4)), [group(&[0, 1, 2, 4]), group(&[3])].into_iter().collect());
        // Under 5 the pass restarts and asks 3 again: 4 is m of all five.
        let five = ClusterRules { max_wallets: 5, ..V1_4 };
        assert_eq!(sorted(clusters(&r, five)), [group(&[0, 1, 2, 3, 4])].into_iter().collect());
        check_with("refused then asked again", &r, five);
        check_with("refused then asked again", &r, V1_4);
    }

    /// P26 §6.3 (D136): links confirmed in one block are taken by ascending
    /// pair key, not by their order in the block; a newer block comes first
    /// whatever its key.
    #[test]
    fn same_block_links_by_pair_key() {
        let a = |s: &str| Address::from_hex(s).unwrap();
        let (x, y, z) = (
            a("0x0000000000000000000000000000000000000a01"),
            a("0x0000000000000000000000000000000000000a02"),
            a("0x0000000000000000000000000000000000000a03"),
        );
        let row = |w1, w2, position, confirmed| PairRow { w1, w2, position, confirmed, t1: None, t2: None };
        let mut r = BTreeMap::new();
        // y-z at a later log of the block than x-y: x-y's key is smaller
        r.insert(pair_key(x, y), row(y, x, (1001, 0, 0), true));
        r.insert(pair_key(y, z), row(z, y, (1001, 3, 7), true));
        let got = sorted(clusters(&r, V1_4));
        assert_eq!(got, [vec![x, y], vec![z]].into_iter().collect());
        // a newer block first, whatever its key
        r.insert(pair_key(y, z), row(z, y, (1002, 0, 0), true));
        let mut yz = vec![y, z];
        yz.sort();
        assert_eq!(sorted(clusters(&r, V1_4)), [yz, vec![x]].into_iter().collect());
        // '9' before 'a' in the key's hex digits, as bytes
        let (p, q, s) = (
            a("0x0000000000000000000000000000000000000b00"),
            a("0x0000000000000000000000000000000000000b9f"),
            a("0x0000000000000000000000000000000000000ba0"),
        );
        assert!(identity_key(&[p, q]) < identity_key(&[p, s]) && pair_key(p, q) < pair_key(p, s));
    }

    fn event(kind: DelegationKind, w1: u64, w2: u64, block: u64, t: Option<u64>) -> DelegationEvent {
        DelegationEvent {
            block,
            tx_index: 0,
            log_index: 0,
            kind,
            w1: wallet(w1),
            w2: wallet(w2),
            collection: Address([0x88; 20]),
            use_case: U256::from_u64(999),
            timestamp: t,
        }
    }

    /// P26 §6.2's row plan with times: the first registrant registering again
    /// moves only its time, the second its time and the row's position; a
    /// revocation drops its direction and that time, and the other keeps
    /// its own, as `t1` when the row turns round.
    #[test]
    fn pair_rows_keep_each_directions_time() {
        use DelegationKind::{Register as Reg, Revoke as Rev};
        let row = |evs: &[DelegationEvent]| {
            let rows = pair_state(evs);
            assert!(rows.len() <= 1);
            rows.values().next().copied()
        };
        let (a, b) = (wallet(1), wallet(2));
        let r = |w1, w2, block, confirmed, t1, t2| PairRow { w1, w2, position: (block, 0, 0), confirmed, t1, t2 };
        let e1 = event(Reg, 1, 2, 10, Some(100));
        assert_eq!(row(std::slice::from_ref(&e1)), Some(r(a, b, 10, false, Some(100), None)));
        let e2 = event(Reg, 2, 1, 11, Some(110));
        assert_eq!(row(&[e1.clone(), e2.clone()]), Some(r(a, b, 11, true, Some(100), Some(110))));
        // the first registrant again: its time only
        let e3 = event(Reg, 1, 2, 12, Some(120));
        assert_eq!(row(&[e1.clone(), e2.clone(), e3.clone()]), Some(r(a, b, 11, true, Some(120), Some(110))));
        // Vector 104. Without a new time, the first registrant keeps its
        // existing time even before the other wallet confirms the link.
        let e3n = event(Reg, 1, 2, 12, None);
        assert_eq!(row(&[e1.clone(), e2.clone(), e3n.clone()]), Some(r(a, b, 11, true, Some(100), Some(110))));
        assert_eq!(row(&[e1.clone(), e3n.clone()]), Some(r(a, b, 10, false, Some(100), None)));
        // the second registrant again: its time and the row's position
        let e4 = event(Reg, 2, 1, 13, Some(130));
        assert_eq!(
            row(&[e1.clone(), e2.clone(), e3.clone(), e4.clone()]),
            Some(r(a, b, 13, true, Some(120), Some(130)))
        );
        // the second registrant again without a time: the row moves, and
        // that direction has no time
        let e4n = event(Reg, 2, 1, 13, None);
        assert_eq!(row(&[e1.clone(), e2.clone(), e4n]), Some(r(a, b, 13, true, Some(100), None)));
        // a first registration without a time has none, and a later one of
        // the same wallet with a time gives it
        let e1n = event(Reg, 1, 2, 10, None);
        assert_eq!(row(&[e1n.clone(), e3n]), Some(r(a, b, 10, false, None, None)));
        assert_eq!(row(&[e1n, e3.clone()]), Some(r(a, b, 10, false, Some(120), None)));
        // the first revokes: the row turns round, b keeps its time as t1
        let e5 = event(Rev, 1, 2, 14, Some(140));
        assert_eq!(row(&[e1.clone(), e2.clone(), e5.clone()]), Some(r(b, a, 14, false, Some(110), None)));
        // a registers again: confirmed with b's time and a's new one
        let e6 = event(Reg, 1, 2, 15, Some(150));
        assert_eq!(row(&[e1.clone(), e2.clone(), e5, e6]), Some(r(b, a, 15, true, Some(110), Some(150))));
        // the second revokes: unconfirmed, a keeps its time
        let e7 = event(Rev, 2, 1, 16, Some(160));
        assert_eq!(row(&[e1.clone(), e2, e7]), Some(r(a, b, 16, false, Some(100), None)));
        // the first revokes an unconfirmed row: deleted
        assert_eq!(row(&[e1.clone(), event(Rev, 1, 2, 17, None)]), None);
        // the second wallet revokes an unconfirmed row: unchanged but its position
        assert_eq!(row(&[e1, event(Rev, 2, 1, 18, None)]), Some(r(a, b, 18, false, Some(100), None)));
        // no row: a revocation changes nothing
        assert_eq!(row(&[event(Rev, 1, 2, 19, Some(1))]), None);
    }
}
