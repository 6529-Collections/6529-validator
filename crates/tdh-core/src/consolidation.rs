//! Group wallets using delegation events through the cutoff block, an
//! earlier block for links, or supplied membership. See section 6 of the
//! TDH guide in `tools/tdhpage/calculation.md`.

use crate::bignum::U256;
use crate::registry::Registry;
use crate::types::Address;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventKind {
    Register,
    Revoke,
}

/// `position = (block, txIndex, logIndex)` (§6.1).
pub type Position = (u64, u64, u64);

/// The rule version of a cycle whose consolidation source is not the
/// events up to `B` (§6.0, §10).
pub const RULE_VERSION_1_5: &str = "tdh-v1.5";

/// §6.0: where a cycle's clusters come from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Source {
    /// §6.1-§6.3 over the kept events in blocks `<= B`: a tdh-v1.4 cycle.
    #[default]
    Events,
    /// §6.1-§6.3 over the kept events in blocks `<= F` only (the freeze
    /// block, day C). §3.1's and §4.2's checks still cover every delegation
    /// event in blocks `<= B`.
    EventsThrough(u64),
    /// One sorted list of wallets per identity. Order the lists by their
    /// first wallet. Use these groups directly, as described in section 6.6.
    Membership(Vec<Vec<Address>>),
}

impl Source {
    /// The cycle's rule version (§10): `tdh-v1.4` for the events up to `B`,
    /// `tdh-v1.5` for any other source.
    pub fn rule_version(&self) -> &'static str {
        match self {
            Source::Events => crate::RULE_VERSION,
            Source::EventsThrough(_) | Source::Membership(_) => RULE_VERSION_1_5,
        }
    }
}

/// A decoded delegation event (§6.1). `w1` is the registering wallet (the
/// indexed `delegator` in the `UsingSubDelegation` variants), `w2` the
/// delegate.
#[derive(Clone, Debug)]
pub struct DelegationEvent {
    pub position: Position,
    pub kind: EventKind,
    pub w1: Address,
    pub w2: Address,
    pub collection: Address,
    /// `useCase`, a `uint256`, compared with the registry's `uint256`
    /// `consolidation_use_case` in full (P26 §6.1, §10).
    pub use_case: U256,
    /// The header timestamp of the event's block, the time of a
    /// registration (§6.2); `None` where a decoded input gives none, which
    /// counts as before activation (§6.3).
    pub timestamp: Option<u64>,
}

/// §6.1: whether an event is kept: its `useCase` is the registry's
/// `consolidation_use_case`, its collection is in the registry's
/// `consolidation_collections`, and its two wallets differ, neither of them
/// a sink (a sink is never consolidated).
pub fn is_kept(e: &DelegationEvent, reg: &Registry) -> bool {
    e.use_case == reg.consolidation_use_case
        && reg.consolidation_collections.contains(&e.collection)
        && e.w1 != e.w2
        && !reg.is_sink(&e.w1)
        && !reg.is_sink(&e.w2)
}

/// §6.1: the kept events in blocks `<= B`, in canonical log order. Two
/// delegation events at one position, kept or not, make the input invalid
/// (§3.1), so the positions are checked before the filter; so does an
/// event in a block `<= B` stamped after `T`, as a transfer does (§4.2).
pub fn kept_events(
    events: &[DelegationEvent],
    reg: &Registry,
    cutoff_block: u64,
    cutoff_timestamp: u64,
) -> Result<Vec<DelegationEvent>, String> {
    let mut all: Vec<&DelegationEvent> = events.iter().filter(|e| e.position.0 <= cutoff_block).collect();
    all.sort_by_key(|e| e.position);
    if all.windows(2).any(|w| w[0].position == w[1].position) {
        return Err("two delegation events, kept or not, share one log position (P26 §3.1)".into());
    }
    if let Some(e) = all.iter().find(|e| e.timestamp.is_some_and(|t| t > cutoff_timestamp)) {
        return Err(format!(
            "input invalid: a delegation event in block {} <= B is stamped after T (P26 §4.2)",
            e.position.0
        ));
    }
    Ok(all.into_iter().filter(|e| is_kept(e, reg)).cloned().collect())
}

/// One pair row `(w1, w2, position, confirmed)` with each direction's
/// registration time (§6.2): `w1` registered first and `w2` second,
/// `position` is the event that last set the row, `t1` and `t2` are the
/// times of `w1`'s and `w2`'s registrations as §6.2 keeps them (`t2` is
/// `None` while the row is not confirmed; `w1`'s registering again without
/// a time keeps `t1`, and `w2`'s leaves `t2` without one).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairRow {
    pub w1: Address,
    pub w2: Address,
    pub position: Position,
    pub confirmed: bool,
    pub t1: Option<u64>,
    pub t2: Option<u64>,
}

fn unordered(a: Address, b: Address) -> (Address, Address) {
    if a <= b {
        (a, b)
    } else {
        (b, a)
    }
}

/// §6.2: the pair state machine, 6529.io's consolidation rows (D136). Rows
/// are keyed by unordered pair.
pub fn pair_state(kept: &[DelegationEvent]) -> BTreeMap<(Address, Address), PairRow> {
    let mut rows: BTreeMap<(Address, Address), PairRow> = BTreeMap::new();
    for ev in kept {
        let (a, b, pos, ts) = (ev.w1, ev.w2, ev.position, ev.timestamp);
        let key = unordered(a, b);
        let current = rows.get(&key).cloned();
        match (ev.kind, current) {
            (EventKind::Register, None) => {
                rows.insert(key, PairRow { w1: a, w2: b, position: pos, confirmed: false, t1: ts, t2: None });
            }
            // `a` registers its direction again: only its time moves, and an
            // event without a time leaves the row as it is, as 6529.io's
            // `planRegistration` does.
            (EventKind::Register, Some(r)) if r.w1 == a => {
                rows.insert(key, PairRow { t1: ts.or(r.t1), ..r });
            }
            // `(b, a)` exists: `a` confirms the pair, or registers again as
            // its second registrant; the row takes this position.
            (EventKind::Register, Some(r)) => {
                rows.insert(key, PairRow { w1: b, w2: a, position: pos, confirmed: true, t1: r.t1, t2: ts });
            }
            (EventKind::Revoke, None) => {}
            (EventKind::Revoke, Some(r)) if r.w1 == a && r.confirmed => {
                rows.insert(key, PairRow { w1: b, w2: a, position: pos, confirmed: false, t1: r.t2, t2: None });
            }
            (EventKind::Revoke, Some(r)) if r.w1 == a => {
                rows.remove(&key);
            }
            (EventKind::Revoke, Some(r)) => {
                rows.insert(key, PairRow { w1: b, w2: a, position: pos, confirmed: false, t1: r.t1, t2: None });
            }
        }
    }
    rows
}

/// §6.3: greedy cliques from confirmed pairs, newest block first and,
/// within one block, by ascending pair key (the two lowercase addresses
/// sorted and joined with `-`; addresses have one length, so that is the
/// order of the sorted pairs of 20-byte values); at most
/// `consolidation_max_wallets` wallets, and past
/// `consolidation_ungated_max_wallets` only through the gate (D136).
/// Returns the emitted clusters in emission order, then the singleton
/// clusters of wallets of `P` left unused (ascending address).
pub fn clusters(rows: &BTreeMap<(Address, Address), PairRow>, reg: &Registry) -> Vec<Vec<Address>> {
    let max_wallets = usize::try_from(reg.consolidation_max_wallets).unwrap_or(usize::MAX);
    let ungated = usize::try_from(reg.consolidation_ungated_max_wallets).unwrap_or(usize::MAX);
    let activation = reg.consolidation_gate_activation_s;
    let mut q: Vec<&PairRow> = rows.values().filter(|r| r.confirmed).collect();
    q.sort_by(|x, y| y.position.0.cmp(&x.position.0).then(unordered(x.w1, x.w2).cmp(&unordered(y.w1, y.w2))));
    // each confirmed pair, with its two registration times
    let p: BTreeMap<(Address, Address), (Option<u64>, Option<u64>)> =
        q.iter().map(|r| (unordered(r.w1, r.w2), (r.t1, r.t2))).collect();
    // both directions of the link registered at or after activation
    let fresh = |a: Address, b: Address| match p.get(&unordered(a, b)) {
        Some((Some(x), Some(y))) => *x >= activation && *y >= activation,
        _ => false,
    };
    // canJoin: a confirmed link with every member; past the ungated size,
    // the group with `n` has a member whose links with all others are fresh
    let can_join = |c: &[Address], n: Address| {
        if !c.iter().all(|x| p.contains_key(&unordered(*x, n))) {
            return false;
        }
        if c.len() < ungated {
            return true;
        }
        let group: Vec<Address> = c.iter().copied().chain(std::iter::once(n)).collect();
        group.iter().any(|&m| group.iter().all(|&o| o == m || fresh(m, o)))
    };
    let mut used: BTreeSet<Address> = BTreeSet::new();
    let mut out: Vec<Vec<Address>> = Vec::new();
    while !q.is_empty() {
        let seed = q.remove(0);
        let (w1, w2) = (seed.w1, seed.w2);
        if used.contains(&w1) || used.contains(&w2) {
            continue;
        }
        let mut c = vec![w1, w2];
        let mut added = true;
        while c.len() < max_wallets && added {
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
                    if can_join(&c, n) {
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
    let mut wallets_of_p: BTreeSet<Address> = BTreeSet::new();
    for (a, b) in p.keys() {
        wallets_of_p.insert(*a);
        wallets_of_p.insert(*b);
    }
    for w in wallets_of_p {
        if !used.contains(&w) {
            out.push(vec![w]);
        }
    }
    out
}

/// The cluster map at `B` (§6.4) with identity keys (§6.5).
#[derive(Clone, Debug, Default)]
pub struct ClusterMap {
    /// Every cluster of §6.3, members sorted ascending.
    pub clusters: Vec<Vec<Address>>,
    index: BTreeMap<Address, usize>,
}

impl ClusterMap {
    pub fn build(events: &[DelegationEvent], reg: &Registry, cutoff_block: u64, cutoff_timestamp: u64) -> Result<Self, String> {
        let kept = kept_events(events, reg, cutoff_block, cutoff_timestamp)?;
        let rows = pair_state(&kept);
        Ok(Self::of_clusters(clusters(&rows, reg)))
    }

    /// The cluster map of `source` (§6.0): [`ClusterMap::build`] for the
    /// events up to `B`; for the events up to `F`, §6.1's checks over every
    /// event in blocks `<= B` and §6.2-§6.3 over the kept events in blocks
    /// `<= F`; for the membership, the same checks and the membership's
    /// identities (§6.6).
    pub fn of_source(
        source: &Source,
        events: &[DelegationEvent],
        reg: &Registry,
        cutoff_block: u64,
        cutoff_timestamp: u64,
    ) -> Result<Self, String> {
        match source {
            Source::Events => Self::build(events, reg, cutoff_block, cutoff_timestamp),
            Source::EventsThrough(f) => {
                let kept = kept_events(events, reg, cutoff_block, cutoff_timestamp)?;
                let through: Vec<DelegationEvent> = kept.into_iter().filter(|e| e.position.0 <= *f).collect();
                Ok(Self::of_clusters(clusters(&pair_state(&through), reg)))
            }
            Source::Membership(sets) => {
                // the events no longer group, but §3.1's and §4.2's checks
                // still cover every one in blocks `<= B` (vector 118)
                kept_events(events, reg, cutoff_block, cutoff_timestamp)?;
                Self::of_membership(sets, reg)
            }
        }
    }

    /// §6.6: the clusters of a membership. Each identity's wallets must be
    /// strictly ascending and at least one, the identities strictly
    /// ascending by their first wallet, and no wallet in two of them, or the
    /// input is invalid. A sink is never consolidated: it leaves its
    /// identity and is alone. An identity of two or more wallets after that
    /// is a cluster; every other wallet is alone. The cluster size is not
    /// bounded here (the chain bounds it).
    pub fn of_membership(sets: &[Vec<Address>], reg: &Registry) -> Result<Self, String> {
        let mut seen: BTreeSet<Address> = BTreeSet::new();
        let mut last_first: Option<Address> = None;
        let mut list: Vec<Vec<Address>> = Vec::new();
        for set in sets {
            let Some(first) = set.first() else {
                return Err("input invalid: an identity of the membership has no wallet (P26 §6.6)".into());
            };
            if last_first.is_some_and(|l| l >= *first) {
                return Err("input invalid: the membership's identities are not ascending by first wallet (P26 §6.6)".into());
            }
            if !set.windows(2).all(|w| w[0] < w[1]) {
                return Err(format!("input invalid: identity {first}'s wallets are not strictly ascending (P26 §6.6)"));
            }
            if let Some(w) = set.iter().find(|w| !seen.insert(**w)) {
                return Err(format!("input invalid: wallet {w} is in two identities of the membership (P26 §6.6)"));
            }
            last_first = Some(*first);
            let cluster: Vec<Address> = set.iter().filter(|w| !reg.is_sink(w)).copied().collect();
            if cluster.len() > 1 {
                list.push(cluster);
            }
        }
        Ok(Self::of_clusters(list))
    }

    /// The map of `list`, each cluster sorted ascending.
    fn of_clusters(mut list: Vec<Vec<Address>>) -> Self {
        let mut index = BTreeMap::new();
        for (i, c) in list.iter_mut().enumerate() {
            c.sort();
            for w in c.iter() {
                index.insert(*w, i);
            }
        }
        ClusterMap { clusters: list, index }
    }

    /// The wallets of `w`'s identity, ascending; `[w]` outside every pair.
    pub fn members(&self, w: &Address) -> Vec<Address> {
        match self.index.get(w) {
            Some(&i) => self.clusters[i].clone(),
            None => vec![*w],
        }
    }

    /// `cluster(a) = cluster(b)` of §7.1.
    pub fn same_cluster(&self, a: &Address, b: &Address) -> bool {
        a == b || matches!((self.index.get(a), self.index.get(b)), (Some(x), Some(y)) if x == y)
    }

    /// Identity key: lowercase addresses sorted and joined with `-` (§6.5).
    pub fn identity_key(&self, w: &Address) -> String {
        self.members(w).iter().map(|a| a.to_string()).collect::<Vec<_>>().join("-")
    }
}
