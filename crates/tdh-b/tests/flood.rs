//! Pair-spam flood vectors (P52 §3.4, TM0): delegation events that build
//! large consolidation pair tables, through `compute_cycle`. The cluster pass
//! must give P26 §6.3's output and stay near-linear in the pairs.

use std::sync::mpsc;
use std::time::Duration;

use tdh_b::consolidation::{clusters_by_rescan, ClusterMap, ClusterRules};
use tdh_b::decode::{DelegationEvent, DelegationKind};
use tdh_b::primitives::Address;
use tdh_b::tdh::{compute_cycle, CycleInput, CycleResult};
use tdh_b::Registry;

const B: u64 = 26_165_481;
const T: u64 = 1_791_676_799;

/// Wallet `i` of group `g`: never a sink.
fn wallet(g: u8, i: u64) -> Address {
    let mut a = [0u8; 20];
    a[0] = 0x40 | g;
    a[12..].copy_from_slice(&i.to_be_bytes());
    Address(a)
}

/// Events in order, each at the next position, with the time `time`.
struct Events {
    reg: Registry,
    next: u64,
    out: Vec<DelegationEvent>,
    time: Option<u64>,
}

impl Events {
    /// Under `tdh-v1.4`, whose activation is after `T`: no registration is
    /// fresh, so no group has four wallets (P26 §6.3).
    fn new() -> Events {
        Events { reg: Registry::tdh_v1_4(), next: 0, out: Vec::new(), time: None }
    }

    fn push(&mut self, kind: DelegationKind, w1: Address, w2: Address) {
        self.next += 1;
        self.out.push(DelegationEvent {
            block: 1_000 + self.next / 100,
            tx_index: self.next % 100,
            log_index: self.next % 100,
            kind,
            w1,
            w2,
            collection: self.reg.memes,
            use_case: self.reg.consolidation_use_case,
            timestamp: self.time,
        });
    }

    /// Both directions registered: a confirmed pair.
    fn pair(&mut self, x: Address, y: Address) {
        self.push(DelegationKind::Register, x, y);
        self.push(DelegationKind::Register, y, x);
    }

    fn run(self) -> CycleResult {
        let input =
            CycleInput { cutoff_block: B, cutoff_timestamp: T, delegation_events: self.out, ..CycleInput::default() };
        compute_cycle(&input, &self.reg).expect("pair spam is a valid input")
    }
}

fn matching(ev: &mut Events, g: u8, m: u64) {
    for i in 0..m {
        ev.pair(wallet(g, 2 * i), wallet(g, 2 * i + 1));
    }
}

fn star(ev: &mut Events, g: u8, m: u64) {
    for i in 1..=m {
        ev.pair(wallet(g, 0), wallet(g, i));
    }
}

/// The result's clusters are P26 §6.3's, computed by the rescan as written.
fn assert_rescan_clusters(res: &CycleResult, reg: &Registry) {
    let want = ClusterMap::new(clusters_by_rescan(&res.pairs, ClusterRules::of(reg))).clusters;
    assert_eq!(res.clusters, want);
}

/// Every flood shape in one table, small enough for the rescan: a matching,
/// a star, a clique, one pair toggled thousands of times, one-sided
/// registrations that never confirm, and revocations of half the matching;
/// and, under a registry whose activation time is before `T`, a second
/// clique registered after it, which groups by four (P26 §6.3, D136).
#[test]
fn pair_spam_clusters_equal_the_rescan() {
    let mut ev = Events::new();
    ev.reg.consolidation_gate_activation_s = T - 1_000;
    let reg = ev.reg.clone();
    ev.time = Some(T - 10);
    for a in 0..21 {
        for b in a + 1..21 {
            ev.pair(wallet(6, a), wallet(6, b));
        }
    }
    ev.time = Some(T - 2_000);
    matching(&mut ev, 1, 1_000);
    star(&mut ev, 2, 1_000);
    for a in 0..25 {
        for b in a + 1..25 {
            ev.pair(wallet(3, a), wallet(3, b));
        }
    }
    let (x, y) = (wallet(4, 0), wallet(4, 1));
    for _ in 0..2_000 {
        ev.pair(x, y);
        ev.push(DelegationKind::Revoke, x, y);
    }
    ev.pair(x, y);
    for i in 0..1_000 {
        ev.push(DelegationKind::Register, wallet(5, i), wallet(5, i + 1));
    }
    for i in (0..1_000).step_by(2) {
        ev.push(DelegationKind::Revoke, wallet(1, 2 * i), wallet(1, 2 * i + 1));
    }
    let res = ev.run();
    assert_rescan_clusters(&res, &reg);
    // a revoked confirmed pair leaves an unconfirmed row; one-sided rows never
    // confirm; the old clique groups by three, the fresh one by four
    let multi = res.clusters.iter().filter(|c| c.len() > 1).count();
    assert_eq!(multi, 500 + 1 + 8 + 1 + 5);
    let old_or_fresh = |c: &Vec<Address>| c.iter().all(|w| w.0[0] != 0x46) || c.len() == 4 || c.len() == 1;
    assert!(res.clusters.iter().all(|c| c.len() <= 4 && old_or_fresh(c)));
    assert_eq!(res.clusters.iter().filter(|c| c.len() == 4).count(), 5);
    assert!(res.clusters.iter().flatten().all(|w| w.0[0] != 0x45), "one-sided pairs never cluster");
    // every wallet of a multi-wallet cluster has a record, with zero values
    let in_multi: usize = res.clusters.iter().filter(|c| c.len() > 1).map(Vec::len).sum();
    assert_eq!(res.wallets.len(), in_multi);
    assert!(res.wallets.values().all(|r| r.final_tdh == 0 && r.balance == 0));
    assert_eq!(res.identities.len(), multi);
}

/// P52 §3.4: 200,000 confirmed pairs (a matching and a star of 100,000 each,
/// 400,000 events) through the whole cycle. The rescan needs about 5 * 10^9
/// row inspections for the matching alone, some ten minutes in a debug build;
/// the indexed pass takes seconds.
#[test]
fn large_pair_spam_is_not_quadratic() {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let m = 100_000;
        let mut ev = Events::new();
        matching(&mut ev, 1, m);
        star(&mut ev, 2, m);
        let res = ev.run();
        let multi: Vec<&Vec<Address>> = res.clusters.iter().filter(|c| c.len() > 1).collect();
        let singles = res.clusters.len() - multi.len();
        let hub_cluster = vec![wallet(2, 0), wallet(2, m)];
        let ok = multi.len() == m as usize + 1
            && multi.contains(&&hub_cluster)
            && singles == m as usize - 1
            && res.wallets.len() == 2 * m as usize + 2
            && res.identities.len() == m as usize + 1;
        tx.send(ok).expect("receiver alive");
    });
    let ok = rx.recv_timeout(Duration::from_secs(120)).expect("a pair-spam cycle within the deadline");
    assert!(ok, "matching: a cluster per pair; star: the hub with its newest spoke, then singletons");
}
