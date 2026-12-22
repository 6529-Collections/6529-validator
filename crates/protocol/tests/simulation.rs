//! A deterministic multi-node simulation of two cycles (P53 §17 M4).
//!
//! Cycle N: grants for 18 accounts (6529Research among them, outside the
//! cap: D148), votes for one root from most of them, a
//! minority root, a grant that takes effect only after B_N, a vote after
//! the tolerance, a revoked grant, a pooled key, a tie between two wallets,
//! a lease from an earlier vote, and an equivocation. Three nodes receive
//! the gossip in different orders, one of them missing votes until it
//! merges. The equivocation is the fault of the account that each node's
//! own Roster_N lists for the key, once the node has built it. Every
//! certificate verifies with real BLS aggregation.
//!
//! Cycle N+1: the late grant counts, the equivocating account is excluded
//! (30 cycles, D113), and its certificate lists it. A later incident climbs
//! the ladder.

mod common;

use commit::tdh::{cid, CycleHeader};
use common::{bls, grant, header, vote_sig, wallet, Rng};
use keys::bls::SecretKey;
use keys::digests::SourceClass;
use keys::provisional::{BPS, CAP_BPS};
use keys::{Address, B32};
use protocol::cap::GroupSet;
use protocol::ce::TopLevel;
use protocol::certificate::{
    agreement, assemble, assemble_cycle, held_roots, merge, verify_with_local_roster, CertContext, FetchedVotes, Level,
    MergeOutcome,
};
use protocol::exclusion::{
    fault_accounts, grant_keys_of, named_key, EvidenceError, EvidencePool, ExclusionBook, FaultAccount, Recorded,
    JOIN_MARGIN_CYCLES,
};
use protocol::grants::{resolve_cycle, resolve_cycle_with, validate_grant, GrantBook, NoGrant, Resolved};
use protocol::lease::LeaseBook;
use protocol::messages::{cycle_root, flags, set_bits, Certificate, Evidence, Grant, Roster, Vote};
use protocol::roster::{build_roster, RosterBuild, RosterInputs};
use protocol::votes::{validate_vote, Inserted, VoteError, VoteSet};
use protocol::window::Window;
use std::collections::{BTreeMap, BTreeSet};

const N: u32 = 20_737;

struct Account {
    name: &'static str,
    secret: [u8; 32],
    wallets: Vec<Address>,
    cid: B32,
    weight: u64,
    keys: Vec<SecretKey>,
    shares: Vec<u16>,
}

fn addr(s: &str) -> Address {
    Address(keys::hex::decode_fixed::<20>(s).unwrap())
}

fn account(name: &'static str, weight: u64, nkeys: usize, extra_wallet: Option<Address>) -> Account {
    let (secret, own) = wallet(name);
    let mut wallets = vec![own];
    wallets.extend(extra_wallet);
    wallets.sort();
    let keys: Vec<SecretKey> = (0..nkeys).map(|i| bls(&format!("{} key {}", name, i))).collect();
    let shares = match nkeys {
        2 => vec![7_000, 3_000],
        n => vec![1; n],
    };
    Account { name, secret, cid: cid(&wallets).unwrap(), wallets, weight, keys, shares }
}

/// Everything every node derives from Ethereum: weights, clusters, headers.
struct World {
    nid: B32,
    rd: B32,
    accounts: Vec<Account>,
    identity_tdh: BTreeMap<B32, u64>,
    identity_wallets: BTreeMap<B32, Vec<Address>>,
    prev: CycleHeader,
    a: CycleHeader,
    b: CycleHeader,
    next: CycleHeader,
    grants: Vec<Grant>,
}

impl World {
    fn acct(&self, name: &str) -> &Account {
        self.accounts.iter().find(|a| a.name == name).unwrap()
    }

    fn total(&self) -> u64 {
        self.identity_tdh.values().sum()
    }
}

fn world() -> World {
    let nid = keys::provisional::network_id();
    let rd = keys::provisional::registry_domain();
    let fund = addr("0x8ba68cfe71550efc8988d81d040473709b7f9218");
    let museum = addr("0xb7d6ed1d7038bab3634ee005fa37b925b11e9b13");
    let research = addr("0x32b8bce7cf8c6203a841b0d08bde5ae89f0af103");
    let accounts = vec![
        account("whale", 5_000_000, 2, None),
        account("research", 3_000_000, 1, Some(research)),
        account("a1", 1_000_000, 1, None),
        account("a2", 900_000, 1, None),
        account("a3", 800_000, 1, None),
        account("a4", 700_000, 1, None),
        account("tardy", 600_000, 1, None),
        account("fund", 400_000, 1, Some(fund)),
        account("museum", 300_000, 1, Some(museum)),
        account("late", 200_000, 1, None),
        account("minority", 150_000, 1, None),
        account("equivocator", 250_000, 2, None),
        account("idle", 120_000, 1, None),
        account("stale", 110_000, 1, None),
        account("revoked", 100_000, 1, None),
        account("pool1", 90_000, 1, None),
        account("pool2", 90_000, 0, None),
        account("tie", 80_000, 1, Some(wallet("tie second").1)),
    ];
    let identity_tdh = accounts.iter().map(|a| (a.cid, a.weight)).collect();
    let identity_wallets = accounts.iter().map(|a| (a.cid, a.wallets.clone())).collect();
    let total: u64 = accounts.iter().map(|a| a.weight).sum();
    let prev = header(N - 1, "A", total);
    let a = header(N, "A", total);
    let b = header(N, "B", total);
    let next = header(N + 1, "A", total);
    let b_n = a.cutoff_number;

    let mut grants = Vec::new();
    let shared = bls("pooled shared key");
    for acc in &accounts {
        let keys: Vec<(&SecretKey, u16)> = acc.keys.iter().zip(&acc.shares).map(|(k, s)| (k, *s)).collect();
        match acc.name {
            "late" => grants.push(grant(&acc.secret, 1, b_n + 1, &keys, &rd)),
            "revoked" => {
                grants.push(grant(&acc.secret, 1, b_n - 100, &keys, &rd));
                grants.push(grant(&acc.secret, 2, b_n - 50, &[], &rd));
            }
            "pool1" => grants.push(grant(&acc.secret, 1, b_n - 10, &[(&shared, 5_000), (&acc.keys[0], 5_000)], &rd)),
            "pool2" => grants.push(grant(&acc.secret, 1, b_n - 10, &[(&shared, 1)], &rd)),
            "tie" => {
                let (s2, _) = wallet("tie second");
                grants.push(grant(&acc.secret, 1, b_n - 10, &keys, &rd));
                grants.push(grant(&s2, 1, b_n - 10, &keys, &rd));
            }
            _ => grants.push(grant(&acc.secret, 1, b_n - 1_000, &keys, &rd)),
        }
    }
    World { nid, rd, accounts, identity_tdh, identity_wallets, prev, a, b, next, grants }
}

/// One node's own view.
struct Node {
    grants: GrantBook,
    lease: LeaseBook,
    exclusions: ExclusionBook,
    votes: BTreeMap<u32, VoteSet>,
    evidence: EvidencePool,
    /// This node's own roster of each cycle it built one for.
    rosters: BTreeMap<u32, Roster>,
    /// Evidence kept whose named cycle's roster this node has not built yet,
    /// with the cycle it arrived in.
    pending: Vec<(Evidence, u32)>,
    rejected: Vec<(String, VoteError)>,
}

impl Node {
    fn new(w: &World) -> Self {
        Node {
            grants: GrantBook::new(),
            lease: LeaseBook::new(),
            exclusions: ExclusionBook::new(),
            votes: BTreeMap::new(),
            evidence: EvidencePool::new(w.nid),
            rosters: BTreeMap::new(),
            pending: Vec::new(),
            rejected: Vec::new(),
        }
    }
}

/// No votes fetched by sync.
fn no_fetch() -> FetchedVotes {
    FetchedVotes::new(N)
}

impl Node {
    fn receive_grants(&mut self, w: &World) {
        for g in &w.grants {
            // Gossip is CE bytes; decode what arrives.
            let g = Grant::decode(&g.encode().unwrap()).unwrap();
            let v = validate_grant(&g, &w.rd, true).unwrap();
            self.grants.insert(v);
        }
    }

    fn resolve(&self, w: &World, day: u32, b_n: u64) -> Resolved {
        resolve_cycle(&self.grants, day, &w.identity_wallets, b_n)
    }

    /// Receive one vote at `receipt`, during local cycle `today`.
    fn receive_vote(&mut self, w: &World, resolved: &Resolved, vote: &Vote, receipt: u64, today: u32, who: &str) {
        let vote = Vote::decode(&vote.encode().unwrap()).unwrap();
        let window = Window::normal(vote.cycle_day);
        match validate_vote(&vote, &w.nid, &window, resolved, &self.exclusions, receipt) {
            Err(e) => self.rejected.push((who.to_string(), e)),
            Ok(av) => {
                self.lease.record(av.cid(), vote.cycle_day);
                let set = self.votes.entry(vote.cycle_day).or_insert_with(|| VoteSet::new(vote.cycle_day));
                if let Inserted::Equivocation(e) = set.insert(av).unwrap() {
                    assert_eq!(self.receive_evidence(w, &e, Some(resolved), today), Ok(true));
                }
            }
        }
    }

    /// Receive evidence during local cycle `today`, from a vote it holds or
    /// from gossip. `resolved` is the named cycle's resolution, if the node
    /// holds it.
    fn receive_evidence(
        &mut self,
        w: &World,
        e: &Evidence,
        resolved: Option<&Resolved>,
        today: u32,
    ) -> Result<bool, EvidenceError> {
        // Gossiped as CE bytes: the first valid piece for its key and cycle
        // is kept and forwarded, and none naming a later cycle than today
        // (P53 §13.1), nor one for a key the named cycle does not list as
        // the node holds it.
        let e = Evidence::decode(&e.encode().unwrap()).unwrap();
        let named = named_key(self.rosters.get(&e.cycle_day()), resolved, &e.key_id());
        let kept = self.evidence.insert(e.clone(), named.as_ref(), today)?;
        if kept {
            self.pending.push((e, today));
            self.settle(w);
        }
        Ok(kept)
    }

    /// Whose fault (P53 §13.1): the account that the named cycle's roster,
    /// this node's own, lists for the key. Evidence naming a cycle whose
    /// roster the node has not built yet (the current one, before its
    /// window closes) waits for it, and keeps the cycle it arrived in.
    fn settle(&mut self, w: &World) {
        for (e, arrival) in std::mem::take(&mut self.pending) {
            let Some(roster) = self.rosters.get(&e.cycle_day()) else {
                self.pending.push((e, arrival));
                continue;
            };
            let accounts = fault_accounts(&e, roster, &w.nid).unwrap();
            assert_eq!(accounts.len(), 1);
            for cid in accounts {
                // VA8 and I5: the grant's keys and the account's wallets as
                // the named cycle shows them.
                let fa = FaultAccount {
                    grant_keys: grant_keys_of(roster, &cid, &self.grants),
                    wallets: w.identity_wallets[&cid].clone(),
                };
                self.exclusions.record_with(cid, e.key_id(), e.cycle_day(), arrival, &fa);
            }
        }
    }

    /// Build this node's Roster_N, keep it, and settle the evidence that
    /// waited for it.
    fn build(&mut self, w: &World, day: u32, basis: B32, resolved: &Resolved) -> RosterBuild {
        let b = self.roster(w, day, basis, resolved);
        self.rosters.insert(day, b.roster.clone());
        self.settle(w);
        b
    }

    fn roster(&self, w: &World, day: u32, basis: B32, resolved: &Resolved) -> RosterBuild {
        build_roster(&RosterInputs {
            cycle_day: day,
            weight_basis: basis,
            identity_tdh: &w.identity_tdh,
            identity_wallets: &w.identity_wallets,
            resolved,
            lease: &self.lease,
            exclusions: &self.exclusions,
            groups: &GroupSet::d115(),
        })
        .unwrap()
    }
}

fn vote(w: &World, sk: &SecretKey, day: u32, root: B32, class: SourceClass, grant_hash: B32) -> Vote {
    Vote {
        cycle_day: day,
        cycle_root: root,
        source_class: class,
        key_id: sk.public_key().key_id(),
        grant_hash,
        signature: vote_sig(sk, &w.nid, day, &root, class),
    }
}

/// The grant hash an account's votes name: its latest grant.
fn grant_hash_of(w: &World, acc: &Account) -> B32 {
    let mine: Vec<&Grant> = w.grants.iter().filter(|g| acc.wallets.contains(&g.account)).collect();
    mine.iter().max_by_key(|g| g.auth_version).unwrap().grant_hash(&w.rd)
}

/// Every vote of cycle N, labelled by account, in a fixed order.
fn votes_n(w: &World) -> Vec<(&'static str, Vote, u64)> {
    let ra = cycle_root(&w.a, &w.nid);
    let rb = cycle_root(&w.b, &w.nid);
    let t = Window::normal(N).opens;
    let late_receipt = Window::normal(N).closes + 301;
    let mut out = Vec::new();
    for (i, acc) in w.accounts.iter().enumerate() {
        let gh = grant_hash_of(w, acc);
        let class = if i % 2 == 0 { SourceClass::OwnNode } else { SourceClass::Verified };
        let at = t + 900 + i as u64 * 60;
        match acc.name {
            "idle" | "stale" => {}
            "minority" => out.push((acc.name, vote(w, &acc.keys[0], N, rb, class, gh), at)),
            "tardy" => out.push((acc.name, vote(w, &acc.keys[0], N, ra, class, gh), late_receipt)),
            "equivocator" => {
                out.push((acc.name, vote(w, &acc.keys[0], N, ra, class, gh), at));
                out.push((acc.name, vote(w, &acc.keys[1], N, ra, class, gh), at));
                // The same key, a second root: a double vote.
                out.push((acc.name, vote(w, &acc.keys[0], N, rb, class, gh), at + 30));
            }
            "pool1" => {
                let shared = bls("pooled shared key");
                out.push(("pool1 shared", vote(w, &shared, N, ra, class, gh), at));
                out.push((acc.name, vote(w, &acc.keys[0], N, ra, class, gh), at));
            }
            "pool2" => {}
            _ => {
                for k in &acc.keys {
                    out.push((acc.name, vote(w, k, N, ra, class, gh), at));
                }
            }
        }
    }
    out
}

fn ctx<'a>(
    w: &World,
    build: &'a RosterBuild,
    ex: &'a ExclusionBook,
    roots: &'a BTreeSet<B32>,
    is_final: bool,
) -> CertContext<'a> {
    let window = Window::normal(build.cycle_day());
    CertContext {
        network_id: w.nid,
        build,
        network_tdh: w.prev.total_tdh,
        window,
        now: if is_final { window.final_at() } else { window.opens + 3_600 },
        exclusions: ex,
        held_roots: roots,
    }
}

/// Run both cycles; return every certificate's bytes, for the determinism
/// check.
fn run() -> Vec<Vec<u8>> {
    let w = world();
    let nid = w.nid;
    let root_a = cycle_root(&w.a, &nid);
    let root_b = cycle_root(&w.b, &nid);
    let basis_n = cycle_root(&w.prev, &nid);
    let headers: BTreeMap<B32, CycleHeader> = [(root_a, w.a.clone()), (root_b, w.b.clone())].into_iter().collect();
    let mut nodes: Vec<Node> = (0..3).map(|_| Node::new(&w)).collect();
    let mut out = Vec::new();

    // ---- grants, resolution, the lease's history ----
    for n in nodes.iter_mut() {
        n.receive_grants(&w);
        n.lease.record(w.acct("idle").cid, N - 3);
        n.lease.record(w.acct("stale").cid, N - 8);
    }
    let resolved = nodes[0].resolve(&w, N, w.a.cutoff_number);
    for n in &nodes[1..] {
        assert_eq!(n.resolve(&w, N, w.a.cutoff_number), resolved);
    }
    assert_eq!(resolved.unresolved.get(&w.acct("late").cid), Some(&NoGrant::None));
    assert_eq!(resolved.unresolved.get(&w.acct("revoked").cid), Some(&NoGrant::Revoked));
    assert_eq!(resolved.unresolved.get(&w.acct("tie").cid), Some(&NoGrant::Tie));
    assert_eq!(resolved.pooled.len(), 1);
    assert!(resolved.accounts[&w.acct("pool2").cid].keys.is_empty());
    assert_eq!(resolved.accounts[&w.acct("pool1").cid].keys.len(), 1);

    // ---- gossip of cycle N: three orders; node 2 misses a1 and a2 ----
    let all = votes_n(&w);
    for (i, node) in nodes.iter_mut().enumerate() {
        let mut order: Vec<usize> = (0..all.len()).collect();
        Rng(1_000 + i as u64).shuffle(&mut order);
        for j in order {
            let (who, v, at) = &all[j];
            if i == 2 && (*who == "a1" || *who == "a2") {
                continue;
            }
            node.receive_vote(&w, &resolved, v, *at, N, who);
        }
    }
    for node in &nodes {
        let rejected: BTreeMap<&str, &VoteError> = node.rejected.iter().map(|(w, e)| (w.as_str(), e)).collect();
        assert_eq!(rejected.get("late"), Some(&&VoteError::NotGranted));
        assert_eq!(rejected.get("revoked"), Some(&&VoteError::NotGranted));
        assert_eq!(rejected.get("tie"), Some(&&VoteError::NotGranted));
        assert_eq!(rejected.get("pool1 shared"), Some(&&VoteError::NotGranted));
        assert_eq!(rejected.get("tardy"), Some(&&VoteError::OutsideWindow));
        assert_eq!(node.evidence.len(), 1);
        let eq = w.acct("equivocator");
        assert!(node.evidence.contains(&eq.keys[0].public_key().key_id(), N));
        // Its fault waits for Roster_N.
        assert_eq!(node.pending.len(), 1);
        assert!(node.exclusions.incidents(&eq.cid).is_empty());
    }
    // Every node's evidence is the same bytes, whatever the order.
    assert_eq!(nodes[0].evidence, nodes[1].evidence);
    assert_eq!(nodes[0].evidence, nodes[2].evidence);

    // ---- rosters ----
    let builds: Vec<RosterBuild> = nodes.iter_mut().map(|n| n.build(&w, N, basis_n, &resolved)).collect();
    // Whose fault: the account Roster_N lists for the key, proven in N, the
    // cycle the evidence arrived in.
    for node in &nodes {
        let eq = w.acct("equivocator");
        assert!(node.pending.is_empty());
        assert_eq!(node.exclusions.incidents(&eq.cid).len(), 1);
        assert_eq!(node.exclusions.incidents(&eq.cid)[0].starts, N + 1);
        assert!(!node.exclusions.is_excluded(&eq.cid, N));
        assert!(node.exclusions.is_excluded(&eq.cid, N + 1));
    }
    // The lease saw the same votes on every node except a1 and a2 on node 2.
    assert_eq!(builds[0], builds[1]);
    let b0 = &builds[0];
    let on_roster = |name: &str| {
        let c = w.acct(name).cid;
        b0.roster.entries.iter().any(|e| e.cid == c)
    };
    for name in ["whale", "research", "a1", "a4", "fund", "museum", "minority", "equivocator", "idle", "pool1"] {
        assert!(on_roster(name), "{} should be on the roster", name);
    }
    for name in ["tardy", "late", "stale", "revoked", "pool2", "tie"] {
        assert!(!on_roster(name), "{} should not be on the roster", name);
    }
    assert!(!builds[2].roster.entries.iter().any(|e| e.cid == w.acct("a1").cid));
    assert!(!b0.cap_inactive);
    // Ten parties and 6529Research's group, an exempt party that counts
    // toward six (D148, D150).
    assert_eq!(b0.parties, 11);
    // The whale is capped, and counts at most 19.99% of the counted total.
    let whale = w.acct("whale");
    let counted_total: u64 = b0.counted.values().sum();
    assert!(b0.counted[&whale.cid] < whale.weight);
    assert!(b0.counted[&whale.cid] as u128 * BPS as u128 <= CAP_BPS as u128 * counted_total as u128);
    // 6529Research is outside the cap (D148): its whole weight counts, in W
    // too, above the whale's capped weight.
    let research = w.acct("research");
    assert_eq!(b0.counted[&research.cid], research.weight);
    assert!(b0.counted[&research.cid] > b0.counted[&whale.cid]);
    assert_eq!(b0.w, counted_total);
    // The Holdings group is under the cap: its members keep their weight.
    assert_eq!(b0.counted[&w.acct("fund").cid], 400_000);
    assert_eq!(b0.counted[&w.acct("museum").cid], 300_000);
    // The whale's two keys split 7:3 by largest remainder: the slices add
    // up to the counted weight (P53 §6.4).
    let whale_slices: Vec<u64> = b0.roster.entries.iter().filter(|e| e.cid == whale.cid).map(|e| e.weight).collect();
    assert_eq!(whale_slices.len(), 2);
    assert_eq!(whale_slices.iter().sum::<u64>(), b0.counted[&whale.cid]);
    assert_eq!(
        b0.raw_registered_tdh,
        ["whale", "research", "a1", "a2", "a3", "a4", "fund", "museum", "minority", "equivocator", "idle", "pool1"]
            .iter()
            .map(|n| w.acct(n).weight)
            .sum::<u64>()
    );
    // The Roster object round-trips and gives the same root.
    let rb = protocol::messages::Roster::decode(&b0.roster.encode().unwrap()).unwrap();
    assert_eq!(rb.root().unwrap(), (b0.root, b0.w));

    // ---- certificates ----
    let certs: Vec<Vec<Certificate>> = nodes
        .iter()
        .zip(&builds)
        .map(|(n, b)| {
            let roots = held_roots(b, &n.exclusions, &n.votes[&N], &[]);
            assemble_cycle(&ctx(&w, b, &n.exclusions, &roots, true), &headers, &n.votes[&N]).unwrap()
        })
        .collect();
    assert_eq!(certs[0], certs[1]);
    assert_eq!(certs[0].len(), 2);
    for c in &certs[0] {
        assert!(c.has(flags::SPLIT) && c.has(flags::FINAL) && !c.has(flags::CAP_INACTIVE));
        assert!(c.excluded_accounts.is_empty());
        let v = verify_with_local_roster(c, b0, &nid).unwrap();
        assert_eq!(Certificate::decode(&c.encode().unwrap()).unwrap(), *c);
        out.push(c.encode().unwrap());
        if v.cycle_root == root_a {
            assert_eq!(v.level, Level::Strong);
            // Both classes signed; their weights add up (P53 §9.4, §9.5).
            assert_eq!(v.class_weights.len(), 2);
            assert_eq!(v.class_weights.iter().map(|(_, w)| w).sum::<u64>(), c.signed_weight);
            // The equivocating key's votes are void; its account's other key
            // counts.
            let eq = w.acct("equivocator");
            let signers: Vec<B32> =
                c.groups.iter().flat_map(|g| set_bits(&g.bitfield)).map(|i| b0.roster.entries[i].key_id).collect();
            assert!(!signers.contains(&eq.keys[0].public_key().key_id()));
            assert!(signers.contains(&eq.keys[1].public_key().key_id()));
            assert!(!signers.contains(&w.acct("idle").keys[0].public_key().key_id()));
            assert_eq!(c.groups.len(), 2);
            assert!(c.raw_signed_tdh > 0 && c.raw_signed_tdh <= c.raw_registered_tdh);
            assert_eq!(c.network_tdh, w.total());
        } else {
            assert_eq!(v.cycle_root, root_b);
            assert_eq!(v.level, Level::Weak);
            assert_eq!(v.signing_accounts, 1);
        }
    }
    let agr = agreement(&certs[0], &nid).unwrap();
    assert_eq!((agr.root, agr.level, agr.split), (root_a, Level::Strong, true));

    // ---- node 2 merges node 0's certificate ----
    // Node 2's roster differs (it never saw a1 and a2, so they are not live
    // there): another view. It fetches the votes and catches up.
    let cert0_a = certs[0].iter().find(|c| c.root(&nid) == root_a).unwrap().clone();
    let cert2_a = certs[2].iter().find(|c| c.root(&nid) == root_a).unwrap().clone();
    assert_ne!(cert2_a.roster_root, cert0_a.roster_root);
    let roots2 = held_roots(&builds[2], &nodes[2].exclusions, &nodes[2].votes[&N], &[]);
    let c2 = ctx(&w, &builds[2], &nodes[2].exclusions, &roots2, true);
    assert!(matches!(merge(&c2, &cert2_a, &cert0_a, &nodes[2].votes[&N], &no_fetch()), MergeOutcome::Incompatible(_)));
    for (who, v, at) in &all {
        if *who == "a1" || *who == "a2" {
            nodes[2].receive_vote(&w, &resolved, v, *at, N, who);
        }
    }
    let b2 = nodes[2].roster(&w, N, basis_n, &resolved);
    assert_eq!(&b2, b0);
    let roots2 = held_roots(&b2, &nodes[2].exclusions, &nodes[2].votes[&N], &[]);
    let caught_up =
        assemble_cycle(&ctx(&w, &b2, &nodes[2].exclusions, &roots2, true), &headers, &nodes[2].votes[&N]).unwrap();
    assert_eq!(caught_up, certs[0]);

    // ---- merges against one roster: subset, disjoint, overlap ----
    let ex = &nodes[0].exclusions;
    // Node 0 holds votes for both roots: every certificate it assembles
    // for root A carries SPLIT.
    let roots0 = held_roots(b0, ex, &nodes[0].votes[&N], &[]);
    assert_eq!(roots0, [root_a, root_b].into_iter().collect());
    let c0 = ctx(&w, b0, ex, &roots0, false);
    let full = assemble(&c0, &w.a, &nodes[0].votes[&N]).unwrap().unwrap();
    assert!(full.has(flags::SPLIT) && !full.has(flags::FINAL));
    let mut halves = [VoteSet::new(N), VoteSet::new(N), VoteSet::new(N)];
    for (i, av) in nodes[0].votes[&N].votes().enumerate() {
        halves[i % 2].insert(av.clone()).unwrap();
        if i % 3 == 0 {
            halves[2].insert(av.clone()).unwrap();
        }
    }
    let part = |s: &VoteSet| assemble(&c0, &w.a, s).unwrap().unwrap();
    let (h0, h1, h2) = (part(&halves[0]), part(&halves[1]), part(&halves[2]));
    for h in [&h0, &h1, &h2] {
        verify_with_local_roster(h, b0, &nid).unwrap();
    }
    let held = &nodes[0].votes[&N];
    assert_eq!(merge(&c0, &full, &h0, held, &no_fetch()), MergeOutcome::KeepLocal);
    assert_eq!(merge(&c0, &h0, &full, held, &no_fetch()), MergeOutcome::Replace(full.clone()));
    assert_eq!(merge(&c0, &h0, &h1, held, &no_fetch()), MergeOutcome::Combined(full.clone()));
    assert!(matches!(merge(&c0, &h1, &h2, held, &no_fetch()), MergeOutcome::NeedVotes(ref k) if !k.is_empty()));
    let cert_b = certs[0].iter().find(|c| c.root(&nid) == root_b).unwrap();
    assert!(matches!(merge(&c0, &full, cert_b, held, &no_fetch()), MergeOutcome::Incompatible(_)));
    // A tampered aggregate does not verify, and a merge refuses it.
    let mut bad = h1.clone();
    bad.groups[0].aggregate = h0.groups[0].aggregate;
    assert!(verify_with_local_roster(&bad, b0, &nid).is_err());
    assert!(matches!(merge(&c0, &h0, &bad, held, &no_fetch()), MergeOutcome::Incompatible(_)));
    // A certificate assembled before the evidence arrived still has the
    // void vote. A merge subtracts that vote, which this node holds, and
    // takes the rest over (P53 §9.3); without the vote it fetches it first.
    let fresh = ExclusionBook::new();
    let mut pre_votes = VoteSet::new(N);
    for av in nodes[0].votes[&N].votes() {
        if av.vote().cycle_root == root_a {
            pre_votes.insert(av.clone()).unwrap();
        }
    }
    let pre = assemble(&ctx(&w, b0, &fresh, &roots0, false), &w.a, &pre_votes).unwrap().unwrap();
    verify_with_local_roster(&pre, b0, &nid).unwrap();
    assert!(pre.signed_weight > full.signed_weight);
    let e0 = w.acct("equivocator").keys[0].public_key().key_id();
    assert_eq!(merge(&c0, &full, &pre, held, &no_fetch()), MergeOutcome::KeepLocal);
    assert_eq!(merge(&c0, &h0, &pre, held, &no_fetch()), MergeOutcome::Replace(full.clone()));
    assert_eq!(merge(&c0, &h0, &pre, &VoteSet::new(N), &no_fetch()), MergeOutcome::NeedVotes(vec![e0]));
    // A certificate checked against another roster fails.
    assert!(verify_with_local_roster(&full, &builds[2], &nid).is_err());

    // ---- cycle N+1 ----
    let n1 = N + 1;
    let resolved1 = nodes[0].resolve(&w, n1, w.next.cutoff_number);
    assert!(resolved1.accounts.contains_key(&w.acct("late").cid));
    let root_next = cycle_root(&w.next, &nid);
    let t1 = Window::normal(n1).opens + 1_200;
    for (i, acc) in w.accounts.iter().enumerate() {
        if ["idle", "stale", "pool2", "pool1"].contains(&acc.name) {
            continue;
        }
        let gh = grant_hash_of(&w, acc);
        for k in &acc.keys {
            let v = vote(&w, k, n1, root_next, SourceClass::OwnNode, gh);
            for node in nodes.iter_mut() {
                node.receive_vote(&w, &resolved1, &v, t1 + i as u64, n1, acc.name);
            }
        }
    }
    let eq = w.acct("equivocator");
    for node in &nodes {
        let excluded =
            node.rejected.iter().filter(|(who, e)| who == "equivocator" && *e == VoteError::Excluded).count();
        assert_eq!(excluded, 2);
    }
    let build1 = nodes[0].roster(&w, n1, root_a, &resolved1);
    assert!(build1.roster.entries.iter().any(|e| e.cid == w.acct("late").cid));
    assert!(build1.roster.entries.iter().any(|e| e.cid == w.acct("tardy").cid));
    assert!(!build1.roster.entries.iter().any(|e| e.cid == eq.cid));
    // idle voted at N-3: still live at N+1.
    assert!(build1.roster.entries.iter().any(|e| e.cid == w.acct("idle").cid));
    assert_eq!(build1.excluded, vec![eq.cid]);
    let h1s: BTreeMap<B32, CycleHeader> = [(root_next, w.next.clone())].into_iter().collect();
    let roots1 = held_roots(&build1, &nodes[0].exclusions, &nodes[0].votes[&n1], &[]);
    let certs1 =
        assemble_cycle(&ctx(&w, &build1, &nodes[0].exclusions, &roots1, true), &h1s, &nodes[0].votes[&n1]).unwrap();
    assert_eq!(certs1.len(), 1);
    let c = &certs1[0];
    assert!(!c.has(flags::SPLIT));
    assert_eq!(c.excluded_accounts, vec![eq.cid]);
    assert_eq!(c.weight_basis, root_a);
    let v = verify_with_local_roster(c, &build1, &nid).unwrap();
    assert_eq!(v.level, Level::Strong);
    out.push(c.encode().unwrap());

    // ---- the ladder: a second incident after the exclusion ends ----
    let mut ex = nodes[0].exclusions.clone();
    let first = ex.incidents(&eq.cid)[0];
    assert_eq!((first.step, first.length), (1, 30));
    // VA8: both keys of the equivocator's grant, the one that never double
    // voted too, are barred from the exclusion's start for good. After the
    // exclusion its old grant resolves to no valid key.
    for k in &eq.keys {
        assert!(!ex.is_barred(&eq.cid, &eq.wallets, &k.public_key().key_id(), N));
        assert!(ex.is_barred(&eq.cid, &eq.wallets, &k.public_key().key_id(), first.starts));
    }
    let back = resolve_cycle_with(&nodes[0].grants, first.ends(), &w.identity_wallets, w.next.cutoff_number, &ex);
    assert!(back.accounts[&eq.cid].keys.is_empty());
    assert_eq!(back.barred.len(), 2);
    // Proven during the exclusion: it names a cycle before its end and joins
    // the incident (P53 §13.1).
    assert_eq!(ex.record(eq.cid, [7; 32], N + 10, N + 10), Recorded::Joined(first));
    assert!(ex.is_void(N + 10, &[7; 32]));
    // Inside the 7-cycle margin after the end it still joins, and its votes
    // are void; from the end plus 7 on, a fault opens the next step.
    assert_eq!(ex.record(eq.cid, [7; 32], first.ends() + 5, first.ends() + 6), Recorded::Joined(first));
    assert!(ex.is_void(first.ends() + 5, &[7; 32]));
    let c = first.ends() + JOIN_MARGIN_CYCLES;
    let Recorded::Opened(second) = ex.record(eq.cid, [7; 32], c, c + 1) else { panic!() };
    assert_eq!((second.step, second.length, second.starts), (2, 365, c + 2));
    out
}

/// The verifier's probe P1 (P53 §13.1, "Offense history"). A key holder
/// gossips its own double vote for cycle N during N-1. A pool that kept it
/// would fill the slot for (keyId, N) with a fault the book ignores (it
/// names a later cycle than N-1), and drop the real evidence in N as a
/// duplicate, so the fault would never be recorded. The pool neither keeps
/// nor forwards evidence naming a cycle after the current one: in N the
/// double vote is proven and the account excluded from N+1.
#[test]
fn p1_evidence_gossiped_before_its_cycle_blocks_nothing() {
    let w = world();
    let mut node = Node::new(&w);
    node.receive_grants(&w);
    let resolved = node.resolve(&w, N, w.a.cutoff_number);
    let eq = w.acct("equivocator");
    let gh = grant_hash_of(&w, eq);
    let k0 = eq.keys[0].public_key().key_id();
    let early = |s: &str| keys::keccak256(format!("early {}", s).as_bytes());
    let piece = Evidence::new(
        vote(&w, &eq.keys[0], N, early("x"), SourceClass::OwnNode, gh),
        vote(&w, &eq.keys[0], N, early("y"), SourceClass::OwnNode, gh),
    )
    .unwrap();
    assert_eq!(node.receive_evidence(&w, &piece, None, N - 1), Err(EvidenceError::AfterCurrent));
    assert!(node.evidence.is_empty());
    assert!(node.exclusions.incidents(&eq.cid).is_empty());
    // In N the key double-votes in the open: the pool keeps that evidence
    // (receive_vote asserts it) and the fault is recorded.
    let t = Window::normal(N).opens + 900;
    for root in [cycle_root(&w.a, &w.nid), cycle_root(&w.b, &w.nid)] {
        let v = vote(&w, &eq.keys[0], N, root, SourceClass::OwnNode, gh);
        node.receive_vote(&w, &resolved, &v, t, N, "equivocator");
    }
    assert!(node.evidence.contains(&k0, N));
    node.build(&w, N, cycle_root(&w.prev, &w.nid), &resolved);
    let incidents = node.exclusions.incidents(&eq.cid);
    assert_eq!(incidents.len(), 1);
    assert_eq!((incidents[0].proven, incidents[0].starts), (N, N + 1));
    assert!(node.exclusions.is_excluded(&eq.cid, N + 1) && node.exclusions.is_void(N, &k0));
    // The early piece, offered again now, finds the slot taken.
    assert_eq!(node.receive_evidence(&w, &piece, Some(&resolved), N), Ok(false));
}

#[test]
fn two_cycles_on_three_nodes() {
    let first = run();
    // Deterministic: the same certificates, byte for byte, on a rerun.
    assert_eq!(run(), first);
}
