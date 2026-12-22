//! The primitives every price rests on, each timed alone: a secp256k1
//! recovery, an Ed25519 verification, a keccak-256, a record read and a
//! write at the state's depth, the decode of the largest AccountPolicy,
//! a whole copy of the state (`State::copy_full`, its key index copied), and an
//! address account's weight over a 16-wallet cluster.

use std::hint::black_box;
use std::time::Instant;

use chain_exec::consensus::weight::address_weight;
use chain_exec::tdh::{HeldLists, Lists, TdhInputs, TdhLeaf};
use chain_exec::typed::{self, AccountPolicy};
use chain_state::keys;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::keccak256;
use chain_tx::sig::{recover_secp256k1, verify_ed25519};
use serde_json::{json, Value as Json};

use crate::harness::{time, us, Stats};
use crate::world::*;

pub struct Prim {
    pub name: &'static str,
    /// Operations per timed run; the stats are per run.
    pub per_run: u64,
    pub stats: Stats,
}

impl Prim {
    pub fn each_ns(&self) -> f64 {
        self.stats.median() as f64 / self.per_run as f64
    }

    pub fn json(&self) -> Json {
        json!({
            "name": self.name,
            "perRun": self.per_run,
            "time": self.stats.json(),
            "nsEachMedian": self.each_ns(),
            "nsEachWorst": self.stats.worst() as f64 / self.per_run as f64,
        })
    }

    pub fn print(&self) {
        println!(
            "primitive: {:<52} {:>10.2} us each (worst {:>10.2})",
            self.name,
            us(self.stats.median()) / self.per_run as f64,
            us(self.stats.worst()) / self.per_run as f64
        );
    }
}

pub fn run_all(w: &mut World, reps: usize) -> Vec<Prim> {
    let mut out = Vec::new();
    let n = 200u64;
    let wl = wallet("prim", 0);
    let digests: Vec<[u8; 32]> = (0..n).map(|i| h32("prim digest", i)).collect();
    let sigs: Vec<[u8; 65]> = digests.iter().map(|d| wl.sign(d)).collect();
    let (st, _) = time(reps, || {
        for (d, s) in digests.iter().zip(&sigs) {
            black_box(recover_secp256k1(d, s).unwrap());
        }
    });
    out.push(Prim { name: "secp256k1 recovery (k256)", per_run: n, stats: st });

    let k = ed_key("prim", 0);
    let pk = k.public_key();
    let esigs: Vec<[u8; 64]> = digests.iter().map(|d| k.sign(d)).collect();
    let (st, _) = time(reps, || {
        for (d, s) in digests.iter().zip(&esigs) {
            black_box(verify_ed25519(&pk, d, s)).unwrap();
        }
    });
    out.push(Prim { name: "Ed25519 verification (ZIP-215)", per_run: n, stats: st });

    let buf = [7u8; 96];
    let (st, _) = time(reps, || {
        for i in 0..10_000u32 {
            black_box(keccak256(&[&buf[..], &i.to_be_bytes()].concat()));
        }
    });
    out.push(Prim { name: "keccak-256 of 100 bytes", per_run: 10_000, stats: st });

    // Reads of filler principals spread over the tree.
    let ks: Vec<Vec<u8>> =
        (0..1_000).map(|i| keys::principal(&h32("filler principal", (i * 7_919) % w.filler))).collect();
    let (st, _) = time(reps, || {
        for k in &ks {
            black_box(w.s.get(k).unwrap());
        }
    });
    out.push(Prim { name: "state read of a present record", per_run: ks.len() as u64, stats: st });
    let absent: Vec<Vec<u8>> = (0..1_000).map(|i| keys::principal(&h32("absent principal", i))).collect();
    let (st, _) = time(reps, || {
        for k in &absent {
            black_box(w.s.get(k).unwrap());
        }
    });
    out.push(Prim { name: "state read of an absent record", per_run: absent.len() as u64, stats: st });

    // A write applied to full state, its root included: new records, each
    // deleted again untimed.
    let fresh: Vec<Vec<u8>> = (0..1_000).map(|i| keys::receivable(&addr("prim fresh", i))).collect();
    let mut st = Stats::default();
    for i in 0..=reps {
        let t = Instant::now();
        for k in &fresh {
            chain_state::records::write(&mut w.s, k, vec![]).unwrap();
        }
        black_box(w.s.roots());
        let ns = t.elapsed().as_nanos() as u64;
        for k in &fresh {
            w.s.delete(k).unwrap();
        }
        if i > 0 {
            st.ns.push(ns);
        }
    }
    out.push(Prim { name: "state write of a new record, with the root", per_run: fresh.len() as u64, stats: st });

    // The largest AccountPolicy: a policy in force and a pending one.
    let ms: Vec<[u8; 20]> = (0..16).map(|i| addr("prim member", i)).collect();
    let pol = heavy_policy(&ms, &w.rules);
    let rec = AccountPolicy {
        policy: pol.clone(),
        pending: Some(typed::PendingPolicy { kind: 1, policy: pol, applies_at_ms: NOW }),
        seq: 1,
    };
    let pkey = keys::account_policy(&h32("prim account", 0));
    typed::put(&mut w.s, &pkey, &rec).unwrap();
    let (st, _) = time(reps, || {
        for _ in 0..100 {
            black_box(typed::get::<AccountPolicy, _>(&w.s, &pkey).unwrap());
        }
    });
    w.s.delete(&pkey).unwrap();
    out.push(Prim { name: "read and decode of a 4 KB AccountPolicy", per_run: 100, stats: st });

    // A whole copy of the state, then its first write: `State::copy_full`
    // copies the key index whole, O(keys), the cost a node would pay per
    // block if it copied its state to apply the block. State is not Clone;
    // the copy is timed with the write.
    let mut st = Stats::default();
    let k0 = keys::receivable(&addr("prim clone", 0));
    for i in 0..=reps.min(5) {
        let t = Instant::now();
        let mut c = w.s.copy_full();
        chain_state::records::write(&mut c, &k0, vec![]).unwrap();
        let ns = t.elapsed().as_nanos() as u64;
        drop(c);
        if i > 0 {
            st.ns.push(ns);
        }
    }
    out.push(Prim {
        name: "a whole copy of the state, then a write (copy_full: the key index copied)",
        per_run: 1,
        stats: st,
    });

    // The same write through a block overlay over the state, which is not
    // copied: the block's roots from the trees alone (`prepare`), then the
    // commit, which updates the one key index in place.
    let mut st = Stats::default();
    for i in 0..=reps {
        let t = Instant::now();
        let mut o = chain_state::BlockOverlay::new(&w.s);
        chain_state::records::write(&mut o, &k0, vec![]).unwrap();
        let p = o.prepare().unwrap();
        black_box(p.roots());
        w.s.commit(p).unwrap();
        let ns = t.elapsed().as_nanos() as u64;
        w.s.delete(&k0).unwrap();
        if i > 0 {
            st.ns.push(ns);
        }
    }
    out.push(Prim { name: "the same write through a block overlay: roots, then commit", per_run: 1, stats: st });

    // An address account's weight (8.1, identity weight) for a wallet of a
    // 16-wallet cluster, through chain-exec's own
    // consensus::weight::address_weight: its leaf's identityTDH, one read
    // from the day's held wallet list. Then the cluster's 16 leaves in one
    // read by cid (`TdhInputs::cluster`), what the weight read before
    // identity weight, and what the scan's and check 9's 7,400 RU ([L]
    // 1,000) price (8.1). The list
    // holds 1,000,000 one-wallet clusters around 2,000 clusters of 16; each
    // run weighs one wallet of each of 1,000 of them.
    const CLUSTERS: u64 = 2_000;
    let mut leaves: Vec<TdhLeaf> = (0..1_000_000u64)
        .map(|i| TdhLeaf {
            wallet: addr("weight filler", i),
            cid: h32("weight filler", i),
            identity_tdh: 7,
            wallet_tdh: 7,
            wallet_count: 1,
        })
        .collect();
    let mut members: Vec<Vec<[u8; 20]>> = Vec::new();
    for c in 0..CLUSTERS {
        let cid = h32("weight cluster", c);
        let ws: Vec<[u8; 20]> = (0..16).map(|j| addr("weight member", c * 16 + j)).collect();
        for (j, a) in ws.iter().enumerate() {
            leaves.push(TdhLeaf {
                wallet: *a,
                cid,
                identity_tdh: 1 << 40,
                wallet_tdh: (1 << 30) + j as u64,
                wallet_count: 16,
            });
        }
        members.push(ws);
    }
    leaves.sort_by_key(|l| l.wallet);
    let mut held = HeldLists::new();
    let day = held.insert_lists(DAY, Lists { leaves, ..Lists::default() }).unwrap();
    let picks: Vec<&Vec<[u8; 20]>> = (0..1_000u64).map(|i| &members[((i * 7_919) % CLUSTERS) as usize]).collect();
    let (st, _) = time(reps, || {
        for (i, ws) in picks.iter().enumerate() {
            black_box(address_weight(&held, &day, &ws[i % 16]).unwrap());
        }
    });
    out.push(Prim {
        name: "address account weight, a wallet of a 16-wallet cluster (its leaf)",
        per_run: picks.len() as u64,
        stats: st,
    });
    let (st, _) = time(reps, || {
        for (i, ws) in picks.iter().enumerate() {
            let lf = held.leaf(&day, &ws[i % 16]).unwrap().unwrap();
            black_box(held.cluster(&day, &lf.cid).unwrap());
        }
    });
    out.push(Prim {
        name: "a 16-wallet cluster's leaves, one read by cid (the weight's read before identity weight)",
        per_run: picks.len() as u64,
        stats: st,
    });
    out.extend(subsets(&ms, &w.rules, reps));
    out
}

/// POLICY_SET's subset charge (P61 1.9, 5.4): what it pays for, per subset
/// of the new members per class rule. The strengthening check of the
/// largest plain policy of 16 members against itself, which visits every
/// one of the 3 x 2^16 subsets (each set that meets a rule meets the old
/// one, so no rule stops early); a rule of ANY over 16 members, the
/// smallest rule; and the minimal-set rule (`shared::minimal_set_ok`), 17
/// evaluations of the heavy rule with all 16 members signing, step 9's
/// direct-mode check, per evaluation.
fn subsets(ms: &[[u8; 20]], rules: &chain_tx::rules::Rules, reps: usize) -> Vec<Prim> {
    use chain_tx::shared::{self, node, Policy, PolicyNode};
    let mut out = Vec::new();
    let heavy = heavy_policy(ms, rules);
    let (st, _) = time(reps, || {
        let s = shared::strengthening(&heavy, &heavy);
        assert!(s.strengthens);
        black_box(s);
    });
    out.push(Prim {
        name: "strengthening check, 16 members, 3 heavy rules: per subset per rule",
        per_run: 3 << 16,
        stats: st,
    });
    let any: Vec<PolicyNode> =
        (0..16u8).map(member_node).chain([PolicyNode::new(node::ANY, (0..16).collect(), vec![])]).collect();
    let small = Policy::from_rules(members_of(ms), vec![(1, any.clone()), (2, any)]);
    let (st, _) = time(reps, || {
        let s = shared::strengthening(&small, &small);
        assert!(s.strengthens);
        black_box(s);
    });
    out.push(Prim {
        name: "strengthening check, 16 members, 2 rules of ANY: per subset per rule",
        per_run: 2 << 16,
        stats: st,
    });
    let rule = heavy.rule(shared::class::POLICY).expect("a POLICY rule").nodes.to_vec();
    let (st, _) = time(reps, || {
        for _ in 0..100 {
            black_box(shared::minimal_set_ok(black_box(&rule), u16::MAX));
        }
    });
    out.push(Prim {
        name: "minimal-set rule, 16 signers, a heavy rule: per evaluation (17 a check)",
        per_run: 100 * 17,
        stats: st,
    });
    out
}
