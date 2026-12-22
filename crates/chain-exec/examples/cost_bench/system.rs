//! A block's system work at its budget (CHAIN-SPEC 5.1 step 1, 5.6-5.8):
//! the queue by item kind, the binding step's three phases, MERGE_WORK's
//! units, and the rating scan, each on the base state with its own
//! records, on full state and on a witness.
//!
//! Each runs under rule set L (`Rules::with_later_ops`), at its prices,
//! since only the later operations make this work: a queue item comes
//! from grants, handles, pending credits, proposals and holds, a binding
//! pass and MERGE_WORK from identities, a RatingTotal from ratings. Rule
//! version 1 runs none of them (its logs pin that: tests/v1_log.rs), and
//! its own system work, the settle, the class-S raise, the lapse sweep and
//! the roster's, is measured in settle.rs and roster.rs.

use std::collections::{BTreeMap, BTreeSet};

use chain_exec::bindings::{self, merge, step, Detail};
use chain_exec::handlers::proposal::{PROPOSAL_END, PROPOSAL_PURGE};
use chain_exec::items;
use chain_exec::numbers;
use chain_exec::params::DAY_MS;
use chain_exec::ratings::lists::{self, RatingKey, REP};
use chain_exec::ratings::scan;
use chain_exec::tdh::{HeldLists, Lists, TdhLeaf};
use chain_exec::typed::{
    self, AddressBinding, ApprovalAt, BindingScan, Capability, Handle, Hold, MergeDueAt, MergeDueQueue, MergeWork,
    MergeWorkKeyed, Nonce, Pending, PendingCount, Principal, Proposal, ProposalCount, RatingScan, SessionKey, TdhDay,
};
use chain_exec::{Env, ExecError, Params};
use chain_state::keys::{self, HolderKind, APPROVER_CLUSTER, APPROVER_PRINCIPAL};
use chain_state::queue::{self, Item, EXPIRY};
use chain_state::state::{Diff, StateView, StateWrite};
use chain_state::{records, Overlay, Recorder, State};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::ids;
use chain_tx::ops::GRANTEE_KEY;
use serde_json::{json, Value as Json};

use crate::harness::{ms, per_ru, time, Stats};
use crate::world::*;

type Step = Box<dyn Fn(&mut dyn StateWrite, &Env<'_>) -> Result<u64, ExecError>>;

struct Scenario {
    name: String,
    worst: String,
    s: State,
    held: HeldLists,
    params: Params,
    run: Step,
}

pub struct SysResult {
    /// Its index among the scenarios, so a block can build it again.
    pub index: usize,
    pub name: String,
    /// The rule set it ran under: rule set L for every scenario here, since
    /// only the later operations make its work (above), but the chain's
    /// queue of merges and the scan's hook, which run under native
    /// membership (`rv10_params`).
    pub rule_set: chain_tx::rules::RuleSetKind,
    pub worst: String,
    pub ru: u64,
    pub writes: usize,
    /// The keys it read, by whether the state held them, and what they come
    /// to at its rule set's read prices.
    pub reads: crate::harness::Reads,
    pub read_ru: u64,
    pub full: Stats,
    pub commit: Stats,
    pub witness_bytes: usize,
    pub witness_decode: Stats,
    pub witness: Stats,
}

impl SysResult {
    pub fn json(&self) -> Json {
        let wt = self.witness_decode.median() + self.witness.median();
        json!({
            "name": self.name,
            "ruleSet": crate::ops::rule_set_name(self.rule_set),
            "worstCase": self.worst,
            "ru": self.ru,
            "keysWritten": self.writes,
            "presentReads": self.reads.present,
            "absentReads": self.reads.absent,
            "readRu": self.read_ru,
            // Its RU less its reads at the rule set's prices: its compute,
            // and the writes a rule set prices (rule version 1's system
            // writes are outside RU, 5.4).
            "computeRu": self.ru as i64 - self.read_ru as i64,
            "full": self.full.json(),
            "commit": self.commit.json(),
            "nsPerRuMedian": per_ru(self.full.median(), self.ru),
            "nsPerRuWorst": per_ru(self.full.worst(), self.ru),
            "witness": {
                "bytes": self.witness_bytes,
                "decode": self.witness_decode.json(),
                "run": self.witness.json(),
                "totalMedianNs": wt,
                "nsPerRuMedian": per_ru(wt, self.ru),
            },
        })
    }

    pub fn print(&self) {
        println!(
            "system: {:<44} {:<2} ru {:>7} | {:>8.2} ms (worst {:>8.2}) | {:>6.1} ns/RU | commit {:>6.2} ms | witness {:>8} B \
             {:>8.2} ms | {} writes",
            self.name,
            crate::ops::rule_set_name(self.rule_set),
            self.ru,
            ms(self.full.median()),
            ms(self.full.worst()),
            per_ru(self.full.median(), self.ru),
            ms(self.commit.median()),
            self.witness_bytes,
            ms(self.witness_decode.median() + self.witness.median()),
            self.writes,
        );
    }
}

fn builders() -> Vec<fn(&World) -> Scenario> {
    vec![
        queue_grant_end,
        queue_namespace_cleanup,
        queue_cooldown_end,
        queue_pending_expire,
        queue_proposal_end,
        queue_proposal_purge,
        queue_keep_due,
        binding_mark,
        binding_run,
        binding_weekly,
        merge_ratings_moved,
        merge_own_ratings,
        merge_grants,
        native_leftover,
        native_routes,
        native_ratings_moved,
        native_wave_ratings,
        native_own_ratings,
        native_empty_walk,
        native_aliases,
        native_statement_slots,
        native_handle,
        native_close,
        merge_queue_clearing,
        merge_queue_units,
        scan_merge_hook,
        scan_wide_raters,
        scan_narrow_raters,
        scan_reductions,
    ]
}

/// Every scenario, measured; the caller prints each as it comes.
pub fn run_all(w: &World, reps: usize, only: &dyn Fn(&str) -> bool) -> Vec<SysResult> {
    let mut out = Vec::new();
    for (i, b) in builders().into_iter().enumerate() {
        let mut sc = b(w);
        if !only(&sc.name) {
            continue;
        }
        let mut r = measure(&mut sc, reps);
        r.index = i;
        r.print();
        out.push(r);
    }
    out
}

/// The system budget: systemWorkBps of TXS's RU maximum.
pub fn budget(p: &Params) -> u64 {
    p.system_work_ru()
}

fn measure(sc: &mut Scenario, reps: usize) -> SysResult {
    let env =
        Env { block: block(), params: &sc.params, tdh: &sc.held, entry_ordinal: &chain_exec::EntryOrdinal::new() };
    let s = &sc.s;
    let (full, (ru, diff)) = time(reps, || {
        let mut o = Overlay::new(s);
        let ru = (sc.run)(&mut o, &env).unwrap_or_else(|e| panic!("{}: {e}", sc.name));
        (ru, o.into_diff())
    });
    // The commit.
    let undo: Diff = diff.keys().map(|k| (k.clone(), sc.s.get(k).unwrap())).collect();
    let mut commit = Stats::default();
    for i in 0..=reps {
        let t = std::time::Instant::now();
        sc.s.apply(&diff).unwrap();
        std::hint::black_box(sc.s.roots());
        let ns = t.elapsed().as_nanos() as u64;
        sc.s.apply(&undo).unwrap();
        if i > 0 {
            commit.ns.push(ns);
        }
    }
    // The witness.
    let s = &sc.s;
    let rec = Recorder::new(s);
    let again = {
        let mut o = Overlay::new(&rec);
        (sc.run)(&mut o, &env).unwrap();
        o.into_diff()
    };
    assert_eq!(again, diff, "{}: the same writes through a recorder", sc.name);
    let read: BTreeSet<Vec<u8>> = rec.keys();
    let reads = crate::harness::Reads::of(s, &read);
    let mut touched = read;
    touched.extend(diff.keys().cloned());
    let wire = s.witness(&touched).encode_witness();
    let (app, reg) = s.roots();
    let (decode, wit) = time(reps, || State::decode_witness(&wire, &app, &reg).unwrap());
    let (witness, wd) = time(reps, || {
        let mut o = Overlay::new(&wit);
        (sc.run)(&mut o, &env).unwrap();
        o.into_diff()
    });
    assert_eq!(wd, diff, "{}: the witness gives the same writes", sc.name);
    SysResult {
        index: 0,
        name: sc.name.clone(),
        rule_set: sc.params.rules.rule_set.kind(),
        worst: sc.worst.clone(),
        ru,
        writes: diff.len(),
        reads,
        read_ru: reads.ru(&sc.params.rules),
        full,
        commit,
        witness_bytes: wire.len(),
        witness_decode: decode,
        witness,
    }
}

/// The base state and lists, with `extra` leaves, a change list and pairs
/// for DAY.
fn relist(
    w: &World,
    s: &mut State,
    extra: &[TdhLeaf],
    changes: &[[u8; 20]],
    pairs: &[([u8; 20], [u8; 20])],
) -> HeldLists {
    let mut leaves: BTreeMap<[u8; 20], TdhLeaf> = w.leaves.clone();
    for l in extra {
        leaves.insert(l.wallet, *l);
    }
    let changes: BTreeSet<[u8; 20]> = changes.iter().copied().collect();
    let pairs: BTreeSet<([u8; 20], [u8; 20])> = pairs.iter().copied().collect();
    let total: u64 = leaves.values().map(|l| l.wallet_tdh).sum();
    let lists = Lists {
        leaves: leaves.into_values().collect(),
        changes: changes.into_iter().collect(),
        pairs: pairs.into_iter().collect(),
        actors: w.actors.values().cloned().collect(),
    };
    let mut held = w.held.clone();
    let d = held.insert_lists(DAY, lists).unwrap();
    typed::put(s, &keys::tdh_day(DAY), &TdhDay { total_tdh: total, ..d.tdh_day() }).unwrap();
    held
}

fn base(w: &World) -> (State, HeldLists) {
    let mut s = w.s.copy_full();
    let held = relist(w, &mut s, &[], &[], &[]);
    (s, held)
}

fn sc(name: &str, worst: String, s: State, held: HeldLists, params: Params, run: Step) -> Scenario {
    Scenario { name: name.into(), worst, s, held, params, run }
}

/// Items all due two days ago, queued three days ago.
fn enqueue(s: &mut State, items: Vec<Item>) {
    for it in items {
        queue::add(s, EXPIRY, NOW - 3 * DAY_MS, it).unwrap();
    }
}

fn queue_step() -> Step {
    Box::new(|s, env| {
        let p = env.params;
        Ok(items::run_queue(s, env, p.system_chunk_items.into(), budget(p))?.work)
    })
}

const DUE: u64 = NOW - 2 * DAY_MS;

/// A principal record and its PRINCIPAL number, as IDENTITY_CREATE gives
/// both: the later rule sets' binding step and merges read the number.
fn principal_rec(s: &mut State, p: &B32, pr: Principal) {
    typed::put(s, &keys::principal(p), &pr).unwrap();
    numbers::assign(s, numbers::kind::PRINCIPAL, &ZERO32, p, 1).unwrap();
}

/// A key of p under grant g with all 16 lanes used, a Nonce record each.
fn key_with_lanes(s: &mut State, p: &B32, k: &B32, g: &B32, status: u8) {
    let sk = SessionKey {
        key_type: 2,
        public_key: vec![7; 32],
        grant_id: *g,
        status,
        added_height: 1,
        lanes_used: 0xFFFF,
        ..SessionKey::default()
    };
    typed::put(s, &keys::session_key(p, k), &sk).unwrap();
    for lane in 0..16 {
        typed::put(s, &keys::nonce(p, k, lane), &Nonce { next: 100 + u64::from(lane) }).unwrap();
    }
}

fn queue_grant_end(w: &World) -> Scenario {
    let (mut s, held) = base(w);
    let mut its = Vec::new();
    for i in 0..60 {
        let (p, k, g) = (h32("ge p", i), h32("ge k", i), h32("ge g", i));
        principal_rec(&mut s, &p, Principal { kind: 1, status: 1, session_keys: 1, grants: 1, ..Principal::default() });
        key_with_lanes(&mut s, &p, &k, &g, SessionKey::ACTIVE);
        let c = Capability {
            version: 1,
            grantor: p,
            grantee_kind: GRANTEE_KEY,
            grantee: k,
            ops: vec![0x0102],
            expires_at: DUE,
            status: Capability::ACTIVE,
            accept_mode: 1,
            ..Capability::default()
        };
        typed::put(&mut s, &keys::capability(&g), &c).unwrap();
        its.push(items::grant_end(&g, DUE));
    }
    enqueue(&mut s, its);
    sc(
        "queue: GRANT_END",
        "ended ACTIVE grants whose ACTIVE keys used all 16 lanes: 16 Nonce records folded and deleted each; \
         chain-exec charges 5,000 RU an item, the draft table 20,000"
            .into(),
        s,
        held,
        w.later_params.clone(),
        queue_step(),
    )
}

fn queue_namespace_cleanup(w: &World) -> Scenario {
    let (mut s, held) = base(w);
    let mut its = Vec::new();
    for i in 0..20 {
        let (p, k, g) = (h32("nc p", i), h32("nc k", i), h32("nc g", i));
        principal_rec(&mut s, &p, Principal { kind: 1, status: 1, ..Principal::default() });
        key_with_lanes(&mut s, &p, &k, &g, SessionKey::REVOKED);
        its.push(items::namespace_cleanup(&g, &p, &k, DUE));
    }
    enqueue(&mut s, its);
    sc(
        "queue: NAMESPACE_CLEANUP",
        "REVOKED keys with all 16 lanes used".into(),
        s,
        held,
        w.later_params.clone(),
        queue_step(),
    )
}

fn queue_cooldown_end(w: &World) -> Scenario {
    let (mut s, held) = base(w);
    let mut its = Vec::new();
    for i in 0..60 {
        let h = handle("cooldown", i);
        let rec = Handle { principal_id: ZERO32, status: Handle::RESERVED, since: 1, reserved_until: DUE };
        typed::put(&mut s, &keys::handle(&h), &rec).unwrap();
        its.push(items::cooldown_end(&h, DUE));
    }
    enqueue(&mut s, its);
    sc(
        "queue: HANDLE_COOLDOWN_END",
        "RESERVED handles at their end".into(),
        s,
        held,
        w.later_params.clone(),
        queue_step(),
    )
}

fn queue_pending_expire(w: &World) -> Scenario {
    let (mut s, held) = base(w);
    let mut its = Vec::new();
    for i in 0..60 {
        let sender = h32("pe sender", i);
        principal_rec(&mut s, &sender, Principal { kind: 1, status: 1, ..Principal::default() });
        let a = addr("pe to", i);
        let id = ids::pending_id(&sender, 0);
        typed::put(&mut s, &keys::pending(&id), &Pending { recipient: a, sender, expires_ms: DUE }).unwrap();
        let bk = keys::balance(HolderKind::Pending, &id, &ids::asset_fake6529());
        typed::put(&mut s, &bk, &typed::Balance { amount: ONE }).unwrap();
        let c = PendingCount { open: 1, next_seq: 1 };
        typed::put(&mut s, &keys::pending_count(PendingCount::SENDER, &sender), &c).unwrap();
        typed::put(&mut s, &keys::pending_count(PendingCount::RECIPIENT, &address_word(&a)), &c).unwrap();
        its.push(items::pending_expire(&id, DUE));
    }
    enqueue(&mut s, its);
    sc(
        "queue: PENDING_EXPIRE",
        "open pending credits, each from its own sender to its own address".into(),
        s,
        held,
        w.later_params.clone(),
        queue_step(),
    )
}

/// Proposals of one account by non-member creators, each with 16
/// approvers, their counts as PROPOSAL_CREATE left them.
fn proposals(s: &mut State, n: u64, status: u8) -> Vec<B32> {
    let acct = h32("pq account", 0);
    let ph = h32("pq policy hash", 0);
    let mut out = Vec::new();
    for i in 0..n {
        let id = h32("pq proposal", i);
        let creator = h32("pq creator", i);
        let p = Proposal {
            account: acct,
            non_member_creator: creator,
            rule_version: 1,
            op_type: 0x0901,
            policy_hash: ph,
            snapshot_day: DAY,
            expires_ms: DUE,
            status,
            approvals: 16,
            ..Proposal::default()
        };
        typed::put(s, &keys::proposal(&id), &p).unwrap();
        typed::put(s, &keys::proposal_count(&acct, &ZERO32, &creator), &ProposalCount { open: 1 }).unwrap();
        for j in 0..16u32 {
            let (r, c) = (h32(&format!("pq approver {i}"), j.into()), h32(&format!("pq cluster {i}"), j.into()));
            typed::put(s, &keys::approval_at(&id, j), &ApprovalAt { principal_id: r, cluster: c }).unwrap();
            records::write(s, &keys::approval(&id, APPROVER_PRINCIPAL, &r), vec![]).unwrap();
            records::write(s, &keys::approval(&id, APPROVER_CLUSTER, &c), vec![]).unwrap();
        }
        out.push(id);
    }
    let open = ProposalCount { open: n.min(200) as u8 };
    typed::put(s, &keys::proposal_count(&acct, &ph, &ZERO32), &open).unwrap();
    typed::put(s, &keys::proposal_count(&acct, &ph, &[0xff; 32]), &open).unwrap();
    out
}

fn queue_proposal_end(w: &World) -> Scenario {
    let (mut s, held) = base(w);
    let ids_ = proposals(&mut s, 60, Proposal::OPEN);
    let its = ids_.iter().map(|id| Item { kind: PROPOSAL_END, due_time: DUE, object_ref: *id, data: vec![] }).collect();
    enqueue(&mut s, its);
    sc(
        "queue: PROPOSAL_END",
        "OPEN proposals by non-member creators with approvers: three counts fall, PROPOSAL_PURGE queued".into(),
        s,
        held,
        w.later_params.clone(),
        queue_step(),
    )
}

fn queue_proposal_purge(w: &World) -> Scenario {
    let (mut s, held) = base(w);
    let ids_ = proposals(&mut s, 8, Proposal::ENDED);
    let its =
        ids_.iter().map(|id| Item { kind: PROPOSAL_PURGE, due_time: DUE, object_ref: *id, data: vec![16] }).collect();
    enqueue(&mut s, its);
    sc(
        "queue: PROPOSAL_PURGE",
        "ENDED proposals of 16 approvers: 48 records deleted each".into(),
        s,
        held,
        w.later_params.clone(),
        queue_step(),
    )
}

/// A HELD identity of 16 wallets, all KEEP senders: 9 in one cluster, 7
/// in another, so the 9 qualify and the 7 are unbound.
fn keep_due_identity(s: &mut State, i: u64, extra: &mut Vec<TdhLeaf>) -> B32 {
    let p = h32("kd p", i);
    let mut ws: Vec<[u8; 20]> = (0..16).map(|j| addr(&format!("kd {i}"), j)).collect();
    ws.sort();
    principal_rec(s, &p, Principal { kind: 1, status: 1, created_height: 1, anchor: ws[0], ..Principal::default() });
    let (c1, c2) = (h32("kd c1", i), h32("kd c2", i));
    for (j, a) in ws.iter().enumerate() {
        bindings::bind(
            s,
            &p,
            a,
            AddressBinding::CLUSTER,
            if j < 9 { c1 } else { c2 },
            1,
            1,
            &chain_tx::ids::asset_fake6529(),
        )
        .unwrap();
        records::write(s, &keys::keep(&p, a), vec![]).unwrap();
        let (c, n) = if j < 9 { (c1, 9) } else { (c2, 7) };
        extra.push(TdhLeaf { wallet: *a, cid: c, identity_tdh: 9_000, wallet_tdh: 1_000, wallet_count: n });
    }
    let pk = keys::principal(&p);
    let pr = typed::get::<Principal, _>(&*s, &pk).unwrap();
    typed::put(s, &pk, &Principal { status: Principal::HELD, ..pr }).unwrap();
    let hold = Hold { held_day: DAY - 3, senior_at_hold: 16, keep_ends_ms: DUE, contested: 0, seniors: ws };
    typed::put(s, &keys::hold(&p), &hold).unwrap();
    p
}

fn queue_keep_due(w: &World) -> Scenario {
    let mut s = w.s.copy_full();
    let mut extra = Vec::new();
    let mut its = Vec::new();
    for i in 0..3 {
        let p = keep_due_identity(&mut s, i, &mut extra);
        its.push(bindings::held::keep_due_item(&p, DUE));
    }
    let held = relist(w, &mut s, &extra, &[], &[]);
    enqueue(&mut s, its);
    sc(
        "queue: KEEP_DUE",
        "HELD identities of 16 KEEP senders, 9 in one cluster: the 9 are the target set, the 7 others unbound".into(),
        s,
        held,
        w.later_params.clone(),
        queue_step(),
    )
}

fn binding_step() -> Step {
    Box::new(|s, env| {
        let mut notes = Vec::new();
        bindings::step::step(s, env.tdh, env.params, budget(env.params), env.block, &mut notes, Detail::Spec)
    })
}

/// A pass of DAY under way at `phase`, with the lists' roots copied in.
fn pass(s: &mut State, phase: u8, next: u64) {
    let td = typed::get::<TdhDay, _>(&*s, &keys::tdh_day(DAY)).unwrap();
    let b = BindingScan {
        scan_day: DAY,
        phase,
        next,
        finished_day: DAY - 1,
        wallet_root: td.wallet_root,
        wallet_count: td.wallet_count,
        changes_root: td.changes_root,
        changes_count: td.changes_count,
        pairs_root: td.pairs_root,
        pairs_count: td.pairs_count,
        actors_root: td.actors_root,
        actors_count: td.actors_count,
    };
    typed::put(s, &keys::binding_scan(), &b).unwrap();
}

fn binding_mark(w: &World) -> Scenario {
    // Changed addresses, each in a cluster of 16 whose wallets are each
    // bound to an identity of their own: 17,000 RU a unit, 48 reads and
    // 16 writes.
    let mut s = w.s.copy_full();
    let mut extra = Vec::new();
    let mut changes = Vec::new();
    for i in 0..20u64 {
        let c = h32("mark cluster", i);
        for j in 0..16u64 {
            let a = addr(&format!("mark {i}"), j);
            let p = h32(&format!("mark p {i}"), j);
            principal_rec(&mut s, &p, Principal { kind: 1, status: 1, created_height: 1, ..Principal::default() });
            bindings::bind(
                &mut s,
                &p,
                &a,
                AddressBinding::ANCHOR,
                h32("mark old", i * 16 + j),
                1,
                1,
                &chain_tx::ids::asset_fake6529(),
            )
            .unwrap();
            extra.push(TdhLeaf { wallet: a, cid: c, identity_tdh: 16_000, wallet_tdh: 1_000, wallet_count: 16 });
            if j == 0 {
                changes.push(a);
            }
        }
    }
    let held = relist(w, &mut s, &extra, &changes, &[]);
    pass(&mut s, step::MARK, 0);
    sc(
        "binding step: phase 1, marking",
        "changed addresses in clusters of 16, each wallet bound to its own identity".into(),
        s,
        held,
        w.later_params.clone(),
        binding_step(),
    )
}

fn binding_run(w: &World) -> Scenario {
    // Changed addresses whose identities hold 16 senior wallets, 9 in the
    // address's cluster and 7 in another, with no pair between them: rule
    // 2(a) after 63 pair proofs, and the 7 unbound.
    let mut s = w.s.copy_full();
    let mut extra = Vec::new();
    let mut changes = Vec::new();
    for i in 0..10u64 {
        let p = h32("run p", i);
        let mut ws: Vec<[u8; 20]> = (0..16).map(|j| addr(&format!("run {i}"), j)).collect();
        ws.sort();
        principal_rec(
            &mut s,
            &p,
            Principal { kind: 1, status: 1, created_height: 1, anchor: ws[0], ..Principal::default() },
        );
        let (c1, c2) = (h32("run c1", i), h32("run c2", i));
        for (j, a) in ws.iter().enumerate() {
            let c = if j < 9 { c1 } else { c2 };
            bindings::bind(&mut s, &p, a, AddressBinding::CLUSTER, c, 1, 1, &chain_tx::ids::asset_fake6529()).unwrap();
            extra.push(TdhLeaf {
                wallet: *a,
                cid: c,
                identity_tdh: 16_000,
                wallet_tdh: 1_000,
                wallet_count: if j < 9 { 9 } else { 7 },
            });
        }
        changes.push(ws[0]);
        let pk = keys::principal(&p);
        let pr = typed::get::<Principal, _>(&s, &pk).unwrap();
        typed::put(&mut s, &pk, &Principal { reconcile_day: DAY, ..pr }).unwrap();
    }
    let held = relist(w, &mut s, &extra, &changes, &[]);
    pass(&mut s, step::RUN, 0);
    sc(
        "binding step: phase 2, the rule",
        "marked identities of 16 senior wallets split 9 and 7 across two clusters, no pair: 63 pair proofs, 7 \
         unbindings each"
            .into(),
        s,
        held,
        w.later_params.clone(),
        binding_step(),
    )
}

fn binding_weekly(w: &World) -> Scenario {
    // The weekly check over the filler identities, one wallet each.
    let (mut s, held) = base(w);
    pass(&mut s, step::WEEKLY, 1);
    sc(
        "binding step: phase 3, weekly",
        "the weekly check over numbered identities of one wallet each".into(),
        s,
        held,
        w.later_params.clone(),
        binding_step(),
    )
}

fn merge_step() -> Step {
    Box::new(|s, env| {
        let mut notes = Vec::new();
        merge::step(
            s,
            budget(env.params),
            budget(env.params) / 2,
            chain_exec::prices::Prices::of(&env.params.rules).binding().min_room(),
            env.block.time_ms,
            env.block.height,
            env.params.handle_cooldown_ms,
            &mut notes,
            &chain_tx::ids::asset_fake6529(),
            env.params.rules.validator_seat(),
        )
    })
}

/// q merging into p: both identities, q MERGING.
fn merging(s: &mut State, tag: &str) -> (B32, B32) {
    let (q, p) = (h32(&format!("{tag} q"), 0), h32(&format!("{tag} p"), 0));
    principal_rec(s, &q, Principal { kind: 1, status: Principal::MERGING, created_height: 1, ..Principal::default() });
    principal_rec(s, &p, Principal { kind: 1, status: 1, created_height: 1, ..Principal::default() });
    (q, p)
}

fn merge_ratings_moved(w: &World) -> Scenario {
    // Step 4: q's ratings, each of a target p rated too, so each unit reads
    // both and adds q's to p's.
    let mut s = w.s.copy_full();
    let (q, p) = merging(&mut s, "mr");
    let cat = h32("mr category", 0);
    for i in 0..64 {
        let t = h32("mr target", i);
        principal_rec(&mut s, &t, Principal { kind: 1, status: 1, ..Principal::default() });
        for r in [q, p] {
            let k = RatingKey { rater: r, matter: REP, target_kind: 1, target: t, category: cat };
            lists::set(&mut s, &k, 10, 1, &ZERO32).unwrap();
        }
    }
    let mw = MergeWork { from: q, into: p, day: DAY, stage: 4, matter: REP, next: 0 };
    typed::put(&mut s, &keys::merge_work(), &mw).unwrap();
    let held = relist(w, &mut s, &[], &[], &[]);
    sc(
        "MERGE_WORK: step 4, ratings moved",
        "q's REP ratings, each of a target p has rated too: q's leaves its list and is added to p's".into(),
        s,
        held,
        w.later_params.clone(),
        merge_step(),
    )
}

fn merge_own_ratings(w: &World) -> Scenario {
    // Step 5: p's own ratings walked, none of q: a read each.
    let mut s = w.s.copy_full();
    let (q, p) = merging(&mut s, "mo");
    let cat = h32("mo category", 0);
    for i in 0..200 {
        let t = h32("mo target", i);
        let k = RatingKey { rater: p, matter: REP, target_kind: 1, target: t, category: cat };
        lists::set(&mut s, &k, 10, 1, &ZERO32).unwrap();
    }
    let mw = MergeWork { from: q, into: p, day: DAY, stage: 5, matter: REP, next: 200 };
    typed::put(&mut s, &keys::merge_work(), &mw).unwrap();
    let held = relist(w, &mut s, &[], &[], &[]);
    sc(
        "MERGE_WORK: step 5, p's ratings read",
        "p's REP ratings walked down, none of q: 3,000 RU a read".into(),
        s,
        held,
        w.later_params.clone(),
        merge_step(),
    )
}

fn merge_grants(w: &World) -> Scenario {
    // Step 3: q's grants, each ACTIVE with an ACTIVE key: revoked.
    let mut s = w.s.copy_full();
    let (q, p) = merging(&mut s, "mg");
    let n = 20u64;
    for i in 0..n {
        let (k, g) = (h32("mg k", i), h32("mg g", i));
        key_with_lanes(&mut s, &q, &k, &g, SessionKey::ACTIVE);
        let c = Capability {
            version: 1,
            grantor: q,
            grantee_kind: GRANTEE_KEY,
            grantee: k,
            ops: vec![0x0102],
            expires_at: NOW + DAY_MS,
            status: Capability::ACTIVE,
            accept_mode: 1,
            ..Capability::default()
        };
        typed::put(&mut s, &keys::capability(&g), &c).unwrap();
        numbers::assign(&mut s, numbers::kind::GRANT, &q, &g, 1).unwrap();
    }
    let pk = keys::principal(&q);
    let pr = typed::get::<Principal, _>(&s, &pk).unwrap();
    typed::put(&mut s, &pk, &Principal { grants: n as u16, session_keys: n as u16, ..pr }).unwrap();
    let _ = p;
    let mw = MergeWork { from: q, into: p, day: DAY, stage: 3, matter: 0, next: 1 };
    typed::put(&mut s, &keys::merge_work(), &mw).unwrap();
    let held = relist(w, &mut s, &[], &[], &[]);
    sc(
        "MERGE_WORK: step 3, grants revoked",
        "q's ACTIVE grants with ACTIVE keys, revoked one a unit".into(),
        s,
        held,
        w.later_params.clone(),
        merge_step(),
    )
}

// ---------------------------------------- rule version 10's merge units (P61)

/// Units of the merge into `into` under rule version 10's form
/// (`merge::Form::Native`), one kind at a time: while MergeWork's stage and
/// matter are those it started at and `more` holds, within half the
/// system budget, as a transaction or MERGE_WORK would run them. Returns
/// the units' RU.
fn native_units(into: B32, more: fn(&MergeWorkKeyed) -> bool) -> Step {
    Box::new(move |s, env| {
        let k = keys::merge_work_of(&into);
        let first = typed::get::<MergeWorkKeyed, _>(&*s, &k)?;
        let (stage, matter) = (first.stage, first.matter);
        let mut used = 0u64;
        while used < budget(env.params) / 2 {
            if !records::exists(&*s, &k)? {
                break;
            }
            let rec = typed::get::<MergeWorkKeyed, _>(&*s, &k)?;
            if (rec.stage, rec.matter) != (stage, matter) || !more(&rec) {
                break;
            }
            let form = merge::Form::Native { rec: Box::new(rec.clone()), p65: None };
            let ran = merge::unit_in(
                s,
                rec.work(),
                &form,
                env.block.time_ms,
                env.block.height,
                env.params.handle_cooldown_ms,
                &ids::asset_fake6529(),
                env.params.rules.validator_seat(),
                None,
            )?;
            match ran {
                Some((ru, _)) => used += ru,
                None => break,
            }
        }
        Ok(used)
    })
}

fn any(_: &MergeWorkKeyed) -> bool {
    true
}

/// q merging into p under rule version 10's form, MergeWork[p] at `stage`,
/// `matter` and `next`; q's anchor a wallet of its own.
fn native(s: &mut State, tag: &str, stage: u8, matter: u8, next: u64) -> (B32, B32) {
    let (q, p) = merging(s, tag);
    let pk = keys::principal(&q);
    let qq = typed::get::<Principal, _>(&*s, &pk).unwrap();
    typed::put(s, &pk, &Principal { anchor: addr(&format!("{tag} anchor"), 0), merged_into: p, ..qq }).unwrap();
    let mw = MergeWorkKeyed {
        from: q,
        into: p,
        day: DAY,
        stage,
        matter,
        next,
        due_place: 0,
        merge_id: h32(&format!("{tag} merge"), 0),
        unit_fee: 0,
        units_paid: 1_000_000,
        reserve_payer: addr(&format!("{tag} payer"), 0),
        reserve_asset: ids::asset_fake6529(),
    };
    typed::put(s, &keys::merge_work_of(&p), &mw).unwrap();
    (q, p)
}

fn native_case(w: &World, name: &str, worst: &str, s: State, into: B32, more: fn(&MergeWorkKeyed) -> bool) -> Scenario {
    let mut s = s;
    let held = relist(w, &mut s, &[], &[], &[]);
    sc(name, worst.into(), s, held, w.later_params.clone(), native_units(into, more))
}

fn native_leftover(w: &World) -> Scenario {
    // Stage 2: q's leftover to its anchor's address, its first credit.
    let mut s = w.s.copy_full();
    let (q, p) = native(&mut s, "nl", 2, 0, 0);
    let k = keys::balance(HolderKind::Principal, &q, &ids::asset_fake6529());
    typed::put(&mut s, &k, &typed::Balance { amount: 777 }).unwrap();
    native_case(
        w,
        "merge unit (rv10): stage 2, the leftover",
        "q's leftover moved whole to its anchor's address account, its ADDRESS number assigned: 5,500 + 1,000 RU",
        s,
        p,
        any,
    )
}

fn native_routes(w: &World) -> Scenario {
    // Stage 3's routes unit: q no grant.
    let mut s = w.s.copy_full();
    let (_, p) = native(&mut s, "nr", 3, 0, 1);
    native_case(
        w,
        "merge unit (rv10): stage 3, the routes",
        "q's routes, AccountPolicy and FeeSpend deleted, none held: 5,000 RU",
        s,
        p,
        any,
    )
}

fn native_ratings_moved(w: &World) -> Scenario {
    // Stage 4, matter 1: q's ratings, each of a target p rated too.
    let mut s = w.s.copy_full();
    let (q, p) = native(&mut s, "nm", 4, REP, 0);
    let cat = h32("nm category", 0);
    for i in 0..64 {
        let t = h32("nm target", i);
        principal_rec(&mut s, &t, Principal { kind: 1, status: 1, ..Principal::default() });
        for r in [q, p] {
            let k = RatingKey { rater: r, matter: REP, target_kind: 1, target: t, category: cat };
            lists::set(&mut s, &k, 10, 1, &ZERO32).unwrap();
        }
    }
    native_case(
        w,
        "merge unit (rv10): stage 4, ratings moved",
        "q's REP ratings, each of a target p rated too, added to p's: 22,000 RU",
        s,
        p,
        any,
    )
}

fn native_wave_ratings(w: &World) -> Scenario {
    // Stage 4, matter 3: q's ratings of waves another controls, each new to p.
    let mut s = w.s.copy_full();
    let (q, p) = native(&mut s, "nw", 4, lists::WAVE_REP, 0);
    let controller = h32("nw controller", 0);
    for i in 0..64 {
        let wave = h32("nw wave", i);
        typed::put(&mut s, &keys::wave(&wave), &typed::Wave { version: 1, controller, ..typed::Wave::default() })
            .unwrap();
        let k = RatingKey {
            rater: q,
            matter: lists::WAVE_REP,
            target_kind: chain_tx::ops::TARGET_WAVE,
            target: wave,
            category: ZERO32,
        };
        lists::set(&mut s, &k, 10, 1, &ZERO32).unwrap();
    }
    native_case(
        w,
        "merge unit (rv10): stage 4, wave ratings moved",
        "q's ratings of waves, the wave's record read, each new to p: 22,000 + 500 RU",
        s,
        p,
        any,
    )
}

fn native_own_ratings(w: &World) -> Scenario {
    // Stage 5: p's ratings walked down, none of q.
    let mut s = w.s.copy_full();
    let (_, p) = native(&mut s, "no", 5, REP, 200);
    let cat = h32("no category", 0);
    for i in 0..200 {
        let k = RatingKey { rater: p, matter: REP, target_kind: 1, target: h32("no target", i), category: cat };
        lists::set(&mut s, &k, 10, 1, &ZERO32).unwrap();
    }
    native_case(
        w,
        "merge unit (rv10): stage 5, p's ratings read",
        "p's REP ratings walked down, none of q: 3,000 RU a read",
        s,
        p,
        any,
    )
}

fn native_empty_walk(w: &World) -> Scenario {
    // Stage 5's first unit of a matter that finds p with no rating.
    let mut s = w.s.copy_full();
    let (_, p) = native(&mut s, "ne", 5, REP, 0);
    native_case(
        w,
        "merge unit (rv10): stage 5, a matter with no rating",
        "p gives no REP: the matter's first unit, a count read: 3,000 RU",
        s,
        p,
        any,
    )
}

fn native_aliases(w: &World) -> Scenario {
    // Stage 5's last unit: p's mergedFrom gains q and q's seven.
    let mut s = w.s.copy_full();
    let (q, p) = native(&mut s, "na", 5, 0, 0);
    let pk = keys::principal(&q);
    let qq = typed::get::<Principal, _>(&s, &pk).unwrap();
    let theirs: Vec<B32> = (0..7).map(|i| h32("na alias", i)).collect();
    typed::put(&mut s, &pk, &Principal { merged_from: theirs, ..qq }).unwrap();
    native_case(
        w,
        "merge unit (rv10): stage 5, the aliases",
        "p's mergedFrom gains q and q's seven aliases: 5,000 RU",
        s,
        p,
        any,
    )
}

fn slots_left(r: &MergeWorkKeyed) -> bool {
    r.next <= chain_tx::merges::STATEMENT_SLOTS
}

fn native_statement_slots(w: &World) -> Scenario {
    // Stage 7: q's 64 slots, each holding a statement.
    let mut s = w.s.copy_full();
    let (q, p) = native(&mut s, "ns", 7, 0, 1);
    for slot in 1..=64u8 {
        let st = typed::Statement {
            statement_type: 1,
            version: 1,
            content_hash: h32("ns doc", u64::from(slot)),
            set_by: typed::Statement::BY_WALLET,
        };
        typed::put(&mut s, &keys::statement(&q, &chain_tx::statements::statement_id(&q, slot)), &st).unwrap();
    }
    native_case(
        w,
        "merge unit (rv10): stage 7, statement slots",
        "q's statement slots, each read and deleted: 3,500 RU",
        s,
        p,
        slots_left,
    )
}

fn native_handle(w: &World) -> Scenario {
    // Stage 7's handle unit: q's handle to its cooldown, its Profile gone.
    let mut s = w.s.copy_full();
    let (q, p) = native(&mut s, "nh", 7, 0, 65);
    let pk = keys::principal(&q);
    let qq = typed::get::<Principal, _>(&s, &pk).unwrap();
    typed::put(&mut s, &pk, &Principal { handle: "merged_q".into(), ..qq }).unwrap();
    let h = Handle { principal_id: q, status: Handle::CLAIMED, since: 1, reserved_until: 0 };
    typed::put(&mut s, &keys::handle("merged_q"), &h).unwrap();
    native_case(
        w,
        "merge unit (rv10): stage 7, the handle",
        "q's handle RESERVED with its HANDLE_COOLDOWN_END item, its Profile deleted: 15,700 RU",
        s,
        p,
        any,
    )
}

fn native_close(w: &World) -> Scenario {
    // Stage 8: q MERGED, its eight aliases rewritten, MergeWork deleted.
    let mut s = w.s.copy_full();
    let (q, p) = native(&mut s, "nc", 8, 0, 65);
    let theirs: Vec<B32> = (0..8).map(|i| h32("nc alias", i)).collect();
    for a in &theirs {
        principal_rec(
            &mut s,
            a,
            Principal { kind: 1, status: Principal::MERGED, merged_into: q, ..Principal::default() },
        );
    }
    let pk = keys::principal(&q);
    let qq = typed::get::<Principal, _>(&s, &pk).unwrap();
    typed::put(&mut s, &pk, &Principal { merged_from: theirs, ..qq }).unwrap();
    native_case(
        w,
        "merge unit (rv10): stage 8, the close",
        "q MERGED, eight aliases' mergedInto rewritten, MergeWork deleted: 5,000 + 8 x 2,500 RU",
        s,
        p,
        any,
    )
}

// ------------------------------------- the chain's queue of merges (P61, rv10)

/// Rule version 7's rule set with the merges opened over it, as rule
/// version 10's row will open them: native membership, so the chain's
/// queue and the scan's hook run (`merges::queue::runs`), at rule version
/// 6's read prices.
fn rv10_params() -> Params {
    let mut r = chain_tx::rules::Rules::row7_preview(NET);
    let mut d = chain_tx::versions::Definition::of(&r);
    chain_tx::merges::open(&mut d);
    r.define(&d);
    r.max_merged_aliases = 8;
    let p = Params::new(r);
    assert!(chain_exec::merges::queue::runs(&p.rules));
    p
}

/// The MERGE_WORK step over the chain's queue, as system work runs it.
fn merge_queue_step() -> Step {
    Box::new(|s, env| {
        let p = env.params;
        let mut notes = Vec::new();
        chain_exec::merges::queue::step(
            s,
            &p.rules,
            budget(p),
            budget(p) / 2,
            env.block.time_ms,
            env.block.height,
            p.handle_cooldown_ms,
            &mut notes,
            &p.currency_asset,
        )
    })
}

fn merge_queue_clearing(w: &World) -> Scenario {
    // Places whose merges have ended: each deleted, head raised.
    let (mut s, held) = base(w);
    typed::put(&mut s, &keys::merge_due_queue(), &MergeDueQueue { head: 0, tail: 400 }).unwrap();
    for i in 0..400 {
        typed::put(&mut s, &keys::merge_due_at(i), &MergeDueAt { into: h32("mq gone", i) }).unwrap();
    }
    sc(
        "MERGE_WORK queue (rv10): clearing units",
        "places whose merges have ended, each read, its MergeWork absent, deleted: 5,000 RU, after the queue's read"
            .into(),
        s,
        held,
        rv10_params(),
        merge_queue_step(),
    )
}

fn merge_queue_units(w: &World) -> Scenario {
    // One queued merge at stage 7, its 64 slots each holding a statement,
    // its reserve paying each unit into FEE_POOL; then the handle, the close
    // with the reserve's end, and the clearing of its place.
    let params = rv10_params();
    let mut s = w.s.copy_full();
    let (q, p) = native(&mut s, "mu", 7, 0, 1);
    for slot in 1..=64u8 {
        let st = typed::Statement {
            statement_type: 1,
            version: 1,
            content_hash: h32("mu doc", u64::from(slot)),
            set_by: typed::Statement::BY_WALLET,
        };
        typed::put(&mut s, &keys::statement(&q, &chain_tx::statements::statement_id(&q, slot)), &st).unwrap();
    }
    let rec = typed::get::<MergeWorkKeyed, _>(&s, &keys::merge_work_of(&p)).unwrap();
    let (fee, units) = (1_000_000_000_000u128, 1_000u64);
    let cur = params.currency_asset;
    let bk = keys::balance(HolderKind::Address, &address_word(&rec.reserve_payer), &cur);
    typed::put(&mut s, &bk, &typed::Balance { amount: fee * u128::from(units) }).unwrap();
    chain_exec::merges::reserve::hold(&mut s, &params.rules, &rec.reserve_payer, &rec.merge_id, &cur, fee * 1_000)
        .unwrap();
    let rec = MergeWorkKeyed { unit_fee: fee, units_paid: units, due_place: 1, ..rec };
    typed::put(&mut s, &keys::merge_work_of(&p), &rec).unwrap();
    typed::put(&mut s, &keys::merge_due_queue(), &MergeDueQueue { head: 0, tail: 1 }).unwrap();
    typed::put(&mut s, &keys::merge_due_at(0), &MergeDueAt { into: p }).unwrap();
    let held = relist(w, &mut s, &[], &[], &[]);
    sc(
        "MERGE_WORK queue (rv10): a merge's units paid",
        "a queued merge's 64 slot units (3,500 RU), its handle and close, each paying a unitFee into FEE_POOL, the          reserve's end and its place cleared"
            .into(),
        s,
        held,
        params,
        merge_queue_step(),
    )
}

fn scan_merge_hook(w: &World) -> Scenario {
    // Raters each the identity a merge runs into, none with a place: each
    // check reads MergeWork[x] and MergeDueQueue and gives the merge one.
    let mut s = w.s.copy_full();
    let cat = h32("sh category", 0);
    for i in 0..80u64 {
        let p = h32("sh rater", i);
        principal_rec(&mut s, &p, Principal { kind: 1, status: 1, created_height: 1, ..Principal::default() });
        let mw = MergeWorkKeyed {
            from: h32("sh merged", i),
            into: p,
            day: DAY,
            stage: 4,
            matter: REP,
            units_paid: 100,
            ..MergeWorkKeyed::default()
        };
        typed::put(&mut s, &keys::merge_work_of(&p), &mw).unwrap();
        let k = RatingKey { rater: p, matter: REP, target_kind: 1, target: h32("sh target", i), category: cat };
        lists::set(&mut s, &k, 100, 1, &ZERO32).unwrap();
    }
    scan_due(&mut s);
    let held = relist(w, &mut s, &[], &[], &[]);
    sc(
        "rating scan (rv10): raters a merge names",
        "raters each named by a merge with no place: a rater checked, MergeWork[x] found, MergeDueQueue read, a place          given, no cap read"
            .into(),
        s,
        held,
        rv10_params(),
        Box::new(|s, env| {
            let prices = chain_exec::prices::Prices::of(&env.params.rules).scan();
            scan::run_priced(s, env.tdh, &env.params.rules, budget(env.params), &prices)
        }),
    )
}

fn scan_step() -> Step {
    Box::new(|s, env| scan::run(s, env.tdh, &env.params.rules, budget(env.params)))
}

/// A scan of DAY due: the binding step has finished it, the scan has not.
fn scan_due(s: &mut State) {
    let rs = typed::get::<RatingScan, _>(&*s, &keys::rating_scan()).unwrap();
    typed::put(
        s,
        &keys::rating_scan(),
        &RatingScan { finished_day: DAY - 1, scan_day: 0, scan_matter: 0, scan_next: 0, ..rs },
    )
    .unwrap();
}

fn scan_wide_raters(w: &World) -> Scenario {
    // Raters of 16 wallets each in a split cluster: 19,000 RU a check, the
    // cap's 16 clusters read, none over the cap.
    let mut s = w.s.copy_full();
    let mut extra = Vec::new();
    let cat = h32("sw category", 0);
    for i in 0..20u64 {
        let p = h32("sw rater", i);
        principal_rec(&mut s, &p, Principal { kind: 1, status: 1, created_height: 1, ..Principal::default() });
        for j in 0..16u64 {
            let a = addr(&format!("sw {i}"), j);
            let c = h32(&format!("sw cluster {i}"), j);
            bindings::bind(&mut s, &p, &a, AddressBinding::CLUSTER, c, 1, 1, &chain_tx::ids::asset_fake6529()).unwrap();
            extra.push(TdhLeaf { wallet: a, cid: c, identity_tdh: 10_000, wallet_tdh: 5_000, wallet_count: 2 });
            let b = addr(&format!("sw other {i}"), j);
            extra.push(TdhLeaf { wallet: b, cid: c, identity_tdh: 10_000, wallet_tdh: 5_000, wallet_count: 2 });
        }
        let k = RatingKey { rater: p, matter: REP, target_kind: 1, target: h32("sw target", i), category: cat };
        lists::set(&mut s, &k, 100, 1, &ZERO32).unwrap();
    }
    scan_due(&mut s);
    let held = relist(w, &mut s, &extra, &[], &[]);
    sc(
        "rating scan: raters of 16 wallets",
        "raters of 16 wallets in 16 split clusters, under their caps: 19,000 RU a check".into(),
        s,
        held,
        w.later_params.clone(),
        scan_step(),
    )
}

fn scan_narrow_raters(w: &World) -> Scenario {
    // Raters of one wallet: 4,000 RU a check.
    let mut s = w.s.copy_full();
    let mut extra = Vec::new();
    let cat = h32("sn category", 0);
    for i in 0..80u64 {
        let p = h32("sn rater", i);
        principal_rec(&mut s, &p, Principal { kind: 1, status: 1, created_height: 1, ..Principal::default() });
        let a = addr("sn wallet", i);
        bindings::bind(&mut s, &p, &a, AddressBinding::ANCHOR, lone_cid(&a), 1, 1, &chain_tx::ids::asset_fake6529())
            .unwrap();
        extra.push(TdhLeaf { wallet: a, cid: lone_cid(&a), identity_tdh: 5_000, wallet_tdh: 5_000, wallet_count: 1 });
        let k = RatingKey { rater: p, matter: REP, target_kind: 1, target: h32("sn target", i), category: cat };
        lists::set(&mut s, &k, 100, 1, &ZERO32).unwrap();
    }
    scan_due(&mut s);
    let held = relist(w, &mut s, &extra, &[], &[]);
    sc(
        "rating scan: raters of one wallet",
        "raters of one wallet, under their caps: 4,000 RU a check".into(),
        s,
        held,
        w.later_params.clone(),
        scan_step(),
    )
}

fn scan_reductions(w: &World) -> Scenario {
    // A rater whose cap fell to half its spend: each rating reduced, 22,000
    // RU each.
    let mut s = w.s.copy_full();
    let p = h32("sr rater", 0);
    let a = addr("sr wallet", 0);
    principal_rec(&mut s, &p, Principal { kind: 1, status: 1, created_height: 1, ..Principal::default() });
    bindings::bind(&mut s, &p, &a, AddressBinding::ANCHOR, lone_cid(&a), 1, 1, &chain_tx::ids::asset_fake6529())
        .unwrap();
    let cat = h32("sr category", 0);
    for i in 0..64u64 {
        let t = h32("sr target", i);
        principal_rec(&mut s, &t, Principal { kind: 1, status: 1, ..Principal::default() });
        let k = RatingKey { rater: p, matter: REP, target_kind: 1, target: t, category: cat };
        lists::set(&mut s, &k, 1_000, 1, &ZERO32).unwrap();
    }
    let extra = [TdhLeaf { wallet: a, cid: lone_cid(&a), identity_tdh: 32_000, wallet_tdh: 32_000, wallet_count: 1 }];
    scan_due(&mut s);
    let held = relist(w, &mut s, &extra, &[], &[]);
    sc(
        "rating scan: reductions",
        "a rater of 64 ratings whose cap is half its spend: each rating reduced".into(),
        s,
        held,
        w.later_params.clone(),
        scan_step(),
    )
}

/// Scenario `index` built again on `w`: its name, state and lists, for a
/// block's system work.
pub fn rebuild(w: &World, index: usize) -> (String, State, HeldLists) {
    let s = builders()[index](w);
    (s.name, s.s, s.held)
}
