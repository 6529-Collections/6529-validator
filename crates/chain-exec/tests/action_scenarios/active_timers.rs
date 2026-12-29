//! Offline cases with existing application and time records.
use chain_exec::{approvals, holds, items, tdh::HeldLists, Block, EntryOrdinal, Env, ExecError, Params};
use chain_state::{
    keys,
    queue::{self, Item, BUCKET_MS, EXPIRY, MARKET},
    State,
};
use chain_tx::{actions, Rules};

#[path = "older_timers.rs"]
mod earlier;
#[path = "live_timers.rs"]
mod live;

fn plan() -> (Params, u64, u64) {
    static PLAN: std::sync::OnceLock<(Params, u64, u64)> = std::sync::OnceLock::new();
    PLAN.get_or_init(first_combined_day).clone()
}

fn first_combined_day() -> (Params, u64, u64) {
    let clock = actions::calendar(&Rules::v1(actions::NET));
    let slot = clock.entries().last().unwrap().activation_slot;
    let start = clock.slot_start_ms(slot).unwrap();
    let params = Params::lone(clock.rules_at(slot).unwrap().clone());
    assert_eq!(start % BUCKET_MS, 0);
    assert_eq!(params.rules.version, 20);
    (params, slot + 2880, start + BUCKET_MS)
}
fn service(
    q: u8,
    state: &mut dyn chain_state::state::StateWrite,
    p: &Params,
    slot: u64,
    now: u64,
) -> Result<items::QueueRun, ExecError> {
    let env = Env {
        params: p,
        block: Block { height: slot, time_ms: now },
        tdh: &HeldLists::new(),
        entry_ordinal: &EntryOrdinal::new(),
    };
    match q {
        EXPIRY => items::run_queue(state, &env, 32, 500_000_000),
        MARKET => items::run_market_queue(state, &env, 32, 500_000_000),
        queue::AI_DECIDING => chain_exec::halt_clock::deadlines(state, &env, 500_000_000),
        queue::AI_RECLAIM => chain_exec::halt_clock::reclaim(state, &env, 500_000_000),
        _ => unreachable!(),
    }
}

use chain_exec::typed::{
    self, EthApprovalProven, EthHeader, EthStep, HeldPayment, HeldPayments, PendingTerms, SOURCE_HEAD, SOURCE_PROVEN,
};
use chain_state::records;
fn once(s: &mut State, q: u8, item: Item, pending: u64, label: &str) -> u64 {
    let (p, slot, now) = plan();
    let kind = item.kind;
    let due = item.due_time;
    assert_eq!(due, now - 60_000);
    let pos = queue::add(s, q, due - 60_000, item).unwrap();
    let before = s.roots();
    assert!(service(q, s, &p, slot - 1, now - 30_000).unwrap().ran.is_empty());
    assert_eq!(s.roots(), before);
    let r = super::replay(s, slot, |view| service(q, view, &p, slot, now).unwrap());
    assert_eq!(r.ran, vec![pos]);
    assert!(r.work > 0);
    let after = s.roots();
    assert_ne!(before, after);
    assert_eq!(queue::head(s, q).unwrap().pending, pending);
    assert!(service(q, s, &p, slot + 1, now + 30_000).unwrap().ran.is_empty());
    assert_eq!(after, s.roots());
    println!("CHECK|{kind:04X}|{q}|{due}|{now}|{}|{label}", r.work);
    r.work
}

#[test]
fn holds_and_proofs_have_distinct_lifetimes() {
    let (_, _, now) = plan();
    let due = now - 60_000;
    let w = [2; 20];
    let id = [3; 32];
    let mut s = State::new();
    for (end, kept, tag) in [(due + 120_000, true, "renewed"), (due, false, "expired")] {
        let it = holds::hold_end_item(&w, &id, due);
        let k = keys::held_payments(&it.object_ref);
        let rec = HeldPayments {
            stamp: [7; 32],
            holds: vec![HeldPayment { hold_id: id, amount: 13, due_ms: due - 180_000, end_ms: end }],
        };
        typed::put(&mut s, &k, &rec).unwrap();
        assert_eq!(once(&mut s, EXPIRY, it, 0, tag), 8700);
        assert_eq!(records::exists(&s, &k).unwrap(), kept);
        if kept {
            assert_eq!(typed::get::<HeldPayments, _>(&s, &k).unwrap(), rec);
        }
        let k = keys::eth_approval_proven(&w, &id);
        let rec = EthApprovalProven { expires_ms: end, number: 32, eth_block: 32, code_at: 32, facts: 32 };
        typed::put(&mut s, &k, &rec).unwrap();
        assert_eq!(once(&mut s, EXPIRY, approvals::proven_end_item(&w, &id, due), 0, tag), 8700);
        assert_eq!(records::exists(&s, &k).unwrap(), kept);
        if kept {
            assert_eq!(typed::get::<EthApprovalProven, _>(&s, &k).unwrap(), rec);
        }
    }
}

#[test]
fn detached_policy_terms_retired_only_if_matching() {
    let (_, _, now) = plan();
    let due = now - 60_000;
    let account = [7; 32];
    let k = keys::pending_terms(&account);
    for (end, kept, tag) in [(due + 120_000, true, "new_terms"), (due, false, "orphan_removed")] {
        let mut s = State::new();
        let rec = PendingTerms { applies_at_ms: end, flags: 1, status: PendingTerms::PENDING, ..Default::default() };
        assert!(rec.well_formed());
        typed::put(&mut s, &k, &rec).unwrap();
        let it = Item { kind: 0x0f47, due_time: due, object_ref: account, data: vec![0] };
        assert_eq!(once(&mut s, EXPIRY, it, 0, tag), 21700);
        assert_eq!(records::exists(&s, &k).unwrap(), kept);
        if kept {
            assert_eq!(typed::get::<PendingTerms, _>(&s, &k).unwrap(), rec);
        }
    }
}

#[test]
fn header_retention_and_replacement() {
    let (p, slot, now) = plan();
    let due = now - 60_000;
    let keep = p.rules.eth_proof_keep_ms;
    assert!(keep > 2 * BUCKET_MS);
    let k = keys::eth_header(32);
    let end = now + 2 * BUCKET_MS - 60_000;
    for (source, until, work, pending, tag) in [
        (SOURCE_HEAD, due, 8700, 0, "committed_preserved"),
        (SOURCE_PROVEN, now, 8700, 0, "exact_expiry"),
        (SOURCE_PROVEN, end, 16100, 1, "renewed_requeued"),
    ] {
        let mut s = State::new();
        let rec = EthHeader {
            source,
            added_ms: until - keep,
            hash: [7; 32],
            state_root: [8; 32],
            receipts_root: [9; 32],
            timestamp: (until - keep) / 1000,
            next: 0,
        };
        typed::put(&mut s, &k, &rec).unwrap();
        let it = Item { kind: 0x0f80, due_time: due, object_ref: [0; 32], data: k.clone() };
        assert_eq!(once(&mut s, EXPIRY, it, pending, tag), work);
        if source == SOURCE_HEAD || pending > 0 {
            assert_eq!(typed::get::<EthHeader, _>(&s, &k).unwrap(), rec);
        }
        if pending > 0 {
            let next = now + 2 * BUCKET_MS;
            let offset = 2 * BUCKET_MS / 30_000;
            let r = service(EXPIRY, &mut s, &p, slot + offset - 1, next - 30_000).unwrap();
            assert!(r.ran.is_empty());
            let r = service(EXPIRY, &mut s, &p, slot + offset, next).unwrap();
            assert_eq!(r.work, 8700);
            assert_eq!(r.ran.len(), 1);
            assert_eq!(queue::head(&s, EXPIRY).unwrap().pending, 0);
        }
        assert_eq!(records::exists(&s, &k).unwrap(), source == SOURCE_HEAD);
    }
    let k = keys::eth_step(&[1; 32]);
    for (until, tag) in [(now, "step_removed"), (end, "new_step_preserved")] {
        let mut s = State::new();
        let rec = EthStep { node_hash: [9; 32], expires_ms: until };
        typed::put(&mut s, &k, &rec).unwrap();
        let it = Item { kind: 0x0f80, due_time: due, object_ref: [0; 32], data: k.clone() };
        assert_eq!(once(&mut s, EXPIRY, it, 0, tag), 8700);
        assert_eq!(records::exists(&s, &k).unwrap(), until > now);
        if until > now {
            assert_eq!(typed::get::<EthStep, _>(&s, &k).unwrap(), rec);
        }
    }
}
#[test]
fn decision_queue_drains_an_already_resolved_deposit() {
    let (p, _, now) = plan();
    let mut s = State::new();
    let due = now - 60_000;
    let it = Item {
        kind: 0x0f3b,
        due_time: due,
        object_ref: [5; 32],
        data: [&p.currency_asset[..], &due.to_be_bytes()].concat(),
    };
    assert_eq!(once(&mut s, queue::AI_DECIDING, it, 0, "cleared_earlier"), 80_000);
}

#[test]
fn stale_and_already_settled() {
    let (_, _, now) = plan();
    let id = [3; 32];
    let due = now - 60_000;
    let old = |kind, data| Item { kind, due_time: due, object_ref: id, data };
    for (q, item) in [
        (EXPIRY, old(0x0F34, vec![])),
        (EXPIRY, holds::hold_end_item(&[2; 20], &id, due)),
        (EXPIRY, approvals::proven_end_item(&[2; 20], &id, due)),
        (EXPIRY, old(0x0F45, vec![])),
        (EXPIRY, old(0x0F47, vec![1])),
        (EXPIRY, Item { kind: 0x0F80, due_time: due, object_ref: [0; 32], data: keys::eth_header(32) }),
        (MARKET, old(0x0F89, vec![])),
        (MARKET, old(0x0F8B, vec![])),
        (MARKET, old(0x0F8C, [&[0; 12][..], &[2; 20][..]].concat())),
    ] {
        let mut state = State::new();
        let empty = state.roots();
        once(&mut state, q, item, 0, "stale");
        assert_eq!(state.roots(), empty);
    }
}
