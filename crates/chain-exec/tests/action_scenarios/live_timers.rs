//! Exercise live subjects alongside the no-op cases. The typed records
//! here start immediately before the end of their expiry bucket.
use super::*;
use chain_exec::{
    bindings::held,
    control,
    decisions::polls,
    typed::{
        ApprovalAt, BindingScan, Capability, ControlChange, ControlPending, Handle, HandleTakeBack, Hold, Meta, Nonce,
        Poll, PollCount, Principal, Proposal, ResultRecord, SessionKey,
    },
};
use chain_state::keys::{self, APPROVER_CLUSTER, APPROVER_PRINCIPAL};

const PERSON: [u8; 32] = [18; 32];
const ID: [u8; 32] = [19; 32];

#[test]
fn active_and_revoked_session_keys_fold_their_lanes_on_different_notices() {
    let (_, _, now) = plan();
    let due = now - 60_000;
    let key = chain_tx::hash::address_word(&[3; 20]);
    let pk = keys::principal(&PERSON);
    let sk = keys::session_key(&PERSON, &key);
    let cap = keys::capability(&ID);
    for live in [true, false] {
        let mut s = State::new();
        let pr = Principal {
            kind: Principal::PERSON,
            status: Principal::ACTIVE,
            grants: live as _,
            session_keys: live as _,
            nonce_floor: 4,
            ..Default::default()
        };
        typed::put(&mut s, &pk, &pr).unwrap();
        let grant = Capability {
            version: 1,
            grantor: PERSON,
            grantee_kind: 1,
            grantee: key,
            ops: vec![0x0901],
            expires_at: due,
            status: if live { Capability::ACTIVE } else { Capability::REVOKED },
            ..Default::default()
        };
        typed::put(&mut s, &cap, &grant).unwrap();
        let session = SessionKey {
            key_type: 1,
            grant_id: ID,
            lanes_used: 1 << 7,
            status: if live { SessionKey::ACTIVE } else { SessionKey::REVOKED },
            added_height: 1,
            revoked_height: if live { 0 } else { 2 },
            ..Default::default()
        };
        typed::put(&mut s, &sk, &session).unwrap();
        let lane = keys::nonce(&PERSON, &key, 7);
        typed::put(&mut s, &lane, &Nonce { next: 9 }).unwrap();
        if !live {
            let cleanup = items::namespace_cleanup(&ID, &PERSON, &key, due);
            assert_eq!(once(&mut s, EXPIRY, cleanup, 0, "revoked"), 75_300);
            assert!(!records::exists(&s, &sk).unwrap());
            assert!(records::exists(&s, &cap).unwrap());
        }
        assert_eq!(
            once(&mut s, EXPIRY, items::grant_end(&ID, due), 0, if live { "active" } else { "revoked" }),
            79_000
        );
        assert!(!records::exists(&s, &cap).unwrap());
        assert!(!records::exists(&s, &sk).unwrap());
        assert!(!records::exists(&s, &lane).unwrap());
        let pr: Principal = typed::get(&s, &pk).unwrap();
        assert_eq!((pr.grants, pr.session_keys, pr.nonce_floor), (0, 0, 9));
    }
}

#[test]
fn cooldown_releases_only_the_matching_right_to_take_back_a_handle() {
    let (_, _, now) = plan();
    let due = now - 60_000;
    for right in ["lapsed", "retained"] {
        let mut s = State::new();
        let name = keys::handle("lapsed");
        let key = keys::handle_take_back(&PERSON);
        typed::put(
            &mut s,
            &name,
            &Handle { status: Handle::RESERVED, principal_id: PERSON, reserved_until: due, since: 1 },
        )
        .unwrap();
        typed::put(&mut s, &key, &HandleTakeBack { handle: right.into() }).unwrap();
        assert_eq!(once(&mut s, EXPIRY, items::cooldown_end("lapsed", due), 0, right), 12_400);
        assert!(!records::exists(&s, &name).unwrap());
        assert_eq!(records::exists(&s, &key).unwrap(), right == "retained");
    }
}

#[test]
fn poll_close_commits_the_tallies_and_consumes_one_open_slot() {
    let (_, height, now) = plan();
    let due = now - 60_000;
    let mut s = State::new();
    let pk = keys::poll(&ID);
    let ck = keys::poll_count(&PERSON);
    let poll = Poll {
        wave_id: PERSON,
        option_count: 2,
        max_choices: 1,
        options_hash: [91; 32],
        close_time: due,
        status: polls::poll_status::OPEN,
        ballots: 3,
        tallies: vec![2, 1],
        ..Default::default()
    };
    typed::put(&mut s, &pk, &poll).unwrap();
    typed::put(&mut s, &ck, &PollCount { open: 1 }).unwrap();
    assert_eq!(once(&mut s, EXPIRY, polls::occurrence(&ID, due), 0, "close"), 14_800);
    assert_eq!(typed::get::<PollCount, _>(&s, &ck).unwrap().open, 0);
    assert_eq!(typed::get::<Poll, _>(&s, &pk).unwrap().status, polls::poll_status::CLOSED);
    let record: ResultRecord = typed::get(&s, &keys::result(&ID, due)).unwrap();
    assert_eq!(record.settled_height, height);
    assert_eq!(record.outcome_hash, polls::outcome_hash(&ID, &poll.options_hash, 3, &[2, 1]).unwrap());
}

#[test]
fn purge_ends_seventeen_approvals_over_two_budgeted_passes() {
    let (p, slot, now) = plan();
    let due = now - 60_000;
    let mut s = State::new();
    let pk = keys::proposal(&ID);
    let n = 17;
    typed::put(
        &mut s,
        &pk,
        &Proposal { approvals: n, status: Proposal::EXECUTED, expires_ms: due, ..Default::default() },
    )
    .unwrap();
    for i in 0..n {
        let at = ApprovalAt { principal_id: [i as u8 + 1; 32], cluster: [i as u8 + 41; 32] };
        typed::put(&mut s, &keys::approval_at(&ID, i), &at).unwrap();
        records::write(&mut s, &keys::approval(&ID, APPROVER_PRINCIPAL, &at.principal_id), vec![]).unwrap();
        records::write(&mut s, &keys::approval(&ID, APPROVER_CLUSTER, &at.cluster), vec![]).unwrap();
    }
    let item = Item { kind: 0x0f3d, due_time: due, object_ref: ID, data: vec![] };
    let (bucket, _) = queue::add(&mut s, EXPIRY, due - 60_000, item).unwrap();
    for (seq, kind, left) in [(0, 0x0f3d, 17), (1, 0x0f3e, 1), (2, 0x0f3e, 0)] {
        let it = queue::item(&s, EXPIRY, bucket, seq).unwrap();
        assert_eq!(it.kind, kind);
        let cost = items::ItemCosts::of(&p).cost(&it);
        let env = Env {
            params: &p,
            block: Block { height: slot + seq, time_ms: now + seq * 30_000 },
            tdh: &HeldLists::new(),
            entry_ordinal: &EntryOrdinal::new(),
        };
        let run = super::super::replay(&mut s, slot + seq, |s| items::run_queue(s, &env, 64, 0).unwrap());
        assert_eq!((run.ran, run.work), (vec![(bucket, seq)], cost));
        assert_eq!(typed::get::<Proposal, _>(&s, &pk).unwrap().approvals, left);
        for i in 0..n {
            assert_eq!(records::exists(&s, &keys::approval_at(&ID, i)).unwrap(), i < left);
            assert_eq!(
                records::exists(&s, &keys::approval(&ID, APPROVER_PRINCIPAL, &[i as u8 + 1; 32])).unwrap(),
                i < left
            );
            assert_eq!(
                records::exists(&s, &keys::approval(&ID, APPROVER_CLUSTER, &[i as u8 + 41; 32])).unwrap(),
                i < left
            );
        }
        println!("PURGE|{kind:04X}|{seq}|{cost}|{left}");
    }
    assert!(!records::exists(&s, &pk).unwrap());
    assert_eq!(queue::head(&s, EXPIRY).unwrap(), queue::Head::default());
}

#[test]
fn a_delayed_binding_pass_moves_the_live_keep_round_one_day() {
    let (_, _, now) = plan();
    let due = now - 60_000;
    let mut s = State::new();
    let today = (now / BUCKET_MS) as u32;
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: today }).unwrap();
    typed::put(&mut s, &keys::binding_scan(), &BindingScan { scan_day: today - 1, ..Default::default() }).unwrap();
    typed::put(
        &mut s,
        &keys::principal(&PERSON),
        &Principal { kind: Principal::PERSON, status: Principal::HELD, ..Default::default() },
    )
    .unwrap();
    let hk = keys::hold(&PERSON);
    let hold =
        Hold { held_day: today - 2, senior_at_hold: 1, seniors: vec![[21; 20]], keep_ends_ms: due, contested: 0 };
    typed::put(&mut s, &hk, &hold).unwrap();
    assert_eq!(once(&mut s, EXPIRY, held::keep_due_item(&PERSON, due), 1, "waits_one_day"), 165_000);
    let later = due + BUCKET_MS;
    assert_eq!(typed::get::<Hold, _>(&s, &hk).unwrap(), Hold { keep_ends_ms: later, ..hold });
    assert_eq!(queue::item(&s, EXPIRY, later / BUCKET_MS, 0).unwrap(), held::keep_due_item(&PERSON, later));
}

#[test]
fn control_join_needs_the_proposer_to_remain_bound() {
    use chain_exec::{bindings, membership};
    let (p, slot, now) = plan();
    let due = now - 60_000;
    let mut s = State::new();
    let proposer = [15; 20];
    let change = ControlChange {
        principal_id: PERSON,
        kind: chain_tx::envelope::CHANGE_JOIN,
        proposer,
        wallet: [6; 20],
        due_ms: due,
        policy: None,
        cosigners: vec![],
        status: ControlChange::PENDING,
        reason: 0,
        lapsed_ms: 0,
        signer_key: proposer,
        path: ControlChange::PATH_IDENTITY,
        flags: 0,
        delegate_seqs: vec![],
    };
    let list = ControlPending { changes: vec![ID], proposers: vec![proposer], lapsed: vec![] };
    let ck = keys::control_change(&ID);
    let pk = keys::control_pending(&PERSON);
    typed::put(
        &mut s,
        &keys::principal(&PERSON),
        &Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Default::default() },
    )
    .unwrap();
    typed::put(&mut s, &ck, &change).unwrap();
    typed::put(&mut s, &pk, &list).unwrap();
    let item = Item { kind: control::CONTROL_DUE, due_time: due, object_ref: ID, data: vec![] };
    let mut bound = s.fork();
    membership::bind(&mut bound, &PERSON, &proposer, membership::VIA_JOINED, 1, slot - 2, p.rules.ptdh()).unwrap();
    assert_eq!(once(&mut bound, EXPIRY, item.clone(), 0, "applied"), 376_600);
    assert!(!records::exists(&bound, &ck).unwrap());
    assert!(!records::exists(&bound, &pk).unwrap());
    let binding = bindings::binding_of(&bound, &change.wallet).unwrap().unwrap();
    assert_eq!((binding.principal_id, binding.index), (PERSON, 1));
    assert_eq!(typed::get::<Principal, _>(&bound, &keys::principal(&PERSON)).unwrap().wallets, 2);
    assert_eq!(once(&mut s, EXPIRY, item, 0, "left"), 376_600);
    assert_eq!(
        typed::get::<ControlChange, _>(&s, &ck).unwrap(),
        ControlChange { status: ControlChange::LAPSED, reason: control::lapse::PROPOSER, lapsed_ms: now, ..change }
    );
    assert_eq!(
        typed::get::<ControlPending, _>(&s, &pk).unwrap(),
        ControlPending { changes: vec![], proposers: vec![], lapsed: vec![ID] }
    );
}

#[test]
fn waiting_policy_checks_the_original_delegate_term_at_the_boundary() {
    use chain_exec::{
        policy,
        typed::{AccountPolicy, PendingPolicy, PendingTerm},
        wallet_delegates,
    };
    use chain_tx::{
        hash::address_word,
        shared::{Policy, PolicyMember, PolicyNode},
        wallet_delegates as wd,
    };

    fn rule(key: u8) -> Policy {
        let member = PolicyMember { kind: 1, id: address_word(&[key; 20]) };
        let node = || PolicyNode::new(1, vec![], vec![0]);
        Policy::from_rules(vec![member], vec![(1, vec![node()]), (2, vec![node()])])
    }

    let (params, _, now) = plan();
    let due = now - 60_000;
    let wallet = [1; 20];
    let delegate = [33; 20];
    let key = keys::pending_terms(&PERSON);
    let item = Item { kind: policy::due::POLICY_DUE, due_time: due, object_ref: PERSON, data: vec![1] };
    for renewed in [false, true] {
        let mut s = State::new();
        let change = PendingPolicy {
            kind: PendingPolicy::WEAKENING | PendingPolicy::BY_CONTRACT_WALLET,
            policy: rule(2),
            applies_at_ms: due,
        };
        let rec = AccountPolicy { policy: rule(1), pending: Some(change), seq: 4 };
        policy::put(&mut s, &PERSON, &rec).unwrap();
        wallet_delegates::write_record(&mut s, &wallet, delegate, due - BUCKET_MS).unwrap();
        let terms = PendingTerms {
            applies_at_ms: due,
            flags: wd::BY_CONTRACT_WALLET | wd::BY_DELEGATE,
            terms: vec![PendingTerm { wallet, seq: 1 }],
            status: PendingTerms::PENDING,
            ..Default::default()
        };
        typed::put(&mut s, &key, &terms).unwrap();
        if renewed {
            wallet_delegates::write_record(&mut s, &wallet, delegate, due).unwrap();
        }
        let label = if renewed { "changed_term" } else { "current_term" };
        assert_eq!(once(&mut s, EXPIRY, item.clone(), 0, label), 25_400);
        let result = policy::record(&s, &PERSON).unwrap().unwrap();
        if renewed || wallet_delegates::signers_wait(&params.rules) {
            assert_eq!(result, AccountPolicy { pending: None, ..rec });
            let reason = if renewed { control::lapse::TERM_ENDED } else { control::lapse::SIGNERS_WAIT };
            assert_eq!(
                typed::get::<PendingTerms, _>(&s, &key).unwrap(),
                PendingTerms { status: PendingTerms::LAPSED, lapsed_ms: now, reason, ..terms }
            );
        } else {
            assert!(!records::exists(&s, &key).unwrap());
            assert_eq!(result.pending.as_ref().unwrap().kind, PendingPolicy::WEAKENING);
            assert_eq!(policy::settled(result, now).unwrap().policy, rule(2));
        }
    }
}
