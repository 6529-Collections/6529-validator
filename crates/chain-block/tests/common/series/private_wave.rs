//! The manager sets the payer and the reader pays to join. The group key
//! signs proposals and rotates. Only the synthetic MLS fingerprints belong
//! on this chain. No private message or peer agreement enters the history.
use super::*;
use chain_state::records;
use chain_tx::{
    codes::{self, Reject, NOT_AUTHORIZED_FOR_OBJECT as WRONG_USER},
    ids::kind,
    private_groups as pg,
    testing::SessionKey,
    wave_ops::{self as wo, group},
};

const CAP: u128 = 1_000_000_000_000_000_000;

pub(crate) const CASE: Case = Case {
    name: "PRIVATE_WAVE",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[2, 6, 9, 12, 16, 18, 31, 33, 42, 44],
    durable: &[5, 8, 11, 14, 17, 32, 36, 43, 45],
    blocks: 267,
    requests: run,
};

fn ordinary(life: &mut Story<'_>, i: u8, op: &Op, expected: u16) -> B32 {
    let signed =
        transaction(&life.chain, life.next(), i, person(i), (op.code(), op.version()), op.to_value(), expected);
    life.submit_signed(signed, person(i), (0, 0))
}

fn group_at(life: &Story<'_>, g: B32) -> typed::PrivateGroup {
    typed::get_present(&life.chain.state, &keys::private_group(&g), "group").unwrap()
}

fn epoch_at(life: &Story<'_>, g: B32, n: u32) -> typed::KeyEpoch {
    typed::get_present(&life.chain.state, &keys::key_epoch(&g, n), "epoch").unwrap()
}

fn current(life: &Story<'_>, wave: B32) -> B32 {
    typed::get::<typed::WaveGroup, _>(&life.chain.state, &keys::wave_group(&wave)).unwrap().g
}

fn open(life: &mut Story<'_>, cut: u64) -> (B32, B32) {
    life.before(cut - 1);
    let list = Op::GroupCreate(wo::GroupCreate {
        visibility: group::PUBLIC,
        predicate_mode: group::LIST_ONLY,
        includes: vec![wo::Member { kind: group::PRINCIPAL, value: person(2) }],
        ..Default::default()
    });
    let order = transaction(&life.chain, life.next(), 1, person(1), (list.code(), list.version()), list.to_value(), 0);
    let group_id = object_id(&paid(life, order), 0, kind::GROUP);
    let wave = Op::WaveCreate(wo::WaveCreate {
        wave_type: wo::wave::CHAT,
        read_group: wo::GroupRef { group_id, version: 1 },
        ..Default::default()
    });
    let wave_id = object_id(&ordinary(life, 1, &wave, 0), 0, kind::WAVE);
    let commit_key = SessionKey::from_seed(b"initial private wave epoch").public_key();
    let create = Op::PrivateGroupCreate(pg::PrivateGroupCreate {
        wave_id,
        class: pg::RULE,
        disclosure: pg::PUBLIC,
        commit_key,
        inbox_key: [2; 32],
        relay: [3; 32],
        day_cap: 1,
        pay_until_ms: life.time() + DAY,
    });
    ordinary(life, 2, &create, WRONG_USER);
    assert!(!records::exists(&life.chain.state, &keys::wave_group(&wave_id)).unwrap());
    let created = life.time();
    let g = object_id(&ordinary(life, 1, &create, 0), 0, kind::PRIVATE_GROUP);
    let initial = group_at(life, g);
    assert_eq!((initial.class, initial.disclosure), (pg::RULE, pg::PUBLIC));
    assert_eq!((initial.epoch, initial.created_ms, initial.commit_key), (0, created, commit_key));
    assert_eq!((initial.payer, initial.payer_wallet), (person(1), wallet(1).address()));
    assert_eq!((initial.cap_asset, initial.day_cap, initial.day_spent), (life.cur(), 1, 0));
    ordinary(life, 1, &create, codes::WAVE_HAS_GROUP);
    assert_eq!(current(life, wave_id), g);
    assert_eq!(group_at(life, g), initial);
    (wave_id, g)
}

fn commit(g: B32, n: u32, ref_slot: u64, key: &SessionKey, label: u8) -> Op {
    Op::KeyEpochCommit(Box::new(pg::KeyEpochCommit {
        g,
        n,
        ref_slot,
        entry_hash: [label; 32],
        epoch_commitment: [label + 1; 32],
        next_key: key.public_key(),
        next_inbox: [label + 2; 32],
        next_relay: [label + 3; 32],
    }))
}

fn join(life: &mut Story<'_>, g: B32, key: &SessionKey) {
    let join = commit(g, 0, life.chain.slot, key, 10);
    ordinary(life, 3, &join, codes::JOINER_NOT_READER);
    assert_eq!(group_at(life, g).epoch, 0);
    let time = life.time();
    ordinary(life, 2, &join, 0);
    let joined = group_at(life, g);
    assert_eq!((joined.epoch, joined.top_epoch, joined.commit_key), (1, 1, key.public_key()));
    assert_eq!((joined.inbox_key, joined.relay, joined.day_spent), ([12; 32], [13; 32], 0));
    let e = epoch_at(life, g, 1);
    assert_eq!((e.status, e.included_ms, e.entry_hash, e.epoch_commitment), (pg::PENDING, time, [10; 32], [11; 32]));
    ordinary(life, 2, &join, codes::EPOCH_MISMATCH);
    let capped = signed_epoch(life, g, 1, key, proposal(g, 1, 0, 20));
    life.reject_signed(capped, codes::GROUP_DAY_CAP);
    assert!(!records::exists(&life.chain.state, &keys::proposal_entry(&g, 1, 0)).unwrap());
    let pay_until_ms = life.chain.sched.slot_start_ms(life.next() + 12).unwrap();
    let limit = Op::PrivateGroupPayerSet(pg::PrivateGroupPayerSet { g, day_cap: CAP, pay_until_ms });
    ordinary(life, 2, &limit, WRONG_USER);
    assert_eq!(group_at(life, g), joined);
    ordinary(life, 1, &limit, 0);
    let funded = group_at(life, g);
    assert_eq!(
        (funded.day_cap, funded.pay_until_ms, funded.payer, funded.day_spent),
        (CAP, pay_until_ms, person(1), 0)
    );
}

fn signed_epoch(life: &Story<'_>, g: B32, n: u32, key: &SessionKey, op: Op) -> Order {
    let rules = life.chain.sched.rules_at(life.next()).unwrap();
    let header = TxHeader {
        rule_version: rules.version,
        principal: g,
        key_type: pg::KEY_TYPE_EPOCH,
        key_id: pg::epoch_key_id(&key.public_key()),
        nonce: n.into(),
        not_before: life.time(),
        expires_at: life.time() + 60_000,
        fee_mode: 3,
        max_fee: 20 * CAP,
        max_work: pg::max_work_range(op.code(), rules).unwrap().0,
        ..Default::default()
    };
    let mut tx = SignedTx {
        network_id: rules.network_id,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    let mut sig = key.entry(&id);
    sig.key_type = pg::KEY_TYPE_EPOCH;
    tx.signatures.push(sig);
    let bytes = tx.encode().unwrap();
    assert_eq!(tx.op_version, 1);
    assert_eq!(SignedTx::decode_admitted(&bytes, rules).unwrap(), tx);
    Order { bytes, id, code: tx.op_type, signer: 1, expected: 0 }
}

fn proposal(g: B32, n: u32, index: u16, label: u8) -> Op {
    Op::KeyEpochProposal(pg::KeyEpochProposal { g, n, index, entry_hash: [label; 32] })
}

// An epoch request spends the payer's principal balance and daily allowance.
// It never advances that wallet's nonce. Its replay uses the proposal index
// or the signing key the commit just replaced.
fn charge_epoch(life: &mut Story<'_>, g: B32, order: Order, repeated: Reject) {
    let slot = life.next();
    let cur = life.cur();
    let payer = person(1);
    let balances = |life: &Story<'_>| {
        let s = &life.chain.state;
        let cash = |kind, owner| money::balance(s, kind, &owner, &cur).unwrap();
        (
            cash(HolderKind::Principal, payer),
            group_at(life, g).day_spent,
            (
                nonce::expected(s, &payer, &addr(1), 0).unwrap(),
                cash(HolderKind::Address, addr(1)),
                cash(HolderKind::Principal, person(2)),
            ),
        )
    };
    let (cash, spent, unchanged) = balances(life);
    let charge = receipt::check_retry(life.label, &life.chain, slot, &order, 1, repeated);
    assert!(charge > 0);
    let duplicate = Order { bytes: order.bytes.clone(), ..order };
    life.block(slot, Some(order));
    assert_eq!(balances(life), (cash - charge, spent + charge, unchanged));
    life.reject_signed(duplicate, repeated.code);
}

fn propose(life: &mut Story<'_>, g: B32, n: u32, key: &SessionKey, index: u16, label: u8) {
    let at = keys::proposal_entry(&g, n, index);
    assert!(!records::exists(&life.chain.state, &at).unwrap());
    let included_ms = life.time();
    let order = signed_epoch(life, g, n, key, proposal(g, n, index, label));
    charge_epoch(life, g, order, Reject::field(codes::PROPOSAL_INDEX, 3, 0));
    assert_eq!(epoch_at(life, g, n).proposals, index + 1);
    assert_eq!(
        typed::get::<typed::ProposalEntry, _>(&life.chain.state, &at).unwrap(),
        typed::ProposalEntry { entry_hash: [label; 32], included_ms }
    );
}

fn rotate(life: &mut Story<'_>, g: B32, key: &SessionKey, next: &SessionKey, label: u8) {
    let old = epoch_at(life, g, 1);
    let reference = life.chain.slot;
    let order = signed_epoch(life, g, 1, key, commit(g, 1, reference, next, label));
    charge_epoch(life, g, order, Reject::header(codes::KEY_REVOKED, 4));
    assert_eq!(old, epoch_at(life, g, 1));
    let moved = group_at(life, g);
    assert_eq!((moved.epoch, moved.top_epoch, moved.commit_key), (2, 2, next.public_key()));
    assert_eq!((moved.key_source, moved.repairer, moved.exclusive_until_ms), (pg::EXPORTER, ZERO32, 0));
    let written = epoch_at(life, g, 2);
    assert_eq!(
        (written.ref_slot, written.status, written.proposals, written.entry_hash),
        (reference, pg::PENDING, 0, [label; 32])
    );
}

fn repair(life: &mut Story<'_>, g: B32, old_key: &SessionKey, fixed: &SessionKey) {
    let before = group_at(life, g);
    let recover =
        Op::KeyEpochRepair(pg::KeyEpochRepair { g, m: 1, new_key: fixed.public_key(), cause: pg::CAUSE_INVALID });
    ordinary(life, 3, &recover, codes::REPAIR_NOT_ALLOWED);
    assert_eq!(group_at(life, g), before);
    let now = life.time();
    ordinary(life, 1, &recover, 0);
    let repaired = group_at(life, g);
    assert_eq!((repaired.epoch, repaired.top_epoch, repaired.commit_key), (1, 2, fixed.public_key()));
    assert_eq!(
        (repaired.key_source, repaired.repairer, repaired.exclusive_until_ms),
        (pg::REPAIR, person(1), now + pg::T_EXCL)
    );
    assert_eq!(repaired.day_spent, before.day_spent);
    assert_eq!(epoch_at(life, g, 1).proposals, 2);
    assert_eq!((epoch_at(life, g, 2).status, epoch_at(life, g, 2).proposals), (pg::REPAIRED, 0));
    assert!(!records::exists(&life.chain.state, &keys::proposal_entry(&g, 2, 0)).unwrap());
    ordinary(life, 1, &recover, codes::GROUP_RATE);
    let obsolete = signed_epoch(life, g, 2, old_key, proposal(g, 2, 1, 41));
    life.reject_signed(obsolete, codes::KEY_REVOKED);
    let blocked = commit(g, 1, life.chain.slot, old_key, 42);
    ordinary(life, 2, &blocked, codes::KEY_SOURCE);
    assert_eq!(group_at(life, g), repaired);
}

fn fill_epoch(life: &mut Story<'_>, g: B32, key: &SessionKey) {
    let limit = pg::MAX_PROPOSALS_PER_EPOCH;
    assert_eq!(limit, 8);
    for index in 1..limit {
        propose(life, g, 0, key, index, 72 + index as u8);
    }
    let full = epoch_at(life, g, 0);
    let payer = group_at(life, g);
    assert_eq!(full.proposals, limit);
    let ninth = signed_epoch(life, g, 0, key, proposal(g, 0, limit, 80));
    let id = chain_tx::hash::hex(&ninth.id);
    life.reject_signed(ninth, codes::PROPOSAL_INDEX);
    assert_eq!(group_at(life, g), payer);
    assert!(!records::exists(&life.chain.state, &keys::proposal_entry(&g, 0, limit)).unwrap());

    // The group can still pay to rotate. The new epoch starts at zero.
    let next = SessionKey::from_seed(b"after eight proposals");
    let rotation = signed_epoch(life, g, 0, key, commit(g, 0, life.chain.slot, &next, 81));
    charge_epoch(life, g, rotation, Reject::header(codes::KEY_REVOKED, 4));
    assert_eq!(epoch_at(life, g, 1).proposals, 0);
    propose(life, g, 1, &next, 0, 85);
    assert_eq!(epoch_at(life, g, 0), full);
    println!("EPOCH_FULL|{limit}|{id}|{}", payer.day_spent);
}

fn restart(life: &mut Story<'_>, cut: u64, wave_id: B32, g: B32, last: &SessionKey) {
    let previous = group_at(life, g);
    assert_eq!(previous.pay_until_ms, life.time());
    let expired = signed_epoch(life, g, 2, last, proposal(g, 2, 1, 55));
    life.reject_signed(expired, codes::GROUP_PAY_ENDED);
    let fresh = SessionKey::from_seed(b"new private group");
    let restart = |expected_epoch, expected_policy_version| {
        Op::PrivateGroupRestart(pg::PrivateGroupRestart {
            g,
            expected_epoch,
            expected_policy_version,
            class: pg::INVITE,
            disclosure: pg::SEALED,
            commit_key: fresh.public_key(),
            inbox_key: [70; 32],
            relay: [71; 32],
            day_cap: CAP,
            pay_until_ms: previous.created_ms + DAY,
        })
    };
    let renew = restart(2, 1);
    ordinary(life, 2, &renew, WRONG_USER);
    ordinary(life, 1, &restart(1, 1), codes::STALE_VERSION);
    ordinary(life, 1, &restart(2, 2), codes::STALE_VERSION);
    life.before(cut + 31);
    let allowed = previous.created_ms + pg::T_EXCL;
    assert_eq!(life.time() + 30_000, allowed);
    ordinary(life, 1, &renew, codes::GROUP_RATE);
    assert_eq!(life.time(), allowed);
    assert_eq!(current(life, wave_id), g);
    assert_eq!(group_at(life, g), previous);
    let successor = object_id(&ordinary(life, 1, &renew, 0), 0, kind::PRIVATE_GROUP);
    assert_ne!(successor, g);
    assert_eq!(current(life, wave_id), successor);
    let old = group_at(life, g);
    assert_eq!((old.status, old.successor), (pg::RESTARTED, successor));
    for n in 0..=2 {
        assert!(!records::exists(&life.chain.state, &keys::key_epoch(&g, n)).unwrap());
        for i in 0..2 {
            assert!(!records::exists(&life.chain.state, &keys::proposal_entry(&g, n, i)).unwrap());
        }
    }
    let active = group_at(life, successor);
    assert_eq!((active.class, active.disclosure), (pg::INVITE, pg::SEALED));
    assert_eq!(
        (active.status, active.epoch, active.day_spent, active.commit_key),
        (pg::ACTIVE, 0, 0, fresh.public_key())
    );
    let retired = signed_epoch(life, g, 2, last, proposal(g, 2, 1, 57));
    life.reject_signed(retired, codes::PRIVATE_GROUP_RESTARTED);
    ordinary(life, 1, &renew, codes::PRIVATE_GROUP_RESTARTED);
    // The same reader joined the old group. Reading the wave alone does
    // not allow a join or a repair of the new, invitation-only group.
    let denied = commit(successor, 0, life.chain.slot, last, 60);
    ordinary(life, 2, &denied, codes::GROUP_NOT_PUBLIC);
    let repair = Op::KeyEpochRepair(pg::KeyEpochRepair {
        g: successor,
        m: 0,
        new_key: last.public_key(),
        cause: pg::CAUSE_INVALID,
    });
    ordinary(life, 2, &repair, codes::REPAIR_NOT_ALLOWED);
    assert_eq!(group_at(life, successor), active);
    propose(life, successor, 0, &fresh, 0, 72);
    fill_epoch(life, successor, &fresh);
    assert_eq!(group_at(life, g), old);
}

fn run(life: &mut Story<'_>, cut: u64) {
    let (wave_id, g) = open(life, cut);
    let key = SessionKey::from_seed(b"first private wave epoch");
    join(life, g, &key);
    propose(life, g, 1, &key, 0, 20);
    let gap = signed_epoch(life, g, 1, &key, proposal(g, 1, 2, 22));
    life.reject_signed(gap, codes::PROPOSAL_INDEX);
    propose(life, g, 1, &key, 1, 21);
    let second = SessionKey::from_seed(b"second private wave epoch");
    let stale = signed_epoch(life, g, 1, &key, commit(g, 1, 0, &second, 30));
    life.reject_signed(stale, codes::REF_SLOT_STALE);
    rotate(life, g, &key, &second, 30);
    propose(life, g, 2, &second, 0, 40);
    let fixed = SessionKey::from_seed(b"repair private wave epoch");
    repair(life, g, &second, &fixed);
    let recovered = SessionKey::from_seed(b"recovered private wave epoch");
    rotate(life, g, &fixed, &recovered, 50);
    propose(life, g, 2, &recovered, 0, 54);
    restart(life, cut, wave_id, g, &recovered);
}
