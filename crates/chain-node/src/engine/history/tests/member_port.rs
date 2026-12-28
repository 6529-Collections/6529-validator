use super::*;
use crate::{
    driver::inbox::Peer,
    engine::{daily::GivenDays, import::ordered::PoolHistory, Engine},
    shell::{port::trial, run::AtNext},
};
use chain_block::{
    frame::{judge::NextSlot, slot_step, Inputs},
    testing::{genesis, sched, Keyed},
};
use chain_state::keys::HolderKind;
use chain_tx::{schema::Value, sig::Native, testing::Wallet, Op, SignedTx, TxHeader};
use std::sync::Arc;

const WHO: B32 = [4; 32];
fn funded(w: &Wallet) -> (Engine<MemStore, Peer>, u64) {
    let s = schedule();
    let mut store = MemStore::new();
    let prev = point(&mut store, &s, &[0; 32], &State::new(), 0, 3, Default::default());
    finalize(&mut store, &prev, &s);
    let st = store.finalized_state().fork();
    let fin = ChainCheckpoint { epoch: s.epoch(prev.header.slot).unwrap(), root: prev.record.root };
    let one = point_with(&mut store, &s, &prev.record.root, &st, 1, 4, fin, |state| {
        typed::put(
            state,
            &keys::randao_state(),
            &typed::RandaoState { mix: [9; 32], last_epoch: 0, oldest_epoch: 0, genesis_mix: [9; 32] },
        )
        .unwrap();
        typed::put(
            state,
            &keys::identity_import(),
            &typed::IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 1 },
        )
        .unwrap();
        typed::put(
            state,
            &keys::waves_import(),
            &typed::WavesImport { file_hash: [2; 32], count: 1, next: 1, start_ms: 0, done_height: 1 },
        )
        .unwrap();
        typed::put(
            state,
            &keys::principal(&WHO),
            &typed::Principal {
                kind: typed::Principal::PERSON,
                status: typed::Principal::ACTIVE,
                anchor: w.address(),
                wallets: 1,
                created_height: 1,
                ..Default::default()
            },
        )
        .unwrap();
        typed::put(
            state,
            &keys::address_binding(&w.address()),
            &typed::AddressBinding { principal_id: WHO, via: typed::AddressBinding::ANCHOR, ..Default::default() },
        )
        .unwrap();
        typed::put(state, &keys::bound_at(&WHO, 0), &typed::BoundAt { address: w.address() }).unwrap();
        chain_exec::money::credit(
            state,
            HolderKind::Principal,
            &WHO,
            &chain_tx::ids::asset_fake6529(),
            100_000_000_000_000_000_000,
        )
        .unwrap();
    });
    finalize(&mut store, &one, &s);
    let state = store.finalized_state().fork();
    let fin = ChainCheckpoint { epoch: s.epoch(one.header.slot).unwrap(), root: one.record.root };
    let two = point(&mut store, &s, &one.record.root, &state, 2, 5, fin);
    finalize(&mut store, &two, &s);
    let g = sched(vec![]);
    let mut e =
        Engine::from_anchor(MemStore::new(), &genesis(&g), g, Arc::new(Keyed), Arc::new(GivenDays::new())).unwrap();
    e.sched = s;
    e.network_id = NET;
    e.tree = tree(&store);
    e.store = store;
    (e, two.header.slot + 1)
}

fn signed(w: &Wallet, now: u64, work: u64, n: u64, kind: u64) -> Vec<u8> {
    let (op_type, op_version, body) = match kind {
        0 => (0x1113, 1, Value::Struct(vec![Value::b32(&[61; 32]), Value::Uint(1)])),
        1 => {
            let op = Op::ProfileReplace(chain_tx::ops::ProfileReplace { expected_version: 1, doc_cid: vec![] });
            (op.code(), op.version(), op.to_value())
        }
        _ => (
            0x1113,
            2,
            Value::Struct(vec![Value::b32(&[62; 32]), Value::b32(&[63; 32]), Value::Uint(0), Value::b32(&[64; 32])]),
        ),
    };
    let header = TxHeader {
        rule_version: 19,
        principal: WHO,
        key_type: 1,
        key_id: w.key_id(),
        nonce: n,
        not_before: now - 1000,
        expires_at: now + 120_000,
        fee_mode: 3,
        max_fee: 20_000_000_000_000_000_000,
        max_work: work,
        tip_per_ru: 1,
        ..Default::default()
    };
    let mut tx = SignedTx { network_id: NET, header, op_type, op_version, body, signatures: vec![] };
    tx.signatures.push(w.entry(&tx.tx_id().unwrap()));
    tx.encode().unwrap()
}

#[test]
fn pool_checks_the_window_before_capture_and_reuses_only_the_accepted_branch() {
    let w = Wallet::from_seed(b"ordered pool batch");
    let (e, slot) = funded(&w);
    let tree = e.tree();
    let height = tree.base().height;
    trial(&e, slot, |at| {
        let now = at.slot_ms();
        let work = at.rules().max_tx_work;
        let expired = signed(&w, now - 120_000, work, 0, 0);
        let vote = signed(&w, now, work, 0, 0);
        let profile = signed(&w, now, work, 1, 1);
        let next = signed(&w, now, work, 2, 2);
        let reason = chain_tx::codes::Reject::header(chain_tx::codes::EXPIRED, 9);
        assert_eq!(at.admit(&[], &expired), Some(Err(reason)));
        assert!(tree.numbers.borrow().get(height).is_none());
        assert_eq!(at.admit(&[], &vote), Some(Ok(())));
        // A new capture would repopulate the tree's numbering cache.
        // The batch retains its verified copy and issues fresh leases.
        assert!(tree.numbers.take().get(height).is_some());
        assert_eq!(at.admit(&[&vote, &profile], &next), Some(Ok(())));
        let judged = at.in_order(&[], &[], &[&vote, &vote, &profile, &next]).unwrap();
        assert_eq!(judged[2], [true, false, true, true]);
        assert!(tree.numbers.borrow().get(height).is_none());
    })
    .unwrap();
    trial(&e, slot, |at| {
        let vote = signed(&w, at.slot_ms(), at.rules().max_tx_work, 0, 0);
        assert_eq!(at.admit(&[], &vote), Some(Ok(())));
        assert!(tree.numbers.borrow().get(height).is_some());
    })
    .unwrap();
}

#[test]
fn mixed_charged_members_replay_in_the_same_prefix() {
    let w = Wallet::from_seed(b"charged ordered shell fixture");
    let (e, slot) = funded(&w);
    let tree = e.tree();
    let p = tree.parent(&tree.head(), tree.head_state()).unwrap();
    let rosters = crate::engine::lists::Rosters(e.store());
    let inp =
        Inputs { sched: e.sched(), tdh: e.tdh(), rosters: &rosters, bls: e.bls(), secp: &Native, start: e.start() };
    let step = slot_step(&p, slot, &inp).unwrap();
    let next = NextSlot::new(&p, &step, &inp).unwrap().unwrap();
    let items = [0, 1, 2].map(|n| signed(&w, next.time_ms(), next.rules().max_tx_work, n, n));
    let raw = items.each_ref().map(Vec::as_slice);
    let check = |pr: &Parent<'_>, at| PoolHistory::new(&e, pr, at, &inp)?.run(&raw[..1], |order| Ok(order.is_some()));
    assert!(check(&p, p.slot).is_err());
    let sibling = tree
        .parent(&tree.head(), tree.head_state())
        .map(|mut x| {
            x.root = [99; 32];
            x
        })
        .unwrap();
    assert!(check(&sibling, slot).is_err());
    assert!(check(&p, slot).unwrap());
    let later = PoolHistory::new(&e, &p, slot + 1, &inp).unwrap();
    let stale = later.run(&raw[..1], |order| {
        let s = order.unwrap();
        next.ordered_txs(&p, &inp, &Diff::default(), &Diff::default(), &raw, false, s.timeline, s.opening, s.archive)
    });
    assert!(matches!(stale, Err(ExecError::Invariant("pool prefix changed"))));
    trial(&e, slot, |at| {
        for i in 0..raw.len() {
            assert_eq!(at.admit(&raw[..i], raw[i]), Some(Ok(())), "{i}");
        }
        let valid = at.in_order(&[], &[], &raw).unwrap();
        assert_eq!(valid[2], [true, true, true]);
        assert_eq!(at.in_order(&[], &[], &raw), Some(valid));
        assert_eq!(at.in_order(&[], &[], &[raw[0], raw[0], raw[1]]).unwrap()[2], [true, false, true]);
    })
    .unwrap();
    replay(&e, slot, &items);
}

// The accepted synthetic header chain supplies the parent. Use the
// test-chain BLS model for the carrier, native signed envelopes for TXS.
fn replay(e: &Engine<MemStore, Peer>, slot: u64, items: &[Vec<u8>]) -> (Block, Box<Applied>) {
    use chain_block::{
        copy::match_bytes,
        frame::{self, Gate, Verdict},
        propose::{assemble_ordered_as, Contents},
        testing::sign,
    };
    let tree = e.tree();
    let p = tree.parent(&tree.head(), tree.head_state()).unwrap();
    let rosters = crate::engine::lists::Rosters(e.store());
    let inp =
        Inputs { sched: e.sched(), tdh: e.tdh(), rosters: &rosters, bls: e.bls(), secp: &Native, start: e.start() };
    let raw: Vec<_> = items.iter().map(Vec::as_slice).collect();
    let epoch = e.sched().epoch(slot).unwrap();
    let maker = list(e.sched().cycle_day(slot).unwrap().try_into().unwrap()).1[0];
    let sig = |digest: &B32| sign(digest, &[(&maker.pubkey, 1)]);
    let reveal = sig(&chain_block::roots::randao_digest(&NET, epoch));
    let contents = Contents { txs: items.to_vec(), ..Default::default() };
    let propose = PoolHistory::new(e, &p, slot, &inp).unwrap();
    let unsigned = propose
        .run(&raw, |order| {
            let a = order.unwrap();
            let full = Inputs { rosters: a.rosters, ..inp };
            assemble_ordered_as(
                &p,
                slot_step(&p, slot, &full)?,
                &maker.key_id,
                reveal,
                &contents,
                &full,
                a.timeline,
                a.opening,
                a.archive,
            )
        })
        .unwrap()
        .unwrap();
    let seal = sig(&unsigned.digest());
    let (block, first) = unsigned.seal(seal);
    let matched = match_bytes(&block.encode(), &NET, e.sched(), e.bls()).unwrap();
    let receive = PoolHistory::new(e, &p, slot, &inp).unwrap();
    let second = receive
        .run(&raw, |order| {
            let a = order.unwrap();
            let full = Inputs { rosters: a.rosters, ..inp };
            let Gate::Ready(step) = frame::process_slots(&p, &block.header, slot, &full)? else {
                panic!("slot unavailable")
            };
            let checked = frame::check_copy(&step, &matched, &NET, e.bls())?.unwrap();
            frame::execute_ordered_with_recovery(&p, step, checked, Some(a.timeline), &full, a.opening, a.archive)
        })
        .unwrap();
    let Verdict::Valid(second) = second else { panic!("replay failed {second:?}") };
    assert_eq!(first.results_root, second.results_root);
    if items.len() == 4 {
        assert_ne!(second.results[0].code, 0);
    }
    assert_eq!(second.results.len(), items.len());
    assert!(second.results.iter().all(|r| r.fee_paid > 0 && r.ru_used > 0));
    assert_eq!(first.prepared.diff(), second.prepared.diff());
    let mut built = p.state.fork();
    let mut received = p.state.fork();
    built.commit(first.prepared).unwrap();
    received.commit(second.prepared.clone()).unwrap();
    assert_eq!(built.roots(), received.roots());
    assert_ne!(built.roots(), p.state.roots());
    let a = chain_tx::envelope::admit(&items[0], inp.sched.rules_at(slot).unwrap()).unwrap();
    let nonce = |state: &State| chain_exec::nonce::expected(state, &WHO, &a.tx.header.key_id, 0).unwrap();
    assert_eq!(nonce(p.state), 0);
    assert_eq!(nonce(&received), items.len() as u64);
    let balance = |state: &State| {
        chain_exec::money::balance(state, HolderKind::Principal, &WHO, &chain_tx::ids::asset_fake6529()).unwrap()
    };
    assert_eq!(balance(p.state) - balance(&received), second.results.iter().map(|r| r.fee_paid).sum::<u128>());
    (block, second)
}

// Deliberately absent committee and charter. The payer signature and
// consensus body commitments must be real even for a charged refusal.
fn unsupported_open(w: &Wallet, at: &impl AtNext) -> Vec<u8> {
    use chain_tx::champion_lifecycle::{voted, ACT};
    use Value::{Bool, Bytes, List, Struct, Uint as U};
    let now = u128::from(at.slot_ms());
    let r = at.rules();
    let slot = u128::from(r.slot_ms);
    let end = now + 40 * slot;
    let at_fee = now + 4 * slot;
    let id = |n| Bytes(vec![n; 32]);
    let header = TxHeader {
        rule_version: r.version,
        principal: WHO,
        key_type: 1,
        key_id: w.key_id(),
        nonce: 0,
        not_before: at.slot_ms(),
        expires_at: at_fee.try_into().unwrap(),
        fee_mode: 3,
        max_fee: 20_000_000_000_000_000_000,
        max_work: r.max_tx_work,
        ..Default::default()
    };
    let row = Struct(vec![
        id(1),
        U(1),
        U(now / 86_400_000),
        U(0),
        U(1),
        id(2),
        U(10),
        id(3),
        id(8),
        id(0),
        U(end),
        U(0),
        U(1),
        U(0),
        Bytes(vec![11; 64]),
        Bytes(vec![0; 64]),
    ]);
    let fee = Struct(vec![
        Value::b32(&r.currency_asset),
        U(header.max_fee),
        U(header.max_work.into()),
        U(at_fee),
        U(0),
        U(r.max_tx_bytes as u128),
    ]);
    let mut fields = vec![
        U(1),
        id(1),
        id(2),
        id(3),
        id(4),
        id(0),
        id(0),
        id(0),
        id(7),
        id(8),
        U(1),
        U(now - slot),
        U(end + slot),
        U(now),
        U(now + 8 * slot),
        U(end),
        U(now),
        U(end),
        U(2),
        U(500),
        U(1),
        U(2),
        id(9),
        id(10),
        U(1),
        U(0),
        List(vec![row]),
        fee,
        Bytes(vec![1; 16]),
        Bytes(vec![2; 96]),
        id(12),
        U(6),
        Bool(false),
        Bool(true),
        U(4097),
    ];
    let mut draft = voted::parse(&Struct(fields.clone())).unwrap();
    draft.action = draft.opening_action(&NET).unwrap();
    fields[2] = Value::b32(&draft.action);
    fields[1] = Value::b32(&draft.expect_source(&NET, &header));
    let body = Struct(fields);
    voted::check(&body, &header, r).unwrap();
    let mut tx =
        SignedTx { network_id: NET, header, op_type: ACT, op_version: voted::VERSION, body, signatures: vec![] };
    tx.signatures.push(w.entry(&tx.tx_id().unwrap()));
    let bytes = tx.encode().unwrap();
    let a = chain_tx::envelope::admit(&bytes, r).unwrap();
    chain_tx::envelope::verify_signature(&a, None, &Native).unwrap();
    bytes
}

#[test]
fn unapproved_open_is_not_authority_and_missing_history_cannot_drop_an_ordinary_item() {
    let w = Wallet::from_seed(b"charged ordered opening");
    let (mut e, slot) = funded(&w);
    let items = trial(&e, slot, |at| {
        let op = |nonce, kind| signed(&w, at.slot_ms(), at.rules().max_tx_work, nonce, kind);
        let all = [unsupported_open(&w, at), op(1, 0), op(2, 1), op(3, 2)];
        let raw = all.each_ref().map(Vec::as_slice);
        for (i, tx) in raw.iter().enumerate() {
            assert_eq!(at.admit(&raw[..i], tx), Some(Ok(())), "item {i}");
        }
        assert_eq!(at.in_order(&[], &[], &raw).unwrap()[2], [true; 4]);
        all
    })
    .unwrap();
    replay(&e, slot, &items);
    let head = e.tree().head();
    let saved = e.store.history(&head).unwrap().unwrap();
    e.store.put_history(&head, &[]).unwrap();
    trial(&e, slot, |at| {
        let now = at.slot_ms();
        let work = at.rules().max_tx_work;
        let vote = signed(&w, now, work, 0, 0);
        let profile = signed(&w, now, work, 0, 1);
        assert_eq!(at.admit(&[], &vote), None);
        assert_eq!(at.admit(&[], &profile), Some(Ok(())));
        assert_eq!(at.in_order(&[], &[], &[&vote, &profile]).unwrap()[2], [false, true]);
    })
    .unwrap();
    e.store.put_history(&head, &saved).unwrap();
    trial(&e, slot, |at| {
        assert_eq!(at.admit(&[], &items[0]), Some(Ok(())));
    })
    .unwrap();
}

// A syntactically complete statement without an accepted draw. This
// exercises the read-only slot judge. No transaction is signed or sent.
#[test]
fn wallet_preview_declines_an_unproved_rotation_without_changing_the_parent() {
    use chain_tx::{champion_governance::rotation, envelope::inspect_wallet_draft};

    let w = Wallet::from_seed(b"charged ordered shell fixture");
    let (mut engine, slot) = funded(&w);
    let head = engine.tree().head();
    let rules = engine.sched().rules_at(slot).unwrap();
    let now = engine.sched().slot_start_ms(slot).unwrap();
    let mut statement = vec![1; rotation::joint_approval_max(0)];
    statement[0] = rotation::VERSION as u8;
    let tx = SignedTx {
        network_id: NET,
        header: TxHeader {
            rule_version: rules.version,
            principal: WHO,
            key_type: 1,
            key_id: w.key_id(),
            not_before: now,
            expires_at: now + 120_000,
            fee_mode: 3,
            max_fee: 20_000_000_000_000_000_000,
            max_work: rules.max_tx_work,
            ..Default::default()
        },
        op_type: rotation::FORM.0,
        op_version: rotation::FORM.1,
        body: Value::Struct(vec![
            Value::b32(&[1; 32]),
            Value::Uint(0),
            Value::Uint(1),
            Value::Uint(7),
            Value::b32(&[3; 32]),
            Value::b32(&[4; 32]),
            Value::b32(&[5; 32]),
            Value::Bytes(statement),
        ]),
        signatures: vec![],
    };
    let raw = tx.unsigned_bytes().unwrap();
    let id = tx.tx_id().unwrap();
    let inspected = inspect_wallet_draft(&raw, rules).unwrap();
    assert_eq!(inspected.tx_id(), id);
    assert_eq!(inspected.signed_tx(), &tx);
    let asset = rules.currency_asset;
    let state = |e: &Engine<MemStore, Peer>| {
        let s = e.tree().head_state();
        let nonce = chain_exec::nonce::expected(s, &WHO, &w.key_id(), 0).unwrap();
        let balance = chain_exec::money::balance(s, HolderKind::Principal, &WHO, &asset).unwrap();
        (e.tree().head(), s.roots(), nonce, balance)
    };
    let before = state(&engine);
    assert_eq!(before.2, 0);
    assert!(before.3 > tx.header.max_fee);
    let mut other = head;
    other[0] ^= 1;
    let mut wrong = id;
    wrong[0] ^= 1;
    assert!(engine.check_wallet_draft(&other, slot, &raw, &id).unwrap().is_none());
    assert!(engine.check_wallet_draft(&head, slot, &raw, &wrong).unwrap().is_none());
    assert!(engine.check_wallet_draft(&head, slot - 1, &raw, &id).unwrap().is_none());
    assert!(engine.check_wallet_draft(&head, slot, &tx.encode().unwrap(), &id).unwrap().is_none());
    for at in [slot, slot + 1] {
        assert!(engine.check_wallet_draft(&head, at, &raw, &id).unwrap().is_none());
        assert_eq!(state(&engine), before);
    }

    // Storage failure is not a policy verdict. Re-reading the same
    // prospective position must not reuse an old inspection.
    engine.store.put_history(&head, &[]).unwrap();
    assert!(engine.check_wallet_draft(&head, slot, &raw, &id).is_err());
    assert_eq!(state(&engine), before);
}

#[test]
fn checked_fork_cut_rebuilds_the_state_before_charged_members() {
    let w = Wallet::from_seed(b"charged prefix archive");
    let (mut e, slot) = funded(&w);
    let mut commits = vec![];
    for selected in [slot, slot + 1] {
        let rules = e.sched().rules_at(selected).unwrap();
        let now = e.sched().slot_start_ms(selected).unwrap();
        let items = [signed(&w, now, rules.max_tx_work, 0, 0)];
        let (block, applied) = replay(&e, selected, &items);
        let expected = applied.before_transactions().unwrap().roots();
        assert_ne!(expected, applied.prepared.roots());
        assert_ne!(expected, e.tree().head_state().roots());
        let h = &block.header;
        let record = BlockRecord {
            root: h.block_root(),
            parent: h.parent_root,
            slot: h.slot,
            height: h.height,
            day: u32::try_from(e.sched().cycle_day(selected).unwrap()).unwrap(),
            beside: applied.beside.clone(),
        };
        e.store.put_block(&record, &block.encode()).unwrap();
        commits.push((record.root, h.height, expected));
        e.tree
            .insert(Held {
                record,
                header: block.header,
                applied,
                checkpoints: Checkpoints::default(),
                arrival_ms: 0,
                proven: vec![],
            })
            .unwrap();
    }
    e.tree.set_head(&commits[1].0).unwrap();
    for (id, height, expected) in commits {
        let b = loaded(e.tree(), e.store(), e.sched(), &id).unwrap().unwrap();
        let rosters = Rosters::new(e.store(), &b);
        let inp =
            Inputs { sched: e.sched(), tdh: e.tdh(), rosters: &rosters, bls: e.bls(), secp: &Native, start: e.start() };
        assert!(b.before_transactions(height).is_none());
        assert!(b.replay_before_transactions(height + 1, e.store(), &inp).is_err());
        let old = sched(vec![]);
        assert!(b.replay_before_transactions(height, e.store(), &Inputs { sched: &old, ..inp }).is_err());
        assert!(b.before_transactions(height).is_none());
        b.replay_before_transactions(height, e.store(), &inp).unwrap();
        assert_eq!(b.before_transactions(height).unwrap().roots(), expected);
    }
}
