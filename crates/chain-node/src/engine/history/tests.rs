//! Test the archive against already accepted synthetic records. Admission
//! and scheduling are separate checks. Use the real released rule history.
use super::*;
use crate::{
    engine::tree::{Base, Checkpoints},
    store::{disk::DiskStore, mem::MemStore, BlockRecord},
};
use chain_block::{
    codec::{BlockBody, BODY_ENCODING},
    frame::{Applied, Beside},
};
use chain_exec::{
    consensus::{ffg::ChainCheckpoint, RosterEntry},
    handlers::standing::follow::History,
};
use chain_state::Overlay;
use chain_tx::{
    ids::NETWORK_ID_CHAIN_1 as NET,
    schedule::{decode_schedule_file, rule_entry},
};

fn schedule() -> Schedule {
    let mut rows = decode_schedule_file(crate::release_schedule::CARRIED).unwrap();
    rows.truncate(18);
    let before = Schedule::new(rows.clone(), NET);
    let day = rows.last().unwrap().activation_time_ms / 86_400_000 + 3;
    rows.push(rule_entry(&before, 19, Some(day.try_into().unwrap())).unwrap());
    Schedule::new(rows, NET)
}

fn point(
    store: &mut impl Store,
    sched: &Schedule,
    parent: &B32,
    state: &State,
    height: u64,
    tag: u8,
    finality: ChainCheckpoint,
) -> Held {
    point_with(store, sched, parent, state, height, tag, finality, |_| {})
}

#[allow(clippy::too_many_arguments)]
fn point_with(
    store: &mut impl Store,
    sched: &Schedule,
    parent: &B32,
    state: &State,
    height: u64,
    tag: u8,
    finality: ChainCheckpoint,
    seed: impl FnOnce(&mut dyn chain_state::state::StateWrite),
) -> Held {
    with_items(store, sched, parent, state, (height, tag), (finality, Vec::new()), seed)
}

fn with_items(
    store: &mut impl Store,
    sched: &Schedule,
    parent: &B32,
    state: &State,
    (height, tag): (u64, u8),
    supplied: (ChainCheckpoint, Vec<(Vec<u8>, u16)>),
    seed: impl FnOnce(&mut dyn chain_state::state::StateWrite),
) -> Held {
    let (finality, items) = supplied;
    let slot = start(sched).unwrap() - 1 + height;
    let mut changes = Overlay::new(state);
    let kind = chain_exec::numbers::kind::PRINCIPAL;
    if height == 0 {
        chain_state::records::write(
            &mut changes,
            &keys::number_counter(kind, &[0; 32]),
            vec![chain_tx::schema::Value::Uint(1)],
        )
        .unwrap();
        let day = u32::try_from(sched.cycle_day(slot).unwrap()).unwrap();
        for d in [day, day + 1] {
            let (record, entries) = list(d);
            typed::put(&mut changes, &keys::roster(d), &record).unwrap();
            store.put_roster(d, &record.roster_root, &entries).unwrap();
        }
    }
    if height == 1 || height == 3 {
        let who = [tag; 32];
        let person = typed::Principal {
            kind: typed::Principal::PERSON,
            status: typed::Principal::ACTIVE,
            anchor: [tag; 20],
            wallets: 1,
            created_height: height,
            ..Default::default()
        };
        typed::put(&mut changes, &keys::principal(&who), &person).unwrap();
        chain_exec::numbers::assign(&mut changes, kind, &[0; 32], &who, height).unwrap();
    }
    typed::put(&mut changes, &keys::finality(), &Finality { finalized: finality, ..Default::default() }).unwrap();
    typed::put(&mut changes, &keys::randao_mix(7), &typed::RandaoMix { mix: [tag; 32] }).unwrap();
    seed(&mut changes);
    let prepared = changes.prepare().unwrap();
    let mut after = state.fork();
    after.commit(prepared.clone()).unwrap();
    let mut beside = Beside::default();
    if height > 0 {
        beside.history = store.beside(parent).unwrap().unwrap().history;
        beside.history.push([tag; 32]);
    }
    let commitment = beside.finalized_commitment(&after, sched, slot, height).unwrap();
    let mut results = Vec::new();
    let mut leaves = Vec::new();
    let body = if items.is_empty() {
        BlockBody::default()
    } else {
        let rules = sched.rules_at(slot).unwrap();
        let mut raw = Vec::new();
        for (bytes, code) in items {
            let tx = admit(&bytes, rules).unwrap();
            let tx_id = tx.tx_id;
            leaves.push(tx.tx.tx_leaf(&tx_id));
            raw.push(bytes);
            results.push(TxResult { tx_id, code, detail: 0, fee_paid: 100, ru_used: 21 });
        }
        BlockBody { sections: vec![chain_block::codec::Section { id: SEC_TXS, items: raw }] }
    };
    let header = SignedBlockHeader {
        network_id: NET,
        rule_version: commitment.rule_version,
        slot,
        height,
        parent_root: *parent,
        proposer_key_id: [1; 32],
        randao_reveal: [0; 96],
        state_commitment: commitment.hash(),
        body_root: body_roots::<()>(&body, |i, _| Ok(leaves[i])).unwrap().body_root,
        results_root: results_root(&results),
        body_bytes: body.encoded_len().try_into().unwrap(),
        body_encoding: BODY_ENCODING,
        resources: vec![],
        signature: [0; 96],
    };
    let record = BlockRecord {
        root: header.block_root(),
        parent: *parent,
        slot,
        height,
        day: u32::try_from(sched.cycle_day(slot).unwrap()).unwrap(),
        beside: beside.clone(),
    };
    store.put_block(&record, &Block { header: header.clone(), body }.encode()).unwrap();
    let proposer = RosterEntry {
        key_id: header.proposer_key_id,
        pubkey: [0; 48],
        account: [2; 32],
        weight: 1,
        first: false,
        active: true,
    };
    let applied = Box::new(Applied {
        before_txs: None,
        verified_lists: Vec::new(),
        prepared,
        commitment,
        beside,
        proposer,
        rank: 0,
        results,
        tx_writes: vec![],
        fills: vec![],
        fee_payers: vec![],
        results_root: header.results_root,
        field13: vec![],
        slot: Default::default(),
        slot_work: 0,
        fixes: vec![],
        system: Default::default(),
        system_items_work: 0,
        votes: Default::default(),
        auth: vec![],
        renewals: Default::default(),
        renewal_work: 0,
        faults: Default::default(),
        marks: vec![],
        credits: vec![],
        tdh: vec![],
        attests: vec![],
    });
    Held { record, header, applied, checkpoints: Checkpoints::default(), arrival_ms: 0, proven: vec![] }
}

fn finalize(store: &mut impl Store, h: &Held, s: &Schedule) {
    remember(store, h, s).unwrap();
    store.commit_finalized(&h.record.root, h.header.height, h.applied.prepared.diff()).unwrap();
}

mod export_checks;

#[test]
fn profiles_rebuild_from_finalized_journals_and_refuse_wrong_sources() {
    use chain_block::codec::{Section, SEC_SYSTEM};
    use chain_exec::daily::TdhDailyApply;
    let s = schedule();
    let mut store = MemStore::new();
    let anchor = point(&mut store, &s, &[0; 32], &State::new(), 0, 3, Default::default());
    finalize(&mut store, &anchor, &s);
    let day = u32::try_from(s.cycle_day(start(&s).unwrap()).unwrap()).unwrap();
    let mut lists = chain_exec::tdh::HeldLists::new();
    let roots = lists.insert_lists(day, chain_block::testing::tdh_lists_of(&[[4; 20]], 123)).unwrap();
    let item = TdhDailyApply {
        cycle_day: day,
        token_root: [42; 32],
        wallet_root: roots.wallet_root,
        wallet_count: 1,
        changes_root: roots.changes_root,
        pairs_root: roots.pairs_root,
        actors_root: roots.actors_root,
        identity_count: 1,
        total_tdh: 123,
        ..Default::default()
    };
    let bound = keys::bound_at(&[4; 32], 0);
    let before = store.finalized_state().fork();
    let mut h1 = point_with(&mut store, &s, &anchor.record.root, &before, 1, 4, Default::default(), |state| {
        typed::put(state, &keys::meta(), &typed::Meta { tdh_cycle_current: day }).unwrap();
        typed::put(state, &keys::tdh_day(day), &item.record()).unwrap();
        typed::put(state, &bound, &typed::BoundAt { address: [4; 20] }).unwrap();
    });
    let sibling = h1.record.root;
    let body = BlockBody { sections: vec![Section { id: SEC_SYSTEM, items: vec![item.system_item()] }] };
    h1.header.body_root = body_roots::<()>(&body, |_, _| unreachable!()).unwrap().body_root;
    h1.header.body_bytes = body.encoded_len().try_into().unwrap();
    h1.record.root = h1.header.block_root();
    h1.applied.tdh.push(item);
    store.put_block(&h1.record, &Block { header: h1.header.clone(), body }.encode()).unwrap();
    finalize(&mut store, &h1, &s);
    let after = store.finalized_state().fork();
    let h2 = point_with(&mut store, &s, &h1.record.root, &after, 2, 5, Default::default(), |state| {
        typed::put(state, &bound, &typed::BoundAt { address: [5; 20] }).unwrap();
    });
    finalize(&mut store, &h2, &s);
    assert_ne!(store.finalized_state().roots(), after.roots());
    let path = super::profiles::Path::capture(&store, &s, day).unwrap();
    let root = &h1.record.root;
    let slot = h1.record.slot;
    let fields = &h1.applied.commitment;
    assert!(path.accepts(root, slot, fields, &item));
    assert!(!path.accepts(&sibling, slot, fields, &item));
    assert!(!path.accepts(root, slot + 1, fields, &item));
    let mut wrong = fields.clone();
    wrong.app_state_root[0] ^= 1;
    assert!(!path.accepts(root, slot, &wrong, &item));
    let other = TdhDailyApply { token_root: [43; 32], ..item };
    assert!(!path.accepts(root, slot, fields, &other));
    let mut seen = 0;
    path.recover(&[item], |got, state, info, recovered| {
        seen += 1;
        assert_eq!(got, &item);
        assert_eq!(info, h1.record.info());
        assert_eq!(recovered, *fields);
        assert_eq!(state.roots(), after.roots());
    })
    .unwrap();
    assert_eq!(seen, 1);

    // An API first opened after finalization: the current binding earns
    // zero. The original day must still read 123, even without cache files.
    let absent = std::env::temp_dir().join(format!("c1-frozen-profiles-unused-{}", std::process::id()));
    assert!(!absent.exists());
    let frozen = crate::engine::daily::profiles::frozen(&absent, &store, &s, &lists);
    assert_eq!(frozen[&day].source.root, *root);
    let row = frozen[&day].get(&[4; 32]).unwrap();
    assert_eq!(row.wallets, [[4; 20]]);
    assert_eq!(row.tdh, 123);
    assert!(row.previous_tdh.is_none());
    assert!(!absent.exists(), "no files written while restoring a frozen copy");
}

fn tree(store: &impl Store) -> Tree {
    let f = store.finalized().unwrap();
    let h = read_block(store, &f.root, f.height).unwrap().header;
    Tree::new(Base {
        root: f.root,
        height: f.height,
        slot: h.slot,
        beside: store.beside(&f.root).unwrap().unwrap(),
        state: store.finalized_state().fork(),
    })
}

fn loaded<'s>(t: &Tree, store: &impl Store, s: &'s Schedule, root: &B32) -> Result<Option<Bundle<'s>>, ExecError> {
    let state = t.state_of(root).unwrap();
    let p = t.parent(root, &state).unwrap();
    capture(t, store, &p, s, &[])
}

fn setup(store: &mut impl Store, s: &Schedule) -> (B32, B32, ChainCheckpoint) {
    let prev = point(store, s, &[0; 32], &State::new(), 0, 3, Default::default());
    finalize(store, &prev, s);
    let old = prev.record.root;
    assert_eq!(prev.header.rule_version, 18);
    assert!(store.history(&old).unwrap().is_none());
    assert!(loaded(&tree(store), store, s, &old).unwrap().is_none());
    let state = store.finalized_state().fork();
    let one = point(store, s, &old, &state, 1, 4, Default::default());
    assert_eq!(one.header.rule_version, 19);
    finalize(store, &one, s);
    let id = one.record.root;
    let fin = ChainCheckpoint { epoch: s.epoch(one.header.slot).unwrap(), root: id };
    let state = store.finalized_state().fork();
    let two = point(store, s, &id, &state, 2, 5, fin);
    finalize(store, &two, s);
    (old, two.record.root, fin)
}

#[test]
fn restart_walks_through_the_finalized_base_and_stops_at_the_actual_predecessor() {
    let s = schedule();
    let path = std::env::temp_dir().join(format!(
        "history-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir(&path).unwrap();
    let (prev, root, fin) = setup(&mut DiskStore::open(&path).unwrap(), &s);
    {
        let store = DiskStore::open(&path).unwrap();
        let b = loaded(&tree(&store), &store, &s, &root).unwrap().unwrap();
        let view = b.view().unwrap();
        assert_eq!(b.checkpoint().root, root);
        let rolls = b.items();
        let frames = b.frames(&rolls).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].header.block_root(), fin.root);
        for (i, id) in [prev, fin.root, root].iter().enumerate() {
            let h = i as u64;
            let cp = view.checkpoint(&root, h).unwrap();
            assert_eq!(cp.root, *id);
            let (state, header, fields) = b.snapshot(h).unwrap();
            assert_eq!(header.block_root(), *id);
            assert!(b.numbered(h).unwrap().matches(state, h));
            assert_eq!(state.roots(), (fields.app_state_root, fields.registration_root));
            let proof = view.proof(&cp, &keys::randao_mix(7)).unwrap();
            proof.verify(id).unwrap();
            assert_eq!(proof.proof.value, state.get(&keys::randao_mix(7)).unwrap());
            assert!(view.proof(&cp, &keys::randao_mix(8)).unwrap().proof.value.is_none());
            assert_eq!(b.crossing(cp.time_ms), (h > 0).then_some(h));
            assert!(b.txs(h).unwrap().is_empty());
        }
        assert_eq!(b.crossing(b.checkpoint().time_ms + 1), None);
        assert!(!view.proof_failure());
    }
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn sibling_parent_selects_its_own_history_even_when_the_other_is_head() {
    let s = schedule();
    let mut store = MemStore::new();
    let (_, root, fin) = setup(&mut store, &s);
    let mut t = tree(&store);
    let mut ids = vec![];
    for tag in [13, 14] {
        let h = point(&mut store, &s, &root, &t.base().state, 3, tag, fin);
        ids.push(h.record.root);
        t.insert(h).unwrap();
    }
    t.set_head(&ids[0]).unwrap();
    let mut answers = vec![];
    for id in &ids {
        let b = loaded(&t, &store, &s, id).unwrap().unwrap();
        let v = b.view().unwrap();
        let cp = b.checkpoint();
        assert_eq!(cp.root, *id);
        let other = ids[usize::from(*id == ids[0])];
        let same = loaded(&t, &store, &s, id).unwrap().unwrap();
        assert!(std::ptr::eq(b.numbered(3).unwrap(), same.numbered(3).unwrap()));
        assert!(!b.numbered(3).unwrap().matches(&t.state_of(&other).unwrap(), 3));
        assert!(b.numbered(4).is_none());
        let p = v.proof(&cp, &keys::randao_mix(7)).unwrap();
        assert!(p.verify(&ids[usize::from(*id == ids[0])]).is_err());
        answers.push(p.proof.value);
        assert!(v.proof(&Checkpoint { root: [42; 32], ..cp }, &keys::randao_mix(7)).is_none());
        assert!(!v.proof_failure());
    }
    assert_ne!(answers[0], answers[1]);
}

#[test]
fn a_missing_torn_substituted_or_inconsistent_undo_fails_before_authority() {
    let s = schedule();
    let mut store = MemStore::new();
    let (_, root, fin) = setup(&mut store, &s);
    let original = store.history(&root).unwrap().unwrap();
    let t = tree(&store);
    for n in 0..original.len() {
        assert!(decode(&original[..n]).is_none());
    }
    let mut extra = original.clone();
    extra.push(0);
    let mut changed = original.clone();
    *changed.last_mut().unwrap() ^= 1;
    let wrong = store.history(&fin.root).unwrap().unwrap();
    for bad in [vec![], extra, changed, wrong] {
        store.put_history(&root, &bad).unwrap();
        assert!(loaded(&t, &store, &s, &root).is_err());
    }
    store.put_history(&root, &original).unwrap();
    assert!(loaded(&t, &store, &s, &root).unwrap().is_some());
}

#[test]
fn trusted_proof_failure_remains_distinct_from_a_caller_supplied_bad_checkpoint() {
    struct Empty;
    impl HistoricalProof for Empty {
        fn proof_at(&self, _: &Checkpoint, _: &[u8]) -> Option<StateProof> {
            None
        }
    }
    let mut store = MemStore::new();
    let s = schedule();
    let (_, root, _) = setup(&mut store, &s);
    let b = loaded(&tree(&store), &store, &s, &root).unwrap().unwrap();
    let v = b.view().unwrap().with_proofs(&Empty);
    let cp = b.checkpoint();
    assert!(v.proof(&Checkpoint { height: 99, ..cp }, &keys::finality()).is_none());
    assert!(!v.proof_failure());
    assert!(v.proof(&cp, &keys::finality()).is_none());
    assert!(v.proof_failure());
}

fn list(day: u32) -> (typed::Roster, [RosterEntry; 1]) {
    use chain_exec::consensus::roster::{root, top_of};
    let pubkey = [12; 48];
    let key_id = chain_tx::consensus::validator_key_id(&pubkey);
    let entries = [RosterEntry { key_id, pubkey, account: [7; 32], weight: 1, first: false, active: true }];
    let top = top_of(&entries).unwrap();
    let roster_root = root(day, 1, &top, 1, 1, 0);
    (typed::Roster { roster_root, top, keys: 1, accounts: 1, w: 1, x: 1, f: 0, flags: 0 }, entries)
}

#[test]
fn earliest_rule_nineteen_execution_reads_the_eighteen_parent_with_no_finalized_items() {
    let mut store = MemStore::new();
    let s = schedule();
    let prev = point(&mut store, &s, &[0; 32], &State::new(), 0, 3, Default::default());
    finalize(&mut store, &prev, &s);
    let t = tree(&store);
    let p = t.parent(&prev.record.root, &t.base().state).unwrap();
    let first = start(&s).unwrap();
    assert!(capture_at(&t, &store, &p, &s, &[], first - 1).unwrap().is_none());
    for slot in [first, first + 3] {
        let b = capture_at(&t, &store, &p, &s, &[], slot).unwrap().unwrap();
        assert_eq!(b.first_slot(), first);
        assert_eq!(b.checkpoint().root, prev.record.root);
        assert!(b.frames(&b.items()).unwrap().is_empty());
        assert!(b.view().unwrap().proof(&b.checkpoint(), &keys::finality()).is_some());
    }
}

#[test]
fn retired_roster_is_only_available_under_the_accepted_day_and_list_commitment() {
    use chain_exec::consensus::RosterStore;
    let mut store = MemStore::new();
    let s = schedule();
    let (_, root, _) = setup(&mut store, &s);
    let b = loaded(&tree(&store), &store, &s, &root).unwrap().unwrap();
    let day = u32::try_from(s.cycle_day(b.first_slot()).unwrap()).unwrap();
    let (record, mut entries) = list(day);
    let id = &record.roster_root;
    assert_eq!(Rosters::new(&store, &b).len(day, id).unwrap(), Some(1));
    assert_eq!(Rosters::new(&store, &b).select_weighted(day, id, 0).unwrap(), entries[0]);
    assert!(Rosters::new(&store, &b).select_weighted(day, id, 1).is_err());
    rosters::remember_days(&mut store, [day].into_iter()).unwrap();
    store.drop_roster(day, id).unwrap();
    let old = Rosters::new(&store, &b);
    assert_eq!(old.select_weighted(day, id, 0).unwrap(), entries[0]);
    assert!(old.select_weighted(day, id, u64::MAX).is_err());
    assert!(old.select_weighted(day, &[99; 32], 0).is_err());
    assert_eq!(old.select_weighted(day, id, 0).unwrap(), entries[0]);
    assert_eq!(old.len(day, id).unwrap(), Some(1));
    assert_eq!(old.entry(day, id, 0).unwrap(), entries[0]);
    assert!(old.entry(day, id, 1).is_err());
    assert_eq!(old.len(day - 1, id).unwrap(), None);
    assert_eq!(old.len(day, &[2; 32]).unwrap(), None);
    entries[0].weight += 1;
    store.put_history_roster(day, id, &entries).unwrap();
    assert!(Rosters::new(&store, &b).len(day, id).is_err());
    assert!(Rosters::new(&store, &b).select_weighted(day, id, 0).is_err());
}

#[test]
fn selection_keeps_each_roots_exact_active_intervals_through_eviction_and_restore() {
    use chain_exec::consensus::roster::{root, top_of};
    let mut store = MemStore::new();
    let day = 20101;
    let mut rows = (1u8..=7)
        .map(|n| {
            let pubkey = [n; 48];
            let key_id = chain_tx::consensus::validator_key_id(&pubkey);
            RosterEntry { key_id, pubkey, account: [n; 32], weight: 1, first: false, active: false }
        })
        .collect::<Vec<_>>();
    rows.sort_by_key(|e| e.key_id);
    rows[0].first = true;
    rows[1].active = true;
    rows[1].weight = 4;
    rows[3].active = true;
    rows[3].weight = 6;
    rows[5].active = true;
    let id = root(day, 7, &top_of(&rows).unwrap(), 15, 11, 1);
    let mut other = rows.clone();
    other[1].active = false;
    let sibling = root(day, 7, &top_of(&other).unwrap(), 15, 7, 1);
    for _ in 0..2 {
        store.put_roster(day, &id, &rows).unwrap();
        store.put_roster(day, &sibling, &other).unwrap();
        for (root, list) in [(id, &rows), (sibling, &other)] {
            let expected = list
                .iter()
                .filter(|e| e.active)
                .flat_map(|e| std::iter::repeat_n(*e, e.weight as usize))
                .collect::<Vec<_>>();
            for (i, entry) in expected.iter().enumerate() {
                assert_eq!(store.roster_weighted(day, &root, i as u64), Some(*entry));
            }
            assert_eq!(store.roster_weighted(day, &root, expected.len() as u64), None);
            assert_eq!(store.roster_weighted(day + 1, &root, 0), None);
        }
        store.drop_roster(day, &id).unwrap();
        assert_eq!(store.roster_weighted(day, &id, 0), None);
        assert_eq!(store.roster_weighted(day, &sibling, 0), Some(rows[3]));
    }
    store.put_roster(day, &id, &other).unwrap();
    assert_eq!(store.roster_weighted(day, &id, 0), None);
}

mod member_port;

fn submitted_list(tag: u8, day: u32) -> Vec<u8> {
    use chain_tx::{champion_keys::ChampionList, envelope::SignedTx, header::TxHeader, ops::Op, testing::Wallet};
    let wallet = Wallet::from_seed(b"replay disposition fixture");
    // Well-formed relay under an absent release. No deciding list.
    let op = Op::ChampionList(Box::new(ChampionList {
        champion: [0x11; 32],
        term: 0,
        seat_table: [0x22; 32],
        attempt: 0,
        step: 1,
        turn: 0,
        digest: [tag; 32],
        mark: 0,
        sender_day: day,
        sender_index: 0,
        seats: vec![255; 4],
        out: vec![0; 4],
        endorsers: vec![255; 4],
        signature: vec![0xaa; 96],
    }));
    let mut tx = SignedTx {
        network_id: NET,
        header: TxHeader {
            rule_version: 19,
            principal: [0x46; 32],
            key_type: 1,
            key_id: wallet.key_id(),
            not_before: 0,
            expires_at: 3_600_000,
            fee_mode: 3,
            max_fee: 10u128.pow(18),
            max_work: 1_000_000,
            ..TxHeader::default()
        },
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![wallet.entry(&id)];
    tx.encode().unwrap()
}

fn old_parent(store: &mut impl Store, s: &Schedule) -> (B32, ChainCheckpoint) {
    let old = ChainCheckpoint { epoch: s.epoch(start(s).unwrap() - 1).unwrap(), root: [0x2a; 32] };
    let prev = point(store, s, &[0; 32], &State::new(), 0, 3, old);
    finalize(store, &prev, s);
    (prev.record.root, old)
}

// Synthetic accepted result rows include a relay success and a failure.
// Neither a zero code nor an unauthenticated observer flag is evidence of
// a deciding list. Cold recovery must bind the ordinal on the chosen fork.
fn relays(store: &mut impl Store, s: &Schedule, prior: (B32, ChainCheckpoint), tag: u8) -> Held {
    let state = store.finalized_state().fork();
    let day = u32::try_from(s.cycle_day(start(s).unwrap()).unwrap()).unwrap();
    let rows = vec![(submitted_list(tag, day), 0), (submitted_list(tag + 1, day), 0x315a)];
    let mut one = with_items(store, s, &prior.0, &state, (1, tag), (prior.1, rows), |_| {});
    one.applied.verified_lists = vec![(0, one.applied.results[0].tx_id, Some(vec![[1; 32]]))];
    one
}

fn check_recovered(
    t: &Tree,
    store: &impl Store,
    s: &Schedule,
    head: &B32,
    chosen: &B32,
) -> Vec<chain_exec::fees::ListDisposition> {
    use chain_exec::{consensus::NoBls, fees::Timeline, ordered::history::Lease};
    let b = loaded(t, store, s, head).unwrap().unwrap();
    assert!(b.frames(&b.items()).is_err());
    b.recover_lists(store, &NoBls).unwrap();
    let items = b.items();
    let frames = b.frames(&items).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(items[0].len(), 2);
    assert_eq!((items[0][0].code, items[0][1].code), (0, 0x315a));
    let view = b.view().unwrap();
    let cp = b.checkpoint();
    let (state, h, _) = b.snapshot(cp.height).unwrap();
    let at = s.slot_start_ms(h.slot + 1).unwrap();
    let bound = Timeline::open(&view, cp, state, at, b.first_slot(), &frames).unwrap();
    let bind = |root: &B32| Lease::bind(&bound, root, cp.height, at, state, s, b.numbered(cp.height)).is_ok();
    assert!(bind(head));
    assert!(!bind(chosen));
    let mut swapped = b.items();
    swapped[0][0].list = items[0][1].list;
    assert!(b.frames(&swapped).is_err());
    let again = loaded(t, store, s, head).unwrap().unwrap();
    let already = again.items();
    again.frames(&already).unwrap();
    again.recover_lists(store, &NoBls).unwrap();
    let mut out = Vec::new();
    for (i, row) in items[0].iter().enumerate() {
        let proof = row.list.unwrap();
        assert_eq!(proof.root(), *chosen);
        assert_eq!(usize::from(proof.ordinal()), i);
        assert_eq!(proof.txid(), admit(row.bytes, s.rules_at(start(s).unwrap()).unwrap()).unwrap().tx_id);
        assert!(proof.outs().is_none());
        assert!(std::ptr::eq(proof, already[0][i].list.unwrap()));
        out.push(proof.clone());
    }
    out
}

#[test]
fn cold_recovery_rechecks_relay_evidence_then_reuses_only_bound_dispositions() {
    let s = schedule();
    let path = std::env::temp_dir().join(format!(
        "list-replay-{}-{}",
        std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir(&path).unwrap();
    let (head, chosen) = {
        let mut store = DiskStore::open(&path).unwrap();
        let prior = old_parent(&mut store, &s);
        let one = relays(&mut store, &s, prior, 7);
        finalize(&mut store, &one, &s);
        let id = one.record.root;
        let fin = ChainCheckpoint { epoch: s.epoch(one.header.slot).unwrap(), root: id };
        let after = store.finalized_state().fork();
        let two = point(&mut store, &s, &id, &after, 2, 8, fin);
        finalize(&mut store, &two, &s);
        (two.record.root, id)
    };
    let read = || {
        let store = DiskStore::open(&path).unwrap();
        check_recovered(&tree(&store), &store, &s, &head, &chosen)
    };
    assert_eq!(read(), read());
    std::fs::remove_dir_all(&path).unwrap();
}

#[test]
fn each_sibling_recovers_its_own_relay_decisions() {
    let s = schedule();
    let mut store = MemStore::new();
    let prior = old_parent(&mut store, &s);
    let mut t = tree(&store);
    let mut siblings = vec![];
    for tag in [51, 61] {
        let one = relays(&mut store, &s, prior, tag);
        let id = one.record.root;
        let fin = ChainCheckpoint { epoch: s.epoch(one.header.slot).unwrap(), root: id };
        t.insert(one).unwrap();
        let after = t.state_of(&id).unwrap();
        let two = point(&mut store, &s, &id, &after, 2, tag + 2, fin);
        siblings.push((two.record.root, id));
        t.insert(two).unwrap();
    }
    t.set_head(&siblings[1].0).unwrap();
    let [a, b] = [siblings[0], siblings[1]].map(|(head, id)| check_recovered(&t, &store, &s, &head, &id));
    assert_ne!(a, b);
    let x = loaded(&t, &store, &s, &siblings[0].0).unwrap().unwrap();
    let y = loaded(&t, &store, &s, &siblings[1].0).unwrap().unwrap();
    let mut swapped = x.items();
    swapped[0][0].list = y.items()[0][0].list;
    assert!(x.frames(&swapped).is_err());
}
