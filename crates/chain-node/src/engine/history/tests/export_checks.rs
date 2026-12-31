use super::*;
use crate::store::AnchorRecord;
use export::{
    Plan,
    SnapshotError::{Pruned, Unavailable},
    SnapshotRequest,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn branch(store: &mut impl Store, s: &Schedule) -> (B32, B32, u32) {
    let parent = old_parent(store, s);
    store
        .put_anchor(AnchorRecord { chain_activation_id: [1; 32], root: parent.0, genesis_files_root: [3; 32] })
        .unwrap();
    let one = relays(store, s, parent, 11);
    finalize(store, &one, s);
    let root = one.record.root;
    let state = store.finalized_state().fork();
    let two = point(store, s, &root, &state, 2, 14, ChainCheckpoint { epoch: 1, root });
    finalize(store, &two, s);
    (root, two.record.root, one.record.day)
}

fn request(root: B32, day: u32) -> SnapshotRequest {
    SnapshotRequest {
        height: 1,
        root,
        keys: vec![keys::roster(day), keys::randao_mix(7), keys::principal(&[99; 32]), keys::finality()],
        day: Some(day),
    }
}

fn plan(
    tree: &Tree,
    store: &impl Store,
    rules: &Arc<Schedule>,
    request: SnapshotRequest,
) -> Result<Plan, export::SnapshotError> {
    // The engine already has a schedule when it starts the snapshot clock.
    let expires = Instant::now() + Duration::from_secs(2);
    Plan::selected(tree, store, rules.clone(), request, expires, expires)
}

#[test]
fn historical_openings_survive_restart_and_live_list_retirement() {
    let s = Arc::new(schedule());
    let path = std::env::temp_dir().join(format!("retained-{}", chain_tx::hash::hex(&crate::store::file::random32())));
    std::fs::create_dir(&path).unwrap();
    let mut store = DiskStore::open(&path).unwrap();
    let (root, later, day) = branch(&mut store, &s);
    let query = request(root, day);
    let (record, entries) = list(day);
    let t = tree(&store);
    let first = plan(&t, &store, &s, query.clone()).unwrap().finish().unwrap();
    assert_eq!(first.roster, entries);
    assert_eq!(first.results.iter().map(|r| r.code).collect::<Vec<_>>(), [0, 0x315a]);
    assert_eq!(first.block, store.block_bytes(&root).unwrap().unwrap());
    assert_eq!(first.history, store.beside(&root).unwrap().unwrap().history.encode());
    for (i, encoded) in first.proofs.iter().enumerate() {
        let p = StateProof::decode(encoded).unwrap();
        assert_eq!(p.proof.state_key, query.keys[i]);
        assert_eq!(p.proof.value.is_some(), i != 2);
        assert_eq!(p.fields.words(), first.words);
        p.verify(&root).unwrap();
        assert!(p.verify(&later).is_err());
    }
    rosters::remember_days(&mut store, [day].into_iter()).unwrap();
    store.drop_roster(day, &record.roster_root).unwrap();
    drop(store);
    let mut store = DiskStore::open(&path).unwrap();
    let t = tree(&store);
    assert_eq!(plan(&t, &store, &s, query.clone()).unwrap().finish(), Ok(first));
    let mut wrong = entries;
    wrong[0].active = false;
    store.put_history_roster(day, &record.roster_root, &wrong).unwrap();
    assert_eq!(plan(&t, &store, &s, query.clone()).unwrap().finish(), Err(Unavailable));
    store.put_history_roster(day, &record.roster_root, &entries).unwrap();
    store.put_history(&later, &[0; 8]).unwrap();
    assert_eq!(plan(&t, &store, &s, query).unwrap().finish(), Err(Unavailable));
    drop(store);
    std::fs::remove_dir_all(path).unwrap();
}

#[test]
fn pending_openings_follow_the_selected_parent_and_expire_on_a_head_change() {
    let s = Arc::new(schedule());
    let mut store = MemStore::new();
    let (_, base, day) = branch(&mut store, &s);
    let mut t = tree(&store);
    let mut ids = Vec::new();
    for tag in [21, 22] {
        let h = point(&mut store, &s, &base, &t.base().state, 3, tag, Default::default());
        ids.push(h.record.root);
        t.insert(h).unwrap();
    }
    let query = |root| SnapshotRequest { height: 3, ..request(root, day) };
    t.set_head(&ids[0]).unwrap();
    assert!(matches!(plan(&t, &store, &s, query(ids[1])), Err(Unavailable)));
    let got = plan(&t, &store, &s, query(ids[0])).unwrap().finish().unwrap();
    StateProof::decode(&got.proofs[1]).unwrap().verify(&ids[0]).unwrap();
    let stale = plan(&t, &store, &s, query(ids[0])).unwrap();
    t.set_head(&ids[1]).unwrap();
    assert_eq!(stale.finish(), Err(Unavailable));
    let mut q = query(ids[1]);
    q.keys.push(keys::randao_mix(8));
    assert!(matches!(plan(&t, &store, &s, q), Err(Unavailable)));
    let mut q = query(ids[1]);
    q.keys.clear();
    assert!(matches!(plan(&t, &store, &s, q.clone()), Err(Unavailable)));
    q.day = None;
    assert!(plan(&t, &store, &s, q).unwrap().finish().unwrap().proofs.is_empty());
}

#[test]
fn missing_lists_and_wrong_roots_never_produce_absence() {
    let mut store = MemStore::new();
    let s = Arc::new(schedule());
    let (root, later, day) = branch(&mut store, &s);
    let t = tree(&store);
    assert!(matches!(plan(&t, &store, &s, request(later, day)), Err(Unavailable)));
    let q = request(root, day);
    let select = |until, expires| Plan::selected(&t, &store, s.clone(), q.clone(), until, expires);
    let expired = Instant::now();
    let future = || Instant::now() + Duration::from_secs(2);
    assert!(matches!(select(expired, future()), Err(Unavailable)));
    assert_eq!(select(future(), expired).unwrap().finish(), Err(Unavailable));
    store.drop_roster(day, &list(day).0.roster_root).unwrap();
    assert_eq!(plan(&t, &store, &s, q).unwrap().finish(), Err(Pruned));
}
