use super::*;
use chain_exec::tdh::TdhLeaf;
use chain_state::keys;
use chain_tx::hash::uint_word;

fn person(state: &mut State, n: usize, bindings: &[u8]) {
    let id = uint_word(n as u128);
    let p = Principal {
        kind: Principal::PERSON,
        status: Principal::ACTIVE,
        handle: format!("member{n}"),
        wallets: bindings.len().try_into().unwrap(),
        ..Default::default()
    };
    typed::put(state, &keys::principal(&id), &p).unwrap();
    for (i, &w) in bindings.iter().enumerate() {
        typed::put(state, &keys::bound_at(&id, i as u8), &typed::BoundAt { address: [w; 20] }).unwrap();
    }
}

fn recorded(day: u32, previous: Option<&Capture>, bind: impl FnOnce(&mut State)) -> Capture {
    let mut lists = HeldLists::new();
    let group =
        |i, wallet_tdh| TdhLeaf { wallet: [i; 20], cid: [10; 32], identity_tdh: 901, wallet_tdh, wallet_count: 2 };
    lists.insert(day, vec![group(1, 600), group(2, 400)], vec![]).unwrap();
    let r = lists.roots(day).unwrap();
    let item = TdhDailyApply {
        cycle_day: day,
        wallet_root: r.wallet_root,
        wallet_count: 2,
        identity_count: 1,
        total_tdh: 901,
        changes_root: r.changes_root,
        pairs_root: r.pairs_root,
        actors_root: r.actors_root,
        token_root: [day as u8; 32],
        ..Default::default()
    };
    let mut state = State::new();
    if let Some(prev) = previous {
        let last = prev.stamp.item;
        typed::put(&mut state, &keys::tdh_day(last.cycle_day), &last.record()).unwrap();
    }
    typed::put(&mut state, &keys::tdh_day(day), &item.record()).unwrap();
    typed::put(&mut state, &keys::meta(), &typed::Meta { tdh_cycle_current: day }).unwrap();
    bind(&mut state);
    let (app_state_root, registration_root) = state.roots();
    let fields = StateCommitment {
        app_state_root,
        registration_root,
        network_id: [3; 32],
        height: day.into(),
        ..Default::default()
    };
    let stamp = Stamp { fields, item, slot: day.into(), root: [day as u8; 32] };
    Capture { stamp, state, lists: Arc::new(lists), details: None }
}

#[test]
fn daily_delta_uses_each_days_actual_principal_bindings() {
    let yesterday = recorded(10, None, |s| {
        person(s, 1, &[1]);
        person(s, 2, &[2]);
        person(s, 3, &[]);
    });
    let prior = yesterday.build(None).unwrap();
    assert_eq!(prior.rows.iter().map(|r| r.tdh).collect::<Vec<_>>(), [540, 360, 0]);
    assert!(prior.previous.is_none());
    assert!(prior.rows.iter().all(|r| r.change.is_none()));
    let today = recorded(11, Some(&yesterday), |s| {
        person(s, 1, &[2, 1]);
        person(s, 2, &[9]);
        person(s, 3, &[]);
        person(s, 4, &[]);
    });
    let now = today.build(Some(prior.baseline())).unwrap();
    assert_eq!(now.previous, Some(prior.source));
    let values: Vec<_> = now.rows.iter().map(|r| (r.tdh, r.previous_tdh, r.change)).collect();
    assert_eq!(
        values,
        [(901, Some(540), Some(361)), (0, Some(360), Some(-360)), (0, Some(0), Some(0)), (0, None, None),]
    );
    assert_eq!(now.get(&uint_word(1)).unwrap().wallets, [[2; 20], [1; 20]]);
    assert!(now.get(&uint_word(5)).is_none());
    for src in [
        Source { token_root: [42; 32], ..prior.source },
        Source { network_id: [42; 32], ..prior.source },
        Source { day: 9, ..prior.source },
        Source { slot: 11, ..prior.source },
    ] {
        let without = today.build(Some((src, &prior.rows))).unwrap();
        assert!(without.previous.is_none());
        assert!(without.rows.iter().all(|r| r.previous_tdh.is_none() && r.change.is_none()));
    }
}

#[test]
fn prior_lists_arriving_second_enrich_a_new_view_only() {
    let prior = recorded(10, None, |s| person(s, 1, &[1]));
    let today = recorded(11, Some(&prior), |s| person(s, 1, &[1, 2]));
    let days = Days::default();
    install(&days, today.build(None).unwrap());
    let outstanding = days.lock().unwrap()[&11].clone();
    install(&days, prior.build(None).unwrap());
    let refreshed = days.lock().unwrap()[&11].clone();
    assert!(outstanding.previous.is_none());
    assert_eq!(outstanding.rows[0].change, None);
    assert_eq!(refreshed.previous, Some(prior.stamp.source()));
    assert_eq!(refreshed.rows[0].change, Some(901 - 540));
    assert_eq!(outstanding.source, refreshed.source);
    assert_eq!(outstanding.rows[0].tdh, refreshed.rows[0].tdh);
    install(&days, prior.build(None).unwrap());
    assert!(Arc::ptr_eq(&refreshed, &days.lock().unwrap()[&11]));
}

#[test]
fn late_local_figures_require_both_roots_and_never_displace_a_published_match() {
    use super::super::details::{fixture_with_roots, Cache};
    let days = Days::default();
    install(&days, recorded(10, None, |s| person(s, 1, &[1, 2])).build(None).unwrap());
    let first = days.lock().unwrap()[&10].clone();
    let wallet = first.source.roots.wallet_root;
    let token = first.source.token_root;
    let figures = Mutex::new(Cache::default());
    let dir = std::env::temp_dir().join(format!("c1-late-figures-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let offer = |day, w, t| {
        figures.lock().unwrap().put(day, fixture_with_roots([1; 20], [2; 20], [10; 32], w, t));
        enrich(&dir, &days, &figures);
    };
    offer(11, wallet, token);
    offer(10, [7; 32], token);
    offer(10, wallet, [7; 32]);
    assert!(Arc::ptr_eq(&first, &days.lock().unwrap()[&10]));
    offer(10, wallet, token);
    let second = days.lock().unwrap()[&10].clone();
    assert!(first.checked_details().is_none());
    assert!(second.checked_details().is_some());
    assert_eq!(second.source, first.source);
    assert_eq!(second.rows, first.rows);
    offer(10, wallet, token);
    assert!(Arc::ptr_eq(&second, &days.lock().unwrap()[&10]));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn no_applied_day_or_partial_bindings_never_produce_zero_snapshots() {
    let absent = recorded(0, None, |s| person(s, 1, &[]));
    assert!(absent.build(None).is_none());
    let incomplete = recorded(9, None, |s| {
        person(s, 1, &[]);
        let p = Principal { wallets: 1, ..Default::default() };
        typed::put(s, &keys::principal(&uint_word(2)), &p).unwrap();
    });
    assert!(incomplete.build(None).is_none());
    let mut other = recorded(10, None, |s| person(s, 1, &[1]));
    other.stamp.fields.registration_root[0] ^= 1;
    assert!(other.build(None).is_none());
    other.stamp.fields.registration_root[0] ^= 1;
    other.lists = Arc::new(HeldLists::new());
    assert!(other.build(None).is_none());
}

#[test]
fn full_scans_page_once_and_already_open_pages_survive_rotation() {
    let n = 2 * SCAN + 1;
    let day = recorded(10, None, |s| {
        for i in (1..=n).rev() {
            person(s, i, &[]);
        }
    });
    let held = Days::default();
    let start = std::time::Instant::now();
    install(&held, day.build(None).unwrap());
    let scan = start.elapsed();
    let view = held.lock().unwrap()[&10].clone();
    let (first, mut cursor) = view.page(None, 31);
    let mut ids: Vec<_> = first.iter().map(|r| r.id).collect();
    install(&held, recorded(11, None, |_| {}).build(None).unwrap());
    assert_eq!(held.lock().unwrap().len(), 2);
    install(&held, recorded(12, None, |_| {}).build(None).unwrap());
    assert!(!held.lock().unwrap().contains_key(&10));
    let start = std::time::Instant::now();
    while let Some(last) = cursor {
        let (page, next) = view.page(Some(&last), 31);
        assert!(!page.is_empty() && page.len() <= 31);
        ids.extend(page.iter().map(|p| p.id));
        cursor = next;
    }
    let page_time = start.elapsed();
    assert!(ids.into_iter().eq((1..=n).map(|i| uint_word(i as u128))));
    assert!(view.page(Some(&uint_word(n as u128)), 31).0.is_empty());
    println!("{n} profile rows, scan {scan:?}, subsequent 31-row pages {page_time:?}");
    install(&held, recorded(14, None, |_| {}).build(None).unwrap());
    assert_eq!(held.lock().unwrap().len(), 1, "day 12 expired despite the gap");
}
