use super::*;
use chain_exec::handlers::champion_lifecycle::current;
use chain_tx::{champion_lifecycle as life, champions as ch, ops::code};

pub(super) fn create(x: &mut Run) -> life::UnsignedCharter {
    with_document(x, [21; 32])
}

pub(super) fn with_document(x: &mut Run, document: B32) -> life::UnsignedCharter {
    let id = person(2);
    for i in [1, 2] {
        chain_exec::champions::prove(&mut x.s, &wallet(i).address()).unwrap();
    }
    let terms = life::Charter {
        document,
        constitution: ZERO32,
        kind: 4,
        mutable: true,
        post_limit: 10,
        per_act: COIN,
        per_day: COIN * 10,
        recipient: person(4),
        dissolve_at: T + 9 * DAY,
        destination: person(5),
        elector: person(3),
    };
    let opening = life::TextOpening {
        founder_edits: true,
        donation_sale: [61; 32],
        dissolution_rule: [62; 32],
        sealed_opening: [63; 32],
        fixed_terms: [64; 32],
        original_text: [65; 32],
    };
    let cap = 200 * COIN;
    let plan = opening.prepare(x.p.network_id, person(1), id, cap, terms).unwrap();
    let consent = wallet(2).sign(&plan.consent_digest()).to_vec();
    let proposal = |daily_out_cap| {
        Op::ChampionCreate(ch::ChampionCreate {
            champion: id,
            charter_hash: plan.creation_hash(),
            daily_out_cap,
            consent: consent.clone(),
        })
    };
    signed(x, 1, &proposal(cap + 1), codes::CONSENT);
    assert!(!records::exists(&x.s, &keys::champion(&id)).unwrap());
    signed(x, 1, &proposal(cap), 0);
    signed(x, 1, &proposal(cap), codes::ALREADY_EXISTS);
    assert_eq!(
        record(x),
        typed::Champion {
            founder: person(1),
            charter_hash: plan.creation_hash(),
            daily_out_cap: cap,
            ..Default::default()
        }
    );
    let owner = |i| typed::get::<typed::Principal, _>(&x.s, &keys::principal(&person(i))).unwrap();
    assert!(owner(1).is_founder());
    assert!(owner(2).is_champion());
    let scan: typed::ChampionScan = typed::get(&x.s, &keys::champion_scan()).unwrap();
    assert_eq!(scan.count, 1);
    assert_eq!(typed::get::<typed::ChampionAt, _>(&x.s, &keys::champion_at(0)).unwrap().champion, id);
    plan
}

fn record(x: &Run) -> typed::Champion {
    typed::get(&x.s, &keys::champion(&person(2))).unwrap()
}

#[test]
fn founder_can_change_the_cap_and_pause_until_disclosure() {
    let mut x = Run::new();
    let plan = create(&mut x);
    let start = record(&x);
    let update = |fields, daily_out_cap, paused, charter_hash| {
        Op::ChampionUpdate(ch::ChampionUpdate { champion: person(2), fields, daily_out_cap, paused, charter_hash })
    };
    let pause = update(ch::UPDATE_PAUSED, 0, 1, ZERO32);
    signed(&mut x, 3, &pause, codes::NOT_FOUNDER);
    signed(&mut x, 1, &update(ch::UPDATE_CHARTER, 0, 0, [99; 32]), 0x3105);
    assert_eq!(record(&x), start);
    signed(&mut x, 1, &pause, 0);
    assert_eq!(record(&x), typed::Champion { paused: 1, ..start });
    let new_cap = 100 * COIN;
    signed(&mut x, 1, &update(ch::UPDATE_CAP, new_cap, 0, ZERO32), 0);
    assert_eq!(record(&x), typed::Champion { paused: 1, daily_out_cap: new_cap, ..start });
    signed(&mut x, 1, &update(ch::UPDATE_PAUSED, 0, 0, ZERO32), 0);
    let changed = typed::Champion { daily_out_cap: new_cap, ..start };
    assert_eq!(record(&x), changed);
    x.request(1, person(1), (life::CHARTER, 1), plan.reveal(), 0);
    signed(&mut x, 1, &pause, 0x3105);
    assert_eq!(record(&x), changed);
    assert_eq!(x.principal_cash(1), BAL);
    assert_eq!(x.principal_cash(3), BAL);
}

#[test]
fn only_the_champion_changes_its_store_after_the_gap() {
    let mut x = Run::new();
    create(&mut x);
    let store = |version, flags, byte| ch::StoreRootSet {
        store: 1,
        flags,
        version,
        cid: [&[1, 0x55, 0x12, 0x20][..], &[byte; 32]].concat(),
        size_bytes: 4096,
    };
    let first = store(1, ch::STORE_ENCRYPTED, 41);
    let second = store(2, ch::STORE_ENCRYPTED, 42);
    let a = Op::StoreRootSet(first.clone());
    let b = Op::StoreRootSet(second.clone());
    let key = keys::champion_store(&person(2), 1);
    let read = |x: &Run| typed::get::<typed::ChampionStore, _>(&x.s, &key).unwrap();
    signed(&mut x, 1, &a, codes::TARGET_INACTIVE);
    signed(&mut x, 2, &b, codes::STORE_VERSION);
    assert!(!records::exists(&x.s, &key).unwrap());
    signed(&mut x, 2, &a, 0);
    let saved = read(&x);
    assert_eq!(
        saved,
        typed::ChampionStore {
            flags: first.flags,
            version: 1,
            cid: first.cid,
            size_bytes: first.size_bytes,
            updated_ms: T
        }
    );
    signed(&mut x, 2, &a, codes::STORE_VERSION);
    signed(&mut x, 2, &Op::StoreRootSet(store(2, 0, 42)), codes::STORE_FLAG);
    x.now = T + ch::STORE_GAP_MS - 1;
    signed(&mut x, 2, &b, codes::STORE_GAP);
    assert_eq!(read(&x), saved);
    x.now += 1;
    signed(&mut x, 2, &b, 0);
    assert_eq!(read(&x), typed::ChampionStore { version: 2, cid: second.cid, updated_ms: x.now, ..saved });
    assert_eq!(x.principal_cash(2), BAL);
}

#[test]
fn a_public_closure_preserves_the_first_charter_and_moves_no_funds() {
    let mut x = Run::new();
    let plan = create(&mut x);
    let id = person(2);
    let reveal = || plan.reveal();
    let edit = |version, limit, target| {
        let S(mut fields) = reveal() else { unreachable!() };
        fields[1] = N(version);
        fields[6] = N(limit);
        fields[11] = b(person(target));
        S(fields)
    };
    x.request(3, person(3), (life::CHARTER, 1), reveal(), codes::NOT_FOUNDER);
    x.request(1, person(1), (life::CHARTER, 1), edit(0, 10, 6), 0x3104);
    assert_eq!(current(&x.s, &id).unwrap().version, 0);
    x.request(1, person(1), (life::CHARTER, 1), reveal(), 0);
    let initial = current(&x.s, &id).unwrap();
    assert_eq!((initial.version, initial.charter), (1, plan.creation_hash()));
    x.request(1, person(1), (life::CHARTER, 1), edit(1, 11, 6), 0x3105);
    assert_eq!(current(&x.s, &id).unwrap(), initial);
    x.request(1, person(1), (life::CHARTER, 1), edit(1, 11, 5), 0);
    x.request(1, person(1), (life::CHARTER, 1), edit(1, 12, 5), codes::STALE_VERSION);
    let amended = current(&x.s, &id).unwrap();
    assert_eq!((amended.version, amended.rules.post_limit), (2, 11));
    assert_eq!(amended.charter, record(&x).charter_hash);
    assert_ne!(amended.charter, initial.charter);
    let close =
        |x: &mut Run, version, want| x.request(3, person(3), (life::DISSOLVE, 1), S(vec![b(id), N(version)]), want);
    let key = [&0xe15cu16.to_be_bytes()[..], &id].concat();
    x.now = initial.rules.dissolve_at - 1;
    close(&mut x, 2, 0x3105);
    assert!(x.s.get(&key).unwrap().is_none());
    x.now += 1;
    close(&mut x, 1, codes::STALE_VERSION);
    let h = x.height;
    let tx = close(&mut x, 2, 0);
    let expected = [
        &[0xe1, 0x5c, 0, 1][..],
        &2u32.to_be_bytes(),
        &initial.charter,
        &initial.rules.destination,
        &initial.rules.dissolve_at.to_be_bytes(),
        &x.now.to_be_bytes(),
        &h.to_be_bytes(),
        &tx,
    ]
    .concat();
    close(&mut x, 2, codes::TARGET_INACTIVE);
    x.request(1, person(1), (code::CHAMPION_RELEASE, 1), S(vec![b(id)]), codes::TARGET_INACTIVE);
    assert_eq!(x.s.get(&key).unwrap(), Some(expected));
    assert_eq!(record(&x).paused, 1);
    let closed = current(&x.s, &id).unwrap();
    assert!(closed.dissolved);
    assert_eq!((closed.version, closed.rules), (3, amended.rules));
    assert_eq!((x.principal_cash(2), x.principal_cash(5)), (BAL, BAL));
}

#[test]
fn resignation_keeps_the_founder_record_and_stops_new_releases() {
    let mut x = Run::new();
    create(&mut x);
    let id = person(2);
    let resign = |x: &mut Run, i, code| x.request(i, person(i), (life::RESIGN, 1), S(vec![b(id), N(0)]), code);
    resign(&mut x, 3, codes::NOT_FOUNDER);
    resign(&mut x, 1, 0);
    resign(&mut x, 1, codes::NOT_FOUNDER);
    x.request(1, person(1), (code::CHAMPION_RELEASE, 1), S(vec![b(id)]), codes::NOT_FOUNDER);
    assert_eq!(record(&x).founder, person(1));
    assert_eq!(records::read(&x.s, &keys::founder_resignation(&id)).unwrap(), [b(person(1))]);
    assert!(!records::exists(&x.s, &keys::champion_release(&id)).unwrap());
}
