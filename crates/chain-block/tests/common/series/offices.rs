//! A founder and a champion keep separate rights over the same account.
//! A serving key opens at an hour boundary. Role changes wait until the
//! next day before they affect who can volunteer to review a finding.
use super::*;
use chain_state::records;
use chain_tx::{ai_ops as ai, champion_lifecycle as roles, champions as ch, codes, testing::SessionKey};

const COIN: u128 = 1_000_000_000_000_000_000;
const ROLES: [u16; 3] = [roles::RUNNER, roles::WATCHER, roles::EXECUTOR];

pub(crate) const CASE: Case = Case {
    name: "OFFICES",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[2, 7, 126, 239, 2879, 2883, 2889, 5759],
    durable: &[4, 13, 127, 251, 2881, 2884, 5762],
    blocks: 299,
    requests: run,
};

fn send(life: &mut Story<'_>, i: u8, owner: B32, op: &Op, expected: u16) {
    let order = transaction(&life.chain, life.next(), i, owner, (op.code(), op.version()), op.to_value(), expected);
    life.submit_signed(order, owner, (0, 0));
}

fn record(life: &Story<'_>) -> typed::Champion {
    typed::get_present(&life.chain.state, &keys::champion(&person(2)), "champion").unwrap()
}

fn create(life: &mut Story<'_>) {
    let (founder, champion) = (person(1), person(2));
    let charter_hash = keccak256(b"synthetic private charter");
    let daily_out_cap = 200 * COIN;
    let digest = ch::consent_digest(&actions::NET, &champion, &founder, &charter_hash, daily_out_cap).unwrap();
    let create = Op::ChampionCreate(ch::ChampionCreate {
        champion,
        charter_hash,
        daily_out_cap,
        consent: wallet(2).sign(&digest).to_vec(),
    });
    let order =
        transaction(&life.chain, life.next(), 1, founder, (create.code(), create.version()), create.to_value(), 0);
    paid(life, order);
    assert_eq!(record(life), typed::Champion { founder, charter_hash, daily_out_cap, ..Default::default() });
    let flags = |p| typed::get::<typed::Principal, _>(&life.chain.state, &keys::principal(&p)).unwrap();
    assert!(flags(founder).is_founder());
    assert!(flags(champion).is_champion());
}

// The founder can pause spending and lower the cap. Consent leaves the
// original charter hash in place even before the terms are disclosed.
fn update(life: &mut Story<'_>) {
    let start = record(life);
    let change = |fields, daily_out_cap, paused, charter_hash| {
        Op::ChampionUpdate(ch::ChampionUpdate { champion: person(2), fields, daily_out_cap, paused, charter_hash })
    };
    let pause = change(ch::UPDATE_PAUSED, 0, 1, ZERO32);
    send(life, 3, person(3), &pause, codes::NOT_FOUNDER);
    send(life, 1, person(1), &change(ch::UPDATE_CHARTER, 0, 0, [99; 32]), 0x3105);
    assert_eq!(record(life), start);
    send(life, 1, person(1), &pause, 0);
    assert_eq!(record(life), typed::Champion { paused: 1, ..start });
    let daily_out_cap = 100 * COIN;
    send(life, 1, person(1), &change(ch::UPDATE_CAP, daily_out_cap, 0, ZERO32), 0);
    assert_eq!(record(life), typed::Champion { paused: 1, daily_out_cap, ..start });
    send(life, 1, person(1), &change(ch::UPDATE_PAUSED, 0, 0, ZERO32), 0);
    assert_eq!(record(life), typed::Champion { daily_out_cap, ..start });
}

fn store(version: u32, flags: u8, byte: u8) -> Op {
    Op::StoreRootSet(ch::StoreRootSet {
        store: 1,
        flags,
        version,
        cid: [&[1, 0x55, 0x12, 0x20][..], &[byte; 32]].concat(),
        size_bytes: 4096,
    })
}

fn read_store(life: &Story<'_>) -> typed::ChampionStore {
    typed::get_present(&life.chain.state, &keys::champion_store(&person(2), 1), "champion store").unwrap()
}

fn first_store(life: &mut Story<'_>) -> typed::ChampionStore {
    let first = store(1, ch::STORE_ENCRYPTED, 41);
    send(life, 1, person(1), &first, codes::TARGET_INACTIVE);
    send(life, 2, person(2), &store(2, ch::STORE_ENCRYPTED, 42), codes::STORE_VERSION);
    assert!(!records::exists(&life.chain.state, &keys::champion_store(&person(2), 1)).unwrap());
    let updated_ms = life.time();
    send(life, 2, person(2), &first, 0);
    let saved = read_store(life);
    assert_eq!(
        saved,
        typed::ChampionStore {
            flags: ch::STORE_ENCRYPTED,
            version: 1,
            cid: [&[1, 0x55, 0x12, 0x20][..], &[41; 32]].concat(),
            size_bytes: 4096,
            updated_ms,
        }
    );
    send(life, 2, person(2), &first, codes::STORE_VERSION);
    send(life, 2, person(2), &store(2, 0, 42), codes::STORE_FLAG);
    assert_eq!(read_store(life), saved);
    saved
}

fn second_store(life: &mut Story<'_>, cut: u64, saved: typed::ChampionStore) {
    life.before(cut + 126);
    let next = saved.updated_ms + ch::STORE_GAP_MS;
    let second = store(2, ch::STORE_ENCRYPTED, 42);
    assert_eq!(life.time() + 30_000, next);
    send(life, 2, person(2), &second, codes::STORE_GAP);
    assert_eq!(read_store(life), saved);
    assert_eq!(life.time(), next);
    send(life, 2, person(2), &second, 0);
    let cid = [&[1, 0x55, 0x12, 0x20][..], &[42; 32]].concat();
    assert_eq!(read_store(life), typed::ChampionStore { version: 2, cid, updated_ms: next, ..saved });
}

fn provider(life: &mut Story<'_>, i: u8) -> typed::ServingKey {
    let contact = vec![[&[0xbd, 0x03][..], &[i; 32], &[0, 0, 3, 0x11, 0xb1]].concat()];
    let register = Op::ProviderRegister(ai::ProviderRegister {
        offers: ai::offer::VM | ai::offer::INFERENCE,
        classes: ai::class::FLOAT,
        contact,
        ..Default::default()
    });
    send(life, i, ZERO32, &register, 0);
    let signer = SessionKey::from_seed(&[b"office volunteer ".as_slice(), &[i]].concat());
    let key = signer.public_key();
    let account = wallet(i).address();
    let now = life.time();
    let post_before = now + ai::HOUR_MS;
    let grant = Op::ServingGrant(ai::ServingGrant::Own(ai::ServingGrantOwn {
        account,
        auth_version: 1,
        keys: vec![key],
        key_count: 1,
        key_proofs: vec![signer.sign(&ai::pop_digest(&actions::NET, &key, &account)).to_vec()],
        post_before,
        post_before_seconds: ai::secs(post_before),
    }));
    send(life, i, ZERO32, &grant, 0);
    let state = &life.chain.state;
    let p: typed::Provider = typed::get_present(state, &keys::provider(&addr(i)), "provider").unwrap();
    assert_eq!((p.status, p.keys, p.grant_version, p.next_key_index), (ai::status::ACTIVE, vec![0], 1, 1));
    let owner: typed::ServingKeyOwner = typed::get_present(state, &keys::serving_key_owner(&key), "owner").unwrap();
    assert_eq!((owner.provider, owner.key_index), (addr(i), 0));
    let k: typed::ServingKey = typed::get_present(state, &keys::serving_key(&addr(i), 0), "serving key").unwrap();
    assert_eq!((k.public_key, k.active_from, k.retired_at), (key, (now / ai::HOUR_MS + 2) * ai::HOUR_MS, 0));
    k
}

fn role(life: &mut Story<'_>, i: u8, code: u16, version: u128, on: bool, expected: u16) {
    let body = S(vec![b(person(2)), N(version), Value::Bool(on)]);
    let order = transaction(&life.chain, life.next(), i, person(i), (code, 1), body, expected);
    life.submit_signed(order, person(i), (0, 0));
}

fn entries(i: u8) -> [Vec<u8>; 3] {
    let (id, who) = (person(2), person(i));
    [keys::runner_opt_in(&id, &who), keys::watcher(&id, &who), keys::executor(&id, &who)]
}

fn enrol(life: &mut Story<'_>, cut: u64, at: u64) {
    life.before(cut + 239);
    assert_eq!(life.time() + 30_000, at);
    role(life, 3, roles::RUNNER, 0, true, codes::TARGET_INACTIVE);
    assert!(!records::exists(&life.chain.state, &entries(3)[0]).unwrap());
    assert_eq!(life.time(), at);
    let tomorrow = N((at / DAY + 1).into());
    for (code, key) in ROLES.into_iter().zip(entries(3)) {
        role(life, 3, code, 0, true, 0);
        role(life, 3, code, 0, false, codes::STALE_VERSION);
        role(life, 3, code, 1, true, codes::NO_CHANGE);
        assert_eq!(records::read(&life.chain.state, &key).unwrap(), [N(1), tomorrow.clone(), N(0), N(1)]);
    }
    role(life, 4, roles::RUNNER, 0, true, 0);
    let watcher = &entries(3)[1];
    role(life, 3, roles::WATCHER, 1, false, 0);
    assert_eq!(records::read(&life.chain.state, watcher).unwrap(), [N(2), tomorrow.clone(), N(0), N(0)]);
    role(life, 3, roles::WATCHER, 2, true, 0);
    assert_eq!(records::read(&life.chain.state, watcher).unwrap(), [N(3), tomorrow, N(0), N(1)]);
}

// A registration selects a particular serving key. An absent index or a
// role that starts tomorrow cannot occupy a seat.
fn volunteer(life: &mut Story<'_>, i: u8, index: Option<u16>, expected: u16) {
    use chain_tx::champion_governance::finding;
    let (action, proof) = match index {
        Some(k) => (finding::JOIN, k.to_be_bytes().to_vec()),
        None => (finding::LEAVE, vec![]),
    };
    let body = S(vec![b(person(2)), N(action.into()), N(0), z(), z(), N(0), N(0), N(0), N(0), Value::Bytes(proof)]);
    let order = transaction(&life.chain, life.next(), i, person(i), (finding::CODE, 1), body, expected);
    life.submit_signed(order, person(i), (0, 0));
}

// Decode the public volunteer rows independently. When the first of two
// reviewers leaves, both the last seat and the reverse index move.
fn pool(life: &Story<'_>, revision: u64, seats: &[(u8, B32)]) {
    use chain_state::state::StateView;
    let get = |kind: u8, suffix: &[u8]| {
        let key = [&[0xe1, 0x6e][..], &person(2), &[kind], suffix].concat();
        life.chain.state.get(&key).unwrap()
    };
    let row = |bytes: &[u8]| [&[0xe1, 0x6e, 0, 1][..], bytes].concat();
    let count = u32::try_from(seats.len()).unwrap();
    let head = [&revision.to_be_bytes()[..], &count.to_be_bytes()].concat();
    assert_eq!(get(0, &[]), (revision != 0).then(|| row(&head)));
    for (pos, &(i, key)) in seats.iter().enumerate() {
        let expected = [&person(i)[..], &addr(i), &0u16.to_be_bytes(), &key].concat();
        assert_eq!(get(1, &(pos as u32).to_be_bytes()), Some(row(&expected)));
    }
    assert_eq!(get(1, &count.to_be_bytes()), None);
    for i in [3, 4] {
        let index = seats.iter().position(|&(who, _)| who == i);
        assert_eq!(get(2, &person(i)), index.map(|v| row(&(v as u32).to_be_bytes())));
    }
}

fn review(life: &mut Story<'_>, cut: u64, first: B32, second: B32) {
    let a = (3, first);
    let b = (4, second);
    life.before(cut + 2879);
    volunteer(life, 3, Some(0), 0x311c);
    assert_eq!(life.time() % DAY, 0);
    volunteer(life, 3, Some(1), 0x311c);
    pool(life, 0, &[]);
    volunteer(life, 3, Some(0), 0);
    volunteer(life, 3, Some(0), codes::ALREADY_EXISTS);
    pool(life, 1, &[a]);
    volunteer(life, 4, Some(0), 0);
    pool(life, 2, &[a, b]);
    volunteer(life, 3, None, 0);
    volunteer(life, 3, None, codes::NOT_FOUND);
    pool(life, 3, &[b]);

    let tomorrow = life.time() / DAY + 1;
    for ((code, key), version) in ROLES.into_iter().zip(entries(3)).zip([1, 3, 1]) {
        role(life, 3, code, version, false, 0);
        assert_eq!(records::read(&life.chain.state, &key).unwrap(), [N(version + 1), N(tomorrow.into()), N(1), N(0)]);
    }
    // Today's runner can still volunteer after opting out. Leaving the
    // review pool remains allowed even after the new day starts.
    volunteer(life, 3, Some(0), 0);
    pool(life, 4, &[b, a]);
    volunteer(life, 3, None, 0);
    pool(life, 5, &[b]);
    life.before(cut + 5759);
    volunteer(life, 3, Some(0), 0);
    pool(life, 6, &[b, a]);
    assert_eq!(life.time(), tomorrow * DAY);
    volunteer(life, 3, None, 0);
    volunteer(life, 3, Some(0), 0x311c);
    pool(life, 7, &[b]);
    volunteer(life, 4, None, 0);
    pool(life, 8, &[]);
}

fn run(life: &mut Story<'_>, cut: u64) {
    life.before(cut - 1);
    create(life);
    update(life);
    let original = first_store(life);
    let a = provider(life, 3);
    let b = provider(life, 4);
    assert_eq!(a.active_from, b.active_from);
    second_store(life, cut, original);
    enrol(life, cut, a.active_from);
    review(life, cut, a.public_key, b.public_key);
}
