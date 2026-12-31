use super::*;
use chain_exec::{
    handlers::ai_payments::{self, Bond},
    numbers,
};
use chain_tx::{ai_models as models, champion_lifecycle as life};

#[path = "provider/panel.rs"]
mod panel;

fn provider(x: &Run) -> typed::Provider {
    typed::get(&x.s, &keys::provider(&addr(SELLER))).unwrap()
}
fn serving_key(x: &Run) -> typed::ServingKey {
    typed::get(&x.s, &keys::serving_key(&addr(SELLER), 0)).unwrap()
}

pub(super) fn bond(x: &Run) -> Bond {
    let id = addr(SELLER);
    let rec = ai_payments::bond(&x.s, &id, &x.cur()).unwrap();
    assert_eq!(rec.bond, money::balance(&x.s, HolderKind::Bond, &id, &x.cur()).unwrap());
    rec
}

fn register(x: &mut Run, classes: u8) {
    let contact = vec![[&[0xbd, 0x03][..], &[7; 32], &[0, 0, 3, 0x11, 0xb1]].concat()];
    let op = Op::ProviderRegister(ao::ProviderRegister {
        offers: ao::offer::VM | ao::offer::INFERENCE,
        classes,
        contact,
        ..Default::default()
    });
    address(x, SELLER, &op, 0);
    let rec = provider(x);
    assert_eq!((rec.status, rec.version, rec.registered_at), (ao::status::ACTIVE, 1, x.now));
    assert_eq!(numbers::number_of(&x.s, numbers::kind::PROVIDER, &ZERO32, &addr(SELLER)).unwrap(), Some(1));
}

fn grant(signer: &SessionKey, auth_version: u64, post_before: u64, network: B32) -> Op {
    let key = signer.public_key();
    let account = wallet(SELLER).address();
    Op::ServingGrant(ao::ServingGrant::Own(ao::ServingGrantOwn {
        account,
        auth_version,
        keys: vec![key],
        key_count: 1,
        key_proofs: vec![signer.sign(&ao::pop_digest(&network, &key, &account)).to_vec()],
        post_before,
        post_before_seconds: ao::secs(post_before),
    }))
}

pub(super) fn market(x: &mut Run) -> SessionKey {
    market_for(x, ao::class::FLOAT)
}

fn market_for(x: &mut Run, classes: u8) -> SessionKey {
    register(x, classes);
    let signer = SessionKey::from_seed(b"local inference provider");
    address(x, SELLER, &grant(&signer, 1, T + HOUR, x.p.rules.network_id), 0);
    let rec = provider(x);
    assert_eq!((rec.keys, rec.grant_version, rec.next_key_index), (vec![0], 1, 1));
    let k = serving_key(x);
    assert_eq!((k.public_key, k.active_from, k.retired_at), (signer.public_key(), T + 2 * HOUR, 0));
    serving::check(&x.s).unwrap();
    signer
}

pub(super) fn model(n: u8) -> models::ModelRegister {
    let cid = |n| [&[0x01, 0x55, 0x12, 0x20][..], &[n; 32]].concat();
    models::ModelRegister {
        kind: models::kind::MODEL,
        inputs: 1,
        outputs: 1,
        files_cid: cid(n),
        cid_profile: 1,
        files_root: [n + 1; 32],
        total_bytes: 1 << 32,
        license_id: 1,
        license_class: models::license_class::PERMISSIVE,
        conditions: 1,
        engines: 1,
        manifest_cid: cid(n + 2),
        manifest_sha256: [n + 2; 32],
        base_model_id: ZERO32,
        relation: 0,
        audit_ref: vec![],
    }
}

#[test]
fn a_model_keeps_its_number_when_relisted() {
    let mut x = Run::new();
    let item = model(3);
    let id = models::model_id(&item).unwrap();
    let read = |x: &Run| typed::get::<typed::ModelEntry, _>(&x.s, &keys::model_entry(&id)).unwrap();
    let number = |x: &Run| numbers::number_of(&x.s, numbers::kind::MODEL, &ZERO32, &id).unwrap();
    let list = Op::ModelRegister(Box::new(item.clone()));
    let withdraw = Op::ModelWithdraw(models::ModelWithdraw { model_id: id });
    address(&mut x, 1, &list, 0);
    let registered = typed::ModelEntry::registered(&item, addr(1), T);
    assert_eq!(read(&x), registered);
    let n = number(&x).unwrap();
    address(&mut x, 2, &list, codes::ALREADY_EXISTS);
    address(&mut x, 2, &withdraw, codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(read(&x), registered);
    x.now += 1;
    address(&mut x, 1, &withdraw, 0);
    address(&mut x, 1, &withdraw, codes::TARGET_INACTIVE);
    assert_eq!((read(&x).status, read(&x).withdrawn_at), (models::status::WITHDRAWN, T + 1));
    x.now += 1;
    address(&mut x, 2, &list, 0);
    assert_eq!(read(&x), typed::ModelEntry::registered(&item, addr(2), x.now));
    assert_eq!(number(&x), Some(n));
    assert_eq!(numbers::id_of(&x.s, numbers::kind::MODEL, &ZERO32, n).unwrap(), id);
}

#[test]
fn a_provider_can_pause_and_rotate_keys_before_exit() {
    let mut x = Run::new();
    let signer = market(&mut x);
    let p = provider(&x);
    let register = Op::ProviderRegister(ao::ProviderRegister {
        offers: p.offers,
        classes: p.classes,
        contact: p.contact.clone(),
        ..Default::default()
    });
    address(&mut x, SELLER, &register, codes::ALREADY_EXISTS);
    let change = |expected_version, pause| {
        Op::ProviderUpdate(ao::ProviderUpdate {
            expected_version,
            offers: p.offers,
            classes: p.classes,
            contact: p.contact.clone(),
            pause,
            ..Default::default()
        })
    };
    let pause = change(1, ao::pause::PAUSE);
    address(&mut x, SELLER, &pause, 0);
    address(&mut x, SELLER, &pause, codes::STALE_VERSION);
    assert_eq!((provider(&x).version, provider(&x).status), (2, ao::status::PAUSED));
    address(&mut x, SELLER, &change(2, ao::pause::RESUME), 0);
    assert_eq!((provider(&x).version, provider(&x).status), (3, ao::status::ACTIVE));
    x.now += 2 * HOUR;
    let next = SessionKey::from_seed(b"replacement provider key");
    let key = next.public_key();
    assert_ne!(key, signer.public_key());
    let replacement = |network| grant(&next, 2, T + 3 * HOUR, network);
    address(&mut x, SELLER, &replacement([31; 32]), codes::SERVING_KEY);
    assert_eq!(serving_key(&x).retired_at, 0);
    address(&mut x, SELLER, &replacement(actions::NET), 0);
    address(&mut x, SELLER, &replacement(actions::NET), codes::STALE_VERSION);
    assert_eq!(serving_key(&x).retired_at, T + 3 * HOUR);
    assert_eq!(provider(&x).keys, vec![1]);
    assert_eq!(
        typed::get::<typed::ServingKey, _>(&x.s, &keys::serving_key(&addr(SELLER), 1)).unwrap().active_from,
        T + 4 * HOUR
    );
    serving::check(&x.s).unwrap();
}

#[test]
fn a_partial_withdrawal_and_exit_release_the_bond_only_once() {
    let mut x = Run::new();
    market(&mut x);
    payment(&mut x, SELLER, 0x1006, vec![N(2 * COIN)], 0);
    assert_eq!(x.cash(SELLER), BAL - 2 * COIN);
    payment(&mut x, SELLER, 0x1008, vec![N(COIN)], 0);
    payment(&mut x, SELLER, 0x1008, vec![N(COIN)], 0x3052);
    let pending = bond(&x);
    assert_eq!((pending.bond, pending.pending_withdraw, pending.withdraw_at), (2 * COIN, COIN, T + 15 * DAY));
    x.queue(pending.withdraw_at - 1);
    assert_eq!(bond(&x), pending);
    assert!(!x.queue(pending.withdraw_at + DAY).ran.is_empty());
    assert_eq!((bond(&x).bond, bond(&x).pending_withdraw, x.cash(SELLER)), (COIN, 0, BAL - COIN));
    payment(&mut x, SELLER, 0x1007, vec![], 0);
    let exiting = bond(&x);
    assert_eq!((exiting.status, exiting.exit_at), (4, x.now + 15 * DAY));
    assert!(provider(&x).keys.is_empty());
    assert_eq!(serving_key(&x).retired_at, x.now + HOUR);
    payment(&mut x, SELLER, 0x1007, vec![], codes::STATUS);
    payment(&mut x, SELLER, 0x1006, vec![N(COIN)], 0x3013);
    payment(&mut x, SELLER, 0x1008, vec![N(COIN)], codes::STATUS);
    assert_eq!(bond(&x), exiting);
    assert!(!x.queue(exiting.exit_at + DAY).ran.is_empty());
    assert_eq!((bond(&x).status, bond(&x).bond, x.cash(SELLER)), (5, 0, BAL));
    serving::check(&x.s).unwrap();
}

#[test]
fn the_runner_needs_a_live_serving_key_and_roles_change_tomorrow() {
    let mut x = Run::new();
    founder::create(&mut x);
    market(&mut x);
    let id = person(2);
    let who = person(SELLER);
    let role = |x: &mut Run, op, version, on, want| {
        x.request(SELLER, who, (op, 1), S(vec![b(id), N(version), Value::Bool(on)]), want)
    };
    x.now = serving_key(&x).active_from - 1;
    role(&mut x, life::RUNNER, 0, true, codes::TARGET_INACTIVE);
    assert!(!records::exists(&x.s, &keys::runner_opt_in(&id, &who)).unwrap());
    x.now += 1;
    let day = x.now / DAY;
    let roles = [
        (life::RUNNER, keys::runner_opt_in(&id, &who)),
        (life::WATCHER, keys::watcher(&id, &who)),
        (life::EXECUTOR, keys::executor(&id, &who)),
    ];
    for &(op, ref k) in &roles {
        role(&mut x, op, 0, true, 0);
        role(&mut x, op, 0, false, codes::STALE_VERSION);
        role(&mut x, op, 1, true, codes::NO_CHANGE);
        assert_eq!(records::read(&x.s, k).unwrap(), [N(1), N((day + 1).into()), N(0), N(1)]);
    }
    x.now = (day + 1) * DAY;
    for (op, k) in roles {
        role(&mut x, op, 1, false, 0);
        assert_eq!(records::read(&x.s, &k).unwrap(), [N(2), N((day + 2).into()), N(1), N(0)]);
    }
    assert_eq!(x.principal_cash(SELLER), BAL);
}
