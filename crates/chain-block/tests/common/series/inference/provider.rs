//! A model keeps its number when a new wallet lists it. A serving key has
//! a delayed start and the next grant keeps the old key until the hour ends.
use super::*;

fn model(n: u8) -> models::ModelRegister {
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

pub(super) fn relist(life: &mut Story<'_>) -> B32 {
    let item = model(3);
    let id = models::model_id(&item).unwrap();
    let listed = Op::ModelRegister(Box::new(item.clone()));
    let withdraw = Op::ModelWithdraw(models::ModelWithdraw { model_id: id });
    let read =
        |life: &Story<'_>| typed::get::<typed::ModelEntry, _>(&life.chain.state, &keys::model_entry(&id)).unwrap();
    let number =
        |life: &Story<'_>| numbers::number_of(&life.chain.state, numbers::kind::MODEL, &ZERO32, &id).unwrap().unwrap();
    let prior = life.chain.sched.rules_at(life.next()).unwrap();
    assert_eq!(prior.version, 19);
    assert!(!prior.accepts_op(actions::POST, 1));
    let tx = transaction(
        &life.chain,
        life.next(),
        BUYER,
        person(BUYER),
        (actions::POST, 1),
        advertising::body(id, life.time() + HOUR),
        0,
    );
    // This body has no registration in the earlier calendar. Its producer
    // cannot even compute a transaction leaf for it under that calendar.
    assert_eq!(SignedTx::decode_admitted(&tx.bytes, prior), Err(codes::Reject::new(codes::UNKNOWN_OP)));
    println!("INFERENCE_HISTORICAL_DECODE|{}|1015|0106", life.next());
    let at = life.time();
    send(life, 1, &listed, 0, (0, 0));
    let original = typed::ModelEntry::registered(&item, addr(1), at);
    assert_eq!(read(life), original);
    let n = number(life);
    send(life, 2, &listed, codes::ALREADY_EXISTS, (0, 0));
    send(life, 2, &withdraw, codes::NOT_AUTHORIZED_FOR_OBJECT, (0, 0));
    assert_eq!(read(life), original);
    let at = life.time();
    send(life, 1, &withdraw, 0, (0, 0));
    send(life, 1, &withdraw, codes::TARGET_INACTIVE, (0, 0));
    assert_eq!((read(life).status, read(life).withdrawn_at), (models::status::WITHDRAWN, at));
    let at = life.time();
    send(life, 2, &listed, 0, (0, 0));
    assert_eq!(read(life), typed::ModelEntry::registered(&item, addr(2), at));
    assert_eq!(number(life), n);
    assert_eq!(numbers::id_of(&life.chain.state, numbers::kind::MODEL, &ZERO32, n).unwrap(), id);
    id
}

fn provider(life: &Story<'_>) -> typed::Provider {
    typed::get(&life.chain.state, &keys::provider(&addr(PROVIDER))).unwrap()
}

fn serving(life: &Story<'_>, index: u16) -> typed::ServingKey {
    typed::get(&life.chain.state, &keys::serving_key(&addr(PROVIDER), index)).unwrap()
}

fn grant(signer: &SessionKey, auth_version: u64, post_before: u64, network: B32) -> Op {
    let key = signer.public_key();
    let account = wallet(PROVIDER).address();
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

pub(super) fn start(life: &mut Story<'_>) -> SessionKey {
    let contact = vec![[&[0xbd, 0x03][..], &[7; 32], &[0, 0, 3, 0x11, 0xb1]].concat()];
    let register = Op::ProviderRegister(ao::ProviderRegister {
        offers: ao::offer::VM | ao::offer::INFERENCE,
        classes: ao::class::FLOAT,
        contact,
        ..Default::default()
    });
    let at = life.time();
    send(life, PROVIDER, &register, 0, (0, 0));
    send(life, PROVIDER, &register, codes::ALREADY_EXISTS, (0, 0));
    let p = provider(life);
    assert_eq!((p.status, p.version, p.registered_at), (ao::status::ACTIVE, 1, at));
    let signer = SessionKey::from_seed(b"inference provider");
    let at = life.time();
    send(life, PROVIDER, &grant(&signer, 1, at + HOUR, actions::NET), 0, (0, 0));
    let first = serving(life, 0);
    assert_eq!(
        (first.public_key, first.active_from, first.retired_at),
        (signer.public_key(), (at / HOUR + 2) * HOUR, 0)
    );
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
    send(life, PROVIDER, &pause, 0, (0, 0));
    send(life, PROVIDER, &pause, codes::STALE_VERSION, (0, 0));
    assert_eq!((provider(life).version, provider(life).status), (2, ao::status::PAUSED));
    send(life, PROVIDER, &change(2, ao::pause::RESUME), 0, (0, 0));
    assert_eq!((provider(life).version, provider(life).status), (3, ao::status::ACTIVE));
    request(life, PROVIDER, 0x1006, S(vec![N(2 * COIN)]), 0, (2 * COIN, 0));
    let at = life.time();
    request(life, PROVIDER, 0x1008, S(vec![N(COIN)]), 0, (0, 0));
    request(life, PROVIDER, 0x1008, S(vec![N(COIN)]), 0x3052, (0, 0));
    let b = bond(life);
    assert_eq!((b.bond, b.pending_withdraw, b.withdraw_at), (2 * COIN, COIN, at + 15 * DAY));
    signer
}

pub(super) fn rotate(life: &mut Story<'_>) {
    let signer = SessionKey::from_seed(b"next serving key");
    let end = life.time() + HOUR;
    let own = grant(&signer, 2, end, [0x32; 32]);
    send(life, PROVIDER, &own, codes::SERVING_KEY, (0, 0));
    // A different wallet can post the provider's signed list against an
    // earlier completed epoch. Read that epoch from the executed chain.
    let epoch = life.chain.sched.epoch(life.next()).unwrap() - 2;
    let mix = chain_state::randao::mix_of(&life.chain.state, epoch).unwrap().unwrap();
    let post = |anchor_mix, author| {
        let account = wallet(PROVIDER).address();
        let key = signer.public_key();
        let mut body = ao::ServingGrantPost {
            account,
            auth_version: 2,
            keys: vec![key],
            key_count: 1,
            key_proofs: vec![signer.sign(&ao::pop_digest(&actions::NET, &key, &account)).to_vec()],
            post_before: end,
            anchor_epoch: epoch,
            anchor_mix,
            signature: vec![],
        };
        let digest = ao::grant_digest(&actions::NET, &body).unwrap();
        body.signature = wallet(author).sign(&digest).to_vec();
        Op::ServingGrant(ao::ServingGrant::Post(body))
    };
    let mut other = mix;
    other[0] ^= 1;
    let before = cash(life, PROVIDER);
    send(life, BUYER, &post(other, PROVIDER), codes::STALE_VERSION, (0, 0));
    send(life, BUYER, &post(mix, BUYER), codes::BAD_PATH_OR_SIG, (0, 0));
    assert_eq!(serving(life, 0).retired_at, 0);
    let hour = life.time() / HOUR;
    let valid = post(mix, PROVIDER);
    send(life, BUYER, &valid, 0, (0, 0));
    send(life, BUYER, &valid, codes::STALE_VERSION, (0, 0));
    assert_eq!(cash(life, PROVIDER), before);
    let p = provider(life);
    assert_eq!((p.keys, p.grant_version, p.next_key_index), (vec![1], 2, 2));
    assert_eq!(serving(life, 0).retired_at, (hour + 1) * HOUR);
    let next = serving(life, 1);
    assert_eq!((next.public_key, next.active_from, next.retired_at), (signer.public_key(), (hour + 2) * HOUR, 0));
}

pub(super) fn exit(life: &mut Story<'_>, cut: u64) {
    // Bond withdrawals use the wall clock. The first daily bucket closes
    // after the fifteen-day delay and releases only the requested part.
    life.before(cut + 16 * SLOTS);
    let before = cash(life, PROVIDER);
    assert_eq!(bond(life).pending_withdraw, COIN);
    life.block(life.next(), None);
    assert_eq!(cash(life, PROVIDER), before + COIN);
    let b = bond(life);
    assert_eq!((b.bond, b.pending_withdraw, b.exposure), (COIN, 0, 0));
    let at = life.time();
    request(life, PROVIDER, 0x1007, S(vec![]), 0, (0, 0));
    let exiting = bond(life);
    assert_eq!((exiting.status, exiting.exit_at), (4, at + 15 * DAY));
    assert!(provider(life).keys.is_empty());
    assert_eq!(serving(life, 1).retired_at, (at / HOUR + 1) * HOUR);
    request(life, PROVIDER, 0x1007, S(vec![]), codes::STATUS, (0, 0));
    request(life, PROVIDER, 0x1006, S(vec![N(COIN)]), 0x3013, (0, 0));
    request(life, PROVIDER, 0x1008, S(vec![N(COIN)]), codes::STATUS, (0, 0));
    let before = cash(life, PROVIDER);
    life.before(cut + 32 * SLOTS);
    assert_eq!(bond(life), exiting);
    life.block(life.next(), None);
    assert_eq!(cash(life, PROVIDER), before + COIN);
    let b = bond(life);
    assert_eq!((b.status, b.bond, b.exit_at), (5, 0, 0));
}
