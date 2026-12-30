//! Follow the authority of each wallet, delegate and messaging key across restarts.
use super::*;
use chain_exec::delegations;
use chain_state::records;
use chain_tx::{
    codes,
    identity_extras::DelegationManagerSet,
    ids::kind,
    mls_devices::{self, MlsDeviceRemove, MlsDeviceSet},
    ops::{self, DelegationRevoke, DelegationSet},
    testing::SessionKey,
    wave_ops::{self as wo, group, role, wave},
};

pub(crate) const CASE: Case = Case {
    name: "ACCESS",
    calendar,
    anchor: accounts,
    votes: None,
    volatile: &[0, 3, 8, 14, 19, 22, 25, 31, 37, 41, 2879],
    durable: &[4, 9, 12, 17, 20, 26, 33, 40, 45, 2880],
    blocks: 288,
    requests: run,
};

fn run(life: &mut Story<'_>, cut: u64) {
    life.before(cut - 1);
    delegate(life, cut);
    let (key, grant) = devices(life);
    let w = pinned_wave(life);
    roles(life, w);
    cleanup(life, cut + 2880, key, grant);
}

fn submit(life: &mut Story<'_>, i: u8, principal: B32, op: &Op, expected: u16) -> B32 {
    assert_eq!(op.version(), 1);
    let order = transaction(&life.chain, life.next(), i, principal, (op.code(), op.version()), op.to_value(), expected);
    life.submit_signed(order, principal, (0, 0))
}

fn check_record(life: &Story<'_>, k: &keys::DelegationKey, expected: Option<typed::Delegation>) {
    let s = &life.chain.state;
    assert_eq!(delegations::get(s, k).unwrap(), expected);
    for key in [k.by_delegate(), k.by_collection()] {
        assert_eq!(records::exists(s, &key).unwrap(), expected.is_some());
    }
}

fn record(i: u8, height: u64, expiry: u64) -> typed::Delegation {
    typed::Delegation {
        expiry,
        source: typed::Delegation::SET,
        set_height: height,
        eth_block: 0,
        log_index: 0,
        set_by: wallet(i).address(),
    }
}

fn delegate(life: &mut Story<'_>, cut: u64) {
    let expiry = life.chain.sched.slot_start_ms(cut + 9).unwrap() / 1_000;
    let app = DelegationSet {
        collection: [0x51; 20],
        delegate: wallet(2).address(),
        use_case: ops::use_case::SUB_DELEGATION,
        all_tokens: 1,
        token_id: ZERO32,
        expiry,
    };
    let target = DelegationRevoke {
        scope: ops::SCOPE_ADDRESS,
        holder: addr(1),
        collection: app.collection,
        delegate: wallet(3).address(),
        use_case: ops::use_case::MINTING,
        all_tokens: app.all_tokens,
        token_id: app.token_id,
    };
    let grant = |expiry| {
        Op::DelegationManagerSet(DelegationManagerSet {
            scope: target.scope,
            holder: target.holder,
            collection: target.collection,
            delegate: target.delegate,
            use_case: target.use_case,
            all_tokens: target.all_tokens,
            token_id: target.token_id,
            expiry,
        })
    };
    let end = Op::DelegationRevoke(DelegationRevoke { delegate: app.delegate, use_case: app.use_case, ..target });
    let manager = delegations::set_key(target.scope, target.holder, &app);
    let child = delegations::revoke_key(&target);
    let original = Op::DelegationSet(DelegationSet { expiry: expiry + 60, ..app });
    submit(life, 1, ZERO32, &original, codes::OK);
    let original = record(1, life.chain.height, expiry + 60);
    check_record(life, &manager, Some(original.clone()));
    let invalid = Op::DelegationSet(DelegationSet { expiry: life.time() / 1_000, ..app });
    submit(life, 1, ZERO32, &invalid, codes::DELEGATION_TERM);
    check_record(life, &manager, Some(original));
    submit(life, 1, ZERO32, &Op::DelegationSet(app), codes::OK);
    let manager_record = record(1, life.chain.height, expiry);
    submit(life, 2, ZERO32, &grant(expiry + 1), codes::DELEGATION_TERM);
    check_record(life, &manager, Some(manager_record.clone()));
    check_record(life, &child, None);
    for (i, remove) in [(2, Op::DelegationManagerRevoke(target)), (3, Op::DelegationRenounce(target))] {
        submit(life, 2, ZERO32, &grant(expiry), codes::OK);
        check_record(life, &child, Some(record(2, life.chain.height, expiry)));
        submit(life, i, ZERO32, &remove, codes::OK);
        check_record(life, &child, None);
        submit(life, i, ZERO32, &remove, codes::DELEGATION_ABSENT);
        check_record(life, &child, None);
    }
    assert_eq!(life.time(), expiry * 1_000);
    assert!(!manager_record.expired_at(life.time() - 1));
    assert!(manager_record.expired_at(life.time()));
    submit(life, 2, ZERO32, &grant(expiry + 60), codes::NOT_MANAGER);
    check_record(life, &manager, Some(manager_record));
    submit(life, 1, ZERO32, &end, codes::OK);
    submit(life, 1, ZERO32, &end, codes::DELEGATION_ABSENT);
    submit(life, 2, ZERO32, &grant(expiry + 120), codes::NOT_MANAGER);
    check_record(life, &manager, None);
    check_record(life, &child, None);
}

fn capability(life: &Story<'_>, id: B32) -> typed::Capability {
    typed::get(&life.chain.state, &keys::capability(&id)).unwrap()
}

fn key_count(life: &Story<'_>, count: u16) {
    let p: typed::Principal = typed::get(&life.chain.state, &keys::principal(&person(1))).unwrap();
    assert_eq!((p.grants, p.session_keys), (count, count));
}

fn session_order(life: &Story<'_>, key: &SessionKey, grant: B32, op: &Op, expected: u16) -> Order {
    let c = &life.chain;
    let rules = c.sched.rules_at(life.next()).unwrap();
    let header = TxHeader {
        rule_version: rules.version,
        principal: person(1),
        key_type: 2,
        key_id: key.key_id(),
        auth_ref: grant,
        nonce: nonce::expected(&c.state, &person(1), &key.key_id(), 0).unwrap(),
        not_before: life.time(),
        expires_at: life.time() + 60_000,
        fee_mode: 3,
        max_fee: 10_000_000_000_000_000_000,
        max_work: rules.max_tx_work,
        tip_per_ru: 1_000_000_000,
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
    tx.signatures.push(key.entry(&id));
    Order { id, signer: 1, code: op.code(), bytes: tx.encode().unwrap(), expected }
}

fn by_key(life: &mut Story<'_>, key: &SessionKey, grant: B32, op: &Op, expected: u16) {
    let order = session_order(life, key, grant, op, expected);
    let sequence = |s: &Story<'_>| nonce::expected(&s.chain.state, &person(1), &key.key_id(), 0).unwrap();
    let cash = |s: &Story<'_>| money::balance(&s.chain.state, HolderKind::Principal, &person(1), &s.cur()).unwrap();
    let before = cash(life);
    let seq = sequence(life);
    let mut g = capability(life, grant);
    paid(life, order);
    let charge = before.checked_sub(cash(life)).unwrap();
    assert!(charge > 0);
    g.budgets[0].spent += charge;
    assert_eq!(capability(life, grant), g);
    assert_eq!(sequence(life), seq + 1);
}

fn device(life: &Story<'_>, expected: &MlsDeviceSet, version: u32) {
    let key = keys::mls_device(&person(1), &expected.key_id);
    let entry: typed::MlsDevice = typed::get(&life.chain.state, &key).unwrap();
    assert_eq!(
        entry,
        typed::MlsDevice {
            version,
            mls_sig_key: expected.mls_sig_key,
            suites: expected.suites.clone(),
            last_resort_kp: expected.last_resort_kp.clone(),
            inbox: expected.inbox.clone(),
            expires_at: expected.expires_at,
            status: mls_devices::ACTIVE,
        }
    );
}

fn enroll(life: &mut Story<'_>, key: &SessionKey, end: u64) -> B32 {
    let start = life.time();
    let grant = ops::CapabilityGrant {
        grantee_kind: ops::GRANTEE_KEY,
        grantee: key.key_id(),
        grantee_key_type: 2,
        grantee_public_key: key.public_key().to_vec(),
        ops: vec![ops::code::MLS_DEVICE_SET],
        flags: 0,
        scopes: vec![],
        budgets: vec![ops::BudgetLimit { kind: ops::budget::FEE, asset_id: life.cur(), limit: 20 * 10u128.pow(18) }],
        not_before: 0,
        expires_at: end,
        accept_mode: ops::ACCEPT_NONE,
    };
    let op = Op::CapabilityGrant(grant);
    let id = object_id(&submit(life, 1, person(1), &op, codes::OK), 0, kind::CAPABILITY);
    let k =
        typed::get::<typed::SessionKey, _>(&life.chain.state, &keys::session_key(&person(1), &key.key_id())).unwrap();
    assert_eq!(
        (k.grant_id, k.status, k.key_type, k.added_height),
        (id, typed::SessionKey::ACTIVE, 2, life.chain.height)
    );
    assert_eq!(k.public_key, key.public_key());
    let g = capability(life, id);
    assert_eq!((g.grantor, g.grantee, g.version, g.status), (person(1), key.key_id(), 1, typed::Capability::ACTIVE));
    assert_eq!((g.not_before, g.expires_at, g.created_height), (start, end, life.chain.height));
    assert_eq!(g.ops, vec![ops::code::MLS_DEVICE_SET]);
    assert_eq!(
        g.budgets,
        vec![typed::GrantBudget { kind: ops::budget::FEE, asset_id: life.cur(), limit: 20 * 10u128.pow(18), spent: 0 }]
    );
    let failed = submit(life, 1, person(1), &op, codes::KEY_ALREADY_ENROLLED);
    assert!(!records::exists(&life.chain.state, &keys::capability(&object_id(&failed, 0, kind::CAPABILITY))).unwrap());
    assert_eq!(capability(life, id), g);
    key_count(life, 1);
    id
}

fn devices(life: &mut Story<'_>) -> (B32, B32) {
    let key = SessionKey::from_seed(b"messaging session");
    let key_id = key.key_id();
    let end = life.time() + 30 * DAY;
    let k = keys::mls_device(&person(1), &key_id);
    let entry = MlsDeviceSet {
        key_id,
        mls_sig_key: SessionKey::from_seed(b"messaging device").public_key(),
        suites: vec![0x004E],
        last_resort_kp: vec![7; 100],
        inbox: vec![],
        expires_at: life.time() + DAY,
        expected_version: 0,
    };
    let create = Op::MlsDeviceSet(entry.clone());
    key_count(life, 0);
    submit(life, 1, person(1), &create, codes::KEY_NOT_ACTIVE);
    let g = enroll(life, &key, end);
    let late = Op::MlsDeviceSet(MlsDeviceSet { expires_at: end + 1, ..entry.clone() });
    submit(life, 1, person(1), &late, codes::DEVICE_OUTLIVES_KEY);
    assert!(!records::exists(&life.chain.state, &k).unwrap());
    submit(life, 1, person(1), &create, codes::OK);
    submit(life, 1, person(1), &create, codes::STALE_VERSION);
    device(life, &entry, 1);
    let renew = MlsDeviceSet {
        expected_version: 1,
        last_resort_kp: vec![8; 98],
        inbox: vec![1, 2],
        expires_at: end,
        ..entry.clone()
    };
    let altered = Op::MlsDeviceSet(MlsDeviceSet { suites: vec![2], ..renew.clone() });
    by_key(life, &key, g, &altered, codes::DEVICE_WALLET_FIELD);
    device(life, &entry, 1);
    by_key(life, &key, g, &Op::MlsDeviceSet(renew.clone()), codes::OK);
    device(life, &renew, 2);
    let remove = |expected_version| Op::MlsDeviceRemove(MlsDeviceRemove { key_id, expected_version });
    submit(life, 1, person(1), &remove(1), codes::STALE_VERSION);
    device(life, &renew, 2);
    // A key can remove its own device even though the grant lists only updates.
    by_key(life, &key, g, &remove(2), codes::OK);
    by_key(life, &key, g, &remove(2), codes::NOT_FOUND);
    assert!(!records::exists(&life.chain.state, &k).unwrap());
    submit(life, 1, person(1), &create, codes::OK);
    let revoke = Op::CapabilityRevoke(ops::CapabilityRevoke { grant_id: g, expected_version: 1, p2p_seq_cutoff: 0 });
    let mut original = capability(life, g);
    submit(life, 3, person(3), &revoke, codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert_eq!(capability(life, g), original);
    device(life, &entry, 1);
    submit(life, 1, person(1), &revoke, codes::OK);
    let k_session: typed::SessionKey = typed::get(&life.chain.state, &keys::session_key(&person(1), &key_id)).unwrap();
    assert_eq!(
        (k_session.status, k_session.revoked_height, k_session.grant_id, k_session.lanes_used),
        (typed::SessionKey::REVOKED, life.chain.height, g, 1)
    );
    original.version += 1;
    original.status = typed::Capability::REVOKED;
    assert_eq!(capability(life, g), original);
    assert!(!records::exists(&life.chain.state, &k).unwrap());
    key_count(life, 0);
    submit(life, 1, person(1), &create, codes::KEY_NOT_ACTIVE);
    submit(life, 1, person(1), &revoke, codes::STALE_VERSION);
    life.reject_signed(session_order(life, &key, g, &remove(1), codes::KEY_REVOKED), codes::KEY_REVOKED);
    assert!(!records::exists(&life.chain.state, &k).unwrap());
    assert_eq!(capability(life, g), original);
    (key_id, g)
}

// The next nonce survives deletion of the key at midnight.
fn cleanup(life: &mut Story<'_>, boundary: u64, key: B32, grant: B32) {
    life.before(boundary);
    assert_eq!(life.time() % DAY, 0);
    let p = person(1);
    let principal =
        |life: &Story<'_>| typed::get::<typed::Principal, _>(&life.chain.state, &keys::principal(&p)).unwrap();
    let seq = |life: &Story<'_>| nonce::expected(&life.chain.state, &p, &key, 0).unwrap();
    let counter = keys::nonce(&p, &key, 0);
    let session = keys::session_key(&p, &key);
    let old = capability(life, grant);
    assert_eq!(old.status, typed::Capability::REVOKED);
    assert!(records::exists(&life.chain.state, &session).unwrap());
    assert!(records::exists(&life.chain.state, &counter).unwrap());
    assert_eq!((principal(life).nonce_floor, seq(life)), (0, 4));
    life.block(boundary, None);
    assert!(!records::exists(&life.chain.state, &session).unwrap());
    assert!(!records::exists(&life.chain.state, &counter).unwrap());
    assert_eq!((principal(life).nonce_floor, seq(life)), (4, 4));
    assert_eq!(capability(life, grant), old);
    key_count(life, 0);
}

fn membership(i: u8) -> Vec<wo::Member> {
    vec![wo::Member { kind: group::PRINCIPAL, value: person(i) }]
}

fn check_group(life: &Story<'_>, id: B32, version: u32, controller: u8, start: u64) {
    let group: typed::Group = typed::get(&life.chain.state, &keys::group(&id)).unwrap();
    assert_eq!(
        group,
        typed::Group {
            controller: person(controller),
            version,
            active_from: start,
            visibility: group::PUBLIC,
            origin: wo::origin::NATIVE,
        }
    );
}

fn check_list(life: &Story<'_>, id: B32, version: u32, member: u8, height: u64) {
    let stored: typed::GroupDef = typed::get(&life.chain.state, &keys::group_def(&id, version)).unwrap();
    assert_eq!(
        stored,
        typed::GroupDef {
            predicate_mode: group::LIST_ONLY,
            includes: membership(member),
            activation_height: height,
            ..Default::default()
        }
    );
}

fn pinned_wave(life: &mut Story<'_>) -> B32 {
    let create = |controller| {
        Op::GroupCreate(wo::GroupCreate {
            controller,
            visibility: group::PUBLIC,
            predicate_mode: group::LIST_ONLY,
            includes: membership(2),
            ..Default::default()
        })
    };
    let bad = submit(life, 1, person(1), &create(person(6)), codes::TARGET_INACTIVE);
    let absent = object_id(&bad, 0, kind::GROUP);
    assert!(!records::exists(&life.chain.state, &keys::group(&absent)).unwrap());
    assert!(!records::exists(&life.chain.state, &keys::group_def(&absent, 1)).unwrap());
    let first = life.time();
    let group_id = object_id(&submit(life, 1, person(1), &create(ZERO32), codes::OK), 0, kind::GROUP);
    let height = life.chain.height;
    check_group(life, group_id, 1, 1, first);
    check_list(life, group_id, 1, 2, height);
    let admin_group = wo::GroupRef { group_id, version: 1 };
    let create = Op::WaveCreate(wo::WaveCreate { wave_type: wave::CHAT, admin_group, ..Default::default() });
    let wave = object_id(&submit(life, 1, person(1), &create, codes::OK), 0, kind::WAVE);
    let update = Op::GroupReplace(wo::GroupReplace {
        group_id,
        expected_version: 1,
        new_controller: person(4),
        predicate_mode: group::LIST_ONLY,
        includes: membership(3),
        ..Default::default()
    });
    submit(life, 3, person(3), &update, codes::NOT_AUTHORIZED_FOR_OBJECT);
    check_group(life, group_id, 1, 1, first);
    assert!(!records::exists(&life.chain.state, &keys::group_def(&group_id, 2)).unwrap());
    let second = life.time();
    submit(life, 1, person(1), &update, codes::OK);
    let next = life.chain.height;
    submit(life, 1, person(1), &update, codes::NOT_AUTHORIZED_FOR_OBJECT);
    submit(life, 4, person(4), &update, codes::STALE_VERSION);
    check_group(life, group_id, 2, 4, second);
    check_list(life, group_id, 1, 2, height);
    check_list(life, group_id, 2, 3, next);
    assert!(!records::exists(&life.chain.state, &keys::group_def(&group_id, 3)).unwrap());
    let entry: typed::Wave = typed::get(&life.chain.state, &keys::wave(&wave)).unwrap();
    assert_eq!((entry.controller, entry.admin_group, entry.status), (person(1), admin_group, wave::OPEN));
    wave
}

fn roles(life: &mut Story<'_>, scope_id: B32) {
    let expires_at = life.chain.sched.slot_start_ms(life.next() + 6).unwrap();
    let admin = Op::RoleGrant(wo::RoleGrant {
        scope_id,
        role: role::ADMIN,
        member: person(4),
        expires_at,
        expected_version: 0,
    });
    let moderator = |expires_at| {
        Op::RoleGrant(wo::RoleGrant {
            scope_id,
            role: role::MODERATOR,
            member: person(5),
            expires_at,
            expected_version: 0,
        })
    };
    let remove = |role, i| Op::RoleRevoke(wo::RoleRevoke { scope_id, role, member: person(i), expected_version: 1 });
    let a = keys::role_grant(&scope_id, role::ADMIN, &person(4));
    let m = keys::role_grant(&scope_id, role::MODERATOR, &person(5));
    let present = |life: &Story<'_>, k: &[u8], i| {
        let entry: typed::RoleGrant = typed::get(&life.chain.state, k).unwrap();
        assert_eq!(entry, typed::RoleGrant { version: 1, granted_by: person(i), expires_at });
    };
    // Only the member in the version the wave named can appoint the admin.
    submit(life, 3, person(3), &admin, codes::NOT_AUTHORIZED_FOR_OBJECT);
    assert!(!records::exists(&life.chain.state, &a).unwrap());
    submit(life, 2, person(2), &admin, codes::OK);
    submit(life, 2, person(2), &admin, codes::STALE_VERSION);
    present(life, &a, 2);
    submit(life, 4, person(4), &moderator(expires_at + 1), codes::ROLE_EXCEEDS_ISSUER);
    assert!(!records::exists(&life.chain.state, &m).unwrap());
    submit(life, 4, person(4), &moderator(expires_at), codes::OK);
    submit(life, 3, person(3), &remove(role::MODERATOR, 5), codes::NOT_AUTHORIZED_FOR_OBJECT);
    present(life, &m, 4);
    assert_eq!(life.time(), expires_at);
    submit(life, 4, person(4), &moderator(0), codes::NOT_AUTHORIZED_FOR_OBJECT);
    present(life, &m, 4);
    present(life, &a, 2);
    submit(life, 5, person(5), &remove(role::MODERATOR, 5), codes::OK);
    submit(life, 5, person(5), &remove(role::MODERATOR, 5), codes::NOT_FOUND);
    submit(life, 2, person(2), &remove(role::ADMIN, 4), codes::OK);
    for key in [a, m] {
        assert!(!records::exists(&life.chain.state, &key).unwrap());
    }
    let base = keys::role_grant(&scope_id, role::ADMIN, &person(1));
    let control: typed::RoleGrant = typed::get(&life.chain.state, &base).unwrap();
    assert_eq!(control, typed::RoleGrant { version: 1, granted_by: person(1), expires_at: 0 });
}
