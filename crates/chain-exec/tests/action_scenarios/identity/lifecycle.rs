//! Check the state that survives each membership, profile and session change.
use super::*;
use chain_tx::{
    header::ROLE_JOINER,
    identity_extras::{HandleRelease, IdentityExit},
    mls_devices::{MlsDeviceRemove, MlsDeviceSet},
    statements::{statement_id, ProfileStatementRemove, ProfileStatementSet},
    testing::SessionKey,
    wave_ops::GroupCreate,
};

#[test]
fn an_unbound_wallet_can_create_join_or_leave() {
    let mut x = Run::new();
    x.applied_day();
    for i in [11, 12] {
        money::credit(&mut x.s, HolderKind::Address, &addr(i), &x.p.currency_asset, BAL).unwrap();
    }
    let create =
        Op::IdentityCreate(ops::IdentityCreate { legacy_id: [0; 16], handle: String::new(), profile_doc_cid: vec![] });
    let id = ids::object_id(&x.address_op(11, &create, 0), 0, ids::kind::PRINCIPAL);
    x.address_op(11, &create, codes::ADDRESS_BOUND);
    assert_eq!(principal(&x, &id).anchor, wallet(11).address());
    assert_eq!(policy::bound_to(&x.s, &wallet(11).address()).unwrap(), Some(id));
    assert_eq!(money::balance(&x.s, HolderKind::Principal, &id, &x.cur()).unwrap(), 0);
    let a = wallet(12).address();
    let join = Op::IdentityJoin(ops::IdentityJoin { wallet: a });
    let remove = Op::IdentityRemove(ops::IdentityRemove { wallet: a });
    let exit = Op::IdentityExit(IdentityExit { from: person(1) });
    let bound = |x: &Run| policy::bound_to(&x.s, &a).unwrap();
    x.with_second_wallet(1, &join, ROLE_JOINER, 12, 0);
    x.with_second_wallet(1, &join, ROLE_JOINER, 12, codes::ADDRESS_BOUND);
    assert_eq!(bound(&x), Some(person(1)));
    x.own(1, &remove, 0);
    x.own(1, &remove, codes::NOT_IN_IDENTITY);
    assert_eq!(bound(&x), None);
    x.address_op(12, &create, codes::REJOIN_WAIT);
    x.with_second_wallet(1, &join, ROLE_JOINER, 12, 0);
    assert_eq!(bound(&x), Some(person(1)));
    x.address_op(12, &exit, 0);
    x.address_op(12, &exit, codes::NOT_IN_IDENTITY);
    assert_eq!(bound(&x), None);
    assert_eq!(x.cash(11), BAL);
    assert_eq!(x.cash(12), BAL);
    assert_eq!(x.principal_cash(1), BAL);
}

#[test]
fn a_handle_is_reserved_after_release_and_only_the_owner_can_reclaim_it() {
    let mut x = Run::new();
    x.applied_day();
    let handle = "own_001";
    let claim = Op::HandleClaim(ops::HandleClaim { handle: handle.into(), expected_current: String::new() });
    let release = Op::HandleRelease(HandleRelease { expected_current: handle.into() });
    let read = |x: &Run| typed::get::<typed::Handle, _>(&x.s, &keys::handle(handle)).unwrap();
    x.own(1, &claim, 0);
    x.own(2, &claim, codes::HANDLE_TAKEN);
    assert_eq!(read(&x).principal_id, person(1));
    x.own(1, &release, 0);
    x.own(1, &release, codes::STALE_VERSION);
    assert_eq!(read(&x).status, typed::Handle::RESERVED);
    assert!(read(&x).reserved_until > x.now);
    assert!(principal(&x, &person(1)).handle.is_empty());
    x.own(2, &claim, codes::HANDLE_RESERVED);
    x.own(1, &claim, 0);
    assert_eq!(principal(&x, &person(1)).handle, handle);
    assert_eq!(read(&x).status, typed::Handle::CLAIMED);
    assert_eq!(read(&x).principal_id, person(1));
    assert_eq!(x.principal_cash(1), BAL);
    assert_eq!(x.principal_cash(2), BAL);
}

#[test]
fn profile_and_statement_versions_advance_independently() {
    let mut x = Run::new();
    let doc_cid = [vec![1, 0x55, 0x12, 0x20], vec![4; 32]].concat();
    let replace = Op::ProfileReplace(ops::ProfileReplace { expected_version: 0, doc_cid: doc_cid.clone() });
    let profile = typed::Profile { version: 1, doc_cid, updated_height: x.height };
    x.own(1, &replace, 0);
    x.own(1, &replace, codes::STALE_VERSION);
    let p = person(1);
    let k = keys::statement(&p, &statement_id(&p, 1));
    let set = Op::ProfileStatementSet(ProfileStatementSet {
        slot: 1,
        expected_version: 0,
        statement_type: 1,
        content_hash: [42; 32],
    });
    let remove = Op::ProfileStatementRemove(ProfileStatementRemove { slot: 1, expected_version: 1 });
    x.own(1, &set, 0);
    x.own(1, &set, codes::STALE_VERSION);
    assert_eq!(
        typed::get::<typed::Statement, _>(&x.s, &k).unwrap(),
        typed::Statement { version: 1, statement_type: 1, content_hash: [42; 32], set_by: typed::Statement::BY_WALLET }
    );
    x.own(1, &remove, 0);
    x.own(1, &remove, codes::NOT_FOUND);
    assert!(!records::exists(&x.s, &k).unwrap());
    assert_eq!(typed::get::<typed::Profile, _>(&x.s, &keys::profile(&p)).unwrap(), profile);
    assert_eq!(x.principal_cash(1), BAL);
}

#[test]
fn skipping_a_nonce_changes_only_the_requested_lane_besides_the_signers_nonce() {
    let mut x = Run::new();
    let skip = Op::NonceSkip(ops::NonceSkip { key_id: addr(1), lane: 3, new_next: 5 });
    let read = |x: &Run, lane| nonce::expected(&x.s, &person(1), &addr(1), lane).unwrap();
    let (sent, other) = (read(&x, 0), read(&x, 2));
    x.own(1, &skip, 0);
    x.own(1, &skip, codes::SKIP_RANGE);
    assert_eq!((read(&x, 0), read(&x, 2), read(&x, 3)), (sent + 2, other, 5));
    assert_eq!(x.principal_cash(1), BAL);
}

#[test]
fn a_group_requires_an_active_controller() {
    let mut x = Run::new();
    let create = |controller| {
        Op::GroupCreate(GroupCreate { controller, visibility: 1, predicate_mode: 2, ..Default::default() })
    };
    let key = |txid| keys::group(&ids::object_id(&txid, 0, ids::kind::GROUP));
    let refused = x.own(1, &create([99; 32]), codes::TARGET_INACTIVE);
    assert!(!records::exists(&x.s, &key(refused)).unwrap());
    let created = x.own(1, &create(person(2)), 0);
    let group = typed::get::<typed::Group, _>(&x.s, &key(created)).unwrap();
    assert_eq!((group.controller, group.visibility, group.version), (person(2), 1, 1));
    assert_eq!(x.principal_cash(1), BAL);
}

#[test]
fn revoking_a_capability_also_removes_its_device() {
    let mut x = Run::new();
    let session = SessionKey::from_seed(b"identity-device");
    let key_id = session.key_id();
    let grant = Op::CapabilityGrant(ops::CapabilityGrant {
        grantee_kind: ops::GRANTEE_KEY,
        grantee: key_id,
        grantee_key_type: 2,
        grantee_public_key: session.public_key().to_vec(),
        ops: vec![ops::code::PROFILE_REPLACE],
        flags: 0,
        scopes: vec![],
        budgets: vec![ops::BudgetLimit { kind: ops::budget::FEE, asset_id: x.cur(), limit: 10u128.pow(18) }],
        not_before: 0,
        expires_at: T + 30 * DAY,
        accept_mode: ops::ACCEPT_NONE,
    });
    let k = keys::mls_device(&person(1), &key_id);
    let mut mls_sig_key = [0x66; 32];
    mls_sig_key[0] = 0x58;
    let set = Op::MlsDeviceSet(MlsDeviceSet {
        key_id,
        mls_sig_key,
        suites: vec![0x004E],
        last_resort_kp: vec![7; 100],
        inbox: vec![],
        expires_at: T + DAY,
        expected_version: 0,
    });
    let remove = Op::MlsDeviceRemove(MlsDeviceRemove { key_id, expected_version: 1 });
    x.own(1, &set, codes::KEY_NOT_ACTIVE);
    let grant_id = ids::object_id(&x.own(1, &grant, 0), 0, ids::kind::CAPABILITY);
    x.own(1, &grant, codes::KEY_ALREADY_ENROLLED);
    let capability = |x: &Run| typed::get::<typed::Capability, _>(&x.s, &keys::capability(&grant_id)).unwrap();
    assert!(capability(&x).live_at(T));
    x.own(1, &set, 0);
    x.own(1, &set, codes::STALE_VERSION);
    let device = typed::get::<typed::MlsDevice, _>(&x.s, &k).unwrap();
    assert_eq!((device.version, device.mls_sig_key, device.expires_at), (1, mls_sig_key, T + DAY));
    x.own(1, &remove, 0);
    x.own(1, &remove, codes::NOT_FOUND);
    assert!(!records::exists(&x.s, &k).unwrap());
    x.own(1, &set, 0);
    let revoke = Op::CapabilityRevoke(ops::CapabilityRevoke { grant_id, expected_version: 1, p2p_seq_cutoff: 0 });
    x.own(1, &revoke, 0);
    x.own(1, &revoke, codes::STALE_VERSION);
    assert_eq!(capability(&x).status, typed::Capability::REVOKED);
    assert!(!records::exists(&x.s, &k).unwrap());
    x.own(1, &set, codes::KEY_NOT_ACTIVE);
    assert_eq!(x.principal_cash(1), BAL);
}
