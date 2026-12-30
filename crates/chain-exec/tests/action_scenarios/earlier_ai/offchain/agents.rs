//! Synthetic provider checks on the two explicit grant profiles.
//! Observe the ordinary wallet grant and revocation records. No signed
//! bid or identification message enters a transaction.
use super::*;
use chain_tx::actions::agent_grants::{self, Profile, IDENTIFY, PAY_SIGN, TICKET_SIGN};

#[path = "identify.rs"]
mod identify;

fn trial(profile: Profile) -> Run {
    let rules = profile.rules();
    assert!(rules.faults().is_empty(), "{:?}", rules.faults());
    assert_eq!(agent_grants::profile(&rules), Some(profile));
    assert!(rules.private_full_19());
    assert!(!actions::active(&rules));
    Run::with_rules(10, rules)
}

fn request(key: &SessionKey, ops: Vec<u16>) -> CapabilityGrant {
    CapabilityGrant {
        grantee_kind: ops::GRANTEE_KEY,
        grantee: key.key_id(),
        grantee_key_type: 2,
        grantee_public_key: key.public_key().to_vec(),
        ops,
        flags: 0,
        scopes: vec![],
        budgets: vec![],
        not_before: T,
        expires_at: T + 7 * DAY,
        accept_mode: ops::ACCEPT_NONE,
    }
}

fn list(x: &mut Run, who: u8, body: CapabilityGrant) -> B32 {
    let id = signed(x, who, &Op::CapabilityGrant(body), 0);
    ids::object_id(&id, 0, ids::kind::CAPABILITY)
}

fn revoke(id: B32) -> Op {
    Op::CapabilityRevoke(ops::CapabilityRevoke { grant_id: id, expected_version: 1, p2p_seq_cutoff: 0 })
}

fn refused(x: &mut Run, body: CapabilityGrant, field: u32, index: u32) {
    let op = Op::CapabilityGrant(body);
    x.uncharged(
        1,
        person(1),
        (op.code(), op.version()),
        op.to_value(),
        codes::Reject::field(codes::FIELD_RULE, field, index),
    );
}

#[test]
fn the_existing_definition_binds_the_grant_list_without_adding_operations() {
    use chain_tx::{rules::Rules, versions::Definition};
    let ordinary = Rules::rule19_devnet([7; 32]);
    assert!(agent_grants::profile(&ordinary).is_none());
    assert!(ordinary.private_full_19());
    let base = Definition::of(&ordinary);
    let mut digests = std::collections::BTreeSet::from([base.digest()]);
    for (p, rights) in
        [(Profile::Bids, vec![PAY_SIGN, IDENTIFY]), (Profile::Paid, vec![PAY_SIGN, TICKET_SIGN, IDENTIFY])]
    {
        let mut expected = base.clone();
        expected.grant_ops.extend(rights);
        let mut trial = p.rules();
        let actual = Definition::of(&trial);
        assert_eq!(actual, expected);
        assert!(digests.insert(actual.digest()));
        // Copying either list into the ordinary clock does not opt it in.
        trial.network_id = ordinary.network_id;
        assert!(agent_grants::profile(&trial).is_none());
        assert!(!trial.private_full_19());
    }
}

#[test]
fn a_wallet_can_list_only_the_rights_in_its_explicit_profile() {
    let k = SessionKey::from_seed(b"private off-chain grant");
    for p in [Profile::Bids, Profile::Paid] {
        let mut x = trial(p);
        let mut rights = vec![PAY_SIGN, IDENTIFY];
        if p == Profile::Paid {
            rights.insert(1, TICKET_SIGN);
        } else {
            refused(&mut x, request(&k, vec![TICKET_SIGN]), 5, 1);
        }
        for code in [PAY_SIGN, TICKET_SIGN, IDENTIFY] {
            assert!(!x.p.rules.accepts_op(code, 1));
            assert!(!x.p.rules.runs(code, 1));
            assert_eq!(x.p.rules.grant_ops.contains(&code), rights.contains(&code));
        }
        let base = request(&k, rights);
        // A conventional grant still needs its ordinary fee budget.
        assert!(x.p.rules.grant_fee_budget_required);
        refused(&mut x, request(&k, vec![ops::code::PROFILE_REPLACE]), 8, 0);
        refused(&mut x, CapabilityGrant { ops: vec![ops::code::PROFILE_REPLACE, PAY_SIGN], ..base.clone() }, 5, 1);
        refused(&mut x, CapabilityGrant { ops: vec![0x1018, PAY_SIGN], ..base.clone() }, 5, 1);
        refused(&mut x, CapabilityGrant { flags: 1, ..base.clone() }, 6, 0);
        refused(
            &mut x,
            CapabilityGrant { scopes: vec![ops::Scope { object_kind: 1, object_id: [9; 32] }], ..base.clone() },
            7,
            0,
        );
        for kind in [ops::budget::ASSET, ops::budget::FEE] {
            let budgets = vec![ops::BudgetLimit { kind, asset_id: x.cur(), limit: 1 }];
            refused(&mut x, CapabilityGrant { budgets, ..base.clone() }, 8, 0);
        }
        refused(&mut x, CapabilityGrant { expires_at: T + 90 * DAY + 1, ..base.clone() }, 10, 0);
        refused(&mut x, CapabilityGrant { accept_mode: ops::ACCEPT_REQUIRED, ..base.clone() }, 11, 0);
        let mut wallet = base.clone();
        wallet.grantee_key_type = 1;
        wallet.grantee_public_key.clear();
        wallet.grantee = addr(2);
        refused(&mut x, wallet, 5, 0);
        assert!(Op::CapabilityGrant(base.clone()).check(&TxHeader::default(), &x.p.rules).is_err());
        let grant = CapabilityGrant { expires_at: T + 90 * DAY, ..base.clone() };
        let id = list(&mut x, 1, grant.clone());
        let g: typed::Capability = typed::get_present(&x.s, &keys::capability(&id), "listed grant").unwrap();
        assert_eq!((g.grantor, g.grantee, g.ops), (person(1), k.key_id(), grant.ops.clone()));
        assert!(g.budgets.is_empty() && g.scopes.is_empty() && g.flags == 0);
        assert_eq!(g.expires_at, grant.expires_at);
        assert!(x.person_paid[1] > 0);
        assert_eq!(x.principal_cash(1), BAL);
        signed(&mut x, 1, &Op::CapabilityGrant(grant), codes::KEY_ALREADY_ENROLLED);
        signed(&mut x, 2, &revoke(id), codes::NOT_AUTHORIZED_FOR_OBJECT);
        signed(&mut x, 1, &revoke(id), 0);
        let mut swapped = x.p.rules.clone();
        swapped.currency_asset = if p == Profile::Paid { ids::asset_fake6529() } else { ids::asset_6529() };
        assert!(agent_grants::profile(&swapped).is_none());
        assert!(!swapped.private_full_19());
        let mut changed = x.p.rules.clone();
        changed.grant_ops.reverse();
        assert!(agent_grants::profile(&changed).is_none());
        assert!(!changed.private_full_19());
        let mut changed = x.p.rules.clone();
        changed.max_tx_work += 1;
        assert!(agent_grants::profile(&changed).is_none());
        assert!(!changed.private_full_19());
        assert!(Op::CapabilityGrant(base)
            .check(
                &TxHeader { principal: person(1), key_type: 1, rule_version: changed.version, ..Default::default() },
                &changed
            )
            .is_err());
    }
}

// This is a provider reading the latest state. It does not debit the
// account or consume a nonce. Re-enrollment must not revive an old grant.
fn verified(x: &Run, grant: B32, principal: B32, right: u16, digest: B32, signature: &[u8; 64]) -> bool {
    let r = &x.p.rules;
    if agent_grants::profile(r).is_none() || !agent_grants::offline(right) || !r.grant_ops.contains(&right) {
        return false;
    }
    let g: typed::Capability = typed::get(&x.s, &keys::capability(&grant)).unwrap();
    if !g.live_at(x.now)
        || g.grantor != principal
        || g.grantee_kind != ops::GRANTEE_KEY
        || !g.ops.contains(&right)
        || g.flags != 0
        || !g.budgets.is_empty()
        || !g.scopes.is_empty()
        || !g.ops.iter().all(|&op| agent_grants::offline(op) && r.grant_ops.contains(&op))
    {
        return false;
    }
    let p: typed::Principal = typed::get(&x.s, &keys::principal(&principal)).unwrap();
    let k: typed::SessionKey = typed::get(&x.s, &keys::session_key(&principal, &g.grantee)).unwrap();
    let Ok(pk) = <&B32>::try_from(k.public_key.as_slice()) else {
        return false;
    };
    p.status == typed::Principal::ACTIVE
        && p.kind == typed::Principal::PERSON
        && k.status == typed::SessionKey::ACTIVE
        && k.key_type == 2
        && k.grant_id == grant
        && ids::key_id(2, pk) == g.grantee
        && sig::verify_ed25519(pk, &digest, signature).is_ok()
}

fn valid_bid(x: &Run, grant: B32, bid: &Bid, signature: &[u8; 64]) -> bool {
    let Some(address) = chain_tx::hash::word_address(&bid.payer) else {
        return false;
    };
    let Some(p) = money::bound_to(&x.s, &address).unwrap() else {
        return false;
    };
    bid.current(x) && verified(x, grant, p, PAY_SIGN, bid.digest(x.p.rules.network_id), signature)
}

fn no_session(x: &mut Run, key: &SessionKey, grant: B32, op: Op) {
    let roots = x.s.roots();
    let mut t = x.signed_request(1, person(1), (op.code(), op.version()), op.to_value());
    t.header.key_type = 2;
    t.header.auth_ref = grant;
    t.header.key_id = key.key_id();
    t.header.nonce = nonce::expected(&x.s, &person(1), &key.key_id(), 0).unwrap();
    t.signatures = vec![key.entry(&t.tx_id().unwrap())];
    let refuse = codes::Reject::header(codes::OP_NOT_GRANTED, 5);
    x.submit_signed(1, t, Expected::Uncharged(refuse), None, refuse);
    assert_eq!(x.s.roots(), roots);
}

#[test]
fn an_offline_bid_needs_the_live_grant_and_cannot_authorize_a_transaction() {
    let mut x = trial(Profile::Bids);
    let key = SessionKey::from_seed(b"agent for registered bids");
    let model = provider::model(77);
    let id = models::model_id(&model).unwrap();
    address(&mut x, SELLER, &Op::ModelRegister(Box::new(model)), 0);
    let bid = Bid { payer: addr(1), models: vec![id], days: 17, expires: T + DAY };
    let start = T + 1000;
    let body = CapabilityGrant { not_before: start, ..request(&key, vec![PAY_SIGN]) };
    let g = list(&mut x, 1, body.clone());
    let digest = bid.digest(x.p.rules.network_id);
    let proof = key.sign(&digest);
    assert!(bid.current(&x));
    assert!(!valid_bid(&x, g, &bid, &proof));
    x.now = start;
    let before = x.s.roots();
    assert!(valid_bid(&x, g, &bid, &proof));
    assert!(!valid_bid(&x, [97; 32], &bid, &proof));
    assert!(!verified(&x, g, person(2), PAY_SIGN, digest, &proof));
    assert!(!verified(&x, g, person(1), IDENTIFY, digest, &proof));
    assert!(!valid_bid(&x, g, &bid, &key.sign(&bid.digest(actions::NET))));
    assert!(!valid_bid(&x, g, &bid, &SessionKey::from_seed(b"another bidder").sign(&digest)));
    assert!(!valid_bid(&x, g, &Bid { days: 18, ..bid.clone() }, &proof));
    let another = Bid { payer: addr(2), ..bid.clone() };
    assert!(!valid_bid(&x, g, &another, &key.sign(&another.digest(x.p.rules.network_id))));
    assert_eq!(x.s.roots(), before);
    no_session(&mut x, &key, g, revoke(g));
    no_session(&mut x, &key, g, Op::NonceSkip(ops::NonceSkip { key_id: key.key_id(), lane: 1, new_next: 3 }));
    no_session(
        &mut x,
        &key,
        g,
        Op::MlsDeviceRemove(chain_tx::mls_devices::MlsDeviceRemove { key_id: key.key_id(), expected_version: 1 }),
    );
    signed(&mut x, 1, &revoke(g), 0);
    assert!(!valid_bid(&x, g, &bid, &proof));
    let until = start + 60_000;
    let next = list(&mut x, 1, CapabilityGrant { expires_at: until, ..body });
    assert_ne!(next, g);
    assert!(!valid_bid(&x, g, &bid, &proof));
    let bid = Bid { days: 18, ..bid };
    let proof = key.sign(&bid.digest(x.p.rules.network_id));
    x.now = until - 1;
    assert!(valid_bid(&x, next, &bid, &proof));
    x.now = until;
    assert!(bid.current(&x));
    assert!(!valid_bid(&x, next, &bid, &proof));
}

// AI.20 item 10 leaves any extra effect of TICKET_SIGN unspecified.
// The deposit, including its key index and removal delay, remains decisive.
#[test]
fn a_ticket_key_is_named_by_the_paying_wallet_not_its_grant() {
    use payments::{deposit_key, fund_with, redeem, ticket};
    let mut x = trial(Profile::Paid);
    let net = x.p.rules.network_id;
    let asset = x.cur();
    assert_eq!(asset, ids::asset_6529());
    let serving = provider::market(&mut x);
    let key = SessionKey::from_seed(b"trial ticket agent");
    let original = SessionKey::from_seed(b"funding ticket agent");
    let id = ids::object_id(&payment(&mut x, 1, 0x1018, fund_with(asset, &original), 0), 0, 0x120b);
    let bought = |x: &Run| money::balance(&x.s, HolderKind::PayerDeposit, &id, &asset).unwrap();
    assert_eq!(bought(&x), 4 * COIN);
    // The wallet's original deposit key needs no grant.
    payment(&mut x, SELLER, 0x101b, redeem(&ticket(id, &original, net, 1)), 0);
    let g = list(&mut x, 1, request(&key, vec![TICKET_SIGN]));
    let mut mine = ticket(id, &key, net, 129);
    payment(&mut x, SELLER, 0x101b, redeem(&mine), codes::BAD_VOUCHER_SIG);
    let add = |k: &SessionKey| vec![N(2), b(id), L(vec![deposit_key(k)]), L(vec![])];
    payment(&mut x, 2, 0x1016, add(&key), codes::NOT_AUTHORIZED_FOR_OBJECT);
    payment(&mut x, 1, 0x1016, add(&serving), codes::PAY_KEY_OF_PROVIDER);
    payment(&mut x, 1, 0x1016, add(&key), 0);
    payment(&mut x, SELLER, 0x101b, redeem(&mine), codes::BAD_VOUCHER_SIG);
    assert_eq!(bought(&x), 3 * COIN);
    signed(&mut x, 1, &revoke(g), 0);
    mine.index = 1;
    payment(&mut x, SELLER, 0x101b, redeem(&mine), 0);
    payment(&mut x, SELLER, 0x101b, redeem(&mine), codes::TICKET_USED);
    assert_eq!(bought(&x), 2 * COIN);
    let remove = vec![N(2), b(id), L(vec![]), L(vec![N(1)])];
    payment(&mut x, 1, 0x1016, remove, 0);
    let next = list(&mut x, 1, request(&key, vec![TICKET_SIGN]));
    x.now = T + DAY;
    assert!(typed::get::<typed::Capability, _>(&x.s, &keys::capability(&next)).unwrap().live_at(x.now));
    let mut fresh = ticket(id, &key, net, 257);
    fresh.index = 1;
    payment(&mut x, SELLER, 0x101b, redeem(&fresh), codes::KEY_REMOVED);
    assert_eq!((x.cash(1), x.cash(SELLER), bought(&x)), (BAL - 5 * COIN, BAL + 2 * COIN, 2 * COIN));
}
