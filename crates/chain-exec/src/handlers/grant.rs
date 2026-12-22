//! CAPABILITY_GRANT (0x0301, P40 §6.6) and CAPABILITY_REVOKE (0x0303, P40
//! §6.8), with CHAIN-SPEC §5.5's changes: rule version 1 grants to session
//! keys only (KEY), each grant assigns the key's and the grant's numbers
//! and queues GRANT_END at its end, and a revocation queues
//! NAMESPACE_CLEANUP due at once. There is no DISCUSS cutoff to keep and
//! no proxy grantee.
//!
//! CAPABILITY_GRANT, signed by a bound wallet only:
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 1 | `expiresAt > tau` | 0x100E, field 10 |
//! | 4 | `SessionKey[p, grantee]` is not ACTIVE | 0x2204, field 2 |
//! | 4a | keyType 1: the grantee's address is not bound to p | 0x2101, field 2 |
//! | 5 | `Principal.sessionKeys < maxSessionKeys` | 0x2301 |
//! | 6 | `Principal.grants < maxGrants` | 0x2302 |
//!
//! P40's check 2 (the funds rule), 3 (ReservedKey), 7 (a proxy grantee)
//! and 8 (a delay for high-risk grants) have nothing to check in rule
//! version 1: it has no funds policy, closes ReservedKey, refuses proxy
//! grants at step 5 and enables no delayed grant.
//!
//! From rule version 18 (champion key creation, proposed) a grant at a
//! champion c, its principal, with `granteeKeyType` 2 is c's key for the
//! term holding its start (`grant_start`), and after the checks above,
//! 0x100E, 0x2204, 0x2301 and 0x2302 (0x2101 is keyType 1's alone), it
//! meets the term key's two (`champions::term_key`):
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 1 | `ChampionRelease[c]` exists | 0x3157, header field 2 |
//! | 2 | the start's term is c's current one, or the next once the current one's switch window has opened, with no `ChampionTermKey` for it | 0x3158, field 9 |
//!
//! It then writes `ChampionTermKey[(c, term)]` and deletes
//! `ChampionListLast[c]`.
//!
//! CAPABILITY_REVOKE, signed by the grantor's wallet or by the grant's own
//! session key:
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 1 | `Capability[grantId]` exists | 0x1002, field 1 |
//! | 2 | p is its grantor, or the header's authRef is `grantId` | 0x1004, field 1 |
//! | 3 | Its version equals `expectedVersion` | 0x1001, field 2 |
//! | 4 | Its status is OFFERED or ACTIVE | 0x2304, field 1 |
//!
//! P40's check 5, a cutoff only for a grant that lists DISCUSS, is step
//! 6's under rule version 1, whose grants list no DISCUSS: a non-zero
//! `p2pSeqCutoff` is 0x010D, field 3 (CHAIN-SPEC 5.5), so the handler
//! never sees one.
//!
//! Under a rule set with devices (P61 "Messaging devices and records",
//! rule version 18, proposed; `Rules::devices`), a revocation that revokes
//! the grant's key (its SessionKey ACTIVE under this grant) also deletes
//! the key's MlsDevice record when present (`devices::end_with_key`),
//! priced one read more, 46,400 to 50,100 RU (the draft rules lines
//! 26310-26321). A merge's revocation (1.32's
//! MERGE_WORK step 3) does the same (`bindings::merge`).

use chain_state::keys;
use chain_state::queue;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes;
use chain_tx::hash::{word_address, B32};
use chain_tx::ids::{self, kind};
use chain_tx::ops::{code, CapabilityGrant, CapabilityRevoke, ACCEPT_NONE, GRANTEE_KEY};

use super::Cx;
use crate::error::{ExecError, Fail};
use crate::items;
use crate::numbers;
use crate::typed::{self, AddressBinding, Capability, GrantBudget, Principal, SessionKey};

fn proxies_unsupported(op: u16) -> Fail {
    Fail::Stop(ExecError::Unsupported { what: "a grant to a principal (a proxy)", code: op })
}

/// CAPABILITY_GRANT: the grant's own checks and writes (`enroll`), then,
/// from rule version 18 at a champion's key-type-2 grant, the term key's
/// (`champions::term_key`). A term refusal drops `enroll`'s writes with
/// the handler's overlay.
pub fn grant(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &CapabilityGrant) -> Result<(), Fail> {
    let grant_id = ids::object_id(cx.tx_id, 0, kind::CAPABILITY);
    if o.ops.contains(&chain_tx::champion_lifecycle::ACT) {
        super::champion_lifecycle::grant_check(s, &cx.header.principal, o, &cx.params.rules)?;
    }
    enroll_checked(s, &cx.header.principal, o, cx.block, cx.params, &grant_id)?;
    super::champions::term_key(s, cx, o, &grant_id)?;
    Ok(())
}

/// A grant's start: its `notBefore`, or the block's time `tau` when that
/// is 0. The stored Capability keeps it, and the term key's grant counts
/// its term from it, so the two never differ; an AUTH item's limited key
/// starts the same way (8.1, check 3).
pub(crate) fn grant_start(o: &CapabilityGrant, tau: u64) -> u64 {
    if o.not_before == 0 {
        tau
    } else {
        o.not_before
    }
}

/// CAPABILITY_GRANT's checks and writes for principal `p`, its grant id
/// given: the transaction's object id, or the one authorization's
/// `H("6529.AuthGrant.v1", digest)` for its limited key (8.1).
pub(crate) fn enroll(
    s: &mut dyn StateWrite,
    p: &B32,
    o: &CapabilityGrant,
    block: &crate::params::Block,
    params: &crate::params::Params,
    grant_id: &B32,
) -> Result<(), Fail> {
    if o.ops.contains(&chain_tx::champion_lifecycle::ACT) {
        return Err(Fail::field(codes::OP_NOT_GRANTED, 5));
    }
    enroll_checked(s, p, o, block, params, grant_id)
}

fn enroll_checked(
    s: &mut dyn StateWrite,
    p: &B32,
    o: &CapabilityGrant,
    block: &crate::params::Block,
    params: &crate::params::Params,
    grant_id: &B32,
) -> Result<(), Fail> {
    if o.grantee_kind != GRANTEE_KEY {
        return Err(proxies_unsupported(code::CAPABILITY_GRANT));
    }
    let p = *p;
    let grant_id = *grant_id;
    let (tau, height) = (block.time_ms, block.height);
    if o.expires_at <= tau {
        return Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 10));
    }
    let skk = keys::session_key(&p, &o.grantee);
    let old_key = typed::get::<SessionKey, _>(&*s, &skk)?;
    if old_key.status == SessionKey::ACTIVE {
        return Err(Fail::field(codes::KEY_ALREADY_ENROLLED, 2));
    }
    // Ruling (spec lane, 2026-11-08): a keyType-1 session key whose address
    // is bound to p is refused with 0x2101, right after check 4, naming
    // field 2, the grantee (the handlers log's step 7). A read that cannot
    // be answered stops the block, as every state read does.
    if o.grantee_key_type == 1 {
        let bound_here = match word_address(&o.grantee) {
            Some(a) => typed::get::<AddressBinding, _>(&*s, &keys::address_binding(&a))?.principal_id == p,
            None => false,
        };
        if bound_here {
            return Err(Fail::field(codes::ADDRESS_BOUND, 2));
        }
    }
    let pk = keys::principal(&p);
    let mut principal = typed::get::<Principal, _>(&*s, &pk)?;
    if principal.session_keys >= params.max_session_keys {
        return Err(Fail::field(codes::SESSION_KEY_LIMIT, 0));
    }
    if principal.grants >= params.max_grants {
        return Err(Fail::field(codes::GRANT_LIMIT, 0));
    }

    let g = Capability {
        version: 1,
        grantor: p,
        grantee_kind: o.grantee_kind,
        grantee: o.grantee,
        ops: o.ops.clone(),
        flags: o.flags,
        scopes: o.scopes.clone(),
        budgets: o
            .budgets
            .iter()
            .map(|b| GrantBudget { kind: b.kind, asset_id: b.asset_id, limit: b.limit, spent: 0 })
            .collect(),
        not_before: grant_start(o, tau),
        expires_at: o.expires_at,
        accept_mode: o.accept_mode,
        status: if o.accept_mode == ACCEPT_NONE { Capability::ACTIVE } else { Capability::OFFERED },
        predecessor: [0; 32],
        created_height: height,
    };
    typed::put(s, &keys::capability(&grant_id), &g)?;
    // Ruling (spec lane, 2026-11-08): a key enrolled again over its REVOKED
    // record keeps `lanesUsed`. Its Nonce records outlive that record, since
    // the pending NAMESPACE_CLEANUP does nothing once the key is ACTIVE
    // again; the bits keep naming them so a later cleanup folds them.
    let key = SessionKey {
        key_type: o.grantee_key_type,
        public_key: o.grantee_public_key.clone(),
        grant_id,
        status: SessionKey::ACTIVE,
        added_height: height,
        revoked_height: 0,
        lanes_used: old_key.lanes_used,
    };
    typed::put(s, &skk, &key)?;
    principal.session_keys += 1;
    principal.grants += 1;
    typed::put(s, &pk, &principal)?;
    numbers::assign(s, numbers::kind::SESSION_KEY, &p, &o.grantee, height)?;
    numbers::assign(s, numbers::kind::GRANT, &p, &grant_id, height)?;
    queue::add(s, queue::EXPIRY, tau, items::grant_end(&grant_id, o.expires_at))?;
    Ok(())
}

pub fn revoke(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &CapabilityRevoke) -> Result<(), Fail> {
    let gk = keys::capability(&o.grant_id);
    if !records::exists(&*s, &gk)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let mut g = typed::get::<Capability, _>(&*s, &gk)?;
    if g.grantee_kind != GRANTEE_KEY {
        return Err(proxies_unsupported(code::CAPABILITY_REVOKE));
    }
    if g.grantor != cx.header.principal && cx.header.auth_ref != o.grant_id {
        return Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    }
    if g.version != o.expected_version {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    if g.status != Capability::OFFERED && g.status != Capability::ACTIVE {
        return Err(Fail::field(codes::GRANT_NOT_LIVE, 1));
    }

    g.version = g.version.checked_add(1).ok_or(Fail::field(codes::ARITHMETIC, 2))?;
    // Messaging devices: whether the revocation revokes the key, read
    // before it does.
    let (grantor, grantee) = (g.grantor, g.grantee);
    let ends_key = cx.params.rules.devices() && {
        let key = typed::get::<SessionKey, _>(&*s, &keys::session_key(&grantor, &grantee))?;
        key.status == SessionKey::ACTIVE && key.grant_id == o.grant_id
    };
    revoke_grant(s, &o.grant_id, g, cx.block.height, cx.block.time_ms)?;
    if ends_key {
        super::devices::end_with_key(s, &grantor, &grantee)?;
    }
    Ok(())
}

/// A grant's revocation, as CAPABILITY_REVOKE makes it and a merge's step 3
/// (CHAIN-SPEC 5.7): `g`, its version already raised, becomes REVOKED; its
/// grantor's `grants` falls; its key, while ACTIVE under it, becomes
/// REVOKED at `height` and the grantor's `sessionKeys` falls; and a
/// NAMESPACE_CLEANUP item is queued due at `now`.
pub(crate) fn revoke_grant(
    s: &mut dyn StateWrite,
    grant_id: &B32,
    mut g: Capability,
    height: u64,
    now: u64,
) -> Result<(), ExecError> {
    g.status = Capability::REVOKED;
    typed::put(s, &keys::capability(grant_id), &g)?;
    let pk = keys::principal(&g.grantor);
    let mut principal = typed::get::<Principal, _>(&*s, &pk)?;
    principal.grants = principal.grants.checked_sub(1).ok_or(ExecError::Invariant("a grantor's grants below zero"))?;
    let skk = keys::session_key(&g.grantor, &g.grantee);
    let mut key = typed::get::<SessionKey, _>(&*s, &skk)?;
    if key.status == SessionKey::ACTIVE && key.grant_id == *grant_id {
        key.status = SessionKey::REVOKED;
        key.revoked_height = height;
        typed::put(s, &skk, &key)?;
        principal.session_keys = principal
            .session_keys
            .checked_sub(1)
            .ok_or(ExecError::Invariant("a principal's session keys below zero"))?;
    }
    typed::put(s, &pk, &principal)?;
    queue::add(s, queue::EXPIRY, now, items::namespace_cleanup(grant_id, &g.grantor, &g.grantee, now))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::params::Params;
    use chain_state::{Overlay, State, StateView};
    use chain_tx::ops::{budget, BudgetLimit, CapabilityGrant};
    use chain_tx::Rules;

    const NEW_KEY: B32 = [0x5b; 32];

    fn op() -> CapabilityGrant {
        CapabilityGrant {
            grantee_kind: GRANTEE_KEY,
            grantee: NEW_KEY,
            grantee_key_type: 2,
            grantee_public_key: vec![8; 32],
            ops: vec![code::PROFILE_REPLACE],
            flags: 0,
            scopes: vec![],
            budgets: vec![BudgetLimit { kind: budget::FEE, asset_id: [3; 32], limit: 100 }],
            not_before: 0,
            expires_at: BLOCK.time_ms + 90 * crate::params::DAY_MS,
            accept_mode: ACCEPT_NONE,
        }
    }

    fn new_grant_id() -> B32 {
        ids::object_id(&TX_ID, 0, kind::CAPABILITY)
    }

    fn principal_of<V: StateView>(v: &V) -> Principal {
        typed::get::<Principal, _>(v, &keys::principal(&P)).unwrap()
    }

    #[test]
    fn a_grant_enrolls_the_key_numbers_it_and_queues_its_end() {
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let mut o = Overlay::new(&s);
        grant(&mut o, &cx(&h, &w, &p), &op()).unwrap();
        let id = new_grant_id();
        let g = typed::get::<Capability, _>(&o, &keys::capability(&id)).unwrap();
        assert_eq!((g.version, g.grantor, g.grantee, g.status), (1, P, NEW_KEY, Capability::ACTIVE));
        assert_eq!(g.not_before, BLOCK.time_ms, "a notBefore of 0 is the block's time");
        assert_eq!(g.budgets, vec![GrantBudget { kind: budget::FEE, asset_id: [3; 32], limit: 100, spent: 0 }]);
        assert_eq!(g.created_height, BLOCK.height);
        let k = typed::get::<SessionKey, _>(&o, &keys::session_key(&P, &NEW_KEY)).unwrap();
        assert_eq!((k.key_type, k.public_key.clone(), k.grant_id, k.status), (2, vec![8; 32], id, SessionKey::ACTIVE));
        let pr = principal_of(&o);
        assert_eq!((pr.session_keys, pr.grants), (2, 2));
        assert_eq!(numbers::number_of(&o, numbers::kind::SESSION_KEY, &P, &NEW_KEY), Ok(Some(1)));
        assert_eq!(numbers::number_of(&o, numbers::kind::GRANT, &P, &id), Ok(Some(1)));
        let end = op().expires_at;
        let it = queue::item(&o, queue::EXPIRY, end / queue::BUCKET_MS, 0).unwrap();
        assert_eq!(it, items::grant_end(&id, end));
        // A body notBefore is kept.
        let mut o = Overlay::new(&s);
        grant(&mut o, &cx(&h, &w, &p), &CapabilityGrant { not_before: BLOCK.time_ms + 5, ..op() }).unwrap();
        let g = typed::get::<Capability, _>(&o, &keys::capability(&id)).unwrap();
        assert_eq!(g.not_before, BLOCK.time_ms + 5);
    }

    #[test]
    fn grant_checks_in_order() {
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let c = cx(&h, &w, &p);
        let s = state();
        // 1: an end at or before tau.
        let mut o = Overlay::new(&s);
        let ended = CapabilityGrant { expires_at: BLOCK.time_ms, ..op() };
        assert_eq!(grant(&mut o, &c, &ended), Err(Fail::field(codes::EXPIRED_AT_EXECUTION, 10)));
        // 4: the key is already ACTIVE.
        let again = CapabilityGrant { grantee: KEY, ..op() };
        assert_eq!(grant(&mut o, &c, &again), Err(Fail::field(codes::KEY_ALREADY_ENROLLED, 2)));
        // 5 and 6: the limits, keys first.
        let mut full = state();
        let pk = keys::principal(&P);
        typed::put(&mut full, &pk, &Principal { session_keys: 64, grants: 256, ..principal() }).unwrap();
        let mut o = Overlay::new(&full);
        assert_eq!(grant(&mut o, &c, &op()), Err(Fail::field(codes::SESSION_KEY_LIMIT, 0)));
        typed::put(&mut full, &pk, &Principal { session_keys: 63, grants: 256, ..principal() }).unwrap();
        let mut o = Overlay::new(&full);
        assert_eq!(grant(&mut o, &c, &op()), Err(Fail::field(codes::GRANT_LIMIT, 0)));
        typed::put(&mut full, &pk, &Principal { session_keys: 63, grants: 255, ..principal() }).unwrap();
        let mut o = Overlay::new(&full);
        assert_eq!(grant(&mut o, &c, &op()), Ok(()));
    }

    #[test]
    fn a_revoked_key_enrolled_again_keeps_its_number_and_lanes() {
        let mut s = state();
        let revoked = SessionKey { status: SessionKey::REVOKED, lanes_used: 0b11, ..session_key() };
        typed::put(&mut s, &keys::session_key(&P, &KEY), &revoked).unwrap();
        numbers::assign(&mut s, numbers::kind::SESSION_KEY, &P, &KEY, 1).unwrap();
        numbers::assign(&mut s, numbers::kind::SESSION_KEY, &P, &NEW_KEY, 2).unwrap();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let mut o = Overlay::new(&s);
        grant(&mut o, &cx(&h, &w, &p), &CapabilityGrant { grantee: KEY, ..op() }).unwrap();
        let k = typed::get::<SessionKey, _>(&o, &keys::session_key(&P, &KEY)).unwrap();
        assert_eq!((k.status, k.grant_id, k.lanes_used), (SessionKey::ACTIVE, new_grant_id(), 0b11));
        assert_eq!(numbers::number_of(&o, numbers::kind::SESSION_KEY, &P, &KEY), Ok(Some(1)));
    }

    #[test]
    fn a_secp256k1_key_at_an_address_bound_to_p_is_refused() {
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let at = |a: [u8; 20]| CapabilityGrant {
            grantee: chain_tx::hash::address_word(&a),
            grantee_key_type: 1,
            grantee_public_key: vec![],
            ..op()
        };
        let mut o = Overlay::new(&s);
        // ADDR is P's own wallet.
        assert_eq!(grant(&mut o, &cx(&h, &w, &p), &at(ADDR)), Err(Fail::field(codes::ADDRESS_BOUND, 2)));
        // An address bound to another principal, or to none, is enrolled.
        let other = AddressBinding { principal_id: [0xb1; 32], via: 1, ..Default::default() };
        typed::put(&mut o, &keys::address_binding(&[0xb1; 20]), &other).unwrap();
        assert_eq!(grant(&mut o, &cx(&h, &w, &p), &at([0xb1; 20])), Ok(()));
        let mut o = Overlay::new(&s);
        assert_eq!(grant(&mut o, &cx(&h, &w, &p), &at([0xc1; 20])), Ok(()));
    }

    #[test]
    fn a_witness_without_the_grantees_binding_stops_the_block() {
        // The binding read decides 0x2101; a witness that leaves it out
        // must stop the block, never let the grant through.
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let op = CapabilityGrant {
            grantee: chain_tx::hash::address_word(&ADDR),
            grantee_key_type: 1,
            grantee_public_key: vec![],
            ..op()
        };
        let mut o = Overlay::new(&s);
        assert_eq!(grant(&mut o, &cx(&h, &w, &p), &op), Err(Fail::field(codes::ADDRESS_BOUND, 2)));
        // Every key a grant past that check reads, as if the address were
        // bound to no one, but not the binding itself.
        let mut free = s.copy_full();
        records::remove(&mut free, &keys::address_binding(&ADDR)).unwrap();
        let rec = chain_state::Recorder::new(&free);
        assert_eq!(grant(&mut Overlay::new(&rec), &cx(&h, &w, &p), &op), Ok(()));
        let mut keys = rec.keys();
        assert!(keys.remove(&keys::address_binding(&ADDR)), "the grant reads the binding");
        let wit = s.witness(&keys);
        let mut o = Overlay::new(&wit);
        assert!(matches!(grant(&mut o, &cx(&h, &w, &p), &op), Err(Fail::Stop(_))));
    }

    #[test]
    fn a_proxy_grant_is_not_run() {
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let mut o = Overlay::new(&s);
        let proxy = CapabilityGrant { grantee_kind: chain_tx::ops::GRANTEE_PRINCIPAL, ..op() };
        assert!(matches!(grant(&mut o, &cx(&h, &w, &p), &proxy), Err(Fail::Stop(ExecError::Unsupported { .. }))));
    }

    fn revoke_op(version: u32) -> CapabilityRevoke {
        CapabilityRevoke { grant_id: GRANT, expected_version: version, p2p_seq_cutoff: 0 }
    }

    #[test]
    fn a_revocation_ends_the_key_and_queues_its_cleanup() {
        let s = state();
        for by_key in [false, true] {
            let (h, signer) =
                if by_key { (session_header(), session(live_grant())) } else { (wallet_header(), wallet()) };
            let p = Params::with_later_ops();
            let mut o = Overlay::new(&s);
            revoke(&mut o, &cx(&h, &signer, &p), &revoke_op(1)).unwrap();
            let g = typed::get::<Capability, _>(&o, &keys::capability(&GRANT)).unwrap();
            assert_eq!((g.status, g.version), (Capability::REVOKED, 2));
            let k = typed::get::<SessionKey, _>(&o, &keys::session_key(&P, &KEY)).unwrap();
            assert_eq!((k.status, k.revoked_height), (SessionKey::REVOKED, BLOCK.height));
            let pr = principal_of(&o);
            assert_eq!((pr.session_keys, pr.grants), (0, 0));
            let tau = BLOCK.time_ms;
            let it = queue::item(&o, queue::EXPIRY, tau / queue::BUCKET_MS, 0).unwrap();
            assert_eq!(it, items::namespace_cleanup(&GRANT, &P, &KEY, tau));
            assert_eq!(it.data.len(), 64);
        }
    }

    #[test]
    fn revoke_checks_in_order() {
        let p = Params::with_later_ops();
        let (h, w) = (wallet_header(), wallet());
        let c = cx(&h, &w, &p);
        let s = state();
        let mut o = Overlay::new(&s);
        // 1: no such grant.
        let none = CapabilityRevoke { grant_id: [9; 32], ..revoke_op(1) };
        assert_eq!(revoke(&mut o, &c, &none), Err(Fail::field(codes::NOT_FOUND, 1)));
        // 2: another principal's grant, signed by its wallet.
        let mut other = State::new();
        typed::put(&mut other, &keys::capability(&GRANT), &Capability { grantor: [0xb1; 32], ..live_grant() }).unwrap();
        let mut o2 = Overlay::new(&other);
        assert_eq!(revoke(&mut o2, &c, &revoke_op(1)), Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1)));
        // 3: a stale version.
        assert_eq!(revoke(&mut o, &c, &revoke_op(2)), Err(Fail::field(codes::STALE_VERSION, 2)));
        // 4: twice.
        revoke(&mut o, &c, &revoke_op(1)).unwrap();
        assert_eq!(revoke(&mut o, &c, &revoke_op(2)), Err(Fail::field(codes::GRANT_NOT_LIVE, 1)));
    }

    #[test]
    fn a_grant_whose_key_moved_on_revokes_only_itself() {
        // The key was enrolled again under a newer grant: revoking the old
        // one leaves the key and its count.
        let mut s = state();
        typed::put(&mut s, &keys::session_key(&P, &KEY), &SessionKey { grant_id: [0x6b; 32], ..session_key() })
            .unwrap();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let mut o = Overlay::new(&s);
        revoke(&mut o, &cx(&h, &w, &p), &revoke_op(1)).unwrap();
        let k = typed::get::<SessionKey, _>(&o, &keys::session_key(&P, &KEY)).unwrap();
        assert_eq!(k.status, SessionKey::ACTIVE);
        let pr = principal_of(&o);
        assert_eq!((pr.session_keys, pr.grants), (1, 0));
    }

    /// Messaging devices (the draft rules in
    /// draft A): under a rule set with devices a revocation that revokes
    /// the key deletes its MlsDevice, the key's own revocation too; one
    /// whose key moved on to a newer grant leaves the device, as does any
    /// revocation without devices.
    #[test]
    fn a_revocation_of_the_key_ends_its_device_under_devices() {
        let device = keys::mls_device(&P, &KEY);
        let with_device = || {
            let mut s = state();
            let d = typed::MlsDevice { version: 1, suites: vec![1], status: 1, ..typed::MlsDevice::default() };
            typed::put(&mut s, &device, &d).unwrap();
            s
        };
        let s = with_device();
        let devices = Params::new(chain_tx::mls_devices::opened(Rules::with_later_ops([0; 32])));
        let without = Params::with_later_ops();
        assert!(devices.rules.devices() && !without.rules.devices());
        let run = |s: &State, p: &Params, by_key: bool| {
            let (h, signer) =
                if by_key { (session_header(), session(live_grant())) } else { (wallet_header(), wallet()) };
            let mut o = Overlay::new(s);
            revoke(&mut o, &cx(&h, &signer, p), &revoke_op(1)).unwrap();
            records::exists(&o, &device).unwrap()
        };
        assert!(!run(&s, &devices, false), "the wallet's revocation");
        assert!(!run(&s, &devices, true), "the key's own");
        assert!(run(&s, &without, false), "without devices");
        let mut moved = with_device();
        typed::put(&mut moved, &keys::session_key(&P, &KEY), &SessionKey { grant_id: [0x6b; 32], ..session_key() })
            .unwrap();
        assert!(run(&moved, &devices, false), "the key moved on");
    }

    #[test]
    fn a_version_past_its_top_fails() {
        let mut s = state();
        typed::put(&mut s, &keys::capability(&GRANT), &Capability { version: u32::MAX, ..live_grant() }).unwrap();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let mut o = Overlay::new(&s);
        let r = revoke(&mut o, &cx(&h, &w, &p), &revoke_op(u32::MAX));
        assert_eq!(r, Err(Fail::field(codes::ARITHMETIC, 2)));
    }

    #[test]
    fn a_count_below_zero_stops_the_block() {
        let mut s = state();
        typed::put(&mut s, &keys::principal(&P), &Principal { grants: 0, ..principal() }).unwrap();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let mut o = Overlay::new(&s);
        assert!(matches!(revoke(&mut o, &cx(&h, &w, &p), &revoke_op(1)), Err(Fail::Stop(ExecError::Invariant(_)))));
    }
}
