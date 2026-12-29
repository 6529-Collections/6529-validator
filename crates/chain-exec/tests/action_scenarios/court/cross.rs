use super::*;
pub(crate) use vaults::numbered_vault;

/// A second route starts with funded signers alone. Every record comes
/// from a normal request on the test clock, including both class records.
fn work_draft(x: &mut Run, vault: bool) -> B32 {
    draft_in(x, vault, ZERO32)
}
fn draft_in(x: &mut Run, vault: bool, collection_id: B32) -> B32 {
    trial(x, vault, collection_id, ZERO32)
}
fn create(x: &mut Run, collection_id: B32, set: B32) -> B32 {
    use chain_tx::beyond::authority::PartyIn;
    let share = no::Share { recipient_kind: no::recipient::ADDRESS, recipient: addr(1), bps: 10000 };
    let mut f = no::WorkCreate {
        creators: vec![person(1)],
        content_root: [0x35; 32],
        manifest_hash: MANIFEST,
        storage_grade: 3,
        mutability: no::mutability::FROZEN,
        has_controller: 1,
        collection_id,
        conservation_tier: if collection_id == ZERO32 { no::tier::CONSERVATION_WAIVED } else { no::tier::UNDECLARED },
        rights: no::Rights { basis: 1, ..Default::default() },
        delay_days: 7,
        primary_split: vec![share.clone()],
        resale_split: vec![share],
        no_export: 1,
        ..Default::default()
    }
    .to_fields();
    f[11] =
        L([1, 2, 9, 10, 11].into_iter().map(|k| S(vec![N(k), N(if k == 11 { 7 } else { 2 }), N(0), N(0)])).collect());
    let court = PartyIn { kind: 1, reference: person(2), ..Default::default() };
    let mut parties = vec![S(court.to_fields())];
    if set != ZERO32 {
        let L(powers) = &mut f[11] else { unreachable!() };
        powers[0] = S(vec![N(1), N(5), N(0), N(2)]);
        parties.push(S(PartyIn { kind: 2, reference: set, ..Default::default() }.to_fields()));
    }
    f.extend([N(8), N(0x3fff), L(parties)]);
    let tx = x.request(1, person(1), (0x1407, 2), S(f), 0);
    ids::object_id(&tx, 0, ids::kind::WORK)
}
pub(super) fn trial(x: &mut Run, vault: bool, collection_id: B32, set: B32) -> B32 {
    let w = create(x, collection_id, set);
    if vault {
        x.request(1, person(1), (0x1411, 2), nft_builders::pooled(w, true), 0);
        x.request(1, person(1), (0x1411, 2), nft_builders::terms(w, true, false), 0);
        return w;
    }
    for numbering in [no::numbering::NONE, no::numbering::AT_MINT] {
        if set != ZERO32 && numbering == no::numbering::AT_MINT {
            let S(mut class) = nft_builders::terms(w, false, false) else { unreachable!() };
            class[10] = N(no::binding::IDENTITY.into());
            x.request(1, person(1), (0x1411, 2), S(class), 0);
            continue;
        }
        let cl = no::ClassAdd {
            work_id: w,
            role: no::role::EDITION,
            variation: no::variation::IDENTICAL,
            numbering,
            supply_rule: no::supply::FIXED,
            cap: 50,
            binding: no::binding::FREE,
            gift_rule: no::gift::FREE,
            ..Default::default()
        };
        x.request(1, person(1), (0x1411, 1), S(cl.to_fields()), 0);
    }
    w
}

pub(super) fn at_work(w: B32, body: Value) -> Value {
    let S(mut v) = body else { unreachable!() };
    v[0] = b(w);
    S(v)
}

pub(crate) fn gated_market(x: &mut Run, gate: bool, children: u128) -> B32 {
    use crate::classes::gated;
    let g = gated::list(x);
    let w = create(x, ZERO32, ZERO32);
    let S(mut child) = nft_builders::terms(w, true, false) else { unreachable!() };
    child[4] = N(32);
    x.request(1, person(1), (0x1411, 2), S(child), 0);
    let mut parent = gated::declaration(w, g);
    if !gate {
        parent[10] = N(no::binding::FREE.into());
        parent[20] = N(0);
        parent[21] = z();
    }
    x.request(1, person(1), (0x1411, 3), S(parent), 0);
    x.pay(1, 0x1840, at_work(w, declare(0, 0)));
    let hash = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    x.request(1, person(1), (0x1410, 2), accept(w, hash), 0);
    let tx = x.request(1, person(1), (0x1408, 2), at_work(w, issue(2, 1)), 0);
    if gate {
        x.request(3, ZERO32, (0x1413, 1), S(vec![b(ids::receipt_id(&tx, 1)), N(0)]), 0);
    }
    let mut left = children;
    while left > 0 {
        let q = left.min(8);
        x.request(1, person(1), (0x1408, 2), at_work(w, issue(1, q)), 0);
        left -= q;
    }
    for child in 1..=children {
        x.pay(3, 0x1447, S(vec![b(w), N(2), N(1), N(2), b(w), N(1), N(child), N(1)]));
    }
    w
}

#[test]
fn gated_recovery_tests_the_intended_receiver_at_take() {
    use crate::classes::gated::{change_wallet, DENIED};
    let mut x = Run::new();
    x.funded_day();
    let w = gated_market(&mut x, true, 0);

    x.pay(2, 0x1844, at_work(w, recover(numbered(1), 4)));
    x.now += 100;
    let item = keys::unit(&w, 2, 1);
    let before = typed::get::<Unit, _>(&x.s, &item).unwrap();
    assert_eq!(before.holder, addr(3));
    x.attempt(4, 0x1845, at_work(w, take(1, 1, vec![])), DENIED);
    assert_eq!(typed::get::<Unit, _>(&x.s, &item).unwrap(), before);
    change_wallet(&mut x, true);
    x.pay(4, 0x1845, at_work(w, take(1, 1, vec![])));
    let moved = typed::get::<Unit, _>(&x.s, &item).unwrap();
    assert_eq!((moved.holder, moved.flags & 96), (addr(4), 0));
}
#[test]
fn declare_from_signed_work_through_recovery() {
    let mut x = Run::new();
    let w = work_draft(&mut x, false);
    let cl = typed::get::<NftClass, _>(&x.s, &keys::nft_class(&w, 2)).unwrap();
    assert_eq!(cl.storage, 1);
    let before = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    x.pay(1, 0x1840, at_work(w, declare(0, 0)));
    let after = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    assert_ne!(before, after);
    x.request(1, person(1), (0x1410, 2), accept(w, before), chain_tx::codes::STALE_VERSION);
    x.request(1, person(1), (0x1410, 2), accept(w, after), 0);
    x.request(1, person(1), (0x1408, 2), at_work(w, issue(1, 8)), 0);
    x.request(1, person(1), (0x1408, 2), at_work(w, issue(2, 1)), 0);
    x.pay(2, 0x1844, at_work(w, recover(numbered(1), 4)));
    x.now += 100;
    x.pay(4, 0x1845, at_work(w, take(1, 1, vec![])));
    assert_eq!(typed::get::<Unit, _>(&x.s, &keys::unit(&w, 2, 1)).unwrap().holder, addr(4));
    assert_eq!(x.holding(w, 3).quantity, 8);
}

#[test]
fn declaration_does_not_promise_an_open_account() {
    let mut x = draft();
    open(&mut x, COIN, 0);
    let original = unit(&x, 1);
    x.attempt(1, 0x1849, revoke(vec![numbered(1)], vec![]), 0x3881);
    assert_eq!(unit(&x, 1).holder, original.holder);
    assert_eq!(unit(&x, 1).history_root, original.history_root);
    assert_eq!(x.cash(3), BAL);
}

#[test]
fn independent_wallet_cancels_only_its_own_pending_term() {
    use chain_exec::membership;
    let mut x = draft();
    for (key, owner) in [(11, 2), (12, 1)] {
        membership::bind(
            &mut x.s,
            &person(owner),
            &wallet(key).address(),
            membership::VIA_JOINED,
            2,
            x.height,
            x.p.ptdh(),
        )
        .unwrap();
    }
    open(&mut x, 0, 0);
    let actor = |x: &mut Run, key, owner, index, want| {
        let cancel = S(vec![N(1), b(W), N(8), N(index), N(255), empty(), z()]);
        x.request(key, person(owner), (0x1415, 3), cancel, want);
    };
    let limit = || S(vec![b(W), N(1), N(0), N(2), N(500), empty()]);
    x.pay(2, 0x1841, limit());
    x.pay(1, 0x1841, S(vec![b(W), N(2), N(1), N(15), N(1000), empty()]));
    actor(&mut x, 1, 1, 0, 0x1004);
    actor(&mut x, 2, 2, 0, 0x3420);
    actor(&mut x, 11, 2, 0, 0);
    actor(&mut x, 11, 2, 0, 0x341f);
    let r = rr::Reach::get(&x.s, &W).unwrap().unwrap();
    assert_eq!((r.court_next, r.scopes[1].next), (0, 1));
    assert!(rr::Narrowing::load(&x.s, &rr::term_key(&W, 1, 0)).unwrap().is_none());
    actor(&mut x, 12, 1, 2, 0);
    assert!(rr::Narrowing::load(&x.s, &rr::term_key(&W, 2, 1)).unwrap().is_none());
    x.pay(2, 0x1841, limit());
    x.now += DAY;
    actor(&mut x, 11, 2, 0, 0x341f);
    x.attempt(2, 0x1842, stop(501, vec![numbered(1)]), 0x3846);
}

#[test]
fn day_marks_refuse_late_and_mismatched_burns() {
    let mut x = draft();
    open(&mut x, 0, 500);
    let day = T / DAY;
    let d = N(day.into());
    let mark = |x: &Run, c| rr::DayMark::load(&x.s, &rr::mark_key(&W, c, day as u32)).unwrap().unwrap();
    assert_eq!((mark(&x, 1).after, mark(&x, 2).after), (10, 3));
    x.attempt(1, 0x1849, revoke(vec![numbered(1)], vec![]), 0x384c);
    x.attempt(1, 0x1849, revoke(vec![pooled(1), numbered(1)], vec![d.clone(), N(u128::from(day - 1))]), 0x384c);
    assert_eq!(mark(&x, 1).revoked, 0);
    x.now = (day + 1) * DAY + 499;
    x.pay(1, 0x1849, revoke(vec![pooled(1), numbered(1)], vec![d.clone(), d.clone()]));
    x.now += 1;
    x.attempt(1, 0x1849, revoke(vec![numbered(2)], vec![d]), 0x384c);
    assert_eq!((mark(&x, 1).revoked, mark(&x, 2).revoked), (1, 1));
}

pub(super) fn accept(w: B32, hash: B32) -> Value {
    S(vec![b(w), b(MANIFEST), N(2), N(no::floor::ALWAYS_RECORDED.into()), N(1), b(hash)])
}

fn vault_work(x: &mut Run) -> B32 {
    let w = work_draft(x, true);
    x.pay(1, 0x1840, at_work(w, declare(0, 0)));
    let hash = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    x.request(1, person(1), (0x1410, 2), accept(w, hash), 0);
    x.request(1, person(1), (0x1408, 2), at_work(w, issue(1, 8)), 0);
    x.request(1, person(1), (0x1408, 2), at_work(w, issue(2, 3)), 0);
    w
}
fn serial(x: &Run, w: &B32, n: u64) -> Unit {
    typed::get::<Unit, _>(&x.s, &keys::unit(w, 2, n)).unwrap()
}
pub(crate) fn place(w: B32, parent: u128, child: u128) -> Value {
    S(vec![b(w), N(2), N(parent), N(2), b(w), N(2), N(child), N(1)])
}

pub(crate) fn loaded_market(x: &mut Run) -> B32 {
    let w = vault_work(x);
    x.pay(3, 0x1447, place(w, 1, 2));
    w
}

pub(crate) fn stop_at(w: B32, serial: u128, ms: u128) -> Value {
    at_work(w, stop(ms, vec![numbered(serial)]))
}

#[test]
fn vault_stop_covers_ancestors_and_expires_before_clear() {
    let mut x = Run::new();
    let w = super::loaded_market(&mut x);
    x.attempt(3, 0x1447, S(vec![b(w), N(2), N(1), N(3), b(w), N(1), N(0), N(2)]), 0x3843);
    let top = serial(&x, &w, 1).vault_hash;
    assert_ne!(top, ZERO32);
    x.pay(2, 0x1842, super::stop_at(w, 2, 500));
    assert!(rules::may_leave(&x.s, &w, 2, 1, &addr(3), 1, x.now, Leave::Send).is_err());
    x.attempt(3, 0x1448, place(w, 1, 2), 0x3842);
    x.attempt(3, 0x1447, place(w, 3, 1), 0x3842);
    x.now += 500;
    x.pay(3, 0x1447, place(w, 3, 1));
    x.pay(2, 0x1842, at_work(w, stop(500, vec![numbered(3)])));
    x.attempt(3, 0x1448, place(w, 1, 2), 0x3842);
    x.attempt(3, 0x1448, place(w, 3, 1), 0x3842);
    x.now += 500;
    x.pay(3, 0x1448, place(w, 3, 1));
    assert_eq!(serial(&x, &w, 1).vault_hash, top);
    x.pay(3, 0x1448, place(w, 1, 2));
    assert_eq!(serial(&x, &w, 2).holder, addr(3));
}

fn unrelated_work(x: &mut Run) -> B32 {
    use chain_tx::ops::Op;
    let mut op = nft_builders::work(addr(1));
    let Op::WorkCreate(w) = &mut op else { unreachable!() };
    w.no_export = 1;
    w.mutability = no::mutability::FROZEN;
    let tx = x.request(1, person(1), (op.code(), 1), op.to_value(), 0);
    let id = ids::object_id(&tx, 0, ids::kind::WORK);
    x.request(1, person(1), (0x1411, 2), nft_builders::terms(id, true, false), 0);
    x.pay(1, 0x1410, S(vec![b(id), b(nft_builders::MANIFEST), N(1), N(no::floor::ALWAYS_RECORDED.into()), N(1)]));
    let issue = nft_builders::mint(id, 1, addr(3), 1);
    x.request(1, person(1), (issue.code(), 1), issue.to_value(), 0);
    id
}

#[test]
fn withdraw_unaffected_child_from_a_stopped_tree() {
    let mut x = Run::new();
    let w = vault_work(&mut x);
    let other = unrelated_work(&mut x);
    let put = || S(vec![b(w), N(2), N(2), N(2), b(other), N(1), N(1), N(1)]);
    let forbidden = S(vec![b(other), N(1), N(1), N(2), b(w), N(2), N(1), N(1)]);
    x.attempt(3, 0x1447, forbidden, 0x3843);
    x.pay(3, 0x1447, put());
    x.pay(3, 0x1447, place(w, 1, 2));
    let before = serial(&x, &w, 1).vault_hash;
    x.pay(2, 0x1842, at_work(w, stop(900, vec![numbered(1)])));
    x.attempt(4, 0x1448, put(), 0x341a);
    x.pay(3, 0x1448, put());
    let after = serial(&x, &w, 1).vault_hash;
    assert_ne!(before, after);
    assert_ne!(after, ZERO32);
    assert_eq!(serial(&x, &w, 2).vault_hash, ZERO32);
    assert_eq!(x.unit(other, 1).holder, addr(3));
    x.attempt(3, 0x1448, place(w, 1, 2), 0x3842);
    x.now += 900;
    x.pay(3, 0x1448, place(w, 1, 2));
    assert_eq!(serial(&x, &w, 1).vault_hash, ZERO32);
}

#[test]
fn recovery_takes_only_listed_children_and_returns_their_contents() {
    let mut x = Run::new();
    let w = vault_work(&mut x);
    x.pay(3, 0x1447, place(w, 2, 3));
    x.pay(3, 0x1447, place(w, 1, 2));
    let mut request = recover(numbered(1), 4);
    let S(v) = &mut request else { unreachable!() };
    let keep = L(vec![S(vec![N(2), N(2)])]);
    v[3] = keep.clone();
    x.pay(2, 0x1844, at_work(w, request));
    x.now += 100;
    let claim = |budget| S(vec![b(w), N(2), N(1), z(), N(1), keep.clone(), L(vec![]), L(vec![]), N(budget), N(0)]);
    x.attempt(4, 0x1845, at_work(w, take(1, 1, vec![])), 0x3853);
    x.attempt(4, 0x1845, claim(0), 0x3856);
    assert_eq!(serial(&x, &w, 3).status, 5);
    x.pay(4, 0x1845, claim(1));
    assert_eq!(serial(&x, &w, 1).holder, addr(4));
    assert_eq!(serial(&x, &w, 2).status, 5);
    assert_eq!(serial(&x, &w, 2).vault_hash, ZERO32);
    assert_eq!(serial(&x, &w, 3).holder, addr(3));
    x.pay(4, 0x1448, place(w, 1, 2));
    assert_eq!(serial(&x, &w, 2).holder, addr(4));
}

#[test]
fn take_a_child_against_the_correct_parent_and_rehash_its_grandparent() {
    let mut x = Run::new();
    let w = vault_work(&mut x);
    x.pay(3, 0x1447, place(w, 2, 3));
    x.pay(3, 0x1447, place(w, 1, 2));
    let top = serial(&x, &w, 1).vault_hash;
    let parent = serial(&x, &w, 3).lock_ref;
    assert_ne!(parent, ZERO32);
    x.pay(2, 0x1844, at_work(w, recover(numbered(3), 4)));
    x.now += 100;
    let act = |id| {
        let S(mut body) = take(3, 1, vec![]) else { unreachable!() };
        body[7] = L(vec![S(vec![N(4), b(id)])]);
        at_work(w, S(body))
    };
    x.attempt(4, 0x1845, act(REASON), 0x1002);
    assert_eq!(serial(&x, &w, 1).vault_hash, top);
    x.pay(4, 0x1845, act(parent));
    assert_ne!(serial(&x, &w, 1).vault_hash, top);
    assert_eq!(serial(&x, &w, 2).vault_hash, ZERO32);
    assert_eq!(serial(&x, &w, 3).holder, addr(4));
    x.pay(3, 0x1448, place(w, 1, 2));
    assert_eq!(serial(&x, &w, 2).holder, addr(3));
}

#[test]
fn strip_a_wallet_grant_on_a_collection_that_opted_in() {
    let mut x = Run::new();
    let c =
        no::CollectionCreate { conservation_tier: no::tier::CONSERVATION_WAIVED, delay_days: 7, ..Default::default() };
    let mut fields = c.to_fields();
    fields.push(N(1));
    let tx = x.request(1, person(1), (0x1405, 2), S(fields), 0);
    let w = draft_in(&mut x, false, ids::object_id(&tx, 0, ids::kind::COLLECTION));
    x.pay(1, 0x1840, at_work(w, declare(0, 0)));
    let hash = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    x.request(1, person(1), (0x1410, 2), accept(w, hash), 0);
    x.request(1, person(1), (0x1408, 2), at_work(w, issue(1, 8)), 0);
    let grant = S(vec![b(w), N(1), N(0), N(3), N(2), N(0), N(1), b(person(5)), N((T + DAY).into()), N(3), N(0)]);
    x.request(3, person(3), (0x1440, 2), grant, 0);
    assert_eq!(x.holding(w, 3).granted, 3);
    x.pay(2, 0x1844, at_work(w, recover(pooled(6), 4)));
    x.now += 100;
    let act = |who| {
        let S(mut body) = take(0, 6, vec![]) else { unreachable!() };
        body[7] = L(vec![S(vec![N(3), b(person(who))])]);
        at_work(w, S(body))
    };
    x.attempt(4, 0x1845, act(2), 0x1002);
    assert_eq!(x.holding(w, 3).granted, 3);
    x.pay(4, 0x1845, act(5));
    assert_eq!((x.holding(w, 3).quantity, x.holding(w, 3).granted, x.holding(w, 4).quantity), (2, 0, 6));
}

#[test]
fn due_pot_stays_with_the_holder_before_recovery_or_revocation() {
    for recovery in [false, true] {
        let mut x = Run::new();
        let w = create(&mut x, ZERO32, ZERO32);
        crate::classes::dated(&mut x, w, false);
        x.pay(1, 0x1840, at_work(w, declare(0, 0)));
        let hash = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
        let S(mut fields) = accept(w, hash) else { unreachable!() };
        fields[2] = N(1);
        x.request(1, person(1), (0x1410, 2), S(fields), 0);
        x.request(1, person(1), (0x1408, 2), at_work(w, issue(1, 2)), 0);
        crate::classes::schedule(&mut x, w, 1, 6 * COIN);
        x.now = T + 2900;
        if recovery {
            x.pay(2, 0x1844, at_work(w, recover(pooled(1), 4)));
        }
        x.now = T + 3000;
        let before = x.cash(3);
        if recovery {
            x.pay(4, 0x1845, at_work(w, take(0, 1, vec![])));
        } else {
            x.pay(1, 0x1849, at_work(w, revoke(vec![pooled(1)], vec![])));
        }
        let cl = typed::get::<NftClass, _>(&x.s, &keys::nft_class(&w, 1)).unwrap();
        assert_eq!(cl.patron_index, 3 * COIN * 1_000_000_000);
        // Disposing of one unit settles both units of the outgoing holder.
        assert_eq!(x.cash(3), before + 6 * COIN);
        let claim = || S(vec![L(vec![S(vec![b(w), N(1)])])]);
        x.attempt(3, 0x1451, claim(), chain_tx::codes::NO_CHANGE);
        if recovery {
            x.attempt(4, 0x1451, claim(), chain_tx::codes::NO_CHANGE);
        }
    }
}

#[path = "vaults.rs"]
mod vaults;

#[test]
fn all_twelve_actions_share_one_signed_work_and_one_account() {
    court_lifecycle(Run::new(), 1);
}

#[test]
fn first_chain_enforces_court_orders_and_pays_the_entitled_holders() {
    let x = crate::machine::calendar::first_chain_run();
    let slot = u64::from(x.p.slot_ms);
    court_lifecycle(x, slot);
}

fn court_lifecycle(mut x: Run, step: u64) {
    let w = work_draft(&mut x, false);
    let ms = |n: u128| n * u128::from(step);
    let terms = || at_work(w, reach_terms(5 * COIN, 0, ms(1)));
    x.attempt(2, 0x1840, terms(), 0x1004);
    x.pay(1, 0x1840, terms());
    let draft = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    x.request(1, person(1), (0x1410, 2), accept(w, draft), 0);
    x.request(1, person(1), (0x1408, 2), at_work(w, issue(1, 8)), 0);
    x.request(1, person(1), (0x1408, 2), at_work(w, issue(2, 2)), 0);
    fund_with_pauses(&mut x, w, ms(1));

    let narrow = |n| S(vec![b(w), N(1), N(0), N(2), N(ms(n)), empty()]);
    x.attempt(2, 0x1841, narrow(10_001), 0x384d);
    x.pay(2, 0x1841, narrow(1_000));

    // The issuer and court hold the same unit independently.
    x.attempt(2, 0x1842, stop_at(w, 99, ms(2000)), 0x384a);
    x.pay(2, 0x1842, stop_at(w, 1, ms(2000)));
    x.attempt(1, 0x184a, stop_at(w, 1, ms(5001)), 0x384a);
    x.pay(1, 0x184a, stop_at(w, 1, ms(1000)));
    assert_eq!(serial(&x, &w, 1).flags & 96, 96);
    x.attempt(3, 0x184b, at_work(w, clear(0)), 0x384f);
    x.pay(1, 0x184b, at_work(w, clear(1)));
    assert_eq!(serial(&x, &w, 1).flags & 96, 32);

    let pause = |n| S(vec![b(w), b(REASON), N(ms(n)), N(1), L(vec![N(1)]), empty()]);
    x.attempt(2, 0x1846, pause(10_001), 0x3846);
    x.pay(2, 0x1846, pause(7000));
    x.request(1, person(1), (0x1408, 2), at_work(w, issue(1, 1)), 0x3844);
    x.now += 70 * step;
    let release = |i| S(vec![b(w), b(REASON), L(vec![numbered(i)]), N(1), N(1), L(vec![N(1)]), empty()]);
    x.attempt(2, 0x1843, release(2), 0x384a);
    assert!(rules::issue_paused(&x.s, &w, x.now).unwrap());
    x.pay(2, 0x1843, release(1));
    assert!(!rules::issue_paused(&x.s, &w, x.now).unwrap());
    assert_eq!(serial(&x, &w, 1).flags & 96, 0);

    let pay = |coins: u128| S(vec![b(w), b(REASON), N(1), N(1), b(person(4)), N(coins * COIN), empty()]);
    x.attempt(2, 0x1847, pay(101), 0x3886);
    x.pay(2, 0x1847, pay(7));
    let finding = || S(vec![b(w), N(2), N(1), N(1), b(REASON), b([41; 32]), empty()]);
    x.attempt(1, 0x1848, finding(), 0x1004);
    let id = x.pay(2, 0x1848, finding());
    x.attempt(2, 0x1844, at_work(w, recover(numbered(1), 3)), 0x3408);
    x.pay(2, 0x1844, at_work(w, recover(numbered(1), 4)));
    let claim = || at_work(w, take(1, 1, vec![]));
    x.attempt(4, 0x1845, claim(), 0x384b);
    x.now += 100 * step;
    x.pay(4, 0x1845, claim());
    assert_eq!(serial(&x, &w, 1).holder, addr(4));

    // A holder-specific order naming the former holder cannot follow
    // the unit. The new order must name the title after recovery.
    x.attempt(1, 0x1849, at_work(w, revoke(vec![pooled(7), numbered(1)], vec![])), 0x3849);
    let current = || S(vec![N(2), N(1), b(person(4)), N(1)]);
    // Forty-three coins remain. A request for forty-five moves nothing.
    // The next request pays the two actual owners and uses forty.
    let batch = |q| at_work(w, revoke(vec![pooled(q), current()], vec![]));
    x.attempt(1, 0x1849, batch(8), 0x3845);
    assert_eq!((x.holding(w, 3).quantity, serial(&x, &w, 1).holder), (8, addr(4)));
    x.pay(1, 0x1849, batch(7));
    assert_eq!(x.holding(w, 3).quantity, 1);
    assert_eq!(serial(&x, &w, 1).status, Unit::BURNED);
    assert_eq!(serial(&x, &w, 2).holder, addr(3));
    let stored = rr::Finding::load(&x.s, &rr::subject_key(rr::FINDING, &w, 2, 1)).unwrap().unwrap();
    assert_eq!(stored.act, id);
    x.attempt(2, 0x1847, pay(4), 0x3884);
    x.pay(2, 0x1847, pay(3));
    x.attempt(2, 0x1847, pay(1), 0x3884);
    assert_eq!(x.principal_cash(4), BAL + 10 * COIN);
    assert_eq!(x.cash(3), BAL + 35 * COIN);
    assert_eq!(x.cash(4), BAL + 5 * COIN);
}

#[test]
fn retired_work_keeps_release_and_expiry_but_no_take_or_revoke() {
    let mut x = Run::new();
    let w = vault_work(&mut x);
    x.pay(2, 0x1842, stop_at(w, 1, 2000));
    x.pay(1, 0x184a, stop_at(w, 1, 3000));
    x.pay(2, 0x1844, at_work(w, recover(numbered(2), 4)));
    let key = rr::subject_key(rr::UNIT_STOP, &w, 2, 2);
    let order = rr::Stop::load(&x.s, &key).unwrap().unwrap();
    x.now = order.take_from;
    assert!(x.now < order.take_until);

    // Model the NF8.9 retired-work predicate only. This fixture does not
    // execute the currency switch or touch any outstanding balances.
    let mut old = typed::get::<Work, _>(&x.s, &keys::work(&w)).unwrap();
    assert_eq!(old.birth_currency, x.cur());
    old.birth_currency = [55; 32];
    assert_ne!(old.birth_currency, x.cur());
    typed::put(&mut x.s, &keys::work(&w), &old).unwrap();
    x.attempt(4, 0x1845, at_work(w, take(2, 1, vec![])), 0x3411);
    x.attempt(1, 0x1849, at_work(w, revoke(vec![numbered(1)], vec![])), 0x3411);
    x.attempt(2, 0x1842, stop_at(w, 3, 1000), 0x3411);
    assert_eq!(serial(&x, &w, 1).flags & 96, 96);
    x.pay(1, 0x184b, at_work(w, clear(1)));
    assert_eq!(serial(&x, &w, 1).flags & 96, 32);
    x.pay(2, 0x1843, at_work(w, lift(vec![numbered(1)], 1)));
    assert_eq!(serial(&x, &w, 1).flags & 96, 0);

    let clear_order = || S(vec![b(w), N(2), N(2), z(), N(0), empty()]);
    x.now = order.take_until - 1;
    x.attempt(5, 0x184b, clear_order(), 0x384f);
    x.now = order.take_until;
    x.pay(5, 0x184b, clear_order());
    assert_eq!(serial(&x, &w, 2).holder, addr(3));
    assert_eq!(serial(&x, &w, 2).flags & 96, 0);
    x.now = order.c_again;
    x.pay(5, 0x184b, clear_order());
    assert!(rr::Stop::load(&x.s, &key).unwrap().is_none());
}

#[test]
fn first_chain_revoke_pays_only_the_numbered_units_holding_wallet() {
    use chain_tx::{
        header::ROLE_JOINER,
        ops::{IdentityJoin, Op},
    };

    let mut x = crate::machine::calendar::first_chain_run();
    x.funded_day();
    let join = Op::IdentityJoin(IdentityJoin { wallet: wallet(11).address() });
    x.with_second_wallet(3, &join, ROLE_JOINER, 11, 0);
    let owner = typed::get::<typed::Principal, _>(&x.s, &keys::principal(&person(3))).unwrap();
    assert_eq!((owner.anchor, owner.wallets), (wallet(3).address(), 2));
    for i in [3, 11] {
        assert_eq!(money::bound_to(&x.s, &wallet(i).address()).unwrap(), Some(person(3)));
    }

    let w = work_draft(&mut x, false);
    let step = u128::from(x.p.slot_ms);
    x.pay(1, 0x1840, at_work(w, reach_terms(5 * COIN, 0, step)));
    let draft = chain_exec::handlers::beyond::draft_commitment(&x.s, &w).unwrap();
    x.request(1, person(1), (0x1410, 2), accept(w, draft), 0);
    let mint = S(vec![b(w), N(2), L(vec![S(vec![N(2), b(addr(11)), N(1)])]), N(0), N(0), N(0), empty()]);
    x.request(1, person(1), (0x1408, 2), mint, 0);
    fund_with_pauses(&mut x, w, step);

    let account = ids::derived_id(&w, 1, 0x1b40);
    let held = |x: &Run| held_money::held(&x.s, &account, &x.cur()).unwrap();
    let other = |x: &Run| [1, 2, 3, 4].map(|i| (x.cash(i), x.principal_cash(i)));
    let quantity = |x: &Run, key| typed::get::<Holding, _>(&x.s, &keys::holding(&w, 2, &key)).unwrap().quantity;
    let original = serial(&x, &w, 1);
    assert_eq!((original.status, original.holder), (Unit::HELD, addr(11)));
    assert_eq!(quantity(&x, addr(11)), 1);
    let others = other(&x);
    let before = x.cash(11);
    assert_eq!(held(&x), 50 * COIN);

    // A principal in the target checks ownership. It cannot choose the payee.
    let wrong = S(vec![N(2), N(1), b(person(4)), N(1)]);
    let fees = x.person_paid[1];
    x.attempt(1, 0x1849, at_work(w, revoke(vec![wrong], vec![])), 0x3849);
    assert!(x.person_paid[1] > fees);
    assert_eq!(serial(&x, &w, 1), original);
    assert_eq!((held(&x), x.cash(11), other(&x)), (50 * COIN, before, others));

    let order = || at_work(w, revoke(vec![numbered(1)], vec![]));
    x.pay(1, 0x1849, order());
    let burned = serial(&x, &w, 1);
    assert_eq!((burned.status, burned.holder), (Unit::BURNED, ZERO32));
    for key in [addr(11), addr(3), person(3)] {
        assert_eq!(quantity(&x, key), 0);
    }
    let expected = (45 * COIN, before + 5 * COIN, others);
    assert_eq!((held(&x), x.cash(11), other(&x)), expected);

    // Even a freshly signed order with the next nonce cannot pay twice.
    x.attempt(1, 0x1849, order(), 0x3848);
    assert_eq!(serial(&x, &w, 1), burned);
    assert_eq!((held(&x), x.cash(11), other(&x)), expected);
}
