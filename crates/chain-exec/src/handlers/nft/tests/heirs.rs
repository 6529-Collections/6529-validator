//! The heir rule in the 6529 NFT's checks (rule version 14,
//! `Rules::heirs`; P61 1.18, 1.22 and 1.23): the same
//! state and bodies under rule version 12's rule set with its held sends,
//! which keeps stored ids, and under the market's over it, which sets the
//! rule. Q has merged into P to its stage 5: P's `mergedFrom` holds Q, Q
//! is MERGED into P, and Q's wallet QW is bound to P, as it is from the
//! merge's step 1 (1.32).

use super::*;

/// Rule version 12 as its tests compose it: the NFT with its held sends.
fn rv12() -> Params {
    held_params()
}

/// Rule version 14's market over it, which sets the heir rule.
fn rv14() -> Params {
    Params::new(Rules::market_preview([0; 32]))
}

/// Rule version 14's with the heir rule cleared: what the rule alone adds.
fn rv14_without() -> Params {
    Params::new(Rules { heirs: false, ..Rules::market_preview([0; 32]) })
}

/// X, an identity no merge touches, with BOB its wallet.
const X: B32 = [0xe1; 32];

fn put_principal(s: &mut State, id: &B32, pr: Principal) {
    typed::put(s, &keys::principal(id), &pr).unwrap();
}

/// `s` with Q merged into P past stage 5, or, `stage5` false, still
/// MERGING: Q names P as its `mergedInto` and QW is P's, both from the
/// merge's step 1 (1.32), but P's list does not hold Q yet.
fn merged(s: &State, stage5: bool) -> State {
    let mut t = s.copy_full();
    let q = typed::get::<Principal, _>(&t, &keys::principal(&Q)).unwrap();
    let b = typed::get::<AddressBinding, _>(&t, &keys::address_binding(&QW)).unwrap();
    typed::put(&mut t, &keys::address_binding(&QW), &AddressBinding { principal_id: P, ..b }).unwrap();
    if !stage5 {
        put_principal(&mut t, &Q, Principal { status: Principal::MERGING, merged_into: P, wallets: 0, ..q });
        return t;
    }
    let p = typed::get::<Principal, _>(&t, &keys::principal(&P)).unwrap();
    put_principal(&mut t, &P, Principal { merged_from: vec![Q], ..p });
    put_principal(&mut t, &Q, Principal { status: Principal::MERGED, merged_into: P, wallets: 0, ..q });
    t
}

/// The world with X, its wallet BOB bound to it and signed.
fn with_x() -> State {
    let mut s = world();
    put_principal(&mut s, &X, Principal { handle: "x_1".into(), ..principal() });
    let bound = AddressBinding { principal_id: X, via: 1, ..Default::default() };
    typed::put(&mut s, &keys::address_binding(&BOB), &bound).unwrap();
    typed::put(&mut s, &keys::bound_at(&X, 0), &BoundAt { address: BOB }).unwrap();
    records::write(&mut s, &keys::receivable(&BOB), vec![]).unwrap();
    s
}

/// Q's draft work, made before the merge: Q its one creator and maker,
/// MINT and ADD_CLASS held by its creator, one pooled class.
fn q_draft(s: &State) -> (State, B32) {
    let p = rv12();
    let mut o = Overlay::new(s);
    let body = WorkCreate {
        creators: vec![Q],
        primary_split: vec![share(QW, 10_000)],
        resale_split: vec![share(QW, 10_000)],
        ..work_body()
    };
    run(&mut o, by(Q, QW), &p, |s, c| work_create(s, c, &body)).unwrap();
    let id = work_id();
    run(&mut o, by(Q, QW), &p, |s, c| class_add(s, c, &class_body(id, false, 1_000))).unwrap();
    (applied(s, o), id)
}

/// A body's result under `p`, and what its handler adds to its fixed
/// opWork, metered.
fn metered(
    s: &State,
    who: (TxHeader, Signer),
    p: &Params,
    f: impl Fn(&mut Run<'_>, &Cx<'_>) -> Result<(), Fail>,
) -> (Result<(), Fail>, u64) {
    let (h, sg) = who;
    let meter = crate::meter::Meter::new(u64::MAX, 0, u64::from(p.state_ru_per_byte));
    let mut o = Overlay::new(s);
    let r = f(&mut o, &Cx { meter: &meter, ..cx(&h, &sg, p) });
    (r, meter.op_work())
}

/// A rule failure's code from a body run on a copy of `s`.
fn refused(
    s: &State,
    who: (TxHeader, Signer),
    p: &Params,
    f: impl Fn(&mut Run<'_>, &Cx<'_>) -> Result<(), Fail>,
) -> u16 {
    let mut o = Overlay::new(s);
    code_of(run(&mut o, who, p, f))
}

#[test]
fn the_heir_takes_a_merged_creators_places_from_rule_version_14() {
    let (s, id) = q_draft(&with_x());
    let s = merged(&s, true);
    let accept = accept_body(id, 1);
    let refuse = CreatorAccept { accept: no::accept::REFUSE, ..accept_body(id, 1) };
    let class = class_body(id, true, 10);
    let not_his = codes::NOT_AUTHORIZED_FOR_OBJECT;
    // Rule version 12 keeps Q's places: P is refused each.
    let p12 = rv12();
    assert_eq!(refused(&s, by(P, ADDR), &p12, |s, c| creator_accept(s, c, &accept)), not_his);
    assert_eq!(refused(&s, by(P, ADDR), &p12, |s, c| creator_accept(s, c, &refuse)), not_his);
    assert_eq!(refused(&s, by(P, ADDR), &p12, |s, c| class_add(s, c, &class)), not_his);
    // Rule version 14: P adds a class to Q's draft, refuses it, or accepts
    // it, and the acceptance opens it.
    let p14 = rv14();
    let mut o = Overlay::new(&s);
    assert_eq!(run(&mut o, by(P, ADDR), &p14, |s, c| class_add(s, c, &class)), Ok(()));
    let mut o = Overlay::new(&s);
    assert_eq!(run(&mut o, by(P, ADDR), &p14, |s, c| creator_accept(s, c, &refuse)), Ok(()));
    assert!(!records::exists(&o, &keys::work(&id)).unwrap(), "refused: the draft is gone");
    let mut o = Overlay::new(&s);
    assert_eq!(run(&mut o, by(P, ADDR), &p14, |s, c| creator_accept(s, c, &accept)), Ok(()));
    let open = applied(&s, o);
    assert_eq!(work_of(&open, &id).status, Work::OPEN);
    assert_eq!(work_of(&open, &id).creators, vec![Q], "the stored creator stays");
    // A stranger, X, is refused under both.
    for p in [&p12, &p14] {
        assert_eq!(refused(&s, by(X, BOB), p, |s, c| creator_accept(s, c, &accept)), not_his);
    }
    // MINT, held by the creator Q: P mints at 14, never at 12; units to
    // QW, now P's wallet, count as the creator's under the rule.
    let issue = mint_body(id, 1, vec![entry(QW, 3)]);
    assert_eq!(refused(&open, by(P, ADDR), &p12, |s, c| mint(s, c, &issue)), codes::POWER_NOT_HELD);
    let mut o = Overlay::new(&open);
    assert_eq!(run(&mut o, by(P, ADDR), &p14, |s, c| mint(s, c, &issue)), Ok(()));
    assert_eq!(holding(&o, &id, 1, &QW).primary_qty, 3, "issued to the heir's wallet: primary");
}

#[test]
fn before_stage_5_the_heir_acts_for_no_one() {
    let (s, id) = q_draft(&world());
    let s = merged(&s, false);
    let bound = typed::get::<AddressBinding, _>(&s, &keys::address_binding(&QW)).unwrap();
    assert_eq!(bound.principal_id, P, "QW is P's from the merge's step 1");
    let accept = accept_body(id, 1);
    let code = refused(&s, by(P, ADDR), &rv14(), |s, c| creator_accept(s, c, &accept));
    assert_eq!(code, codes::NOT_AUTHORIZED_FOR_OBJECT, "Q's places stay Q's until stage 5");
}

/// P makes a work in the collection Q controlled, from rule version 14
/// only; its opening finds maker P and controller Q one heir, reading P's
/// Principal once and Q's twice, each metered. A work whose maker shares
/// no heir with the controller does not open.
#[test]
fn the_heir_makes_and_opens_a_work_in_a_merged_controllers_collection() {
    let s = world();
    let (p12, p14) = (rv12(), rv14());
    let not_his = codes::NOT_AUTHORIZED_FOR_OBJECT;
    let mut o = Overlay::new(&s);
    run(&mut o, by(Q, QW), &p12, |s, c| collection_create(s, c, &collection_body())).unwrap();
    let s = merged(&applied(&s, o), true);
    let coll = collection_id();
    let body = WorkCreate { collection_id: coll, ..work_body() };
    assert_eq!(refused(&s, by(P, ADDR), &p12, |s, c| work_create(s, c, &body)), not_his);
    let mut o = Overlay::new(&s);
    assert_eq!(run(&mut o, by(P, ADDR), &p14, |s, c| work_create(s, c, &body)), Ok(()));
    let id = work_id();
    run(&mut o, by(P, ADDR), &p14, |s, c| class_add(s, c, &class_body(id, false, 1_000))).unwrap();
    let draft = applied(&s, o);
    let controller = typed::get::<Collection, _>(&draft, &keys::collection(&coll)).unwrap().controller;
    assert_eq!((work_of(&draft, &id).maker, controller), (P, Q));
    let accept = accept_body(id, 1);
    let (r, added) = metered(&draft, by(P, ADDR), &p14, |s, c| creator_accept(s, c, &accept));
    assert_eq!(r, Ok(()));
    assert_eq!(added, price::ACCEPT_OPENS + 3 * p14.prices().read(), "the opening and three Principal reads");
    // Rule version 12's rule set does not open the same draft.
    assert_eq!(refused(&draft, by(P, ADDR), &p12, |s, c| creator_accept(s, c, &accept)), not_his);
    // A maker that shares no heir with the controller.
    let mut other = draft.copy_full();
    typed::put(&mut other, &keys::work(&id), &Work { maker: X, ..work_of(&draft, &id) }).unwrap();
    put_principal(&mut other, &X, principal());
    assert_eq!(refused(&other, by(P, ADDR), &p14, |s, c| creator_accept(s, c, &accept)), not_his);
}

/// An address bound to an identity that is neither a creator nor the
/// controller costs one Principal read under the rule, metered: a mint's
/// entry and a transfer's recipient. The answer is the same here, since X
/// is no one's heir.
#[test]
fn the_creator_side_reads_the_bound_identity_once_and_meters_it() {
    let (s, id) = with_open_work(&with_x(), work_body());
    let (p14, p0) = (rv14(), rv14_without());
    let read = p14.prices().read();
    let issue = mint_body(id, 1, vec![entry(ADDR, 5), entry(BOB, 3)]);
    let (r14, w14) = metered(&s, by(P, ADDR), &p14, |s, c| mint(s, c, &issue));
    let (r0, w0) = metered(&s, by(P, ADDR), &p0, |s, c| mint(s, c, &issue));
    assert_eq!((r14, r0), (Ok(()), Ok(())));
    assert_eq!(w14 - w0, read, "BOB's identity read; P's own wallet needs none");
    let mut o = Overlay::new(&s);
    run(&mut o, by(P, ADDR), &p14, |s, c| mint(s, c, &issue)).unwrap();
    let minted = applied(&s, o);
    assert_eq!(holding(&minted, &id, 1, &BOB).primary_qty, 0, "X is no creator's heir");
    let give = send(id, 1, 0, 1, BOB);
    let (r14, w14) = metered(&minted, zero(ADDR), &p14, |s, c| transfer(s, c, &give));
    let (r0, w0) = metered(&minted, zero(ADDR), &p0, |s, c| transfer(s, c, &give));
    assert_eq!((r14, r0), (Ok(()), Ok(())));
    assert_eq!(w14 - w0, read);
}

/// The admission bound counts what the handlers may read under the rule.
#[test]
fn admission_counts_the_heir_reads() {
    let (p14, p0) = (rv14(), rv14_without());
    let read = p14.prices().read();
    let id = work_id();
    let more = |op: &Op| price::admission_extra(op, &p14) - price::admission_extra(op, &p0);
    let accept = Op::CreatorAccept(accept_body(id, 1));
    assert_eq!(more(&accept), 6 * read);
    assert_eq!(price::admission_extra(&accept, &p14), 46_100);
    assert_eq!(price::admission_extra(&accept, &rv12()), price::ACCEPT_OPENS, "rule version 12 adds none");
    let issue = Op::NftMint(mint_body(id, 1, vec![entry(ADDR, 1), entry(BOB, 1)]));
    assert_eq!(more(&issue), 3 * read, "two entries and the minting wallet");
    assert_eq!(more(&Op::NftTransfer(send(id, 1, 0, 1, BOB))), read);
    let take = Op::ReceiptAccept(no::ReceiptAccept { receipt_id: [9; 32], fee: 0 });
    assert_eq!((price::admission_extra(&take, &p14), price::admission_extra(&take, &p0)), (read, 0));
    let refuse = Op::CreatorAccept(CreatorAccept { accept: no::accept::REFUSE, ..accept_body(id, 1) });
    assert_eq!(more(&refuse), 0, "a refusal reads no heir");
}
