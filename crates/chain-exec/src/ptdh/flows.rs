//! pTDH through the rest of the chain, as P65's vectors list it: the vote
//! credit in VOTE_SET and the vote scan (`ptdhPhotographers`, part of
//! `ptdhFactor`), a wallet grantee through bindings (`ptdhWallets`), and
//! the grantor's own ratings beside its grantees' (`ptdhRate`'s RATING_SET
//! and rating-scan cases).

use chain_state::keys;
use chain_state::records;
use chain_state::Overlay;
use chain_tx::codes;
use chain_tx::hash::{address_word, B32, ZERO32};

use super::fixture::*;
use super::signer::{self, SignerRead};
use super::{holder, key};
use crate::decisions::credit::{self, Rows};
use crate::decisions::scan::{self, ScanCredit};
use crate::error::Fail;
use crate::typed::{self, Decision, PtdhHolder, VoteAt, VoteReduce, VoteScan, VoterAt, VoterBudget};

const G: B32 = [0x91; 32];
const GW: [u8; 20] = [0x91; 20];
const X: B32 = [0x92; 32];
const XW: [u8; 20] = [0x92; 20];
const XW2: [u8; 20] = [0x93; 20];
const LOOSE: [u8; 20] = [0x94; 20];

fn read_ru() -> u64 {
    ptdh_params().prices().read()
}

fn over() -> Result<(), Fail> {
    Err(Fail::field(codes::OVER_CREDIT, 4))
}

/// The scan's credit for p in decision d, unscaled, with `need` its spending.
fn scan_credit(w: &World, p: &B32, d: &B32, need: u128) -> u128 {
    let dec = typed::get::<Decision, _>(&w.s, &keys::decision(d)).unwrap();
    let mut c = credit::OfState { tdh: &w.lists, rows: Rows::of(&ptdh_params().rules) };
    c.credit(&w.s, p, d, &dec, need).unwrap()
}

/// The owner's case (P65 section 5, `ptdhPhotographers`): g with 1,000,000
/// TDH grants 10,000 to each of 100 photographers in the photo contest's
/// wave, and keeps its votes in the Memes. The records are as the grant's
/// settle leaves them.
#[test]
fn the_photographers_vote_with_the_grant_and_g_keeps_the_memes() {
    let mut w = World::new();
    w.identity(G, &[(GW, 1_000_000)]);
    let photographers: Vec<(B32, [u8; 20])> = (0..100u8)
        .map(|i| {
            let mut p = [0x60; 32];
            p[31] = i;
            let mut a = [0x60; 20];
            a[19] = i;
            (p, a)
        })
        .collect();
    for (p, a) in &photographers {
        w.identity(*p, &[(*a, 500)]);
    }
    // The grant: 100 x 10,000 under WAVE(photo) fits T exactly.
    w.out(&G, key::WAVE, &W_PHOTO, 1_000_000, 0);
    for (p, _) in &photographers {
        w.grant_in(holder::PRINCIPAL, p, key::WAVE, &W_PHOTO, 10_000);
    }
    let params = ptdh_params();
    // g: 0 in every decision of the photo wave, its whole TDH in the Memes.
    assert_eq!(scan_credit(&w, &G, &D_PHOTO, u128::MAX), 0);
    assert_eq!(scan_credit(&w, &G, &D_MEMES, u128::MAX), 1_000_000);
    let mut o = Overlay::new(&w.s);
    assert_eq!(vote(&w, &mut o, G, GW, &params, (D_PHOTO, E_PHOTO), 1).0, over());
    assert_eq!(vote(&w, &mut o, G, GW, &params, (D_MEMES, E_MEMES), 1_000_000).0, Ok(()));
    // Each photographer: its own 500 plus 10,000 in the contest, 500 in
    // the Memes.
    for (p, a) in photographers.iter().take(3) {
        assert_eq!(scan_credit(&w, p, &D_PHOTO, u128::MAX), 10_500);
        assert_eq!(scan_credit(&w, p, &D_MEMES, u128::MAX), 500);
        assert_eq!(vote(&w, &mut o, *p, *a, &params, (D_PHOTO, E_PHOTO), 10_501).0, over());
        assert_eq!(vote(&w, &mut o, *p, *a, &params, (D_PHOTO, E_PHOTO), 10_500).0, Ok(()));
        assert_eq!(vote(&w, &mut o, *p, *a, &params, (D_MEMES, E_MEMES), 501).0, over());
        assert_eq!(vote(&w, &mut o, *p, *a, &params, (D_MEMES, E_MEMES), 500).0, Ok(()));
    }
    // Row 7 has no pTDH: g votes its TDH in the contest, and a photographer
    // only its own.
    let row7 = row7_params();
    let mut o = Overlay::new(&w.s);
    assert_eq!(vote(&w, &mut o, G, GW, &row7, (D_PHOTO, E_PHOTO), 1_000_000).0, Ok(()));
    let (p, a) = photographers[0];
    assert_eq!(vote(&w, &mut o, p, a, &row7, (D_PHOTO, E_PHOTO), 501).0, over());
}

#[test]
fn held_weight_counts_against_the_grantor_until_its_settle() {
    // P65 section 3: a revoke or cut moves the amount to `held`, which
    // stays in the grantor's decision `out` until the settle after a vote
    // scan; the grantee's `in` falls at once.
    let mut w = World::new();
    w.identity(G, &[(GW, 1_000)]);
    w.out(&G, key::DECISION, &D_PHOTO, 300, 200);
    w.out(&G, key::UNLIMITED, &ZERO32, 0, 100);
    assert_eq!(scan_credit(&w, &G, &D_PHOTO, u128::MAX), 400, "1,000 - (300 + 200 + 100)");
    assert_eq!(scan_credit(&w, &G, &D_MEMES, u128::MAX), 900, "UNLIMITED's held counts everywhere");
    // More out than T reads 0, never below.
    w.out(&G, key::ALL_DECISIONS, &ZERO32, 5_000, 0);
    assert_eq!(scan_credit(&w, &G, &D_MEMES, u128::MAX), 0);
}

/// The node's read of a credit part by part (P65 sections 14 and 16): T,
/// out by key with its held part, in by key and through a mask wallet;
/// their sum is the credit the scan reads.
#[test]
fn the_parts_add_up_to_the_credit() {
    use crate::ptdh::credit::Received;
    let mut w = World::new();
    w.identity(X, &[(XW, 1_000), (XW2, 0)]);
    w.out(&X, key::DECISION, &D_PHOTO, 300, 200);
    w.out(&X, key::UNLIMITED, &ZERO32, 0, 100);
    w.grant_in(holder::PRINCIPAL, &X, key::WAVE, &W_PHOTO, 300);
    w.grant_in(holder::PRINCIPAL, &X, key::UNLIMITED, &ZERO32, 50);
    w.grant_in(holder::ADDRESS, &address_word(&XW2), key::DECISION, &D_PHOTO, 200);
    let p = ptdh_params();
    let dec = typed::get::<Decision, _>(&w.s, &keys::decision(&D_PHOTO)).unwrap();
    let (parts, factor) = credit::ptdh_parts(&w.s, &w.lists, &X, &D_PHOTO, &dec, Rows::of(&p.rules)).unwrap().unwrap();
    assert_eq!(factor, signer::FULL);
    assert_eq!((parts.own, parts.out(), parts.received()), (1_000, 600, 550));
    assert_eq!((parts.out_decision, parts.held_decision, parts.held_unlimited, parts.out_wave), (300, 200, 100, 0));
    assert_eq!(parts.received, Received { unlimited: 50, wave: 300, ..Received::default() });
    assert_eq!(parts.wallets, vec![(XW2, Received { decision: 200, ..Received::default() })]);
    assert_eq!(parts.credit(), 400 + 550);
    assert_eq!(parts.credit(), scan_credit(&w, &X, &D_PHOTO, u128::MAX));
    // Not pTDH's credit: row 7, or a REP-credited decision.
    assert_eq!(credit::ptdh_parts(&w.s, &w.lists, &X, &D_PHOTO, &dec, Rows::of(&row7_params().rules)), Ok(None));
    let mut rep = dec.clone();
    rep.config.credit_source = crate::decisions::CREDIT_REP;
    assert_eq!(credit::ptdh_parts(&w.s, &w.lists, &X, &D_PHOTO, &rep, Rows::of(&p.rules)), Ok(None));
}

#[test]
fn a_grant_nobody_uses_costs_no_more_reads() {
    // P65 section 5, the first test: a vote within own' reads only the
    // summary (and the Out records while narrowKeys > 0); one past it reads
    // the In records, then each mask wallet's summary and In records.
    let mut w = World::new();
    w.identity(X, &[(XW, 1_000), (XW2, 0)]);
    w.grant_in(holder::PRINCIPAL, &X, key::WAVE, &W_PHOTO, 300);
    w.grant_in(holder::ADDRESS, &address_word(&XW2), key::DECISION, &D_PHOTO, 200);
    let p = ptdh_params();
    let r = read_ru();
    let cap = 2 * r; // two wallets
    let mut o = Overlay::new(&w.s);
    assert_eq!(vote(&w, &mut o, X, XW, &p, (D_PHOTO, E_PHOTO), 1_000), (Ok(()), cap + r), "the summary alone");
    let mut o = Overlay::new(&w.s);
    // X's In records (2), then XW2's summary and its two In records.
    assert_eq!(vote(&w, &mut o, X, XW, &p, (D_PHOTO, E_PHOTO), 1_500), (Ok(()), cap + r + 2 * r + 3 * r));
    let mut o = Overlay::new(&w.s);
    assert_eq!(vote(&w, &mut o, X, XW, &p, (D_PHOTO, E_PHOTO), 1_501), (over(), cap + 6 * r));
    // The scan's credit is the same, and its room test is the worst case:
    // Principal, two wallets, then 1 + 2 (In) + 3 (one mask bit).
    assert_eq!(scan_credit(&w, &X, &D_PHOTO, u128::MAX), 1_500);
    assert_eq!(scan_credit(&w, &X, &D_PHOTO, 1_000), 1_000, "own' answers a need within it");
    let dec = typed::get::<Decision, _>(&w.s, &keys::decision(&D_PHOTO)).unwrap();
    assert_eq!(credit::reads(&w.s, &X, &dec, Rows::of(&p.rules)), Ok(3 + 6));
    // Row 7 prices the check as before: the Principal and two wallets.
    assert_eq!(credit::reads(&w.s, &X, &dec, Rows::of(&row7_params().rules)), Ok(3));
    // With no summary nothing past it is read.
    assert_eq!(credit::reads(&w.s, &G, &dec, Rows::of(&p.rules)), Ok(1 + 1));
}

#[test]
fn a_source_3_decision_credits_nothing_in_either_row() {
    // Row 7 reserves source 3 (the reference): step 6
    // and the start check refuse it, so no decision holds it, and P65
    // section 5 (the reference draft A) credits source 1 alone. One
    // written here credits 0 and reads nothing under row 7 and the pTDH row
    // alike, p's pTDH records included.
    let mut w = World::new();
    w.identity(X, &[(XW, 1_000)]);
    w.grant_in(holder::PRINCIPAL, &X, key::UNLIMITED, &ZERO32, 1_000);
    let mut dec = typed::get::<Decision, _>(&w.s, &keys::decision(&D_PHOTO)).unwrap();
    dec.config.credit_source = 3;
    typed::put(&mut w.s, &keys::decision(&D_PHOTO), &dec).unwrap();
    let mut o = Overlay::new(&w.s);
    assert_eq!(vote(&w, &mut o, X, XW, &ptdh_params(), (D_PHOTO, E_PHOTO), 1), (over(), 0));
    for p in [ptdh_params(), row7_params()] {
        let rows = Rows::of(&p.rules);
        assert_eq!(credit::reads(&w.s, &X, &dec, rows), Ok(0));
        assert_eq!(credit::credit(&w.s, &w.lists, &X, &D_PHOTO, &dec, u128::MAX, rows), Ok(0));
        assert!(!rows.ptdh_credit(3) && !crate::decisions::reads_tdh(3));
    }
}

/// `ptdhFactor`: check 15 under a factor, the scan without it, and no read
/// where no rule set defines P69's record.
#[test]
fn the_factor_scales_vote_set_and_never_the_scan() {
    let mut w = World::new();
    w.identity(X, &[(XW, 1_000)]);
    w.grant_in(holder::PRINCIPAL, &X, key::UNLIMITED, &ZERO32, 1_000);
    let p = ptdh_params();
    let r = read_ru();
    {
        let _g = signer::inject(&[(X, SignerRead { factor: 3_333, unread_mask: 0 })]);
        // The whole credit, received pTDH included: 2,000 x 0.3333.
        let mut o = Overlay::new(&w.s);
        assert_eq!(vote(&w, &mut o, X, XW, &p, (D_PHOTO, E_PHOTO), 667).0, over());
        let (res, ru) = vote(&w, &mut o, X, XW, &p, (D_PHOTO, E_PHOTO), 666);
        assert_eq!(res, Ok(()));
        // The wallet, SignerChange, then the summary; inU answers the
        // first test, so nothing more.
        assert_eq!(ru, 3 * r);
        // The scan cuts for good, so it reads the credit unscaled.
        assert_eq!(scan_credit(&w, &X, &D_PHOTO, u128::MAX), 2_000);
        let dec = typed::get::<Decision, _>(&w.s, &keys::decision(&D_PHOTO)).unwrap();
        assert_eq!(credit::reads(&w.s, &X, &dec, Rows::of(&p.rules)), Ok(2 + 1 + 1), "SignerChange priced");
        // A vote moving toward 0 reads no credit and no factor.
        let (res, ru) = vote(&w, &mut o, X, XW, &p, (D_PHOTO, E_PHOTO), 100);
        assert_eq!((res, ru), (Ok(()), 0));
    }
    // No rule set defines the record: 10,000, and no read.
    let mut o = Overlay::new(&w.s);
    assert_eq!(vote(&w, &mut o, X, XW, &p, (D_PHOTO, E_PHOTO), 2_000), (Ok(()), 2 * r));
}

#[test]
fn t_leaves_out_the_wallets_p69_cannot_read() {
    // P69 5.7: T is cap(p) over read(p); the factor applies on top.
    let mut w = World::new();
    w.identity(X, &[(XW, 1_000), (XW2, 600)]);
    let p = ptdh_params();
    let _g = signer::inject(&[(X, SignerRead { factor: signer::FULL, unread_mask: 0b10 })]);
    let mut o = Overlay::new(&w.s);
    assert_eq!(vote(&w, &mut o, X, XW, &p, (D_PHOTO, E_PHOTO), 1_001).0, over());
    assert_eq!(vote(&w, &mut o, X, XW, &p, (D_PHOTO, E_PHOTO), 1_000).0, Ok(()));
    assert_eq!(scan_credit(&w, &X, &D_PHOTO, u128::MAX), 1_000);
}

#[test]
fn a_rep_credited_decision_reads_no_ptdh_and_no_factor() {
    // P65 section 5: source 4 counts REP, which a grantee gives as the
    // grantor; P69's factor scales source 1 only.
    let mut w = World::new();
    w.identity(X, &[(XW, 1_000)]);
    w.grant_in(holder::PRINCIPAL, &X, key::UNLIMITED, &ZERO32, 1_000);
    let mut dec = typed::get::<Decision, _>(&w.s, &keys::decision(&D_PHOTO)).unwrap();
    dec.config.credit_source = crate::decisions::CREDIT_REP;
    dec.config.credit_param = crate::ratings::ALL;
    typed::put(&mut w.s, &keys::decision(&D_PHOTO), &dec).unwrap();
    let total = crate::typed::RatingTotal { sum: 50, raters: 1 };
    typed::put(&mut w.s, &keys::rating_total(1, &X, 1, &crate::ratings::ALL), &total).unwrap();
    let _g = signer::inject(&[(X, SignerRead { factor: 0, unread_mask: 0 })]);
    let mut o = Overlay::new(&w.s);
    assert_eq!(vote(&w, &mut o, X, XW, &ptdh_params(), (D_PHOTO, E_PHOTO), 51).0, over());
    assert_eq!(vote(&w, &mut o, X, XW, &ptdh_params(), (D_PHOTO, E_PHOTO), 50), (Ok(()), 0));
    assert_eq!(credit::reads(&w.s, &X, &dec, Rows::of(&ptdh_params().rules)), Ok(1));
}

/// A scan credit that answers fixed values and keeps the needs it was asked.
struct Asked(u128, Vec<u128>);

impl ScanCredit for Asked {
    fn credit(
        &mut self,
        _: &dyn chain_state::StateView,
        _: &B32,
        _: &B32,
        _: &Decision,
        need: u128,
    ) -> Result<u128, crate::ExecError> {
        self.1.push(need);
        Ok(self.0)
    }
    fn reads(&mut self, _: &dyn chain_state::StateView, _: &B32, _: &Decision) -> Result<u64, crate::ExecError> {
        Ok(1)
    }
}

#[test]
fn a_check_that_writes_a_reduction_asks_for_the_whole_credit() {
    // P65 section 5: any check that writes VoteReduce reads the
    // whole credit, so `num` is the credit; that includes a voter above
    // maxVotesPerVoter with stale votes, walked though within credit.
    let w = World::new();
    let at_check = |active: u32, walked: u64| {
        let mut s = Overlay::new(&w.s);
        let b =
            VoterBudget { spent: 40, peak: 40, active_votes: active, walked_height: walked, ..VoterBudget::default() };
        typed::put(&mut s, &keys::voter_budget(&X, &D_PHOTO), &b).unwrap();
        typed::put(&mut s, &keys::voter_at(0), &VoterAt { voter: X, decision_id: D_PHOTO }).unwrap();
        // The votes a reduction would walk: priced, and past the budget.
        for i in 0..active {
            typed::put(&mut s, &keys::vote_at(&X, &D_PHOTO, i), &VoteAt { entry_id: E_PHOTO }).unwrap();
        }
        let sc = VoteScan { voters: 1, scan_day: DAY, scanning: 1, scan_next: 1, ..VoteScan::default() };
        typed::put(&mut s, &keys::vote_scan(), &sc).unwrap();
        let at = crate::decisions::entry::At { height: 9, tau: BLOCK_TAU, ordinal: &ORDINAL };
        let work = crate::decisions::Work::of(ptdh_params().prices());
        let mut asked = Asked(1_000, vec![]);
        scan::step(&mut s, &at, 1, 2, &work, &mut asked).unwrap();
        let red = records::exists(&s, &keys::vote_reduce())
            .unwrap()
            .then(|| typed::get::<VoteReduce, _>(&s, &keys::vote_reduce()).unwrap());
        (asked.1, red)
    };
    // Within credit, not stale: the need is `spent`, and no reduction.
    assert_eq!(at_check(3, 1), (vec![40], None));
    // Stale (the decision's leftHeight 0 is at or above walkedHeight 0)
    // and above maxVotesPerVoter 2: the whole credit, which `num` holds.
    let (needs, red) = at_check(3, 0);
    assert_eq!(needs, vec![u128::MAX]);
    assert_eq!(red.map(|r| r.num), Some(1_000));
}

const BLOCK_TAU: u64 = crate::handlers::testkit::BLOCK.time_ms;
static ORDINAL: crate::EntryOrdinal = crate::EntryOrdinal::new();

/// `ptdhWallets`: a wallet grantee's pTDH counts for the identity it is
/// bound to, through the receiving mask, from its binding to its leaving.
#[test]
fn a_wallet_grantee_counts_for_the_identity_it_joins_and_not_after() {
    let mut w = World::new();
    w.identity(X, &[(XW, 1_000), (XW2, 0)]);
    w.wallet(LOOSE, 50);
    // LOOSE received 300 in the photo wave while unbound: it counts for no
    // one, since an address account cannot vote.
    w.grant_in(holder::ADDRESS, &address_word(&LOOSE), key::WAVE, &W_PHOTO, 300);
    assert_eq!(scan_credit(&w, &X, &D_PHOTO, u128::MAX), 1_000);
    let p = ptdh_params();
    let mut o = Overlay::new(&w.s);
    // It joins X at BoundAt index 2: X's mask takes bit 2, and X's credit
    // its 300 at once (its own TDH counts too, through cap(X)). The join
    // pays the two summaries it read (P65 section 12): the wallet's, and
    // X's, absent until the bit makes it.
    let r = read_ru();
    let a = ptdh_params().prices().absent();
    let (res, ru) = run_as(&w, &mut o, X, XW, &p, |s, c| {
        crate::handlers::membership::join(s, c, &chain_tx::ops::IdentityJoin { wallet: LOOSE })
    });
    let write = crate::ptdh::mask::MASK_WRITE_COMPUTE;
    assert_eq!((res, ru), (Ok(()), r + a + write), "and the mask's write");
    let mask = |s: &dyn chain_state::StateView| {
        typed::get::<PtdhHolder, _>(s, &keys::ptdh_holder(holder::PRINCIPAL, &X)).unwrap().receiving_mask
    };
    assert_eq!(mask(&o), 0b100);
    let dec = typed::get::<Decision, _>(&o, &keys::decision(&D_PHOTO)).unwrap();
    let mut c = credit::OfState { tdh: &w.lists, rows: Rows::of(&p.rules) };
    assert_eq!(c.credit(&o, &X, &D_PHOTO, &dec, u128::MAX), Ok(1_050 + 300));
    // XW2, at index 1, leaves, by itself (a wallet removes only itself,
    // P61 1.14): LOOSE moves from 2 into 1, and its bit with it. The
    // unbinding pays X's summary.
    let (res, ru) = run_as(&w, &mut o, X, XW2, &p, |s, c| {
        crate::handlers::membership::remove(s, c, &chain_tx::ops::IdentityRemove { wallet: XW2 })
    });
    assert_eq!((res, ru), (Ok(()), r + write));
    assert_eq!(mask(&o), 0b010);
    assert_eq!(c.credit(&o, &X, &D_PHOTO, &dec, u128::MAX), Ok(1_350));
    // LOOSE leaves, by itself: X's credit falls at once.
    let (res, _) = run_as(&w, &mut o, X, LOOSE, &p, |s, c| {
        crate::handlers::membership::remove(s, c, &chain_tx::ops::IdentityRemove { wallet: LOOSE })
    });
    assert_eq!(res, Ok(()));
    assert_eq!(mask(&o), 0);
    assert_eq!(c.credit(&o, &X, &D_PHOTO, &dec, u128::MAX), Ok(1_000));
    assert!(!records::exists(&o, &keys::ptdh_holder(holder::PRINCIPAL, &X)).unwrap(), "an empty summary goes");
    // Under row 7 a join reads and writes no mask.
    let mut o = Overlay::new(&w.s);
    let (res, ru) = run_as(&w, &mut o, X, XW, &row7_params(), |s, c| {
        crate::handlers::membership::join(s, c, &chain_tx::ops::IdentityJoin { wallet: LOOSE })
    });
    assert_eq!((res, ru), (Ok(()), 0));
    assert!(!records::exists(&o, &keys::ptdh_holder(holder::PRINCIPAL, &X)).unwrap());
}

#[test]
fn a_wallet_grantee_that_binds_to_its_own_grantor_nets_out() {
    // P65 `ptdhWallets`: binding to its own grantor. g's out and the
    // wallet's in both count for g, so g's credit is its TDH again.
    let mut w = World::new();
    w.identity(G, &[(GW, 1_000)]);
    w.wallet(LOOSE, 0);
    w.out(&G, key::DECISION, &D_PHOTO, 400, 0);
    w.grant_in(holder::ADDRESS, &address_word(&LOOSE), key::DECISION, &D_PHOTO, 400);
    assert_eq!(scan_credit(&w, &G, &D_PHOTO, u128::MAX), 600);
    let mut o = Overlay::new(&w.s);
    let (res, _) = run_as(&w, &mut o, G, GW, &ptdh_params(), |s, c| {
        crate::handlers::membership::join(s, c, &chain_tx::ops::IdentityJoin { wallet: LOOSE })
    });
    assert_eq!(res, Ok(()));
    let dec = typed::get::<Decision, _>(&o, &keys::decision(&D_PHOTO)).unwrap();
    let mut c = credit::OfState { tdh: &w.lists, rows: Rows::of(&ptdh_params().rules) };
    assert_eq!(c.credit(&o, &G, &D_PHOTO, &dec, u128::MAX), Ok(1_000));
}

const T: B32 = [0x7a; 32];
const TW: [u8; 20] = [0x7a; 20];
const CAT: B32 = [0xca; 32];
const GRANT_ID: B32 = [0x88; 32];

/// G with 1,000 TDH, T an identity to rate, REP category CAT; G has
/// granted `out_rep` of REP, and GRANT_ID, a live REP grant of G's, holds
/// `used` of it as a rating of T it set.
fn rating_world(out_rep: u64, used: u64) -> World {
    let mut w = World::new();
    w.identity(G, &[(GW, 1_000)]);
    w.identity(T, &[(TW, 0)]);
    let cat = crate::typed::Category { name: "Art".into(), created_height: 1 };
    typed::put(&mut w.s, &keys::category(&CAT), &cat).unwrap();
    let gr = crate::typed::PtdhGrant {
        grantor: G,
        grantee_kind: holder::PRINCIPAL,
        grantee: X,
        amount: out_rep,
        used_rep: used,
        status: super::status::ACTIVE,
        ..Default::default()
    };
    typed::put(&mut w.s, &keys::ptdh_grant(&GRANT_ID), &gr).unwrap();
    let h = PtdhHolder { out_rep, used_rep: used, grants_out: 1, ..Default::default() };
    typed::put(&mut w.s, &keys::ptdh_holder(holder::PRINCIPAL, &G), &h).unwrap();
    if used > 0 {
        crate::ratings::lists::set(&mut w.s, &rep_of(&T), used as i64, 2, &GRANT_ID).unwrap();
    }
    w
}

fn rep_of(target: &B32) -> crate::ratings::RatingKey {
    crate::ratings::RatingKey { rater: G, matter: 1, target_kind: 1, target: *target, category: CAT }
}

fn rate_as_g(
    w: &World,
    s: &mut dyn chain_state::state::StateWrite,
    value: i64,
    params: &crate::params::Params,
) -> (Result<(), Fail>, u64) {
    let prior = typed::get::<crate::typed::Rating, _>(&*s, &rep_of(&T).rating()).unwrap().updated_height;
    let o = chain_tx::ops::RatingSet {
        matter: 1,
        target_kind: 1,
        target: T,
        category: CAT,
        category_name: String::new(),
        value,
        prior_version: prior,
    };
    run_as(w, s, G, GW, params, |s, c| crate::handlers::rating::set(s, c, &o))
}

fn used_of(s: &dyn chain_state::StateView) -> (u64, u64) {
    let gr = typed::get::<crate::typed::PtdhGrant, _>(s, &keys::ptdh_grant(&GRANT_ID)).unwrap();
    let h = typed::get::<PtdhHolder, _>(s, &keys::ptdh_holder(holder::PRINCIPAL, &G)).unwrap();
    (gr.used_rep, h.used_rep)
}

/// `ptdhRate`, RATING_SET's new check 5: g's own REP leaves room for what
/// it granted.
#[test]
fn rating_set_leaves_room_for_what_g_granted() {
    let w = rating_world(600, 0);
    let p = ptdh_params();
    let r = read_ru();
    let mut o = Overlay::new(&w.s);
    let (res, ru) = rate_as_g(&w, &mut o, 401, &p);
    // One wallet at the cap's price, and the summary; no viaGrant.
    assert_eq!((res, ru), (Err(Fail::field(codes::OVER_RATING_BUDGET, 6)), p.prices().cap_wallet() + r));
    assert_eq!(rate_as_g(&w, &mut o, 400, &p).0, Ok(()));
    // Row 7 never reads pTDH.
    let mut o = Overlay::new(&w.s);
    assert_eq!(rate_as_g(&w, &mut o, 1_000, &row7_params()), (Ok(()), row7_params().prices().cap_wallet()));
}

#[test]
fn g_trims_a_grantees_rating_with_no_room_and_replaces_it_with_room() {
    // A grantee set 300 of T through GRANT_ID; g granted all 1,000.
    let w = rating_world(1_000, 300);
    let p = ptdh_params();
    let r = read_ru();
    let mut o = Overlay::new(&w.s);
    // A trim: kept proxied, 200 back.
    let (res, ru) = rate_as_g(&w, &mut o, 100, &p);
    // The summary and the grant read, and both written: the proxied
    // change's compute, as made.
    let proxied = chain_tx::work::ptdh::PROXIED_CHANGE_COMPUTE;
    assert_eq!((res, ru), (Ok(()), p.prices().cap_wallet() + 2 * r + proxied));
    let rt = typed::get::<crate::typed::Rating, _>(&o, &rep_of(&T).rating()).unwrap();
    assert_eq!((rt.value, rt.via_grant), (100, GRANT_ID));
    assert_eq!(used_of(&o), (100, 100));
    // The other sign is a replace, which needs g's own room: none.
    assert_eq!(rate_as_g(&w, &mut o, -100, &p).0, Err(Fail::field(codes::OVER_RATING_BUDGET, 6)));
    // A repeat writes nothing and stays proxied: no write's compute.
    let before = o.diff().clone();
    assert_eq!(rate_as_g(&w, &mut o, 100, &p), (Ok(()), p.prices().cap_wallet() + 2 * r));
    assert_eq!(o.diff(), &before);
    // With room, the replace gives back |old| and takes RATING_SET's
    // viaGrant, zero for a wallet.
    let w = rating_world(500, 300);
    let mut o = Overlay::new(&w.s);
    assert_eq!(rate_as_g(&w, &mut o, -400, &p).0, Ok(()));
    let rt = typed::get::<crate::typed::Rating, _>(&o, &rep_of(&T).rating()).unwrap();
    assert_eq!((rt.value, rt.via_grant), (-400, ZERO32));
    assert_eq!(used_of(&o), (0, 0));
}

#[test]
fn a_wave_rating_takes_matter_3s_terms() {
    // The waves row's RATING_SET of a wave takes check 5 with outWaveRep
    // and usedWaveRep.
    let mut w = World::new();
    w.identity(G, &[(GW, 1_000)]);
    let h = PtdhHolder { out_wave_rep: 900, grants_out: 1, ..Default::default() };
    typed::put(&mut w.s, &keys::ptdh_holder(holder::PRINCIPAL, &G), &h).unwrap();
    let wave_rating = |value| chain_tx::ops::RatingSet {
        matter: 1,
        target_kind: chain_tx::ops::TARGET_WAVE,
        target: W_PHOTO,
        category: ZERO32,
        category_name: String::new(),
        value,
        prior_version: 0,
    };
    let p = ptdh_params();
    let mut o = Overlay::new(&w.s);
    let res = run_as(&w, &mut o, G, GW, &p, |s, c| crate::handlers::rating::set(s, c, &wave_rating(101))).0;
    assert_eq!(res, Err(Fail::field(codes::OVER_RATING_BUDGET, 6)));
    let res = run_as(&w, &mut o, G, GW, &p, |s, c| crate::handlers::rating::set(s, c, &wave_rating(100))).0;
    assert_eq!(res, Ok(()));
    let mut o = Overlay::new(&w.s);
    let res = run_as(&w, &mut o, G, GW, &row7_params(), |s, c| crate::handlers::rating::set(s, c, &wave_rating(1_000)));
    assert_eq!(res.0, Ok(()), "row 7 has no wave REP grants");
}

#[test]
fn the_rating_scan_lowers_a_grants_used_by_its_cut() {
    // g's REP: 700 of its own and 300 a grantee set; g's TDH falls to 500,
    // so the scan halves both, and the grant's and summary's used fall by
    // the proxied rating's cut, 150.
    let mut w = rating_world(1_000, 300);
    let other = [0x7b; 32];
    w.identity(other, &[([0x7b; 20], 0)]);
    crate::ratings::lists::set(&mut w.s, &rep_of(&other), 700, 2, &ZERO32).unwrap();
    w.wallet(GW, 500);
    let bs = crate::typed::BindingScan { finished_day: DAY, ..Default::default() };
    typed::put(&mut w.s, &keys::binding_scan(), &bs).unwrap();
    let sc = typed::get::<crate::typed::RatingScan, _>(&w.s, &keys::rating_scan()).unwrap();
    typed::put(&mut w.s, &keys::rating_scan(), &crate::typed::RatingScan { finished_day: DAY - 1, ..sc }).unwrap();
    let rules = ptdh_params().rules;
    let mut s = Overlay::new(&w.s);
    crate::ratings::scan::run(&mut s, &w.lists, &rules, 10_000_000).unwrap();
    let value = |s: &dyn chain_state::StateView, t: &B32| {
        typed::get::<crate::typed::Rating, _>(s, &rep_of(t).rating()).unwrap().value
    };
    assert_eq!((value(&s, &T), value(&s, &other)), (150, 350));
    assert_eq!(used_of(&s), (150, 150));
    // Without the row the scan leaves used alone.
    let mut s = Overlay::new(&w.s);
    crate::ratings::scan::run(&mut s, &w.lists, &row7_params().rules, 10_000_000).unwrap();
    assert_eq!(value(&s, &T), 150);
    assert_eq!(used_of(&s), (300, 300));
}

#[test]
fn a_wallet_grantee_that_creates_an_identity_sets_its_bit_0() {
    // P65 `ptdhWallets`: IDENTITY_CREATE binds its signer at index 0, a
    // binding like any other, so a wallet grantee's pTDH counts for the new
    // identity at once.
    let mut w = World::new();
    w.wallet(LOOSE, 40);
    w.grant_in(holder::ADDRESS, &address_word(&LOOSE), key::UNLIMITED, &ZERO32, 300);
    let h = chain_tx::header::TxHeader { key_type: 1, key_id: address_word(&LOOSE), ..Default::default() };
    let signer = crate::signer::Signer::PreIdentity { address: LOOSE };
    let p = ptdh_params();
    let m = crate::meter::Meter::unlimited();
    let c = crate::handlers::Cx { tdh: &w.lists, meter: &m, ..crate::handlers::testkit::cx(&h, &signer, &p) };
    let body = chain_tx::ops::IdentityCreate { legacy_id: [0; 16], handle: String::new(), profile_doc_cid: vec![] };
    let mut o = Overlay::new(&w.s);
    assert_eq!(crate::handlers::identity::create(&mut o, &c, &body), Ok(()));
    let absent = p.prices().absent();
    let write = crate::ptdh::mask::MASK_WRITE_COMPUTE;
    assert_eq!(
        m.op_work(),
        read_ru() + absent + write,
        "the wallet's summary, the new identity's, absent, and its write"
    );
    let id = chain_tx::ids::object_id(&crate::handlers::testkit::TX_ID, 0, chain_tx::ids::kind::PRINCIPAL);
    let mask = typed::get::<PtdhHolder, _>(&o, &keys::ptdh_holder(holder::PRINCIPAL, &id)).unwrap().receiving_mask;
    assert_eq!(mask, 0b1);
    let dec = typed::get::<Decision, _>(&o, &keys::decision(&D_MEMES)).unwrap();
    let mut cr = credit::OfState { tdh: &w.lists, rows: Rows::of(&p.rules) };
    assert_eq!(cr.credit(&o, &id, &D_MEMES, &dec, u128::MAX), Ok(340));
}

#[test]
fn the_rating_scan_prices_what_the_used_rule_reads_and_writes() {
    // P65 section 12: a reduced rating with a viaGrant adds a PtdhGrant
    // read; one a live pTDH grant set adds the summary's read and the two
    // writes. g's REP: 300 via GRANT_ID, 400 via a wallet, 300 via a
    // session key's grant; its TDH falls to 500, so all three are reduced.
    let mut w = rating_world(1_000, 300);
    for (t, value, via) in [([0x7b; 32], 400, ZERO32), ([0x7c; 32], 300, [0x6a; 32])] {
        w.identity(t, &[([t[0]; 20], 0)]);
        crate::ratings::lists::set(&mut w.s, &rep_of(&t), value, 2, &via).unwrap();
    }
    w.wallet(GW, 500);
    let bs = crate::typed::BindingScan { finished_day: DAY, ..Default::default() };
    typed::put(&mut w.s, &keys::binding_scan(), &bs).unwrap();
    let sc = typed::get::<crate::typed::RatingScan, _>(&w.s, &keys::rating_scan()).unwrap();
    typed::put(&mut w.s, &keys::rating_scan(), &crate::typed::RatingScan { finished_day: DAY - 1, ..sc }).unwrap();
    let prices = crate::prices::ScanPrices::NOVEMBER_9;
    let proxy = crate::ratings::scan::ProxyPrices { via_read: 7, proxied: 100 };
    let lists = &w.lists;
    let run = |proxy| {
        let mut s = Overlay::new(&w.s);
        let mut cap = |v: &dyn chain_state::StateView, r: &B32| crate::ratings::cap::cap(v, lists, r);
        crate::ratings::scan::step_rows(&mut s, DAY, 100_000_000, &prices, true, true, proxy, &mut cap).unwrap()
    };
    // g checked with its one wallet, and three ratings reduced.
    let base = prices.rater_checked() + prices.cap_wallet() + 3 * prices.rating_reduced();
    assert_eq!(run(Some(proxy)), base + 2 * 7 + 100);
    assert_eq!(run(None), base, "row 7 prices none of it");
    // At the pTDH row's prices, no commit price: a reduced rating under a
    // live grant is 50,000 (P65 12, "Writes in system work").
    let rules = ptdh_params().rules;
    let at = crate::ratings::scan::ProxyPrices::of(&rules);
    // A viaGrant's PtdhGrant read and decoded, 4,100; a live grant's holder
    // read and both records decoded and written, 5,400 more.
    assert_eq!((at.via_read, at.proxied), (rules.prices().read() + 400, rules.prices().read() + 2_100 - 400));
    let reduced = crate::prices::Prices::of(&rules).scan().rating_reduced();
    assert_eq!(reduced + at.via_read + at.proxied, 50_000);
}

#[test]
fn the_vote_scans_check_is_charged_its_room_test() {
    // P65 section 5: the check is charged, up front, the most its pTDH
    // reads can be, from p's summary: 1 + 2 (narrowKeys) + 2 (In records)
    // + 3 per mask bit, beside the Principal and p's two wallets.
    let mut w = World::new();
    w.identity(X, &[(XW, 1_000), (XW2, 0)]);
    w.out(&X, key::WAVE, &W_PHOTO, 100, 0);
    w.grant_in(holder::PRINCIPAL, &X, key::WAVE, &W_PHOTO, 20);
    w.grant_in(holder::ADDRESS, &address_word(&XW2), key::DECISION, &D_PHOTO, 50);
    let b = VoterBudget { spent: 40, peak: 40, active_votes: 1, walked_height: 1, ..VoterBudget::default() };
    typed::put(&mut w.s, &keys::voter_budget(&X, &D_PHOTO), &b).unwrap();
    typed::put(&mut w.s, &keys::voter_at(0), &VoterAt { voter: X, decision_id: D_PHOTO }).unwrap();
    let sc = VoteScan { voters: 1, scan_day: DAY, scanning: 1, scan_next: 1, ..VoteScan::default() };
    typed::put(&mut w.s, &keys::vote_scan(), &sc).unwrap();
    let at = crate::decisions::entry::At { height: 9, tau: BLOCK_TAU, ordinal: &ORDINAL };
    for (params, reads) in [(ptdh_params(), 3 + 8), (row7_params(), 3)] {
        let work = crate::decisions::Work::of(params.prices());
        let mut c = credit::OfState { tdh: &w.lists, rows: Rows::of(&params.rules) };
        let mut s = Overlay::new(&w.s);
        let done = scan::step(&mut s, &at, 100_000_000, 248, &work, &mut c).unwrap();
        assert_eq!(done.units, vec![scan::Unit::Checked]);
        assert_eq!(done.used, work.scan_check + reads * work.credit_read, "{}", params.rules.version);
    }
}

#[test]
fn rating_set_leaves_room_for_the_nic_g_granted() {
    // Check 5's out_m for matter 2 is outNic.
    let mut w = World::new();
    w.identity(G, &[(GW, 1_000)]);
    w.identity(T, &[(TW, 0)]);
    let h = PtdhHolder { out_nic: 600, grants_out: 1, ..Default::default() };
    typed::put(&mut w.s, &keys::ptdh_holder(holder::PRINCIPAL, &G), &h).unwrap();
    let nic = |value| chain_tx::ops::RatingSet {
        matter: 2,
        target_kind: 1,
        target: T,
        category: ZERO32,
        category_name: String::new(),
        value,
        prior_version: 0,
    };
    let p = ptdh_params();
    let mut o = Overlay::new(&w.s);
    let res = run_as(&w, &mut o, G, GW, &p, |s, c| crate::handlers::rating::set(s, c, &nic(401))).0;
    assert_eq!(res, Err(Fail::field(codes::OVER_RATING_BUDGET, 6)));
    let res = run_as(&w, &mut o, G, GW, &p, |s, c| crate::handlers::rating::set(s, c, &nic(400))).0;
    assert_eq!(res, Ok(()));
}

#[test]
fn entry_scope_tests_the_vote_and_the_peak() {
    // An ENTRY-scope budget's need is the vote's size in VOTE_SET and the
    // budget's peak in the scan (the waves lane's hooks).
    let mut w = World::new();
    w.identity(X, &[(XW, 1_000)]);
    w.grant_in(holder::PRINCIPAL, &X, key::WAVE, &W_PHOTO, 300);
    let dk = keys::decision(&D_PHOTO);
    let mut dec = typed::get::<Decision, _>(&w.s, &dk).unwrap();
    dec.config.credit_scope = crate::decisions::SCOPE_ENTRY;
    typed::put(&mut w.s, &dk, &dec).unwrap();
    let body = |amount| chain_tx::wave_ops::VoteSet {
        decision_id: D_PHOTO,
        expected_config_version: 1,
        entry_id: E_PHOTO,
        amount,
        prior_vote_version: 0,
        budget_scope: crate::decisions::SCOPE_ENTRY,
    };
    let p = ptdh_params();
    let r = read_ru();
    let set = |s: &mut dyn chain_state::state::StateWrite, amount| {
        run_as(&w, s, X, XW, &p, |s, c| crate::handlers::decisions::vote_set(s, c, &body(amount)))
    };
    // Within own' (1,000): the summary alone. Past it: X's two In records.
    assert_eq!(set(&mut Overlay::new(&w.s), 1_000), (Ok(()), r + r));
    assert_eq!(set(&mut Overlay::new(&w.s), 1_300), (Ok(()), r + 3 * r));
    assert_eq!(set(&mut Overlay::new(&w.s), 1_301), (over(), r + 3 * r));
    // The scan asks for the peak, not the spending.
    let b = VoterBudget { spent: 40, peak: 70, active_votes: 1, walked_height: 1, ..VoterBudget::default() };
    let mut s = Overlay::new(&w.s);
    typed::put(&mut s, &keys::voter_budget(&X, &D_PHOTO), &b).unwrap();
    typed::put(&mut s, &keys::voter_at(0), &VoterAt { voter: X, decision_id: D_PHOTO }).unwrap();
    let sc = VoteScan { voters: 1, scan_day: DAY, scanning: 1, scan_next: 1, ..VoteScan::default() };
    typed::put(&mut s, &keys::vote_scan(), &sc).unwrap();
    let at = crate::decisions::entry::At { height: 9, tau: BLOCK_TAU, ordinal: &ORDINAL };
    let mut asked = Asked(1_000, vec![]);
    scan::step(&mut s, &at, 100_000_000, 248, &crate::decisions::Work::of(p.prices()), &mut asked).unwrap();
    assert_eq!(asked.1, vec![70]);
}

#[test]
fn the_walks_retest_reuses_the_credit_it_read() {
    // VOTE_SET reads the credit once a transaction: with maxVotesPerVoter
    // 1, check 16 fails, the walk releases the vote on a withdrawn entry,
    // and the retest takes the own' the first test answered, with no read
    // made again.
    let mut w = World::new();
    w.identity(X, &[(XW, 1_000)]);
    w.grant_in(holder::PRINCIPAL, &X, key::WAVE, &W_PHOTO, 300);
    const E2: B32 = [0xe3; 32];
    let e1 = typed::get::<crate::typed::Entry, _>(&w.s, &keys::entry(&E_PHOTO)).unwrap();
    typed::put(&mut w.s, &keys::entry(&E2), &crate::typed::Entry { list_index: 1, ..e1 }).unwrap();
    typed::put(&mut w.s, &keys::decision_entry_at(&D_PHOTO, 1), &crate::typed::DecisionEntryAt { entry_id: E2 })
        .unwrap();
    let dk = keys::decision(&D_PHOTO);
    let dec = typed::get::<Decision, _>(&w.s, &dk).unwrap();
    typed::put(&mut w.s, &dk, &Decision { active_entries: 2, ..dec }).unwrap();
    let ak = keys::author_entries(&D_PHOTO, &[0xa9; 32]);
    typed::put(&mut w.s, &ak, &crate::typed::AuthorEntries { active: 2 }).unwrap();
    let p = ptdh_params();
    let mut s = w.s.copy_full();
    assert_eq!(vote(&w, &mut s, X, XW, &p, (D_PHOTO, E2), 100).0, Ok(()));
    let e2 = typed::get::<crate::typed::Entry, _>(&s, &keys::entry(&E2)).unwrap();
    crate::handlers::decisions::entry_leave(&mut s, &E2, &e2, crate::decisions::entry_status::WITHDRAWN, 11).unwrap();
    let mut rules = p.rules.clone();
    rules.max_votes_per_voter = 1;
    let one = crate::params::Params::new(rules);
    let mut o = Overlay::new(&s);
    let (res, ru) = vote(&w, &mut o, X, XW, &one, (D_PHOTO, E_PHOTO), 900);
    assert_eq!(res, Ok(()));
    let work = crate::decisions::Work::of(one.prices());
    let r = read_ru();
    // The wallet and the summary, once; the walk's one vote read and
    // released.
    assert_eq!(ru, 2 * r + work.walk_read + work.release_more);
    let b = typed::get::<VoterBudget, _>(&o, &keys::voter_budget(&X, &D_PHOTO)).unwrap();
    assert_eq!((b.active_votes, b.spent), (1, 900));
}

/// The vote scan of `day` has finished, as its last unit leaves VoteScan.
fn vote_scan_finished(w: &mut World, day: u32) {
    let vs = typed::get::<VoteScan, _>(&w.s, &keys::vote_scan()).unwrap();
    typed::put(&mut w.s, &keys::vote_scan(), &VoteScan { finished_day: day, scanning: 0, ..vs }).unwrap();
}

/// A handler of identity p, signed by its wallet `a`, in transaction `tx`,
/// on the world's state.
fn run_tx<F>(w: &mut World, params: &crate::params::Params, (p, a): (B32, [u8; 20]), tx: B32, f: F) -> Result<(), Fail>
where
    F: FnOnce(&mut dyn chain_state::state::StateWrite, &crate::handlers::Cx<'_>) -> Result<(), Fail>,
{
    let (h, signer) = signed_by(p, a);
    let m = crate::meter::Meter::unlimited();
    let c = crate::handlers::Cx {
        tdh: &w.lists,
        meter: &m,
        tx_id: &tx,
        ..crate::handlers::testkit::cx(&h, &signer, params)
    };
    f(&mut w.s, &c)
}

/// The block's system work for the grant settle, or the grant scan, with
/// room for all of it.
fn settle(w: &mut World, params: &crate::params::Params) {
    let env =
        crate::params::Env { block: crate::handlers::testkit::BLOCK, params, tdh: &w.lists, entry_ordinal: &ORDINAL };
    crate::ptdh::settle::run(&mut w.s, &env, 1_000_000_000).unwrap();
}

fn grant_scan(w: &mut World, params: &crate::params::Params) {
    let env =
        crate::params::Env { block: crate::handlers::testkit::BLOCK, params, tdh: &w.lists, entry_ordinal: &ORDINAL };
    crate::ptdh::scan::run(&mut w.s, &env, 1_000_000_000).unwrap();
}

/// P65's `ptdhPhotographers`, end to end: g with 1,000,000 TDH grants
/// 10,000 to each of 100 photographers under WAVE(photo), in as few
/// PTDH_GRANTs as `maxGranteesPerTx` allows. Each photographer votes with it
/// from the settle after the day's vote scan, and g keeps its Memes votes
/// throughout. Then a grantee's revoke and a grantor's end day return the
/// weight, each after the next vote scan.
#[test]
fn the_photographers_case_end_to_end() {
    use chain_tx::ptdh_ops::{PtdhEndSet, PtdhGrant, PtdhGrantee, PtdhRevoke};
    let mut w = World::new();
    w.identity(G, &[(GW, 1_000_000)]);
    let photographers: Vec<(B32, [u8; 20])> = (0..100u8)
        .map(|i| {
            let (mut p, mut a) = ([0x60; 32], [0x60; 20]);
            p[31] = i;
            a[19] = i;
            (p, a)
        })
        .collect();
    for (p, a) in &photographers {
        w.identity(*p, &[(*a, 500)]);
    }
    // A second decision in the photo wave: a WAVE grant counts in every
    // decision of its wave.
    let d2: B32 = [0xd3; 32];
    let d_photo = typed::get::<Decision, _>(&w.s, &keys::decision(&D_PHOTO)).unwrap();
    typed::put(&mut w.s, &keys::decision(&d2), &d_photo).unwrap();
    crate::ptdh::scan::activate_row(&mut w.s).unwrap();
    let params = ptdh_params();
    let per_tx = usize::from(params.max_grantees_per_tx);
    assert_eq!(per_tx, 20, "P65 section 11 with owner rule R2's end day");
    let credit = |w: &World, p: &B32, d: &B32| scan_credit(w, p, d, u128::MAX);

    // The grants: five transactions of 20 grantees, before the day's vote
    // scan starts, so all take D = DAY and settle together; each ends within
    // 366 days (owner rule R2).
    let mut ids = vec![];
    for (t, chunk) in photographers.chunks(per_tx).enumerate() {
        let tx = [0x70 + t as u8; 32];
        let body = PtdhGrant {
            scope: super::GrantScope { waves: vec![W_PHOTO], ..Default::default() },
            end_day: DAY + 30,
            grantees: chunk.iter().map(|(p, _)| PtdhGrantee { kind: holder::PRINCIPAL, id: *p }).collect(),
            amounts: vec![10_000],
        };
        let res = run_tx(&mut w, &params, (G, GW), tx, |s, c| crate::handlers::ptdh::grant(s, c, &body));
        assert_eq!(res, Ok(()));
        ids.extend((0..chunk.len() as u32).map(|i| chain_tx::ids::object_id(&tx, i, chain_tx::ids::kind::PTDH_GRANT)));
    }
    assert_eq!(ids.len(), 100);
    // At once: g's weight leaves the photo wave and stays whole in the
    // Memes; no photographer holds the grant yet.
    let (p0, p1) = (photographers[0], photographers[1]);
    assert_eq!((credit(&w, &G, &D_PHOTO), credit(&w, &G, &d2), credit(&w, &G, &D_MEMES)), (0, 0, 1_000_000));
    assert_eq!(credit(&w, &p0.0, &D_PHOTO), 500);
    // No settle before the day's vote scan has finished: the grants wait.
    settle(&mut w, &params);
    assert_eq!(credit(&w, &p0.0, &D_PHOTO), 500, "held back until the vote scan");
    // The day's vote scan finishes; the settle after it activates all 100.
    vote_scan_finished(&mut w, DAY);
    settle(&mut w, &params);
    for (p, _) in &photographers {
        assert_eq!((credit(&w, p, &D_PHOTO), credit(&w, p, &d2), credit(&w, p, &D_MEMES)), (10_500, 10_500, 500));
    }
    assert_eq!((credit(&w, &G, &D_PHOTO), credit(&w, &G, &D_MEMES)), (0, 1_000_000));
    // Through VOTE_SET too.
    let mut o = Overlay::new(&w.s);
    assert_eq!(vote(&w, &mut o, p0.0, p0.1, &params, (D_PHOTO, E_PHOTO), 10_501).0, over());
    assert_eq!(vote(&w, &mut o, p0.0, p0.1, &params, (D_PHOTO, E_PHOTO), 10_500).0, Ok(()));
    assert_eq!(vote(&w, &mut o, G, GW, &params, (D_PHOTO, E_PHOTO), 1).0, over());
    assert_eq!(vote(&w, &mut o, G, GW, &params, (D_MEMES, E_MEMES), 1_000_000).0, Ok(()));
    drop(o);

    // A grantee revokes: its weight goes at once; g's comes back after the
    // next vote scan, held until then.
    let revoke = PtdhRevoke { grant_ids: vec![ids[0]] };
    let res = run_tx(&mut w, &params, p0, [0x7a; 32], |s, c| crate::handlers::ptdh::revoke(s, c, &revoke));
    assert_eq!(res, Ok(()));
    assert_eq!(credit(&w, &p0.0, &D_PHOTO), 500);
    assert_eq!(credit(&w, &G, &D_PHOTO), 0, "held until the settle");
    // Day DAY's scan had finished, so the revoke settles after the next
    // day's (D = M + 1): a settle now changes nothing.
    settle(&mut w, &params);
    assert_eq!(credit(&w, &G, &D_PHOTO), 0, "still held");
    w.advance(DAY + 1);
    vote_scan_finished(&mut w, DAY + 1);
    settle(&mut w, &params);
    assert_eq!(credit(&w, &G, &D_PHOTO), 10_000);
    assert!(!records::exists(&w.s, &keys::ptdh_grant(&ids[0])).unwrap(), "the revoked grant leaves state");

    // The grantor gives the second photographer's grant an end day: it
    // lapses when that day's grant scan reaches it.
    let end = PtdhEndSet { grant_id: ids[1], end_day: DAY + 2 };
    let res = run_tx(&mut w, &params, (G, GW), [0x7b; 32], |s, c| crate::handlers::ptdh::end_set(s, c, &end));
    assert_eq!(res, Ok(()));
    assert_eq!(credit(&w, &p1.0, &D_PHOTO), 10_500, "live until its day");
    w.advance(DAY + 2);
    grant_scan(&mut w, &params);
    assert_eq!(credit(&w, &p1.0, &D_PHOTO), 500, "its in leaves at the lapse");
    assert_eq!(credit(&w, &G, &D_PHOTO), 10_000, "its out held until the next settle");
    vote_scan_finished(&mut w, DAY + 2);
    settle(&mut w, &params);
    assert_eq!((credit(&w, &G, &D_PHOTO), credit(&w, &G, &D_MEMES)), (20_000, 1_000_000));
    assert!(!records::exists(&w.s, &keys::ptdh_grant(&ids[1])).unwrap(), "the ended grant leaves state");
    for (p, _) in &photographers[2..] {
        assert_eq!(credit(&w, p, &D_PHOTO), 10_500);
    }
}
