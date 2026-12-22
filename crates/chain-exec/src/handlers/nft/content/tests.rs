//! Rule version 18's content changes: each check in order with its code and
//! detail, each effect and event, the mode in force before and after a
//! freeze's time, and the work a standing cancel adds.

use super::super::{class_add, creator_accept, mint, work_create};
use super::*;
use crate::handlers::testkit::*;
use crate::meter::Meter;
use crate::numbers;
use crate::params::{Block, Params};
use crate::typed::{AddressBinding, BoundAt, IdentityImport, NftClass, Principal};
use chain_state::{Overlay, State};
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::nft_ops::{
    self as no, gift, recipient, resale_base, role, sale, supply, tier, ClassAdd, CreatorAccept, MintEntry, NftMint,
    PowerTerm, ResaleTerms, Rights, Share, WorkCreate,
};
use chain_tx::ops::Op;
use chain_tx::rules::Rules;

/// Another identity, Q, a creator of the work, with its wallet QW; a second
/// wallet of each, P2 and Q2; and BOB, a wallet of no identity.
const Q: B32 = [0xb2; 32];
const QW: [u8; 20] = [0xb2; 20];
const P2: [u8; 20] = [0xa3; 20];
const Q2: [u8; 20] = [0xb3; 20];
const BOB: [u8; 20] = [0xb0; 20];
const ROOT: B32 = [0x6c; 32];
const MANIFEST: B32 = [0x6d; 32];
const T0: u64 = BLOCK.time_ms;
const WEEK: u64 = 7 * DAY_MS;
/// EDIT, as an event's `n`.
const EDIT: u64 = power::EDIT as u64;

/// When an act sent at `t` takes effect, the work's delay of 7 days on,
/// as an event's `v`.
fn ends(t: u64) -> u128 {
    (t + WEEK).into()
}

/// Rule version 12's NFT with the content changes in force.
fn params() -> Params {
    Params::new(chain_tx::content::opened(Rules::nft_preview([0; 32])))
}

fn w(a: &[u8; 20]) -> B32 {
    address_word(a)
}

/// P with ADDR and P2, Q with QW and Q2, each wallet signed.
fn world() -> State {
    let mut s = state();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    typed::put(&mut s, &keys::principal(&Q), &Principal { handle: "bob_2".into(), ..principal() }).unwrap();
    for (p, a, i) in [(P, P2, 1), (Q, QW, 0), (Q, Q2, 1)] {
        let bound = AddressBinding { principal_id: p, via: 1, ..Default::default() };
        typed::put(&mut s, &keys::address_binding(&a), &bound).unwrap();
        typed::put(&mut s, &keys::bound_at(&p, i), &BoundAt { address: a }).unwrap();
    }
    numbers::assign(&mut s, numbers::kind::ASSET, &ZERO32, &ids::asset_fake6529(), 0).unwrap();
    for a in [ADDR, P2, QW, Q2] {
        records::write(&mut s, &keys::receivable(&a), vec![]).unwrap();
    }
    s
}

fn by(p: B32, a: [u8; 20]) -> (TxHeader, Signer) {
    (TxHeader { principal: p, key_type: 1, key_id: w(&a), ..TxHeader::default() }, Signer::Wallet { address: a })
}

fn zero(a: [u8; 20]) -> (TxHeader, Signer) {
    (
        TxHeader { principal: ZERO32, key_type: 1, key_id: w(&a), ..TxHeader::default() },
        Signer::PreIdentity { address: a },
    )
}

type Run<'s> = Overlay<'s, State>;

/// Runs `f` as `who` at time `t` under `p`.
fn at<T>(
    o: &mut Run<'_>,
    who: (TxHeader, Signer),
    t: u64,
    p: &Params,
    f: impl Fn(&mut Run<'_>, &Cx<'_>) -> Result<T, Fail>,
) -> Result<T, Fail> {
    let (h, sg) = who;
    let block = Block { time_ms: t, ..BLOCK };
    f(o, &Cx { block: &block, ..cx(&h, &sg, p) })
}

fn share(a: [u8; 20]) -> Share {
    Share { recipient_kind: recipient::ADDRESS, recipient: w(&a), bps: 10_000 }
}

/// A PROPOSE work of P and Q whose EDIT power its primary creator, P, holds.
fn work_body() -> WorkCreate {
    let term = |power| PowerTerm { power, holder: no::holder::CREATOR, rule: no::rule::PRIMARY };
    WorkCreate {
        creators: vec![P, Q],
        content_root: ROOT,
        manifest_hash: MANIFEST,
        storage_grade: 1,
        mutability: no::mutability::PROPOSE,
        conservation_tier: tier::CONSERVATION_WAIVED,
        rights: Rights { basis: 1, ..Rights::default() },
        powers: vec![term(power::MINT), term(power::ADD_CLASS), term(power::EDIT)],
        delay_days: 7,
        primary_split: vec![share(ADDR)],
        resale_split: vec![share(ADDR)],
        ..WorkCreate::default()
    }
}

fn class_body(work_id: B32, numbered: bool) -> ClassAdd {
    ClassAdd {
        work_id,
        role: role::EDITION,
        variation: 1,
        supply_rule: supply::FIXED,
        cap: if numbered { 10 } else { 1_000 },
        numbering: if numbered { numbering::AT_MINT } else { numbering::NONE },
        binding: 1,
        sale_handler: sale::NONE,
        gift_rule: gift::FREE,
        resale: ResaleTerms { base: resale_base::GAIN, rate_bps: 500, ..ResaleTerms::default() },
        ..ClassAdd::default()
    }
}

fn work_id() -> B32 {
    ids::object_id(&TX_ID, 0, ids::kind::WORK)
}

/// The world with the work made and, where `open`, opened by both creators
/// with five pooled units of class 1 and unit 1 of class 2 minted to ADDR.
fn with_work(open: bool) -> (State, B32) {
    let (s, p) = (world(), params());
    let mut o = Overlay::new(&s);
    let id = work_id();
    at(&mut o, by(P, ADDR), T0, &p, |s, c| work_create(s, c, &work_body())).unwrap();
    for numbered in [false, true] {
        at(&mut o, by(P, ADDR), T0, &p, |s, c| class_add(s, c, &class_body(id, numbered))).unwrap();
    }
    if open {
        let yes = CreatorAccept {
            work_id: id,
            manifest_hash: MANIFEST,
            class_count: 2,
            floor: no::floor::ALWAYS_RECORDED,
            accept: no::accept::ACCEPT,
        };
        for (q, a) in [(P, ADDR), (Q, QW)] {
            at(&mut o, by(q, a), T0, &p, |s, c| creator_accept(s, c, &yes)).unwrap();
        }
        for (class_index, quantity) in [(1, 5), (2, 1)] {
            let entry = MintEntry { recipient_kind: recipient::ADDRESS, recipient: w(&ADDR), quantity };
            let body = NftMint { work_id: id, class_index, mints: vec![entry], ..NftMint::default() };
            at(&mut o, by(P, ADDR), T0, &p, |s, c| mint(s, c, &body)).unwrap();
        }
    }
    let d = o.into_diff();
    let mut after = s.copy_full();
    after.apply(&d).unwrap();
    (after, id)
}

fn work_of<V: StateView>(v: &V, id: &B32) -> Work {
    typed::get::<Work, _>(v, &keys::work(id)).unwrap()
}

fn edit_entry<V: StateView>(v: &V, id: &B32) -> typed::Power {
    let cov = typed::get::<typed::Covenant, _>(v, &keys::covenant(id)).unwrap();
    cov.powers.into_iter().find(|x| x.power == power::EDIT).unwrap()
}

fn offer(id: B32) -> ContentSet {
    ContentSet {
        work_id: id,
        act: act::OFFER,
        manifest_hash: [0x71; 32],
        content_root: [0x72; 32],
        content_cid: vec![],
        note_hash: [0x73; 32],
    }
}

fn freeze(id: B32) -> ContentSet {
    ContentSet { work_id: id, act: act::FREEZE, ..ContentSet::default() }
}

fn renounce(id: B32, creator: u8) -> PowerRenounce {
    PowerRenounce { object_kind: object_kind::WORK, object_id: id, power: power::EDIT, creator }
}

fn cancel(id: B32, slot: u8, index: u8, creator: u8) -> PowerCancel {
    PowerCancel { object_kind: object_kind::WORK, object_id: id, slot, index, creator }
}

fn accept(id: B32, class_index: u8, serial: u64, version: u32) -> ContentAccept {
    ContentAccept { work_id: id, class_index, serial, version }
}

fn set(o: &mut Run<'_>, who: (TxHeader, Signer), t: u64, b: ContentSet) -> Result<(), Fail> {
    at(o, who, t, &params(), |s, c| content_set(s, c, &b))
}

fn rn(o: &mut Run<'_>, who: (TxHeader, Signer), t: u64, b: PowerRenounce) -> Result<(), Fail> {
    at(o, who, t, &params(), |s, c| power_renounce(s, c, &b))
}

fn cn(o: &mut Run<'_>, who: (TxHeader, Signer), t: u64, b: PowerCancel) -> Result<(), Fail> {
    at(o, who, t, &params(), |s, c| power_cancel(s, c, &b))
}

fn ac(o: &mut Run<'_>, who: (TxHeader, Signer), t: u64, b: ContentAccept) -> Result<(), Fail> {
    at(o, who, t, &params(), |s, c| content_accept(s, c, &b))
}

fn fail(code: u16, field: u32) -> Result<(), Fail> {
    Err(Fail::field(code, field))
}

fn stops(r: Result<(), Fail>) -> bool {
    matches!(r, Err(Fail::Stop(_)))
}

#[test]
fn an_offer_writes_the_next_version_and_moves_nothing_else() {
    let (s, id) = with_work(true);
    let mut o = Overlay::new(&s);
    let before = work_of(&o, &id);
    assert_eq!(set(&mut o, by(P, ADDR), T0, offer(id)), Ok(()));
    let v = typed::get::<ContentVersion, _>(&o, &keys::content_version(&id, 2)).unwrap();
    let want = ContentVersion {
        manifest_hash: [0x71; 32],
        content_root: [0x72; 32],
        content_cid: vec![],
        note_hash: [0x73; 32],
        offered_by: P,
        offered_ms: T0,
    };
    assert_eq!(v, want);
    assert_eq!(typed::get::<Care, _>(&o, &keys::care(&id)).unwrap(), Care { offers: 1, ..Care::default() });
    // Version 1 stays the Work's own, and its contentVersion stays 1.
    let after = work_of(&o, &id);
    let root = event_root(&before.provenance_root, event::CONTENT_OFFERED, T0, &TX_ID, &P, &[0x71; 32], 2, 0);
    assert_eq!(after, Work { provenance_root: root, ..before });
    assert_eq!((after.manifest_hash, after.content_root, after.content_version), (MANIFEST, ROOT, 1));
    // The next offer waits the gap: a millisecond early, then on time.
    assert_eq!(set(&mut o, by(P, ADDR), T0 + OFFER_GAP_MS - 1, offer(id)), fail(codes::OFFER_EARLY, 1));
    assert_eq!(set(&mut o, by(P, ADDR), T0 + OFFER_GAP_MS, offer(id)), Ok(()));
    assert!(records::exists(&o, &keys::content_version(&id, 3)).unwrap());
    assert_eq!(typed::get::<Care, _>(&o, &keys::care(&id)).unwrap().offers, 2);
}

#[test]
fn content_set_checks_in_order() {
    let (s, id) = with_work(true);
    let mut o = Overlay::new(&s);
    // A signer step 5 refuses stops the block; an act not open is 0x010A.
    assert!(stops(set(&mut o, zero(ADDR), T0, offer(id))));
    assert_eq!(set(&mut o, by(P, ADDR), T0, ContentSet { act: 3, ..offer(id) }), fail(codes::BAD_ENUM, 2));
    // 3: the work.
    assert_eq!(set(&mut o, by(P, ADDR), T0, offer([9; 32])), fail(codes::NOT_FOUND, 1));
    let mut other = params();
    other.rules.currency_asset = [0x99; 32];
    let old = at(&mut o, by(P, ADDR), T0, &other, |s, c| content_set(s, c, &offer(id)));
    assert_eq!(old, fail(codes::WORK_RETIRED, 1));
    let (draft, did) = with_work(false);
    let mut d = Overlay::new(&draft);
    assert_eq!(set(&mut d, by(P, ADDR), T0, offer(did)), fail(codes::WORK_NOT_OPEN, 1));
    // 4: EDIT's holder alone, from any of its wallets.
    assert_eq!(set(&mut o, by(Q, QW), T0, offer(id)), fail(codes::POWER_NOT_HELD, 1));
    assert_eq!(set(&mut o, by(P, P2), T0, offer(id)), Ok(()));
    // 5: the versions' bound: the latest is offers + 1, below 64 to offer.
    let mut full = Overlay::new(&s);
    typed::put(&mut full, &keys::care(&id), &Care { offers: 62, ..Care::default() }).unwrap();
    let last = ContentVersion { offered_ms: T0 - OFFER_GAP_MS, ..ContentVersion::default() };
    typed::put(&mut full, &keys::content_version(&id, 63), &last).unwrap();
    assert_eq!(set(&mut full, by(P, ADDR), T0, offer(id)), Ok(()), "version 64, the last");
    assert_eq!(set(&mut full, by(P, ADDR), T0 + WEEK, offer(id)), fail(codes::LIMIT, 1));
    assert_eq!(MAX_VERSIONS, 64);
}

#[test]
fn a_freeze_takes_effect_after_the_delay_and_ends_the_offers() {
    let (s, id) = with_work(true);
    let mut o = Overlay::new(&s);
    let before = work_of(&o, &id);
    assert_eq!(set(&mut o, by(P, ADDR), T0, freeze(id)), Ok(()));
    let after = work_of(&o, &id);
    let root = event_root(&before.provenance_root, event::MODE_FREEZING, T0, &TX_ID, &P, &ZERO32, 0, ends(T0));
    let want = Work {
        next_mutability: no::mutability::FROZEN,
        next_mutability_ms: T0 + WEEK,
        mode_act_by: P,
        mode_act_wallet: w(&ADDR),
        provenance_root: root,
        ..before
    };
    assert_eq!(after, want);
    assert_eq!(after.mutability, no::mutability::PROPOSE, "the stored mode stays");
    // A second freeze while one is pending: 0x100C. Until its time the work
    // is PROPOSE: an offer and an acceptance pass.
    assert_eq!(set(&mut o, by(P, ADDR), T0 + 1, freeze(id)), fail(codes::NO_CHANGE, 1));
    assert_eq!(set(&mut o, by(P, ADDR), T0 + WEEK - 1, offer(id)), Ok(()));
    assert_eq!(ac(&mut o, zero(ADDR), T0 + WEEK - 1, accept(id, 1, 0, 2)), Ok(()));
    // From its time the mode in force is FROZEN: no offer, freeze or
    // acceptance, and nothing was written when it came.
    assert_eq!(set(&mut o, by(P, ADDR), T0 + WEEK, offer(id)), fail(codes::MODE_RULE, 1));
    assert_eq!(set(&mut o, by(P, ADDR), T0 + WEEK, freeze(id)), fail(codes::MODE_RULE, 1));
    assert_eq!(ac(&mut o, zero(ADDR), T0 + WEEK, accept(id, 2, 1, 2)), fail(codes::MODE_RULE, 1));
    // A FROZEN work: its EDIT holder's freeze and offer meet the mode.
    let mut f = Overlay::new(&s);
    let frozen = Work { mutability: no::mutability::FROZEN, ..work_of(&f, &id) };
    typed::put(&mut f, &keys::work(&id), &frozen).unwrap();
    assert_eq!(set(&mut f, by(P, ADDR), T0, freeze(id)), fail(codes::MODE_RULE, 1));
    assert_eq!(set(&mut f, by(P, ADDR), T0, offer(id)), fail(codes::MODE_RULE, 1));
}

#[test]
fn a_renounce_on_the_holders_path() {
    let (s, id) = with_work(true);
    let mut o = Overlay::new(&s);
    let before = work_of(&o, &id);
    assert_eq!(rn(&mut o, by(P, ADDR), T0, renounce(id, HOLDER_PATH)), Ok(()));
    let e = edit_entry(&o, &id);
    assert_eq!((e.ends_ms, e.act_by, e.act_wallet, e.standing_ends_ms), (T0 + WEEK, P, w(&ADDR), 0));
    let root = event_root(&before.provenance_root, event::POWER_ENDING, T0, &TX_ID, &P, &ZERO32, EDIT, ends(T0));
    assert_eq!(work_of(&o, &id).provenance_root, root);
    // Its own ending once: 0x100C; another creator's standing path is not
    // refused by it.
    assert_eq!(rn(&mut o, by(P, P2), T0, renounce(id, HOLDER_PATH)), fail(codes::NO_CHANGE, 3));
    assert_eq!(rn(&mut o, by(Q, QW), T0 + 1, renounce(id, 1)), Ok(()));
    // Until its time the power holds; from it, nothing names EDIT.
    assert_eq!(set(&mut o, by(P, ADDR), T0 + WEEK - 1, offer(id)), Ok(()));
    assert_eq!(set(&mut o, by(P, ADDR), T0 + WEEK, freeze(id)), fail(codes::POWER_NOT_HELD, 1));
    assert_eq!(rn(&mut o, by(Q, Q2), T0 + WEEK, renounce(id, 0)), fail(codes::POWER_NOT_HELD, 3));
}

#[test]
fn power_renounce_checks_in_order() {
    let (s, id) = with_work(true);
    let mut o = Overlay::new(&s);
    assert!(stops(rn(&mut o, zero(ADDR), T0, renounce(id, HOLDER_PATH))));
    // Values rule version 18 does not open.
    let kind = PowerRenounce { object_kind: object_kind::COLLECTION, ..renounce(id, HOLDER_PATH) };
    assert_eq!(rn(&mut o, by(P, ADDR), T0, kind), fail(codes::BAD_ENUM, 1));
    let royalty = PowerRenounce { power: power::ROYALTY, ..renounce(id, HOLDER_PATH) };
    assert_eq!(rn(&mut o, by(P, ADDR), T0, royalty), fail(codes::BAD_ENUM, 3));
    // 3: the work, by field 2.
    assert_eq!(rn(&mut o, by(P, ADDR), T0, renounce([9; 32], HOLDER_PATH)), fail(codes::NOT_FOUND, 2));
    let (draft, did) = with_work(false);
    let mut d = Overlay::new(&draft);
    assert_eq!(rn(&mut d, by(P, ADDR), T0, renounce(did, HOLDER_PATH)), fail(codes::WORK_NOT_OPEN, 2));
    let mut other = params();
    other.rules.currency_asset = [0x99; 32];
    let b = renounce(id, HOLDER_PATH);
    assert_eq!(at(&mut o, by(P, ADDR), T0, &other, |s, c| power_renounce(s, c, &b)), fail(codes::WORK_RETIRED, 2));
    // 4: a work with no EDIT listed.
    let mut none = Overlay::new(&s);
    let mut cov = typed::get::<typed::Covenant, _>(&none, &keys::covenant(&id)).unwrap();
    cov.powers.retain(|x| x.power != power::EDIT);
    typed::put(&mut none, &keys::covenant(&id), &cov).unwrap();
    assert_eq!(rn(&mut none, by(P, ADDR), T0, renounce(id, HOLDER_PATH)), fail(codes::POWER_NOT_HELD, 3));
    // The holder's path is the holder's; Q is a creator, not the holder.
    assert_eq!(rn(&mut o, by(Q, QW), T0, renounce(id, HOLDER_PATH)), fail(codes::POWER_NOT_HELD, 3));
    // The standing path: creators[i] is p's; i past the list is no one's.
    assert_eq!(rn(&mut o, by(Q, QW), T0, renounce(id, 0)), fail(codes::NOT_AUTHORIZED_FOR_OBJECT, 4));
    assert_eq!(rn(&mut o, by(Q, QW), T0, renounce(id, 2)), fail(codes::NOT_AUTHORIZED_FOR_OBJECT, 4));
    assert_eq!(rn(&mut o, by(P, ADDR), T0, renounce(id, 7)), fail(codes::NOT_AUTHORIZED_FOR_OBJECT, 4));
}

#[test]
fn a_creators_standing_renounce_has_its_own_ending() {
    let (s, id) = with_work(true);
    let mut o = Overlay::new(&s);
    let before = work_of(&o, &id);
    // Q, a creator that does not hold EDIT, renounces it.
    assert_eq!(rn(&mut o, by(Q, QW), T0, renounce(id, 1)), Ok(()));
    let st = typed::get::<Standing, _>(&o, &keys::standing(&id, power::EDIT, 1)).unwrap();
    assert_eq!(st, Standing { ends_ms: T0 + WEEK, act_wallet: w(&QW) });
    let e = edit_entry(&o, &id);
    assert_eq!((e.ends_ms, e.standing_ends_ms), (0, T0 + WEEK), "the holder's own ending is untouched");
    let root = event_root(&before.provenance_root, event::POWER_ENDING, T0, &TX_ID, &Q, &ZERO32, EDIT, ends(T0));
    assert_eq!(work_of(&o, &id).provenance_root, root);
    // Once a creator: 0x100C, whichever wallet.
    assert_eq!(rn(&mut o, by(Q, Q2), T0, renounce(id, 1)), fail(codes::NO_CHANGE, 4));
    // P, the holder, may use its own standing right too: the earlier ending
    // of the two stands.
    assert_eq!(rn(&mut o, by(P, ADDR), T0 + DAY_MS, renounce(id, 0)), Ok(()));
    assert_eq!(edit_entry(&o, &id).standing_ends_ms, T0 + WEEK);
    // The power ends at the earliest ending reached.
    assert_eq!(set(&mut o, by(P, ADDR), T0 + WEEK - 1, offer(id)), Ok(()));
    assert_eq!(set(&mut o, by(P, ADDR), T0 + WEEK, freeze(id)), fail(codes::POWER_NOT_HELD, 1));
}

#[test]
fn a_cancel_from_another_wallet_restores_the_holders_power() {
    let (s, id) = with_work(true);
    let mut o = Overlay::new(&s);
    let entry = edit_entry(&o, &id);
    assert_eq!(rn(&mut o, by(P, ADDR), T0, renounce(id, HOLDER_PATH)), Ok(()));
    let before = work_of(&o, &id);
    // 6: not from the act's own wallet; 5: only by its sender.
    let b = cancel(id, slot::POWER, power::EDIT, HOLDER_PATH);
    assert_eq!(cn(&mut o, by(P, ADDR), T0 + 1, b.clone()), fail(codes::CANCEL_SAME_WALLET, 0));
    assert_eq!(cn(&mut o, by(Q, QW), T0 + 1, b.clone()), fail(codes::NOT_AUTHORIZED_FOR_OBJECT, 2));
    assert_eq!(cn(&mut o, by(P, P2), T0 + 1, b.clone()), Ok(()));
    assert_eq!(edit_entry(&o, &id), entry, "endsMs, actBy and actWallet back to zero");
    let root = event_root(&before.provenance_root, event::ACT_CANCELLED, T0 + 1, &TX_ID, &P, &ZERO32, 256 + EDIT, 255);
    assert_eq!(work_of(&o, &id).provenance_root, root);
    // 4: nothing pending now, nor once an ending has been reached.
    assert_eq!(cn(&mut o, by(P, P2), T0 + 2, b.clone()), fail(codes::ACT_NOT_PENDING, 4));
    assert_eq!(rn(&mut o, by(P, ADDR), T0 + 2, renounce(id, HOLDER_PATH)), Ok(()));
    assert_eq!(cn(&mut o, by(P, P2), T0 + 2 + WEEK, b), fail(codes::ACT_NOT_PENDING, 4));
}

#[test]
fn a_standing_cancel_reads_the_other_creators_and_keeps_their_endings() {
    let (s, id) = with_work(true);
    let mut o = Overlay::new(&s);
    assert_eq!(rn(&mut o, by(P, ADDR), T0, renounce(id, 0)), Ok(()));
    assert_eq!(rn(&mut o, by(Q, QW), T0 + DAY_MS, renounce(id, 1)), Ok(()));
    assert_eq!(edit_entry(&o, &id).standing_ends_ms, T0 + WEEK);
    // P cancels its own from P2: Q's ending is left. Its own Standing
    // record and the one other creator's are read, both present.
    let m = Meter::unlimited();
    let b = cancel(id, slot::POWER, power::EDIT, 0);
    let p = params();
    let (h, sg) = by(P, P2);
    let block = Block { time_ms: T0 + 2, ..BLOCK };
    let c = Cx { block: &block, meter: &m, ..cx(&h, &sg, &p) };
    assert_eq!(power_cancel(&mut o, &c, &b), Ok(()));
    assert_eq!(m.op_work(), 2 * p.prices().read());
    assert!(!records::exists(&o, &keys::standing(&id, power::EDIT, 0)).unwrap());
    assert_eq!(edit_entry(&o, &id).standing_ends_ms, T0 + DAY_MS + WEEK);
    // Q's own: only Q cancels it, from a wallet other than QW; then none is
    // left.
    let q = cancel(id, slot::POWER, power::EDIT, 1);
    assert_eq!(cn(&mut o, by(P, P2), T0 + 3, q.clone()), fail(codes::NOT_AUTHORIZED_FOR_OBJECT, 2));
    assert_eq!(cn(&mut o, by(Q, QW), T0 + 3, q.clone()), fail(codes::CANCEL_SAME_WALLET, 0));
    assert_eq!(cn(&mut o, by(Q, Q2), T0 + 3, q.clone()), Ok(()));
    assert_eq!(edit_entry(&o, &id).standing_ends_ms, 0);
    // A creator with no Standing record, or past the list: nothing pending.
    assert_eq!(cn(&mut o, by(Q, Q2), T0 + 4, q), fail(codes::ACT_NOT_PENDING, 4));
    let past = cancel(id, slot::POWER, power::EDIT, 9);
    assert_eq!(cn(&mut o, by(Q, Q2), T0 + 4, past), fail(codes::ACT_NOT_PENDING, 4));
    // A Standing record of a power the Covenant doesn't list: nothing
    // pending either.
    let mut u = Overlay::new(&s);
    assert_eq!(rn(&mut u, by(P, ADDR), T0, renounce(id, 0)), Ok(()));
    let mut cov = typed::get::<typed::Covenant, _>(&u, &keys::covenant(&id)).unwrap();
    cov.powers.retain(|x| x.power != power::EDIT);
    typed::put(&mut u, &keys::covenant(&id), &cov).unwrap();
    let unlisted = cancel(id, slot::POWER, power::EDIT, 0);
    assert_eq!(cn(&mut u, by(P, P2), T0 + 1, unlisted), fail(codes::ACT_NOT_PENDING, 4));
}

#[test]
fn a_freezes_cancel_and_the_cancels_shut_values() {
    let (s, id) = with_work(true);
    let mut o = Overlay::new(&s);
    let b = cancel(id, slot::MODE_FREEZE, 0, HOLDER_PATH);
    assert_eq!(cn(&mut o, by(P, P2), T0, b.clone()), fail(codes::ACT_NOT_PENDING, 4));
    let before = work_of(&o, &id);
    assert_eq!(set(&mut o, by(P, ADDR), T0, freeze(id)), Ok(()));
    assert_eq!(cn(&mut o, by(P, ADDR), T0 + 1, b.clone()), fail(codes::CANCEL_SAME_WALLET, 0));
    assert_eq!(cn(&mut o, by(Q, QW), T0 + 1, b.clone()), fail(codes::NOT_AUTHORIZED_FOR_OBJECT, 2));
    let pending = work_of(&o, &id);
    assert_eq!(cn(&mut o, by(P, P2), T0 + 1, b.clone()), Ok(()));
    let root = event_root(&pending.provenance_root, event::ACT_CANCELLED, T0 + 1, &TX_ID, &P, &ZERO32, 6 * 256, 255);
    assert_eq!(work_of(&o, &id), Work { provenance_root: root, ..before });
    // Matured, it is no longer pending.
    assert_eq!(set(&mut o, by(P, ADDR), T0 + 2, freeze(id)), Ok(()));
    assert_eq!(cn(&mut o, by(P, P2), T0 + 2 + WEEK, b), fail(codes::ACT_NOT_PENDING, 4));
    // The values rule version 18 does not open, and the work by field 2.
    let edit = cancel(id, slot::POWER, power::EDIT, HOLDER_PATH);
    assert!(stops(cn(&mut o, zero(P2), T0, edit.clone())));
    let kind = PowerCancel { object_kind: object_kind::COLLECTION, ..edit };
    assert_eq!(cn(&mut o, by(P, P2), T0, kind), fail(codes::BAD_ENUM, 1));
    for sl in [slot::CLASS_CLOSE, slot::CONTROL_OFFER, slot::RESALE, slot::LICENSE_WIDEN] {
        assert_eq!(cn(&mut o, by(P, P2), T0, cancel(id, sl, 0, HOLDER_PATH)), fail(codes::BAD_ENUM, 3), "slot {sl}");
    }
    let royalty = cancel(id, slot::POWER, power::ROYALTY, HOLDER_PATH);
    assert_eq!(cn(&mut o, by(P, P2), T0, royalty), fail(codes::BAD_ENUM, 4));
    let nowhere = cancel([9; 32], slot::MODE_FREEZE, 0, HOLDER_PATH);
    assert_eq!(cn(&mut o, by(P, P2), T0, nowhere), fail(codes::NOT_FOUND, 2));
}

#[test]
fn a_pooled_acceptance_is_the_holding_wallets() {
    let (s, id) = with_work(true);
    let mut o = Overlay::new(&s);
    // Before any offer the latest is 1: nothing to take.
    assert_eq!(ac(&mut o, zero(ADDR), T0, accept(id, 1, 0, 2)), fail(codes::VERSION_RANGE, 4));
    assert_eq!(set(&mut o, by(P, ADDR), T0, offer(id)), Ok(()));
    let before = work_of(&o, &id);
    assert_eq!(ac(&mut o, zero(ADDR), T0, accept(id, 1, 0, 3)), fail(codes::VERSION_RANGE, 4), "past the latest");
    assert_eq!(ac(&mut o, zero(ADDR), T0, accept(id, 1, 0, 2)), Ok(()));
    let k = keys::holding_version(&id, 1, &w(&ADDR));
    assert_eq!(typed::get::<HoldingVersion, _>(&o, &k).unwrap(), HoldingVersion { version: 2 });
    let root = event_root(&before.provenance_root, event::CONTENT_ACCEPTED, T0, &TX_ID, &w(&ADDR), &ZERO32, 1, 2);
    assert_eq!(work_of(&o, &id).provenance_root, root);
    // Not again, nor back; a wallet with none of the class's units: 0x3405.
    assert_eq!(ac(&mut o, zero(ADDR), T0, accept(id, 1, 0, 2)), fail(codes::VERSION_RANGE, 4));
    assert_eq!(ac(&mut o, zero(BOB), T0, accept(id, 1, 0, 2)), fail(codes::INSUFFICIENT_HOLDING, 2));
    // Serial 0 in a numbered class: 0x341A, field 3. Only a class numbered
    // NONE has pooled units, so one numbered on claim is refused too.
    assert_eq!(ac(&mut o, zero(ADDR), T0, accept(id, 2, 0, 2)), fail(codes::UNIT_STATE, 3));
    let k = keys::nft_class(&id, 1);
    let class = typed::get::<NftClass, _>(&o, &k).unwrap();
    typed::put(&mut o, &k, &NftClass { numbering: numbering::ON_CLAIM, ..class }).unwrap();
    assert_eq!(ac(&mut o, zero(ADDR), T0, accept(id, 1, 0, 2)), fail(codes::UNIT_STATE, 3));
}

#[test]
fn a_units_acceptance_and_its_checks_in_order() {
    let (s, id) = with_work(true);
    let mut o = Overlay::new(&s);
    assert_eq!(set(&mut o, by(P, ADDR), T0, offer(id)), Ok(()));
    // A principal signs none: step 5 refused it, so the block stops.
    assert!(stops(ac(&mut o, by(P, ADDR), T0, accept(id, 2, 1, 2))));
    // 3: the work, then its mode, then the class.
    assert_eq!(ac(&mut o, zero(ADDR), T0, accept([9; 32], 2, 1, 2)), fail(codes::NOT_FOUND, 1));
    assert_eq!(ac(&mut o, zero(ADDR), T0, accept(id, 3, 1, 2)), fail(codes::NOT_FOUND, 2));
    // 4: the unit exists, is HELD and clear of bits 1 to 15, and is the
    // signing wallet's.
    assert_eq!(ac(&mut o, zero(ADDR), T0, accept(id, 2, 2, 2)), fail(codes::NOT_FOUND, 3));
    assert_eq!(ac(&mut o, zero(BOB), T0, accept(id, 2, 1, 2)), fail(codes::NOT_AUTHORIZED_FOR_OBJECT, 3));
    let k = keys::unit(&id, 2, 1);
    let u = typed::get::<Unit, _>(&o, &k).unwrap();
    assert_eq!(u.content_version, 0, "a unit has 0 from its mint, read as 1");
    for flags in [Unit::UNPLACED, 1 << 2, 1 << 15] {
        let mut l = Overlay::new(&s);
        typed::put(&mut l, &k, &Unit { flags, ..u.clone() }).unwrap();
        assert_eq!(set(&mut l, by(P, ADDR), T0, offer(id)), Ok(()));
        assert_eq!(ac(&mut l, zero(ADDR), T0, accept(id, 2, 1, 2)), fail(codes::UNIT_STATE, 3), "flags {flags:#x}");
    }
    let mut pending = Overlay::new(&s);
    typed::put(&mut pending, &k, &Unit { status: Unit::PENDING, ..u.clone() }).unwrap();
    assert_eq!(set(&mut pending, by(P, ADDR), T0, offer(id)), Ok(()));
    assert_eq!(ac(&mut pending, zero(ADDR), T0, accept(id, 2, 1, 2)), fail(codes::UNIT_STATE, 3));
    // The unit at its first holder's wallet keeps its primary mark, bit 0,
    // and takes the version; the unit's own root takes the event.
    assert_eq!(u.flags & Unit::PRIMARY_PENDING, Unit::PRIMARY_PENDING);
    assert_eq!(ac(&mut o, zero(ADDR), T0, accept(id, 2, 1, 2)), Ok(()));
    let after = typed::get::<Unit, _>(&o, &k).unwrap();
    let root = event_root(&u.history_root, event::CONTENT_ACCEPTED, T0, &TX_ID, &w(&ADDR), &ZERO32, 0, 2);
    assert_eq!(after, Unit { content_version: 2, history_root: root, ..u });
    assert_eq!(ac(&mut o, zero(ADDR), T0, accept(id, 2, 1, 2)), fail(codes::VERSION_RANGE, 4));
    // The pooled class's HoldingVersion is untouched.
    assert!(!records::exists(&o, &keys::holding_version(&id, 2, &w(&ADDR))).unwrap());
    assert_eq!(typed::get::<NftClass, _>(&o, &keys::nft_class(&id, 2)).unwrap().numbering, numbering::AT_MINT);
}

#[test]
fn a_draft_or_a_retired_work_takes_no_acceptance() {
    let (draft, did) = with_work(false);
    let mut d = Overlay::new(&draft);
    assert_eq!(ac(&mut d, zero(ADDR), T0, accept(did, 1, 0, 2)), fail(codes::WORK_NOT_OPEN, 1));
    let (s, id) = with_work(true);
    let mut o = Overlay::new(&s);
    let mut other = params();
    other.rules.currency_asset = [0x99; 32];
    let b = accept(id, 1, 0, 2);
    assert_eq!(at(&mut o, zero(ADDR), T0, &other, |s, c| content_accept(s, c, &b)), fail(codes::WORK_RETIRED, 1));
}

fn admitted_tx(h: TxHeader, op: Op) -> chain_tx::envelope::Admitted {
    let sig = chain_tx::header::SigEntry { role: 0, key_type: h.key_type, sig: vec![], proof: vec![] };
    let tx = chain_tx::envelope::SignedTx {
        network_id: [0; 32],
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![sig],
    };
    chain_tx::envelope::Admitted { tx, op, tx_id: TX_ID, size: 0 }
}

/// 5.4: each content change's fixed opWork and each read its handler adds,
/// 3,700 present and 2,400 absent ("6529 NFT content changes: rule version
/// 18", its prices), sigWork and its new state, within its admission
/// bounds, and its records' sizes as chain-tx's prices count them.
#[test]
fn each_content_change_is_charged_its_opwork_and_new_state_within_admission() {
    use crate::params::Env;
    use crate::tx::{self, TxOutcome};
    use chain_tx::work::nft as price;
    let p = params();
    let rules: &Rules = &p;
    let (read, absent) = (rules.prices().read(), rules.prices().absent());
    let fixed = |c: u16| chain_tx::work::content_op_work(c).unwrap();
    let (renounce_at, cancel_at) = (fixed(code::POWER_RENOUNCE), fixed(code::POWER_CANCEL));
    let sig = chain_tx::work::SECP256K1_SIG_WORK;
    let rpb = u64::from(rules.state_ru_per_byte);
    let admission = |op: &Op| chain_tx::work::admission_op_work(op, rules).unwrap();
    let bound = |op: &Op| chain_tx::work::handler_bound_bytes_under(op, rules);
    let (mut s, id) = with_work(true);
    let mut nonces = std::collections::BTreeMap::new();
    let mut step = |s: &mut State, who: (TxHeader, Signer), op: Op, want_work: u64, want_bytes: u64| {
        // A nonce namespace is the principal's and the key's.
        let n = nonces.entry((who.0.principal, who.0.key_id)).or_insert(0u64);
        let h = TxHeader { nonce: *n, max_work: 3_000_000, ..who.0 };
        *n += 1;
        let ordinal = crate::EntryOrdinal::new();
        let env = Env { block: BLOCK, params: &p, tdh: &NO_TDH, entry_ordinal: &ordinal };
        let e = match tx::execute(&*s, &env, &admitted_tx(h, op.clone())).unwrap() {
            TxOutcome::Executed(e) => e,
            other => panic!("not executed: {other:?}"),
        };
        assert_eq!((e.code, e.op_work, e.handler_bytes), (codes::OK, want_work, want_bytes), "{op:?}");
        assert!(e.op_work <= admission(&op), "{op:?}");
        assert!(e.handler_bytes <= bound(&op), "{op:?}");
        assert_eq!(e.ru_used, e.op_work + sig + rpb * (e.envelope_bytes + e.handler_bytes));
        s.apply(&e.diff).unwrap();
    };
    // Two standing renounces, each its Standing record, read absent; P's
    // cancelled from P2: its own record and Q's, both present.
    step(&mut s, by(Q, QW), Op::PowerRenounce(renounce(id, 1)), renounce_at + absent, price::STANDING_BYTES);
    step(&mut s, by(P, ADDR), Op::PowerRenounce(renounce(id, 0)), renounce_at + absent, price::STANDING_BYTES);
    let c = Op::PowerCancel(cancel(id, slot::POWER, power::EDIT, 0));
    step(&mut s, by(P, P2), c, cancel_at + 2 * read, 0);
    // The work's first offer, with a 37-byte Cid: its Care record, absent,
    // and no latest ContentVersion to read; its ContentVersion and the
    // first Care.
    let mut cid37 = vec![0x01, 0x81, 0x01, 0x12, 0x20];
    cid37.extend([7u8; 32]);
    let o = Op::ContentSet(ContentSet { content_cid: cid37, ..offer(id) });
    let o_bytes = price::CONTENT_VERSION_BYTES + 37 + price::CARE_BYTES;
    assert_eq!(bound(&o), o_bytes);
    step(&mut s, by(P, ADDR), o, fixed(code::CONTENT_SET) + absent, o_bytes);
    // A pooled acceptance: its Holding, present, and its HoldingVersion,
    // absent, which it writes; a unit's: its Unit, and no new record.
    let a = Op::ContentAccept(accept(id, 1, 0, 2));
    step(&mut s, zero(ADDR), a, fixed(code::CONTENT_ACCEPT) + read + absent, price::HOLDING_VERSION_BYTES);
    step(&mut s, zero(ADDR), Op::ContentAccept(accept(id, 2, 1, 2)), fixed(code::CONTENT_ACCEPT) + read, 0);
    // A freeze, its cancel and a holder's renounce read nothing more and
    // rewrite records alone.
    step(&mut s, by(P, ADDR), Op::ContentSet(freeze(id)), fixed(code::CONTENT_SET), 0);
    let f = Op::PowerCancel(cancel(id, slot::MODE_FREEZE, 0, HOLDER_PATH));
    step(&mut s, by(P, P2), f, cancel_at, 0);
    step(&mut s, by(P, ADDR), Op::PowerRenounce(renounce(id, HOLDER_PATH)), renounce_at, 0);
    // Each record's size is what the prices count, from its encoding.
    let size = |k: Vec<u8>| chain_tx::work::record_size(&k, s.get(&k).unwrap().as_deref());
    assert_eq!(size(keys::standing(&id, power::EDIT, 1)), price::STANDING_BYTES);
    assert_eq!(size(keys::content_version(&id, 2)), price::CONTENT_VERSION_BYTES + 37);
    assert_eq!(size(keys::care(&id)), price::CARE_BYTES);
    assert_eq!(size(keys::holding_version(&id, 1, &w(&ADDR))), price::HOLDING_VERSION_BYTES);
}

/// An offer after the first reads the work's Care record and its latest
/// ContentVersion, both present; an offer refused at the mode check is
/// charged the Care read it made first, absent.
#[test]
fn an_offer_reads_its_care_record_and_the_latest_version() {
    let (s, id) = with_work(true);
    let mut o = Overlay::new(&s);
    assert_eq!(set(&mut o, by(P, ADDR), T0, offer(id)), Ok(()));
    let p = params();
    let (h, sg) = by(P, ADDR);
    let block = Block { time_ms: T0 + WEEK, ..BLOCK };
    let m = Meter::unlimited();
    let c = Cx { block: &block, meter: &m, ..cx(&h, &sg, &p) };
    assert_eq!(content_set(&mut o, &c, &offer(id)), Ok(()));
    assert_eq!(m.op_work(), 2 * p.prices().read());
    let mut f = Overlay::new(&s);
    let frozen = Work { mutability: no::mutability::FROZEN, ..work_of(&f, &id) };
    typed::put(&mut f, &keys::work(&id), &frozen).unwrap();
    let m = Meter::unlimited();
    let c = Cx { block: &block, meter: &m, ..cx(&h, &sg, &p) };
    assert_eq!(content_set(&mut f, &c, &offer(id)), fail(codes::MODE_RULE, 1));
    assert_eq!(m.op_work(), p.prices().absent());
}
