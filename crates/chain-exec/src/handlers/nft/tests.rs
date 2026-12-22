//! The 6529 NFT's handlers: each check in order with its code and detail,
//! each effect, the holder at addresses, the primary mark, the clocks,
//! the seals, the switch, conservation, and the work and new state a
//! transaction of each type is charged.

mod binding_release;
mod lifecycle;

use super::super::testkit::*;
use super::*;
use crate::params::{Block, Env, Params};
use crate::tx::{self, TxOutcome};
use crate::typed::{AddressBinding, BoundAt, FeeShares, IdentityImport};
use chain_state::{Overlay, State};
use chain_tx::header::TxHeader;
use chain_tx::nft_ops::{
    as_receipt, gift, numbering, power, recipient, resale_base, role, sale, supply, tier, MintEntry, PowerTerm,
    ResaleTerms, Rights, Share,
};
use chain_tx::ops::Op;
use chain_tx::rules::Rules;

const ONE: u128 = 1_000_000_000_000_000_000;
/// Another identity, Q, with its wallet QW; a wallet of no identity, BOB,
/// and one more, CAROL.
const Q: B32 = [0xb2; 32];
const QW: [u8; 20] = [0xb2; 20];
const BOB: [u8; 20] = [0xb0; 20];
const CAROL: [u8; 20] = [0xc0; 20];
const ROOT: B32 = [0x6c; 32];
const MANIFEST: B32 = [0x6d; 32];
const DAY: u64 = 86_400_000;

fn params() -> Params {
    Params::new(Rules::nft_preview([0; 32]))
}

/// Rule version 12 with its held sends (`nft_held::open` over the NFT).
fn held_params() -> Params {
    Params::new(Rules::nft_held_preview([0; 32]))
}

fn w(a: &[u8; 20]) -> B32 {
    address_word(a)
}

fn fake() -> B32 {
    ids::asset_fake6529()
}

/// The test state as a chain at rule version 12 has it: the identity
/// import done, P with ADDR and Q with QW, both of which have signed (their
/// Receivables), $fake6529 the first ASSET number. BOB and CAROL never
/// have.
fn world() -> State {
    let mut s = state();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    typed::put(&mut s, &keys::principal(&Q), &Principal { handle: "bob_2".into(), ..principal() }).unwrap();
    let bound = AddressBinding { principal_id: Q, via: 1, ..Default::default() };
    typed::put(&mut s, &keys::address_binding(&QW), &bound).unwrap();
    typed::put(&mut s, &keys::bound_at(&Q, 0), &BoundAt { address: QW }).unwrap();
    numbers::assign(&mut s, numbers::kind::ASSET, &ZERO32, &fake(), 0).unwrap();
    for a in [ADDR, QW] {
        records::write(&mut s, &keys::receivable(&a), vec![]).unwrap();
    }
    s
}

/// `s` with `o`'s writes.
fn applied(s: &State, o: Overlay<'_, State>) -> State {
    let d = o.into_diff();
    let mut after = s.copy_full();
    after.apply(&d).unwrap();
    after
}

/// A header and signer for principal `p` signing with wallet `a`.
fn by(p: B32, a: [u8; 20]) -> (TxHeader, Signer) {
    (TxHeader { principal: p, key_type: 1, key_id: w(&a), ..TxHeader::default() }, Signer::Wallet { address: a })
}

/// Principal zero, the holding wallet `a`.
fn zero(a: [u8; 20]) -> (TxHeader, Signer) {
    (
        TxHeader { principal: ZERO32, key_type: 1, key_id: w(&a), ..TxHeader::default() },
        Signer::PreIdentity { address: a },
    )
}

type Run<'s> = Overlay<'s, State>;

fn run<T>(
    o: &mut Run<'_>,
    who: (TxHeader, Signer),
    p: &Params,
    f: impl Fn(&mut Run<'_>, &Cx<'_>) -> Result<T, Fail>,
) -> Result<T, Fail> {
    let (h, sg) = who;
    f(o, &cx(&h, &sg, p))
}

/// `run` as transaction `tx`: each transaction that opens receipts names
/// them by its own id.
fn run_tx<T>(
    o: &mut Run<'_>,
    who: (TxHeader, Signer),
    p: &Params,
    tx: &B32,
    f: impl Fn(&mut Run<'_>, &Cx<'_>) -> Result<T, Fail>,
) -> Result<T, Fail> {
    let (h, sg) = who;
    f(o, &Cx { tx_id: tx, ..cx(&h, &sg, p) })
}

fn wc(o: &mut Run<'_>, who: (TxHeader, Signer), p: &Params, b: WorkCreate) -> Result<(), Fail> {
    run(o, who, p, |s, c| work_create(s, c, &b))
}

fn ca(o: &mut Run<'_>, who: (TxHeader, Signer), p: &Params, b: CreatorAccept) -> Result<(), Fail> {
    run(o, who, p, |s, c| creator_accept(s, c, &b))
}

fn collection_body() -> CollectionCreate {
    CollectionCreate { conservation_tier: tier::CONSERVATION_WAIVED, delay_days: 7, ..CollectionCreate::default() }
}

fn share(a: [u8; 20], bps: u16) -> Share {
    Share { recipient_kind: recipient::ADDRESS, recipient: w(&a), bps }
}

fn mint_power() -> PowerTerm {
    PowerTerm { power: power::MINT, holder: 1, rule: 1 }
}

/// A standalone work of P alone: MINT and ADD_CLASS held by its creator.
fn work_body() -> WorkCreate {
    WorkCreate {
        creators: vec![P],
        content_root: ROOT,
        manifest_hash: MANIFEST,
        storage_grade: 1,
        mutability: 1,
        conservation_tier: tier::CONSERVATION_WAIVED,
        rights: Rights { basis: 1, ..Rights::default() },
        powers: vec![mint_power(), PowerTerm { power: power::ADD_CLASS, holder: 1, rule: 1 }],
        delay_days: 7,
        primary_split: vec![share(ADDR, 10_000)],
        resale_split: vec![share(ADDR, 10_000)],
        ..WorkCreate::default()
    }
}

/// A FIXED, FREE class: pooled with `cap`, or numbered.
fn class_body(work_id: B32, numbered: bool, cap: u64) -> ClassAdd {
    ClassAdd {
        work_id,
        role: role::EDITION,
        variation: 1,
        supply_rule: supply::FIXED,
        cap,
        numbering: if numbered { numbering::AT_MINT } else { numbering::NONE },
        binding: 1,
        sale_handler: sale::NONE,
        gift_rule: gift::FREE,
        resale: ResaleTerms { base: resale_base::GAIN, rate_bps: 500, ..ResaleTerms::default() },
        ..ClassAdd::default()
    }
}

fn accept_body(work_id: B32, class_count: u8) -> CreatorAccept {
    CreatorAccept {
        work_id,
        manifest_hash: MANIFEST,
        class_count,
        floor: no::floor::ALWAYS_RECORDED,
        accept: no::accept::ACCEPT,
    }
}

fn entry(a: [u8; 20], quantity: u64) -> MintEntry {
    MintEntry { recipient_kind: recipient::ADDRESS, recipient: w(&a), quantity }
}

fn mint_body(work_id: B32, class_index: u8, mints: Vec<MintEntry>) -> NftMint {
    NftMint { work_id, class_index, mints, ..NftMint::default() }
}

fn send(work_id: B32, class_index: u8, serial: u64, quantity: u64, to: [u8; 20]) -> NftTransfer {
    NftTransfer {
        work_id,
        class_index,
        serial,
        quantity,
        recipient_kind: recipient::ADDRESS,
        recipient: w(&to),
        as_receipt: as_receipt::LAND,
        fee: 0,
    }
}

fn burn_body(work_id: B32, class_index: u8, serial: u64, quantity: u64) -> NftBurn {
    NftBurn { work_id, class_index, serial, quantity }
}

/// The ids the tests' transaction gives.
fn collection_id() -> B32 {
    ids::object_id(&TX_ID, 0, ids::kind::COLLECTION)
}

fn work_id() -> B32 {
    ids::object_id(&TX_ID, 0, ids::kind::WORK)
}

/// `s` with P's standalone work open: one pooled class of cap 1,000 and one
/// numbered class of cap 10. Its id.
fn with_open_work(s: &State, body: WorkCreate) -> (State, B32) {
    let p = params();
    let mut o = Overlay::new(s);
    run(&mut o, by(P, ADDR), &p, |s, c| work_create(s, c, &body)).unwrap();
    let id = work_id();
    run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &class_body(id, false, 1_000))).unwrap();
    run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &class_body(id, true, 10))).unwrap();
    for creator in [(P, ADDR), (Q, QW)] {
        if body.creators.contains(&creator.0) {
            run(&mut o, by(creator.0, creator.1), &p, |s, c| creator_accept(s, c, &accept_body(id, 2))).unwrap();
        }
    }
    (applied(s, o), id)
}

fn work_of<V: StateView>(v: &V, id: &B32) -> Work {
    typed::get::<Work, _>(v, &keys::work(id)).unwrap()
}

fn class_of<V: StateView>(v: &V, id: &B32, i: u8) -> NftClass {
    typed::get::<NftClass, _>(v, &keys::nft_class(id, i)).unwrap()
}

fn holding<V: StateView>(v: &V, id: &B32, i: u8, a: &[u8; 20]) -> Holding {
    typed::get::<Holding, _>(v, &keys::holding(id, i, &w(a))).unwrap()
}

fn owned<V: StateView>(v: &V, scope: u8, scope_id: &B32, a: &[u8; 20]) -> Owned {
    typed::get::<Owned, _>(v, &keys::owned(scope, scope_id, &w(a))).unwrap()
}

fn unit<V: StateView>(v: &V, id: &B32, i: u8, serial: u64) -> Unit {
    typed::get::<Unit, _>(v, &keys::unit(id, i, serial)).unwrap()
}

/// Every Holding of the class and its `pendingQty` sum to `minted -
/// burned`, every holder's Owned WORK counter to its Holdings over the
/// work's classes, every numbered unit HELD is held by a Holding and every
/// PENDING one waits in a receipt.
fn conserved(s: &State, id: &B32) {
    let work = work_of(s, id);
    let entries = s.entries().unwrap();
    let of = |fam: u16| entries.iter().filter(move |(k, _)| keys::family_of(k) == Some(fam));
    for i in 1..=work.class_count {
        let c = class_of(s, id, i);
        let mut prefix = keys::nft_class(id, i);
        prefix.drain(..2);
        let held: u64 = of(keys::family::HOLDING)
            .filter(|(k, _)| k[2..].starts_with(&prefix))
            .map(|(k, _)| typed::get::<Holding, _>(s, k).unwrap().quantity)
            .sum();
        assert_eq!(held + c.pending_qty, c.minted - c.burned, "class {i}: holdings against minted less burned");
        if c.numbering == numbering::AT_MINT {
            let live = (1..=c.minted).filter(|n| unit(s, id, i, *n).status == Unit::HELD).count() as u64;
            assert_eq!(live, held, "class {i}: HELD units against holdings");
            let waiting = (1..=c.minted).filter(|n| unit(s, id, i, *n).status == Unit::PENDING).count() as u64;
            assert_eq!(waiting, c.pending_qty, "class {i}: PENDING units against pendingQty");
        }
    }
    // The receipts this work's holders sent, by holder and class.
    let receipts: Vec<Receipt> = of(keys::family::RECEIPT)
        .map(|(k, _)| typed::get::<Receipt, _>(s, k).unwrap())
        .filter(|r| r.work_id == *id)
        .collect();
    let sent = |holder: &B32, class: Option<u8>| {
        receipts.iter().filter(|r| r.sender == *holder && class.is_none_or(|c| r.class_index == c)).count() as u32
    };
    for (k, _) in of(keys::family::HOLDING) {
        if !k[2..].starts_with(&id[..]) {
            continue;
        }
        let holder: B32 = k[35..67].try_into().unwrap();
        let h = typed::get::<Holding, _>(s, k).unwrap();
        assert_eq!(h.open_receipts, sent(&holder, Some(k[34])), "a Holding's openReceipts against its receipts");
    }
    // An Owned counter of the work, or of its collection while the work
    // is the collection's only one, sums the holder's Holdings and counts
    // its receipts.
    let alone = work.collection_id != ZERO32
        && typed::get::<Collection, _>(s, &keys::collection(&work.collection_id)).unwrap().work_count == 1;
    for (k, _) in of(keys::family::OWNED) {
        let o = typed::get::<Owned, _>(s, k).unwrap();
        let scoped = (k[2] == Owned::WORK && k[3..35] == id[..])
            || (alone && k[2] == Owned::COLLECTION && k[3..35] == work.collection_id[..]);
        if !scoped {
            continue;
        }
        let holder: B32 = k[35..67].try_into().unwrap();
        let sum: u128 = (1..=work.class_count)
            .map(|i| u128::from(typed::get::<Holding, _>(s, &keys::holding(id, i, &holder)).unwrap().quantity))
            .sum();
        assert_eq!(o.quantity, sum, "an Owned counter against its holdings");
        assert_eq!(o.open_receipts, sent(&holder, None), "an Owned counter's openReceipts against its receipts");
    }
}

#[test]
fn collection_create_writes_the_collection_its_bans_and_number() {
    let s = world();
    let p = params();
    let mut o = Overlay::new(&s);
    let body = CollectionCreate { bans: no::Bans(vec![power::ADD_CLASS, power::REVOKE]), ..collection_body() };
    assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| collection_create(s, c, &body)), Ok(()));
    let after = applied(&s, o);
    let id = collection_id();
    let c = typed::get::<Collection, _>(&after, &keys::collection(&id)).unwrap();
    let ban = |power| Ban { power, ends_ms: BLOCK.time_ms, act_by: P, act_wallet: w(&ADDR) };
    assert_eq!(
        c,
        Collection {
            controller: P,
            creator: P,
            birth_currency: fake(),
            born_ms: BLOCK.time_ms,
            conservation_tier: tier::CONSERVATION_WAIVED,
            delay_days: 7,
            bans: vec![ban(power::ADD_CLASS), ban(power::REVOKE)],
            provenance_root: event_root(&ZERO32, event::CREATED, BLOCK.time_ms, &TX_ID, &P, &ZERO32, 0, 0),
            ..Collection::default()
        }
    );
    assert_eq!(numbers::number_of(&after, KIND_COLLECTION, &ZERO32, &id), Ok(Some(1)));
}

#[test]
fn the_create_fees_leave_the_signing_wallet_for_fee_pool() {
    // Rule F, for COLLECTION_CREATE and WORK_CREATE: 0x1007 detail 0 before
    // any write; paid, the fee joins FEE_POOL and FeeShares.unassigned.
    let mut s = world();
    money::credit(&mut s, HolderKind::Address, &w(&ADDR), &fake(), 3 * ONE - 1).unwrap();
    // P's own balance does not pay it: the wallet signs money.
    money::credit(&mut s, HolderKind::Principal, &P, &fake(), 100 * ONE).unwrap();
    let fee = |c: u128, wk: u128| {
        Params::new(Rules { collection_create_fee: c, work_create_fee: wk, ..Rules::nft_preview([0; 32]) })
    };
    let short = Err(Fail::Rule(Reject::new(codes::INSUFFICIENT_BALANCE)));
    let mut o = Overlay::new(&s);
    assert_eq!(run(&mut o, by(P, ADDR), &fee(3 * ONE, 0), |s, c| collection_create(s, c, &collection_body())), short);
    assert_eq!(run(&mut o, by(P, ADDR), &fee(0, 3 * ONE), |s, c| work_create(s, c, &work_body())), short);
    assert!(o.diff().is_empty(), "no write before the check");
    assert_eq!(run(&mut o, by(P, ADDR), &fee(2 * ONE, 0), |s, c| collection_create(s, c, &collection_body())), Ok(()));
    let after = applied(&s, o);
    let pool = money::balance(&after, HolderKind::System, &crate::fees::fee_pool(), &fake());
    assert_eq!(pool, Ok(2 * ONE));
    assert_eq!(typed::get::<FeeShares, _>(&after, &keys::fee_shares()).unwrap().unassigned, 2 * ONE);
    assert_eq!(money::balance(&after, HolderKind::Address, &w(&ADDR), &fake()), Ok(ONE - 1));
    assert_eq!(money::balance(&after, HolderKind::Principal, &P, &fake()), Ok(100 * ONE));
    let mut o = Overlay::new(&after);
    assert_eq!(run(&mut o, by(P, ADDR), &fee(0, ONE - 1), |s, c| work_create(s, c, &work_body())), Ok(()));
    assert_eq!(money::balance(&o, HolderKind::Address, &w(&ADDR), &fake()), Ok(0));
}

#[test]
fn work_create_writes_a_draft_its_covenant_and_its_splits() {
    let s = world();
    let p = params();
    let mut o = Overlay::new(&s);
    let body = WorkCreate { content_cid: vec![], no_export: 1, ..work_body() };
    assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| work_create(s, c, &body)), Ok(()));
    let after = applied(&s, o);
    let id = work_id();
    let work = work_of(&after, &id);
    assert_eq!(
        work,
        Work {
            maker: P,
            birth_currency: fake(),
            born_ms: BLOCK.time_ms,
            status: Work::DRAFT,
            expires_ms: BLOCK.time_ms + 30 * DAY,
            creators: vec![P],
            content_root: ROOT,
            manifest_hash: MANIFEST,
            content_version: 1,
            storage_grade: 1,
            mutability: 1,
            conservation_tier: tier::CONSERVATION_WAIVED,
            floor: no::floor::ALWAYS_RECORDED,
            rights: Rights { basis: 1, ..Rights::default() },
            no_export: 1,
            provenance_root: event_root(&ZERO32, event::CREATED, BLOCK.time_ms, &TX_ID, &P, &MANIFEST, 0, 0),
            ..Work::default()
        }
    );
    let cov = typed::get::<Covenant, _>(&after, &keys::covenant(&id)).unwrap();
    assert_eq!(cov.delay_days, 7);
    assert_eq!(
        cov.powers,
        vec![
            Power { power: power::MINT, holder: 1, rule: 1, ..Power::default() },
            Power { power: power::ADD_CLASS, holder: 1, rule: 1, ..Power::default() },
        ]
    );
    for k in [no::split::PRIMARY, no::split::RESALE] {
        let split = typed::get::<Split, _>(&after, &keys::split(&id, k)).unwrap();
        assert_eq!(split.shares, vec![share(ADDR, 10_000)]);
    }
    // A draft takes no WORK number.
    assert_eq!(numbers::number_of(&after, KIND_WORK, &ZERO32, &id), Ok(None));
}

#[test]
fn work_create_checks_in_order() {
    let s = world();
    let p = params();
    // A collection of P's that bans ROYALTY.
    let mut o = Overlay::new(&s);
    let banning = CollectionCreate { bans: no::Bans(vec![power::ROYALTY]), ..collection_body() };
    run(&mut o, by(P, ADDR), &p, |s, c| collection_create(s, c, &banning)).unwrap();
    let s = applied(&s, o);
    let coll = collection_id();
    let in_coll = |b: WorkCreate| WorkCreate { collection_id: coll, conservation_tier: 0, ..b };
    let mut o = Overlay::new(&s);
    // 3: the collection.
    let missing = WorkCreate { collection_id: [9; 32], conservation_tier: 0, ..work_body() };
    assert_eq!(wc(&mut o, by(P, ADDR), &p, missing), Err(Fail::field(codes::NOT_FOUND, 1)));
    let q_work = WorkCreate { creators: vec![Q], ..in_coll(work_body()) };
    assert_eq!(wc(&mut o, by(Q, QW), &p, q_work), Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1)));
    let royalty = PowerTerm { power: power::ROYALTY, holder: 1, rule: 1 };
    let listing = WorkCreate { powers: vec![mint_power(), royalty], ..in_coll(work_body()) };
    assert_eq!(wc(&mut o, by(P, ADDR), &p, listing), Err(Fail::Rule(Reject::field(codes::COVENANT_BANNED, 12, 2))));
    // 4: neither the controller nor the primary creator.
    let for_q = WorkCreate { creators: vec![Q, P], ..work_body() };
    assert_eq!(wc(&mut o, by(P, ADDR), &p, for_q.clone()), Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 3)));
    // ... and as the work's controller p may name others first.
    let controlled =
        WorkCreate { has_controller: 1, powers: vec![PowerTerm { power: power::MINT, holder: 2, rule: 0 }], ..for_q };
    // 5: a creator that is no identity.
    let ghost = WorkCreate { creators: vec![P, [0x77; 32]], ..work_body() };
    assert_eq!(wc(&mut o, by(P, ADDR), &p, ghost), Err(Fail::Rule(Reject::field(codes::TARGET_INACTIVE, 3, 2))));
    // 6: tier 3 needs the floor zero.
    let floored = WorkCreate { floor: 1, ..work_body() };
    assert_eq!(wc(&mut o, by(P, ADDR), &p, floored), Err(Fail::field(codes::FLOOR_UNMET, 10)));
    // 7: a split to an address that never signed, in either split.
    let unsigned = WorkCreate { primary_split: vec![share(ADDR, 5_000), share(BOB, 5_000)], ..work_body() };
    assert_eq!(wc(&mut o, by(P, ADDR), &p, unsigned), Err(Fail::Rule(Reject::field(codes::SPLIT_UNSIGNED, 14, 2))));
    let unsigned = WorkCreate { resale_split: vec![share(CAROL, 10_000)], ..work_body() };
    assert_eq!(wc(&mut o, by(P, ADDR), &p, unsigned), Err(Fail::Rule(Reject::field(codes::SPLIT_UNSIGNED, 15, 1))));
    // 8: the work a re-edition cites.
    let cites = WorkCreate { re_edition_of: [9; 32], ..work_body() };
    assert_eq!(wc(&mut o, by(P, ADDR), &p, cites), Err(Fail::field(codes::NOT_FOUND, 17)));
    assert!(o.diff().is_empty());
    assert_eq!(wc(&mut o, by(P, ADDR), &p, controlled), Ok(()));
    // A draft is no work to cite.
    let s2 = applied(&s, o);
    let mut o = Overlay::new(&s2);
    let cites = WorkCreate { re_edition_of: work_id(), ..work_body() };
    assert_eq!(
        run(&mut o, by(P, ADDR), &p, |s, c| work_create(s, c, &cites)),
        Err(Fail::field(codes::WORK_NOT_OPEN, 17))
    );
    // A collection's work takes the collection's tier.
    let mut o = Overlay::new(&s);
    assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| work_create(s, c, &in_coll(work_body()))), Ok(()));
    let a = applied(&s, o);
    assert_eq!(work_of(&a, &work_id()).conservation_tier, tier::CONSERVATION_WAIVED);
    assert_eq!(work_of(&a, &work_id()).collection_id, coll);
}

#[test]
fn a_collection_that_bans_add_work_takes_no_work() {
    // A ban of ADD_WORK comes later than birth (POWER_RENOUNCE, not open on
    // rule version 12): put in state, it locks the collection.
    let s = world();
    let p = params();
    let mut o = Overlay::new(&s);
    run(&mut o, by(P, ADDR), &p, |s, c| collection_create(s, c, &collection_body())).unwrap();
    let mut s = applied(&s, o);
    let coll = collection_id();
    let mut c = typed::get::<Collection, _>(&s, &keys::collection(&coll)).unwrap();
    c.bans.push(Ban { power: power::ADD_WORK, ends_ms: BLOCK.time_ms + DAY, act_by: P, act_wallet: w(&ADDR) });
    typed::put(&mut s, &keys::collection(&coll), &c).unwrap();
    let mut o = Overlay::new(&s);
    let body = WorkCreate { collection_id: coll, conservation_tier: 0, ..work_body() };
    assert_eq!(
        run(&mut o, by(P, ADDR), &p, |s, c| work_create(s, c, &body)),
        Err(Fail::field(codes::COLLECTION_LOCKED, 1))
    );
}

#[test]
fn class_add_writes_the_class_and_resets_the_acceptances() {
    let s = world();
    let p = params();
    let mut o = Overlay::new(&s);
    let two = WorkCreate { creators: vec![P, Q], ..work_body() };
    run(&mut o, by(P, ADDR), &p, |s, c| work_create(s, c, &two)).unwrap();
    let id = work_id();
    run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &class_body(id, false, 1_000))).unwrap();
    run(&mut o, by(P, ADDR), &p, |s, c| creator_accept(s, c, &accept_body(id, 1))).unwrap();
    assert_eq!(work_of(&o, &id).accepted, 1);
    // A second class clears every acceptance: each creator signs what opens.
    let original = ClassAdd { role: role::ORIGINAL, cap: 1, numbering: numbering::AT_MINT, ..class_body(id, true, 1) };
    assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &original)), Ok(()));
    let after = applied(&s, o);
    let work = work_of(&after, &id);
    assert_eq!((work.class_count, work.has_original, work.accepted), (2, 1, 0));
    let c = class_of(&after, &id, 2);
    assert_eq!((c.role, c.cap, c.numbering, c.minted, c.closes_ms), (role::ORIGINAL, 1, numbering::AT_MINT, 0, 0));
    let c1 = class_of(&after, &id, 1);
    assert_eq!(c1.resale, Resale { base: resale_base::GAIN, rate_bps: 500, ..Resale::default() });
    // 6: one ORIGINAL a work.
    let mut o = Overlay::new(&after);
    assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &original)), Err(Fail::field(codes::CLASS_RULE, 2)));
    // 4: a draft's classes are its maker's.
    assert_eq!(
        run(&mut o, by(Q, QW), &p, |s, c| class_add(s, c, &class_body(id, false, 5))),
        Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1))
    );
    // 3: no such work.
    assert_eq!(
        run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &class_body([9; 32], false, 5))),
        Err(Fail::field(codes::NOT_FOUND, 1))
    );
    // 5: maxWorkClasses.
    let few = Params::new(Rules { max_work_classes: 2, ..Rules::nft_preview([0; 32]) });
    assert_eq!(
        run(&mut o, by(P, ADDR), &few, |s, c| class_add(s, c, &class_body(id, false, 5))),
        Err(Fail::field(codes::LIMIT, 1))
    );
    assert!(o.diff().is_empty());
    // 9: an expired draft takes no class.
    let late = Block { height: 11, time_ms: BLOCK.time_ms + 30 * DAY };
    let (h, sg) = by(P, ADDR);
    let c = Cx { block: &late, ..cx(&h, &sg, &p) };
    assert_eq!(class_add(&mut o, &c, &class_body(id, false, 5)), Err(Fail::field(codes::DRAFT_EXPIRED, 1)));
}

#[test]
fn an_open_work_takes_a_class_from_the_add_class_holder_alone() {
    let s = world();
    let only_mint = WorkCreate { powers: vec![mint_power()], ..work_body() };
    let (s, id) = with_open_work(&s, only_mint);
    let p = params();
    let mut o = Overlay::new(&s);
    // No ADD_CLASS listed: never another class.
    let more = class_body(id, false, 5);
    assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &more)), Err(Fail::field(codes::POWER_NOT_HELD, 1)));
    let (s, id2) = with_open_work(&world(), work_body());
    let mut o = Overlay::new(&s);
    let more = class_body(id2, false, 5);
    assert_eq!(run(&mut o, by(Q, QW), &p, |s, c| class_add(s, c, &more)), Err(Fail::field(codes::POWER_NOT_HELD, 1)));
    assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &more)), Ok(()));
    let after = applied(&s, o);
    let work = work_of(&after, &id2);
    assert_eq!(
        (work.status, work.class_count, work.accepted),
        (Work::OPEN, 3, 1),
        "an OPEN work keeps its acceptances"
    );
}

#[test]
fn creator_accept_opens_the_work_at_the_last_acceptance() {
    let s = world();
    let p = params();
    // In a collection of P's, with Q as second creator.
    let mut o = Overlay::new(&s);
    run(&mut o, by(P, ADDR), &p, |s, c| collection_create(s, c, &collection_body())).unwrap();
    let coll = collection_id();
    let body =
        WorkCreate { collection_id: coll, conservation_tier: 0, creators: vec![P, Q], delay_days: 12, ..work_body() };
    // Another transaction id for the work: the collection took TX_ID's.
    let tx2: B32 = [0x7e; 32];
    let (h, sg) = by(P, ADDR);
    work_create(&mut o, &Cx { tx_id: &tx2, ..cx(&h, &sg, &p) }, &body).unwrap();
    let id = ids::object_id(&tx2, 0, ids::kind::WORK);
    run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &class_body(id, false, 100))).unwrap();
    let s = applied(&s, o);
    let mut o = Overlay::new(&s);
    // 4: the terms each creator signs.
    let stale = |f: u32| Err(Fail::field(codes::STALE_VERSION, f));
    assert_eq!(ca(&mut o, by(P, ADDR), &p, CreatorAccept { manifest_hash: [1; 32], ..accept_body(id, 1) }), stale(2));
    assert_eq!(ca(&mut o, by(P, ADDR), &p, accept_body(id, 2)), stale(3));
    assert_eq!(ca(&mut o, by(P, ADDR), &p, CreatorAccept { floor: 0, ..accept_body(id, 1) }), stale(4));
    // Not a creator: BOB has no identity, so a third identity stands in.
    let r: B32 = [0xc3; 32];
    assert_eq!(ca(&mut o, by(r, CAROL), &p, accept_body(id, 1)), Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1)));
    assert_eq!(ca(&mut o, by(P, ADDR), &p, accept_body(id, 1)), Ok(()));
    assert_eq!(ca(&mut o, by(P, ADDR), &p, accept_body(id, 1)), Err(Fail::field(codes::NO_CHANGE, 1)));
    let half = work_of(&o, &id);
    assert_eq!((half.status, half.accepted), (Work::DRAFT, 1));
    assert_eq!(ca(&mut o, by(Q, QW), &p, accept_body(id, 1)), Ok(()));
    let after = applied(&s, o);
    let work = work_of(&after, &id);
    assert_eq!((work.status, work.accepted, work.expires_ms), (Work::OPEN, 3, 0));
    assert_eq!(numbers::number_of(&after, KIND_WORK, &ZERO32, &id), Ok(Some(1)));
    let c = typed::get::<Collection, _>(&after, &keys::collection(&coll)).unwrap();
    assert_eq!((c.work_count, c.work_delay_max), (1, 12));
    // The root took the work's creation, its class and one event a creator.
    let mut root = event_root(&ZERO32, event::CREATED, BLOCK.time_ms, &tx2, &P, &MANIFEST, 0, 0);
    root = event_root(&root, event::CLASS_ADDED, BLOCK.time_ms, &TX_ID, &ZERO32, &ZERO32, 1, 0);
    let floor = u128::from(no::floor::ALWAYS_RECORDED);
    root = event_root(&root, event::CREATOR_ACCEPTED, BLOCK.time_ms, &TX_ID, &P, &MANIFEST, 1, floor);
    root = event_root(&root, event::CREATOR_ACCEPTED, BLOCK.time_ms, &TX_ID, &Q, &MANIFEST, 1, floor);
    assert_eq!(work.provenance_root, root);
    // 3: an OPEN work is no draft.
    let mut o = Overlay::new(&after);
    assert_eq!(
        run(&mut o, by(Q, QW), &p, |s, c| creator_accept(s, c, &accept_body(id, 1))),
        Err(Fail::field(codes::WORK_NOT_OPEN, 1))
    );
}

#[test]
fn a_draft_opens_only_where_its_collection_still_takes_it() {
    let s = world();
    let p = params();
    let mut o = Overlay::new(&s);
    run(&mut o, by(P, ADDR), &p, |s, c| collection_create(s, c, &collection_body())).unwrap();
    let coll = collection_id();
    let tx2: B32 = [0x7e; 32];
    let (h, sg) = by(P, ADDR);
    let body = WorkCreate { collection_id: coll, conservation_tier: 0, ..work_body() };
    work_create(&mut o, &Cx { tx_id: &tx2, ..cx(&h, &sg, &p) }, &body).unwrap();
    let id = ids::object_id(&tx2, 0, ids::kind::WORK);
    run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &class_body(id, false, 100))).unwrap();
    let s = applied(&s, o);
    let banned = |power| {
        let mut t = s.copy_full();
        let mut c = typed::get::<Collection, _>(&t, &keys::collection(&coll)).unwrap();
        c.bans.push(Ban { power, ends_ms: BLOCK.time_ms + DAY, act_by: P, act_wallet: w(&ADDR) });
        typed::put(&mut t, &keys::collection(&coll), &c).unwrap();
        t
    };
    let t = banned(power::ADD_WORK);
    let mut o = Overlay::new(&t);
    let r = run(&mut o, by(P, ADDR), &p, |s, c| creator_accept(s, c, &accept_body(id, 1)));
    assert_eq!(r, Err(Fail::field(codes::COLLECTION_LOCKED, 1)));
    // A pending ban of MINT, which every work lists, bars it too.
    let t = banned(power::MINT);
    let mut o = Overlay::new(&t);
    let r = run(&mut o, by(P, ADDR), &p, |s, c| creator_accept(s, c, &accept_body(id, 1)));
    assert_eq!(r, Err(Fail::Rule(Reject::new(codes::COVENANT_BANNED))));
    // The keys in force at the opening.
    let mut o = Overlay::new(&s);
    let few = Params::new(Rules { max_split_recipients: 0, ..Rules::nft_preview([0; 32]) });
    let r = run(&mut o, by(P, ADDR), &few, |s, c| creator_accept(s, c, &accept_body(id, 1)));
    assert_eq!(r, Err(Fail::field(codes::LIMIT, 1)));
}

#[test]
fn a_refusal_deletes_the_draft_whole() {
    let s = world();
    let p = params();
    let mut o = Overlay::new(&s);
    let two = WorkCreate { creators: vec![P, Q], ..work_body() };
    run(&mut o, by(P, ADDR), &p, |s, c| work_create(s, c, &two)).unwrap();
    let id = work_id();
    run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &class_body(id, false, 100))).unwrap();
    run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &class_body(id, true, 3))).unwrap();
    let s = applied(&s, o);
    let refuse = CreatorAccept { accept: no::accept::REFUSE, ..accept_body(id, 9) };
    // A stranger before the draft expires: 0x1004.
    let r: B32 = [0xc3; 32];
    let mut o = Overlay::new(&s);
    assert_eq!(
        run(&mut o, by(r, CAROL), &p, |s, c| creator_accept(s, c, &refuse)),
        Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1))
    );
    // A named creator refuses: Work, Covenant, both Splits and both Classes
    // go, and the state is as before the draft.
    assert_eq!(run(&mut o, by(Q, QW), &p, |s, c| creator_accept(s, c, &refuse)), Ok(()));
    let after = applied(&s, o);
    for k in [
        keys::work(&id),
        keys::covenant(&id),
        keys::split(&id, 1),
        keys::split(&id, 2),
        keys::nft_class(&id, 1),
        keys::nft_class(&id, 2),
    ] {
        assert!(!records::exists(&after, &k).unwrap());
    }
    assert_eq!(after.entries().unwrap(), world().entries().unwrap());
    // Once expired, anyone refuses.
    let late = Block { height: 11, time_ms: BLOCK.time_ms + 30 * DAY };
    let mut o = Overlay::new(&s);
    let (h, sg) = by(r, CAROL);
    assert_eq!(creator_accept(&mut o, &Cx { block: &late, ..cx(&h, &sg, &p) }, &refuse), Ok(()));
    // And no one accepts an expired draft.
    let mut o = Overlay::new(&s);
    let (h, sg) = by(P, ADDR);
    let acc = creator_accept(&mut o, &Cx { block: &late, ..cx(&h, &sg, &p) }, &accept_body(id, 2));
    assert_eq!(acc, Err(Fail::field(codes::DRAFT_EXPIRED, 1)));
}

#[test]
fn mint_issues_at_addresses_with_the_primary_mark() {
    let (s, id) = with_open_work(&world(), work_body());
    let p = params();
    let mut o = Overlay::new(&s);
    // Pooled: 30 to P's own wallet (a creator's: primary), 20 to BOB.
    let pooled = mint_body(id, 1, vec![entry(ADDR, 30), entry(BOB, 20)]);
    assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &pooled)), Ok(()));
    // Numbered: 2 to QW (Q is no creator of this work), 1 to ADDR.
    let numbered = mint_body(id, 2, vec![entry(QW, 2), entry(ADDR, 1)]);
    assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &numbered)), Ok(()));
    let after = applied(&s, o);
    let mine = holding(&after, &id, 1, &ADDR);
    assert_eq!(
        (mine.quantity, mine.primary_qty, mine.avg_acquired_ms, mine.last_update_ms),
        (30, 30, BLOCK.time_ms, BLOCK.time_ms)
    );
    let bob = holding(&after, &id, 1, &BOB);
    assert_eq!((bob.quantity, bob.primary_qty), (20, 0));
    assert_eq!(class_of(&after, &id, 1).minted, 50);
    // Units 1 and 2 at QW, 3 at ADDR with the mark; no principal holds any.
    for (n, at, flags) in [(1, QW, 0), (2, QW, 0), (3, ADDR, Unit::PRIMARY_PENDING)] {
        let u = unit(&after, &id, 2, n);
        let root = event_root(&ZERO32, event::MINTED, BLOCK.time_ms, &TX_ID, &w(&at), &ZERO32, class_quantity(2, 1), 0);
        assert_eq!(
            u,
            Unit {
                holder: w(&at),
                status: Unit::HELD,
                flags,
                acquired_ms: BLOCK.time_ms,
                holder_count: 1,
                history_root: root,
                ..Unit::default()
            },
            "unit {n}"
        );
    }
    assert_eq!(holding(&after, &id, 2, &QW).quantity, 2);
    assert_eq!(owned(&after, Owned::WORK, &id, &ADDR).quantity, 31);
    assert!(!records::exists(&after, &keys::holding(&id, 1, &P)).unwrap(), "nothing at the identity");
    conserved(&after, &id);
}

#[test]
fn mint_checks_in_order() {
    let (s, id) = with_open_work(&world(), work_body());
    let p = params();
    let mut o = Overlay::new(&s);
    let mut minting = |who, b: NftMint| run(&mut o, who, &p, |s, c| mint(s, c, &b));
    let ok = mint_body(id, 1, vec![entry(BOB, 1)]);
    assert_eq!(minting(by(P, ADDR), mint_body([9; 32], 1, vec![entry(BOB, 1)])), Err(Fail::field(codes::NOT_FOUND, 1)));
    assert_eq!(minting(by(P, ADDR), mint_body(id, 3, vec![entry(BOB, 1)])), Err(Fail::field(codes::NOT_FOUND, 2)));
    // 5: no award in a FIXED class; the holder of MINT; no payment.
    assert_eq!(
        minting(by(P, ADDR), NftMint { award_index: 1, ..ok.clone() }),
        Err(Fail::field(codes::MINT_NOT_AUTHORIZED, 5))
    );
    assert_eq!(minting(by(Q, QW), ok.clone()), Err(Fail::field(codes::POWER_NOT_HELD, 1)));
    assert_eq!(minting(by(P, ADDR), NftMint { pay: 1, ..ok.clone() }), Err(Fail::field(codes::PRICE_MISMATCH, 4)));
    // 6: the cap, and the numbered bounds.
    assert_eq!(minting(by(P, ADDR), mint_body(id, 1, vec![entry(BOB, 1_001)])), Err(Fail::field(codes::SUPPLY_CAP, 3)));
    assert_eq!(minting(by(P, ADDR), mint_body(id, 2, vec![entry(BOB, 11)])), Err(Fail::field(codes::SUPPLY_CAP, 3)));
    let few = Params::new(Rules { max_mint_units: 2, ..Rules::nft_preview([0; 32]) });
    let (h, sg) = by(P, ADDR);
    assert_eq!(
        mint(&mut o, &cx(&h, &sg, &few), &mint_body(id, 2, vec![entry(BOB, 3)])),
        Err(Fail::field(codes::LIMIT, 3))
    );
    assert!(o.diff().is_empty());
    // Up to the cap exactly, then nothing.
    assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(id, 1, vec![entry(BOB, 1_000)]))), Ok(()));
    assert_eq!(
        run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(id, 1, vec![entry(BOB, 1)]))),
        Err(Fail::field(codes::SUPPLY_CAP, 3))
    );
    // A draft mints nothing; a closed class neither.
    let mut d = s.copy_full();
    typed::put(&mut d, &keys::work(&id), &Work { status: Work::DRAFT, ..work_of(&s, &id) }).unwrap();
    let mut o = Overlay::new(&d);
    assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &ok)), Err(Fail::field(codes::WORK_NOT_OPEN, 1)));
    let mut closed = s.copy_full();
    typed::put(&mut closed, &keys::nft_class(&id, 1), &NftClass { closes_ms: BLOCK.time_ms, ..class_of(&s, &id, 1) })
        .unwrap();
    let mut o = Overlay::new(&closed);
    assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &ok)), Err(Fail::field(codes::CLASS_CLOSED, 2)));
}

#[test]
fn an_original_is_minted_once_per_content_and_creator() {
    let s = world();
    let p = params();
    // Work A, an ORIGINAL class of one unit.
    let original = |id| ClassAdd { role: role::ORIGINAL, cap: 1, ..class_body(id, true, 1) };
    let open = |s: &State, tx: B32, body: WorkCreate| -> (State, B32) {
        let mut o = Overlay::new(s);
        let (h, sg) = by(P, ADDR);
        work_create(&mut o, &Cx { tx_id: &tx, ..cx(&h, &sg, &p) }, &body).unwrap();
        let id = ids::object_id(&tx, 0, ids::kind::WORK);
        run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &original(id))).unwrap();
        run(&mut o, by(P, ADDR), &p, |s, c| creator_accept(s, c, &accept_body(id, 1))).unwrap();
        (applied(s, o), id)
    };
    let (s, a) = open(&s, [0x01; 32], work_body());
    let mut o = Overlay::new(&s);
    assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(a, 1, vec![entry(ADDR, 1)]))), Ok(()));
    let s = applied(&s, o);
    let seal = typed::get::<OriginalSeal, _>(&s, &keys::original_seal(&P, &ROOT)).unwrap();
    assert_eq!(seal, OriginalSeal { work_id: a, currency: fake() });
    // Work B, the same content as new: refused at its first mint.
    let (s, b) = open(&s, [0x02; 32], work_body());
    let mut o = Overlay::new(&s);
    let r = run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(b, 1, vec![entry(ADDR, 1)])));
    assert_eq!(r, Err(Fail::field(codes::ORIGINAL_USED, 2)));
    // Work C, a declared re-edition of A: minted, the seal unchanged.
    let (s, c_id) = open(&s, [0x03; 32], WorkCreate { re_edition_of: a, ..work_body() });
    let mut o = Overlay::new(&s);
    assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(c_id, 1, vec![entry(ADDR, 1)]))), Ok(()));
    let after = applied(&s, o);
    assert_eq!(typed::get::<OriginalSeal, _>(&after, &keys::original_seal(&P, &ROOT)).unwrap().work_id, a);
}

#[test]
fn a_transfer_lands_at_once_address_to_address() {
    let (s, id) = with_open_work(&world(), work_body());
    let p = params();
    let mut o = Overlay::new(&s);
    run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(id, 1, vec![entry(ADDR, 30)]))).unwrap();
    run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(id, 2, vec![entry(ADDR, 2)]))).unwrap();
    let s = applied(&s, o);
    let later = Block { height: 12, time_ms: BLOCK.time_ms + 1_000 };
    let sending = |o: &mut Run<'_>, from: [u8; 20], b: NftTransfer| {
        let (h, sg) = zero(from);
        transfer(o, &Cx { block: &later, ..cx(&h, &sg, &p) }, &b)
    };
    let mut o = Overlay::new(&s);
    // The checks in order.
    assert_eq!(sending(&mut o, ADDR, send([9; 32], 1, 0, 1, BOB)), Err(Fail::field(codes::NOT_FOUND, 1)));
    assert_eq!(sending(&mut o, ADDR, send(id, 3, 0, 1, BOB)), Err(Fail::field(codes::NOT_FOUND, 2)));
    assert_eq!(sending(&mut o, ADDR, send(id, 1, 4, 1, BOB)), Err(Fail::field(codes::UNIT_STATE, 3)));
    assert_eq!(sending(&mut o, ADDR, send(id, 2, 0, 1, BOB)), Err(Fail::field(codes::UNIT_STATE, 3)));
    assert_eq!(sending(&mut o, ADDR, send(id, 1, 0, 1, ADDR)), Err(Fail::field(codes::NFT_SELF_TRANSFER, 6)));
    assert_eq!(sending(&mut o, ADDR, send(id, 1, 0, 31, BOB)), Err(Fail::field(codes::INSUFFICIENT_HOLDING, 4)));
    assert_eq!(sending(&mut o, BOB, send(id, 1, 0, 1, CAROL)), Err(Fail::field(codes::INSUFFICIENT_HOLDING, 4)));
    assert_eq!(sending(&mut o, BOB, send(id, 2, 1, 1, CAROL)), Err(Fail::field(codes::UNIT_STATE, 3)));
    assert_eq!(sending(&mut o, ADDR, send(id, 2, 9, 1, BOB)), Err(Fail::field(codes::NOT_FOUND, 3)));
    assert_eq!(
        sending(&mut o, ADDR, NftTransfer { fee: 1, ..send(id, 1, 0, 1, BOB) }),
        Err(Fail::field(codes::PRICE_MISMATCH, 8))
    );
    assert!(o.diff().is_empty());
    // 10 pooled units to BOB, a wallet of no identity: they land, and lose
    // the primary mark; the rest of ADDR's stay primary.
    assert_eq!(sending(&mut o, ADDR, send(id, 1, 0, 10, BOB)), Ok(()));
    // Unit 1 to BOB.
    assert_eq!(sending(&mut o, ADDR, send(id, 2, 1, 1, BOB)), Ok(()));
    let after = applied(&s, o);
    let a = holding(&after, &id, 1, &ADDR);
    assert_eq!((a.quantity, a.primary_qty), (20, 20));
    // The clock: 30 units held for 1,000 ms before the send, 10 of them
    // leaving with a third of the quantity-time.
    assert_eq!((a.qty_ms, a.last_update_ms, a.avg_acquired_ms), (20_000, later.time_ms, BLOCK.time_ms));
    let b = holding(&after, &id, 1, &BOB);
    assert_eq!((b.quantity, b.primary_qty, b.avg_acquired_ms, b.qty_ms), (10, 0, later.time_ms, 0));
    let u = unit(&after, &id, 2, 1);
    assert_eq!(
        (u.holder, u.acquired_ms, u.holder_count, u.transfer_count, u.nonce, u.flags, u.total_held_ms),
        (w(&BOB), later.time_ms, 2, 1, 1, 0, 1_000)
    );
    conserved(&after, &id);
    // BOB, a wallet of no identity, sends on.
    let mut o = Overlay::new(&after);
    assert_eq!(sending(&mut o, BOB, send(id, 1, 0, 10, CAROL)), Ok(()));
    let after = applied(&after, o);
    assert!(!records::exists(&after, &keys::holding(&id, 1, &w(&BOB))).unwrap(), "a holding at 0 is deleted");
    assert_eq!(owned(&after, Owned::WORK, &id, &BOB).quantity, 1, "BOB still holds unit 1");
    assert_eq!(holding(&after, &id, 1, &CAROL).quantity, 10);
    conserved(&after, &id);
}

#[test]
fn the_primary_mark_moves_between_a_creators_wallets() {
    // P binds a second wallet; units sent from ADDR to it stay primary.
    let (mut s, id) = with_open_work(&world(), work_body());
    let second: [u8; 20] = [0xa2; 20];
    typed::put(
        &mut s,
        &keys::address_binding(&second),
        &AddressBinding { principal_id: P, via: 1, ..Default::default() },
    )
    .unwrap();
    let p = params();
    let mut o = Overlay::new(&s);
    run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(id, 1, vec![entry(ADDR, 5)]))).unwrap();
    run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(id, 2, vec![entry(ADDR, 1)]))).unwrap();
    run(&mut o, zero(ADDR), &p, |s, c| transfer(s, c, &send(id, 1, 0, 5, second))).unwrap();
    run(&mut o, zero(ADDR), &p, |s, c| transfer(s, c, &send(id, 2, 1, 1, second))).unwrap();
    let after = applied(&s, o);
    assert_eq!(holding(&after, &id, 1, &second).primary_qty, 5);
    assert_eq!(unit(&after, &id, 2, 1).flags, Unit::PRIMARY_PENDING);
}

#[test]
fn burn_destroys_the_holders_own_units() {
    let (s, id) = with_open_work(&world(), work_body());
    let p = params();
    let mut o = Overlay::new(&s);
    run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(id, 1, vec![entry(BOB, 8)]))).unwrap();
    run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(id, 2, vec![entry(BOB, 1)]))).unwrap();
    let s = applied(&s, o);
    let mut o = Overlay::new(&s);
    let mut burning = |from, b: NftBurn| run(&mut o, zero(from), &p, |s, c| burn(s, c, &b));
    assert_eq!(burning(BOB, burn_body(id, 3, 0, 1)), Err(Fail::field(codes::NOT_FOUND, 2)));
    assert_eq!(burning(BOB, burn_body(id, 1, 1, 1)), Err(Fail::field(codes::UNIT_STATE, 3)));
    assert_eq!(burning(CAROL, burn_body(id, 1, 0, 1)), Err(Fail::field(codes::INSUFFICIENT_HOLDING, 4)));
    assert_eq!(burning(CAROL, burn_body(id, 2, 1, 1)), Err(Fail::field(codes::UNIT_STATE, 3)));
    assert_eq!(burning(BOB, burn_body(id, 1, 0, 3)), Ok(()));
    assert_eq!(burning(BOB, burn_body(id, 2, 1, 1)), Ok(()));
    let after = applied(&s, o);
    let c = class_of(&after, &id, 1);
    assert_eq!((c.minted, c.burned, holding(&after, &id, 1, &BOB).quantity), (8, 3, 5));
    // A burned unit keeps its record.
    let u = unit(&after, &id, 2, 1);
    assert_eq!((u.status, u.holder, u.nonce), (Unit::BURNED, ZERO32, 1));
    assert!(!records::exists(&after, &keys::holding(&id, 2, &w(&BOB))).unwrap());
    conserved(&after, &id);
    // A burn reopens no room under the cap.
    let mut o = Overlay::new(&after);
    let r = run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(id, 2, vec![entry(BOB, 10)])));
    assert_eq!(r, Err(Fail::field(codes::SUPPLY_CAP, 3)));
}

#[test]
fn after_the_switch_a_work_burns_and_nothing_else() {
    let (s, id) = with_open_work(&world(), work_body());
    let p = params();
    let mut o = Overlay::new(&s);
    run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(id, 1, vec![entry(BOB, 4)]))).unwrap();
    let s = applied(&s, o);
    let after_switch = Params::new(Rules { currency_asset: ids::asset_6529(), ..Rules::nft_preview([0; 32]) });
    let mut o = Overlay::new(&s);
    let retired = Err(Fail::field(codes::WORK_RETIRED, 1));
    assert_eq!(
        run(&mut o, by(P, ADDR), &after_switch, |s, c| mint(s, c, &mint_body(id, 1, vec![entry(BOB, 1)]))),
        retired
    );
    assert_eq!(run(&mut o, zero(BOB), &after_switch, |s, c| transfer(s, c, &send(id, 1, 0, 1, CAROL))), retired);
    assert_eq!(run(&mut o, by(P, ADDR), &after_switch, |s, c| class_add(s, c, &class_body(id, false, 1))), retired);
    assert_eq!(run(&mut o, zero(BOB), &after_switch, |s, c| burn(s, c, &burn_body(id, 1, 0, 4))), Ok(()));
}

#[test]
fn the_clocks_average_by_quantity() {
    // 10 units at t, then 30 more at t + 400: the average moves three
    // quarters of the way, and qtyMs counts the first 10 for 400 ms.
    let mut c = Clock { quantity: 0, avg_acquired_ms: 0, last_update_ms: 0, qty_ms: 0 };
    c.acquire(10, 1_000).unwrap();
    assert_eq!((c.quantity, c.avg_acquired_ms, c.qty_ms), (10, 1_000, 0));
    c.acquire(30, 1_400).unwrap();
    assert_eq!((c.quantity, c.avg_acquired_ms, c.qty_ms, c.last_update_ms), (40, 1_300, 4_000, 1_400));
    // Disposing of a quarter takes a quarter of qtyMs; the average stays.
    c.dispose(10, 1_500).unwrap();
    assert_eq!((c.quantity, c.avg_acquired_ms, c.qty_ms), (30, 1_300, 6_000));
    // A basis blends the units no auction holds, floored either way.
    assert_eq!(blend(0, 0, 7, 3), Ok(7));
    assert_eq!(blend(10, 3, 0, 1), Ok(7));
    assert_eq!(blend(10, 2, 0, 1), Ok(6));
    assert_eq!(blend(u128::MAX / 2, u64::MAX, u128::MAX / 2, u64::MAX), Ok(u128::MAX / 2));
}

#[test]
fn signers_step_5_refuses_stop_the_block() {
    let s = world();
    let p = params();
    let mut o = Overlay::new(&s);
    let b = mint_body([9; 32], 1, vec![entry(BOB, 1)]);
    assert!(matches!(run(&mut o, zero(ADDR), &p, |s, c| mint(s, c, &b)), Err(Fail::Stop(_))));
    assert!(matches!(run(&mut o, zero(ADDR), &p, |s, c| work_create(s, c, &work_body())), Err(Fail::Stop(_))));
    let t = send([9; 32], 1, 0, 1, BOB);
    assert!(matches!(run(&mut o, by(P, ADDR), &p, |s, c| transfer(s, c, &t)), Err(Fail::Stop(_))));
    let bn = burn_body([9; 32], 1, 0, 1);
    assert!(matches!(run(&mut o, by(P, ADDR), &p, |s, c| burn(s, c, &bn)), Err(Fail::Stop(_))));
    assert!(o.diff().is_empty());
}

/// An admitted transaction of `op` with header `h`, with the tests'
/// `TX_ID`.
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

fn executed(s: &State, a: &chain_tx::envelope::Admitted) -> tx::Executed {
    executed_under(s, a, &params())
}

fn executed_under(s: &State, a: &chain_tx::envelope::Admitted, p: &Params) -> tx::Executed {
    let ordinal = crate::EntryOrdinal::new();
    let env = Env { block: BLOCK, params: p, tdh: &NO_TDH, entry_ordinal: &ordinal };
    match tx::execute(s, &env, a).unwrap() {
        TxOutcome::Executed(e) => e,
        other => panic!("not executed: {other:?}"),
    }
}

#[test]
fn each_transaction_is_charged_its_opwork_and_new_state_within_admission() {
    // 5.4: the fixed opWork, what the body adds, sigWork and 50 RU a new
    // state byte; each handler's new state within its admission bound, and
    // its records' sizes as chain-tx's prices count them.
    let rules = Rules::nft_preview([0; 32]);
    let (read, absent) = (rules.prices().read(), rules.prices().absent());
    let sig = chain_tx::work::SECP256K1_SIG_WORK;
    let rpb = u64::from(rules.state_ru_per_byte);
    let admission = |op: &Op| chain_tx::work::admission_op_work(op, &rules).unwrap();
    let bound = |op: &Op| chain_tx::work::handler_bound_bytes_under(op, &rules);
    let mut s = world();
    let mut nonces = std::collections::BTreeMap::new();
    let mut step = |s: &mut State, h: TxHeader, op: Op, want_work: u64, want_bytes: u64| {
        let n = nonces.entry(h.key_id).or_insert(0u64);
        let h = TxHeader { nonce: *n, max_work: 3_000_000, ..h };
        *n += 1;
        let e = executed(s, &admitted_tx(h, op.clone()));
        assert_eq!((e.code, e.op_work, e.handler_bytes), (codes::OK, want_work, want_bytes), "{op:?}");
        assert!(e.op_work <= admission(&op), "{op:?}");
        assert!(e.handler_bytes <= bound(&op), "{op:?}");
        assert_eq!(e.ru_used, e.op_work + sig + rpb * (e.envelope_bytes + e.handler_bytes));
        s.apply(&e.diff).unwrap();
    };
    let wh = TxHeader { principal: P, key_type: 1, key_id: w(&ADDR), ..TxHeader::default() };
    let cid37 = {
        let mut c = vec![0x01, 0x81, 0x01, 0x12, 0x20];
        c.extend([7u8; 32]);
        c
    };
    // A collection with 11 bans and a 37-byte Cid, its number the kind's
    // first: the bound exactly.
    let bans: Vec<u8> = [2, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13].to_vec();
    let c = Op::CollectionCreate(CollectionCreate { bans: no::Bans(bans), metadata_cid: cid37, ..collection_body() });
    let c_bytes = price::COLLECTION_BYTES + 11 * price::BAN_BYTES + 37 + price::NUMBER_BYTES + price::COUNTER_BYTES;
    assert_eq!(bound(&c), c_bytes);
    step(&mut s, wh.clone(), c, price::COLLECTION_CREATE, c_bytes);
    // A standalone work: one creator's read and each share's Receivable;
    // Work, Covenant of two powers and two one-share Splits.
    let wk = Op::WorkCreate(Box::new(work_body()));
    let w_bytes =
        price::WORK_BYTES + 32 + price::COVENANT_BYTES + 2 * price::POWER_BYTES + 2 * (price::SPLIT_BYTES + 35);
    assert_eq!(bound(&wk), w_bytes);
    step(&mut s, wh.clone(), wk, price::WORK_CREATE + 3 * read, w_bytes);
    let id = work_id();
    let class = |numbered| Op::ClassAdd(Box::new(class_body(id, numbered, 100)));
    step(&mut s, wh.clone(), class(false), price::CLASS_ADD, price::CLASS_BYTES);
    step(&mut s, wh.clone(), class(true), price::CLASS_ADD, price::CLASS_BYTES);
    // The opening acceptance: the WORK number, the kind's first.
    let acc = Op::CreatorAccept(accept_body(id, 2));
    step(
        &mut s,
        wh.clone(),
        acc,
        price::CREATOR_ACCEPT + price::ACCEPT_OPENS,
        price::NUMBER_BYTES + price::COUNTER_BYTES,
    );
    // Mints to addresses never written: a Holding and an Owned each (no
    // collection), and a Unit a numbered unit.
    let m = Op::NftMint(mint_body(id, 1, vec![entry(BOB, 5), entry(CAROL, 5)]));
    step(&mut s, wh.clone(), m, price::MINT + 2 * price::MINT_ENTRY, 2 * (price::HOLDING_BYTES + price::OWNED_BYTES));
    let m = Op::NftMint(mint_body(id, 2, vec![entry(BOB, 2)]));
    let m_bytes = price::HOLDING_BYTES + 2 * price::UNIT_BYTES;
    step(&mut s, wh.clone(), m, price::MINT + price::MINT_ENTRY + 2 * absent, m_bytes);
    // BOB pays its own fees from its address at principal zero.
    money::credit(&mut s, HolderKind::Address, &w(&BOB), &fake(), ONE).unwrap();
    let zb = TxHeader { principal: ZERO32, key_type: 1, key_id: w(&BOB), ..TxHeader::default() };
    let t = Op::NftTransfer(send(id, 1, 0, 2, QW));
    step(&mut s, zb.clone(), t, price::TRANSFER, price::HOLDING_BYTES + price::OWNED_BYTES);
    // QW's Owned counter of the work exists now: its Holding of class 2 alone.
    let t = Op::NftTransfer(send(id, 2, 1, 1, QW));
    step(&mut s, zb.clone(), t, price::TRANSFER + read, price::HOLDING_BYTES);
    let b = Op::NftBurn(burn_body(id, 2, 2, 1));
    step(&mut s, zb.clone(), b, price::BURN + read, 0);
    conserved(&s, &id);
    // Each record's size is what the prices count, from its encoding.
    let size = |k: Vec<u8>| chain_tx::work::record_size(&k, s.get(&k).unwrap().as_deref());
    assert_eq!(size(keys::nft_class(&id, 1)), price::CLASS_BYTES);
    assert_eq!(size(keys::unit(&id, 2, 1)), price::UNIT_BYTES);
    assert_eq!(size(keys::holding(&id, 1, &w(&CAROL))), price::HOLDING_BYTES);
    assert_eq!(size(keys::owned(Owned::WORK, &id, &w(&CAROL))), price::OWNED_BYTES);
}

#[test]
fn a_failed_handler_writes_nothing_of_its_own() {
    // A mint by Q, who holds no MINT: 0x3412 naming field 1, the envelope's
    // writes alone.
    let (s, id) = with_open_work(&world(), work_body());
    let h = TxHeader { principal: Q, key_type: 1, key_id: w(&QW), max_work: 3_000_000, ..TxHeader::default() };
    let e = executed(&s, &admitted_tx(h, Op::NftMint(mint_body(id, 1, vec![entry(BOB, 1)]))));
    assert_eq!((e.code, e.detail), (codes::POWER_NOT_HELD, codes::detail(1, 0)));
    assert_eq!(e.handler_bytes, 0);
    let mut after = s.copy_full();
    after.apply(&e.diff).unwrap();
    assert!(!records::exists(&after, &keys::holding(&id, 1, &w(&BOB))).unwrap());
}

/// `s` with P's open work, 30 pooled units and numbered units 1 and 2 at
/// ADDR, minted under the held sends.
fn with_units(held: &Params) -> (State, B32) {
    let (s, id) = with_open_work(&world(), work_body());
    let mut o = Overlay::new(&s);
    run(&mut o, by(P, ADDR), held, |s, c| mint(s, c, &mint_body(id, 1, vec![entry(ADDR, 30)]))).unwrap();
    run(&mut o, by(P, ADDR), held, |s, c| mint(s, c, &mint_body(id, 2, vec![entry(ADDR, 2)]))).unwrap();
    (applied(&s, o), id)
}

fn receipt_of<V: StateView>(v: &V, id: &B32) -> Receipt {
    typed::get::<Receipt, _>(v, &keys::receipt(id)).unwrap()
}

fn sent_count<V: StateView>(v: &V, side: u8, a: &[u8; 20]) -> ReceiptCount {
    typed::get::<ReceiptCount, _>(v, &keys::receipt_count(side, &w(a))).unwrap()
}

#[test]
fn a_send_to_an_address_that_never_signed_waits_and_is_taken() {
    let p = held_params();
    let (s, id) = with_units(&p);
    // Each send's one receipt is its transaction's first.
    let tx2 = [0x72; 32];
    let (r0, r1) = (ids::receipt_id(&TX_ID, 1), ids::receipt_id(&tx2, 1));
    let mut o = Overlay::new(&s);
    // BOB has never signed: 10 pooled and unit 1 wait.
    run(&mut o, zero(ADDR), &p, |s, c| transfer(s, c, &send(id, 1, 0, 10, BOB))).unwrap();
    run_tx(&mut o, zero(ADDR), &p, &tx2, |s, c| transfer(s, c, &send(id, 2, 1, 1, BOB))).unwrap();
    let after = applied(&s, o);
    let a = holding(&after, &id, 1, &ADDR);
    assert_eq!((a.quantity, a.primary_qty, a.open_receipts), (20, 20, 1));
    assert_eq!(owned(&after, Owned::WORK, &id, &ADDR).open_receipts, 2);
    assert_eq!(holding(&after, &id, 1, &BOB), Holding::default());
    assert_eq!((class_of(&after, &id, 1).pending_qty, class_of(&after, &id, 2).pending_qty), (10, 1));
    let r = receipt_of(&after, &r0);
    assert_eq!((r.sender, r.recipient, r.quantity, r.origin), (w(&ADDR), w(&BOB), 10, Receipt::TRANSFER));
    assert_eq!((r.expires_ms, r.primary_qty), (BLOCK.time_ms + 30 * DAY, 10));
    let u = unit(&after, &id, 2, 1);
    assert_eq!((u.status, u.holder, u.lock_ref, u.nonce), (Unit::PENDING, ZERO32, r1, 1));
    assert_eq!(sent_count(&after, ReceiptCount::SENDER, &ADDR).open, 2);
    assert_eq!(sent_count(&after, ReceiptCount::RECIPIENT, &BOB).open, 2);
    conserved(&after, &id);
    // A waiting unit neither moves nor burns.
    let mut o = Overlay::new(&after);
    assert_eq!(
        run(&mut o, zero(ADDR), &p, |s, c| transfer(s, c, &send(id, 2, 1, 1, QW))),
        Err(Fail::field(codes::UNIT_STATE, 3))
    );
    // The claim: CAROL can't take BOB's, and BOB takes no fee in a FREE
    // class.
    let take = |rid| no::ReceiptAccept { receipt_id: rid, fee: 0 };
    assert_eq!(
        run(&mut o, zero(CAROL), &p, |s, c| receipt_accept(s, c, &take(r0))),
        Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1))
    );
    assert_eq!(
        run(&mut o, zero(BOB), &p, |s, c| receipt_accept(s, c, &no::ReceiptAccept { receipt_id: r0, fee: 1 })),
        Err(Fail::field(codes::PRICE_MISMATCH, 2))
    );
    assert_eq!(
        run(&mut o, zero(BOB), &p, |s, c| receipt_accept(s, c, &take([5; 32]))),
        Err(Fail::field(codes::NOT_FOUND, 1))
    );
    assert!(o.diff().is_empty());
    run(&mut o, zero(BOB), &p, |s, c| receipt_accept(s, c, &take(r0))).unwrap();
    run(&mut o, zero(BOB), &p, |s, c| receipt_accept(s, c, &take(r1))).unwrap();
    let taken = applied(&after, o);
    let b = holding(&taken, &id, 1, &BOB);
    assert_eq!((b.quantity, b.primary_qty, b.avg_acquired_ms), (10, 0, BLOCK.time_ms));
    assert_eq!(holding(&taken, &id, 1, &ADDR).open_receipts, 0);
    assert!(!records::exists(&taken, &keys::receipt(&r0)).unwrap());
    let u = unit(&taken, &id, 2, 1);
    assert_eq!((u.status, u.holder, u.lock_ref, u.holder_count, u.transfer_count), (Unit::HELD, w(&BOB), ZERO32, 2, 1));
    assert_eq!(u.flags & Unit::PRIMARY_PENDING, 0, "BOB is no creator");
    // Both counts, at 0, are deleted.
    for (side, a) in [(ReceiptCount::RECIPIENT, BOB), (ReceiptCount::SENDER, ADDR)] {
        assert!(!records::exists(&taken, &keys::receipt_count(side, &w(&a))).unwrap());
    }
    conserved(&taken, &id);
}

#[test]
fn what_nobody_takes_goes_back_to_its_sender() {
    let p = held_params();
    let (s, id) = with_units(&p);
    let mut o = Overlay::new(&s);
    // A mint by receipt and a send by receipt to BOB, who never signs.
    run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(id, 2, vec![entry(BOB, 1)]))).unwrap();
    run_tx(&mut o, zero(ADDR), &p, &[0x72; 32], |s, c| transfer(s, c, &send(id, 1, 0, 4, BOB))).unwrap();
    let mut after = applied(&s, o);
    let minted = unit(&after, &id, 2, 3);
    assert_eq!((minted.status, minted.holder_count, minted.flags), (Unit::PENDING, 0, Unit::PRIMARY_PENDING));
    assert_eq!(class_of(&after, &id, 2).minted, 3);
    conserved(&after, &id);
    // Thirty days on, once the day's bucket has ended, the queue gives
    // both back.
    let end = BLOCK.time_ms + 31 * DAY;
    let env = Env { block: Block { height: BLOCK.height + 1, time_ms: end }, params: &p, ..env() };
    let ran = crate::items::run_queue(&mut after, &env, 16, 10_000_000).unwrap();
    assert_eq!(ran.ran.len(), 2);
    assert_eq!(ran.work, 2 * chain_tx::work::nft::receipt_end(p.prices()));
    let u = unit(&after, &id, 2, 3);
    assert_eq!((u.status, u.holder, u.holder_count, u.acquired_ms), (Unit::HELD, w(&ADDR), 1, end));
    assert_eq!(u.flags, Unit::PRIMARY_PENDING, "it comes back as it left");
    let a = holding(&after, &id, 1, &ADDR);
    assert_eq!((a.quantity, a.primary_qty, a.open_receipts), (30, 30, 0));
    assert_eq!(class_of(&after, &id, 2).minted, 3, "nothing is un-minted");
    assert_eq!((class_of(&after, &id, 1).pending_qty, class_of(&after, &id, 2).pending_qty), (0, 0));
    conserved(&after, &id);
}

#[test]
fn the_receipt_bounds_count_each_send_and_a_mints_own() {
    let p = Params::new(Rules { max_receipts_per_sender: 2, ..Rules::nft_held_preview([0; 32]) });
    let (s, id) = with_units(&held_params());
    let mut o = Overlay::new(&s);
    // Three numbered units to BOB would be three receipts: past 2.
    assert_eq!(
        run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &mint_body(id, 2, vec![entry(BOB, 3)]))),
        Err(Fail::Rule(Reject::field(codes::RECEIPT_LIMIT, 3, 1)))
    );
    run(&mut o, zero(ADDR), &p, |s, c| transfer(s, c, &send(id, 1, 0, 1, BOB))).unwrap();
    run_tx(&mut o, zero(ADDR), &p, &[0x72; 32], |s, c| transfer(s, c, &send(id, 1, 0, 1, CAROL))).unwrap();
    assert_eq!(
        run(&mut o, zero(ADDR), &p, |s, c| transfer(s, c, &send(id, 1, 0, 1, BOB))),
        Err(Fail::field(codes::RECEIPT_LIMIT, 6))
    );
    // To an address that has signed, a send lands whatever the counts.
    assert_eq!(run(&mut o, zero(ADDR), &p, |s, c| transfer(s, c, &send(id, 1, 0, 1, QW))), Ok(()));
}

#[test]
fn a_mints_receipts_are_numbered_in_its_bodys_order() {
    let p = held_params();
    let (s, id) = with_units(&p);
    let mut o = Overlay::new(&s);
    // Units 3 and 4 wait for BOB, 5 lands at QW, which has signed, and 6
    // waits for CAROL: the mint's receipts 1, 2 and 3.
    let body = mint_body(id, 2, vec![entry(BOB, 2), entry(QW, 1), entry(CAROL, 1)]);
    run(&mut o, by(P, ADDR), &p, |s, c| mint(s, c, &body)).unwrap();
    // A pooled mint opens one receipt an entry that waits.
    let tx2 = [0x72; 32];
    let pooled = mint_body(id, 1, vec![entry(CAROL, 5), entry(BOB, 3)]);
    run_tx(&mut o, by(P, ADDR), &p, &tx2, |s, c| mint(s, c, &pooled)).unwrap();
    let after = applied(&s, o);
    for (serial, k, to) in [(3, 1, BOB), (4, 2, BOB), (6, 3, CAROL)] {
        let rid = ids::receipt_id(&TX_ID, k);
        assert_eq!(unit(&after, &id, 2, serial).lock_ref, rid);
        let r = receipt_of(&after, &rid);
        assert_eq!((r.recipient, r.serial, r.quantity), (w(&to), serial, 1));
    }
    assert_eq!(unit(&after, &id, 2, 5).holder, w(&QW));
    assert!(!records::exists(&after, &keys::receipt(&ids::receipt_id(&TX_ID, 4))).unwrap());
    for (k, to, q) in [(1, CAROL, 5), (2, BOB, 3)] {
        let r = receipt_of(&after, &ids::receipt_id(&tx2, k));
        assert_eq!((r.recipient, r.serial, r.quantity), (w(&to), 0, q));
    }
    conserved(&after, &id);
}

#[test]
fn a_value_no_row_opens_is_refused_not_halted() {
    let s = world();
    let p = params();
    let (s, id) = with_open_work(&s, work_body());
    let mut o = Overlay::new(&s);
    let window = ClassAdd { supply_rule: supply::WINDOW, ..class_body(id, false, 10) };
    assert_eq!(run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &window)), Err(Fail::field(codes::BAD_ENUM, 4)));
    assert!(o.diff().is_empty());
}

#[test]
fn a_held_send_and_its_claim_are_charged_within_admission() {
    // Under the held sends: a send to an address that never signed adds
    // its Receivable read and its receipt (its RECEIPT_END prepaid); its
    // new state is the Receipt, two first counts and a first queue item,
    // bucket and queue. The claim costs its fixed opWork and the first
    // Holding and Owned of the address that takes the units.
    let p = held_params();
    let rules = &p.rules;
    let read = rules.prices().read();
    let (s, id) = with_units(&p);
    let mut s = s;
    let h = |a: [u8; 20], n: u64| TxHeader {
        principal: ZERO32,
        key_type: 1,
        key_id: w(&a),
        nonce: n,
        max_work: 3_000_000,
        ..TxHeader::default()
    };
    money::credit(&mut s, HolderKind::Address, &w(&ADDR), &fake(), ONE).unwrap();
    let t = Op::NftTransfer(send(id, 1, 0, 3, BOB));
    let e = executed_under(&s, &admitted_tx(h(ADDR, 0), t.clone()), &p);
    assert_eq!(e.code, codes::OK);
    assert_eq!(e.op_work, price::TRANSFER + read + price::receipt(rules.prices()));
    assert_eq!(e.op_work, chain_tx::work::admission_op_work(&t, rules).unwrap());
    assert_eq!(e.handler_bytes, price::RECEIPT_STATE_BYTES);
    assert!(e.handler_bytes <= chain_tx::work::handler_bound_bytes_under(&t, rules));
    s.apply(&e.diff).unwrap();
    // BOB pays its own fee for the claim, from currency it was sent.
    money::credit(&mut s, HolderKind::Address, &w(&BOB), &fake(), ONE).unwrap();
    let rid = ids::receipt_id(&TX_ID, 1);
    let c = Op::ReceiptAccept(no::ReceiptAccept { receipt_id: rid, fee: 0 });
    let e = executed_under(&s, &admitted_tx(h(BOB, 0), c.clone()), &p);
    assert_eq!((e.code, e.op_work), (codes::OK, price::RECEIPT_ACCEPT));
    assert_eq!(e.handler_bytes, price::HOLDING_BYTES + price::OWNED_BYTES, "a work in no collection");
    assert!(e.handler_bytes <= chain_tx::work::handler_bound_bytes_under(&c, rules));
    s.apply(&e.diff).unwrap();
    assert_eq!(holding(&s, &id, 1, &BOB).quantity, 3);
    conserved(&s, &id);
}

/// Rule version 12 as the first chain will run it: row 11's rules from the
/// table's schedule, each row's entry a day after the one before (as
/// chain-tx's tests/held_assets.rs builds them), at version 12 with the
/// created assets, the NFT and its held sends opened over row 11's
/// definition. Row 10's merges are in it.
fn row12_over_row11() -> Params {
    use chain_tx::schedule::{rule_entry, Entry, Schedule};
    const N0: u32 = 20_769;
    let net = chain_tx::ids::NETWORK_ID_VALIDATOR_2;
    let mut es = vec![Entry::new(1, Rules::v1(net).params(), 0, u64::from(N0) * DAY)];
    for v in 2..=11 {
        es.push(rule_entry(&Schedule::new(es.clone(), net), v, Some(N0 + v - 1)).unwrap());
    }
    let last = es.len() - 1;
    let r11 = Schedule::new(es, net).rules(last).unwrap().clone();
    assert_eq!(r11.version, 11);
    let mut r = Rules { version: 12, ..r11 };
    let mut d = chain_tx::versions::Definition::of(&r);
    chain_tx::assets::open(&mut d);
    chain_tx::nft::open(&mut d);
    chain_tx::nft_held::open(&mut d);
    r.define(&d);
    Params::new(r)
}

/// What a merge does to the NFT on rule version 12 over rows 10 and 11, as
/// it ships (1.22 and 1.18): merges run beside it and
/// nothing here reads them, so a merged identity keeps its places and its
/// heir takes none. Q is a creator of P's draft, in P's collection, and the
/// first creator of its own open work, whose MINT power that makes Q's; it
/// holds two of its units at QW. Then Q merges into C, as a finished merge
/// leaves them: QW bound to C as a merge binds it (AddressBinding::MERGED),
/// Q MERGED into C, C's `mergedFrom` naming Q; QW counts as a creator's
/// address for Q's work before and no longer after (`creator_side`; 1.22,
/// the reference). tests/nft_over_row11.rs runs the merge itself. C
/// accepting the draft, or refusing it while it is live, is refused 0x1004
/// (NOT_AUTHORIZED_FOR_OBJECT, field 1), as for any identity that is
/// neither a creator nor its maker, with QW or C's own wallet; P's
/// acceptance leaves it a draft, which expires (0x3424 DRAFT_EXPIRED, and
/// anyone then refuses it away). C can't mint Q's work, 0x3412
/// (POWER_NOT_HELD, field 1), and Q's units stay at QW.
#[test]
fn a_merged_creator_keeps_its_places_and_its_heir_takes_none() {
    let p = row12_over_row11();
    assert!(p.runs(code::IDENTITY_MERGE, 1) && p.nft() && p.nft_held() && p.assets());
    let s0 = world();
    let mut o = Overlay::new(&s0);
    // P's collection and a draft in it of P and Q.
    run(&mut o, by(P, ADDR), &p, |s, c| collection_create(s, c, &collection_body())).unwrap();
    let draft =
        WorkCreate { collection_id: collection_id(), conservation_tier: 0, creators: vec![P, Q], ..work_body() };
    let (tx2, tx3): (B32, B32) = ([0x7e; 32], [0x7f; 32]);
    run_tx(&mut o, by(P, ADDR), &p, &tx2, |s, c| work_create(s, c, &draft)).unwrap();
    let d = ids::object_id(&tx2, 0, ids::kind::WORK);
    run(&mut o, by(P, ADDR), &p, |s, c| class_add(s, c, &class_body(d, false, 100))).unwrap();
    // Q's own work, open, and two of its units at QW.
    let own = WorkCreate {
        creators: vec![Q],
        primary_split: vec![share(QW, 10_000)],
        resale_split: vec![share(QW, 10_000)],
        ..work_body()
    };
    run_tx(&mut o, by(Q, QW), &p, &tx3, |s, c| work_create(s, c, &own)).unwrap();
    let qs = ids::object_id(&tx3, 0, ids::kind::WORK);
    run(&mut o, by(Q, QW), &p, |s, c| class_add(s, c, &class_body(qs, false, 1_000))).unwrap();
    run(&mut o, by(Q, QW), &p, |s, c| creator_accept(s, c, &accept_body(qs, 1))).unwrap();
    run(&mut o, by(Q, QW), &p, |s, c| mint(s, c, &mint_body(qs, 1, vec![entry(QW, 2)]))).unwrap();
    let mut s = applied(&s0, o);
    assert_eq!(work_of(&s, &qs).status, Work::OPEN);
    // Q merges into C, which has its own wallet CW.
    // Without the heir rule, as rule version 12's rule set runs it.
    let side = |s: &State, a: &[u8; 20], id: &B32| creator_side(s, &w(a), &work_of(s, id), false).unwrap().0;
    assert!(side(&s, &QW, &qs) && side(&s, &QW, &d), "QW is Q's, a creator's");
    let (c_id, cw): (B32, [u8; 20]) = ([0xc5; 32], [0xc5; 20]);
    let q = typed::get::<Principal, _>(&s, &keys::principal(&Q)).unwrap();
    let merged = Principal { status: Principal::MERGED, merged_into: c_id, wallets: 0, ..q };
    typed::put(&mut s, &keys::principal(&Q), &merged).unwrap();
    let c = Principal { handle: "carol_3".into(), wallets: 2, merged_from: vec![Q], ..principal() };
    typed::put(&mut s, &keys::principal(&c_id), &c).unwrap();
    let own = AddressBinding { principal_id: c_id, via: AddressBinding::ANCHOR, ..Default::default() };
    typed::put(&mut s, &keys::address_binding(&cw), &own).unwrap();
    let moved = AddressBinding { principal_id: c_id, via: AddressBinding::MERGED, ..Default::default() };
    typed::put(&mut s, &keys::address_binding(&QW), &moved).unwrap();
    typed::put(&mut s, &keys::bound_at(&c_id, 0), &BoundAt { address: cw }).unwrap();
    typed::put(&mut s, &keys::bound_at(&c_id, 1), &BoundAt { address: QW }).unwrap();
    records::remove(&mut s, &keys::bound_at(&Q, 0)).unwrap();
    records::write(&mut s, &keys::receivable(&cw), vec![]).unwrap();
    assert!(!side(&s, &QW, &qs) && !side(&s, &QW, &d), "QW is C's now, no creator's");
    let mut o = Overlay::new(&s);
    let not_a_creator: Result<(), Fail> = Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    for a in [QW, cw] {
        assert_eq!(ca(&mut o, by(c_id, a), &p, accept_body(d, 1)), not_a_creator, "C for Q");
    }
    // Nor does C refuse it away while it is live: only its creators and
    // its maker refuse a draft before it expires.
    let refuse = CreatorAccept { accept: no::accept::REFUSE, ..accept_body(d, 1) };
    for a in [QW, cw] {
        assert_eq!(ca(&mut o, by(c_id, a), &p, refuse.clone()), not_a_creator, "C refusing for Q");
    }
    assert_eq!(ca(&mut o, by(P, ADDR), &p, accept_body(d, 1)), Ok(()));
    let half = work_of(&o, &d);
    assert_eq!((half.status, half.accepted), (Work::DRAFT, 1), "Q's acceptance still missing");
    // The draft expires: nobody accepts it, and anyone refuses it away.
    let late = Block { height: 11, time_ms: half.expires_ms };
    let (h, sg) = by(c_id, QW);
    let at_end = Cx { block: &late, ..cx(&h, &sg, &p) };
    assert_eq!(creator_accept(&mut o, &at_end, &accept_body(d, 1)), Err(Fail::field(codes::DRAFT_EXPIRED, 1)));
    assert_eq!(creator_accept(&mut o, &at_end, &refuse), Ok(()), "anyone, once it expired");
    assert!(!records::exists(&o, &keys::work(&d)).unwrap());
    // C can't use the MINT power Q held, with either wallet.
    let more = mint_body(qs, 1, vec![entry(QW, 1)]);
    for a in [QW, cw] {
        let mut t = Overlay::new(&s);
        let r = run(&mut t, by(c_id, a), &p, |s, c| mint(s, c, &more));
        assert_eq!(r, Err(Fail::field(codes::POWER_NOT_HELD, 1)));
    }
    // Q's units stay at QW, and the work is still Q's.
    let after = applied(&s, o);
    assert_eq!(holding(&after, &qs, 1, &QW).quantity, 2);
    assert_eq!(work_of(&after, &qs).creators, vec![Q]);
    conserved(&after, &qs);
}

/// The heir rule (rule version 14) in these checks.
mod heirs;
