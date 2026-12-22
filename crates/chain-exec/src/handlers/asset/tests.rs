//! The created assets' handlers: each check in order with its code and
//! detail, each effect, rule X, the create fee, conservation, and the
//! work and new state a transaction of each type is charged.

use super::super::testkit::*;
use super::*;
use crate::meter::Meter;
use crate::params::{Env, Params};
use crate::tx::{self, TxOutcome};
use crate::typed::{FeeShares, IdentityImport};
use chain_state::{Overlay, State};
use chain_tx::asset_ops::supply;
use chain_tx::header::TxHeader;
use chain_tx::ops::Op;
use chain_tx::rules::Rules;
use chain_tx::work::asset as price;

const ONE: u128 = 1_000_000_000_000_000_000;
/// A wallet of no identity, and one more.
const BOB: [u8; 20] = [0xb0; 20];
const CAROL: [u8; 20] = [0xc0; 20];
/// Another identity.
const Q: B32 = [0xb2; 32];

fn params() -> Params {
    Params::new(Rules::assets_preview([0; 32]))
}

fn with_fee(fee: u128) -> Params {
    Params::new(Rules { asset_create_fee: fee, ..Rules::assets_preview([0; 32]) })
}

fn fake() -> B32 {
    ids::asset_fake6529()
}

/// A 37-byte Cid, the longest P40 5.2 admits.
fn cid() -> Vec<u8> {
    let mut c = vec![0x01, 0x81, 0x01, 0x12, 0x20];
    c.extend([7u8; 32]);
    c
}

/// The test state as a chain at rule version 12 has it: the identity
/// import done, $fake6529 the first ASSET number and one address numbered,
/// so both counters exist.
fn world() -> State {
    let mut s = state();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    numbers::assign(&mut s, numbers::kind::ASSET, &ZERO32, &fake(), 0).unwrap();
    numbers::assign(&mut s, numbers::kind::ADDRESS, &ZERO32, &address_word(&[0x99; 20]), 0).unwrap();
    s
}

fn create_op(mode: u8, cap: u128, initial: u128) -> AssetCreate {
    AssetCreate {
        symbol: "MEME".into(),
        decimals: 18,
        cap,
        supply_mode: mode,
        initial_supply: initial,
        metadata_cid: vec![],
    }
}

/// The id ASSET_CREATE gives its asset in these tests' transaction.
fn new_id() -> B32 {
    ids::object_id(&TX_ID, 0, ids::kind::ASSET)
}

fn creating(s: &mut Overlay<'_, State>, o: &AssetCreate, p: &Params) -> Result<(), Fail> {
    let (h, w) = (wallet_header(), wallet());
    create(s, &cx(&h, &w, p), o)
}

fn minting(s: &mut Overlay<'_, State>, principal: B32, o: &AssetMint) -> Result<(), Fail> {
    let (h, w, p) = (TxHeader { principal, ..wallet_header() }, wallet(), params());
    mint(s, &cx(&h, &w, &p), o)
}

fn zero_header(a: &[u8; 20]) -> TxHeader {
    TxHeader { principal: ZERO32, key_type: 1, key_id: address_word(a), ..TxHeader::default() }
}

fn burning(s: &mut Overlay<'_, State>, by: [u8; 20], o: &AssetBurn) -> Result<(), Fail> {
    let (h, w, p) = (zero_header(&by), Signer::PreIdentity { address: by }, params());
    burn(s, &cx(&h, &w, &p), o)
}

/// A BALANCE_TRANSFER from `by` at principal zero, through the transfer
/// handler; on success the opWork it added.
fn sending(s: &mut Overlay<'_, State>, by: [u8; 20], o: &BalanceTransfer, p: &Params) -> Result<u64, Fail> {
    let (h, w, m) = (zero_header(&by), Signer::PreIdentity { address: by }, Meter::unlimited());
    super::super::transfer::transfer(s, &Cx { meter: &m, ..cx(&h, &w, p) }, o).map(|()| m.op_work())
}

fn send(asset_id: B32, to: [u8; 20], amount: u128) -> BalanceTransfer {
    BalanceTransfer { asset_id, amount, recipient_kind: RECIPIENT_ADDRESS, recipient: address_word(&to), memo: ZERO32 }
}

fn mint_to(asset_id: B32, to: [u8; 20], amount: u128) -> AssetMint {
    AssetMint { asset_id, amount, recipient_kind: RECIPIENT_ADDRESS, recipient: address_word(&to) }
}

fn held<V: StateView>(v: &V, w: &[u8; 20], asset: &B32) -> u128 {
    balance(v, w, asset).unwrap()
}

fn asset_of<V: StateView>(v: &V, id: &B32) -> Asset {
    typed::get::<Asset, _>(v, &keys::asset(id)).unwrap()
}

/// Every balance of `asset`, at every holder kind: the conservation sum.
fn sum_of(s: &State, asset: &B32) -> u128 {
    s.entries()
        .unwrap()
        .iter()
        .filter(|(k, _)| keys::family_of(k) == Some(keys::family::BALANCE) && k.ends_with(asset))
        .map(|(k, _)| typed::get::<typed::Balance, _>(s, k).unwrap().amount)
        .sum()
}

/// The sum of every balance of `asset` is its `issued` less its `burned`.
fn conserved(s: &State, asset: &B32) {
    let a = asset_of(s, asset);
    assert_eq!(sum_of(s, asset), a.issued - a.burned, "conservation of {}", chain_tx::hash::hex(asset));
}

/// `s` with `o`'s writes.
fn applied(s: &State, o: Overlay<'_, State>) -> State {
    let d = o.into_diff();
    let mut after = s.copy_full();
    after.apply(&d).unwrap();
    after
}

/// A world with a CAPPED asset of cap 1,000 that P controls, 100 of it at
/// ADDR; and its id.
fn with_capped() -> (State, B32) {
    let s = world();
    let mut o = Overlay::new(&s);
    creating(&mut o, &create_op(supply::CAPPED, 1_000 * ONE, 100 * ONE), &params()).unwrap();
    (applied(&s, o), new_id())
}

#[test]
fn create_writes_the_asset_its_meta_its_number_and_the_supply() {
    let s = world();
    let mut o = Overlay::new(&s);
    let c = AssetCreate { metadata_cid: cid(), ..create_op(supply::CAPPED, 1_000 * ONE, 100 * ONE) };
    assert_eq!(creating(&mut o, &c, &params()), Ok(()));
    let after = applied(&s, o);
    let id = new_id();
    assert_eq!(
        asset_of(&after, &id),
        Asset {
            kind: 2,
            decimals: 18,
            cap: 1_000 * ONE,
            issued: 100 * ONE,
            burned: 0,
            controller: P,
            symbol: "MEME".into()
        }
    );
    let meta = typed::get::<AssetMeta, _>(&after, &keys::asset_meta(&id)).unwrap();
    assert_eq!(
        meta,
        AssetMeta { creator: P, pending_controller: ZERO32, created_ms: BLOCK.time_ms, metadata_cid: cid() }
    );
    // The next ASSET number, after $fake6529's 1.
    assert_eq!(numbers::number_of(&after, numbers::kind::ASSET, &ZERO32, &id), Ok(Some(2)));
    // The initial supply at the signing wallet's address, never at P; the
    // wallet's first credit numbers it.
    assert_eq!(held(&after, &ADDR, &id), 100 * ONE);
    assert_eq!(money::balance(&after, HolderKind::Principal, &P, &id), Ok(0));
    assert!(numbers::number_of(&after, numbers::kind::ADDRESS, &ZERO32, &address_word(&ADDR)).unwrap().is_some());
    conserved(&after, &id);
}

#[test]
fn a_fixed_asset_has_no_controller_and_none_issued_writes_no_balance() {
    let s = world();
    let mut o = Overlay::new(&s);
    creating(&mut o, &create_op(supply::FIXED, 21 * ONE, 21 * ONE), &params()).unwrap();
    let after = applied(&s, o);
    let a = asset_of(&after, &new_id());
    assert_eq!((a.controller, a.issued, a.cap), (ZERO32, 21 * ONE, 21 * ONE));
    conserved(&after, &new_id());
    // CAPPED with nothing issued: no Balance record, no ADDRESS number.
    let mut o = Overlay::new(&s);
    creating(&mut o, &create_op(supply::CAPPED, 21 * ONE, 0), &params()).unwrap();
    let after = applied(&s, o);
    assert!(!records::exists(&after, &keys::balance(HOLDER, &address_word(&ADDR), &new_id())).unwrap());
    assert!(numbers::number_of(&after, numbers::kind::ADDRESS, &ZERO32, &address_word(&ADDR)).unwrap().is_none());
    assert_eq!(asset_of(&after, &new_id()).controller, P);
    conserved(&after, &new_id());
}

#[test]
fn the_create_fee_leaves_the_signing_wallet_for_fee_pool() {
    // Rule F: the handler's one check, 0x1007 with detail 0, before any
    // write; on success the fee moves to FEE_POOL and FeeShares.unassigned,
    // and the currency's sum is unchanged.
    let mut s = world();
    money::credit(&mut s, HolderKind::Address, &address_word(&ADDR), &fake(), 5 * ONE - 1).unwrap();
    // P's own balance does not pay it: the wallet signs money.
    money::credit(&mut s, HolderKind::Principal, &P, &fake(), 100 * ONE).unwrap();
    let c = create_op(supply::FIXED, ONE, ONE);
    let mut o = Overlay::new(&s);
    assert_eq!(creating(&mut o, &c, &with_fee(5 * ONE)), Err(Fail::Rule(Reject::new(codes::INSUFFICIENT_BALANCE))));
    assert!(o.diff().is_empty(), "no write before the check");
    money::credit(&mut s, HolderKind::Address, &address_word(&ADDR), &fake(), 1).unwrap();
    let before = sum_of(&s, &fake());
    let mut o = Overlay::new(&s);
    assert_eq!(creating(&mut o, &c, &with_fee(5 * ONE)), Ok(()));
    let after = applied(&s, o);
    assert_eq!(held(&after, &ADDR, &fake()), 0);
    assert_eq!(money::balance(&after, HolderKind::Principal, &P, &fake()), Ok(100 * ONE));
    assert_eq!(money::balance(&after, HolderKind::System, &crate::fees::fee_pool(), &fake()), Ok(5 * ONE));
    assert_eq!(typed::get::<FeeShares, _>(&after, &keys::fee_shares()).unwrap().unassigned, 5 * ONE);
    assert_eq!(sum_of(&after, &fake()), before, "the currency's sum unchanged, nothing burned");
    // At 0 there is no check and no move.
    let w0 = world();
    let mut o = Overlay::new(&w0);
    assert_eq!(creating(&mut o, &c, &with_fee(0)), Ok(()));
    assert_eq!(money::balance(&o, HolderKind::System, &crate::fees::fee_pool(), &fake()), Ok(0));
}

#[test]
fn mint_checks_in_order() {
    let (s, id) = with_capped();
    let mut o = Overlay::new(&s);
    // 0x1002: no such asset.
    assert_eq!(minting(&mut o, P, &mint_to([7; 32], BOB, ONE)), Err(Fail::field(codes::NOT_FOUND, 1)));
    // 0x3401: the currency's kind is 1; no handler issues it.
    let mut c = s.copy_full();
    let fake_asset = Asset { kind: 1, cap: 10 * ONE, controller: P, ..Asset::default() };
    typed::put(&mut c, &keys::asset(&fake()), &fake_asset).unwrap();
    let mut o = Overlay::new(&c);
    assert_eq!(minting(&mut o, P, &mint_to(fake(), BOB, ONE)), Err(Fail::field(codes::ASSET_KIND, 1)));
    // 0x1004: P2 is not the controller; and a FIXED asset has none.
    let mut o = Overlay::new(&s);
    assert_eq!(minting(&mut o, Q, &mint_to(id, BOB, ONE)), Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1)));
    let mut fixed = s.copy_full();
    let f = Asset { controller: ZERO32, ..asset_of(&s, &id) };
    typed::put(&mut fixed, &keys::asset(&id), &f).unwrap();
    let mut o = Overlay::new(&fixed);
    assert_eq!(minting(&mut o, P, &mint_to(id, BOB, ONE)), Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1)));
    // 0x3402: past the cap, by one.
    let mut o = Overlay::new(&s);
    assert_eq!(minting(&mut o, P, &mint_to(id, BOB, 900 * ONE + 1)), Err(Fail::field(codes::SUPPLY_CAP, 2)));
    assert!(o.diff().is_empty());
    // Up to the cap exactly.
    assert_eq!(minting(&mut o, P, &mint_to(id, BOB, 900 * ONE)), Ok(()));
    let after = applied(&s, o);
    assert_eq!((held(&after, &BOB, &id), asset_of(&after, &id).issued), (900 * ONE, 1_000 * ONE));
    assert!(numbers::number_of(&after, numbers::kind::ADDRESS, &ZERO32, &address_word(&BOB)).unwrap().is_some());
    conserved(&after, &id);
    // Then nothing more.
    let mut o = Overlay::new(&after);
    assert_eq!(minting(&mut o, P, &mint_to(id, BOB, 1)), Err(Fail::field(codes::SUPPLY_CAP, 2)));
    // The order: no asset before the controller, the controller before
    // the cap.
    let mut o = Overlay::new(&s);
    assert_eq!(minting(&mut o, Q, &mint_to([7; 32], BOB, ONE)), Err(Fail::field(codes::NOT_FOUND, 1)));
    assert_eq!(
        minting(&mut o, Q, &mint_to(id, BOB, 2_000 * ONE)),
        Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1))
    );
}

#[test]
fn mint_reaches_any_address_the_controllers_own_wallet_included() {
    let (s, id) = with_capped();
    let mut o = Overlay::new(&s);
    assert_eq!(minting(&mut o, P, &mint_to(id, ADDR, 5 * ONE)), Ok(()));
    assert_eq!(minting(&mut o, P, &mint_to(id, CAROL, 5 * ONE)), Ok(()));
    let after = applied(&s, o);
    assert_eq!((held(&after, &ADDR, &id), held(&after, &CAROL, &id)), (105 * ONE, 5 * ONE));
    conserved(&after, &id);
}

/// `s` after the switch: $6529 holds an ASSET number above every asset
/// created before it.
fn switched(s: &State) -> State {
    let mut t = s.copy_full();
    numbers::assign(&mut t, numbers::kind::ASSET, &ZERO32, &ids::asset_6529(), 99).unwrap();
    t
}

#[test]
fn rule_x_a_test_asset_is_burned_and_nothing_else() {
    let (s, id) = with_capped();
    // Before the switch nothing is a test asset.
    assert_eq!(is_test_asset(&s, &id, &asset_of(&s, &id)), Ok(false));
    let t = switched(&s);
    assert_eq!(is_test_asset(&t, &id, &asset_of(&t, &id)), Ok(true));
    // The currency's kind is never one.
    let native = Asset { kind: 1, ..Asset::default() };
    assert_eq!(is_test_asset(&t, &fake(), &native), Ok(false));
    let mut o = Overlay::new(&t);
    assert_eq!(minting(&mut o, P, &mint_to(id, BOB, ONE)), Err(Fail::field(codes::TEST_ASSET, 1)));
    let after_switch = Params::new(Rules { currency_asset: ids::asset_6529(), ..Rules::assets_preview([0; 32]) });
    assert_eq!(
        sending(&mut o, ADDR, &send(id, BOB, ONE), &after_switch),
        Err(Fail::field(codes::TEST_ASSET_TRANSFER, 1))
    );
    assert!(o.diff().is_empty());
    assert_eq!(burning(&mut o, ADDR, &AssetBurn { asset_id: id, amount: ONE }), Ok(()));
    // An asset created after the switch is none.
    let mut later = t.copy_full();
    let late: B32 = [0x1a; 32];
    typed::put(&mut later, &keys::asset(&late), &Asset { kind: 2, cap: ONE, ..Asset::default() }).unwrap();
    numbers::assign(&mut later, numbers::kind::ASSET, &ZERO32, &late, 100).unwrap();
    assert_eq!(is_test_asset(&later, &late, &asset_of(&later, &late)), Ok(false));
}

#[test]
fn burn_checks_in_order_and_burns() {
    let (s, id) = with_capped();
    let mut o = Overlay::new(&s);
    assert_eq!(
        burning(&mut o, ADDR, &AssetBurn { asset_id: [7; 32], amount: ONE }),
        Err(Fail::field(codes::NOT_FOUND, 1))
    );
    let mut c = s.copy_full();
    typed::put(&mut c, &keys::asset(&fake()), &Asset { kind: 1, ..Asset::default() }).unwrap();
    money::credit(&mut c, HolderKind::Address, &address_word(&ADDR), &fake(), ONE).unwrap();
    let mut o = Overlay::new(&c);
    // The currency is never burned by a transaction.
    assert_eq!(
        burning(&mut o, ADDR, &AssetBurn { asset_id: fake(), amount: 1 }),
        Err(Fail::field(codes::ASSET_KIND, 1))
    );
    let mut o = Overlay::new(&s);
    // Only the holder burns, its own balance: BOB holds none.
    assert_eq!(
        burning(&mut o, BOB, &AssetBurn { asset_id: id, amount: 1 }),
        Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2))
    );
    assert_eq!(
        burning(&mut o, ADDR, &AssetBurn { asset_id: id, amount: 100 * ONE + 1 }),
        Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2))
    );
    assert!(o.diff().is_empty());
    assert_eq!(burning(&mut o, ADDR, &AssetBurn { asset_id: id, amount: 40 * ONE }), Ok(()));
    let after = applied(&s, o);
    let a = asset_of(&after, &id);
    assert_eq!((held(&after, &ADDR, &id), a.issued, a.burned), (60 * ONE, 100 * ONE, 40 * ONE));
    conserved(&after, &id);
    // A burn reopens no room under the cap: issued never falls.
    let mut o = Overlay::new(&after);
    assert_eq!(minting(&mut o, P, &mint_to(id, BOB, 900 * ONE + 1)), Err(Fail::field(codes::SUPPLY_CAP, 2)));
}

#[test]
fn a_transfer_moves_a_created_asset_address_to_address() {
    let (s, id) = with_capped();
    let p = params();
    let mut o = Overlay::new(&s);
    // The checks in order: the asset, the recipient, the balance; each
    // after the extra opWork.
    assert_eq!(sending(&mut o, ADDR, &send([7; 32], BOB, ONE), &p), Err(Fail::field(codes::NOT_FOUND, 1)));
    assert_eq!(sending(&mut o, ADDR, &send(id, ADDR, ONE), &p), Err(Fail::field(codes::SELF_TRANSFER, 4)));
    assert_eq!(
        sending(&mut o, ADDR, &send(id, BOB, 100 * ONE + 1), &p),
        Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2))
    );
    assert!(o.diff().is_empty());
    // 11,100 more opWork, then the move; BOB, never signed, is credited
    // at once and numbered.
    assert_eq!(sending(&mut o, ADDR, &send(id, BOB, 30 * ONE), &p), Ok(11_100));
    let after = applied(&s, o);
    assert_eq!((held(&after, &ADDR, &id), held(&after, &BOB, &id)), (70 * ONE, 30 * ONE));
    assert!(numbers::number_of(&after, numbers::kind::ADDRESS, &ZERO32, &address_word(&BOB)).unwrap().is_some());
    conserved(&after, &id);
    // BOB, a wallet of no identity, sends it on and burns some.
    let mut o = Overlay::new(&after);
    assert_eq!(sending(&mut o, BOB, &send(id, CAROL, 10 * ONE), &p), Ok(11_100));
    assert_eq!(burning(&mut o, BOB, &AssetBurn { asset_id: id, amount: 5 * ONE }), Ok(()));
    let after = applied(&after, o);
    assert_eq!((held(&after, &BOB, &id), held(&after, &CAROL, &id)), (15 * ONE, 10 * ONE));
    conserved(&after, &id);
    // The currency at principal zero keeps rule version 1's path: no extra.
    let mut c = after.copy_full();
    money::credit(&mut c, HolderKind::Address, &address_word(&ADDR), &fake(), ONE).unwrap();
    let mut o = Overlay::new(&c);
    assert_eq!(sending(&mut o, ADDR, &send(fake(), BOB, ONE), &p), Ok(0));
}

#[test]
fn signers_steps_5_and_9_refuse_stop_the_block() {
    // CREATE and MINT are a wallet of p's; BURN an address account's. Any
    // other signer never reaches the handler.
    let s = world();
    let p = params();
    let (zh, pre) = (zero_header(&ADDR), Signer::PreIdentity { address: ADDR });
    let mut o = Overlay::new(&s);
    let c = create_op(supply::FIXED, ONE, ONE);
    assert!(matches!(create(&mut o, &cx(&zh, &pre, &p), &c), Err(Fail::Stop(_))));
    assert!(matches!(mint(&mut o, &cx(&zh, &pre, &p), &mint_to([7; 32], BOB, 1)), Err(Fail::Stop(_))));
    let (h, w) = (wallet_header(), wallet());
    assert!(matches!(burn(&mut o, &cx(&h, &w, &p), &AssetBurn { asset_id: [7; 32], amount: 1 }), Err(Fail::Stop(_))));
    let (sh, k) = (session_header(), session(crate::typed::Capability::default()));
    assert!(matches!(create(&mut o, &cx(&sh, &k, &p), &c), Err(Fail::Stop(_))));
    assert!(o.diff().is_empty());
}

#[test]
fn the_whole_life_conserves_every_asset() {
    // Create, mint twice, send, burn, send again: after each, the sum of
    // the asset's balances is issued less burned, and the currency's sum
    // never moves.
    let (s, id) = with_capped();
    let cur_before = sum_of(&s, &fake());
    let p = params();
    // One step on `st`, checked, then applied.
    let step = |st: &State, f: &dyn Fn(&mut Overlay<'_, State>) -> Result<(), Fail>| -> State {
        let mut o = Overlay::new(st);
        assert_eq!(f(&mut o), Ok(()));
        let after = applied(st, o);
        conserved(&after, &id);
        assert_eq!(sum_of(&after, &fake()), cur_before);
        after
    };
    let st = step(&s, &|o| minting(o, P, &mint_to(id, BOB, 50 * ONE)));
    let st = step(&st, &|o| minting(o, P, &mint_to(id, CAROL, 25 * ONE)));
    let st = step(&st, &|o| sending(o, BOB, &send(id, CAROL, 20 * ONE), &p).map(|_| ()));
    let st = step(&st, &|o| burning(o, CAROL, &AssetBurn { asset_id: id, amount: 45 * ONE }));
    let st = step(&st, &|o| sending(o, ADDR, &send(id, BOB, 100 * ONE), &p).map(|_| ()));
    let a = asset_of(&st, &id);
    assert_eq!((a.issued, a.burned), (175 * ONE, 45 * ONE));
    assert_eq!((held(&st, &ADDR, &id), held(&st, &BOB, &id), held(&st, &CAROL, &id)), (0, 130 * ONE, 0));
}

/// An admitted transaction of `op` with header `h`, as tx's tests make it,
/// with the tests' `TX_ID`.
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
    let p = params();
    let ordinal = crate::EntryOrdinal::new();
    let env = Env { block: BLOCK, params: &p, tdh: &NO_TDH, entry_ordinal: &ordinal };
    match tx::execute(s, &env, a).unwrap() {
        TxOutcome::Executed(e) => e,
        other => panic!("not executed: {other:?}"),
    }
}

#[test]
fn each_transaction_is_charged_its_opwork_and_its_new_state_within_admission() {
    // 5.4: the base opWork (chain-tx `work::asset`), sigWork and 50 RU a
    // new state byte; the handler's new state is the admission bound's at
    // its worst: an 11-byte symbol, a 37-byte Cid and a wallet with no
    // ADDRESS number for CREATE; a recipient never credited for MINT and
    // the transfer.
    let rules = Rules::assets_preview([0; 32]);
    let sig = chain_tx::work::SECP256K1_SIG_WORK;
    let rpb = u64::from(rules.state_ru_per_byte);
    let s = world();
    let worst = AssetCreate {
        symbol: "ABCDEFGHIJK".into(),
        metadata_cid: cid(),
        ..create_op(supply::CAPPED, 1_000 * ONE, 100 * ONE)
    };
    let h = TxHeader { max_work: 1_000_000, ..wallet_header() };
    let e = executed(&s, &admitted_tx(h.clone(), Op::AssetCreate(worst.clone())));
    assert_eq!((e.code, e.op_work), (codes::OK, price::CREATE));
    assert_eq!(e.handler_bytes, price::CREATE_STATE_BYTES, "the bound is exact at the worst");
    assert_eq!(e.handler_bytes, chain_tx::work::handler_bound_bytes_under(&Op::AssetCreate(worst.clone()), &rules));
    assert_eq!(e.ru_used, price::CREATE + sig + rpb * (e.envelope_bytes + e.handler_bytes));
    let mut after = s.copy_full();
    after.apply(&e.diff).unwrap();
    let id = new_id();
    // MINT to CAROL, never credited.
    let h2 = TxHeader { nonce: 1, ..h.clone() };
    let e = executed(&after, &admitted_tx(h2, Op::AssetMint(mint_to(id, CAROL, ONE))));
    assert_eq!((e.code, e.op_work, e.handler_bytes), (codes::OK, price::MINT, price::MINT_STATE_BYTES));
    after.apply(&e.diff).unwrap();
    // The transfer from ADDR at principal zero to BOB, never credited; its
    // fee comes from ADDR's own $fake6529.
    let zh = TxHeader { max_work: 1_000_000, ..zero_header(&ADDR) };
    let t = Op::BalanceTransfer(send(id, BOB, ONE));
    let e = executed(&after, &admitted_tx(zh.clone(), t.clone()));
    assert_eq!((e.code, e.handler_bytes), (codes::OK, price::TRANSFER_STATE_BYTES));
    assert_eq!(
        e.op_work,
        chain_tx::work::base_op_work_in(chain_tx::ops::code::BALANCE_TRANSFER, &rules).unwrap() + 11_100
    );
    assert_eq!(chain_tx::work::admission_op_work(&t, &rules), Some(e.op_work));
    after.apply(&e.diff).unwrap();
    // The burn: nothing new.
    let zh2 = TxHeader { nonce: 1, ..zh };
    let e = executed(&after, &admitted_tx(zh2, Op::AssetBurn(AssetBurn { asset_id: id, amount: ONE })));
    assert_eq!((e.code, e.op_work, e.handler_bytes), (codes::OK, price::BURN, 0));
    after.apply(&e.diff).unwrap();
    conserved(&after, &id);
    assert_eq!(asset_of(&after, &id).burned, ONE);
}

#[test]
fn a_failed_handler_writes_nothing_of_its_own() {
    // MINT of an asset P does not control: 0x1004 naming field 1, the
    // envelope's writes alone.
    let (s, id) = with_capped();
    let h = TxHeader { principal: P, max_work: 1_000_000, ..wallet_header() };
    let mut s2 = s.copy_full();
    let other = Asset { controller: Q, ..asset_of(&s, &id) };
    typed::put(&mut s2, &keys::asset(&id), &other).unwrap();
    let e = executed(&s2, &admitted_tx(h, Op::AssetMint(mint_to(id, BOB, ONE))));
    assert_eq!((e.code, e.detail), (codes::NOT_AUTHORIZED_FOR_OBJECT, codes::detail(1, 0)));
    assert_eq!(e.handler_bytes, 0);
    let mut after = s2.copy_full();
    after.apply(&e.diff).unwrap();
    assert_eq!(held(&after, &BOB, &id), 0);
    assert_eq!(asset_of(&after, &id).issued, 100 * ONE);
}

/// The heir rule (rule version 14, `Rules::heirs`): Q, into which P has
/// merged past stage 5, mints P's asset only under the rule; the stored
/// controller stays P.
#[test]
fn a_merged_controllers_heir_mints_under_the_heir_rule() {
    let (s, id) = with_capped();
    let mut m = s.copy_full();
    let q = crate::typed::Principal { merged_from: vec![P], ..principal() };
    typed::put(&mut m, &keys::principal(&Q), &q).unwrap();
    let (h, w) = (TxHeader { principal: Q, ..wallet_header() }, wallet());
    for (heirs, want) in [(false, Err(Fail::field(codes::NOT_AUTHORIZED_FOR_OBJECT, 1))), (true, Ok(()))] {
        let p = Params::new(Rules { heirs, ..Rules::assets_preview([0; 32]) });
        let mut o = Overlay::new(&m);
        assert_eq!(mint(&mut o, &cx(&h, &w, &p), &mint_to(id, BOB, ONE)), want, "heirs {heirs}");
        assert_eq!(asset_of(&o, &id).controller, P);
    }
}
