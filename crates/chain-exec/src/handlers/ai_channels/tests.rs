//! The paid channels' handlers, each check at its edge and one past it,
//! each refusal writing nothing, and the settle item's two cases.

use super::*;
use crate::handlers::testkit::cx;
use crate::params::{Block, Params};
use crate::signer::Signer;
use crate::tdh::HeldLists;
use chain_state::{Overlay, State};
use chain_tx::codes::Reject;
use chain_tx::hash::keccak256;
use chain_tx::header::TxHeader;
use chain_tx::rules::Rules;
use chain_tx::testing::{SessionKey, Wallet};

const NET: B32 = [0x53; 32];
const T: u64 = 1_799_418_390_000;
const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;
const ONE: u128 = 1_000_000_000_000_000_000;

fn buyer() -> Wallet {
    Wallet::from_seed(b"channels test buyer")
}
fn provider() -> Wallet {
    Wallet::from_seed(b"channels test provider")
}
fn other() -> Wallet {
    Wallet::from_seed(b"channels test other")
}
fn voucher_key() -> SessionKey {
    SessionKey::from_seed(b"channels test voucher key")
}
fn serving_key() -> SessionKey {
    SessionKey::from_seed(b"channels test serving key")
}

fn params() -> Params {
    Params::new(Rules::ai_channels_preview(NET))
}

fn cur() -> B32 {
    params().currency_asset
}

/// A provider that offers inference with one serving key, and a buyer
/// with 20 of the currency.
fn world() -> State {
    let mut s = State::new();
    let p = provider().key_id();
    let rec = Provider {
        version: 1,
        status: status::ACTIVE,
        offers: offer::INFERENCE | offer::VM,
        keys: vec![0],
        ..Provider::default()
    };
    typed::put(&mut s, &keys::provider(&p), &rec).unwrap();
    let owner = ServingKeyOwner { provider: p, key_index: 0 };
    typed::put(&mut s, &keys::serving_key_owner(&serving_key().public_key()), &owner).unwrap();
    money::credit(&mut s, HolderKind::Address, &buyer().key_id(), &cur(), 20 * ONE).unwrap();
    s
}

fn go<F>(s: &mut dyn StateWrite, who: &Wallet, time_ms: u64, tx_id: &B32, f: F) -> Result<(), Fail>
where
    F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
{
    let header = TxHeader { key_type: 1, key_id: who.key_id(), fee_mode: 3, ..TxHeader::default() };
    let signer = Signer::PreIdentity { address: who.address() };
    let block = Block { height: 2_493, time_ms };
    let p = params();
    let c = Cx { block: &block, tx_id, ..cx(&header, &signer, &p) };
    f(s, &c)
}

/// What a run on `s` gives and whether it wrote anything.
fn run<F>(s: &State, who: &Wallet, time_ms: u64, f: F) -> (Result<(), Fail>, bool)
where
    F: FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
{
    let mut ov = Overlay::new(s);
    let r = go(&mut ov, who, time_ms, &OPEN_TX, f);
    (r, !ov.into_diff().is_empty())
}

fn fail(code: u16, field: u32) -> (Result<(), Fail>, bool) {
    (Err(Fail::Rule(Reject::field(code, field, 0))), false)
}

const OPEN_TX: B32 = [0x0c; 32];

fn open_body() -> ChannelOpen {
    ChannelOpen {
        provider: provider().key_id(),
        amount: 5 * ONE,
        expires_at: T + 30 * DAY,
        key_type: ac::KEY_ED25519,
        key: voucher_key().public_key(),
    }
}

/// The world with the channel `open_body` opens, at `T`.
fn opened() -> (State, B32) {
    let mut s = world();
    go(&mut s, &buyer(), T, &OPEN_TX, |s, cx| open(s, cx, &open_body())).unwrap();
    (s, ac::channel_id(&OPEN_TX))
}

fn channel(s: &State, id: &B32) -> Option<Channel> {
    records::exists(s, &keys::channel(id)).unwrap().then(|| typed::get::<Channel, _>(s, &keys::channel(id)).unwrap())
}

fn balance_of(s: &State, kind: HolderKind, holder: &B32) -> u128 {
    money::balance(s, kind, holder, &cur()).unwrap()
}

fn voucher(id: &B32, cumulative: u128, issued_at: u64) -> ChannelClaim {
    let mut c = ChannelClaim {
        channel_id: *id,
        cumulative,
        increase: cumulative,
        seq: 1,
        last_receipt: keccak256(b"a receipt"),
        issued_at,
        signature: vec![],
    };
    let d = ac::voucher_digest(&NET, &provider().key_id(), &c).unwrap();
    c.signature = voucher_key().sign(&d).to_vec();
    c
}

#[test]
fn an_opening_writes_the_channel_its_money_and_its_item() {
    let (s, id) = opened();
    let ch = channel(&s, &id).unwrap();
    let want = Channel {
        payer: buyer().key_id(),
        provider: provider().key_id(),
        asset_id: cur(),
        deposited: 5 * ONE,
        paid: 0,
        key_type: 2,
        key: voucher_key().public_key(),
        opened_at: T,
        expires_at: T + 30 * DAY,
        settle_at: T + 31 * DAY,
    };
    assert_eq!(ch, want);
    assert_eq!(balance_of(&s, HolderKind::Channel, &id), 5 * ONE);
    assert_eq!(balance_of(&s, HolderKind::Address, &buyer().key_id()), 15 * ONE);
    let head = queue::head(&s, queue::EXPIRY).unwrap();
    assert_eq!(head.pending, 1);
    let it = queue::item(&s, queue::EXPIRY, (T + 31 * DAY) / queue::BUCKET_MS, 0).unwrap();
    assert_eq!(it, settle_item(&id, T + 31 * DAY));
}

#[test]
fn an_openings_checks_in_order() {
    let s = world();
    let b = open_body();
    let o = |f: &dyn Fn(&mut ChannelOpen)| {
        let mut x = b.clone();
        f(&mut x);
        x
    };
    let at = |x: ChannelOpen| run(&s, &buyer(), T, move |s, cx| open(s, cx, &x));
    // Check 1, the lifetimes at both edges.
    assert_eq!(at(o(&|x| x.expires_at = T + HOUR - 1)), fail(codes::BAD_EXPIRY, 3));
    assert_eq!(at(o(&|x| x.expires_at = T + HOUR)).0, Ok(()));
    assert_eq!(at(o(&|x| x.expires_at = T + 90 * DAY)).0, Ok(()));
    assert_eq!(at(o(&|x| x.expires_at = T + 90 * DAY + 1)), fail(codes::BAD_EXPIRY, 3));
    assert_eq!(at(o(&|x| x.expires_at = T - 1)), fail(codes::BAD_EXPIRY, 3));
    assert_eq!(at(o(&|x| x.expires_at = 0)), fail(codes::BAD_EXPIRY, 3));
    // Check 2, no Provider record; check 1 before it.
    let nobody = other().key_id();
    assert_eq!(at(o(&|x| x.provider = nobody)), fail(codes::NOT_FOUND, 1));
    assert_eq!(at(o(&|x| (x.provider, x.expires_at) = (nobody, T))), fail(codes::BAD_EXPIRY, 3));
    // Checks 3 to 5 on the provider's record.
    let with = |f: &dyn Fn(&mut Provider)| {
        let mut w = world();
        let k = keys::provider(&provider().key_id());
        let mut p = typed::get::<Provider, _>(&w, &k).unwrap();
        f(&mut p);
        typed::put(&mut w, &k, &p).unwrap();
        run(&w, &buyer(), T, |s, cx| open(s, cx, &open_body()))
    };
    assert_eq!(with(&|p| p.status = status::PAUSED), fail(codes::TARGET_INACTIVE, 1));
    assert_eq!(with(&|p| p.offers = offer::VM | offer::IPFS), fail(codes::OFFER_NOT_MADE, 1));
    assert_eq!(with(&|p| p.keys = vec![]), fail(codes::SERVING_KEY, 1));
    assert_eq!(with(&|p| (p.status, p.keys) = (status::PAUSED, vec![])), fail(codes::TARGET_INACTIVE, 1));
    // Check 6: the provider's address, or its serving key, as the voucher key.
    let own = provider().key_id();
    assert_eq!(at(o(&|x| (x.key_type, x.key) = (1, own))), fail(codes::PAY_KEY_OF_PROVIDER, 5));
    let sk = serving_key().public_key();
    assert_eq!(at(o(&|x| x.key = sk)), fail(codes::PAY_KEY_OF_PROVIDER, 5));
    let addr = other().key_id();
    assert_eq!(at(o(&|x| (x.key_type, x.key) = (1, addr))).0, Ok(()));
    // Check 7: the balance, exactly the amount and one short.
    assert_eq!(at(o(&|x| x.amount = 20 * ONE)).0, Ok(()));
    assert_eq!(at(o(&|x| x.amount = 20 * ONE + 1)), fail(codes::INSUFFICIENT_BALANCE, 2));
}

#[test]
fn the_push_is_metered_as_it_queues() {
    let s = world();
    let meter = crate::meter::Meter::unlimited();
    let header = TxHeader { key_type: 1, key_id: buyer().key_id(), fee_mode: 3, ..TxHeader::default() };
    let signer = Signer::PreIdentity { address: buyer().address() };
    let block = Block { height: 2_493, time_ms: T };
    let p = params();
    let c = Cx { block: &block, tx_id: &OPEN_TX, meter: &meter, ..cx(&header, &signer, &p) };
    let mut ov = Overlay::new(&s);
    open(&mut ov, &c, &open_body()).unwrap();
    assert_eq!(meter.op_work(), price::PUSH);
    let refused = crate::meter::Meter::unlimited();
    let c = Cx { meter: &refused, ..c };
    let mut ov = Overlay::new(&s);
    let late = ChannelOpen { amount: 21 * ONE, ..open_body() };
    assert!(open(&mut ov, &c, &late).is_err());
    assert_eq!(refused.op_work(), 0, "a refused opening queues nothing");
}

#[test]
fn a_claims_checks_in_order() {
    let (s, id) = opened();
    let v = voucher(&id, 2 * ONE, T);
    let by = |w: &Wallet, t: u64, c: ChannelClaim| run(&s, w, t, move |s, cx| claim(s, cx, &c));
    assert_eq!(by(&provider(), T, voucher(&[9; 32], ONE, T)), fail(codes::NOT_FOUND, 1));
    assert_eq!(by(&buyer(), T, v.clone()), fail(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    assert_eq!(by(&provider(), T + 31 * DAY, v.clone()), fail(codes::CHANNEL_STATE, 1));
    assert_eq!(by(&provider(), T + 31 * DAY - 1, v.clone()).0, Ok(()));
    assert_eq!(by(&provider(), T, voucher(&id, ONE, T + 1)), fail(codes::VOUCHER_EARLY, 6));
    assert_eq!(by(&provider(), T + 1, voucher(&id, ONE, T + 1)).0, Ok(()));
    assert_eq!(by(&provider(), T, voucher(&id, 5 * ONE + 1, T)), fail(codes::OVER_DEPOSIT, 2));
    assert_eq!(by(&provider(), T, voucher(&id, 5 * ONE, T)).0, Ok(()));
    // Check 6: another key, a changed field, another network, a 65-byte
    // signature on an Ed25519 key's channel.
    let mut bad = v.clone();
    bad.signature = serving_key().sign(&ac::voucher_digest(&NET, &provider().key_id(), &v).unwrap()).to_vec();
    assert_eq!(by(&provider(), T, bad), fail(codes::BAD_VOUCHER_SIG, 7));
    assert_eq!(by(&provider(), T, ChannelClaim { seq: 2, ..v.clone() }), fail(codes::BAD_VOUCHER_SIG, 7));
    let mut net = v.clone();
    net.signature = voucher_key().sign(&ac::voucher_digest(&[1; 32], &provider().key_id(), &v).unwrap()).to_vec();
    assert_eq!(by(&provider(), T, net), fail(codes::BAD_VOUCHER_SIG, 7));
    let secp = ChannelClaim { signature: other().sign(&[1; 32]).to_vec(), ..v.clone() };
    assert_eq!(by(&provider(), T, secp), fail(codes::BAD_VOUCHER_SIG, 7));
    // Check 7 after the signature: a zero voucher is at paid.
    assert_eq!(by(&provider(), T, voucher(&id, 0, T)), fail(codes::NO_CHANGE, 0));
}

#[test]
fn claims_pay_the_difference_and_a_close_ends_the_channel() {
    let (mut s, id) = opened();
    let p = provider().key_id();
    go(&mut s, &provider(), T + 1, &[1; 32], |s, cx| claim(s, cx, &voucher(&id, 3 * ONE / 2, T))).unwrap();
    assert_eq!((balance_of(&s, HolderKind::Address, &p), channel(&s, &id).unwrap().paid), (3 * ONE / 2, 3 * ONE / 2));
    go(&mut s, &provider(), T + 2, &[2; 32], |s, cx| claim(s, cx, &voucher(&id, 2 * ONE, T))).unwrap();
    assert_eq!(balance_of(&s, HolderKind::Address, &p), 2 * ONE);
    assert_eq!(balance_of(&s, HolderKind::Channel, &id), 3 * ONE);
    // The same voucher again, and an older one: nothing.
    let again = run(&s, &provider(), T + 3, |s, cx| claim(s, cx, &voucher(&id, 2 * ONE, T)));
    assert_eq!(again, fail(codes::NO_CHANGE, 0));
    let older = run(&s, &provider(), T + 3, |s, cx| claim(s, cx, &voucher(&id, 18 * ONE / 10, T)));
    assert_eq!(older, fail(codes::NO_CHANGE, 0));
    // A close the provider sends, the payer's voucher key signing.
    let mut c = ChannelCloseCoop {
        channel_id: id,
        final_paid: 7 * ONE / 2,
        payer_sig: vec![],
        provider_sig: vec![],
        valid_until: T + DAY,
    };
    let d = ac::close_digest(&NET, &p, &c).unwrap();
    c.payer_sig = voucher_key().sign(&d).to_vec();
    let buyer_before = balance_of(&s, HolderKind::Address, &buyer().key_id());
    go(&mut s, &provider(), T + 4, &[3; 32], |s, cx| close(s, cx, &c)).unwrap();
    assert_eq!(channel(&s, &id), None);
    assert!(!records::exists(&s, &keys::channel_balance(&id, &cur())).unwrap());
    assert_eq!(balance_of(&s, HolderKind::Address, &p), 7 * ONE / 2);
    assert_eq!(balance_of(&s, HolderKind::Address, &buyer().key_id()), buyer_before + 3 * ONE / 2);
    // Its settle item then finds nothing.
    let it = settle_item(&id, T + 31 * DAY);
    let mut ov = Overlay::new(&s);
    assert_eq!(settle(&mut ov, &it, &env_at(T + 32 * DAY).env()), Ok(1));
    assert!(ov.into_diff().is_empty());
}

#[test]
fn a_closes_checks_in_order() {
    let (mut s, id) = opened();
    let p = provider().key_id();
    go(&mut s, &provider(), T + 1, &[1; 32], |s, cx| claim(s, cx, &voucher(&id, ONE, T))).unwrap();
    let body = |final_paid: u128, valid_until: u64| ChannelCloseCoop {
        channel_id: id,
        final_paid,
        payer_sig: vec![],
        provider_sig: vec![],
        valid_until,
    };
    let signed = |mut c: ChannelCloseCoop, payer: bool, prov: bool| {
        let d = ac::close_digest(&NET, &p, &c).unwrap();
        if payer {
            c.payer_sig = voucher_key().sign(&d).to_vec();
        }
        if prov {
            c.provider_sig = provider().sign(&d).to_vec();
        }
        c
    };
    let by = |w: &Wallet, t: u64, c: ChannelCloseCoop| run(&s, w, t, move |s, cx| close(s, cx, &c));
    let ok = signed(body(2 * ONE, T + DAY), true, false);
    assert_eq!(by(&provider(), T, ChannelCloseCoop { channel_id: [9; 32], ..ok.clone() }), fail(codes::NOT_FOUND, 1));
    assert_eq!(by(&other(), T, ok.clone()), fail(codes::NOT_AUTHORIZED_FOR_OBJECT, 1));
    assert_eq!(by(&provider(), T + 31 * DAY, ok.clone()), fail(codes::CHANNEL_STATE, 1));
    assert_eq!(by(&provider(), T + DAY, ok.clone()), fail(codes::EXPIRED_AT_EXECUTION, 5));
    assert_eq!(by(&provider(), T + DAY - 1, ok.clone()).0, Ok(()));
    assert_eq!(by(&provider(), T, signed(body(ONE - 1, T + DAY), true, false)), fail(codes::OVER_DEPOSIT, 2));
    assert_eq!(by(&provider(), T, signed(body(ONE, T + DAY), true, false)).0, Ok(()));
    assert_eq!(by(&provider(), T, signed(body(5 * ONE + 1, T + DAY), true, false)), fail(codes::OVER_DEPOSIT, 2));
    assert_eq!(by(&provider(), T, signed(body(5 * ONE, T + DAY), true, false)).0, Ok(()));
    // The buyer's side: empty needs the buyer; a signature by another key.
    assert_eq!(by(&provider(), T, signed(body(2 * ONE, T + DAY), false, false)), fail(codes::BAD_VOUCHER_SIG, 3));
    let mut wrong = ok.clone();
    wrong.payer_sig = serving_key().sign(&ac::close_digest(&NET, &p, &ok).unwrap()).to_vec();
    assert_eq!(by(&provider(), T, wrong), fail(codes::BAD_VOUCHER_SIG, 3));
    // The provider's side: empty needs the provider; another wallet's.
    assert_eq!(by(&buyer(), T, signed(body(2 * ONE, T + DAY), false, false)), fail(codes::BAD_VOUCHER_SIG, 4));
    assert_eq!(by(&buyer(), T, signed(body(2 * ONE, T + DAY), false, true)).0, Ok(()));
    let mut theirs = signed(body(2 * ONE, T + DAY), false, false);
    theirs.provider_sig = other().sign(&ac::close_digest(&NET, &p, &theirs).unwrap()).to_vec();
    assert_eq!(by(&buyer(), T, theirs), fail(codes::BAD_VOUCHER_SIG, 4));
    // Both signatures, either side sending.
    assert_eq!(by(&buyer(), T, signed(body(2 * ONE, T + DAY), true, true)).0, Ok(()));
    assert_eq!(by(&provider(), T, signed(body(2 * ONE, T + DAY), true, true)).0, Ok(()));
}

/// The one way to sign (rule version 18, whatever the gate): the
/// provider's signature is its wallet's key's, so a provider that signs by
/// approval fails BAD_VOUCHER_SIG at field 4. The voucher key is not read:
/// the buyer's side, by the channel's voucher key, passes with the buyer an
/// approval signer. Below rule version 18 no mark is read and the close
/// lands.
#[test]
fn a_close_refuses_an_approval_signers_provider_signature_where_the_approvals_run() {
    let (mut s, id) = opened();
    let p = provider().key_id();
    go(&mut s, &provider(), T + 1, &[1; 32], |s, cx| claim(s, cx, &voucher(&id, ONE, T))).unwrap();
    for w in [provider(), buyer()] {
        crate::approvals::prove_signer(&mut s, &w.address()).unwrap();
    }
    let mut c = ChannelCloseCoop {
        channel_id: id,
        final_paid: 2 * ONE,
        payer_sig: vec![],
        provider_sig: vec![],
        valid_until: T + DAY,
    };
    let d = ac::close_digest(&NET, &p, &c).unwrap();
    c.payer_sig = voucher_key().sign(&d).to_vec();
    c.provider_sig = provider().sign(&d).to_vec();
    let under = |rules: Rules| {
        let (params, mut ov) = (Params::new(rules), Overlay::new(&s));
        let header = TxHeader { key_type: 1, key_id: buyer().key_id(), fee_mode: 3, ..TxHeader::default() };
        let signer = Signer::PreIdentity { address: buyer().address() };
        let block = Block { height: 2_493, time_ms: T };
        let r = close(&mut ov, &Cx { block: &block, tx_id: &OPEN_TX, ..cx(&header, &signer, &params) }, &c);
        (r, !ov.into_diff().is_empty())
    };
    let on =
        Rules { version: chain_tx::approvals::RULE_VERSION, eth_approvals: true, ..Rules::ai_channels_preview(NET) };
    assert_eq!(under(on), fail(codes::BAD_VOUCHER_SIG, 4));
    assert_eq!(under(Rules::ai_channels_preview(NET)).0, Ok(()));
}

/// An environment for the settle item at `time_ms`.
struct EnvAt(Block, Params, HeldLists);

impl EnvAt {
    fn env(&self) -> crate::params::Env<'_> {
        crate::params::Env {
            block: self.0,
            params: &self.1,
            tdh: &self.2,
            entry_ordinal: &crate::handlers::testkit::NO_ORDINAL,
        }
    }
}

fn env_at(time_ms: u64) -> EnvAt {
    EnvAt(Block { height: 9_000, time_ms }, params(), HeldLists::new())
}

#[test]
fn the_settle_item_refunds_the_rest_once_due() {
    let (mut s, id) = opened();
    go(&mut s, &provider(), T + 31 * DAY - 1, &[1; 32], |s, cx| claim(s, cx, &voucher(&id, 2 * ONE, T))).unwrap();
    let buyer_before = balance_of(&s, HolderKind::Address, &buyer().key_id());
    let it = settle_item(&id, T + 31 * DAY);
    // Before settleAt: a broken queue.
    let mut ov = Overlay::new(&s);
    assert!(settle(&mut ov, &it, &env_at(T + 31 * DAY - 1).env()).is_err());
    let mut ov = Overlay::new(&s);
    assert_eq!(settle(&mut ov, &it, &env_at(T + 31 * DAY).env()), Ok(2));
    let d = ov.into_diff();
    s.apply(&d).unwrap();
    assert_eq!(channel(&s, &id), None);
    assert!(!records::exists(&s, &keys::channel_balance(&id, &cur())).unwrap());
    assert_eq!(balance_of(&s, HolderKind::Address, &buyer().key_id()), buyer_before + 3 * ONE);
    // An item of another shape stops the block.
    let mut ov = Overlay::new(&s);
    let odd = Item { data: vec![1], ..it.clone() };
    assert!(settle(&mut ov, &odd, &env_at(T + 32 * DAY).env()).is_err());
    assert_eq!(settle_price(), 23_500);
}

#[test]
fn a_fully_claimed_channel_settles_with_nothing_to_return() {
    let (mut s, id) = opened();
    go(&mut s, &provider(), T + 1, &[1; 32], |s, cx| claim(s, cx, &voucher(&id, 5 * ONE, T))).unwrap();
    assert!(!records::exists(&s, &keys::channel_balance(&id, &cur())).unwrap(), "an empty Balance is no record");
    let buyer_before = balance_of(&s, HolderKind::Address, &buyer().key_id());
    let mut ov = Overlay::new(&s);
    assert_eq!(settle(&mut ov, &settle_item(&id, T + 31 * DAY), &env_at(T + 31 * DAY).env()), Ok(2));
    let d = ov.into_diff();
    s.apply(&d).unwrap();
    assert_eq!(channel(&s, &id), None);
    assert_eq!(balance_of(&s, HolderKind::Address, &buyer().key_id()), buyer_before);
}
