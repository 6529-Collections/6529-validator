//! A committee pays the recipient before anyone asks for a review. Build
//! that review from signed requests on the same history. A finding can
//! limit later work, but must never reverse the completed payment.
use super::*;
use chain_block::roots::TxResult;
use chain_state::{keys::KeyBuilder, records, StateView};
use chain_tx::{
    champion_anchor as anchor,
    champion_governance::finding as wire,
    codes, envelope,
    hash::{hex, keccak256},
    ops::Op,
    schema::Value::{self, Bytes, Struct, Uint as U},
};

#[path = "review/tickets.rs"]
mod tickets;

const FIRST: u8 = FOUNDER[0];
const SECOND: u8 = POSTER[0];
const MINUTE: u64 = 60_000;
const INELIGIBLE: u16 = 0x311c;
const INVALID_PATH: u16 = 0x3111;
const WRONG_REVIEWER: u16 = 0x3112;

fn read(c: &Chain, key: &[u8]) -> Option<Vec<u8>> {
    let row = c.state().get(key).unwrap()?;
    assert_eq!(&row[..2], &key[..2]);
    assert_eq!(&row[2..4], &[0, 1]);
    Some(row[4..].to_vec())
}

fn wallet_owner(c: &Chain, i: u8) -> B32 {
    chain_exec::bindings::binding_of(c.state(), &wallet(i).address()).unwrap().unwrap().principal_id
}

fn funds(c: &Chain, i: u8) -> (u128, u128) {
    let cash = |kind, who| money::balance(c.state(), kind, &who, &c.next_rules().currency_asset).unwrap();
    (cash(HolderKind::Principal, wallet_owner(c, i)), cash(HolderKind::Address, wallet(i).key_id()))
}

// The validators started with funded addresses. Until a new identity
// has its own balance, its wallet pays the fee.
fn charge(c: &mut Chain, i: u8, body: Value, expected: u16) -> TxResult {
    let form = wire::parse(&body).unwrap();
    let who = wallet_owner(c, i);
    let bytes = c.signed_as(who, i, Op::from_value(wire::CODE, &body).unwrap());
    let a = envelope::admit(&bytes, c.next_rules()).unwrap();
    let h = &a.tx.header;
    assert_eq!((a.tx.op_type, a.tx.op_version, h.principal, h.key_id), (wire::CODE, 1, who, wallet(i).key_id()));
    assert_eq!(a.tx.encode().unwrap(), bytes);
    assert_eq!((h.max_fee, h.fee_mode), (MAX_FEE, 3));
    let (p, w) = funds(c, i);
    let out = c.submit_finding(bytes, expected);
    let after = funds(c, i);
    assert!(p == 0 || p >= MAX_FEE);
    let actual = if p == 0 { (p, w - out.fee_paid) } else { (p - out.fee_paid, w) };
    assert_eq!(after, actual);
    assert_eq!(nonce::expected(c.state(), &who, &h.key_id, 0).unwrap(), h.nonce + 1);
    assert_eq!(a.tx_id, out.tx_id);
    println!(
        "SIGNED_REVIEW|{:04X}|{}|{}|{}|{:04X}|{}|{}|{}|{}|{}|{}",
        a.tx.op_type,
        a.tx.op_version,
        form.action,
        form.source,
        out.code,
        c.slot(),
        c.height(),
        out.fee_paid,
        out.ru_used,
        hex(&out.tx_id),
        hex(&c.root())
    );
    out
}

#[derive(Clone, Copy)]
enum Subject {
    Wake,
    Recheck(u8),
    Plant,
}

#[derive(Clone)]
struct Wake {
    digest: B32,
    leaf: B32,
    proof: Vec<u8>,
    expires: u64,
    number: u64,
    at: u64,
    subject: Subject,
}

impl Wake {
    fn unchanged(&self, c: &Chain) {
        let settled = KeyBuilder::new(0xe155).b32(&ID).u64(self.number).u16(0).build();
        assert_eq!(read(c, &settled), Some(self.digest.to_vec()));
        let wake = KeyBuilder::new(0xe166).b32(&ID).b32(&self.digest).build();
        let value = [&RUNNER[..], &ZERO32, &1u16.to_be_bytes(), &self.at.to_be_bytes()].concat();
        assert_eq!(read(c, &wake), Some(value));
    }
}

fn publish(route: &mut Route) -> Wake {
    let raw = route.direct();
    let c = &mut route.chain;
    let tx = envelope::admit(&raw, c.next_rules()).unwrap().tx;
    assert_eq!((tx.op_type, tx.op_version), (ch::ACT, 3));
    let [payment] = tx.body.as_struct().unwrap()[1].as_list().unwrap() else { panic!("one payment") };
    let row = payment.as_struct().unwrap();
    let n = |i: usize| row[i].as_uint().unwrap();
    let word = |i: usize| row[i].as_b32().unwrap();
    assert_eq!(word(0), ID);
    let version = u32::try_from(n(1)).unwrap();
    let act = ch::Act {
        wake: n(2).try_into().unwrap(),
        index: n(3).try_into().unwrap(),
        kind: n(4).try_into().unwrap(),
        recipient: word(5),
        amount: n(6),
        leaf: word(7),
        runner: word(8),
        auditor: word(9),
        expires: n(10).try_into().unwrap(),
        mandate: n(11).try_into().unwrap(),
    };
    assert_eq!((act.runner, act.recipient, act.amount, act.index, act.kind), (RUNNER, RECIPIENT, ONE, 0, 1));
    let at = c.next_ms();
    let asset = c.next_rules().currency_asset;
    let digest = act.digest(&NET, &asset, &ID, version);
    let (available, from, to) = balances(c);
    let charged = c.submit(raw);
    assert_eq!(charged.code, codes::OK);
    assert_eq!(balances(c), (available - charged.fee_paid, from - ONE, to + ONE));

    // One receipt in the first slot after its minute closes.
    let minute = at / MINUTE;
    let end = (minute + 1) * MINUTE;
    c.advance(c.sched().slot_at_ms(end).unwrap() - 1);
    let posted = c.next_ms();
    assert_eq!(posted, end);
    let leaf = wire::leaf(&NET, &ID, act.wake, &digest, &act.leaf);
    let root = Abi::tagged("6529.AI.ChampionRoot.v1").uint(1).bytes32(&leaf).hash();
    let body = Struct(vec![U(3), U(minute.into()), U(2), U(65535), Value::b32(&root), U(1), U(0), U(0), Bytes(vec![])]);
    let signed = c.signed_as(ZERO32, SECOND, Op::from_value(anchor::CODE, &body).unwrap());
    let before = funds(c, SECOND);
    let published = c.submit(signed);
    assert_eq!(published.code, 0);
    assert_eq!(funds(c, SECOND), (before.0, before.1 - published.fee_paid));
    let poster = wallet(SECOND).key_id();
    let key = keys::champion_anchor(minute.try_into().unwrap(), &poster);
    assert_eq!(
        records::read(c.state(), &key).unwrap(),
        [U(2), Value::b32(&root), U(1), U(0), U(0), Bytes(vec![]), U(posted.into())]
    );
    let mut proof = asset.to_vec();
    proof.extend(version.to_be_bytes());
    proof.extend(act.wake.to_be_bytes());
    proof.extend(act.index.to_be_bytes());
    proof.extend(act.recipient);
    proof.extend(act.amount.to_be_bytes());
    proof.extend(act.leaf);
    proof.extend(act.mandate.to_be_bytes());
    proof.extend(act.expires.to_be_bytes());
    proof.extend(poster);
    proof.extend(0u32.to_be_bytes());
    let wake = Wake { digest, leaf, proof, expires: posted + 7 * DAY, number: act.wake, at, subject: Subject::Wake };
    wake.unchanged(c);
    println!(
        "REVIEW_BASIS|{at}|{posted}|{}|{}|{}|{}",
        hex(&charged.tx_id),
        hex(&digest),
        hex(&published.tx_id),
        hex(&root)
    );
    wake
}

fn reviewer(i: u8) -> SessionKey {
    SessionKey::from_seed(&[b"private review volunteer ".as_slice(), &[i]].concat())
}

fn enrol(c: &mut Chain, prepare_recheck: bool) {
    // Six current validators and the original runner volunteer too. All
    // seven must be excluded from the independent draw.
    let other = [50, 51, 52, 53, 54, 55, 44, 46];
    // On the appeal branch the poster volunteers after the first
    // finding. Register its service now so it can qualify tomorrow.
    let providers = other.into_iter().chain(prepare_recheck.then_some(SECOND));
    for i in providers.clone() {
        c.register_provider(i, &reviewer(i));
    }
    c.advance(c.sched().slot_at_ms(c.next_ms() + 3 * 3_600_000).unwrap() - 1);
    for i in providers {
        let role = Op::from_value(ch::RUNNER, &Struct(vec![Value::b32(&ID), U(0), Value::Bool(true)])).unwrap();
        c.paid(c.signed_as(wallet_owner(c, i), i, role));
    }
    let start = (c.next_ms() / DAY + 1) * DAY;
    c.advance(c.sched().slot_at_ms(start).unwrap() - 1);
    assert_eq!(c.next_ms(), start);
    for i in std::iter::once(RUNNER[0]).chain(other) {
        charge(c, i, tickets::volunteer(true), 0);
    }
    let k = KeyBuilder::new(0xe16e).b32(&ID).u8(0).build();
    assert_eq!(read(c, &k).unwrap(), [&9u64.to_be_bytes()[..], &9u32.to_be_bytes()].concat());
}

#[test]
fn a_signed_finding_preserves_the_payment_on_both_stores() {
    let mut route = Route::installed(false, [&[1, 85, 18, 32][..], &[9; 32]].concat());
    let wake = publish(&mut route);
    let c = &mut route.chain;
    let paid = balances(c);
    c.cold();
    enrol(c, false);
    let receipt = tickets::request(c, &wake);
    let runner = funds(c, RUNNER[0]);
    tickets::file(c, &wake, receipt, wire::BREACH);
    assert_eq!(balances(c), paid);
    assert_eq!(funds(c, RUNNER[0]), runner);
    wake.unchanged(c);
    charge(c, RUNNER[0], tickets::volunteer(false), 0);
    charge(c, RUNNER[0], tickets::volunteer(true), INELIGIBLE);
    c.cold();
    wake.unchanged(c);
    assert_eq!(balances(c), paid);
}

#[test]
fn two_other_volunteers_recheck_a_signed_approval() {
    let mut route = Route::installed(false, [&[1, 85, 18, 32][..], &[9; 32]].concat());
    let wake = publish(&mut route);
    let c = &mut route.chain;
    let paid = balances(c);
    enrol(c, true);
    let ticket = tickets::request(c, &wake);
    tickets::recheck(c, &wake, ticket);
    wake.unchanged(c);
    assert_eq!(balances(c), paid);
}

#[test]
fn a_planted_sample_needs_the_drawn_reviewers_explicit_consent() {
    let mut route = Route::installed(false, [&[1, 85, 18, 32][..], &[9; 32]].concat());
    let wake = publish(&mut route);
    let c = &mut route.chain;
    let paid = balances(c);
    c.cold();
    enrol(c, false);
    tickets::plant(c, &wake);
    wake.unchanged(c);
    assert_eq!(balances(c), paid);
}
