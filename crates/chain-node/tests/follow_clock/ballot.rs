//! Count a payment ballot on the signed branch, with real activations of
//! both nonempty import files and daily TDH lists for the voting address.
use super::*;
use chain_exec::import;
use chain_tx::hash::keccak256;

#[path = "ballot/refusals.rs"]
mod refusals;

#[test]
fn voted_imports() {
    let f = draft::imports::files();
    let mut named = f.named();
    let imports = import::verify_files(&f.clock, &named).unwrap();
    assert!(imports.unfiled().is_empty());
    assert_eq!(imports.plans().count(), 2);
    let [(.., ids), (.., waves)] = named;
    named[1].1 = ids;
    let mismatch = import::verify_files(&f.clock, &named).unwrap();
    assert_eq!(mismatch.unfiled().len(), 1);
    assert_eq!(mismatch.plans().count(), 1);
    assert!(import::check_started(&State::default(), &mismatch).unwrap().is_some());
    let mut c = Chain::with_schedule(f.clock.clone(), fund);
    for _ in 0..2 {
        for (cursor, file, row) in [
            (import::identities::cursor(c.state()).unwrap().unwrap(), ids, 5),
            (import::waves::cursor(c.state()).unwrap().unwrap(), waves, 6),
        ] {
            assert_eq!(cursor.start_ms, f.clock.entries()[row].activation_time_ms);
            assert_eq!(cursor.file_hash, keccak256(file));
            assert!(cursor.count > 0 && cursor.next == cursor.count && cursor.done_height > 0);
            assert!(cursor.done_height <= c.height());
        }
        c.cold();
    }
}

use chain_exec::count_service::clock::{self, Ballot, Draft, Next};
use chain_tx::{
    envelope::admit,
    ids,
    ops::Op,
    schema::Value::{self, Struct, Uint},
    wave_ops as wo,
};
const VOTER: B32 = [44; 32];
const COUNTER: B32 = [46; 32];

struct Election {
    route: Route,
    group: B32,
}

impl Election {
    fn new(predicate_mode: u8) -> Self {
        let mut chain = Chain::with_schedule(draft::imports::files().clock.clone(), fund);
        let op = Op::GroupCreate(wo::GroupCreate {
            visibility: wo::group::PUBLIC,
            predicate_mode,
            includes: vec![wo::Member { kind: wo::group::PRINCIPAL, value: VOTER }],
            ..Default::default()
        });
        let group = ids::object_id(&chain.paid(chain.signed(COUNTER, op)), 0, ids::kind::GROUP);
        let document = clock::document(group, chain.next_rules());
        let cid = [&[1, 85, 18, 32][..], &[9; 32][..]].concat();
        let release = chain.release_with(cid, false, document);
        Self { route: Route::appoint(chain, release, false), group }
    }

    fn attempt(&self, pay: Option<(&Ballot, B32)>, stale: bool) -> (Vec<u8>, Ballot) {
        let c = &self.route.chain;
        let header = if pay.is_some() {
            let key = draft::installed(c.state(), &ID);
            TxHeader { key_type: 2, auth_ref: key.grant_id, ..c.header(ID, key.key_id) }
        } else {
            c.header(POSTER, wallet(POSTER[0]).key_id())
        };
        let draft = Draft {
            schedule: c.sched(),
            group: self.group,
            slot: c.next_slot(),
            mask: draft::bits(&self.route.draw),
            stale,
        };
        let (mut tx, q) = draft.prepare(
            c.state(),
            header,
            pay,
            |h| c.at_height(h),
            |a| service().sign(a),
            |d| self.route.sign_all(d),
        );
        let id = tx.tx_id().unwrap();
        let signature = if pay.is_some() { self.route.transport.entry(&id) } else { wallet(POSTER[0]).entry(&id) };
        tx.signatures.push(signature);
        (tx.encode().unwrap(), q)
    }
}

fn cast(c: &Chain, q: &Ballot, choice: u128) -> Vec<u8> {
    let body = Struct(vec![Value::b32(&q.id()), Uint(choice)]);
    c.signed(VOTER, Op::from_value(0x1113, &body).unwrap())
}

fn progress(c: &Chain, q: &Ballot) -> Next {
    c.progress(q, &cast(c, q, 1))
}

fn count(c: &Chain, p: Next, stale: bool) -> Vec<u8> {
    let w = wallet(COUNTER[0]);
    let header = c.header(COUNTER, w.key_id());
    let prior = if stale { [3; 32] } else { p.prior };
    let body = Struct(vec![Value::b32(&p.vote), Value::b32(&p.cut), Uint(p.index.into()), Value::b32(&prior)]);
    let mut tx = SignedTx { network_id: NET, header, op_type: 0x1113, op_version: 2, body, signatures: vec![] };
    tx.signatures.push(w.entry(&tx.tx_id().unwrap()));
    tx.encode().unwrap()
}

fn balance(c: &Chain, key: B32, kind: HolderKind) -> u128 {
    money::balance(c.state(), kind, &key, &c.next_rules().currency_asset).unwrap()
}

fn funds(c: &Chain, who: B32) -> u128 {
    balance(c, who, HolderKind::Principal)
}
fn booked(c: &Chain, q: &Ballot) -> u128 {
    balance(c, q.vault(), HolderKind::System)
}

fn charged(c: &mut Chain, bytes: Vec<u8>, code: u16) -> u128 {
    receipt(c, bytes, code).fee_paid
}

fn receipt(c: &mut Chain, bytes: Vec<u8>, code: u16) -> chain_block::roots::TxResult {
    let tx = admit(&bytes, c.next_rules()).unwrap();
    let before = c.root();
    let preview = c.preview(&bytes);
    assert_eq!(c.root(), before);
    let out = c.submit(bytes.clone());
    assert_eq!(out, preview);
    assert_eq!(out.tx_id, tx.tx_id);
    assert_eq!(
        out.code, code,
        "{:04x}.{} expected {:04x} got {:04x} detail {:08x}",
        tx.tx.op_type, tx.tx.op_version, code, out.code, out.detail
    );
    assert!(out.fee_paid > 0 && out.ru_used > 0);
    c.refuse(&bytes, chain_tx::codes::NONCE);
    println!(
        "SIGNED_BALLOT|{:04X}|{}|{:04X}|{}|{}|{}|{}|{}|{}",
        tx.tx.op_type,
        tx.tx.op_version,
        out.code,
        c.slot(),
        c.height(),
        out.fee_paid,
        out.ru_used,
        chain_tx::hash::hex(&tx.tx_id),
        chain_tx::hash::hex(&c.root())
    );
    out
}

#[test]
fn voted_payment_from_accepted_blocks() {
    let mut e = Election::new(wo::group::ALL_CLAUSES);
    let (old, unapproved) = e.attempt(None, true);
    let c = &mut e.route.chain;
    let before = funds(c, POSTER);
    let original = balances(c);
    let charge = charged(c, old, chain_tx::codes::TERM_CLOSED);
    assert_eq!(funds(c, POSTER), before - charge);
    assert_eq!(booked(c, &unapproved), 0);
    assert_eq!(balances(c), original);
    let (open, q) = e.attempt(None, false);
    let c = &mut e.route.chain;
    let poster = funds(c, POSTER);
    let original = balances(c);
    let fee = charged(c, open, 0);
    assert_eq!(funds(c, POSTER), poster - fee - q.funds);
    assert_eq!(booked(c, &q), q.funds);
    assert_eq!(balances(c), original);
    let voter = funds(c, VOTER);
    let charge = charged(c, cast(c, &q, 1), 0);
    assert_eq!(funds(c, VOTER), voter - charge);
    assert_eq!(c.next_ms(), q.closes());
    let late = charged(c, cast(c, &q, 2), 0x3120);
    assert_eq!(funds(c, VOTER), voter - charge - late);
    let p = progress(c, &q);
    assert_eq!(p.vote, q.id());
    assert!(!p.finished);
    c.cold();
    assert_eq!(progress(c, &q), p);
    let sponsor = funds(c, COUNTER);
    let burnt = charged(c, count(c, p, true), chain_tx::codes::STALE_VERSION);
    assert_eq!(funds(c, COUNTER), sponsor - burnt);
    assert_eq!(progress(c, &q), p);
    assert_eq!(booked(c, &q), q.funds);
    let cost = charged(c, count(c, p, false), 0);
    assert_eq!(funds(c, COUNTER), sponsor - burnt - cost);
    assert_eq!(booked(c, &q), 0);
    assert_eq!(funds(c, POSTER), poster - fee);
    assert!(q.won(c.state()));
    assert_eq!(q.observed(c.state()), 1);
    let scores = q.weights(c.state());
    assert_eq!(scores, (60_037, 37, 0));
    assert!(progress(c, &q).finished);
    c.cold();
    assert_eq!(q.weights(c.state()), scores);
    assert!(q.won(c.state()));
    assert_eq!(q.observed(c.state()), 1);
    assert!(progress(c, &q).finished);
    assert_eq!(balances(c), original);
    let (pay, _) = e.attempt(Some((&q, p.cut)), false);
    let c = &mut e.route.chain;
    let payment = receipt(c, pay, 0);
    let paid = payment.fee_paid;
    let (available, from, to) = original;
    let delivered = (available - paid, from - ONE, to + ONE);
    assert_eq!(balances(c), delivered);
    c.cold();
    assert_eq!(balances(c), delivered);
    assert_eq!(booked(c, &q), 0);
    assert_eq!(funds(c, POSTER), poster - fee);
    let (again, _) = e.attempt(Some((&q, p.cut)), false);
    e.route.chain.refuse(&again, chain_tx::codes::ALREADY_EXISTS);
    assert_eq!(balances(&e.route.chain), delivered);
    e.route.chain.finalize_ballot(&wallet(RECIPIENT[0]).key_id(), payment);
    assert_eq!(balances(&e.route.chain), delivered);
}

#[test]
fn voted_timely_veto_prevents_payment() {
    veto(wo::group::LIST_ONLY, true);
}

#[test]
fn voted_timely_veto_below_quorum() {
    veto(wo::group::ALL_CLAUSES, false);
}

fn veto(mode: u8, qualifies: bool) {
    let mut e = Election::new(mode);
    let (open, q) = e.attempt(None, false);
    let c = &mut e.route.chain;
    let poster = funds(c, POSTER);
    let original = balances(c);
    let fee = charged(c, open, 0);
    assert_eq!(booked(c, &q), q.funds);
    let voter = funds(c, VOTER);
    let cast_fee = charged(c, cast(c, &q, 2), 0);
    assert_eq!(funds(c, VOTER), voter - cast_fee);
    assert!(c.sched().slot_start_ms(c.slot()).unwrap() < q.closes());
    assert_eq!(c.next_ms(), q.closes());
    c.advance(c.next_slot());
    let p = progress(c, &q);
    assert!(!p.finished);
    let sponsor = funds(c, COUNTER);
    let count_fee = charged(c, count(c, p, false), 0);
    assert_eq!(funds(c, COUNTER), sponsor - count_fee);
    c.cold();
    assert_eq!(booked(c, &q), 0);
    assert_eq!(funds(c, POSTER), poster - fee);
    assert_eq!(q.observed(c.state()), 1);
    let (eligible, yes, no) = q.weights(c.state());
    let needed = (eligible * 500).div_ceil(10_000);
    println!("BALLOT_VETO|{mode}|{eligible}|{yes}|{no}|{needed}");
    assert_eq!((yes, no), (0, 37));
    assert_eq!(no >= needed, qualifies);
    assert_eq!(q.won(c.state()), !qualifies);
    assert!(progress(c, &q).finished);
    let (payment, _) = e.attempt(Some((&q, p.cut)), false);
    let c = &mut e.route.chain;
    if qualifies {
        assert_eq!((eligible, needed), (37, 2));
        // The signed PAY names an action that is not the terminal winner.
        // The session admission check rejects that field before charging.
        c.refuse(&payment, chain_tx::codes::FIELD_RULE);
        assert_eq!(balances(c), original);
    } else {
        // All six newly bound validators are eligible abstainers here.
        assert_eq!((eligible, needed), (60_037, 3_002));
        let paid = receipt(c, payment.clone(), 0);
        let (available, from, to) = original;
        assert_eq!(balances(c), (available - paid.fee_paid, from - ONE, to + ONE));
        assert_eq!((c.height(), c.slot()), (1_377, 57_748));
        retain_payment(c, &payment, paid, 4, "ACT_MINORITY_FINAL");
        assert_eq!(q.weights(c.state()), (eligible, yes, no));
        assert!(q.won(c.state()));
        assert_eq!(booked(c, &q), 0);
        assert_eq!(funds(c, POSTER), poster - fee);
    }
}
