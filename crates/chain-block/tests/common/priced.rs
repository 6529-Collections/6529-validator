//! A controller pays for file storage on the private action calendar.
//! The initial identities have no stores, seats, orders or proofs.
//! The wallets sign normally. Proposals use the test chain's Keyed verifier.
use chain_block::{
    frame::Invalid,
    testing::{genesis, invalid_of, verdict, Body, Chain, Keyed},
};
use chain_exec::{held_money, money, nonce, numbers, typed, Params};
use chain_state::{
    keys::{self, HolderKind},
    records,
    state::StateView,
};
use chain_tx::{
    actions,
    codes::{self, NOT_AUTHORIZED_FOR_OBJECT as WRONG_USER},
    envelope::SignedTx,
    hash::{hex, Abi, B32, ZERO32},
    header::TxHeader,
    ids::object_id,
    schedule::{decode_schedule_file, encode_schedule_file, Schedule},
    schema::Value::{self, Bytes as B, List as L, Struct as S, Uint as N},
    standing as st, Rules,
};
#[path = "../../../chain-exec/tests/common/action_setup.rs"]
#[allow(dead_code)]
mod accounts;
use accounts::{addr, b, person, wallet, z, BAL};
#[path = "priced/check.rs"]
mod check;
#[path = "priced/openings.rs"]
mod openings;
use openings::{Draw, File};

const UNIT: u128 = 1_000_000_000_000_000_000;
const RATE: u128 = 25 * UNIT;
pub(crate) const PER_DAY: u64 = 2880;
pub(crate) fn calendar() -> Schedule {
    actions::calendar(&Rules::v1(actions::NET))
}
pub(crate) fn anchor(s: &Schedule) -> chain_block::anchor::Anchor {
    let mut a = genesis(s);
    let p = Params::lone(s.rules_at(0).unwrap().clone());
    accounts::people(&mut a.state, &p, 3);
    (a.commitment.app_state_root, a.commitment.registration_root) = a.state.roots();
    a.header = chain_block::anchor::anchor_header(&p.rules, &a.commitment.hash());
    a.root = chain_block::roots::block_root(&a.header);
    a.chain_activation_id = chain_block::roots::chain_activation_id(&actions::NET, &a.root);
    a
}

struct Trial<'a> {
    chain: Chain,
    reader: Chain,
    observe: &'a mut dyn FnMut(&Chain, &[u8]),
    start: u64,
    asset: B32,
    paid: u128,
    accepted: u32,
    refused: u32,
}
impl Trial<'_> {
    fn block(&mut self, slot: u64, body: Body) -> chain_block::frame::Applied {
        let built = self.chain.build(slot, body);
        let raw = built.block.encode();
        let applied = self.chain.apply(&built);
        if slot >= self.start + 38 * PER_DAY && (slot - self.start).is_multiple_of(PER_DAY) {
            let day = self.chain.sched.cycle_day(slot).unwrap();
            let due = match (slot - self.start) / PER_DAY {
                39 => vec![(day - 1, 0)],
                42 => vec![(day - 1, 0), (day - 1, 1)],
                _ => vec![],
            };
            assert_eq!(applied.system.queue.ran, due);
            println!(
                "PRICED_DUE|{slot}|{:?}|{:?}|{}",
                applied.system.queue.ran,
                chain_state::queue::head(&self.chain.state, chain_state::queue::EXPIRY).unwrap(),
                applied.system.used()
            );
        }
        let r = &mut self.reader;
        let decoded = chain_block::copy::match_bytes(&raw, &actions::NET, &r.sched, &Keyed).unwrap();
        let other = verdict(chain_block::frame::apply_block(&r.parent(), &decoded, slot, &r.inputs()).unwrap());
        assert_eq!(other.results, applied.results);
        assert_eq!(other.commitment.hash(), applied.commitment.hash());
        assert_eq!(other.prepared.diff(), applied.prepared.diff());
        r.state.commit(other.prepared).unwrap();
        r.lists.keep(&other.fixes);
        r.beside = other.beside;
        r.root = decoded.root();
        r.height += 1;
        r.slot = slot;
        assert_eq!((r.state.roots(), r.root), (self.chain.state.roots(), self.chain.root));
        (self.observe)(&self.chain, &raw);
        applied
    }
    fn day(&mut self, offset: u64) -> Draw {
        let slot = self.start + offset * PER_DAY;
        assert!(self.chain.slot < slot);
        while self.chain.slot + 1 < slot {
            self.block((self.chain.slot + 240).min(slot - 1), Body::default());
        }
        let mix = typed::get::<typed::RandaoState, _>(&self.chain.state, &keys::randao_state()).unwrap().mix;
        self.block(slot, Body::default());
        Draw::at(&self.chain, mix)
    }
    fn balance(&self, id: u8, kind: HolderKind) -> u128 {
        let holder = if kind == HolderKind::Principal { person(id) } else { addr(id) };
        money::balance(&self.chain.state, kind, &holder, &self.asset).unwrap()
    }
    fn cash(&self, id: u8) -> u128 {
        self.balance(id, HolderKind::Address)
    }
    fn escrow(&self, id: B32) -> u128 {
        held_money::held(&self.chain.state, &id, &self.asset).unwrap()
    }
    fn exists(&self, key: &[u8]) -> bool {
        records::exists(&self.chain.state, key).unwrap()
    }
    fn early(&self, i: u8, code: u16, body: Value, why: codes::Reject) {
        let c = &self.chain;
        let roots = c.state.roots();
        let tx = check::signed(c, i, code, body);
        let tested = check::inspect(c, tx, Err(why));
        let proposed = c.draft(c.slot + 1, Body { txs: vec![tested.raw], ..Default::default() });
        let Invalid::Tx { reject, .. } = invalid_of(c.run_draft(&proposed)) else { panic!("expected early refusal") };
        assert_eq!(reject, why);
        assert_eq!(roots, c.state.roots());
        println!("PRICED_EARLY|{}|{code:04X}|{:04X}|{}", c.slot + 1, why.code, hex(&tested.id));
    }
    fn send(&mut self, i: u8, op: u16, body: Value, code: u16) -> B32 {
        let slot = self.chain.slot + 1;
        let tx = check::signed(&self.chain, i, op, body);
        let tested = check::inspect(&self.chain, tx, Ok(code));
        let principal = self.balance(i, HolderKind::Principal);
        let raw = tested.raw;
        let applied = self.block(slot, Body { txs: vec![raw.clone()], ..Default::default() });
        let [out] = applied.results.as_slice() else { panic!("missing paid receipt") };
        for (key, value) in &tested.writes {
            if matches!(key.as_slice(), [0x0b, 0x10..=0x19, ..]) {
                assert_eq!(applied.prepared.diff().get(key), Some(value));
            }
        }
        assert_eq!(
            (out.tx_id, out.code, out.ru_used, out.fee_paid),
            (tested.id, code, tested.ru, tested.fee),
            "{op:04X} at slot {slot} returned {:04X}, detail {:08X}",
            out.code,
            out.detail
        );
        assert!(out.fee_paid > 0 && out.ru_used > 0);
        assert_eq!(Some(out.detail), tested.detail);
        let debit = if op == st::CLAIM { 0 } else { out.fee_paid };
        assert_eq!(self.balance(i, HolderKind::Principal) + debit, principal);
        if code == 0 {
            self.accepted += 1
        } else {
            self.refused += 1
        }
        self.paid += out.fee_paid;
        println!(
            "PRICED|{slot}|{op:04X}|{code:04X}|{}|{}|{}|{}",
            out.fee_paid,
            out.ru_used,
            hex(&tested.id),
            hex(&self.chain.root)
        );
        let c = &self.chain;
        let again = c.draft(slot + 1, Body { txs: vec![raw], ..Default::default() });
        let Invalid::Tx { reject, .. } = invalid_of(c.run_draft(&again)) else { panic!("expected duplicate refusal") };
        assert_eq!(reject, codes::Reject::header(codes::NONCE, 7));
        tested.id
    }
    fn open(&mut self, store: B32) -> B32 {
        let asset = self.asset;
        let terms = |id| {
            S(vec![
                b(asset),
                N(RATE),
                N(1),
                N(1),
                N(10 * RATE),
                b(id),
                B(vec![]),
                N(2),
                L(vec![S(vec![N(32), L(vec![]), B(vec![])])]),
                L(vec![]),
                z(),
            ])
        };
        self.send(1, st::OPEN, terms([81; 32]), codes::NOT_FOUND);
        assert_eq!(numbers::next(&self.chain.state, 14, &ZERO32).unwrap(), 1);
        assert_eq!(self.cash(1), BAL);
        let paid = self.send(1, st::OPEN, terms(store), 0);
        let pay = object_id(&paid, 0, keys::family::STANDING_PAY);
        assert_eq!(numbers::id_of(&self.chain.state, 14, &ZERO32, 1).unwrap(), pay);
        let amount = S(vec![b(pay), N(RATE + 1)]);
        self.send(2, st::TOPUP, amount.clone(), WRONG_USER);
        assert_eq!(self.cash(1), BAL - 10 * RATE);
        self.send(1, st::TOPUP, amount, 0);
        assert_eq!(self.escrow(pay), 11 * RATE + 1);
        assert_eq!(self.cash(1) + self.escrow(pay), BAL);
        pay
    }

    fn prove(&mut self, store: B32, pay: B32, original: &File, day: Draw) {
        let join =
            |wrong| S(vec![b(pay), N(1), N(0), z(), N(0), z(), original.proof(&day, store, 1, 1, wrong), B(vec![])]);
        let held = keys::st_store_holding(&store, &person(2));
        self.send(2, st::JOIN, join(true), codes::PROOF_INVALID);
        assert!(!self.exists(&held));
        self.send(2, st::JOIN, join(false), 0);
        assert!(self.exists(&held));
        self.send(2, st::JOIN, join(false), codes::ALREADY_IN);
        let new = File::new(5);
        self.send(1, st::MOVE, new.edit(store), codes::MOVE_TOO_SOON);
        let one = self.day(1);
        self.send(2, st::MOVE, new.edit(store), WRONG_USER);
        self.send(1, st::MOVE, new.edit(store), 0);
        assert_eq!(numbers::number_of(&self.chain.state, 15, &ZERO32, &store).unwrap(), Some(1));
        // The new file starts tomorrow. Today's audit is still on version 1.
        self.send(2, st::PROVE, S(vec![new.proof(&one, store, 1, 3, false)]), codes::PROOF_INVALID);
        self.send(2, st::PROVE, S(vec![original.proof(&one, store, 1, 3, false)]), 0);
        let two = self.day(2);
        self.send(2, st::PROVE, S(vec![original.proof(&two, store, 1, 3, false)]), codes::NOT_DUE);
        self.send(2, st::PROVE, S(vec![new.proof(&two, store, 1, 2, false)]), codes::VERSION_MISMATCH);
        let show = S(vec![new.proof(&two, store, 2, 2, false)]);
        self.send(2, st::PROVE, show.clone(), 0);
        self.send(2, st::PROVE, show, codes::NOT_DUE);
    }

    fn settle(&mut self, store: B32, pay: B32) {
        let stop = S(vec![b(pay)]);
        self.send(2, st::STOP, stop.clone(), WRONG_USER);
        assert_eq!(self.escrow(pay), 11 * RATE + 1);
        self.send(1, st::STOP, stop.clone(), 0);
        self.send(1, st::STOP, stop, codes::STANDING_STATE);
        assert_eq!(self.escrow(pay), 7 * RATE);
        assert_eq!(self.cash(1), BAL - 7 * RATE);
        self.day(3);
        let claim = S(vec![L(vec![S(vec![b(pay), N(0)])]), B(vec![])]);
        let blocked = codes::Reject::new(codes::FEE_UNCOVERED);
        self.early(3, st::CLAIM, claim.clone(), blocked);
        let prior = self.paid;
        self.send(2, st::CLAIM, claim.clone(), 0);
        let fee = self.paid - prior;
        self.early(2, st::CLAIM, claim, blocked);
        assert_eq!(self.cash(2) + fee, BAL + 2 * RATE);
        assert_eq!(self.escrow(pay), 5 * RATE);
        let leave = S(vec![L(vec![b(pay)])]);
        self.send(2, st::LEAVE, leave.clone(), 0);
        self.send(2, st::LEAVE, leave, codes::NOT_PARTICIPANT);
        assert!(!self.exists(&keys::st_store_holding(&store, &person(2))));
        assert!(!self.exists(&keys::st_seat_of(&pay, &person(2))));
        let remove = S(vec![b(store), B(vec![]), z(), N(0)]);
        self.send(1, st::MOVE, remove.clone(), codes::STORE_IN_USE);
        // Sparse blocks trigger the standing-payment stall rule. Day 39
        // runs the stop's expiry but keeps the escrow through two more
        // days. Produce half the slots on each following day. At day 42
        // the deferred item and the original close are both due.
        use chain_state::queue::{self, EXPIRY};
        let first = self.chain.sched.cycle_day(self.start).unwrap();
        for day in 38..=42 {
            if day <= 39 {
                self.day(day);
            } else {
                let target = self.start + day * PER_DAY;
                let from = self.chain.height;
                while self.chain.slot < target {
                    self.block(self.chain.slot + 2, Body::default());
                }
                assert_eq!(self.chain.height - from, PER_DAY / 2);
            }
            let state = &self.chain.state;
            let cursor = state.get(&keys::st_seed_cursor()).unwrap().unwrap();
            let resume = u32::from_be_bytes(cursor[cursor.len() - 4..].try_into().unwrap());
            assert_eq!(u64::from(resume), first + day.min(39));
            let queued = queue::head(state, EXPIRY).unwrap();
            assert_eq!(queued.pending, if day < 42 { 2 } else { 0 });
            if day == 39 {
                assert_eq!(queue::bucket_count(state, EXPIRY, first + 38).unwrap(), 0);
                assert_eq!(queue::bucket_count(state, EXPIRY, first + 41).unwrap(), 2);
                for i in 0..2 {
                    let item = queue::item(state, EXPIRY, first + 41, i).unwrap();
                    assert_eq!(
                        (item.object_ref, item.kind, item.due_time),
                        (pay, chain_exec::handlers::standing::CLOSE, (first + 41) * 86_400_000)
                    );
                }
            }
            let held = self.escrow(pay);
            assert_eq!(held, if day < 42 { 5 * RATE } else { 0 });
            assert_eq!(self.exists(&keys::st_standing_pay(&pay)), day < 42);
            assert_eq!(self.cash(1) + held, BAL - 2 * RATE);
            assert_eq!(self.cash(2) + fee, BAL + 2 * RATE);
            println!("PRICED_EXPIRE|{day}|{}|{held}|{}|{}|{fee}", self.chain.slot, self.cash(1), self.cash(2));
        }
        self.send(1, st::MOVE, remove, 0);
        assert!(!self.exists(&keys::st_store(&store)));
        assert_eq!(numbers::id_of(&self.chain.state, 15, &ZERO32, 1).unwrap(), store);
    }
}

pub(crate) fn run(mut record: impl FnMut(&Chain, &[u8])) {
    let s = calendar();
    let other = Schedule::action_clock(decode_schedule_file(&encode_schedule_file(s.entries()).unwrap()).unwrap());
    let start = s.entries().last().unwrap().activation_slot;
    let asset = s.rules_at(start).unwrap().currency_asset;
    assert!(!actions::active(s.rules_at(start - 1).unwrap()));
    assert!(actions::active(s.rules_at(start).unwrap()));
    let mut t = Trial {
        chain: Chain::anchored(s.clone(), anchor(&s)),
        reader: Chain::anchored(other.clone(), anchor(&other)),
        observe: &mut record,
        start,
        asset,
        paid: 0,
        accepted: 0,
        refused: 0,
    };
    assert_eq!(t.chain.root, t.reader.root);
    let day = t.day(0);
    let file = File::new(4);
    let create = t.send(1, st::CREATE, file.create(), 0);
    let store = object_id(&create, 0, keys::family::STORE);
    assert_eq!(numbers::id_of(&t.chain.state, 15, &ZERO32, 1).unwrap(), store);
    let payment = t.open(store);
    t.prove(store, payment, &file, day);
    t.settle(store, payment);
    assert_eq!((t.chain.height, t.accepted, t.refused), (5047, 11, 14));
    println!(
        "PRICED_END|{}|{}|{}|{}|{}|{}|{}",
        t.chain.height,
        t.accepted,
        t.refused,
        t.paid,
        hex(&store),
        hex(&payment),
        hex(&t.chain.root)
    );
}
