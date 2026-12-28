//! From empty books to an NFT market. The only starting fixtures are the
//! ordinary test consensus data and funded identities. Changes after genesis
//! come solely from applying blocks. Recompute each block on a second reader.
use super::*;
use chain_exec::handlers::market;
use chain_exec::typed::{Unit, Work};
use chain_tx::{
    hash::{keccak256, tag, uint_word, Abi},
    nft_ops::*,
    ops::Op,
    schema::Value::List as L,
};
use std::collections::BTreeSet;
#[path = "crossing.rs"]
pub(crate) mod crossing;
#[path = "delivery.rs"]
pub(crate) mod delivery;
#[path = "draws.rs"]
pub(crate) mod draws;
#[path = "../../../chain-exec/tests/common/action_nfts.rs"]
mod fields;
#[path = "mandate.rs"]
pub(crate) mod mandate;
#[path = "receipt.rs"]
pub(super) mod receipt;
#[path = "retirement.rs"]
pub(crate) mod retirement;
#[path = "series.rs"]
pub(crate) mod series;
#[path = "services.rs"]
pub(crate) mod services;
#[path = "works.rs"]
pub(crate) mod works;
use fields::*;

const DAY: u64 = 86_400_000;
pub(crate) fn accounts(s: &Schedule) -> chain_block::anchor::Anchor {
    funded(s, 5)
}

fn funded(s: &Schedule, count: u8) -> chain_block::anchor::Anchor {
    let mut a = genesis(s);
    let rules = Params::lone(s.rules_at(0).unwrap().clone());
    people(&mut a.state, &rules, count);
    (a.commitment.app_state_root, a.commitment.registration_root) = a.state.roots();
    a.header = chain_block::anchor::anchor_header(&rules.rules, &a.commitment.hash());
    a.root = chain_block::roots::block_root(&a.header);
    a.chain_activation_id = chain_block::roots::chain_activation_id(&actions::NET, &a.root);
    a
}

struct Story<'a> {
    label: &'static str,
    chain: Chain,
    other: Chain,
    observe: &'a mut dyn FnMut(&Chain, &[u8]),
    ok: BTreeSet<u16>,
    refused: BTreeSet<u16>,
    calls: usize,
}
impl Story<'_> {
    fn next(&self) -> u64 {
        self.chain.slot + 1
    }
    fn time(&self) -> u64 {
        self.chain.sched.slot_start_ms(self.next()).unwrap()
    }
    fn cur(&self) -> B32 {
        self.chain.sched.rules_at(self.next()).unwrap().currency_asset
    }
    fn block(&mut self, slot: u64, order: Option<Order>) {
        self.frame(slot, order, Body::default())
    }
    fn frame(&mut self, slot: u64, order: Option<Order>, mut body: Body) {
        assert!(body.txs.is_empty());
        body.txs = order.iter().map(|o| o.bytes.clone()).collect();
        let block = self.chain.build(slot, body);
        let raw = block.block.encode();
        let first = self.chain.apply(&block);
        let matched = chain_block::copy::match_bytes(&raw, &actions::NET, &self.other.sched, &Keyed).unwrap();
        let second = verdict(
            chain_block::frame::apply_block(&self.other.parent(), &matched, slot, &self.other.inputs()).unwrap(),
        );
        assert_eq!(first.results, second.results);
        assert_eq!(first.commitment.hash(), second.commitment.hash());
        self.other.state.commit(second.prepared).unwrap();
        self.other.lists.keep(&second.fixes);
        self.other.root = matched.root();
        self.other.slot = slot;
        self.other.height += 1;
        self.other.beside = second.beside;
        assert_eq!(self.other.root, self.chain.root);
        assert_eq!(self.other.state.roots(), self.chain.state.roots());
        if let Some(tx) = order {
            let [v] = first.results.as_slice() else { panic!("missing result") };
            println!(
                "{}|{}|{:04X}|{:04X}|{}|{}|{}|{}",
                self.label,
                slot,
                tx.code,
                v.code,
                v.fee_paid,
                v.ru_used,
                chain_tx::hash::hex(&tx.id),
                chain_tx::hash::hex(&self.chain.root)
            );
            assert_eq!(v.code, tx.expected, "{:04X} at slot {slot} got {:04X}", tx.code, v.code);
            assert!(v.fee_paid > 0 && v.ru_used > 0);
            let at = self.chain.sched.rules_at(slot).unwrap();
            let admitted = chain_tx::envelope::admit(&tx.bytes, at).unwrap();
            assert_eq!(admitted.tx_id, v.tx_id);
            assert_eq!(admitted.tx.op_type, tx.code);
            println!(
                "BLOCK_ACTION|{}|{slot}|{:04X}|{}|{:04X}|{}|{}|{}|{}|{}",
                self.label,
                tx.code,
                admitted.tx.op_version,
                v.code,
                v.fee_paid,
                v.ru_used,
                chain_tx::hash::hex(&v.tx_id),
                chain_tx::hash::hex(&self.chain.root),
                at.version
            );
            if v.code == 0 {
                self.ok.insert(tx.code);
            } else {
                self.refused.insert(tx.code);
            }
            self.calls += 1;
        } else {
            assert!(first.results.is_empty())
        }
        (self.observe)(&self.chain, &raw);
    }
    // Use the actual justified source. The generic test helper starts
    // at epoch zero, which cannot renew a seat after the first change.
    fn include_votes(&mut self, i: u64) {
        use chain_exec::consensus::{committees, ffg::Finality};
        assert_eq!(i, self.chain.slot);
        let c = &self.chain;
        let committed = c.committed();
        let cx = c.cx(i + 1, &committed);
        let duties = committees::of_slot(&c.state, &cx, i).unwrap();
        assert_eq!(duties.members.len(), 1);
        let mut item = c.vote(i, 0, c.root);
        if item.counts.is_empty() {
            self.block(i + 1, None);
            return;
        }
        let day = (c.sched.slot_start_ms(i).unwrap() / DAY) as u32;
        let keys: Vec<_> = duties.members[0].iter().map(|&index| (&c.list(day)[index as usize].pubkey, 1)).collect();
        item.vote.source = typed::get::<Finality, _>(&c.state, &keys::finality()).unwrap().curr_justified;
        item.signature = chain_block::testing::sign(&item.vote.digest(&actions::NET), &keys);
        self.frame(i + 1, None, Body { votes: vec![item], ..Default::default() });
    }
    fn eligible(&mut self, cut: u64) {
        // Keep every genesis account active with one full epoch of
        // ordinary committee votes each day before the next roster fix.
        for end in (2880..=cut).step_by(2880) {
            let t = end - 480;
            self.before(t + 1);
            for i in t..t + 8 {
                self.include_votes(i);
            }
        }
        self.before(cut);
    }
    fn before(&mut self, slot: u64) {
        assert!(self.next() <= slot);
        while self.next() < slot {
            self.block((slot - 1).min(self.chain.slot + 240), None);
        }
    }
    fn send(&mut self, i: u8, code: u16, body: Value, rc: u16) -> B32 {
        let o = sign(&self.chain, self.next(), i, code, body, rc);
        series::paid(self, o)
    }
    fn pay(&mut self, i: u8, code: u16, body: Value) -> B32 {
        self.send(i, code, body, 0)
    }
    fn named(&mut self, i: u8, c: (u16, u16), value: Value) -> B32 {
        let o = transaction(&self.chain, self.next(), i, person(i), c, value, 0);
        series::paid(self, o)
    }
    fn old(&mut self, i: u8, op: Op) -> B32 {
        self.named(i, (op.code(), 1), op.to_value())
    }
    fn create(&mut self, dual: bool) -> B32 {
        let mut w = work(addr(5));
        let Op::WorkCreate(data) = &mut w else { unreachable!() };
        data.no_export = 1;
        data.mutability = mutability::FROZEN;
        if dual {
            data.creators.push(person(2));
            data.powers.push(PowerTerm { power: power::ROYALTY, holder: holder::CREATOR, rule: rule::PRIMARY });
        }
        object_id(&self.old(1, w), 0, chain_tx::ids::kind::WORK)
    }
    fn accept(&mut self, i: u8, id: B32, n: u8) {
        self.old(
            i,
            Op::CreatorAccept(CreatorAccept {
                work_id: id,
                manifest_hash: MANIFEST,
                class_count: n,
                floor: floor::ALWAYS_RECORDED,
                accept: accept::ACCEPT,
            }),
        );
    }
    fn unit(&self, id: B32, c: u8, n: u64) -> Unit {
        typed::get(&self.chain.state, &keys::unit(&id, c, n)).unwrap()
    }
    fn binding(&self, id: B32) -> B32 {
        let w: Work = typed::get(&self.chain.state, &keys::work(&id)).unwrap();
        market::work_bind(&id, &w)
    }
    fn classes(&mut self) {
        let id = self.create(false);
        for t in [terms(id, true, false), pooled(id, true), pooled(id, false)] {
            self.named(1, (0x1411, 2), t);
        }
        self.named(1, (0x144c, 1), S(vec![b(id), L(vec![S(vec![N(3), L(vec![S(vec![b(id), N(1)])])])]), N(0)]));
        self.accept(1, id, 3);
        for (class_index, q) in [(1, 2), (2, 6), (3, 4)] {
            self.old(1, mint(id, class_index, addr(3), q));
        }
        let equip = |n| S(vec![b(id), N(1), N(1), N(n), b(id), N(1), N(2)]);
        self.send(3, 0x1449, equip(2), 0x3482);
        self.pay(3, 0x1449, equip(3));
        assert_eq!(self.unit(id, 1, 2).holder, ZERO32);
        let pool = |q| S(vec![b(id), N(1), N(1), N(3), b(id), N(2), N(0), N(q)]);
        self.send(3, 0x1447, pool(7), 0x3405);
        self.pay(3, 0x1447, pool(4));
        self.send(3, 0x1448, pool(5), 0x347f);
        self.pay(3, 0x1448, pool(4));
        let remove = |n| S(vec![b(id), N(1), N(1), N(n)]);
        self.send(3, 0x144a, remove(2), 0x347f);
        self.pay(3, 0x144a, remove(3));
        assert_eq!(self.unit(id, 1, 2).holder, addr(3));
        let asset = self.cur();
        let give = |min| S(vec![b(id), N(3), b(asset), N(4 * 10u128.pow(18)), N(min), N(0)]);
        let take = || S(vec![L(vec![S(vec![b(id), N(3)])])]);
        self.send(2, 0x1450, give(5), 0x1001);
        self.pay(2, 0x1450, give(4));
        self.pay(3, 0x1451, take());
        self.send(3, 0x1451, take(), 0x100c);
        assert_eq!(held_money::held(&self.chain.state, &market::class_id(&id, 3), &asset).unwrap(), 0);
    }
}
pub(crate) fn run(mut record: impl FnMut(&Chain, &[u8])) {
    let s = calendar();
    let other = Schedule::action_clock(decode_schedule_file(&encode_schedule_file(s.entries()).unwrap()).unwrap());
    let cut = s.entries().last().unwrap().activation_slot;
    let mut life = Story {
        label: "FLOW",
        chain: Chain::anchored(s.clone(), accounts(&s)),
        other: Chain::anchored(other.clone(), accounts(&other)),
        observe: &mut record,
        ok: BTreeSet::new(),
        refused: BTreeSet::new(),
        calls: 0,
    };
    life.before(cut);
    life.classes();
    life.sale();
    life.trade();
    life.auctions();
    life.approvals();
    life.lending();
    for &op in actions::DIRECT {
        if matches!(op,0x1422..=0x142f|0x1447..=0x145b) {
            assert!(life.ok.contains(&op), "not accepted {op:04X}");
            assert!(life.refused.contains(&op), "not declined {op:04X}");
        }
    }
    println!(
        "STORY|{}|{}|{}|{}|{}",
        life.chain.height,
        life.calls,
        life.ok.len(),
        life.refused.len(),
        chain_tx::hash::hex(&life.chain.root)
    );
}

impl Story<'_> {
    fn create_lot(&mut self, numbered: bool) -> B32 {
        let id = self.create(false);
        let mut c = class(id, false);
        let Op::ClassAdd(data) = &mut c else { unreachable!() };
        data.numbering = if numbered { numbering::AT_MINT } else { numbering::NONE };
        self.old(1, c);
        self.accept(1, id, 1);
        self.old(1, mint(id, 1, addr(3), 8));
        id
    }

    fn sale(&mut self) {
        const PRICE: u128 = 1_000_000_000_000_000;
        let w = self.create(false);
        let mut c = class(w, false);
        let Op::ClassAdd(data) = &mut c else { unreachable!() };
        data.numbering = numbering::AT_MINT;
        data.supply_rule = supply::MARKET;
        data.price = PRICE;
        data.sale_handler = sale::UNIFORM;
        data.cap = 2;
        data.start_ms = self.time();
        let end = self.next() + 30;
        data.end_ms = data.start_ms + 900_000;
        self.old(1, c);
        self.accept(1, w, 1);
        let mut bids = vec![];
        let offer = |level: u128| S(vec![b(w), N(1), N(level), N(1), N(PRICE * (100 + 5 * level) / 100), fee()]);
        for who in 2..=4 {
            let receipt = self.pay(who, 0x1425, offer(u128::from(who == 4)));
            bids.push(object_id(&receipt, 0, 0x1723));
        }
        bids.sort();
        let finish = || S(vec![b(w), N(1), L(bids.iter().map(Value::b32).collect())]);
        self.send(5, 0x1426, finish(), 0x3415);
        self.before(end);
        self.send(3, 0x1425, offer(0), 0x3415);
        self.pay(5, 0x1426, finish());
        let owners = [self.unit(w, 1, 1).holder, self.unit(w, 1, 2).holder];
        assert!(owners.contains(&addr(4)));
        assert!(owners.contains(&addr(3)) || owners.contains(&addr(2)));
        for bid in bids {
            assert_eq!(held_money::held(&self.chain.state, &bid, &self.cur()).unwrap(), 0);
        }
    }
    fn trade(&mut self) {
        let w = self.create_lot(true);
        let bind = self.binding(w);
        let asset = self.cur();
        let end = (self.time() + DAY).into();
        let clauses = || L(vec![S(vec![N(1), N(0), N(2), N(3)]), S(vec![N(3), N(0), N(0), N(0)])]);
        let terms = |root| S(vec![b(w), N(1), N(2), N(100), b(asset), N(end), z(), fee(), b(root), clauses()]);
        self.send(2, 0x142d, terms([0x27; 32]), chain_tx::codes::STALE_VERSION);
        let offer = object_id(&self.pay(2, 0x142d, terms(bind)), 0, 0x1728);
        let fill = |sn| S(vec![b(offer), N(sn), N(100), fee()]);
        self.send(3, 0x142e, fill(1), 0x3445);
        self.pay(3, 0x142e, fill(2));
        let stop = || S(vec![L(vec![S(vec![N(2), b(offer)])])]);
        self.send(3, 0x142f, stop(), 0x1004);
        self.pay(2, 0x142f, stop());
        assert_eq!(self.unit(w, 1, 2).holder, addr(2));
        assert_eq!(held_money::held(&self.chain.state, &offer, &asset).unwrap(), 0);
        let mut digest = Abi::tagged("6529.NftLotBind.v1");
        for sn in [3, 4] {
            digest = digest.bytes32(&market::unit_bind(&bind, 1, sn, &self.unit(w, 1, sn)));
        }
        let basket = |root| {
            S(vec![
                N(1),
                b(w),
                N(1),
                L(vec![N(3), N(4)]),
                N(2),
                N(100),
                b(asset),
                L(vec![]),
                N(end),
                z(),
                fee(),
                b(root),
                N(0),
            ])
        };
        self.send(3, 0x142b, basket([0x37; 32]), chain_tx::codes::STALE_VERSION);
        let id = object_id(&self.pay(3, 0x142b, basket(digest.hash())), 0, 0x1727);
        let take = || S(vec![b(id), L(vec![]), L(vec![]), L(vec![]), N(200), fee()]);
        self.send(3, 0x142c, take(), chain_tx::codes::SELF_FILL);
        self.pay(4, 0x142c, take());
        for sn in [3, 4] {
            assert_eq!(self.unit(w, 1, sn).holder, addr(4));
        }
    }
}

impl Story<'_> {
    fn auctions(&mut self) {
        let w = self.create_lot(false);
        let asset = self.cur();
        let binding = self.binding(w);
        let list = |kind, when: u64| {
            S(vec![N(kind), b(w), N(1), N(0), N(2), N(100), b(asset), N(0), N(when.into()), fee(), b(binding), N(0)])
        };
        self.send(3, 0x1422, list(1, self.time() + 30 * DAY + 1), chain_tx::codes::LIMIT);
        let start = self.next();
        let auction = object_id(&self.pay(3, 0x1422, list(1, self.time() + 900_000)), 0, 0x1721);
        let bid = |price| S(vec![b(auction), N(price), fee()]);
        self.before(start + 24);
        self.pay(2, 0x1423, bid(100));
        self.send(3, 0x1423, bid(110), chain_tx::codes::SELF_FILL);
        self.pay(4, 0x1423, bid(110));
        self.send(5, 0x1424, S(vec![b(auction)]), 0x3437);
        self.before(start + 46);
        self.pay(5, 0x1424, S(vec![b(auction)]));
        assert_eq!(held_money::held(&self.chain.state, &auction, &asset).unwrap(), 0);
        let end = self.next() + 2880;
        let sealed = object_id(&self.pay(3, 0x1422, list(3, self.time() + DAY)), 0, 0x1725);
        let salt = [4; 32];
        let hash = Abi::tagged("6529.NftSealedBid.v1")
            .bytes32(&sealed)
            .bytes32(&addr(2))
            .uint(120)
            .bytes32(&ZERO32)
            .uint(0)
            .uint(0)
            .bytes32(&salt)
            .hash();
        let commit = || S(vec![b(sealed), b(hash), N(500)]);
        self.pay(2, 0x1428, commit());
        let open = || S(vec![b(sealed), b(addr(2)), N(120), fee(), b(salt)]);
        self.before(end - 1);
        self.send(2, 0x1429, open(), 0x3441);
        self.send(4, 0x1428, commit(), 0x3441);
        self.pay(2, 0x1429, open());
        let finish = || S(vec![b(sealed), L(vec![])]);
        self.before(end + 2879);
        self.send(5, 0x142a, finish(), 0x3441);
        self.pay(5, 0x142a, finish());
        let held =
            |who| typed::get::<Holding, _>(&self.chain.state, &keys::holding(&w, 1, &addr(who))).unwrap().quantity;
        assert_eq!((held(2), held(3), held(4)), (2, 4, 2));
    }

    fn approvals(&mut self) {
        let w = self.create(true);
        let mut c = class(w, false);
        let Op::ClassAdd(data) = &mut c else { unreachable!() };
        data.numbering = numbering::AT_MINT;
        data.resale.base = resale_base::PRICE;
        data.resale.rate_bps = 1000;
        self.old(1, c);
        self.accept(1, w, 1);
        self.accept(2, w, 1);
        let propose =
            |rate| S(vec![b(w), N(1), N(1), S(vec![N(resale_base::PRICE.into()), N(rate), N(0), N(0), N(0), N(0)])]);
        self.send(1, 0x1456, propose(1001), 0x343a);
        let id = object_id(&self.pay(1, 0x1456, propose(500)), 0, 0x1754);
        let mut data = tag("6529.NftResaleApproval.v1").to_vec();
        data.extend(w);
        for n in [1, 1, 192, 288] {
            data.extend(uint_word(n));
        }
        for rate in [500u16, 1000] {
            data.extend(uint_word(46));
            data.push(resale_base::PRICE);
            data.extend(rate.to_be_bytes());
            data.extend([0; 61]);
        }
        let confirm = || S(vec![b(id), N(1), N(2), b(keccak256(&data))]);
        self.send(4, 0x1457, confirm(), 0x1004);
        let when = self.time();
        self.pay(2, 0x1457, confirm());
        let c: typed::NftClass = typed::get(&self.chain.state, &keys::nft_class(&w, 1)).unwrap();
        assert_eq!((c.resale.rate_bps, c.next_resale.rate_bps, c.next_resale_ms), (1000, 500, when + 7 * DAY));
    }
}

impl Story<'_> {
    fn lending(&mut self) {
        let w = self.create(false);
        let mut c = class(w, false);
        let Op::ClassAdd(data) = &mut c else { unreachable!() };
        data.numbering = numbering::AT_MINT;
        data.resale.base = resale_base::PRICE;
        data.resale.rate_bps = 1000;
        self.old(1, c);
        self.accept(1, w, 1);
        self.old(1, mint(w, 1, addr(3), 1));
        let bind = market::unit_bind(&self.binding(w), 1, 1, &self.unit(w, 1, 1));
        let asset = self.cur();
        let end = self.time() + DAY;
        let terms = |attest| {
            S(vec![
                b(w),
                N(1),
                N(1),
                b(asset),
                N(1000),
                N(1100),
                N(1500),
                N((30 * DAY).into()),
                N(end.into()),
                N((10 * DAY).into()),
                N(2000),
                N(0),
                b(ZERO32),
                b(attest),
            ])
        };
        self.send(3, 0x1452, terms([81; 32]), chain_tx::codes::STALE_VERSION);
        let first = object_id(&self.pay(3, 0x1452, terms(bind)), 0, 0x1740);
        let release = |id| S(vec![b(id), N(1)]);
        self.pay(3, 0x1455, release(first));
        let id = object_id(&self.pay(3, 0x1452, terms(bind)), 0, 0x1740);
        let fund = |limit| S(vec![b(id), N(1), N(1000), N(0), N(0), b(bind), N(limit)]);
        self.send(2, 0x1453, fund(99), 0x349a);
        self.pay(2, 0x1453, fund(100));
        self.send(3, 0x1455, release(id), 0x3497);
        let settle = |mode, amount| S(vec![b(id), N(mode), N(amount), N(0)]);
        self.send(2, 0x1454, settle(3, 0), 0x3497);
        self.pay(3, 0x1454, settle(2, 1100));
        let returned = self.unit(w, 1, 1);
        assert_eq!(returned.holder, addr(3));
        assert_eq!(returned.flags, 0);
        self.collect(id, 5, 1, 2, 1100);
        self.collect(id, 3, 0, 3, 1000);
    }
    fn collect(&mut self, id: B32, role: u8, round: u32, who: u8, amount: u128) {
        let (key, body) = self.loan_claim(id, role, round, who);
        let asset = self.cur();
        assert_eq!(held_money::held(&self.chain.state, &key, &asset).unwrap(), amount);
        self.pay(who, 0x145b, body.clone());
        assert_eq!(held_money::held(&self.chain.state, &key, &asset).unwrap(), 0);
        self.send(who, 0x145b, body, 0x100c);
    }
    fn loan_claim(&self, id: B32, role: u8, round: u32, who: u8) -> (B32, Value) {
        use chain_state::state::StateView;
        let mut domain = b"6529.Loan.Pending".to_vec();
        domain.extend(actions::NET);
        domain.extend(id);
        domain.extend(round.to_be_bytes());
        domain.push(role);
        let key = keccak256(&domain);
        let mut k = vec![0x17, 0x56];
        k.extend(key);
        k.push(role);
        let raw = self.chain.state.get(&k).unwrap().unwrap();
        assert_eq!(raw.len(), 668);
        let mut v = b"6529.Loan.Witness".to_vec();
        v.extend(raw);
        let body = S(vec![
            b(id),
            N(role.into()),
            N(round.into()),
            b(keccak256(&v)),
            b(ZERO32),
            b(person(who)),
            b(addr(who)),
            b(addr(who)),
            N(0),
        ]);
        (key, body)
    }
}
