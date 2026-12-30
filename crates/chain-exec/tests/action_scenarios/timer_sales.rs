use super::*;
use chain_exec::{
    items,
    typed::{Covenant, Power},
};
use chain_state::queue;
impl Run {
    pub(crate) fn replay_due(&mut self, now: u64, market: bool) -> items::QueueRun {
        assert!(self.now <= now);
        self.now = now;
        let env = Env {
            params: &self.p,
            block: Block { height: self.height, time_ms: now },
            tdh: &HeldLists::new(),
            entry_ordinal: &EntryOrdinal::new(),
        };
        let prior = self.s.fork();
        let run_queue = if market { items::run_market_queue } else { items::run_queue };
        let run = replay(&mut self.s, self.height, |s| run_queue(s, &env, 64, 50_000_000).unwrap());
        self.height += 1;
        if !run.ran.is_empty() {
            assert!(run.work > 0)
        }
        for &(bucket, position) in &run.ran {
            let qid = if market { queue::MARKET } else { queue::EXPIRY };
            let item = queue::item(&prior, qid, bucket, position).unwrap();
            assert!(item.due_time <= now);
            println!(
                "SALE|{:04X}|{}|{}|{}|{}|{}",
                item.kind,
                qid,
                item.due_time,
                now,
                run.work,
                std::thread::current().name().unwrap()
            );
        }
        run
    }

    fn expire_offers(&mut self, due: u64, expected: usize) {
        let close = (due / DAY + 1) * DAY;
        let roots = self.s.roots();
        assert_eq!(queue::head(&self.s, queue::MARKET).unwrap().pending as usize, expected);
        for time in [due - 1, due, close - 1] {
            let mut cursor = self.s.fork();
            assert!(queue::next_due(&mut cursor, queue::MARKET, time).unwrap().is_none());
            assert!(self.replay_due(time, true).ran.is_empty());
            assert_eq!(cursor.roots(), self.s.roots());
            assert_eq!(queue::head(&self.s, queue::MARKET).unwrap().pending as usize, expected);
        }
        let r = self.replay_due(close, true);
        assert_eq!(r.ran.len(), expected);
        assert_eq!(r.work, 100_000 * expected as u64);
        assert_eq!(queue::head(&self.s, queue::MARKET).unwrap().pending, 0);
        let settled = self.s.roots();
        assert_ne!(roots, settled);
        assert!(self.replay_due(close + DAY, true).ran.is_empty());
        assert_eq!(self.s.roots(), settled);
    }
}
#[test]
fn uniform_no_sale() {
    const PRICE: u128 = 1_000_000_000_000_000;
    let mut x = Run::new();
    let w = Work {
        birth_currency: x.cur(),
        status: Work::OPEN,
        conservation_tier: no::tier::CONSERVATION_WAIVED,
        ..Default::default()
    };
    let c = NftClass {
        binding: no::binding::FREE,
        variation: no::variation::IDENTICAL,
        numbering: no::numbering::AT_MINT,
        supply_rule: no::supply::MARKET,
        sale_handler: no::sale::UNIFORM,
        cap: 2,
        start_ms: T - 1,
        end_ms: T + 200,
        price: PRICE,
        pay_asset: x.cur(),
        ..Default::default()
    };
    typed::put(&mut x.s, &keys::work(&W), &w).unwrap();
    typed::put(&mut x.s, &keys::nft_class(&W, 1), &c).unwrap();
    let power =
        Power { power: no::power::MINT, holder: no::holder::CREATOR, rule: no::rule::PRIMARY, ..Default::default() };
    typed::put(&mut x.s, &keys::covenant(&W), &Covenant { delay_days: 1, powers: vec![power] }).unwrap();
    let share = no::Share { recipient_kind: no::recipient::ADDRESS, recipient: addr(5), bps: 10_000 };
    typed::put(&mut x.s, &keys::split(&W, no::split::PRIMARY), &Split { shares: vec![share] }).unwrap();
    let mut bids = vec![];
    for i in 2..=4 {
        let level = u128::from(i == 4);
        let price = PRICE * (100 + 5 * level) / 100;
        let tx = x.pay(i, 0x1425, S(vec![b(W), N(1), N(level), N(1), N(price), fee()]));
        let bid = ids::object_id(&tx, 0, 0x1723);
        assert_eq!(held_money::held(&x.s, &bid, &x.cur()).unwrap(), price);
        bids.push(bid);
    }

    assert_eq!(x.cash(4), BAL - PRICE * 105 / 100);
    x.expire_offers(T + 200 + 7 * DAY, 3);
    for i in 2..=5 {
        assert_eq!(x.cash(i), BAL);
        assert_eq!(x.holding(W, i).quantity, 0);
    }
    for id in bids {
        assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    }
}
#[test]
fn unopened_and_opened() {
    for opened in [false, true] {
        let mut x = Run::new();
        let end = T + DAY;
        let id = x.listing(3, end);
        let salt = [4; 32];
        let digest = Abi::tagged("6529.NftSealedBid.v1")
            .bytes32(&id)
            .bytes32(&addr(2))
            .uint(120)
            .bytes32(&ZERO32)
            .uint(0)
            .uint(0)
            .bytes32(&salt)
            .hash();
        x.now += 500;
        x.pay(2, 0x1428, S(vec![b(id), b(digest), N(500)]));

        assert_eq!(x.cash(2), BAL - 500);
        assert_eq!(x.holding(W, 1).locked, 2);
        if opened {
            x.now = end;
            x.pay(2, 0x1429, S(vec![b(id), b(addr(2)), N(120), fee(), b(salt)]));
        }
        x.expire_offers(end + DAY + 7 * DAY, 2);
        assert_eq!(x.holding(W, 1).quantity, 2);
        assert_eq!(x.holding(W, 1).locked, 0);
        assert_eq!(x.holding(W, 2).quantity, 0);
        for i in [1, 2, 5] {
            assert_eq!(x.cash(i), BAL);
        }
    }
}

#[test]
fn sponsor_unspent_returns() {
    const ONE: u128 = 1_000_000_000_000_000_000;
    let mut x = Run::new();
    let cap = 100 * ONE;
    let end = T + 30 * DAY;
    let body = S(vec![
        L(vec![S(vec![N(2), b(addr(3))])]),
        L(chain_tx::ai::OPS.iter().map(|n| N((*n).into())).collect()),
        N(10 * ONE),
        N(0),
        N(cap),
        N(0),
        N(10 * ONE),
        N(1),
        N(end.into()),
    ]);
    let tx = x.request(1, ZERO32, (0x0a01, 1), body, 0);
    let id = ids::allowance_id(&tx);
    let k = keys::sponsor_allowance(&id);
    assert!(x.s.get(&k).unwrap().is_some());
    assert_eq!(x.cash(1), BAL - cap);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), cap);
    let close = (end / DAY + 1) * DAY;
    assert!(x.replay_due(close - 1, false).ran.is_empty());
    assert_eq!(x.cash(1), BAL - cap);
    let r = x.replay_due(close, false);
    assert_eq!(r.ran.len(), 1);
    assert_eq!(r.work, 53100);
    assert!(x.s.get(&k).unwrap().is_none());
    assert_eq!(x.cash(1), BAL);
    assert_eq!(x.cash(3), BAL);
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    let settled = x.s.roots();
    assert!(x.replay_due(close + DAY, false).ran.is_empty());
    assert_eq!(x.s.roots(), settled);
}
