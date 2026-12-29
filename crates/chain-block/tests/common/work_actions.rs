//! The same declared principal mints, issues orders and writes the work's
//! public field. Replace the principal across a day boundary. Check the
//! class limit on each side using only signatures and the clock.
use super::*;
use chain_exec::handlers::beyond::court::{self, records as order};
use chain_tx::schema::Value::Int as I;

const COIN: u128 = 1_000_000_000_000_000_000;

pub(super) fn counter(w: B32) -> Value {
    let field = S(vec![
        N(1),
        N(1),
        N(0),
        I(0),
        I(100),
        I(0),
        N(25),
        N(20),
        N(0),
        N(1),
        N(0),
        N(0),
        N(2),
        I(10),
        I(25),
        I(0),
        I(0),
        b([3; 32]),
    ]);
    S(vec![b(w), L(vec![field])])
}

pub(super) fn account(w: B32, asset: B32) -> Value {
    S(vec![
        b(w),
        N(1),
        N(0),
        N(1),
        b(asset),
        N(8),
        N(0),
        N(0),
        b(person(1)),
        N(0),
        N(0),
        N(60_000),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        b([42; 32]),
        wire::empty(),
    ])
}

pub(super) fn court_terms(w: B32) -> Value {
    S(vec![b(w), N(1), N(31), N(1), N(120_000), N(240_000), N(2_000), N(120_000), N(240_000), N(2_000), L(vec![])])
}

impl Story<'_> {
    pub(super) fn work_actions(&mut self) {
        let party = PartyIn { kind: 1, reference: person(2), flags: 1, ..Default::default() };
        let S(mut create) = declaration(9, party) else { unreachable!() };
        let L(powers) = &mut create[11] else { unreachable!() };
        for (power, holder) in [(9, 2), (10, 2), (11, 7)] {
            powers.push(S(vec![N(power), N(holder), N(0), N(0)]));
        }
        powers.push(S(vec![N(13), N(1), N(1), N(0)]));
        create[12] = N(1);
        create[18] = N(0x2fff);
        let tx = self.checked(1, (code::WORK_CREATE, 2), S(create), 0);
        let w = object_id(&tx, 0, chain_tx::ids::kind::WORK);
        self.checked(2, (0x1804, 1), counter(w), codes::NOT_AUTHORIZED_FOR_OBJECT);
        self.checked(1, (0x1804, 1), counter(w), 0);
        let row = life::load::<life::WorkFields>(&self.chain.state, &life::work_fields(&w)).unwrap().unwrap();
        assert_eq!(row.fields.len(), 1);
        assert_eq!(row.fields[0].writer, 1);
        let S(mut open) = account(w, self.cur()) else { unreachable!() };
        open[5] = N(24);
        open[19] = N(2);
        open[20] = N(10 * COIN);
        let open = S(open);
        self.checked(1, (0x1880, 1), open.clone(), 0);
        self.checked(1, (0x1880, 1), open, 0x3880);
        self.limited(w, supply::FIXED);
        let S(mut reach) = court_terms(w) else { unreachable!() };
        let scope = |power, span, gap, take| {
            S(vec![N(power), N(0), N(0), N(0), N(0), N(0), N(0), N(0), N(0), N(span), N(gap), N(take), N(0)])
        };
        reach[5] = N(600_000);
        reach[10] = L(vec![scope(9, 0, 0, 0), scope(10, 120_000, 30_000, 0), scope(11, 60_000, 0, 90_000)]);
        let reach = S(reach);
        self.checked(2, (0x1840, 1), reach.clone(), codes::NOT_AUTHORIZED_FOR_OBJECT);
        self.checked(1, (0x1840, 1), reach, 0);
        assert_eq!(court::court_of(&self.chain.state, &w).unwrap(), 1);

        self.publish(w);
        self.checked(2, (code::NFT_MINT, 2), issue(w, 3, 2, wire::empty()), 0);
        self.receipts(w);
        self.orders(w);
        self.recovery(w);
        self.change_party(w);
    }

    fn receipts(&mut self, w: B32) {
        let asset = self.cur();
        let deposit = |amount| S(vec![b(w), N(1), b(asset), N(amount)]);
        let account = chain_tx::ids::derived_id(&w, 1, 0x1b40);
        let escrow = |c: &Chain| money::balance(&c.state, HolderKind::Escrow, &account, &asset).unwrap();
        self.checked(4, (0x1881, 1), deposit(COIN - 1), 0x3492);
        assert_eq!(escrow(&self.chain), 0);
        self.checked_flow(4, (0x1881, 1), deposit(50 * COIN), 0, (50 * COIN, 0));
        let draw = |mode, amount| S(vec![b(w), N(1), N(mode), N(amount)]);
        self.checked(4, (0x1882, 1), draw(1, 30 * COIN), codes::NOT_AUTHORIZED_FOR_OBJECT);
        let release = self.time() + 60_000;
        self.checked(1, (0x1882, 1), draw(1, 30 * COIN), 0);
        self.checked(1, (0x1882, 1), draw(2, 0), 0x3888);
        assert_eq!(escrow(&self.chain), 50 * COIN);
        assert_eq!(self.time(), release);
        self.checked_flow(1, (0x1882, 1), draw(2, 0), 0, (0, 30 * COIN));
        self.checked(1, (0x1882, 1), draw(2, 0), 0x3888);
        assert_eq!(escrow(&self.chain), 20 * COIN);
        let pay = |n| S(vec![b(w), b([80; 32]), N(1), N(1), b(person(4)), N(n), wire::empty()]);
        let recipient = |c: &Chain| money::balance(&c.state, HolderKind::Principal, &person(4), &asset).unwrap();
        let before = recipient(&self.chain);
        self.checked(2, (0x1847, 1), pay(10 * COIN + 1), 0x3886);
        self.checked(2, (0x1847, 1), pay(7 * COIN), 0);
        self.checked(2, (0x1847, 1), pay(3 * COIN + 1), 0x3886);
        assert_eq!(recipient(&self.chain), before + 7 * COIN);
        assert_eq!(escrow(&self.chain), 13 * COIN);
    }

    fn orders(&mut self, w: B32) {
        let finding = |n| S(vec![b(w), N(1), N(1), N(1), b([54; 32]), b([n; 32]), wire::empty()]);
        let before = self.unit(w, 1, 1).nonce;
        self.checked(1, (0x1848, 1), finding(41), codes::NOT_AUTHORIZED_FOR_OBJECT);
        self.checked(2, (0x1848, 1), finding(41), 0);
        let tx = self.checked(2, (0x1848, 1), finding(42), 0);
        let key = order::subject_key(order::FINDING, &w, 1, 1);
        let row = order::Finding::load(&self.chain.state, &key).unwrap().unwrap();
        assert_eq!((row.status, row.count, row.act), (1, 2, tx));
        assert_eq!(self.unit(w, 1, 1).nonce, before + 1);

        let pause = |ms| S(vec![b(w), b([56; 32]), N(ms), N(1), L(vec![]), wire::empty()]);
        let release = |rows, mask| S(vec![b(w), b([57; 32]), L(rows), N(1), N(mask), L(vec![]), wire::empty()]);
        self.checked(2, (0x1846, 1), pause(120_001), 0x3846);
        self.checked(2, (0x1846, 1), pause(120_000), 0);
        assert!(court::issue_paused(&self.chain.state, &w, self.time()).unwrap());
        self.checked(2, (code::NFT_MINT, 2), issue(w, 3, 1, wire::empty()), 0x3844);
        self.checked(2, (0x1843, 1), release(vec![], 1), 0);
        assert!(!court::issue_paused(&self.chain.state, &w, self.time()).unwrap());
        self.checked(2, (0x1843, 1), release(vec![], 1), 0x384a);

        let target = |n| S(vec![N(1), N(n), b(person(3)), N(1)]);
        let stop = |n, ms| S(vec![b(w), b([74; 32]), N(ms), L(vec![target(n)]), wire::empty()]);
        self.checked(2, (0x1842, 1), stop(99, 120_000), 0x384a);
        self.checked(2, (0x1842, 1), stop(1, 120_000), 0);
        assert_eq!(self.unit(w, 1, 1).flags & 32, 32);
        self.checked(2, (0x1843, 1), release(vec![target(1)], 0), 0);
        assert_eq!(self.unit(w, 1, 1).flags & 32, 0);
        let lower = |ms| S(vec![b(w), N(1), N(0), N(2), N(ms), wire::empty()]);
        self.checked(2, (0x1841, 1), lower(120_001), 0x384d);
        let due = self.time() + DAY;
        self.checked(2, (0x1841, 1), lower(60_000), 0);
        self.checked(2, (0x1841, 1), lower(30_000), 0x3850);
        let row = order::Narrowing::load(&self.chain.state, &order::term_key(&w, 1, 0)).unwrap().unwrap();
        assert_eq!((row.ms, row.by, row.value), (due, person(2), 60_000));
        self.before(self.next() + 2880 - 3);
        assert_eq!(self.time() + 30_000, due);
        self.checked(2, (0x1842, 1), stop(1, 60_001), 0);
        self.checked(2, (0x1842, 1), stop(2, 60_001), 0x3846);
        self.checked(2, (0x1842, 1), stop(2, 60_000), 0);
        let clear = |n| S(vec![b(w), N(1), N(n), z(), N(0), wire::empty()]);
        self.checked(4, (0x184b, 1), clear(2), 0x384f);
        self.checked(4, (0x184b, 1), clear(2), 0);
        self.checked(5, (0x184b, 1), clear(1), 0);
        for serial in 1..=2 {
            assert_eq!(self.unit(w, 1, serial).flags & 32, 0);
        }
    }

    fn recovery(&mut self, w: B32) {
        let target = |n| S(vec![N(1), N(n), b(person(3)), N(1)]);
        let freeze = |ms| S(vec![b(w), b([80; 32]), N(ms), L(vec![target(1)]), wire::empty()]);
        self.checked(1, (0x184a, 1), freeze(120_001), 0x384a);
        self.checked(1, (0x184a, 1), freeze(120_000), 0);
        assert_eq!(self.unit(w, 1, 1).flags & 64, 64);
        self.checked(1, (0x184b, 1), S(vec![b(w), N(1), N(1), z(), N(1), wire::empty()]), 0);
        assert_eq!(self.unit(w, 1, 1).flags & 64, 0);
        let recover = |who| {
            S(vec![b(w), b([81; 32]), target(1), L(vec![]), L(vec![]), N(1), b(person(who)), wire::empty(), N(0)])
        };
        let take = S(vec![b(w), N(1), N(1), z(), N(1), L(vec![]), L(vec![]), L(vec![]), N(0), N(0)]);
        self.checked(2, (0x1844, 1), recover(3), 0x3408);
        self.checked(2, (0x1844, 1), recover(4), 0);
        self.checked(4, (0x1845, 1), take.clone(), 0x384b);
        self.checked(5, (0x1845, 1), take.clone(), codes::NOT_AUTHORIZED_FOR_OBJECT);
        assert_eq!(self.unit(w, 1, 1).holder, addr(3));
        let now = self.time();
        self.checked(4, (0x1845, 1), take.clone(), 0);
        let moved = self.unit(w, 1, 1);
        assert_eq!((moved.holder, moved.acquired_ms), (addr(4), now));
        self.checked(4, (0x1845, 1), take, 0x384a);
        let revoke =
            S(vec![b(w), b([82; 32]), L(vec![target(2)]), L(vec![]), L(vec![]), L(vec![]), N(0), wire::empty()]);
        self.checked(5, (0x1849, 1), revoke.clone(), codes::POWER_NOT_HELD);
        self.checked(1, (0x1849, 1), revoke, 0);
        let c: NftClass = typed::get(&self.chain.state, &keys::nft_class(&w, 1)).unwrap();
        assert_eq!((c.minted, c.burned), (2, 1));
        assert_eq!(self.unit(w, 1, 1).holder, addr(4));
    }

    fn change_party(&mut self, w: B32) {
        let write = |value, count| S(vec![b(w), N(0), N(0), N(0), N(1), I(value), b([9; 32]), N(count), wire::empty()]);
        let first = self.time();
        self.checked(2, (0x1805, 1), write(20, 0), 0);
        self.checked(2, (0x1805, 1), write(25, 0), 0x380b);
        let lower = |limit| S(vec![b(w), N(1), N(2), N(limit), N(0), wire::empty()]);
        self.checked(1, (0x1807, 1), lower(1), codes::POWER_NOT_HELD);
        self.checked(2, (0x1807, 1), lower(1), 0);
        self.checked(2, (0x1807, 1), lower(2), 0x3810);
        let replace = S(vec![b(w), N(1), b(person(3)), N(0), N(0), wire::empty()]);
        self.checked(2, (0x1801, 1), replace.clone(), codes::POWER_NOT_HELD);
        let slot = self.next();
        let ready = self.time() + DAY;
        self.checked(1, (0x1801, 1), replace, 0);
        let old = auth::party(&self.chain.state, &w, 1, self.time()).unwrap();
        assert_eq!((old.reference, old.next_ref, old.next_ms), (person(2), person(3), ready));
        self.checked(3, (0x1805, 1), write(25, 1), codes::NOT_AUTHORIZED_FOR_OBJECT);
        self.before(slot + 2880 - 1);
        let second = self.time();
        self.checked(2, (0x1805, 1), write(25, 1), 0);
        assert_eq!(self.time(), ready);
        self.checked(3, (0x1805, 1), write(40, 2), 0);
        self.checked(2, (0x1805, 1), write(45, 3), codes::NOT_AUTHORIZED_FOR_OBJECT);
        let value =
            life::load::<life::FieldValue>(&self.chain.state, &life::field_value(&w, 0, 0, 0)).unwrap().unwrap();
        assert_eq!(
            (value.value, value.count, value.written_by, value.mark_ms),
            (40, 3, person(3), [first, second, 0, 0])
        );
        let mint = (code::NFT_MINT, 2);
        self.checked(2, mint, issue(w, 3, 1, wire::empty()), codes::POWER_NOT_HELD);
        self.checked(3, mint, issue(w, 3, 2, wire::empty()), 0x380d);
        self.checked(3, mint, issue(w, 3, 1, wire::empty()), 0);
        let row = life::load::<life::ClassLife>(&self.chain.state, &life::class_life(&w, 1)).unwrap().unwrap();
        assert_eq!(row.period_minted, 1);
        self.checked(3, mint, issue(w, 3, 1, wire::empty()), 0x380d);
        assert_eq!(self.unit(w, 1, 3).holder, addr(3));
    }
}
