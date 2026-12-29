//! Issuer, attestor, consent author, beneficiary, drawer, buyer and
//! settlement caller all sign separately. No work starts with funds.
use super::*;
use chain_exec::handlers::beyond::fund;

const COIN: u128 = 1_000_000_000_000_000_000;

fn offer(w: B32, asset: B32, start: u64) -> Value {
    S(vec![
        b(w),
        N(1),
        N(2),
        b(asset),
        N((start + 2 * DAY).into()),
        L(vec![S(vec![N(1), N(1), N(1), z()])]),
        N(1),
        b(person(4)),
        b(person(5)),
        N(5000),
        b(person(5)),
        N(0),
        N(20 * COIN),
        N((start + DAY).into()),
        L(vec![S(vec![N(1), N(2 * COIN)])]),
        N(0),
        N(0),
        N(255),
        N(255),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        b([57; 32]),
        wire::empty(),
    ])
}

fn reserve(w: B32, asset: B32, index: u128, redemption: bool) -> Value {
    let (class, out, face) = if redemption { (1, 6, COIN) } else { (0, 1, 0) };
    S(vec![
        b(w),
        N(index),
        N(class),
        N(1),
        b(asset),
        N(out),
        N(0),
        N(0),
        z(),
        N(0),
        N(0),
        N(0),
        N(0),
        N(face),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        N(0),
        b([33; 32]),
        wire::empty(),
    ])
}
fn plan(w: B32) -> Value {
    let step =
        |kind, who, amount| S(vec![N(kind), N(0), N(0), N(1), b(person(who)), N(amount), N(0), N(0), N(0), N(0), N(0)]);
    S(vec![b(w), N(3), N(1000), N(255), N(255), N(255), L(vec![step(1, 3, 2 * COIN), step(4, 4, 0)]), wire::empty()])
}

impl Story<'_> {
    fn claim_payment(&mut self, id: B32, role: u8, round: u32, who: u8, pay: u128) {
        let (key, body) = self.loan_claim(id, role, round, who);
        let asset = self.cur();
        let amount = |c: &Chain| money::balance(&c.state, HolderKind::Address, &addr(who), &asset).unwrap();
        let before = amount(&self.chain);
        assert_eq!(held_money::held(&self.chain.state, &key, &asset).unwrap(), pay);
        self.checked(who, (actions::CLAIM, 1), body.clone(), 0);
        assert_eq!(amount(&self.chain), before + pay);
        assert_eq!(held_money::held(&self.chain.state, &key, &asset).unwrap(), 0);
        self.checked(who, (actions::CLAIM, 1), body, 0x100c);
    }

    // The recipient of the set-authorized mint pledges the same serial,
    // then lists it for enough to cover its lien after a ten percent royalty.
    pub(super) fn auction_pledged_title(&mut self, w: B32) {
        let asset = self.cur();
        let bind = market::unit_bind(&self.binding(w), 1, 1, &self.unit(w, 1, 1));
        let expires = self.time() + DAY;
        let terms = |attest, prior| {
            S(vec![
                b(w),
                N(1),
                N(1),
                b(asset),
                N(1000),
                N(1100),
                N(1500),
                N((30 * DAY).into()),
                N(expires.into()),
                N((10 * DAY).into()),
                N(2000),
                N(0),
                z(),
                b(attest),
                b(prior),
                N(0),
            ])
        };
        let good = terms(bind, ZERO32);
        self.checked(5, (0x1452, 2), terms([81; 32], ZERO32), codes::STALE_VERSION);
        let loan = self.checked(5, (0x1452, 2), good, 0);
        let lien = object_id(&loan, 0, 0x1740);
        let fund = |limit| S(vec![b(lien), N(1), N(1000), N(0), N(0), b(bind), N(limit)]);
        self.checked(2, (0x1453, 1), fund(99), 0x349a);
        let borrower = self.cash_of(5);
        self.checked_flow(2, (0x1453, 1), fund(100), 0, (1000, 0));
        assert_eq!(self.cash_of(5), borrower);
        self.claim_payment(lien, 3, 0, 5, 1000);
        let other = market::unit_bind(&self.binding(w), 1, 1, &self.unit(w, 1, 1));
        let second = self.checked(5, (0x1452, 2), terms(other, lien), 0);
        let junior = object_id(&second, 0, 0x1740);
        let other = market::unit_bind(&self.binding(w), 1, 1, &self.unit(w, 1, 1));
        let fund = S(vec![b(junior), N(1), N(1000), N(0), N(0), b(other), N(250)]);
        self.checked_flow(3, (0x1453, 1), fund, 0, (1000, 0));
        self.claim_payment(junior, 3, 0, 5, 1000);
        let retire = |n| S(vec![b(junior), N(2), N(n), N(0)]);
        self.checked(6, (0x1454, 2), retire(1099), 0x34a1);
        self.checked_flow(6, (0x1454, 2), retire(1100), 0, (1100, 0));
        self.claim_payment(junior, 5, 1, 3, 1100);
        self.checked(6, (0x1454, 2), retire(1100), 0x1002);
        assert_eq!(self.unit(w, 1, 1).lock_ref, lien);

        let lender = self.cash_of(2);
        let end = self.time() + DAY;
        let expiry = self.next() + 2880;
        let list = |amount| S(vec![b(w), N(1), N(1), z(), N(0), N(amount), N(end.into()), N(0)]);
        self.checked(5, (0x188e, 1), list(1200), 0x389b);
        let listed = self.checked(5, (0x188e, 1), list(1300), 0);
        let id = object_id(&listed, 0, 0x1721);
        self.checked(5, (0x188e, 1), list(1300), 0x389a);
        let amount = |c: &Chain, i| money::balance(&c.state, HolderKind::Address, &addr(i), &asset).unwrap();
        let bid = |n| S(vec![b(id), N(n), S(vec![z(), N(0), N(0)])]);
        self.checked(5, (0x1423, 1), bid(1400), 0x3407);
        self.checked_flow(3, (0x1423, 1), bid(1400), 0, (1400, 0));
        let pending = amount(&self.chain, 3);
        self.checked_flow(4, (0x1423, 1), bid(1500), 0, (1500, 0));
        let paid = amount(&self.chain, 4);
        assert_eq!(amount(&self.chain, 3), pending + 1400);
        assert_eq!(held_money::held(&self.chain.state, &id, &asset).unwrap(), 1500);
        self.before(expiry);
        assert_eq!(self.time(), end);
        let royalty = amount(&self.chain, 1);
        let borrower = self.cash_of(5);
        self.checked(6, (0x1424, 1), S(vec![b(id)]), 0);
        let title = self.unit(w, 1, 1);
        assert_eq!((title.holder, title.flags & 8, title.lock_ref), (addr(4), 0, ZERO32));
        assert_eq!(amount(&self.chain, 4), paid);
        assert_eq!(self.cash_of(5), borrower + 250);
        assert_eq!(amount(&self.chain, 1), royalty + 150);
        assert_eq!(self.cash_of(2), lender + 1100);
        assert_eq!(held_money::held(&self.chain.state, &id, &asset).unwrap(), 0);
        assert!(!fund::sale_exists(&self.chain.state, &id).unwrap());
        assert_eq!(fund::lien_opened(&self.chain.state, &lien).unwrap(), 0);
        self.checked(6, (0x1424, 1), S(vec![b(id)]), 0x1002);
    }

    fn cash_of(&self, i: u8) -> u128 {
        money::balance(&self.chain.state, HolderKind::Principal, &person(i), &self.cur()).unwrap()
    }
    fn account_of(&self, w: B32, index: u64) -> u128 {
        let id = chain_tx::ids::derived_id(&w, index, 0x1b40);
        money::balance(&self.chain.state, HolderKind::Escrow, &id, &self.cur()).unwrap()
    }

    pub(super) fn subscriptions(&mut self) {
        let signer = PartyIn { kind: 1, reference: person(2), ..Default::default() };
        let tx = self.checked(1, (code::WORK_CREATE, 2), titles::issuer(signer, 0x03ff), 0);
        let w = object_id(&tx, 0, chain_tx::ids::kind::WORK);
        let asset = self.cur();
        let start = self.time();
        self.checked(1, (0x1884, 1), offer(w, asset, start), 0);
        self.checked(1, (0x1884, 1), offer(w, asset, start), 0x3880);
        self.checked(1, (0x1880, 1), reserve(w, asset, 2, true), 0);
        self.checked(1, (0x1880, 1), reserve(w, asset, 3, false), 0);
        let mut fields = Self::extended(w);
        fields[9] = N(numbering::NONE.into());
        fields[63] = N(3);
        fields[64] = N(7);
        fields[68] = L(vec![N(5000)]);
        fields[70] = b(person(3));
        fields[71] = N(1);
        self.checked(1, (code::CLASS_ADD, 3), S(fields), 0);
        self.checked(1, (0x188b, 1), plan(w), 0);
        self.checked(1, (0x188b, 1), plan(w), 0x3887);
        self.check_declarations(w, 6, &[1, 2, 3]);
        self.publish(w);

        let buy = |q, n| S(vec![b(w), N(1), N(1), N(q), b(asset), N(n)]);
        self.checked(6, (0x1885, 1), buy(2, 3 * COIN), 0x389d);
        self.checked_flow(6, (0x1885, 1), buy(2, 4 * COIN), 0, (4 * COIN, 0));
        self.checked(6, (0x1885, 1), buy(3, 6 * COIN), 0x3896);
        let consent = S(vec![b(w), N(1), N(1), N(1), b(person(6)), N(5), N(0), N((start + DAY).into()), N(0)]);
        self.checked(2, (0x188d, 1), consent.clone(), codes::NOT_AUTHORIZED_FOR_OBJECT);
        self.checked(3, (0x188d, 1), consent, 0);
        self.checked_flow(6, (0x1885, 1), buy(3, 6 * COIN), 0, (6 * COIN, 0));
        assert_eq!(self.account_of(w, 1), 10 * COIN);
        let amount = |i, n| S(vec![b(w), N(i), b(asset), N(n)]);
        self.checked(6, (0x1887, 1), amount(1, COIN), codes::NOT_AUTHORIZED_FOR_OBJECT);
        self.checked_flow(5, (0x1887, 1), amount(1, COIN), 0, (COIN, 0));
        self.checked(5, (0x1888, 1), amount(1, 6 * COIN + 1), 0x3889);
        self.checked_flow(5, (0x1888, 1), amount(1, 2 * COIN), 0, (0, 2 * COIN));
        assert_eq!(self.account_of(w, 1), 9 * COIN);
        let claim = |q| S(vec![b(w), N(1), N(1), N(3), N(q), L(vec![]), b(person(6)), N(0)]);
        let settle = S(vec![b(w), N(1), N(2)]);
        let certify = S(vec![b(w), N(1), N(0), b([99; 32]), wire::empty()]);
        self.checked(6, (0x188a, 1), claim(1), 0x388b);
        self.checked(3, (0x1889, 1), settle.clone(), 0x388c);
        self.checked(3, (0x1886, 1), certify.clone(), codes::NOT_AUTHORIZED_FOR_OBJECT);
        self.checked(2, (0x1886, 1), certify.clone(), 0);
        self.checked(2, (0x1886, 1), certify, codes::NO_CHANGE);
        let (beneficiary, drawer) = (self.cash_of(4), self.cash_of(5));
        self.checked(7, (0x1889, 1), settle, 0);
        assert_eq!((self.cash_of(4), self.cash_of(5)), (beneficiary + 8 * COIN, drawer + COIN));
        assert_eq!(self.account_of(w, 1), 0);
        assert_eq!(fund::sold_not_taken(&self.chain.state, &w, 1).unwrap(), 5);
        self.checked(7, (0x188a, 1), claim(2), 0);
        self.checked(6, (0x188a, 1), claim(3), 0);
        self.checked(6, (0x188a, 1), claim(1), codes::NOT_FOUND);
        assert_eq!(fund::sold_not_taken(&self.chain.state, &w, 1).unwrap(), 0);
        let units = |c: &Chain| typed::get::<Holding, _>(&c.state, &keys::holding(&w, 1, &addr(6))).unwrap().quantity;
        assert_eq!(units(&self.chain), 5);
        self.checked_flow(4, (0x1881, 1), amount(2, 10 * COIN), 0, (10 * COIN, 0));
        let redeem = |mode, min| S(vec![b(w), N(1), N(mode), N(1), L(vec![]), L(vec![S(vec![N(2), N(min)])])]);
        self.checked(6, (0x1883, 1), redeem(2, COIN + 1), 0x3884);
        self.checked_flow(6, (0x1883, 1), redeem(2, COIN), 0, (0, COIN));
        let pro_rata = 9 * COIN / 4;
        self.checked_flow(6, (0x1883, 1), redeem(1, pro_rata), 0, (0, pro_rata));
        assert_eq!(self.account_of(w, 2), 9 * COIN - pro_rata);
        assert_eq!(units(&self.chain), 3);
        self.checked_flow(2, (0x1881, 1), amount(3, 7 * COIN), 0, (7 * COIN, 0));
        let run = |n| S(vec![b(w), N(3), N(n), N(1)]);
        let (first, second) = (self.cash_of(3), self.cash_of(4));
        self.checked(6, (0x188c, 1), run(2), codes::STALE_VERSION);
        self.checked(6, (0x188c, 1), run(1), 0);
        assert_eq!(self.account_of(w, 3), 5 * COIN);
        self.checked_flow(5, (0x1881, 1), amount(3, 4 * COIN), 0, (4 * COIN, 0));
        self.checked(7, (0x188c, 1), run(1), 0);
        assert_eq!(self.account_of(w, 3), 4 * COIN);
        assert_eq!((self.cash_of(3), self.cash_of(4)), (first + 2 * COIN, second + 5 * COIN));
    }
}
