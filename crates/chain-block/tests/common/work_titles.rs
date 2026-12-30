//! Signed ballots and title locks. All voters acquire their serials by mint.
use super::*;

pub(super) fn issuer(who: PartyIn, features: u128) -> Value {
    let S(mut body) = declaration(1, who) else { unreachable!() };
    body[11] = L(vec![S(vec![N(1), N(1), N(1), N(0)]), S(vec![N(2), N(1), N(1), N(0)])]);
    body[18] = N(features);
    S(body)
}

impl Story<'_> {
    pub(super) fn award(&mut self) {
        let voters = PartyIn { kind: 5, class_index: 1, a: 6000, b: 5000, ms: DAY, ..Default::default() };
        let tx = self.checked(1, (code::WORK_CREATE, 2), issuer(voters, 0x03ff), 0);
        let w = object_id(&tx, 0, chain_tx::ids::kind::WORK);
        self.numbered(w);
        let mut terms = Self::extended(w);
        terms[1] = N(11);
        terms[3] = N(chain_tx::beyond::classes::EARNED.into());
        terms[4] = N(0);
        terms[10] = N(2);
        terms[54] = S(vec![N(2), z(), N(0), N(0), N(0), N(1)]);
        terms[56] = N(1);
        self.checked(1, (code::CLASS_ADD, 3), S(terms), 0);
        self.publish(w);
        self.checked(1, (code::NFT_MINT, 2), issue(w, 2, 2, wire::empty()), 0);
        self.checked(1, (code::NFT_MINT, 2), issue(w, 3, 1, wire::empty()), 0);
        let until = self.time() + 3 * DAY;
        let award = |who, id| {
            let approval = S(vec![N(5), N(0), b(id), N(17), N(until.into()), L(vec![])]);
            S(vec![b(w), N(2), b(person(who)), N(0), approval])
        };
        let act = wire::act_hash(&w, 0x1808, 1, 0, &award(4, [1; 32]), 5).unwrap();
        let proposal = S(vec![b(w), N(1), b(act), N(1)]);
        self.checked(3, (0x1802, 1), proposal.clone(), 0x3807);
        let opening = self.time();
        let tx = self.checked(2, (0x1802, 1), proposal, 0);
        let id = object_id(&tx, 0, 0x1b07);
        let ballot = |c: &Chain| life::load::<life::Ballot>(&c.state, &life::ballot(&id)).unwrap().unwrap();
        let first = ballot(&self.chain);
        assert_eq!((first.base_max, first.act_hash, first.end_ms), (3, act, opening + DAY));
        let vote = |side, serial| S(vec![b(id), N(side), N(0), L(vec![N(serial)])]);
        self.checked(3, (0x1803, 1), vote(1, 1), 0x341a);
        let tx = self.checked(2, (0x1803, 1), vote(1, 1), 0);
        let lock = object_id(&tx, 0, 0x1740);
        let hold = life::load::<life::UnitHold>(&self.chain.state, &keys::unit_hold(&lock)).unwrap().unwrap();
        assert_eq!((hold.kind, hold.owner, hold.serial, hold.until), (4, person(2), 1, first.end_ms));
        self.checked(2, (0x1803, 1), vote(1, 1), 0x3809);
        self.checked(4, (0x1808, 1), award(4, id), 0x3805);
        self.checked(3, (0x1803, 1), vote(2, 3), 0);
        self.checked(2, (0x1803, 1), vote(1, 2), 0);
        self.checked(3, (0x1808, 1), award(3, id), 0x3805);
        assert_eq!(ballot(&self.chain).used_ms, 0);
        let used = self.time();
        self.checked(4, (0x1808, 1), award(4, id), 0);
        let end = ballot(&self.chain);
        assert_eq!((end.yes, end.no, end.used_ms), (2, 1, used));
        self.checked(3, (0x1803, 1), vote(2, 3), 0x3809);
        let mark = life::earned_mark(&w, 2, &person(4));
        assert_eq!(life::load::<life::EarnedMark>(&self.chain.state, &mark).unwrap().unwrap().serial, 1);
        assert_eq!(self.unit(w, 2, 1).holder, addr(4));
        assert!(self.chain.state.get(&keys::unit(&w, 2, 2)).unwrap().is_none());
    }

    pub(super) fn renew_and_settle(&mut self) {
        use chain_exec::handlers::beyond::machine;
        let creator = PartyIn { kind: 1, reference: person(1), ..Default::default() };
        let tx = self.checked(1, (code::WORK_CREATE, 2), issuer(creator, 0x17ff), 0);
        let w = object_id(&tx, 0, chain_tx::ids::kind::WORK);
        let states = L(vec![S(vec![z(), z(), N(0)]); 4]);
        let transitions = L(vec![S(vec![N(0), N(1), N(8), N(0), z()]), S(vec![N(2), N(3), N(3), N(0), z()])]);
        let machine = S(vec![
            b(w),
            N(3),
            states,
            transitions,
            N(2),
            L(vec![N(1), N(4)]),
            L(vec![N(0), N(2)]),
            L(vec![]),
            L(vec![N(0), N(0)]),
        ]);
        self.checked(2, (0x1432, 2), machine.clone(), codes::NOT_AUTHORIZED_FOR_OBJECT);
        let declared = self.time();
        self.checked(1, (0x1432, 2), machine.clone(), 0);

        let price = 1_000_000_000_000_000_001;
        let mut terms = Self::extended(w);
        terms[41] = N(300_000);
        terms[44] = N(60_000);
        terms[45] = N(price);
        terms[46] = N(128);
        terms[48] = N(1);
        self.checked(1, (code::CLASS_ADD, 3), S(terms), 0);
        self.checked(1, (0x1432, 2), machine, 0x3456);
        self.publish(w);
        let slot = self.next();
        let issued = self.time();
        self.checked(1, (code::NFT_MINT, 2), issue(w, 2, 1, wire::empty()), 0);
        assert_eq!(machine::unit_state_at(&self.chain.state, &w, 1, 1, self.time()).unwrap(), (2, issued));
        let entry =
            S(vec![b(w), N(1), N(0), N(1), N(0), N(2), L(vec![N(issued.into())]), L(vec![N(1)]), wire::empty()]);
        self.checked(2, (0x1431, 2), entry.clone(), 0x3455);
        self.checked(2, (0x1431, 1), S(vec![b(w), N(1), N(1), N(1), N(0)]), 0x3803);
        let allow = S(vec![b(w), N(0), N(0), N(0), N(0), N(0), L(vec![N(declared.into())]), L(vec![]), wire::empty()]);
        self.checked(1, (0x1431, 2), allow, 0);
        let moved = self.time();
        self.checked(2, (0x1431, 2), entry, 0);
        assert_eq!(machine::unit_state_at(&self.chain.state, &w, 1, 1, self.time()).unwrap(), (3, moved));

        let asset = self.cur();
        let renewal = |max| S(vec![b(w), N(1), N(1), N(max), wire::empty()]);
        let paid = |c: &Chain| money::balance(&c.state, HolderKind::Address, &addr(1), &asset).unwrap();
        let before = paid(&self.chain);
        self.checked(3, (0x1806, 1), renewal(price), codes::NOT_AUTHORIZED_FOR_OBJECT);
        self.checked(2, (0x1806, 1), renewal(price - 1), 0x380c);
        assert_eq!(paid(&self.chain), before);
        self.before(slot + 12);
        assert_eq!(self.time(), issued + 360_000);
        self.checked_flow(2, (0x1806, 1), renewal(price), 0, (price, 0));
        assert_eq!(paid(&self.chain), before + price);
        let key = life::unit_term(&w, 1, 1);
        let term = life::load::<life::UnitTerm>(&self.chain.state, &key).unwrap().unwrap();
        assert_eq!((term.renewals, term.term_end_ms), (1, issued + 600_000));
        self.checked(2, (0x1806, 1), renewal(price), 0x380c);
        let settle = S(vec![b(w), N(1), N(1)]);
        self.before(slot + 22);
        assert_eq!(self.time(), term.term_end_ms + 60_000);
        self.checked(4, (0x1809, 1), settle.clone(), 0x3454);
        self.checked(4, (0x1809, 1), settle.clone(), 0);
        self.checked(4, (0x1809, 1), settle, 0x3454);
        self.checked(2, (0x1806, 1), renewal(price), 0x3811);
        let row = life::load::<life::ClassLife>(&self.chain.state, &life::class_life(&w, 1)).unwrap().unwrap();
        assert_eq!(row.out_live, 1);
        assert_eq!(paid(&self.chain), before + price);
    }
}
