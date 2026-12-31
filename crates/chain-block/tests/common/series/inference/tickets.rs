//! An unused reserve returns to its payer. A short deposit instead settles
//! automatically after paying a winning ticket from both balances.
use super::*;
use chain_tx::ai_payments::Ticket;

const PAYER: u8 = 5;
const ALTERNATE: u8 = 1;

pub(super) struct Deposits {
    ticket: Ticket,
    removed: Ticket,
    changed: u64,
    unlocked: u64,
    short: B32,
    customer: u128,
}

fn payment_key(key: &SessionKey, until: u64) -> Value {
    S(vec![N(2), b(key.public_key()), N(until.into()), N(12 * COIN), N((until / 1000).into())])
}

fn fund(life: &mut Story<'_>, who: u8, key: &SessionKey, funds: u128, reserve: u128, expected: u16) -> B32 {
    let until = life.time() + 40 * DAY;
    let slot = payment_key(key, until);
    let terms = S(vec![z(), b(life.cur()), N(funds), N(reserve), L(vec![slot]), L(vec![b(addr(PROVIDER))])]);
    let debit = if expected == 0 { funds + reserve } else { 0 };
    let tx = request(life, who, 0x1018, terms, expected, (debit, 0));
    object_id(&tx, 0, 0x120b)
}

fn check(life: &Story<'_>, payer: u8, id: B32, funds: u128, reserve: u128) {
    assert_eq!(balance(life, HolderKind::PayerDeposit, &id), funds);
    assert_eq!(balance(life, HolderKind::TicketReserve, &id), reserve);
    tracked(life, payer, funds + reserve);
}

fn ticket(id: B32, key: &SessionKey, face: u128, expires: u64, wins: bool) -> Ticket {
    let mut t = Ticket {
        id,
        provider: addr(PROVIDER),
        face,
        minimum: face,
        prob: 1 << 62,
        nonce: 0,
        expires,
        receipt: [51; 32],
        rand: [52; 32],
        index: 0,
        sig: vec![],
    };
    for n in 1..=128 {
        t.nonce = n;
        t.sig = key.sign(&t.digest(&actions::NET)).to_vec();
        if t.wins() == wins {
            return t;
        }
    }
    panic!("no matching synthetic ticket")
}

fn redeem(life: &mut Story<'_>, t: &Ticket, expected: u16) {
    let item = S(vec![
        b(t.id),
        b(t.provider),
        N(t.face),
        N(t.minimum),
        N(t.prob.into()),
        N(t.nonce.into()),
        N(t.expires.into()),
        b(t.receipt),
        b(t.rand),
        N(t.index.into()),
        Value::Bytes(t.sig.clone()),
    ]);
    let credit = if expected == 0 { t.face } else { 0 };
    request(life, PROVIDER, 0x101b, S(vec![L(vec![item])]), expected, (0, credit));
}

fn used(life: &Story<'_>, t: &Ticket) -> Option<Vec<u8>> {
    let key = keys::redeemed_ticket(&life.cur(), &t.digest(&actions::NET));
    life.chain.state.get(&key).unwrap()
}

fn refill(life: &mut Story<'_>, who: u8, id: B32, status: u16) {
    let more = S(vec![b(id), b(life.cur()), N(COIN), N(0), L(vec![]), L(vec![])]);
    let debit = if status == 0 { COIN } else { 0 };
    request(life, who, 0x1018, more, status, (debit, 0));
}

fn replace(life: &mut Story<'_>, serving: &SessionKey, id: B32) -> (u64, Ticket) {
    refill(life, ALTERNATE, id, codes::NOT_AUTHORIZED_FOR_OBJECT);
    refill(life, PAYER, id, 0);
    check(life, PAYER, id, 4 * COIN, COIN);
    let other = SessionKey::from_seed(b"second deposit key");
    let expires = life.time() + 2 * DAY;
    let add = |key: &SessionKey| S(vec![N(2), b(id), L(vec![payment_key(key, expires)]), L(vec![])]);
    request(life, ALTERNATE, 0x1016, add(&other), codes::NOT_AUTHORIZED_FOR_OBJECT, (0, 0));
    request(life, PAYER, 0x1016, add(serving), codes::PAY_KEY_OF_PROVIDER, (0, 0));
    request(life, PAYER, 0x1016, add(&other), 0, (0, 0));
    let mut signed = ticket(id, &other, COIN, expires, true);
    redeem(life, &signed, codes::BAD_VOUCHER_SIG);
    signed.index = 1;
    redeem(life, &signed, 0);
    redeem(life, &signed, codes::TICKET_USED);
    check(life, PAYER, id, 3 * COIN, COIN);
    let mut outstanding = ticket(id, &other, COIN, expires - 1000, true);
    outstanding.index = 1;
    let changed = life.next();
    request(life, PAYER, 0x1016, S(vec![N(2), b(id), L(vec![]), L(vec![N(1)])]), 0, (0, 0));
    (changed, outstanding)
}

pub(super) fn start(life: &mut Story<'_>, serving: &SessionKey) -> Deposits {
    let key = SessionKey::from_seed(b"deposit payment");
    fund(life, PAYER, serving, 4 * COIN, COIN, codes::PAY_KEY_OF_PROVIDER);
    tracked(life, PAYER, 0);
    let id = fund(life, PAYER, &key, 4 * COIN, COIN, 0);
    check(life, PAYER, id, 4 * COIN, COIN);
    let expires = life.time() + 2 * DAY;
    let loser = ticket(id, &key, COIN, expires, false);
    redeem(life, &loser, codes::TICKET_LOSES);
    assert_eq!(used(life, &loser), None);
    let mut t = ticket(id, &key, COIN, expires, true);
    t.receipt[0] ^= 1;
    redeem(life, &t, codes::BAD_VOUCHER_SIG);
    check(life, PAYER, id, 4 * COIN, COIN);
    t.receipt[0] ^= 1;
    redeem(life, &t, 0);
    let digest = t.digest(&actions::NET);
    // The minimum is the provider's term. Changing it cannot collect a
    // second payment on the same signed obligation.
    t.minimum = COIN / 2;
    assert_eq!(t.digest(&actions::NET), digest);
    redeem(life, &t, codes::TICKET_USED);
    let k = keys::redeemed_ticket(&life.cur(), &digest);
    assert_eq!(used(life, &t), Some([&k[..2], &[0, 1], &expires.to_be_bytes(), &COIN.to_be_bytes()].concat()));
    check(life, PAYER, id, 3 * COIN, COIN);
    let (changed, removed) = replace(life, serving, id);
    let end = || S(vec![b(id)]);
    request(life, ALTERNATE, 0x1019, end(), codes::NOT_AUTHORIZED_FOR_OBJECT, (0, 0));
    let unlocked = life.next();
    request(life, PAYER, 0x1019, end(), 0, (0, 0));
    request(life, PAYER, 0x1019, end(), 0x3056, (0, 0));
    let other = SessionKey::from_seed(b"reserve payment");
    let short = fund(life, ALTERNATE, &other, COIN, 2 * COIN, 0);
    let by_reserve = ticket(short, &other, 2 * COIN, expires, true);
    redeem(life, &by_reserve, 0);
    check(life, ALTERNATE, short, 0, COIN);
    refill(life, PAYER, id, 0x3056);
    Deposits { ticket: t, removed, changed, unlocked, short, customer: cash(life, ALTERNATE) }
}

impl Deposits {
    pub(super) fn removed_key(&self, life: &mut Story<'_>) {
        until(life, self.changed + SLOTS);
        assert!(life.time() < self.removed.expires);
        redeem(life, &self.removed, codes::KEY_REMOVED);
        assert_eq!(used(life, &self.removed), None);
        check(life, PAYER, self.ticket.id, 3 * COIN, COIN);
    }

    pub(super) fn settled(&self, life: &Story<'_>) {
        check(life, ALTERNATE, self.short, 0, 0);
        assert_eq!(cash(life, ALTERNATE), self.customer + COIN);
        check(life, PAYER, self.ticket.id, 3 * COIN, COIN);
    }

    pub(super) fn withdraw(&self, life: &mut Story<'_>) {
        let id = self.ticket.id;
        until(life, self.unlocked + 3 * SLOTS);
        assert_eq!(used(life, &self.ticket), None);
        redeem(life, &self.ticket, codes::TICKET_EXPIRED);
        let take = || S(vec![b(id)]);
        until(life, self.unlocked + 7 * SLOTS - 1);
        request(life, PAYER, 0x101a, take(), 0x3056, (0, 0));
        check(life, PAYER, id, 3 * COIN, COIN);
        request(life, PAYER, 0x101a, take(), 0, (0, 4 * COIN));
        request(life, PAYER, 0x101a, take(), codes::NOT_FOUND, (0, 0));
        check(life, PAYER, id, 0, 0);
    }
}
