//! Two payers sign vouchers for the same provider. One finishes with a
//! joint close and the other waits for the claim window to end.
use super::*;
use chain_tx::ai_channels as channel;

const SECOND: u8 = 2;

pub(super) struct Channels {
    first: B32,
    old: SessionKey,
    replacement: SessionKey,
    second: B32,
    unilateral: SessionKey,
    change: u64,
    close: u64,
}

fn open(key: &SessionKey, expires_at: u64) -> Op {
    Op::ChannelOpen(channel::ChannelOpen {
        provider: addr(PROVIDER),
        amount: 2 * COIN,
        expires_at,
        key_type: 2,
        key: key.public_key(),
    })
}

fn check(life: &Story<'_>, who: u8, id: B32, amount: u128) {
    tracked(life, who, amount);
    assert_eq!(balance(life, HolderKind::Channel, &id), amount);
    assert_eq!(records::exists(&life.chain.state, &keys::channel(&id)).unwrap(), amount != 0);
}

fn read(life: &Story<'_>, id: B32) -> typed::Channel {
    typed::get(&life.chain.state, &keys::channel(&id)).unwrap()
}

fn voucher(id: B32, key: &SessionKey, cumulative: u128, issued_at: u64) -> Op {
    let mut claim = channel::ChannelClaim {
        channel_id: id,
        cumulative,
        increase: COIN,
        seq: (cumulative / COIN) as u64,
        last_receipt: [37; 32],
        issued_at,
        signature: vec![],
    };
    let digest = channel::voucher_digest(&actions::NET, &addr(PROVIDER), &claim).unwrap();
    claim.signature = key.sign(&digest).to_vec();
    Op::ChannelClaim(claim)
}

pub(super) fn start(life: &mut Story<'_>, serving: &SessionKey) -> Channels {
    let old = SessionKey::from_seed(b"channel key");
    let expires = life.time() + 10 * DAY;
    send(life, BUYER, &open(serving, expires), codes::PAY_KEY_OF_PROVIDER, (0, 0));
    let at = life.time();
    let first = channel::channel_id(&send(life, BUYER, &open(&old, expires), 0, (2 * COIN, 0)));
    let ch = read(life, first);
    assert_eq!((ch.payer, ch.provider, ch.deposited, ch.paid), (addr(BUYER), addr(PROVIDER), 2 * COIN, 0));
    assert_eq!((ch.key, ch.opened_at, ch.expires_at), (old.public_key(), at, expires));
    let topup = |end: u64| S(vec![b(first), N(2 * COIN), N(end.into()), N((end / 1000).into())]);
    request(life, BUYER, 0x1011, topup(expires - DAY), codes::BAD_EXPIRY, (0, 0));
    check(life, BUYER, first, 2 * COIN);
    request(life, BUYER, 0x1011, topup(expires + DAY), 0, (2 * COIN, 0));
    let ch = read(life, first);
    assert_eq!((ch.deposited, ch.expires_at), (4 * COIN, expires + DAY));
    check(life, BUYER, first, 4 * COIN);
    let replacement = SessionKey::from_seed(b"payer replacement");
    let update = || {
        S(vec![N(1), b(first), L(vec![S(vec![N(2), b(replacement.public_key()), N(0), N(0), N(0)])]), L(vec![N(0)])])
    };
    send(life, PROVIDER, &voucher(first, &replacement, COIN, at), codes::BAD_VOUCHER_SIG, (0, 0));
    request(life, PROVIDER, 0x1016, update(), codes::NOT_AUTHORIZED_FOR_OBJECT, (0, 0));
    let change = life.next();
    request(life, BUYER, 0x1016, update(), 0, (0, 0));
    request(life, BUYER, 0x1016, update(), 0x3017, (0, 0));
    let unilateral = SessionKey::from_seed(b"another payer");
    let second = channel::channel_id(&send(life, SECOND, &open(&unilateral, expires), 0, (2 * COIN, 0)));
    let end = || S(vec![b(second)]);
    request(life, 5, 0x1014, end(), codes::NOT_AUTHORIZED_FOR_OBJECT, (0, 0));
    let close = life.next();
    let expected = live_now(life) + DAY;
    request(life, SECOND, 0x1014, end(), 0, (0, 0));
    request(life, PROVIDER, 0x1014, end(), codes::CHANNEL_STATE, (0, 0));
    assert_eq!(read(life, second).settle_at, expected);
    check(life, SECOND, second, 2 * COIN);
    assert_eq!(bond(life).exposure, 6 * COIN);
    Channels { first, old, replacement, second, unilateral, change, close }
}

impl Channels {
    pub(super) fn claims(&self, life: &mut Story<'_>) {
        until(life, self.change + SLOTS - 2);
        let first = voucher(self.first, &self.old, COIN, life.time());
        send(life, PROVIDER, &first, 0, (0, COIN));
        send(life, PROVIDER, &first, codes::NO_CHANGE, (0, 0));
        assert_eq!(read(life, self.first).paid, COIN);
        check(life, BUYER, self.first, 3 * COIN);
        assert_eq!(life.next(), self.change + SLOTS);
        let old = voucher(self.first, &self.old, 2 * COIN, life.time());
        send(life, PROVIDER, &old, codes::BAD_VOUCHER_SIG, (0, 0));
        let next = voucher(self.first, &self.replacement, 2 * COIN, life.time());
        send(life, PROVIDER, &next, 0, (0, COIN));
        send(life, BUYER, &next, codes::NOT_AUTHORIZED_FOR_OBJECT, (0, 0));
        assert_eq!(read(life, self.first).paid, 2 * COIN);
        check(life, BUYER, self.first, 2 * COIN);
        assert_eq!(life.next() + 1, self.close + SLOTS);
        let early = voucher(self.second, &self.unilateral, COIN, life.time());
        send(life, PROVIDER, &early, 0, (0, COIN));
        assert_eq!(live_now(life), read(life, self.second).settle_at);
        let late = voucher(self.second, &self.unilateral, 2 * COIN, life.time());
        send(life, PROVIDER, &late, codes::CHANNEL_STATE, (0, 0));
        check(life, SECOND, self.second, COIN);
        assert_eq!(bond(life).exposure, 3 * COIN);
        self.finish(life);
    }

    fn finish(&self, life: &mut Story<'_>) {
        let mut close = channel::ChannelCloseCoop {
            channel_id: self.first,
            final_paid: 3 * COIN,
            payer_sig: vec![],
            provider_sig: vec![],
            valid_until: life.time() + DAY,
        };
        let digest = channel::close_digest(&actions::NET, &addr(PROVIDER), &close).unwrap();
        close.payer_sig = self.replacement.sign(&digest).to_vec();
        close.provider_sig = wallet(5).sign(&digest).to_vec();
        send(life, BUYER, &Op::ChannelCloseCoop(close.clone()), codes::BAD_VOUCHER_SIG, (0, 0));
        check(life, BUYER, self.first, 2 * COIN);
        close.provider_sig = wallet(PROVIDER).sign(&digest).to_vec();
        let op = Op::ChannelCloseCoop(close);
        let before = cash(life, PROVIDER);
        send(life, BUYER, &op, 0, (0, COIN));
        assert_eq!(cash(life, PROVIDER), before + COIN);
        send(life, PROVIDER, &op, codes::NOT_FOUND, (0, 0));
        check(life, BUYER, self.first, 0);
        assert_eq!(bond(life).exposure, COIN);
    }

    pub(super) fn verify_refund(&self, life: &mut Story<'_>) {
        let before = cash(life, SECOND);
        until(life, self.close + 2 * SLOTS + 1);
        check(life, SECOND, self.second, 0);
        assert_eq!(cash(life, SECOND), before + COIN);
        assert_eq!(bond(life).exposure, 0);
    }
}
