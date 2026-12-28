use super::*;
use chain_tx::{ai_channels as channel, ai_payments::Ticket, champion_anchor};

#[path = "payments/limits.rs"]
mod limits;

const BUYER: u8 = 4;

fn index(x: &mut Run) {
    use chain_exec::handlers::ai_payments::legacy;
    assert!(legacy::converting(&x.s, &x.p.rules).unwrap());
    let report = x.system(x.now, |s, env| legacy::run(s, env, legacy::LIMIT).unwrap());
    assert!(report.finished && report.steps > 0);
    assert_eq!(report.indexed, 0);
    assert!(!legacy::converting(&x.s, &x.p.rules).unwrap());
}

fn reclaim(x: &mut Run, now: u64) {
    x.system(now, |s, env| chain_exec::halt_clock::reclaim(s, env, 50_000_000).unwrap());
}

fn tracked(x: &Run, amount: u128) {
    let k = keys::wallet_commitment(&x.cur(), &addr(BUYER));
    let expected = (amount != 0).then(|| [&k[..2], &[0, 1], &amount.to_be_bytes()].concat());
    assert_eq!(x.s.get(&k).unwrap(), expected);
}

fn funds(x: &Run, kind: HolderKind, id: B32) -> u128 {
    money::balance(&x.s, kind, &id, &x.cur()).unwrap()
}

fn open(x: &mut Run, key: &SessionKey) -> B32 {
    let provider_key = provider::market(x);
    let open = |key: &SessionKey| {
        Op::ChannelOpen(channel::ChannelOpen {
            provider: addr(SELLER),
            amount: 2 * COIN,
            expires_at: T + 10 * DAY,
            key_type: 2,
            key: key.public_key(),
        })
    };
    address(x, BUYER, &open(key), codes::STATUS);
    index(x);
    address(x, BUYER, &open(&provider_key), codes::PAY_KEY_OF_PROVIDER);
    assert_eq!(x.cash(BUYER), BAL);
    let id = channel::channel_id(&address(x, BUYER, &open(key), 0));
    let rec = read(x, id);
    assert_eq!((rec.payer, rec.provider, rec.deposited, rec.paid), (addr(BUYER), addr(SELLER), 2 * COIN, 0));
    assert_eq!((rec.key, rec.opened_at, rec.expires_at), (key.public_key(), T, T + 10 * DAY));
    assert_eq!(x.cash(BUYER), BAL - 2 * COIN);
    check_channel(x, id, 2 * COIN);
    id
}
fn read(x: &Run, id: B32) -> typed::Channel {
    typed::get(&x.s, &keys::channel(&id)).unwrap()
}
fn check_channel(x: &Run, id: B32, amount: u128) {
    tracked(x, amount);
    assert_eq!(funds(x, HolderKind::Channel, id), amount);
    assert_eq!(provider::bond(x).exposure, amount);
    assert_eq!(records::exists(&x.s, &keys::channel(&id)).unwrap(), amount != 0);
}
fn voucher(id: B32, key: &SessionKey, amount: u128) -> Op {
    voucher_on(actions::NET, id, key, amount)
}
fn voucher_on(network: B32, id: B32, key: &SessionKey, amount: u128) -> Op {
    let mut claim = channel::ChannelClaim {
        channel_id: id,
        cumulative: amount,
        increase: COIN,
        seq: (amount / COIN) as u64,
        last_receipt: [37; 32],
        issued_at: T,
        signature: vec![],
    };
    let digest = channel::voucher_digest(&network, &addr(SELLER), &claim).unwrap();
    claim.signature = key.sign(&digest).to_vec();
    Op::ChannelClaim(claim)
}

#[test]
fn a_registered_channel_pays_a_voucher_only_on_its_own_chain() {
    let mut x = Run::with_rules(5, opening::mandate_rules(20));
    let network = x.p.rules.network_id;
    assert_eq!(network, ids::NETWORK_ID_CHAIN_1);
    assert_eq!(x.cur(), ids::asset_fake6529());
    let key = SessionKey::from_seed(b"channel vouchers");
    let id = open(&mut x, &key);
    address(&mut x, SELLER, &voucher(id, &key, COIN), codes::BAD_VOUCHER_SIG);
    assert_eq!(x.cash(SELLER), BAL);
    check_channel(&x, id, 2 * COIN);
    let claim = voucher_on(network, id, &key, COIN);
    address(&mut x, SELLER, &claim, 0);
    address(&mut x, SELLER, &claim, codes::NO_CHANGE);
    assert_eq!(x.cash(SELLER), BAL + COIN);
    check_channel(&x, id, COIN);
    payment(&mut x, BUYER, 0x1014, vec![b(id)], 0);
    reclaim(&mut x, T + 2 * DAY);
    check_channel(&x, id, 0);
    assert_eq!((x.cash(BUYER), x.cash(SELLER)), (BAL - COIN, BAL + COIN));
}

#[test]
fn rotating_a_payment_key_keeps_pending_claims_for_one_day() {
    let mut x = Run::new();
    let old = SessionKey::from_seed(b"first payment key");
    let id = open(&mut x, &old);
    let topup = |expiry: u64| vec![b(id), N(2 * COIN), N(expiry.into()), N((expiry / 1000).into())];
    payment(&mut x, BUYER, 0x1011, topup(T + 9 * DAY), codes::BAD_EXPIRY);
    check_channel(&x, id, 2 * COIN);
    payment(&mut x, BUYER, 0x1011, topup(T + 11 * DAY), 0);
    assert_eq!((read(&x, id).deposited, read(&x, id).expires_at), (4 * COIN, T + 11 * DAY));
    check_channel(&x, id, 4 * COIN);
    let next = SessionKey::from_seed(b"next payment key");
    let change = || vec![N(1), b(id), L(vec![S(vec![N(2), b(next.public_key()), N(0), N(0), N(0)])]), L(vec![N(0)])];
    let claim = voucher(id, &next, COIN);
    address(&mut x, SELLER, &claim, codes::BAD_VOUCHER_SIG);
    payment(&mut x, SELLER, 0x1016, change(), codes::NOT_AUTHORIZED_FOR_OBJECT);
    payment(&mut x, BUYER, 0x1016, change(), 0);
    payment(&mut x, BUYER, 0x1016, change(), 0x3017);
    x.now = T + DAY - 1;
    let first = voucher(id, &old, COIN);
    address(&mut x, SELLER, &first, 0);
    address(&mut x, SELLER, &first, codes::NO_CHANGE);
    assert_eq!(read(&x, id).paid, COIN);
    check_channel(&x, id, 3 * COIN);
    x.now += 1;
    address(&mut x, SELLER, &voucher(id, &old, 2 * COIN), codes::BAD_VOUCHER_SIG);
    address(&mut x, SELLER, &voucher(id, &next, 2 * COIN), 0);
    assert_eq!(read(&x, id).paid, 2 * COIN);
    check_channel(&x, id, 2 * COIN);
    let mut close = channel::ChannelCloseCoop {
        channel_id: id,
        final_paid: 3 * COIN,
        payer_sig: vec![],
        provider_sig: vec![],
        valid_until: T + 2 * DAY,
    };
    let digest = channel::close_digest(&actions::NET, &addr(SELLER), &close).unwrap();
    close.payer_sig = next.sign(&digest).to_vec();
    close.provider_sig = wallet(5).sign(&digest).to_vec();
    address(&mut x, BUYER, &Op::ChannelCloseCoop(close.clone()), codes::BAD_VOUCHER_SIG);
    check_channel(&x, id, 2 * COIN);
    close.provider_sig = wallet(SELLER).sign(&digest).to_vec();
    let op = Op::ChannelCloseCoop(close);
    address(&mut x, BUYER, &op, 0);
    address(&mut x, SELLER, &op, codes::NOT_FOUND);
    check_channel(&x, id, 0);
    assert_eq!((x.cash(BUYER), x.cash(SELLER)), (BAL - 3 * COIN, BAL + 3 * COIN));
    reclaim(&mut x, T + 14 * DAY);
    check_channel(&x, id, 0);
    assert_eq!((x.cash(BUYER), x.cash(SELLER)), (BAL - 3 * COIN, BAL + 3 * COIN));
}

#[test]
fn starting_close_keeps_the_unpaid_balance_through_the_claim_window() {
    let mut x = Run::new();
    let key = SessionKey::from_seed(b"unilateral close");
    let id = open(&mut x, &key);
    payment(&mut x, 5, 0x1014, vec![b(id)], codes::NOT_AUTHORIZED_FOR_OBJECT);
    payment(&mut x, BUYER, 0x1014, vec![b(id)], 0);
    payment(&mut x, SELLER, 0x1014, vec![b(id)], codes::CHANNEL_STATE);
    assert_eq!(read(&x, id).settle_at, T + DAY);
    x.now = T + DAY - 1;
    address(&mut x, SELLER, &voucher(id, &key, COIN), 0);
    check_channel(&x, id, COIN);
    x.now += 1;
    address(&mut x, SELLER, &voucher(id, &key, 2 * COIN), codes::CHANNEL_STATE);
    check_channel(&x, id, COIN);
    reclaim(&mut x, T + 2 * DAY);
    check_channel(&x, id, 0);
    reclaim(&mut x, T + 12 * DAY);
    assert_eq!((x.cash(BUYER), x.cash(SELLER)), (BAL - COIN, BAL + COIN));
}

pub(super) fn ticket(id: B32, key: &SessionKey, network: B32, first: u64) -> Ticket {
    ticket_for(id, key, network, first, SELLER, COIN)
}
fn ticket_for(id: B32, key: &SessionKey, network: B32, first: u64, provider: u8, face: u128) -> Ticket {
    let mut t = Ticket {
        id,
        provider: addr(provider),
        face,
        minimum: face,
        prob: 1 << 62,
        nonce: 0,
        expires: T + 2 * DAY,
        receipt: [51; 32],
        rand: [52; 32],
        index: 0,
        sig: vec![],
    };
    for n in first..first + 128 {
        t.nonce = n;
        t.sig = key.sign(&t.digest(&network)).to_vec();
        if t.wins() {
            return t;
        }
    }
    panic!("the synthetic key has no winning ticket")
}
pub(super) fn redeem(t: &Ticket) -> Vec<Value> {
    vec![L(vec![ticket_item(t)])]
}
fn ticket_item(t: &Ticket) -> Value {
    S(vec![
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
    ])
}

pub(super) fn deposit_key(key: &SessionKey) -> Value {
    capped_key(key, 12 * COIN)
}
fn capped_key(key: &SessionKey, cap: u128) -> Value {
    let until = T + 40 * DAY;
    S(vec![N(2), b(key.public_key()), N(until.into()), N(cap), N((until / 1000).into())])
}

pub(super) fn fund_with(asset: B32, key: &SessionKey) -> Vec<Value> {
    vec![z(), b(asset), N(4 * COIN), N(COIN), L(vec![deposit_key(key)]), L(vec![b(addr(SELLER))])]
}

#[test]
fn fresh_deposits_use_the_retained_family_when_funding_is_still_open() {
    let (clock, slot, p) = crate::fund::switch_change();
    assert!(p.rules.accepts_op(0x1018, 1));
    assert!(!actions::active(&p.rules));
    let mut x = Run::with_rules(5, p.rules.clone());
    x.p = p;
    x.now = clock.slot_start_ms(slot).unwrap();
    let asset = x.cur();
    assert_eq!(asset, ids::asset_6529());
    let pay = SessionKey::from_seed(b"new currency deposit");
    let tx = payment(&mut x, BUYER, 0x1018, fund_with(asset, &pay), 0);
    let id = ids::object_id(&tx, 0, 0x1219);
    assert_eq!(funds(&x, HolderKind::PayerDeposit, id), 4 * COIN);
    assert_eq!(funds(&x, HolderKind::TicketReserve, id), COIN);
    assert!(x.s.get(&keys::deposit_escrow(&asset, &id)).unwrap().is_some());
    assert!(x.s.get(&keys::deposit_escrow(&asset, &ids::object_id(&tx, 0, 0x120b))).unwrap().is_none());
    assert!(x.s.get(&[&[0x12, 0x18, 0x12, 0x19][..], &id].concat()).unwrap().is_none());
}

#[test]
fn fresh_deposits_use_the_escrow_family_and_keep_their_id_on_reuse() {
    let mut x = Run::with_rules(5, opening::mandate_rules(20));
    let network = x.p.rules.network_id;
    assert_eq!(network, ids::NETWORK_ID_CHAIN_1);
    provider::market(&mut x);
    index(&mut x);
    let asset = x.cur();
    let pay = SessionKey::from_seed(b"payer deposit");
    let tx = payment(&mut x, BUYER, 0x1018, fund_with(asset, &pay), 0);
    let id = ids::object_id(&tx, 0, 0x1219);
    let prior = ids::object_id(&tx, 0, 0x120b);
    let key = keys::deposit_escrow(&asset, &id);
    assert_eq!(key, [&[0x12, 0x19][..], &asset, &id].concat());
    let value = x.s.get(&key).unwrap().unwrap();
    assert_eq!(&value[..4], &[0x12, 0x19, 0, 1]);
    assert_eq!(value.len(), 8 + u32::from_be_bytes(value[4..8].try_into().unwrap()) as usize);
    assert!(x.s.get(&keys::deposit_escrow(&asset, &prior)).unwrap().is_none());
    assert!(x.s.get(&[&[0x12, 0x18, 0x12, 0x19][..], &id].concat()).unwrap().is_some());
    let more = |which| vec![b(which), b(asset), N(COIN), N(0), L(vec![]), L(vec![])];
    payment(&mut x, BUYER, 0x1018, more(prior), codes::NOT_FOUND);
    let second = payment(&mut x, BUYER, 0x1018, more(id), 0);
    assert!(x.s.get(&keys::deposit_escrow(&asset, &ids::object_id(&second, 0, 0x1219))).unwrap().is_none());
    assert_eq!(funds(&x, HolderKind::PayerDeposit, id), 5 * COIN);
    assert_eq!(funds(&x, HolderKind::TicketReserve, id), COIN);
    let claim = ticket(id, &pay, network, 1);
    payment(&mut x, SELLER, 0x101b, redeem(&claim), 0);
    assert_eq!(funds(&x, HolderKind::PayerDeposit, id), 4 * COIN);
    payment(&mut x, BUYER, 0x1019, vec![b(id)], 0);
    x.now = T + 7 * DAY;
    payment(&mut x, BUYER, 0x101a, vec![b(id)], 0);
    assert!(x.s.get(&key).unwrap().is_none());
    tracked(&x, 0);
    assert_eq!((x.cash(BUYER), x.cash(SELLER)), (BAL - COIN, BAL + COIN));
}

#[test]
fn the_provider_redeems_once_and_the_payer_recovers_the_unused_reserve() {
    let mut x = Run::new();
    let serving = provider::market(&mut x);
    let pay = SessionKey::from_seed(b"payer deposit");
    let asset = x.cur();
    let fund = |key: &SessionKey| fund_with(asset, key);
    payment(&mut x, BUYER, 0x1018, fund(&pay), codes::STATUS);
    index(&mut x);
    payment(&mut x, BUYER, 0x1018, fund(&serving), codes::PAY_KEY_OF_PROVIDER);
    tracked(&x, 0);
    let id = ids::object_id(&payment(&mut x, BUYER, 0x1018, fund(&pay), 0), 0, 0x120b);
    let check = |x: &Run, left, reserve| {
        assert_eq!(funds(x, HolderKind::PayerDeposit, id), left);
        assert_eq!(funds(x, HolderKind::TicketReserve, id), reserve);
        tracked(x, left + reserve);
    };
    check(&x, 4 * COIN, COIN);
    let mut ticket = ticket(id, &pay, actions::NET, 1);
    offchain::check_ticket(&ticket, &pay);
    ticket.rand[0] ^= 1;
    payment(&mut x, SELLER, 0x101b, redeem(&ticket), codes::BAD_VOUCHER_SIG);
    ticket.rand[0] ^= 1;
    ticket.receipt[0] ^= 1;
    payment(&mut x, SELLER, 0x101b, redeem(&ticket), codes::BAD_VOUCHER_SIG);
    check(&x, 4 * COIN, COIN);
    ticket.receipt[0] ^= 1;
    payment(&mut x, SELLER, 0x101b, redeem(&ticket), 0);
    let digest = ticket.digest(&actions::NET);
    // The provider's minimum changes neither the customer's obligation
    // nor the replay key.
    ticket.minimum = COIN / 2;
    assert_eq!(ticket.digest(&actions::NET), digest);
    payment(&mut x, SELLER, 0x101b, redeem(&ticket), codes::TICKET_USED);
    let use_key = keys::redeemed_ticket(&asset, &digest);
    let used = [&use_key[..2], &[0, 1], &ticket.expires.to_be_bytes(), &COIN.to_be_bytes()].concat();
    assert_eq!(x.s.get(&use_key).unwrap(), Some(used));
    check(&x, 3 * COIN, COIN);
    assert_eq!((x.cash(BUYER), x.cash(SELLER)), (BAL - 5 * COIN, BAL + COIN));
    payment(&mut x, 5, 0x1019, vec![b(id)], codes::NOT_AUTHORIZED_FOR_OBJECT);
    payment(&mut x, BUYER, 0x1019, vec![b(id)], 0);
    payment(&mut x, BUYER, 0x1019, vec![b(id)], 0x3056);
    reclaim(&mut x, ticket.expires + DAY);
    assert!(x.s.get(&use_key).unwrap().is_none());
    payment(&mut x, SELLER, 0x101b, redeem(&ticket), codes::TICKET_EXPIRED);
    x.now = T + 7 * DAY - 1;
    payment(&mut x, BUYER, 0x101a, vec![b(id)], 0x3056);
    check(&x, 3 * COIN, COIN);
    x.now += 1;
    payment(&mut x, BUYER, 0x101a, vec![b(id)], 0);
    payment(&mut x, BUYER, 0x101a, vec![b(id)], codes::NOT_FOUND);
    check(&x, 0, 0);
    assert_eq!((x.cash(BUYER), x.cash(SELLER)), (BAL - COIN, BAL + COIN));
}

#[test]
fn only_the_first_post_for_a_completed_minute_survives_until_cleanup() {
    let mut x = Run::new();
    let minute = (T / 60_000 - 1) as u32;
    let key = keys::champion_anchor(minute, &addr(SELLER));
    let post = |n| vec![N(3), N(minute.into()), N(2), N(65535), b([n; 32]), N(1), N(0), N(0), Value::Bytes(vec![])];
    x.now = T - 1;
    payment(&mut x, SELLER, champion_anchor::CODE, post(31), 0x3031);
    x.now = T;
    payment(&mut x, SELLER, champion_anchor::CODE, post(31), 0);
    payment(&mut x, SELLER, champion_anchor::CODE, post(32), 0x3035);
    assert_eq!(
        records::read(&x.s, &key).unwrap(),
        [N(2), b([31; 32]), N(1), N(0), N(0), Value::Bytes(vec![]), N(T.into())]
    );
    reclaim(&mut x, T + 7 * DAY - 1);
    assert!(x.s.get(&key).unwrap().is_some());
    reclaim(&mut x, T + 8 * DAY);
    assert!(x.s.get(&key).unwrap().is_none());
    payment(&mut x, SELLER, champion_anchor::CODE, post(31), 0x3032);
}
