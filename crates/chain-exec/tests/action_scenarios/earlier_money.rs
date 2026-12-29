use super::*;
#[path = "earlier_money/pool.rs"]
mod pool;
#[path = "earlier_money/storage.rs"]
mod storage;
use chain_tx::{
    codes::{self, Reject, NOT_AUTHORIZED_FOR_OBJECT as WRONG_USER},
    ops::{self, Op},
};

const ONE: u128 = 1_000_000_000_000_000_000;

fn submit(x: &mut Run, i: u8, principal: B32, action: Op, expected: u16) -> B32 {
    x.request(i, principal, (action.code(), action.version()), action.to_value(), expected)
}

// The transaction leaves some obligations for a later system step.
// Replay that step with only its touched keys before checking the balances.
fn system_step<T: Eq + std::fmt::Debug>(
    s: &mut State,
    apply: impl Fn(&mut dyn chain_state::state::StateWrite) -> T,
) -> T {
    let rec = Recorder::new(s);
    let mut fork = chain_state::Overlay::new(&rec);
    let result = apply(&mut fork);
    let diff = fork.into_diff();
    let mut touched = rec.keys();
    touched.extend(diff.keys().cloned());
    let (app, registration) = s.roots();
    let mut compact = State::decode_witness(&s.witness(&touched).encode_witness(), &app, &registration).unwrap();
    assert_eq!(apply(&mut compact), result);
    s.apply(&diff).unwrap();
    assert_eq!(s.roots(), compact.roots());
    result
}

#[test]
fn the_address_claims_a_held_transfer_before_it_can_receive_a_batch_directly() {
    use chain_tx::batch::{BatchOutput, BatchTransfer};
    let mut x = Run::new();
    let asset_id = x.cur();
    let transfer = |i| {
        Op::BalanceTransfer(ops::BalanceTransfer {
            asset_id,
            amount: 50 * ONE,
            recipient_kind: ops::RECIPIENT_ADDRESS,
            recipient: addr(i),
            memo: ZERO32,
        })
    };
    submit(&mut x, 1, ZERO32, transfer(1), codes::SELF_TRANSFER);
    assert_eq!(x.cash(1), BAL);
    submit(&mut x, 1, ZERO32, transfer(11), 0);
    let id = ids::pending_id(&addr(1), 0);
    let pending = |r: &Run| money::balance(&r.s, HolderKind::Pending, &id, &asset_id).unwrap();
    assert_eq!((x.cash(1), x.cash(11), pending(&x)), (BAL - 50 * ONE, 0, 50 * ONE));
    let claim = Op::PendingClaim(ops::PendingClaim { pending_ids: vec![id] });
    let wrong = Reject::field(codes::NOT_PENDING_RECIPIENT, 1, 1);
    x.uncharged(12, ZERO32, (claim.code(), 1), claim.to_value(), wrong);
    assert_eq!(pending(&x), 50 * ONE);
    submit(&mut x, 11, ZERO32, claim.clone(), 0);
    assert_eq!((pending(&x), x.cash(11)), (0, 50 * ONE));
    assert!(money::proven(&x.s, &wallet(11).address()).unwrap());
    x.uncharged(11, ZERO32, (claim.code(), 1), claim.to_value(), wrong);
    let batch = |amount| {
        let mut outputs = vec![
            BatchOutput { to: wallet(11).address(), amount: 3 * ONE },
            BatchOutput { to: wallet(3).address(), amount },
        ];
        outputs.sort_by_key(|o| o.to);
        Op::BatchTransfer(BatchTransfer { asset_id, outputs })
    };
    submit(&mut x, 2, ZERO32, batch(BAL), codes::INSUFFICIENT_BALANCE);
    assert_eq!((x.cash(2), x.cash(3), x.cash(11)), (BAL, BAL, 50 * ONE));
    submit(&mut x, 2, ZERO32, batch(4 * ONE), 0);
    assert_eq!((x.cash(2), x.cash(3), x.cash(11)), (BAL - 7 * ONE, BAL + 4 * ONE, 53 * ONE));
    assert_eq!(x.s.get(&keys::pending(&ids::pending_id(&addr(2), 0))).unwrap(), None);
}

#[test]
fn the_same_signed_claim_succeeds_once_all_sixteen_transfers_are_held() {
    use chain_exec::typed::PendingCount;
    let mut x = Run::with_wallets(16);
    let asset_id = x.cur();
    let claimant = 17;
    let floor = x.p.min_pending_amount;
    let transfer = |recipient, amount| {
        Op::BalanceTransfer(ops::BalanceTransfer {
            asset_id,
            amount,
            recipient_kind: ops::RECIPIENT_ADDRESS,
            recipient: addr(recipient),
            memo: ZERO32,
        })
    };
    // A smaller transfer lands directly and consumes no pending sequence.
    submit(&mut x, 1, ZERO32, transfer(18, floor - 1), 0);
    assert_eq!(x.cash(18), floor - 1);
    let mut rows: Vec<_> = (1..=16).map(|i| (ids::pending_id(&addr(i), 0), i)).collect();
    rows.sort();
    let claim = Op::PendingClaim(ops::PendingClaim { pending_ids: rows.iter().map(|r| r.0).collect() });
    let pair = (claim.code(), claim.version());
    let open = |x: &Run| {
        let k = keys::pending_count(PendingCount::RECIPIENT, &addr(claimant));
        typed::get::<PendingCount, _>(&x.s, &k).unwrap().open
    };
    let pending = |x: &Run, id| money::balance(&x.s, HolderKind::Pending, &id, &asset_id).unwrap();
    let [early @ .., (last, sender)] = &rows[..] else { unreachable!() };
    for &(id, from) in early {
        submit(&mut x, from, ZERO32, transfer(claimant, floor), 0);
        assert_eq!(pending(&x, id), floor);
    }
    assert_eq!((open(&x), pending(&x, *last), x.cash(claimant)), (15, 0, 0));

    let signed = x.signed_request(claimant, ZERO32, pair, claim.to_value());
    let id = signed.tx_id().unwrap();
    let before = (x.height, x.s.roots());
    let nonce = |x: &Run| nonce::expected(&x.s, &ZERO32, &addr(claimant), 0).unwrap();
    let first = signed.header.nonce;
    let stale = Reject::header(codes::NONCE, 7);
    let missing = Reject::field(codes::NOT_PENDING_RECIPIENT, 1, 16);
    assert_eq!(x.submit_signed(claimant, signed.clone(), Expected::Uncharged(missing), None, stale), id);
    assert_eq!((x.height, x.s.roots()), before);
    assert_eq!((open(&x), x.paid[claimant as usize], nonce(&x)), (15, 0, first));
    println!("PENDING_MISSING|{}|{:04X}|{}", chain_tx::hash::hex(&id), missing.code, missing.detail);

    submit(&mut x, *sender, ZERO32, transfer(claimant, floor + 1), 0);
    assert_eq!((open(&x), pending(&x, *last)), (16, floor + 1));
    assert_eq!(x.submit_signed(claimant, signed, Some(0), None, stale), id);
    let fee = x.paid[claimant as usize];
    let cash = money::balance(&x.s, HolderKind::Address, &addr(claimant), &asset_id).unwrap();
    assert!(fee > 0);
    assert_eq!((open(&x), cash + fee, nonce(&x)), (0, 16 * floor + 1, first + 1));
    for (id, _) in rows {
        assert_eq!(pending(&x, id), 0);
        assert!(x.s.get(&keys::pending(&id)).unwrap().is_none());
    }
    x.uncharged(claimant, ZERO32, pair, claim.to_value(), Reject::field(codes::NOT_PENDING_RECIPIENT, 1, 1));
    println!("PENDING_BOUNDARY|{}|{floor}|{cash}|{fee}", chain_tx::hash::hex(&id));

    // A funded address with no earned award cannot substitute its cash.
    let before = (x.height, x.paid[claimant as usize], x.s.roots());
    assert_eq!(chain_exec::delivery::get(&x.s, &addr(claimant), &asset_id).unwrap().claimable, 0);
    for (amount, refusal) in
        [(1, Reject::field(codes::INSUFFICIENT_BALANCE, 1, 0)), (0, Reject::new(codes::FEE_UNCOVERED))]
    {
        let award = Op::AwardClaim(ops::AwardClaim { amount, max_credits: 0 });
        x.uncharged(claimant, ZERO32, (award.code(), award.version()), award.to_value(), refusal);
        assert_eq!((x.height, x.paid[claimant as usize], x.s.roots()), before);
    }
}

#[test]
fn award_claim_charges_the_award_and_returns_unused_fees_to_the_claimable_balance() {
    use chain_exec::delivery;
    let mut x = Run::new();
    let cur = x.cur();
    let account = addr(11);
    let set = |mode| Op::AwardDeliverySet(ops::AwardDeliverySet { mode });
    let claim = |amount| Op::AwardClaim(ops::AwardClaim { amount, max_credits: 1 });
    let mode = set(ops::MODE_CLAIM);
    x.uncharged(11, ZERO32, (mode.code(), 1), mode.to_value(), Reject::new(codes::FEE_UNCOVERED));
    money::credit_unbound(&mut x.s, &wallet(11).address(), &cur, 30 * ONE, 0).unwrap();
    submit(&mut x, 11, ZERO32, mode, 0);
    let read = |r: &Run| delivery::get(&r.s, &account, &cur).unwrap();
    assert_eq!(read(&x).mode, ops::MODE_CLAIM);
    delivery::refund(&mut x.s, &account, &cur, 90 * ONE).unwrap();
    let over = claim(90 * ONE + 1);
    x.uncharged(11, ZERO32, (over.code(), 1), over.to_value(), Reject::field(codes::INSUFFICIENT_BALANCE, 1, 0));
    let before = x.paid[11];
    submit(&mut x, 11, ZERO32, claim(60 * ONE), 0);
    let fee = x.paid[11] - before;
    assert!(fee > 0);
    assert_eq!(x.cash(11) + read(&x).claimable, 120 * ONE);
    assert!(read(&x).claimable > 30 * ONE);
    assert!(x.cash(11) > 30 * ONE);
    // The switch lists the accrued claim for settlement. A wallet can
    // cover admission but run out of work while adding the list entries.
    let auto = set(ops::MODE_AUTO);
    let held = read(&x).claimable;
    x.request_using(11, ZERO32, (auto.code(), 1), auto.to_value(), Expected::Exhausted(140_000), None);
    assert_eq!((read(&x).mode, read(&x).claimable), (ops::MODE_CLAIM, held));
    submit(&mut x, 11, ZERO32, auto, 0);
    assert_eq!(read(&x).mode, ops::MODE_AUTO);
    assert!(!records::exists(&x.s, &keys::award_delivery(&account)).unwrap());
    assert_eq!(x.cash(11) + read(&x).claimable, 120 * ONE);
}

#[test]
fn an_allowance_increase_preserves_prior_spend_and_revocation_stops_the_next_draw() {
    use chain_tx::r19_assets::{REVOKE, SET, TRANSFER};
    let mut x = Run::new();
    let asset = x.cur();
    let set =
        |amount, until: u64| S(vec![b(asset), b(person(2)), N(amount), L(vec![N(TRANSFER.into())]), N(until.into())]);
    let draw = |amount| S(vec![b(person(1)), b(asset), N(amount)]);
    let revoke = S(vec![b(asset), b(person(2))]);
    x.request(1, person(1), (SET, 1), set(10 * ONE, T + DAY), 0);
    x.request(2, person(2), (TRANSFER, 1), draw(6 * ONE), 0);
    x.request(1, person(1), (SET, 1), set(2 * ONE, T + DAY + 1), 0x290b);
    x.request(1, person(1), (SET, 1), set(2 * ONE, T + DAY), 0);
    x.request(2, person(2), (TRANSFER, 1), draw(6 * ONE + 1), 0x2909);
    assert_eq!((x.principal_cash(1), x.principal_cash(2)), (BAL - 6 * ONE, BAL + 6 * ONE));
    x.request(2, person(2), (TRANSFER, 1), draw(5 * ONE), 0);
    x.request(3, person(3), (REVOKE, 1), revoke.clone(), codes::NOT_FOUND);
    x.request(1, person(1), (REVOKE, 1), revoke.clone(), 0);
    x.request(1, person(1), (REVOKE, 1), revoke, codes::NOT_FOUND);
    x.request(2, person(2), (TRANSFER, 1), draw(ONE), codes::NOT_FOUND);
    assert_eq!((x.principal_cash(1), x.principal_cash(2)), (BAL - 11 * ONE, BAL + 11 * ONE));
    assert_eq!((x.cash(1), x.cash(2)), (BAL, BAL));
}

#[test]
fn only_the_sponsor_can_recover_the_reserved_fees() {
    use chain_tx::{
        sponsor::{self, FeeSponsorRevoke, FeeSponsorSet},
        wave_ops::Member,
    };
    let mut x = Run::new();
    let set = |person| {
        Op::FeeSponsorSet(Box::new(FeeSponsorSet {
            beneficiaries: vec![Member { kind: sponsor::member::PRINCIPAL, value: person }],
            ops: vec![ops::code::BALANCE_TRANSFER],
            per_action_cap: 5 * ONE,
            total_cap: 100 * ONE,
            expires_at: T + DAY,
            ..Default::default()
        }))
    };
    submit(&mut x, 1, ZERO32, set(person(20)), codes::TARGET_INACTIVE);
    assert_eq!(x.cash(1), BAL);
    let allowance_id = ids::allowance_id(&submit(&mut x, 1, ZERO32, set(person(2)), 0));
    let revoke = Op::FeeSponsorRevoke(FeeSponsorRevoke { allowance_id });
    submit(&mut x, 2, ZERO32, revoke.clone(), WRONG_USER);
    let record: typed::SponsorAllowance = typed::get(&x.s, &keys::sponsor_allowance(&allowance_id)).unwrap();
    assert_eq!(record.sponsor, wallet(1).address());
    assert_eq!(held_money::held(&x.s, &allowance_id, &x.cur()).unwrap(), 100 * ONE);
    assert_eq!((x.cash(1), x.cash(2)), (BAL - 100 * ONE, BAL));
    submit(&mut x, 1, ZERO32, revoke.clone(), 0);
    submit(&mut x, 1, ZERO32, revoke, codes::NOT_FOUND);
    assert_eq!((x.cash(1), x.cash(2)), (BAL, BAL));
    assert_eq!(held_money::held(&x.s, &allowance_id, &x.cur()).unwrap(), 0);
    assert!(!records::exists(&x.s, &keys::sponsor_allowance(&allowance_id)).unwrap());
}

#[test]
fn a_funded_escrow_pays_the_named_recipient_or_returns_the_entire_deposit() {
    use chain_tx::escrow::*;
    let mut x = Run::new();
    let asset_id = x.cur();
    let create = |controller| {
        Op::EscrowCreate(Box::new(EscrowCreate {
            template: template::CONTROLLED,
            asset_id,
            target: 5 * ONE,
            initial_amount: 3 * ONE,
            controller_kind: controller::PRINCIPAL,
            controller,
            deadline: T + DAY,
            payouts: vec![EscrowPayout { rank: 0, payee: wallet(4).address(), amount: 5 * ONE }],
            refund_to: wallet(5).address(),
            ..Default::default()
        }))
    };
    submit(&mut x, 1, person(1), create(person(20)), codes::TARGET_INACTIVE);
    assert_eq!(x.cash(1), BAL);
    for cancel in [false, true] {
        let escrow_id = ids::escrow_id(&submit(&mut x, 1, person(1), create(person(2)), 0));
        let release = Op::EscrowRelease(EscrowRelease { escrow_id });
        let undo = Op::EscrowCancel(EscrowCancel { escrow_id });
        submit(&mut x, 2, person(2), release.clone(), codes::ESCROW_NOT_FUNDED);
        assert_eq!(held_money::held(&x.s, &escrow_id, &asset_id).unwrap(), 3 * ONE);
        submit(&mut x, 1, person(1), Op::EscrowFund(EscrowFund { escrow_id, amount: 2 * ONE }), 0);
        submit(&mut x, 1, person(1), release.clone(), WRONG_USER);
        submit(&mut x, 1, person(1), undo.clone(), WRONG_USER);
        assert_eq!(held_money::held(&x.s, &escrow_id, &asset_id).unwrap(), 5 * ONE);
        let (finish, retry, expected) =
            if cancel { (undo, release, status::CANCELLED) } else { (release, undo, status::RELEASED) };
        submit(&mut x, 2, person(2), finish, 0);
        submit(&mut x, 2, person(2), retry, codes::ESCROW_TERMINAL);
        assert_eq!(held_money::held(&x.s, &escrow_id, &asset_id).unwrap(), 0);
        let e: typed::Escrow = typed::get(&x.s, &keys::escrow(&escrow_id)).unwrap();
        assert_eq!((e.funded, e.status), (0, expected));
        assert_eq!(x.cash(4), BAL + 5 * ONE);
        assert_eq!(x.cash(5), BAL + if cancel { 5 * ONE } else { 0 });
    }
    assert_eq!(x.cash(1), BAL - 10 * ONE);
}

#[test]
fn only_the_recipient_with_the_opening_draws_the_currency_lock() {
    use chain_tx::r19_bridge as lock;
    let mut x = Run::new();
    let opening = [31; 32];
    let create = S(vec![b(x.cur()), N(40 * ONE), b(addr(2)), b(lock::secret_hash(&opening)), N((T + DAY).into())]);
    let id = ids::object_id(&x.request(1, ZERO32, (lock::CREATE, 1), create, 0), 0, keys::family::HASH_LOCK);
    let pair = (lock::CLAIM, 1);
    let claim = |secret| S(vec![b(id), b(secret)]);
    x.uncharged(3, ZERO32, pair, claim(opening), Reject::field(0x2b08, 1, 0));
    x.uncharged(2, ZERO32, pair, claim([32; 32]), Reject::field(0x2b0a, 2, 0));
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 40 * ONE);
    assert_eq!((x.cash(1), x.cash(2)), (BAL - 40 * ONE, BAL));
    let reserve = claim_reservation(&x, id, claim(opening));
    x.request(2, ZERO32, pair, claim(opening), 0);
    x.uncharged(2, ZERO32, pair, claim(opening), Reject::field(0x2b08, 1, 0));
    assert_eq!((x.cash(1), x.cash(2)), (BAL - 40 * ONE, BAL + 40 * ONE));
    assert_eq!(held_money::held(&x.s, &id, &x.cur()).unwrap(), 0);
    assert!(!records::exists(&x.s, &keys::hash_lock(&id)).unwrap());
    claim_at_reservation(&mut x, reserve);
}

fn claim_reservation(x: &Run, id: B32, body: Value) -> u128 {
    use chain_econ::fees::{Payer, TxTerms};
    let tx = x.signed_request(2, ZERO32, (chain_tx::r19_bridge::CLAIM, 1), body);
    let h = &tx.header;
    let terms = TxTerms::new(tx.encode().unwrap().len() as u64, h.max_work, h.max_fee, h.tip_per_ru);
    let prices = x.pricing();
    let rates = fees::base_fees_of(&x.s, &prices).unwrap();
    let held = held_money::held(&x.s, &id, &x.cur()).unwrap();
    prices.fee(&rates, terms, Payer::ClaimedTotal, held, None).unwrap().reserve()
}

// Only the proceeds of each lock can cover its claim. The recipient's
// wallet has enough money to cover either fee on its own.
fn claim_at_reservation(x: &mut Run, reserve: u128) {
    use chain_tx::r19_bridge as lock;
    let deposit = |x: &mut Run, amount, secret| {
        let body = S(vec![b(x.cur()), N(amount), b(addr(2)), b(lock::secret_hash(&secret)), N((T + DAY).into())]);
        let id = ids::object_id(&x.request(1, ZERO32, (lock::CREATE, 1), body, 0), 0, keys::family::HASH_LOCK);
        (id, S(vec![b(id), b(secret)]))
    };
    let pair = (lock::CLAIM, 1);
    let (short, first) = deposit(x, reserve - 1, [41; 32]);
    let (exact, second) = deposit(x, reserve, [42; 32]);
    assert_eq!(claim_reservation(x, short, first.clone()), reserve);
    assert_eq!(claim_reservation(x, exact, second.clone()), reserve);
    let (cash, paid) = (x.cash(2), x.paid[2]);
    assert!(cash - paid > reserve);
    x.uncharged(2, ZERO32, pair, first, Reject::new(codes::FEE_UNCOVERED));
    assert_eq!((x.cash(2), x.paid[2]), (cash, paid));
    x.request(2, ZERO32, pair, second, 0);
    let charged = x.paid[2] - paid;
    assert!(charged > 0 && charged < reserve);
    assert_eq!(x.cash(2), cash + reserve);
    assert_eq!(held_money::held(&x.s, &short, &x.cur()).unwrap(), reserve - 1);
    assert_eq!(held_money::held(&x.s, &exact, &x.cur()).unwrap(), 0);
    println!("CLAIM_COVER|{reserve}|{charged}");
}
