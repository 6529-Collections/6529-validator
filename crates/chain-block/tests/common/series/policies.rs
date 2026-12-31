//! Check control of an identity and of a wallet at the exact slot when
//! each pending change takes effect. A transfer tests the new spending right.
use super::*;
use chain_exec::{policy, typed::PendingPolicy, validator_seat, wallet as book};
use chain_tx::{
    codes,
    header::{SigEntry, ROLE_JOINER},
    ops,
    shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET},
    validator_seat::ValidatorSeatSet,
    wallet_rules::{RecoveryStart2, WalletPolicy},
};
use Account::{Identity, Wallet};

pub(crate) const CASE: Case = Case {
    name: "POLICIES",
    calendar,
    anchor: accounts,
    votes: Some(delivery::voter_lists),
    volatile: &[4, 8, 11, 19, 21, 5773, 5776, 5782, 25943, 92174, 92179, 92183],
    durable: &[14, 23, 5775, 5777, 5784, 25946, 92178, 92181, 92186],
    blocks: 853,
    requests: run,
};

const COIN: u128 = 1_000_000_000_000_000_000;

fn run(life: &mut Story<'_>, cut: u64) {
    // The original wallet needs a history of applied days to set the first policy.
    life.voting_prefix(cut);
    assert_eq!(life.next(), cut - 1);
    let refused = Op::PolicySet(single(2));
    for _ in 0..2 {
        Identity.send(life, 1, &refused, codes::MEMBER_NOT_BOUND);
        assert!(policy::record(&life.chain.state, &person(1)).unwrap().is_none());
    }
    let (person_due, original) = start_identity(life);
    let wallet_due = start_wallet(life);
    let person_return = switch(life, Identity, 1, 6, person_due, 1);
    // A change of signer does not move the seat. The new signer can move it.
    Identity.denied(life, 1, &seat(addr(6)), codes::KEY_NOT_BOUND);
    assert_eq!(current_seat(life), Some(original));
    let second = assign(life, 6, 6);
    let wallet_return = switch(life, Wallet, 3, 4, wallet_due, 1);
    switch(life, Wallet, 4, 3, wallet_return, 2);
    switch(life, Identity, 6, 1, person_return, 2);
    after_recovery(life, second);
    assert_eq!(received(life), BAL + 8 * COIN);
}

fn member(i: u8) -> PolicyMember {
    PolicyMember { kind: MEMBER_WALLET, id: addr(i) }
}

fn rule() -> Vec<PolicyNode> {
    vec![PolicyNode::new(node::MEMBER, vec![], vec![0])]
}

fn single(i: u8) -> Policy {
    Policy::from_rules(
        vec![member(i)],
        vec![(class::MONEY, rule()), (class::POLICY, rule()), (class::RECOVERY, rule())],
    )
}

fn rules(i: u8) -> WalletPolicy {
    WalletPolicy::from_rules(
        vec![member(i)],
        vec![
            (class::MONEY, rule()),
            (class::POLICY, rule()),
            (class::RECOVERY, rule()),
            (class::EVERYDAY, rule()),
            (class::STOP, rule()),
        ],
        COIN,
        7,
    )
}

fn received(life: &Story<'_>) -> u128 {
    money::balance(&life.chain.state, HolderKind::Address, &addr(5), &life.cur()).unwrap()
}

#[derive(Clone, Copy)]
enum Account {
    Identity,
    Wallet,
}

impl Account {
    // The identity names a bound key in the header. The wallet names
    // its address there, even after a different key takes over.
    fn header(self, signer: u8) -> (u8, B32) {
        match self {
            Identity => (signer, person(1)),
            Wallet => (3, ZERO32),
        }
    }

    fn order(self, life: &Story<'_>, signer: u8, op: &Op, rc: u16) -> Order {
        let (owner, p) = self.header(signer);
        let mut order = transaction(&life.chain, life.next(), owner, p, (op.code(), op.version()), op.to_value(), rc);
        let mut tx = SignedTx::decode(&order.bytes).unwrap();
        tx.signatures[0] = wallet(signer).entry(&order.id);
        if let Op::IdentityJoin(join) = op {
            assert_eq!(join.wallet, wallet(6).address());
            tx.signatures.push(SigEntry { role: ROLE_JOINER, ..wallet(6).entry(&order.id) });
        }
        order.bytes = tx.encode().unwrap();
        order
    }

    fn funds(self, life: &Story<'_>, signer: u8) -> (u128, u64) {
        let (owner, p) = self.header(signer);
        let (kind, key) = match self {
            Identity => (HolderKind::Principal, p),
            Wallet => (HolderKind::Address, addr(owner)),
        };
        let balance = money::balance(&life.chain.state, kind, &key, &life.cur()).unwrap();
        (balance, nonce::expected(&life.chain.state, &p, &addr(owner), 0).unwrap())
    }

    fn send(self, life: &mut Story<'_>, signer: u8, op: &Op, rc: u16) {
        let order = self.order(life, signer, op, rc);
        let c = &life.chain;
        let draft = c.draft(life.next(), Body { txs: vec![order.bytes.clone()], ..Default::default() });
        let result = verdict(c.run_draft(&draft));
        let [receipt] = result.results.as_slice() else { panic!("expected one receipt") };
        assert_eq!((receipt.tx_id, receipt.code), (order.id, rc));
        let (balance, next) = self.funds(life, signer);
        let before = received(life);
        let amount = if matches!(op, Op::BalanceTransfer(_)) && rc == 0 { COIN } else { 0 };
        if matches!((self, op, rc), (Wallet, Op::PolicyCancel(_), 0)) {
            // A wallet checks that the change still waits before it checks the nonce.
            paid_retry(life, order, codes::Reject::field(codes::NOT_FOUND, 1, 0));
        } else {
            paid(life, order);
        }
        assert_eq!(self.funds(life, signer), (balance - receipt.fee_paid - amount, next + 1));
        assert_eq!(received(life), before + amount);
    }

    fn denied(self, life: &Story<'_>, signer: u8, op: &Op, code: u16) {
        let before = (self.funds(life, signer), received(life));
        life.reject_signed(self.order(life, signer, op, 0), code);
        assert_eq!((self.funds(life, signer), received(life)), before);
    }

    fn active(self, life: &Story<'_>, signer: u8, seq: u64, ms: u64) {
        let s = &life.chain.state;
        match self {
            Identity => {
                let p = policy::in_force(s, &person(1), ms).unwrap().unwrap();
                assert_eq!((p.policy, p.seq), (single(signer), seq));
            }
            Wallet => {
                let p = book::in_force(s, &wallet(3).address(), ms).unwrap().unwrap();
                assert_eq!((p.policy, p.seq), (rules(signer), seq));
            }
        }
    }

    fn pending(self, life: &Story<'_>, signer: u8, kind: u8, due: u64) {
        let s = &life.chain.state;
        match self {
            Identity => {
                let p = policy::record(s, &person(1)).unwrap().unwrap().pending.unwrap();
                assert_eq!((p.policy, p.kind, p.applies_at_ms), (single(signer), kind, due));
            }
            Wallet => {
                let p = book::record(s, &wallet(3).address()).unwrap().unwrap().pending.unwrap();
                assert_eq!((p.policy, p.kind, p.applies_at_ms), (rules(signer), kind, due));
            }
        }
    }

    fn cancel(self, life: &mut Story<'_>, signer: u8, kind: u8) {
        let op = Op::PolicyCancel(ops::PolicyCancel { kind, proposal_id: ZERO32 });
        self.send(life, signer, &op, 0);
        match self {
            Identity => {
                assert!(policy::record(&life.chain.state, &person(1)).unwrap().unwrap().pending.is_none());
                self.send(life, signer, &op, codes::NOT_FOUND);
            }
            Wallet => {
                assert!(book::record(&life.chain.state, &wallet(3).address()).unwrap().unwrap().pending.is_none());
                self.denied(life, signer, &op, codes::NOT_FOUND);
            }
        }
    }

    fn recover(self, life: &mut Story<'_>, signer: u8, new: u8) -> u64 {
        let (action, days) = match self {
            Identity => (Op::RecoveryStart(single(new)), 30),
            Wallet => (recovery(new), 7),
        };
        let due = life.time() + days * DAY;
        self.send(life, signer, &action, 0);
        self.pending(life, new, PendingPolicy::RECOVERY, due);
        due
    }

    fn change(self, life: &mut Story<'_>, signer: u8, new: u8) -> u64 {
        let update = match self {
            Identity => Op::PolicySet(single(new)),
            Wallet => Op::PolicySet2(rules(new)),
        };
        let due = life.time() + 2 * DAY;
        self.send(life, signer, &update, 0);
        self.pending(life, new, PendingPolicy::WEAKENING, due);
        due
    }
}

fn seat(account: B32) -> Op {
    Op::ValidatorSeatSet(ValidatorSeatSet { account })
}

fn current_seat(life: &Story<'_>) -> Option<typed::ValidatorSeat> {
    validator_seat::of(&life.chain.state, &person(1)).unwrap()
}

fn assign(life: &mut Story<'_>, signer: u8, nominee: u8) -> typed::ValidatorSeat {
    let account = addr(nominee);
    let expected = typed::ValidatorSeat { account, set_height: life.chain.height + 1 };
    Identity.send(life, signer, &seat(account), 0);
    assert_eq!(current_seat(life).unwrap(), expected);
    // A fresh nonce still pays for the refusal and cannot refresh the height.
    Identity.send(life, signer, &seat(account), codes::NO_CHANGE);
    assert_eq!(current_seat(life).unwrap(), expected);
    expected
}

fn after_recovery(life: &mut Story<'_>, previous: typed::ValidatorSeat) {
    Identity.denied(life, 6, &seat(addr(1)), codes::KEY_NOT_BOUND);
    assert_eq!(current_seat(life), Some(previous));
    assign(life, 1, 1);
    Identity.send(life, 1, &seat(ZERO32), 0);
    Identity.send(life, 1, &seat(ZERO32), codes::NO_CHANGE);
    assert_eq!(current_seat(life), None);

    // The recovered signer may name another bound wallet. Removing that
    // wallet must also remove its seat, without deleting the policy.
    assign(life, 1, 6);
    let remove = Op::IdentityRemove(ops::IdentityRemove { wallet: wallet(6).address() });
    Identity.send(life, 1, &remove, 0);
    assert_eq!(policy::bound_to(&life.chain.state, &wallet(6).address()).unwrap(), None);
    assert_eq!(current_seat(life), None);
    Identity.active(life, 1, 2, life.time());
    Identity.send(life, 1, &seat(addr(6)), codes::NOT_IN_IDENTITY);
    assert_eq!(current_seat(life), None);
}

fn start_identity(life: &mut Story<'_>) -> (u64, typed::ValidatorSeat) {
    Identity.send(life, 1, &seat(addr(1)), codes::SEAT_NEEDS_POLICY);
    assert_eq!(current_seat(life), None);
    Identity.send(life, 1, &Op::PolicySet(single(1)), 0);
    Identity.active(life, 1, 0, life.time());
    Identity.send(life, 1, &seat(addr(2)), codes::NOT_IN_IDENTITY);
    assert_eq!(current_seat(life), None);
    let original = assign(life, 1, 1);
    let join = Op::IdentityJoin(ops::IdentityJoin { wallet: wallet(6).address() });
    Identity.send(life, 1, &join, 0);
    assert_eq!(policy::bound_to(&life.chain.state, &wallet(6).address()).unwrap(), Some(person(1)));
    Identity.send(life, 1, &Op::RecoveryStart(single(2)), codes::MEMBER_NOT_BOUND);
    Identity.recover(life, 1, 6);
    Identity.cancel(life, 1, ops::CANCEL_RECOVERY);
    Identity.change(life, 1, 6);
    Identity.cancel(life, 1, ops::CANCEL_WEAKENING);
    let due = Identity.change(life, 1, 6);
    Identity.send(life, 1, &Op::RecoveryStart(single(6)), codes::WEAKENING_PENDING);
    Identity.pending(life, 6, PendingPolicy::WEAKENING, due);
    (due, original)
}

fn recovery(i: u8) -> Op {
    Op::RecoveryStart2(RecoveryStart2 { policy: rules(i), starters: 1 })
}

fn start_wallet(life: &mut Story<'_>) -> u64 {
    Wallet.send(life, 3, &Op::PolicySet2(rules(7)), codes::MEMBER_UNPROVEN);
    assert!(book::record(&life.chain.state, &wallet(3).address()).unwrap().is_none());
    Wallet.send(life, 3, &Op::PolicySet2(rules(3)), 0);
    Wallet.active(life, 3, 0, life.time());
    Wallet.send(life, 3, &recovery(7), codes::MEMBER_UNPROVEN);
    Wallet.recover(life, 3, 4);
    Wallet.cancel(life, 3, ops::CANCEL_RECOVERY);
    Wallet.change(life, 3, 4);
    Wallet.cancel(life, 3, ops::CANCEL_WEAKENING);
    Wallet.change(life, 3, 4)
}

fn switch(life: &mut Story<'_>, account: Account, old: u8, new: u8, due: u64, seq: u64) -> u64 {
    let at = life.chain.sched.slot_at_ms(due).unwrap();
    life.before(at - 1);
    let payment = Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id: life.cur(),
        amount: COIN,
        recipient_kind: ops::RECIPIENT_ADDRESS,
        recipient: addr(5),
        memo: ZERO32,
    });
    account.active(life, old, seq - 1, due - 1);
    account.denied(life, new, &payment, codes::KEY_NOT_BOUND);
    account.send(life, old, &payment, 0);
    assert_eq!(life.time(), due);
    account.active(life, new, seq, due);
    account.denied(life, old, &payment, codes::KEY_NOT_BOUND);
    account.send(life, new, &payment, 0);
    // Writing the next change must first persist the one that took effect.
    let next = account.recover(life, new, old);
    if seq == 2 {
        account.cancel(life, new, ops::CANCEL_RECOVERY);
        account.active(life, new, seq, next);
    }
    next
}
