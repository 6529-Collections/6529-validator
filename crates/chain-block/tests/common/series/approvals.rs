//! Contract wallet approvals are disabled on the ordinary action clock.
//! Only this history sets the contract parameter on the final rule.
//! Earlier entries and the funded test anchor stay unchanged. Producers
//! and Ethereum head attesters use the test chain's stand-in signatures.
//! Wallets sign real requests. The contract itself signs by proof.
use super::*;
use chain_exec::{approvals as proven, wallet_delegates};
use chain_state::records;
use chain_tx::{
    approvals::{self as ap, ApprovalProve, ListEntry, KEY_TYPE_CONTRACT},
    codes::{self, Reject},
    hash::address_word,
    header::SigEntry,
    ops::{BalanceTransfer, RECIPIENT_ADDRESS, RECIPIENT_PRINCIPAL},
    params,
    schedule::Entry,
    wallet_delegates::{self as wd, WalletDelegateRenounce, WalletDelegateSet},
};

#[path = "approvals/facts.rs"]
mod facts;

pub(crate) const CASE: Case = Case {
    name: "APPROVALS",
    calendar: configured,
    anchor: accounts,
    votes: None,
    volatile: &[0, 3, 6, 10, 15, 20, 24, 26, 28],
    durable: &[1, 5, 12, 18, 23, 25, 29, 30],
    blocks: 413,
    requests: run,
};

const SAFE: [u8; 20] = [0xc0; 20];
const END: [u8; 20] = [0; 20];
const H: u64 = 32;
const G: u64 = H - 1;
const FUND: u128 = 100_000_000_000_000_000_000;
const PAY: u128 = 1_000_000_000_000_000_000;

fn configured() -> Schedule {
    let ordinary = calendar();
    let mut entries = ordinary.entries().to_vec();
    let e = entries.pop().unwrap();
    let old = ordinary.rules_at(e.activation_slot).unwrap();
    assert!(!ap::prove_open(old) && !wd::signs(old));
    let mut p = e.params;
    p.retain(|(k, _)| *k != params::APPROVALS_CONTRACT);
    p.push((params::APPROVALS_CONTRACT, ap::APPROVALS_CONTRACT.to_vec()));
    p.sort_by_key(|x| x.0);
    entries.push(Entry::new(e.rule_version, p, e.activation_slot, e.activation_time_ms));
    let s = Schedule::action_clock(entries);
    assert!(s.check().is_empty(), "{:?}", s.check());
    let configured = s.rules_at(e.activation_slot).unwrap();
    assert!(ap::prove_open(configured) && wd::signs(configured));
    s
}

fn request(life: &Story<'_>, signer: u8, op: Op, rc: u16) -> Order {
    transaction(&life.chain, life.next(), signer, ZERO32, (op.code(), op.version()), op.to_value(), rc)
}

fn send(life: &mut Story<'_>, signer: u8, op: Op, rc: u16) {
    let order = request(life, signer, op, rc);
    life.submit_signed(order, ZERO32, (0, 0));
}

fn contract(life: &Story<'_>, op: Op, nonce: u64, delegate: Option<u8>) -> SignedTx {
    let rules = life.chain.sched.rules_at(life.next()).unwrap();
    let (key_type, nonce_lane) =
        if delegate.is_some() { (wd::KEY_TYPE_DELEGATE, 0) } else { (KEY_TYPE_CONTRACT, ap::KEPT_LANE) };
    let header = TxHeader {
        rule_version: rules.version,
        principal: ZERO32,
        key_type,
        key_id: address_word(&SAFE),
        nonce_lane,
        nonce,
        not_before: life.time(),
        expires_at: life.time() + 3_600_000,
        fee_mode: 3,
        max_fee: 20_000_000_000_000_000_000,
        max_work: rules.max_tx_work,
        tip_per_ru: 1_000_000_000,
        ..Default::default()
    };
    let mut tx = SignedTx {
        network_id: rules.network_id,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    let sig = delegate.map(|i| wallet(i).sign(&id).to_vec()).unwrap_or_default();
    tx.signatures.push(SigEntry { role: 0, key_type, sig, proof: vec![] });
    tx
}

fn envelope(tx: &SignedTx, expected: u16) -> Order {
    Order { id: tx.tx_id().unwrap(), bytes: tx.encode().unwrap(), code: tx.op_type, signer: 0, expected }
}

fn balance(life: &Story<'_>) -> u128 {
    money::balance(&life.chain.state, HolderKind::Address, &address_word(&SAFE), &life.cur()).unwrap()
}

// The fee comes from the contract's address account, even on a charged
// refusal. A consumed approval fails before nonce validation on replay.
fn spend(life: &mut Story<'_>, tx: &SignedTx, debit: u128, rc: u16, retry: Reject) {
    let order = envelope(tx, rc);
    let before = balance(life);
    let nonce = |life: &Story<'_>| {
        nonce::expected(&life.chain.state, &ZERO32, &tx.header.key_id, tx.header.nonce_lane).unwrap()
    };
    assert_eq!(nonce(life), tx.header.nonce);
    let draft = life.chain.draft(life.next(), Body { txs: vec![order.bytes.clone()], ..Default::default() });
    let fee = verdict(life.chain.run_draft(&draft)).results[0].fee_paid;
    paid_retry(life, order, retry);
    assert_eq!(balance(life) + debit + fee, before);
    assert_eq!(nonce(life), tx.header.nonce + 1);
}

struct Intent {
    tx: SignedTx,
    id: B32,
}

impl Intent {
    fn new(life: &Story<'_>, nonce: u64, delegate: [u8; 20]) -> Self {
        let op = Op::WalletDelegateSet(WalletDelegateSet { delegate });
        let tx = contract(life, op, nonce, None);
        let list = ap::signers_hash(&[ListEntry::new(0, KEY_TYPE_CONTRACT, SAFE)]);
        let id = ap::approval_id(&tx.tx_id().unwrap(), &list);
        Self { tx, id }
    }
    fn change(&self) -> B32 {
        ap::change_id(ap::kind::TRANSACTION, &self.id)
    }
    fn proof(&self, code_at: u64) -> Op {
        Op::ApprovalProve(ApprovalProve { wallet: SAFE, kind: ap::kind::TRANSACTION, id: self.id, number: H, code_at })
    }
    fn proven(&self, life: &Story<'_>) -> bool {
        records::exists(&life.chain.state, &keys::eth_approval_proven(&SAFE, &self.change())).unwrap()
    }
    fn missing(&self, life: &mut Story<'_>, rc: u16) {
        send(life, 1, self.proof(G), rc);
        assert!(!self.proven(life));
        assert!(!proven::is_approval_signer(&life.chain.state, &SAFE).unwrap());
    }
    fn prove(&self, life: &mut Story<'_>, again: bool) {
        let expires_ms = life.time() + life.chain.sched.rules_at(life.next()).unwrap().eth_approval_lifetime_ms;
        let k = keys::eth_approval_proven(&SAFE, &self.change());
        assert!(!self.proven(life));
        send(life, 1, self.proof(G), 0);
        let rec = typed::get::<typed::EthApprovalProven, _>(&life.chain.state, &k).unwrap();
        assert_eq!(
            rec,
            typed::EthApprovalProven {
                number: H,
                eth_block: H,
                code_at: G,
                facts: ap::code_facts(facts::CODE),
                expires_ms
            }
        );
        assert!(proven::is_approval_signer(&life.chain.state, &SAFE).unwrap());
        if again {
            send(life, 2, self.proof(G), 0);
            assert_eq!(typed::get::<typed::EthApprovalProven, _>(&life.chain.state, &k).unwrap(), rec);
        }
    }
    fn apply(&self, life: &mut Story<'_>, rc: u16) {
        assert!(self.proven(life));
        spend(life, &self.tx, 0, rc, Reject::signatures(codes::CONTRACT_PROOF_INVALID, 1));
        assert!(!self.proven(life));
    }
}

fn fund(life: &mut Story<'_>) {
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: life.cur(),
        amount: FUND,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&SAFE),
        memo: ZERO32,
    });
    assert_eq!(balance(life), 0);
    let order = request(life, 1, op, 0);
    life.submit_signed(order, ZERO32, (FUND, 0));
    assert_eq!(balance(life), FUND);
}

fn delegate_payment(life: &mut Story<'_>, i: u8, recipient_kind: u8, expected: u16) {
    // A delegate can pay a wallet. A personal identity cannot receive the
    // money directly, even while the delegate's signature is valid.
    let (holder, recipient) = match recipient_kind {
        RECIPIENT_PRINCIPAL => (HolderKind::Principal, person(4)),
        RECIPIENT_ADDRESS => (HolderKind::Address, addr(4)),
        _ => panic!("unexpected recipient kind {recipient_kind}"),
    };
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: life.cur(),
        amount: PAY,
        recipient_kind,
        recipient,
        memo: ZERO32,
    });
    let amount = |life: &Story<'_>| money::balance(&life.chain.state, holder, &recipient, &life.cur()).unwrap();
    let before = amount(life);
    let nonce = nonce::expected(&life.chain.state, &ZERO32, &address_word(&SAFE), 0).unwrap();
    let tx = contract(life, op, nonce, Some(i));
    let debit = if expected == 0 { PAY } else { 0 };
    if expected == codes::KEY_NOT_BOUND {
        life.reject_signed(envelope(&tx, 0), expected);
    } else {
        spend(life, &tx, debit, expected, Reject::header(codes::NONCE, 7));
    }
    assert_eq!(amount(life), before + debit);
}

fn check(life: &Story<'_>, delegate: [u8; 20], seq: u64, set_at_ms: u64) {
    let state = &life.chain.state;
    let r = life.chain.sched.rules_at(life.chain.slot).unwrap();
    let rec = wallet_delegates::record(state, &SAFE).unwrap();
    assert_eq!(rec, Some(typed::WalletDelegate { delegate, set_at_ms, seq }));
    assert_eq!(wallet_delegates::wallet_delegate(state, r, &SAFE).unwrap(), (delegate != END).then_some(delegate));
}

fn exercise(life: &mut Story<'_>, [first, clear, redundant, second]: &[Intent; 4]) {
    let resign = || Op::WalletDelegateRenounce(WalletDelegateRenounce { wallet: SAFE });
    fund(life);
    assert!(wallet_delegates::record(&life.chain.state, &SAFE).unwrap().is_none());
    delegate_payment(life, 2, RECIPIENT_ADDRESS, codes::KEY_NOT_BOUND);
    let appointment = life.time();
    first.apply(life, 0);
    check(life, wallet(2).address(), 1, appointment);
    send(life, 3, resign(), codes::NOT_DELEGATE);
    check(life, wallet(2).address(), 1, appointment);
    delegate_payment(life, 3, RECIPIENT_ADDRESS, codes::KEY_NOT_BOUND);
    delegate_payment(life, 2, RECIPIENT_PRINCIPAL, codes::TARGET_INACTIVE);
    check(life, wallet(2).address(), 1, appointment);
    delegate_payment(life, 2, RECIPIENT_ADDRESS, 0);

    let revoked = life.time();
    clear.apply(life, 0);
    check(life, END, 2, revoked);
    delegate_payment(life, 2, RECIPIENT_ADDRESS, codes::KEY_NOT_BOUND);
    redundant.apply(life, codes::NO_DELEGATE);
    check(life, END, 2, revoked);

    let replaced = life.time();
    second.apply(life, 0);
    check(life, wallet(3).address(), 3, replaced);
    delegate_payment(life, 2, RECIPIENT_ADDRESS, codes::KEY_NOT_BOUND);
    delegate_payment(life, 3, RECIPIENT_ADDRESS, 0);
    let resigned = life.time();
    send(life, 3, resign(), 0);
    check(life, END, 4, resigned);
    delegate_payment(life, 3, RECIPIENT_ADDRESS, codes::KEY_NOT_BOUND);
    send(life, 3, resign(), codes::NOT_DELEGATE);
    check(life, END, 4, resigned);

    // The proof can be imported again. Its transaction cannot regain
    // authority over a later term, even during the original time window.
    first.prove(life, false);
    life.reject_signed(envelope(&first.tx, 0), codes::NONCE);
    assert!(first.proven(life));
    check(life, END, 4, resigned);
}

fn run(life: &mut Story<'_>, cut: u64) {
    // Keep the head attesters eligible with ordinary daily committee
    // votes. Reserve the last old slot for the disabled-contract checks.
    life.eligible(cut - 2880);
    let last_epoch = cut - 480;
    life.before(last_epoch + 1);
    for slot in last_epoch..last_epoch + 8 {
        life.include_votes(slot);
    }
    life.before(cut - 1);
    let candidate = Intent::new(life, 0, wallet(2).address());
    life.reject_signed(request(life, 1, candidate.proof(G), 0), codes::UNKNOWN_VERSION);
    // The legacy draft builder does not know the delegate operation.
    // Check the admitted bytes against the scheduled Rule 19 registry.
    let prior = life.chain.sched.rules_at(cut - 1).unwrap();
    assert_eq!(
        chain_tx::envelope::admit(&envelope(&candidate.tx, 0).bytes, prior).unwrap_err(),
        Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)
    );
    life.block(cut - 1, None);

    let intents = [
        Intent::new(life, 0, wallet(2).address()),
        Intent::new(life, 1, END),
        Intent::new(life, 2, END),
        Intent::new(life, 3, wallet(3).address()),
    ];
    let wrong = Intent::new(life, 0, wallet(3).address());
    let first = &intents[0];
    let ordinary = calendar();
    let r = ordinary.rules_at(cut).unwrap();
    let proof = request(life, 1, first.proof(G), 0);
    assert_eq!(chain_tx::envelope::admit(&proof.bytes, r).unwrap_err(), Reject::new(codes::UNKNOWN_VERSION));
    assert_eq!(
        chain_tx::envelope::admit(&envelope(&first.tx, 0).bytes, r).unwrap_err(),
        Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)
    );
    let open = life.chain.sched.rules_at(cut).unwrap();
    println!(
        "APPROVALS_GATE|{cut}|{:04X}|{}|{}",
        params::APPROVALS_CONTRACT,
        chain_tx::hash::hex(&r.approvals_contract),
        chain_tx::hash::hex(&open.approvals_contract)
    );
    life.reject_signed(envelope(&first.tx, 0), codes::CONTRACT_PROOF_INVALID);
    first.missing(life, codes::STALE_REFERENCE);
    facts::submit(life, &intents);
    assert!(!proven::is_approval_signer(&life.chain.state, &SAFE).unwrap());
    for (i, intent) in intents.iter().enumerate() {
        intent.prove(life, i == 0);
    }
    assert_ne!(wrong.change(), first.change());
    life.reject_signed(envelope(&wrong.tx, 0), codes::CONTRACT_PROOF_INVALID);
    assert!(first.proven(life));
    exercise(life, &intents);
}
