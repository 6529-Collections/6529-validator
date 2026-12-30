//! A synthetic two-of-three MONEY decision pays the ordinary envelope
//! charge on admission. Only the successful handler changes a mandate.
use super::*;
use crate::{fees, money, nonce};
use chain_state::keys::HolderKind;

fn charged(account: &Account, tx: &SignedTx, at: u64) -> TxOutcome {
    let p = &account.params;
    let s = &account.state;
    let block = Block { height: 20, time_ms: at };
    let bytes = tx.encode().unwrap();
    let (a, signers) = tx::admit_signed_at(s, &bytes, &p.rules, &block, &Native).unwrap();
    assert_eq!(a.tx_id, tx.tx_id().unwrap());
    assert_eq!(a.policy_class(), Some(class::MONEY));
    let env = Env { block, params: p, tdh: &HeldLists::new(), entry_ordinal: &EntryOrdinal::new() };
    let rules = fees::FeeRules::v1();
    let prices = fees::BlockFees {
        fee_rules: &rules,
        base_fees: fees::base_fees_of(s, &rules).unwrap(),
        ru_so_far: 0,
        proposer: ([45; 32], [46; 32]),
    };
    let step = fees::FeeStep::new(&prices, signers.fee_allowance, &p.rules);
    tx::execute_charged(s, &env, &a, &signers.cosigners, &step).unwrap()
}

fn priced(account: &Account, action: &Action, max_fee: u128) -> SignedTx {
    let nonce = nonce::expected(&account.state, &ACCOUNT, &ZERO32, 0).unwrap();
    let mut tx = account.signed(action, nonce);
    tx.header.max_fee = max_fee;
    let digest = tx.tx_id().unwrap();
    let [first, second, _] = &account.members;
    tx.signatures = vec![first.entry(&digest), second.cosigner_entry(&digest)];
    tx
}

fn execute(account: &mut Account, action: &Action, at: u64, code: u16, bytes: u64) {
    let s = &account.state;
    let currency = &account.params.currency_asset;
    let fees = fees::FeeRules::v1();
    let (b1, b2) = fees.txs_base_fees(&fees::base_fees_of(s, &fees).unwrap()).unwrap();
    let ceiling = b1 * account.params.max_tx_bytes as u128 + b2 * u128::from(account.params.max_tx_work);
    let signed = priced(account, action, ceiling);
    let len = signed.encode().unwrap().len() as u128;
    let worst = len * b1 + u128::from(signed.header.max_work) * b2;
    let roots = s.roots();
    let low = priced(account, action, worst - 1);
    assert!(matches!(charged(account, &low, at), TxOutcome::Inadmissible(e) if e.code==codes::FEE_UNCOVERED));
    assert_eq!(s.roots(), roots);
    let result = charged(account, &signed, at);
    let TxOutcome::Executed(done) = result else { panic!("{result:?}") };
    assert_eq!(done.code, code);
    assert_eq!(done.handler_bytes, bytes);
    let cost = done.fee.unwrap();
    assert_eq!(cost.charge, len * b1 + u128::from(done.ru_used) * b2);
    assert_eq!(cost.charge + cost.refund, worst);
    assert_eq!(cost.tip, 0);
    assert!(cost.charge > 0);
    assert_eq!(s.roots(), roots);

    let balance = |s: &State| money::balance(s, HolderKind::Principal, &ACCOUNT, currency).unwrap();
    let pool = |s: &State| money::balance(s, HolderKind::System, &fees::fee_pool(), currency).unwrap();
    let next = |s: &State| nonce::expected(s, &ACCOUNT, &ZERO32, 0).unwrap();
    let mut post = s.fork();
    post.apply(&done.diff).unwrap();
    assert_eq!(next(&post), next(s) + 1);
    assert_eq!(balance(&post) + cost.charge, balance(s));
    assert_eq!(pool(&post), pool(s) + cost.charge);
    let updates = done.diff.keys().filter(|k| keys::family_of(k) == Some(FAMILY)).count();
    if code == codes::OK {
        assert_eq!(updates, 2);
        assert_eq!(current(&post, &ID).unwrap().unwrap().action, *action);
    } else {
        assert_eq!(updates, 0);
        assert_eq!(post.get(&key(&ID, None)).unwrap(), s.get(&key(&ID, None)).unwrap());
    }
    account.state = post;
    assert!(matches!(charged(account,&signed,at),TxOutcome::Inadmissible(e) if e.code==codes::NONCE));
}

#[test]
fn charge_the_shared_nonce_once_even_if_the_handler_refuses() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let (mut account, issue) = Account::new(version);
        let currency = account.params.currency_asset;
        money::credit(&mut account.state, HolderKind::Principal, &ACCOUNT, &currency, 100_000_000_000_000_000_000)
            .unwrap();
        execute(&mut account, &issue, NOW, codes::OK, 652);
        let head = current(&account.state, &ID).unwrap().unwrap();
        let mut next = update(&issue, head.digest, true);
        next.policy_seq = issue.policy_seq;
        next.policy_hash = issue.policy_hash;
        next.prior[0] ^= 1;
        execute(&mut account, &next, NOW + 1, 0x311d, 0);
        next.prior = head.digest;
        execute(&mut account, &next, NOW + 2, codes::OK, 353);
        assert_eq!(current(&account.state, &ID).unwrap().unwrap().action, next);
    }
}
