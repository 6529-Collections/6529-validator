//! Exercise a shared account's spending rule from signed bytes to the receipt.
use super::*;
use crate::{
    policy,
    tdh::HeldLists,
    tx,
    typed::{AccountPolicy, IdentityImport, Principal},
    Block, EntryOrdinal, Params, TxOutcome,
};
use chain_tx::{
    hash::address_word,
    ids,
    schema::Value,
    shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET},
    sig::Native,
    testing::Wallet,
    versions, Rules, SignedTx, TxHeader,
};

mod charged;

const NOW: u64 = 1_800_000_000_000;

fn rules(version: u32) -> Rules {
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for v in 1..=version {
        r.version = v;
        r.define(versions::definition(v).unwrap());
        if let Some(values) = versions::entry_params(v) {
            r.apply_params(&values).unwrap();
        }
    }
    if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        r.currency_asset = ids::asset_6529();
        r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    }
    r
}

struct Account {
    state: State,
    params: Params,
    members: [Wallet; 3],
}

impl Account {
    fn new(version: u32) -> (Self, Action) {
        let params = Params::new(rules(version));
        let mut terms = charter();
        terms.document = account_document(
            &params.network_id,
            &OWNER,
            &ACCOUNT,
            &params.currency_asset,
            &PAYEE,
            terms.per_act,
            terms.per_day,
        )
        .unwrap();
        terms.dissolve_at = NOW + 600_000;
        let mut state = original(&terms);
        let done = IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 1 };
        typed::put(&mut state, &keys::identity_import(), &done).unwrap();
        let mut champion = crate::handlers::testkit::principal();
        champion.flags = chain_tx::champions::PRINCIPAL_CHAMPION;
        typed::put(&mut state, &keys::principal(&ID), &champion).unwrap();
        let account = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(&mut state, &keys::principal(&ACCOUNT), &account).unwrap();
        let mut members = [1u8, 2, 3].map(|i| Wallet::from_seed(&[i; 32]));
        members.sort_by_key(Wallet::address);
        for member in &members {
            crate::champions::prove(&mut state, &member.address()).unwrap();
        }
        let mut issue = hire();
        issue.network = params.network_id;
        let x = issue.limits.as_mut().unwrap();
        x.charter = terms.commitment();
        x.asset = params.currency_asset;
        x.expires = NOW + 90_000;
        let mut account = Account { state, params, members };
        account.set_policy(&mut issue, 7);
        (account, issue)
    }

    fn set_policy(&mut self, action: &mut Action, seq: u64) {
        let members =
            self.members.iter().map(|m| PolicyMember { kind: MEMBER_WALLET, id: address_word(&m.address()) }).collect();
        let threshold = |k| {
            let mut nodes: Vec<_> = (0..3).map(|i| PolicyNode::new(node::MEMBER, vec![], vec![i])).collect();
            nodes.push(PolicyNode::new(node::AT_LEAST, vec![0, 1, 2], vec![k]));
            nodes
        };
        let policy = Policy::from_rules(members, vec![(class::MONEY, threshold(2)), (class::POLICY, threshold(3))]);
        let record = AccountPolicy { policy: policy.clone(), pending: None, seq };
        policy::put(&mut self.state, &ACCOUNT, &record).unwrap();
        action.policy_hash = policy::hash(&policy::InForce { policy, seq }).unwrap();
        action.policy_seq = seq;
    }

    fn signed(&self, action: &Action, nonce: u64) -> SignedTx {
        let [first, second, _] = &self.members;
        let mut tx = SignedTx {
            network_id: self.params.network_id,
            header: TxHeader {
                rule_version: self.params.version,
                principal: ACCOUNT,
                key_type: 1,
                key_id: first.key_id(),
                nonce,
                not_before: NOW - 1_000,
                expires_at: NOW + 120_000,
                fee_mode: 3,
                max_work: self.params.max_tx_work,
                ..TxHeader::default()
            },
            op_type: chain_tx::champion_lifecycle::MANDATE,
            op_version: 2,
            body: Value::Struct(vec![Value::Bytes(action.encode())]),
            signatures: vec![],
        };
        let id = tx.tx_id().unwrap();
        tx.signatures = vec![first.entry(&id), second.cosigner_entry(&id)];
        tx
    }

    fn run(&self, signed: &SignedTx, at: u64) -> TxOutcome {
        let input = chain_state::Recorder::new(&self.state);
        let result = self.verify(&input, signed, at);
        let mut keys = input.keys();
        if let TxOutcome::Executed(e) = &result {
            keys.extend(e.diff.keys().cloned());
        }
        let (app, registry) = self.state.roots();
        let bytes = self.state.witness(&keys).encode_witness();
        let witness = State::decode_witness(&bytes, &app, &registry).unwrap();
        assert_eq!(self.verify(&witness, signed, at), result);
        result
    }

    fn verify(&self, view: &dyn StateView, signed: &SignedTx, at: u64) -> TxOutcome {
        let block = Block { height: 20, time_ms: at };
        let bytes = signed.encode().unwrap();
        let (admitted, signers) = match tx::admit_signed_at(view, &bytes, &self.params.rules, &block, &Native) {
            Ok(pair) => pair,
            Err(Fail::Rule(error)) => return TxOutcome::Inadmissible(error),
            Err(Fail::Stop(error)) => panic!("{error:?}"),
        };
        assert_eq!(admitted.policy_class(), Some(class::MONEY));
        assert!(admitted.shared_account_allowed_in(&self.params.rules));
        let env = Env { block, params: &self.params, tdh: &HeldLists::new(), entry_ordinal: &EntryOrdinal::new() };
        tx::execute_signed(view, &env, &admitted, &signers.cosigners).unwrap()
    }

    fn execute(&mut self, signed: &SignedTx, at: u64, expected: u16) -> u64 {
        let outcome = self.run(signed, at);
        let TxOutcome::Executed(e) = outcome else { panic!("{outcome:?}") };
        assert_eq!(e.code, expected, "{e:?}");
        if expected != codes::OK {
            assert_eq!(e.handler_bytes, 0);
            assert!(e.diff.keys().all(|key| !key.starts_with(&FAMILY.to_be_bytes())));
        }
        self.state.apply(&e.diff).unwrap();
        e.handler_bytes
    }
}

#[test]
fn each_member_approves_the_same_action() {
    let (account, issue) = Account::new(19);
    let before = account.state.roots();
    for i in 0..5 {
        let mut tx = account.signed(&issue, 0);
        let id = tx.tx_id().unwrap();
        match i {
            0 => tx.signatures.truncate(1),
            1 => tx.signatures[1] = account.members[0].cosigner_entry(&id),
            2 => tx.signatures[1] = Wallet::from_seed(b"not an account member").cosigner_entry(&id),
            3 => {
                let mut changed = parse_action(&issue.encode()).unwrap();
                changed.limits.as_mut().unwrap().per_day += 1;
                tx.body = Value::Struct(vec![Value::Bytes(changed.encode())]);
            }
            _ => tx.header.auth_ref = [4; 32],
        }
        assert!(matches!(account.run(&tx, NOW), TxOutcome::Inadmissible(_)), "case {i}");
        assert_eq!(account.state.roots(), before);
    }
}

#[test]
fn earlier_versions_and_incomplete_definitions_refuse_the_form() {
    let (account, issue) = Account::new(19);
    let bytes = account.signed(&issue, 0).encode().unwrap();
    let code = chain_tx::champion_lifecycle::MANDATE;
    for version in 1..=18 {
        let old = rules(version);
        assert!(!old.accepts_op(code, 2));
        assert!(SignedTx::decode_admitted(&bytes, &old).is_err());
    }
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let active = rules(v);
        assert!(active.accepts_op(code, 2));
        assert!(!active.accepts_op(code, 1));
        assert!(!active.accepts_op(code, 3));
        assert!(active.wallet_only_ops.contains(&code));
        assert!(!active.principal_zero_ops.contains(&code));
        assert!(!active.grant_ops.contains(&code));
        let mut wrong_chain = active.clone();
        wrong_chain.network_id = [99; 32];
        let mut missing = active;
        missing.wallet_only_ops.retain(|&value| value != code);
        for r in [wrong_chain, missing] {
            assert!(!r.accepts_op(code, 2));
            assert!(SignedTx::decode_admitted(&bytes, &r).is_err());
        }
    }
}

#[test]
fn two_spending_members_can_appoint_and_dismiss_once() {
    for v in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let (mut account, issue) = Account::new(v);
        let signed = account.signed(&issue, 0);
        assert_eq!(account.execute(&signed, NOW, codes::OK), 652);
        let head = current(&account.state, &ID).unwrap().unwrap();
        assert_eq!(head.action, issue);
        let first = account.state.get(&key(&ID, Some(1))).unwrap().unwrap();
        assert_eq!(&first[4..36], &signed.tx_id().unwrap());
        assert!(matches!(account.run(&signed, NOW), TxOutcome::Inadmissible(_)));
        let mut dismiss = update(&issue, head.digest, true);
        dismiss.policy_seq = issue.policy_seq;
        dismiss.policy_hash = issue.policy_hash;
        let end = account.signed(&dismiss, 1);
        assert_eq!(account.execute(&end, NOW + 1, codes::OK), 353);
        assert_eq!(current(&account.state, &ID).unwrap().unwrap().action, dismiss);
        assert_eq!(account.state.get(&key(&ID, Some(1))).unwrap().unwrap(), first);
    }
}

#[test]
fn rejected_changes_do_not_replace_the_last_receipt() {
    let (mut account, issue) = Account::new(19);
    let valid = account.signed(&issue, 0);
    account.execute(&valid, NOW, codes::OK);
    let head = current(&account.state, &ID).unwrap().unwrap();
    let first = account.state.get(&key(&ID, Some(1))).unwrap().unwrap();
    for i in 0..9 {
        let mut next = update(&issue, head.digest, false);
        next.policy_seq = issue.policy_seq;
        next.policy_hash = issue.policy_hash;
        let limits = next.limits.as_mut().unwrap();
        match i {
            0 => next = parse_action(&issue.encode()).unwrap(),
            1 => next.sequence += 1,
            2 => next.prior[0] ^= 1,
            3 => next.policy_seq += 1,
            4 => next.policy_hash[0] ^= 1,
            5 => limits.charter[0] ^= 1,
            6 => limits.asset[0] ^= 1,
            7 => limits.recipient[0] ^= 1,
            _ => limits.expires = NOW,
        }
        let signed = account.signed(&next, i + 1);
        account.execute(&signed, NOW, 0x311d);
        assert_eq!(current(&account.state, &ID).unwrap().unwrap().digest, head.digest);
        assert_eq!(account.state.get(&key(&ID, Some(1))).unwrap().unwrap(), first);
        assert!(account.state.get(&key(&ID, Some(2))).unwrap().is_none());
        assert!(matches!(account.run(&signed, NOW), TxOutcome::Inadmissible(_)));
    }
}

#[test]
fn only_the_current_account_can_renew_or_end_a_suspended_role() {
    let (mut account, issue) = Account::new(19);
    let first = account.signed(&issue, 0);
    account.execute(&first, NOW, codes::OK);
    let head = current(&account.state, &ID).unwrap().unwrap();
    let mut renew = update(&issue, head.digest, false);
    renew.policy_seq = issue.policy_seq;
    renew.policy_hash = issue.policy_hash;
    let stale = account.signed(&renew, 1);
    account.set_policy(&mut renew, 8);
    account.execute(&stale, NOW, 0x311d);
    let fresh = account.signed(&renew, 2);
    account.execute(&fresh, NOW, codes::OK);
    let head = current(&account.state, &ID).unwrap().unwrap();
    let mut rec: Champion = typed::get(&account.state, &keys::champion(&ID)).unwrap();
    rec.paused = 1;
    typed::put(&mut account.state, &keys::champion(&ID), &rec).unwrap();
    let mut change = update(&renew, head.digest, false);
    change.policy_seq = renew.policy_seq;
    change.policy_hash = renew.policy_hash;
    let stopped = account.signed(&change, 3);
    account.execute(&stopped, NOW, 0x311d);
    change.revoke = true;
    change.limits = None;
    let dismiss = account.signed(&change, 4);
    account.execute(&dismiss, NOW + 90_000, codes::OK);
    let last = current(&account.state, &ID).unwrap().unwrap();
    assert!(last.action.revoke);
    change.sequence += 1;
    change.prior = last.digest;
    let again = account.signed(&change, 5);
    account.execute(&again, NOW + 90_000, 0x311d);
    assert_eq!(current(&account.state, &ID).unwrap().unwrap().digest, last.digest);
}

#[test]
fn a_receipt_still_needs_the_live_policy_and_both_limits() {
    use crate::handlers::testkit;
    let (mut account, mut issue) = Account::new(19);
    issue.limits.as_mut().unwrap().fee_cap = 2;
    let signed = account.signed(&issue, 0);
    account.execute(&signed, NOW, codes::OK);
    let signer = testkit::wallet();
    let header = testkit::wallet_header();
    // Only the permission check. No action is approved and no funds move.
    let allowed = |account: &Account, n, amount, total, fee, paid| {
        let cx = testkit::cx(&header, &signer, &account.params);
        payment(
            &account.state,
            &cx,
            &ID,
            &PAYEE,
            &account.params.currency_asset,
            n,
            PaymentTotals { amount, total, fee, daily_fees: paid },
        )
    };
    allowed(&account, 1, 20, 40, 1, 21).unwrap();
    for (one, total, fee, fees) in [(21, 40, 0, 0), (20, 41, 0, 0), (20, 40, 2, 2), (19, 40, 1, 22), (10, 20, 3, 3)] {
        assert!(allowed(&account, 1, one, total, fee, fees).is_err());
    }
    let before = account.state.copy_full();
    let head = current(&account.state, &ID).unwrap().unwrap();
    let mut renew = update(&issue, head.digest, false);
    account.set_policy(&mut renew, 8);
    assert!(allowed(&account, 1, 20, 40, 1, 21).is_err());
    let fresh = account.signed(&renew, 1);
    account.execute(&fresh, NOW, codes::OK);
    let bound = |parent: &State| {
        bound_account((parent, &account.state), &ID, &issue.network, &account.params.currency_asset, &PAYEE, 2, NOW)
    };
    assert!(bound(&before).is_err());
    assert_eq!(bound(&account.state).unwrap(), ACCOUNT);
    assert!(allowed(&account, 1, 20, 40, 1, 21).is_err());
    allowed(&account, 2, 20, 40, 1, 21).unwrap();
    let mut p: Principal = typed::get(&account.state, &keys::principal(&ACCOUNT)).unwrap();
    p.status = Principal::MERGED;
    typed::put(&mut account.state, &keys::principal(&ACCOUNT), &p).unwrap();
    assert!(allowed(&account, 2, 20, 40, 1, 21).is_err());
}
