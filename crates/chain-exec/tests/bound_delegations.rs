//! Rule version 10's rule for a bound wallet's own delegations (the safety
//! audit's E29): a wallet bound to an identity whose AccountPolicy exists
//! may not set a delegation of a MONEY use case (1, 2, 3, 997) at
//! principal zero, 0x0212 naming header field 2, at step 9 in admission and
//! in a block alike, before any handler check. It sets one for the
//! identity, at principal p, under the identity's MONEY rule. Revokes stay
//! open, other use cases and rule versions through 9 are unchanged, and so
//! are an unbound wallet and an identity with no policy.

use chain_exec::delegations::{self, imported, write_new, DelegationKey, ImportedDelegation, ALL_COLLECTIONS};
use chain_exec::tdh::HeldLists;
use chain_exec::typed::{self, AccountPolicy, AddressBinding, BoundAt, IdentityImport, Principal};
use chain_exec::{tx, Block, Env, Fail, Params, TxOutcome};
use chain_state::{keys, records, State};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{code, DelegationRevoke, DelegationSet, Op};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode};
use chain_tx::sig::Native;
use chain_tx::testing::Wallet;
use chain_tx::versions::Definition;
use chain_tx::wallet_rules::WalletPolicy;

const NETWORK: B32 = [0x66; 32];
const P: B32 = [0xa1; 32];
const T0: u64 = 1_800_000_000_000;
const DELEGATE: [u8; 20] = [0xde; 20];

/// P's wallet, a member of its policy.
fn w1() -> Wallet {
    Wallet::from_seed(b"chain-exec bound delegations wallet 1")
}

/// A wallet in no identity.
fn lone() -> Wallet {
    Wallet::from_seed(b"chain-exec bound delegations lone wallet")
}

/// The shared accounts row's rule set (rule version 9: identity policies,
/// no proposals).
fn row9() -> Rules {
    Rules::multisig_preview(NETWORK)
}

/// Row 9's with proposals, as row 10 opens them.
fn row10() -> Rules {
    let mut r = row9();
    let mut d = Definition::of(&r);
    d.ops.push((code::PROPOSAL_CREATE, 1));
    r.define(&d);
    assert!(r.bound_delegations_governed());
    r
}

/// P with w1 bound, the import completed, and P's policy naming w1 for
/// MONEY and POLICY when `policy`; w1's imported use case 1 record.
fn world(policy: bool) -> (State, DelegationKey) {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 1, next: 1, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    let p = Principal { kind: 1, status: 1, anchor: w1().address(), wallets: 1, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&P), &p).unwrap();
    let b = AddressBinding { principal_id: P, via: 7, index: 0, ..Default::default() };
    typed::put(&mut s, &keys::address_binding(&w1().address()), &b).unwrap();
    typed::put(&mut s, &keys::bound_at(&P, 0), &BoundAt { address: w1().address() }).unwrap();
    if policy {
        let m0 = PolicyNode::new(node::MEMBER, vec![], vec![0]);
        let only_w1 = Policy::from_rules(
            vec![PolicyMember { kind: 1, id: address_word(&w1().address()) }],
            vec![(class::MONEY, vec![m0.clone()]), (class::POLICY, vec![m0])],
        );
        chain_exec::policy::put(&mut s, &P, &AccountPolicy { policy: only_w1, pending: None, seq: 0 }).unwrap();
    }
    let e = ImportedDelegation {
        delegator: w1().address(),
        collection: ALL_COLLECTIONS,
        delegate: DELEGATE,
        use_case: 1,
        expiry: 0,
        all_tokens: 1,
        token_id: ZERO32,
        eth_block: 18_500_000,
        log_index: 12,
    };
    let (k, d) = imported(&e, 1);
    write_new(&mut s, &k, &d).unwrap();
    (s, k)
}

fn signed(principal: B32, w: &Wallet, op: &Op) -> Vec<u8> {
    let header = TxHeader {
        rule_version: 1,
        principal,
        key_type: 1,
        key_id: w.key_id(),
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_work: 1_000_000,
        ..TxHeader::default()
    };
    let mut tx = SignedTx {
        network_id: NETWORK,
        header,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![w.entry(&id)];
    tx.encode().unwrap()
}

fn env_run(s: &State, rules: &Rules, a: &chain_tx::envelope::Admitted) -> TxOutcome {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    let params = Params::new(rules.clone());
    let tdh = HeldLists::new();
    tx::execute(s, &Env { block, params: &params, tdh: &tdh, entry_ordinal: &chain_exec::EntryOrdinal::new() }, a)
        .unwrap()
}

/// Steps 1 to 10 as the pool and a block run them: admission's step 9,
/// then execution; a refusal in admission is returned as inadmissible.
fn outcome(s: &State, rules: &Rules, bytes: &[u8]) -> TxOutcome {
    let block = Block { height: 9, time_ms: T0 + 1_000 };
    match tx::admit_at(s, bytes, rules, &block, &Native) {
        Ok(a) => env_run(s, rules, &a),
        Err(Fail::Rule(r)) => TxOutcome::Inadmissible(r),
        Err(Fail::Stop(e)) => panic!("{e}"),
    }
}

/// A block's step 9 alone (`tx::run`), from steps 1 to 6.
fn in_a_block(s: &State, rules: &Rules, bytes: &[u8]) -> TxOutcome {
    let a = chain_tx::envelope::admit(bytes, rules).unwrap();
    env_run(s, rules, &a)
}

fn ran(o: TxOutcome) -> (u16, u32) {
    match o {
        TxOutcome::Executed(e) => (e.code, e.detail),
        TxOutcome::Inadmissible(r) => panic!("inadmissible: {r}"),
    }
}

fn set(use_case: u16) -> Op {
    Op::DelegationSet(DelegationSet {
        collection: ALL_COLLECTIONS,
        delegate: DELEGATE,
        use_case,
        all_tokens: 1,
        token_id: ZERO32,
        expiry: 0,
    })
}

#[test]
fn a_bound_wallet_of_a_policy_identity_sets_no_money_delegation_alone() {
    let (s, _) = world(true);
    let refused = TxOutcome::Inadmissible(Reject::header(codes::SIGNER_THRESHOLD, 2));
    // 997 included: step 9 refuses it before any handler check (a rule
    // version 10 handler's own checks of a 997 come after).
    for u in [1, 2, 3, 997] {
        let bytes = signed(ZERO32, &w1(), &set(u));
        assert_eq!(outcome(&s, &row10(), &bytes), refused, "use case {u}, admission");
        assert_eq!(in_a_block(&s, &row10(), &bytes), refused, "use case {u}, in a block");
    }
    // Another use case is the wallet's own business.
    assert_eq!(ran(outcome(&s, &row10(), &signed(ZERO32, &w1(), &set(4)))), (0, 0));
}

#[test]
fn the_identity_sets_it_under_its_money_rule() {
    let (s, _) = world(true);
    let o = outcome(&s, &row10(), &signed(P, &w1(), &set(3)));
    let TxOutcome::Executed(e) = o else { panic!("{o:?}") };
    assert_eq!((e.code, e.detail), (0, 0));
    let k = delegations::set_key(
        chain_tx::ops::SCOPE_IDENTITY,
        P,
        &DelegationSet {
            collection: ALL_COLLECTIONS,
            delegate: DELEGATE,
            use_case: 3,
            all_tokens: 1,
            token_id: ZERO32,
            expiry: 0,
        },
    );
    assert!(e.diff.contains_key(&k.record()), "the identity's own record");
}

#[test]
fn an_unbound_wallet_and_an_identity_with_no_policy_are_unchanged() {
    let (s, _) = world(true);
    assert_eq!(ran(outcome(&s, &row10(), &signed(ZERO32, &lone(), &set(3)))), (0, 0), "an unbound wallet");
    let (s, _) = world(false);
    assert_eq!(ran(outcome(&s, &row10(), &signed(ZERO32, &w1(), &set(3)))), (0, 0), "no policy");
}

#[test]
fn a_bound_wallet_still_revokes_its_own_record() {
    let (s, k) = world(true);
    let revoke = Op::DelegationRevoke(DelegationRevoke {
        scope: k.scope,
        holder: k.holder,
        collection: k.collection,
        delegate: k.delegate,
        use_case: k.use_case,
        all_tokens: k.all_tokens,
        token_id: k.token_id,
    });
    let o = outcome(&s, &row10(), &signed(ZERO32, &w1(), &revoke));
    let TxOutcome::Executed(e) = o else { panic!("{o:?}") };
    assert_eq!((e.code, e.detail), (0, 0));
    let mut after = s.fork();
    after.apply(&e.diff).unwrap();
    assert!(!records::exists(&after, &k.record()).unwrap(), "the use case 1 record revoked");
}

#[test]
fn a_wallet_with_its_own_rules_is_refused_before_they_judge_it() {
    // W1 holds its own wallet rules (an AccountPolicy at its address) as
    // well: step 9 refuses its principal-zero airdrop delegation before
    // the wallet rules judge the signers.
    let (mut s, _) = world(true);
    let mut r = row9();
    let mut d = Definition::of(&r);
    chain_tx::passkeys::open(&mut d);
    chain_tx::wallet_rules::open(&mut d);
    d.ops.push((code::PROPOSAL_CREATE, 1));
    r.define(&d);
    assert!(r.wallet_policies() && r.bound_delegations_governed());
    let m0 = PolicyNode::new(node::MEMBER, vec![], vec![0]);
    let own = WalletPolicy::from_rules(
        vec![PolicyMember { kind: chain_tx::shared::MEMBER_WALLET, id: address_word(&w1().address()) }],
        vec![
            (class::MONEY, vec![m0.clone()]),
            (class::POLICY, vec![m0.clone()]),
            (class::RECOVERY, vec![m0.clone()]),
            (class::EVERYDAY, vec![m0]),
        ],
        10u128.pow(20),
        7,
    );
    chain_exec::wallet::put(&mut s, &w1().address(), &chain_exec::wallet::WalletRecord::first(own), false).unwrap();
    let refused = TxOutcome::Inadmissible(Reject::header(codes::SIGNER_THRESHOLD, 2));
    let bytes = signed(ZERO32, &w1(), &set(3));
    assert_eq!(outcome(&s, &r, &bytes), refused, "admission");
    assert_eq!(in_a_block(&s, &r, &bytes), refused, "in a block");
}

#[test]
fn a_record_set_before_the_policy_stays() {
    // W1 sets its own airdrop record while P has no policy; P then sets
    // one. Consensus never removes the record (the API's reader rule
    // leaves it out of P's answers); W1 can't set another.
    let (s, _) = world(false);
    let o = outcome(&s, &row10(), &signed(ZERO32, &w1(), &set(3)));
    let TxOutcome::Executed(e) = o else { panic!("{o:?}") };
    assert_eq!((e.code, e.detail), (0, 0));
    let mut after = s.fork();
    after.apply(&e.diff).unwrap();
    let k = delegations::set_key(
        chain_tx::ops::SCOPE_ADDRESS,
        address_word(&w1().address()),
        &DelegationSet {
            collection: ALL_COLLECTIONS,
            delegate: DELEGATE,
            use_case: 3,
            all_tokens: 1,
            token_id: ZERO32,
            expiry: 0,
        },
    );
    assert!(records::exists(&after, &k.record()).unwrap());
    let m0 = PolicyNode::new(node::MEMBER, vec![], vec![0]);
    let only_w1 = Policy::from_rules(
        vec![PolicyMember { kind: 1, id: address_word(&w1().address()) }],
        vec![(class::MONEY, vec![m0.clone()]), (class::POLICY, vec![m0])],
    );
    chain_exec::policy::put(&mut after, &P, &AccountPolicy { policy: only_w1, pending: None, seq: 0 }).unwrap();
    assert!(records::exists(&after, &k.record()).unwrap(), "the record stays");
    let again = Op::DelegationSet(DelegationSet {
        collection: ALL_COLLECTIONS,
        delegate: [0xd2; 20],
        use_case: 3,
        all_tokens: 1,
        token_id: ZERO32,
        expiry: 0,
    });
    let refused = TxOutcome::Inadmissible(Reject::header(codes::SIGNER_THRESHOLD, 2));
    assert_eq!(outcome(&after, &row10(), &signed(ZERO32, &w1(), &again)), refused);
}

#[test]
fn a_change_pending_counts_as_a_policy() {
    // The spec's pending-refused vector: P's AccountPolicy with a change
    // waiting is refused exactly as one in force.
    let (mut s, _) = world(true);
    let m0 = PolicyNode::new(node::MEMBER, vec![], vec![0]);
    let only_w1 = Policy::from_rules(
        vec![PolicyMember { kind: 1, id: address_word(&w1().address()) }],
        vec![(class::MONEY, vec![m0.clone()]), (class::POLICY, vec![m0])],
    );
    let pending = chain_exec::typed::PendingPolicy {
        kind: chain_exec::typed::PendingPolicy::WEAKENING,
        policy: only_w1.clone(),
        applies_at_ms: T0 + 86_400_000,
    };
    let rec = AccountPolicy { policy: only_w1, pending: Some(pending), seq: 1 };
    chain_exec::policy::put(&mut s, &P, &rec).unwrap();
    let refused = TxOutcome::Inadmissible(Reject::header(codes::SIGNER_THRESHOLD, 2));
    let bytes = signed(ZERO32, &w1(), &set(3));
    assert_eq!(outcome(&s, &row10(), &bytes), refused, "admission");
    assert_eq!(in_a_block(&s, &row10(), &bytes), refused, "in a block");
}

#[test]
fn a_wallets_own_997_never_moves_the_primary_address() {
    // The spec's primary vectors: P's primary address reads P's IDENTITY
    // records of use case 997 alone (`query::primary_address`), so a bound
    // wallet's own newer 997 record, set while it is still admitted (P with
    // no policy), leaves P's primary at its anchor.
    use chain_exec::delegations::query::primary_address;
    let (mut s, _) = world(false);
    let w2 = Wallet::from_seed(b"chain-exec bound delegations wallet 2");
    let pr = Principal { kind: 1, status: 1, anchor: w1().address(), wallets: 2, ..Principal::default() };
    typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
    let b = AddressBinding { principal_id: P, via: 7, index: 1, ..Default::default() };
    typed::put(&mut s, &keys::address_binding(&w2.address()), &b).unwrap();
    typed::put(&mut s, &keys::bound_at(&P, 1), &BoundAt { address: w2.address() }).unwrap();
    let t = T0 + 1_000;
    assert_eq!(primary_address(&s, &P, t), Ok(w1().address()), "the anchor");
    let own = Op::DelegationSet(DelegationSet {
        collection: ALL_COLLECTIONS,
        delegate: w2.address(),
        use_case: 997,
        all_tokens: 1,
        token_id: ZERO32,
        expiry: 0,
    });
    let o = outcome(&s, &row10(), &signed(ZERO32, &w1(), &own));
    let TxOutcome::Executed(e) = o else { panic!("{o:?}") };
    assert_eq!((e.code, e.detail), (0, 0), "no policy: admitted");
    let mut after = s.fork();
    after.apply(&e.diff).unwrap();
    assert_eq!(primary_address(&after, &P, t), Ok(w1().address()), "the wallet's own 997 moves nothing");
}

#[test]
fn rule_version_9_is_unchanged() {
    let (s, _) = world(true);
    assert!(!row9().bound_delegations_governed());
    for u in [1, 2, 3, 997] {
        assert_eq!(ran(outcome(&s, &row9(), &signed(ZERO32, &w1(), &set(u)))), (0, 0), "use case {u}");
    }
}
