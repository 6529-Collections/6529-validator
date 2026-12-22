//! P61 "6529 Approvals v2 on Ethereum: rule version 18" (proposed) in
//! execution, from signed bytes to state with section 6's fee step, under
//! the champions' preview at rule version 18 with the section opened over
//! it (`approvals::opened`, since row 18's entry leaves the gate shut), the gate
//! the contract's CREATE2 address:
//! - a contract wallet's own transfer, entry 0 of keyType 3 at principal
//!   zero: refused at step 8 (0x020F, entry 1) until a key wallet's
//!   APPROVAL_PROVE records its approval from the facts at H and G; then it
//!   executes and uses the approval, so the same bytes are refused at step
//!   8 again, before the nonce;
//! - a transfer whose handler fails still uses its approval;
//! - a contract wallet's PENDING_CLAIM, entry 0 of keyType 3 alone, takes
//!   the credit held for it: the envelope proves it with APPROVAL_SIGNER
//!   and the claim's own proof keeps that value;
//! - with co-signing open too (rule version 17), whose path every shared
//!   account transaction takes: a shared account's transfer with C, a
//!   member, as entry 0 of keyType 3 and a key wallet co-signing lands,
//!   uses its approval and proves C with APPROVAL_SIGNER;
//! - a contract wallet with its own rules (rule version 9) signing with
//!   keyType 3: its own address, member 0, meets MONEY alone and its
//!   transfer settles; run where MONEY needs a second key too, execution's
//!   own check refuses it, 0x0212, inadmissible;
//! - an approval past its end, another list's approval of the same
//!   transaction, and any approval while the Ethereum input is frozen
//!   count for nothing; frozen, APPROVAL_PROVE fails 0x1105;
//! - APPROVAL_PROVE without H's header held: 0x1101 at field 4, its fee
//!   charged, no record;
//! - each other place the rules let key type 3 sign, on a state where the
//!   operation's own rules pass, its approval on record as APPROVAL_PROVE
//!   leaves it: each lands, uses its approval and leaves its effect, and a
//!   block stop fails the test. C's entry 0 at principal zero on
//!   IDENTITY_EXIT, DELEGATION_REVOKE and DELEGATION_RENOUNCE; C's entry 0
//!   for S on NONCE_SKIP, POLICY_SET, RECOVERY_START and POLICY_CANCEL; C
//!   co-signing S's transfer and those four, each signed by K as entry 0
//!   (`cosign::resolve`); and C co-signing under a key wallet's own rules
//!   at principal zero, each operation of COSIGNER_ZERO_OPS
//!   (`wallet::resolve`);
//! - the one way to sign: a key signature for an approval signer refused
//!   0x021A at its item, as entry 0, a co-signer and in every other key
//!   role, also with the gate closed; an approval for a key signer refused
//!   0x2128 by APPROVAL_PROVE and 0x021B at its keyType-3 entry, for a
//!   version 1 Receivable and a champion's wallet's; within one list, the
//!   first entry for an address setting its way; a proof that marks
//!   its wallet before the approved transaction runs; an EIP-7702
//!   account's failed proof and a key's first use, which mark nothing and
//!   the key side; rule version 17, which reads no mark; a credit after a
//!   proof; and PROPOSAL_APPROVE writing a never-signed approver's key mark,
//!   so its APPROVAL_PROVE fails 0x2128, and refusing an approval signer's
//!   approval 0x220C.
//!
//! The own-transfer and failed-handler cases come from the first
//! Approvals proposal, at rule version 14, without its opt-in, identity
//! signer and carried code.

use std::cell::Cell;

use chain_exec::approvals::Side;
use chain_exec::delegations::{self, DelegationKey};
use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::tdh::{HeldLists, Lists};
use chain_exec::typed::{
    self, AccountPolicy, Delegation, EthAccount, EthApprovalProven, EthHeader, EthSlot, IdentityImport, Meta,
    PendingPolicy, Principal, TdhDay,
};
use chain_exec::wallet::{self, WalletRecord};
use chain_exec::{
    bindings, membership, money, policy, tx, Block, EntryOrdinal, Env, Executed, Fail, Params, TxOutcome,
};
use chain_state::keys::{self, HolderKind};
use chain_state::{records, State};
use chain_tx::approvals::{self as ap, ApprovalProve, ListEntry, APPROVALS_CONTRACT, KEY_TYPE_CONTRACT};
use chain_tx::codes::{self, Reject};
use chain_tx::envelope::{Admitted, SignedTx, Signers};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER, ROLE_JOINER, ROLE_MERGE_SOURCE, ROLE_SPONSOR};
use chain_tx::identity_extras::IdentityExit;
use chain_tx::merges::IdentityMerge;
use chain_tx::ops::{
    BalanceTransfer, DelegationRevoke, IdentityJoin, NonceSkip, Op, PendingClaim, PolicyCancel, ProposalApprove,
    ProposalCreate, CANCEL_WEAKENING, RECIPIENT_ADDRESS, SCOPE_ADDRESS,
};
use chain_tx::proposal_actions::{Action, ProposalCreate2};
use chain_tx::rules::Rules;
use chain_tx::shared::{class, node, Policy, PolicyMember, PolicyNode, MEMBER_WALLET};
use chain_tx::sig::{Native, SigError, Verifier};
use chain_tx::testing::Wallet;
use chain_tx::wallet_rules::{RecoveryStart2, WalletPolicy, ROLE_NEW_SIGNER};

const NETWORK: B32 = [0x7c; 32];
const T0: u64 = 1_800_000_000_000;
const ONE: u128 = 1_000_000_000_000_000_000;
/// The contract wallet, a Safe, and the transfers' recipient.
const C: [u8; 20] = [0xc0; 20];
const TO: [u8; 20] = [0x5e; 20];
/// A shared account of C and K.
const S: B32 = [0x5c; 32];
/// An identity of K and C.
const P: B32 = [0x9e; 32];
/// The collection of the delegations C made and that name it.
const COLLECTION: [u8; 20] = [0xd1; 20];
/// H, B and G, and the Safe proxy's code facts, as on Sepolia.
const H: u64 = 12_310_560;
const B: u64 = 12_310_550;
const G: u64 = 12_310_549;
const FACTS: u64 = 2_875_228_256;

fn rules() -> Rules {
    let r = Rules::champions_preview(NETWORK);
    let r = ap::opened(Rules { version: ap::RULE_VERSION, ..r }, APPROVALS_CONTRACT);
    assert!(ap::contract_wallets(&r) && ap::prove_open(&r) && r.accepts_rule_version(ap::RULE_VERSION));
    r
}

/// `rules` with co-signing opened first at rule version 17, as chain-tx's
/// approvals tests compose it (`cosign::opened`, its key's value set
/// directly), walletCosignFromRuleVersion 17: every shared account
/// transaction is on its path.
fn cosigning() -> Rules {
    let r = Rules::champions_preview(NETWORK);
    let r = chain_tx::cosign::opened(Rules { version: chain_tx::cosign::FROM_RULE_VERSION, ..r }, 17);
    let r = ap::opened(Rules { version: ap::RULE_VERSION, ..r }, APPROVALS_CONTRACT);
    assert!(r.wallet_cosign_open() && ap::contract_wallets(&r) && r.accepts_rule_version(ap::RULE_VERSION));
    r
}

fn cur() -> B32 {
    chain_tx::ids::asset_fake6529()
}

/// The key wallet that proves the facts and sends APPROVAL_PROVE.
fn prover() -> Wallet {
    Wallet::from_seed(b"rv20 approvals prover")
}

/// K, a key wallet: C's fellow member of S, and a second key in C's
/// stricter rules.
fn member() -> Wallet {
    Wallet::from_seed(b"rv20 approvals member")
}

fn m(i: u8) -> PolicyNode {
    PolicyNode::new(node::MEMBER, vec![], vec![i])
}

/// ALL [member 0, member 1].
fn both() -> Vec<PolicyNode> {
    vec![m(0), m(1), PolicyNode::new(node::ALL, vec![0, 1], vec![])]
}

/// ANY [member 0, member 1].
fn either() -> Vec<PolicyNode> {
    vec![m(0), m(1), PolicyNode::new(node::ANY, vec![0, 1], vec![])]
}

fn wallet_member(a: &[u8; 20]) -> PolicyMember {
    PolicyMember { kind: MEMBER_WALLET, id: address_word(a) }
}

/// S, a shared account of C and K, MONEY and POLICY ALL [C, K], holding
/// 1,000.
fn shared(s: &mut State, k: &Wallet) {
    let members = vec![wallet_member(&C), wallet_member(&k.address())];
    let pol = Policy::from_rules(members, vec![(class::MONEY, both()), (class::POLICY, both())]);
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(s, &keys::principal(&S), &sp).unwrap();
    policy::put(s, &S, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    money::credit(s, HolderKind::Principal, &S, &cur(), 1_000 * ONE).unwrap();
}

/// C's own rules (rule version 9) in force on `s`: `members`, C's own
/// address first, MONEY and POLICY by `nodes`, no EVERYDAY rule.
fn put_c_rules(s: &mut State, members: &[[u8; 20]], nodes: Vec<PolicyNode>) {
    let members = members.iter().map(wallet_member).collect();
    let pol = WalletPolicy::from_rules(members, vec![(class::MONEY, nodes.clone()), (class::POLICY, nodes)], 0, 7);
    wallet::put(s, &C, &WalletRecord::first(pol), false).unwrap();
}

/// The import done; C's and the prover's address accounts holding 1,000
/// each.
fn world() -> State {
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    for holder in [address_word(&C), prover().key_id()] {
        money::credit(&mut s, HolderKind::Address, &holder, &cur(), 1_000 * ONE).unwrap();
    }
    s
}

fn header(key_type: u8, key_id: B32, nonce: u64) -> TxHeader {
    TxHeader {
        rule_version: ap::RULE_VERSION,
        principal: ZERO32,
        key_type,
        key_id,
        nonce,
        not_before: T0,
        expires_at: T0 + 60_000,
        fee_mode: 3,
        max_fee: 20 * ONE,
        max_work: 3_000_000,
        ..TxHeader::default()
    }
}

/// C's own transfer of `amount` to TO at `nonce`: entry 0 of keyType 3
/// alone, its `sig` and `proof` empty.
fn transfer(amount: u128, nonce: u64) -> SignedTx {
    transfer_of(&C, amount, nonce)
}

/// `transfer` from wallet `w`'s own account.
fn transfer_of(w: &[u8; 20], amount: u128, nonce: u64) -> SignedTx {
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: cur(),
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: [0; 32],
    });
    let entry0 = SigEntry { role: 0, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: vec![] };
    SignedTx {
        network_id: NETWORK,
        header: header(KEY_TYPE_CONTRACT, address_word(w), nonce),
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![entry0],
    }
}

/// The id C approves for `t` with the list `list`, and its changeId.
fn approval(t: &SignedTx, list: &[ListEntry]) -> (B32, B32) {
    let id = ap::approval_id(&t.tx_id().unwrap(), &ap::signers_hash(list));
    (id, ap::change_id(1, &id))
}

/// C's transfer's own list: entry 0 of keyType 3, C.
fn own() -> [ListEntry; 1] {
    [ListEntry::new(0, KEY_TYPE_CONTRACT, C)]
}

/// The facts the prover's 0x0D01 and 0x0D02 steps leave: H's header before
/// approvalFactsUntil, the contract's word for `change` at H, made in B by
/// a Safe, and C's account with code at G.
fn put_facts(s: &mut State, change: &B32) {
    put_facts_of(s, &C, change, FACTS);
}

/// `put_facts` for wallet `w`, the word's code facts `facts`.
fn put_facts_of(s: &mut State, w: &[u8; 20], change: &B32, facts: u64) {
    let header = EthHeader { timestamp: ap::APPROVAL_FACTS_UNTIL - 1, ..EthHeader::default() };
    typed::put(s, &keys::eth_header(H), &header).unwrap();
    let slot = keys::eth_slot(H, &APPROVALS_CONTRACT, &ap::prove_slot(w, &NETWORK, change));
    typed::put(s, &slot, &EthSlot { proven: 1, word: ap::word(B, facts), expires_ms: u64::MAX }).unwrap();
    let account = EthAccount { exists: 1, code_hash: [0x77; 32], expires_ms: u64::MAX, ..EthAccount::default() };
    typed::put(s, &keys::eth_account(G, w), &account).unwrap();
}

/// APPROVAL_PROVE of C's approval of `id`, by the prover for its own
/// account at `nonce`.
fn prove(id: &B32, nonce: u64) -> Vec<u8> {
    prove_of(&C, id, nonce)
}

/// `prove` of wallet `w`'s approval.
fn prove_of(w: &[u8; 20], id: &B32, nonce: u64) -> Vec<u8> {
    let k = prover();
    let op = Op::ApprovalProve(ApprovalProve { wallet: *w, kind: 1, id: *id, number: H, code_at: G });
    let mut t = SignedTx {
        network_id: NETWORK,
        header: header(1, k.key_id(), nonce),
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    t.signatures = vec![k.entry(&t.tx_id().unwrap())];
    t.encode().unwrap()
}

fn block() -> Block {
    Block { height: 9, time_ms: T0 + 1_000 }
}

/// Steps 1 to 10 with section 6's fee step at rule version 1's base fees.
fn charged(s: &State, rules: &Rules, bytes: &[u8]) -> Result<Executed, Reject> {
    charged_in(s, rules, &HeldLists::new(), bytes)
}

/// `charged` with the TDH lists `held`.
fn charged_in(s: &State, rules: &Rules, held: &HeldLists, bytes: &[u8]) -> Result<Executed, Reject> {
    let (adm, signers, listed) = match tx::admit_listed(s, bytes, rules, &block(), &Native) {
        Ok(x) => x,
        Err(Fail::Rule(r)) => return Err(r),
        Err(Fail::Stop(e)) => panic!("{e}"),
    };
    run_admitted_in(s, rules, held, &adm, &signers, &listed)
}

/// Steps 9 and 10 of a transaction admission passed, run on `s` as a
/// block runs them, through `tx::execute_charged_in` with step 8's list
/// (`tx::admit_listed`).
fn run_admitted(
    s: &State,
    rules: &Rules,
    adm: &Admitted,
    signers: &Signers,
    listed: &[ListEntry],
) -> Result<Executed, Reject> {
    run_admitted_in(s, rules, &HeldLists::new(), adm, signers, listed)
}

/// `run_admitted` with the TDH lists `held`.
fn run_admitted_in(
    s: &State,
    rules: &Rules,
    held: &HeldLists,
    adm: &Admitted,
    signers: &Signers,
    listed: &[ListEntry],
) -> Result<Executed, Reject> {
    let fee_rules = FeeRules::v1();
    let base = vec![(1, 160_000_000_000_000), (2, 1_600_000_000_000)];
    let fees = BlockFees { fee_rules: &fee_rules, base_fees: base, ru_so_far: 0, proposer: ([0xb0; 32], [0xb1; 32]) };
    let step = FeeStep::new(&fees, signers.fee_allowance, rules);
    let params = Params::new(rules.clone());
    let env = Env { block: block(), params: &params, tdh: held, entry_ordinal: &EntryOrdinal::new() };
    let rosters = &chain_exec::consensus::NoRosters;
    match tx::execute_charged_in(s, &env, rosters, adm, &signers.cosigners, listed, &step).unwrap() {
        TxOutcome::Executed(e) => Ok(e),
        TxOutcome::Inadmissible(r) => Err(r),
    }
}

/// `bytes` executed on `s`, whatever its handler did, the diff applied.
fn executed(s: &mut State, rules: &Rules, bytes: &[u8]) -> Executed {
    let e = charged(s, rules, bytes).unwrap();
    s.apply(&e.diff).unwrap();
    e
}

/// `bytes` executed with its handler's success, the diff applied.
fn lands(s: &mut State, rules: &Rules, bytes: &[u8]) {
    let e = executed(s, rules, bytes);
    assert_eq!((e.code, e.detail), (0, 0));
}

fn no_approval() -> Result<(), Reject> {
    Err(Reject::signatures(codes::CONTRACT_PROOF_INVALID, 1))
}

fn proven(s: &State, change: &B32) -> Option<EthApprovalProven> {
    let k = keys::eth_approval_proven(&C, change);
    records::exists(s, &k).unwrap().then(|| typed::get(s, &k).unwrap())
}

/// A transfer of `amount` to TO.
fn pay(amount: u128) -> Op {
    Op::BalanceTransfer(BalanceTransfer {
        asset_id: cur(),
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: [0; 32],
    })
}

/// `op` for `principal` at `nonce` with C's entry 0 of keyType 3 and, when
/// given, `k` co-signing; and the list C approves.
fn by_c(principal: B32, op: &Op, nonce: u64, k: Option<&Wallet>) -> (SignedTx, Vec<ListEntry>) {
    let entry0 = SigEntry { role: 0, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: vec![] };
    let mut t = SignedTx {
        network_id: NETWORK,
        header: TxHeader { principal, ..header(KEY_TYPE_CONTRACT, address_word(&C), nonce) },
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![entry0],
    };
    let mut list = vec![ListEntry::new(0, KEY_TYPE_CONTRACT, C)];
    if let Some(k) = k {
        let id = t.tx_id().unwrap();
        t.signatures.push(k.cosigner_entry(&id));
        list.push(ListEntry::new(ROLE_COSIGNER, 1, k.address()));
    }
    (t, list)
}

/// `op` for `principal` at `nonce` with key wallet `k`'s entry 0 and C
/// co-signing with keyType 3, its carried address; and the list C
/// approves.
fn with_c(k: &Wallet, principal: B32, op: &Op, nonce: u64) -> (SignedTx, Vec<ListEntry>) {
    let mut t = SignedTx {
        network_id: NETWORK,
        header: TxHeader { principal, ..header(1, k.key_id(), nonce) },
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let c = SigEntry { role: ROLE_COSIGNER, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: C.to_vec() };
    t.signatures = vec![k.entry(&t.tx_id().unwrap()), c];
    (t, vec![ListEntry::new(0, 1, k.address()), ListEntry::new(ROLE_COSIGNER, KEY_TYPE_CONTRACT, C)])
}

/// C's approval of `t` with `list` on record, live for a lifetime, as
/// APPROVAL_PROVE leaves it; its changeId.
fn approve(s: &mut State, t: &SignedTx, list: &[ListEntry]) -> B32 {
    let (_, change) = approval(t, list);
    let expires_ms = block().time_ms + ap::ETH_APPROVAL_LIFETIME_MS;
    let rec = EthApprovalProven { expires_ms, number: H, eth_block: B, code_at: G, facts: FACTS };
    typed::put(s, &keys::eth_approval_proven(&C, &change), &rec).unwrap();
    change
}

/// The transaction, C's approval of its list on record, admitted and
/// executed with its handler's success, the diff applied: its approval is
/// used. A block stop fails here.
fn lands_approved(s: &mut State, r: &Rules, (t, list): (SignedTx, Vec<ListEntry>)) {
    let change = approve(s, &t, &list);
    let op = t.op_type;
    let e = charged(s, r, &t.encode().unwrap()).unwrap_or_else(|e| panic!("0x{op:04x}: {e:?}"));
    s.apply(&e.diff).unwrap();
    assert_eq!((e.code, e.detail), (0, 0), "0x{op:04x}");
    assert_eq!(proven(s, &change), None, "0x{op:04x}: its approval used");
}

/// The kind of the change waiting on account `p`'s policy.
fn waiting(s: &State, p: &B32) -> Option<u8> {
    policy::record(s, p).unwrap().and_then(|r| r.pending).map(|x| x.kind)
}

/// The kind of the change waiting on wallet `w`'s own rules.
fn waiting_on(s: &State, w: &[u8; 20]) -> Option<u8> {
    wallet::record(s, w).unwrap().and_then(|r| r.pending).map(|x| x.kind)
}

/// The record of `holder`'s delegation to `delegate` in COLLECTION, use
/// case 2, every token.
fn delegation(holder: B32, delegate: [u8; 20]) -> DelegationKey {
    DelegationKey {
        scope: SCOPE_ADDRESS,
        holder,
        collection: COLLECTION,
        delegate,
        use_case: 2,
        all_tokens: 1,
        token_id: ZERO32,
    }
}

fn revoke_of(k: &DelegationKey) -> DelegationRevoke {
    DelegationRevoke {
        scope: k.scope,
        holder: k.holder,
        collection: k.collection,
        delegate: k.delegate,
        use_case: k.use_case,
        all_tokens: k.all_tokens,
        token_id: k.token_id,
    }
}

/// The Safe's exact appointment, from its approval intent through the
/// proof handler to the charged transaction and the record it leaves.
/// Synthetic ETH facts stand in for Ethereum. The relayer envelope is
/// outside this test. Entry 0 of the Safe itself carries no signature.
#[test]
fn a_safe_approval_appoints_only_the_intended_delegate_once() {
    let mut r = joint_delegate_rules();
    r.approvals_contract = APPROVALS_CONTRACT;
    run_safe_appointment(r);
}

#[test]
fn a_safe_rotates_its_signer_in_the_combined_preview() {
    check_rotation(Rules::rule19_preview(NETWORK));
    check_rotation(Rules::rule19_devnet(NETWORK));
}

fn check_rotation(mut r: Rules) {
    assert_eq!(r.approvals_contract, [0; 20]);
    r.approvals_contract = APPROVALS_CONTRACT;
    run_safe_appointment(r);
}

fn run_safe_appointment(r: Rules) {
    use chain_exec::{approvals, handlers::Cx, meter::Meter, wallet_delegates, Signer};
    use chain_tx::wallet_delegates::{self as wd, WalletDelegateSet};

    assert!(wd::signs(&r) && ap::prove_open(&r));
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    money::credit(&mut s, HolderKind::Address, &address_word(&C), &r.currency_asset, 1000 * ONE).unwrap();
    let appoint = |delegate, nonce| {
        let op = Op::WalletDelegateSet(WalletDelegateSet { delegate });
        SignedTx {
            network_id: r.network_id,
            header: TxHeader {
                rule_version: r.version,
                nonce_lane: 15,
                ..header(KEY_TYPE_CONTRACT, address_word(&C), nonce)
            },
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![SigEntry { role: 0, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: vec![] }],
        }
    };
    let intended = appoint(TO, 0);
    let bytes = intended.encode().unwrap();
    if r.joint_19() {
        let mut prior = intended.clone();
        prior.network_id = NETWORK;
        assert_ne!(prior.tx_id().unwrap(), intended.tx_id().unwrap());
        assert!(charged(&s, &r, &prior.encode().unwrap()).is_err());
    }
    let other = appoint([8; 20], 0);
    let (id, change) = approval(&intended, &own());
    assert_ne!(approval(&other, &own()), (id, change));
    assert_eq!(charged(&s, &r, &bytes).map(|_| ()), no_approval());
    let cx = Cx {
        header: &TxHeader { rule_version: r.version, ..header(1, address_word(&[4; 20]), 0) },
        tx_id: &[5; 32],
        signer: &Signer::PreIdentity { address: [4; 20] },
        block: &block(),
        params: &Params::new(r.clone()),
        tdh: &HeldLists::new(),
        rosters: &chain_exec::consensus::NoRosters,
        meter: &Meter::unlimited(),
        fee: None,
        entry_ordinal: &EntryOrdinal::new(),
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let facts = |st: &mut State, change: &B32| {
        if r.network_id == chain_tx::ids::NETWORK_ID_CHAIN_1 {
            joint_facts_of(st, &C, change, FACTS);
        } else {
            assert_eq!(r.network_id, NETWORK);
            put_facts(st, change);
        }
    };
    let request = ApprovalProve { wallet: C, kind: 1, id, number: H, code_at: G };
    assert!(matches!(approvals::prove(&mut s, &cx, &request), Err(Fail::Rule(_))));
    assert!(proven(&s, &change).is_none());
    facts(&mut s, &change);
    approvals::prove(&mut s, &cx, &request).unwrap();
    assert_eq!(
        proven(&s, &change),
        Some(EthApprovalProven {
            expires_ms: block().time_ms + ap::ETH_APPROVAL_LIFETIME_MS,
            number: H,
            eth_block: B,
            code_at: G,
            facts: FACTS
        })
    );
    assert_eq!(charged(&s, &r, &other.encode().unwrap()).map(|_| ()), no_approval());
    assert_eq!(wallet_delegates::record(&s, &C).unwrap(), None);
    lands(&mut s, &r, &bytes);
    let observed = wallet_delegates::record(&s, &C).unwrap().unwrap();
    assert_eq!((observed.delegate, observed.seq), (TO, 1));
    assert_eq!(proven(&s, &change), None);
    assert_eq!(charged(&s, &r, &bytes).map(|_| ()), no_approval());

    // Rotation, removal and reappointment cannot revive an earlier term,
    // even when the same address returns.
    for (nonce, delegate) in [(1, [8; 20]), (2, [0; 20]), (3, TO)] {
        let tx = appoint(delegate, nonce);
        let (id, change) = approval(&tx, &own());
        let raw = tx.encode().unwrap();
        assert_eq!(charged(&s, &r, &raw).map(|_| ()), no_approval());
        facts(&mut s, &change);
        approvals::prove(&mut s, &cx, &ApprovalProve { wallet: C, kind: 1, id, number: H, code_at: G }).unwrap();
        lands(&mut s, &r, &raw);
        let rec = wallet_delegates::record(&s, &C).unwrap().unwrap();
        assert_eq!((rec.delegate, rec.seq), (delegate, nonce + 1));
        assert!(!wallet_delegates::term_holds(&s, &C, 1).unwrap());
        assert!(wallet_delegates::term_holds(&s, &C, nonce + 1).unwrap());
        assert_eq!(wallet_delegates::wallet_delegate(&s, &r, &C).unwrap(), (delegate != [0; 20]).then_some(delegate));
        assert!(proven(&s, &change).is_none());
    }
    // An identity now lists this Safe in its policy and in a pending
    // change. Its own approval still gets the Safe out. The separate
    // appointment remains the Safe's to manage.
    let anchor = [0x21; 20];
    let pr = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, anchor, ..Default::default() };
    typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
    for w in [anchor, C] {
        membership::bind(&mut s, &P, &w, membership::VIA_JOINED, 0, 1, false).unwrap();
    }
    let own_policy = Policy::from_rules(
        vec![wallet_member(&anchor), wallet_member(&C)],
        vec![(class::MONEY, either()), (class::POLICY, either())],
    );
    let pending = PendingPolicy { kind: PendingPolicy::WEAKENING, policy: own_policy.clone(), applies_at_ms: u64::MAX };
    policy::put(&mut s, &P, &AccountPolicy { policy: own_policy, pending: Some(pending), seq: 1 }).unwrap();
    let op = Op::IdentityExit(IdentityExit { from: P });
    let exit = SignedTx {
        header: TxHeader { nonce_lane: 0, ..intended.header.clone() },
        op_type: op.code(),
        body: op.to_value(),
        ..intended
    };
    let raw = exit.encode().unwrap();
    let (id, change) = approval(&exit, &own());
    assert_eq!(charged(&s, &r, &raw).map(|_| ()), no_approval());
    facts(&mut s, &change);
    approvals::prove(&mut s, &cx, &ApprovalProve { wallet: C, kind: 1, id, number: H, code_at: G }).unwrap();
    lands(&mut s, &r, &raw);
    assert_eq!(bindings::binding_of(&s, &C).unwrap(), None);
    assert_eq!(bindings::bound_wallets(&s, &P).unwrap(), vec![anchor]);
    assert_eq!(wallet_delegates::wallet_delegate(&s, &r, &C).unwrap(), Some(TO));
    assert!(proven(&s, &change).is_none());
    assert!(charged(&s, &r, &raw).is_err());
    // The current delegate can give up this authority even while
    // Ethereum input is frozen. Neither a former delegate nor a replay
    // can change the sequence. Test the handler with a known signer.
    let frozen = Params::new(Rules { eth_input_frozen: 1, ..r.clone() });
    let resign = |state: &mut State, address: [u8; 20]| {
        let h = TxHeader { rule_version: r.version, ..header(1, address_word(&address), 0) };
        let signer = Signer::PreIdentity { address };
        let resign_cx = Cx { header: &h, signer: &signer, params: &frozen, ..cx };
        wallet_delegates::renounce(state, &resign_cx, &wd::WalletDelegateRenounce { wallet: C })
    };
    let reject = || Err(Fail::Rule(Reject::field(wd::NOT_DELEGATE, 1, 0)));
    let before = s.roots();
    assert_eq!(resign(&mut s, [8; 20]), reject());
    assert_eq!(s.roots(), before);
    assert_eq!(resign(&mut s, TO), Ok(()));
    let end = wallet_delegates::record(&s, &C).unwrap().unwrap();
    assert_eq!((end.delegate, end.seq), ([0; 20], 5));
    let after = s.roots();
    assert_eq!(resign(&mut s, TO), reject());
    assert_eq!(s.roots(), after);
}

#[test]
fn a_contract_wallets_own_transfer_by_its_proven_approval() {
    let r = rules();
    let mut s = world();
    let t = transfer(10 * ONE, 0);
    let raw = t.encode().unwrap();
    // No approval on record: step 8, 0x020F at entry 0, inadmissible.
    assert_eq!(charged(&s, &r, &raw).map(|_| ()), no_approval());
    // The prover records it from the facts at H and G.
    let (id, change) = approval(&t, &own());
    put_facts(&mut s, &change);
    lands(&mut s, &r, &prove(&id, 0));
    let rec = proven(&s, &change).unwrap();
    let end = block().time_ms + ap::ETH_APPROVAL_LIFETIME_MS;
    assert_eq!(rec, EthApprovalProven { expires_ms: end, number: H, eth_block: B, code_at: G, facts: FACTS });
    // A second proof while it is live writes nothing and succeeds.
    let again = executed(&mut s, &r, &prove(&id, 1));
    assert_eq!((again.code, proven(&s, &change)), (0, Some(rec)));
    // Now the transfer executes, from C's own account, and uses it.
    let before = money::balance(&s, HolderKind::Address, &address_word(&C), &cur()).unwrap();
    lands(&mut s, &r, &raw);
    let after = money::balance(&s, HolderKind::Address, &address_word(&C), &cur()).unwrap();
    assert!(after <= before - 10 * ONE, "{before} {after}");
    assert_eq!(proven(&s, &change), None);
    // The envelope proved C with APPROVAL_SIGNER, `09 04 00 02 02`; the
    // prover, a key wallet, at version 1.
    let receivable = |w: &[u8; 20]| chain_state::state::StateView::get(&s, &keys::receivable(w)).unwrap();
    assert_eq!(receivable(&C), Some(vec![0x09, 0x04, 0x00, 0x02, 0x02]));
    assert_eq!(chain_exec::approvals::is_approval_signer(&s, &C), Ok(true));
    let key = prover().key_id();
    let key = chain_tx::hash::word_address(&key).unwrap();
    assert_eq!(receivable(&key), Some(records::encode_value(keys::family::RECEIVABLE, vec![]).unwrap()));
    // The same bytes again: no approval on record, step 8 before the nonce.
    assert_eq!(charged(&s, &r, &raw).map(|_| ()), no_approval());
}

#[test]
fn a_transfer_whose_handler_fails_still_uses_its_approval() {
    let r = rules();
    let mut s = world();
    let t = transfer(5_000 * ONE, 0);
    let (id, change) = approval(&t, &own());
    put_facts(&mut s, &change);
    lands(&mut s, &r, &prove(&id, 0));
    let e = executed(&mut s, &r, &t.encode().unwrap());
    assert_ne!(e.code, 0, "more than C holds");
    assert_eq!(proven(&s, &change), None);
    assert_eq!(charged(&s, &r, &t.encode().unwrap()).map(|_| ()), no_approval());
}

/// A contract wallet's PENDING_CLAIM (rule version 18). The prover's
/// transfer to C, which has never signed, is held for it, the prover's
/// first held credit. C's claim, entry 0 of keyType 3 alone, approved and
/// proven as its transfer is, takes it: step 9 reads its items for C's
/// address, the envelope proves C with APPROVAL_SIGNER, the claim's own
/// proof keeps that value, and the total, less the fee, lands on C's
/// address.
#[test]
fn a_contract_wallets_claim_takes_its_held_credit() {
    let r = rules();
    let mut s = world();
    let k = prover();
    let send = Op::BalanceTransfer(BalanceTransfer {
        asset_id: cur(),
        amount: 100 * ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&C),
        memo: [0; 32],
    });
    let mut t = SignedTx {
        network_id: NETWORK,
        header: header(1, k.key_id(), 0),
        op_type: send.code(),
        op_version: 1,
        body: send.to_value(),
        signatures: vec![],
    };
    t.signatures = vec![k.entry(&t.tx_id().unwrap())];
    lands(&mut s, &r, &t.encode().unwrap());
    let held = chain_tx::ids::pending_id(&k.key_id(), 0);
    assert!(records::exists(&s, &keys::pending(&held)).unwrap(), "held for C");
    assert!(!records::exists(&s, &keys::receivable(&C)).unwrap(), "C has never signed");
    // C's claim, approved and proven.
    let op = Op::PendingClaim(PendingClaim { pending_ids: vec![held] });
    let entry0 = SigEntry { role: 0, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: vec![] };
    let claim = SignedTx {
        network_id: NETWORK,
        header: header(KEY_TYPE_CONTRACT, address_word(&C), 0),
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![entry0],
    };
    let (id, change) = approval(&claim, &own());
    put_facts(&mut s, &change);
    lands(&mut s, &r, &prove(&id, 1));
    let before = money::balance(&s, HolderKind::Address, &address_word(&C), &cur()).unwrap();
    lands(&mut s, &r, &claim.encode().unwrap());
    let after = money::balance(&s, HolderKind::Address, &address_word(&C), &cur()).unwrap();
    assert!(after > before && after <= before + 100 * ONE, "{before} {after}");
    assert!(!records::exists(&s, &keys::pending(&held)).unwrap(), "claimed");
    assert_eq!(proven(&s, &change), None, "its approval used");
    let receivable = chain_state::state::StateView::get(&s, &keys::receivable(&C)).unwrap();
    assert_eq!(receivable, Some(vec![0x09, 0x04, 0x00, 0x02, 0x02]));
    assert_eq!(chain_exec::approvals::is_approval_signer(&s, &C), Ok(true));
}

/// A shared account's transfer with a contract wallet as entry 0, at rule
/// version 18 with co-signing open, on whose path it is: C, a member,
/// signs entry 0 with keyType 3 and K co-signs, for S's ALL [C, K].
/// Execution finds entry 0's key, keyId's address, as step 8 did, so its
/// co-signing check counts C as admission's does: the transfer lands at
/// TO, uses its approval and proves C with APPROVAL_SIGNER, and the same
/// bytes are refused at step 8 again.
#[test]
fn a_shared_accounts_transfer_with_a_contract_wallet_as_entry_0_on_co_signings_path() {
    let r = cosigning();
    let mut s = world();
    let k = member();
    shared(&mut s, &k);
    let mut t = transfer(10 * ONE, 0);
    t.header.principal = S;
    let tx_id = t.tx_id().unwrap();
    t.signatures.push(k.cosigner_entry(&tx_id));
    let raw = t.encode().unwrap();
    assert_eq!(charged(&s, &r, &raw).map(|_| ()), no_approval());
    // The list C approves: entry 0, C of keyType 3, then K's co-signature.
    let list = [ListEntry::new(0, KEY_TYPE_CONTRACT, C), ListEntry::new(ROLE_COSIGNER, 1, k.address())];
    let (id, change) = approval(&t, &list);
    put_facts(&mut s, &change);
    lands(&mut s, &r, &prove(&id, 0));
    let before = money::balance(&s, HolderKind::Principal, &S, &cur()).unwrap();
    lands(&mut s, &r, &raw);
    let after = money::balance(&s, HolderKind::Principal, &S, &cur()).unwrap();
    assert!(after <= before - 10 * ONE, "{before} {after}");
    assert_eq!(money::balance(&s, HolderKind::Address, &address_word(&TO), &cur()).unwrap(), 10 * ONE);
    assert_eq!(proven(&s, &change), None, "its approval used");
    assert_eq!(chain_exec::approvals::is_approval_signer(&s, &C), Ok(true));
    assert_eq!(charged(&s, &r, &raw).map(|_| ()), no_approval());
}

/// A contract wallet with its own rules (rule version 9; an EIP-7702
/// account may hold them) signing with keyType 3, its approval proven.
/// Execution finds entry 0's key, keyId's address, as step 8 did, and
/// reaches C's rule check: admitted where C's own address, member 0, meets
/// MONEY alone, then run where MONEY needs K too, execution's own check
/// refuses it, 0x0212, inadmissible. Where it was admitted it settles and
/// uses its approval.
#[test]
fn a_contract_wallet_with_its_own_rules_reaches_its_rule_check() {
    let r = rules();
    let mut s = world();
    put_c_rules(&mut s, &[C], vec![m(0)]);
    let t = transfer(10 * ONE, 0);
    let raw = t.encode().unwrap();
    let (id, change) = approval(&t, &own());
    put_facts(&mut s, &change);
    lands(&mut s, &r, &prove(&id, 0));
    let (adm, signers, listed) = tx::admit_listed(&s, &raw, &r, &block(), &Native).expect("admitted");
    let mut stricter = s.fork();
    put_c_rules(&mut stricter, &[C, member().address()], both());
    let threshold = Reject::signatures(codes::SIGNER_THRESHOLD, 0);
    assert_eq!(run_admitted(&stricter, &r, &adm, &signers, &listed).map(|e| e.code), Err(threshold));
    let before = money::balance(&s, HolderKind::Address, &address_word(&C), &cur()).unwrap();
    lands(&mut s, &r, &raw);
    let after = money::balance(&s, HolderKind::Address, &address_word(&C), &cur()).unwrap();
    assert!(after <= before - 10 * ONE, "{before} {after}");
    assert_eq!(proven(&s, &change), None, "its approval used");
}

/// What counts for nothing at step 8: a record past its end, another
/// list's approval of the same transaction, and any record while the
/// input is frozen, when APPROVAL_PROVE fails too.
#[test]
fn what_counts_for_nothing() {
    let r = rules();
    let t = transfer(10 * ONE, 0);
    let raw = t.encode().unwrap();
    let (_, change) = approval(&t, &own());
    let rec = |expires_ms| EthApprovalProven { expires_ms, number: H, eth_block: B, code_at: G, facts: FACTS };
    let with = |change: &B32, expires_ms: u64| {
        let mut s = world();
        typed::put(&mut s, &keys::eth_approval_proven(&C, change), &rec(expires_ms)).unwrap();
        s
    };
    let now = block().time_ms;
    assert!(charged(&with(&change, now + 1), &r, &raw).is_ok(), "live");
    assert_eq!(charged(&with(&change, now), &r, &raw).map(|_| ()), no_approval(), "at its end");
    // The same transaction with a key wallet co-signing: another list,
    // another signersHash, another changeId.
    let other = [ListEntry::new(0, KEY_TYPE_CONTRACT, C), ListEntry::new(2, 1, [0x11; 20])];
    let (_, other_change) = approval(&t, &other);
    assert_ne!(other_change, change);
    assert_eq!(charged(&with(&other_change, now + 1), &r, &raw).map(|_| ()), no_approval());
    // Frozen: the live record counts for nothing, and no proof runs.
    let frozen = Rules { eth_input_frozen: 1, ..rules() };
    assert_eq!(charged(&with(&change, now + 1), &frozen, &raw).map(|_| ()), no_approval());
    let mut s = world();
    put_facts(&mut s, &change);
    let (id, _) = approval(&t, &own());
    let e = executed(&mut s, &frozen, &prove(&id, 0));
    assert_eq!((e.code, e.detail), (codes::INPUT_FROZEN, 0));
    assert_eq!(proven(&s, &change), None);
}

/// APPROVAL_PROVE whose facts the chain doesn't hold fails in its handler,
/// paid for, and writes no record: H's header not held (0x1101, field 4).
#[test]
fn a_proof_without_its_facts_fails_and_is_paid_for() {
    let r = rules();
    let mut s = world();
    let t = transfer(10 * ONE, 0);
    let (id, change) = approval(&t, &own());
    let before = money::balance(&s, HolderKind::Address, &prover().key_id(), &cur()).unwrap();
    let e = executed(&mut s, &r, &prove(&id, 0));
    assert_eq!((e.code, e.detail), (codes::STALE_REFERENCE, 4 << 16));
    assert_eq!(proven(&s, &change), None);
    let after = money::balance(&s, HolderKind::Address, &prover().key_id(), &cur()).unwrap();
    assert!(after < before, "its fee charged");
}

/// A contract wallet's entry 0 at principal zero on the operations of its
/// own address account besides a transfer and a claim (`OWN_OPS`): C
/// leaves P, an identity of K and C, then revokes the delegation it made
/// and renounces the one that names it. Each lands, uses its approval and
/// leaves its effect.
#[test]
fn a_contract_wallets_exit_revoke_and_renounce() {
    let r = cosigning();
    let mut s = world();
    let k = member();
    let pr =
        Principal { kind: Principal::PERSON, status: Principal::ACTIVE, anchor: k.address(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&P), &pr).unwrap();
    for w in [k.address(), C] {
        membership::bind(&mut s, &P, &w, membership::VIA_JOINED, 0, 1, false).unwrap();
    }
    // C's delegation to K, and K's naming C, each set on the chain.
    let (made, naming) = (delegation(address_word(&C), k.address()), delegation(k.key_id(), C));
    let expiry = T0 / 1_000 + 3_600;
    for (key, set_by) in [(&made, C), (&naming, k.address())] {
        let d = Delegation { expiry, source: Delegation::SET, set_height: 1, set_by, ..Delegation::default() };
        delegations::write_new(&mut s, key, &d).unwrap();
    }
    lands_approved(&mut s, &r, by_c(ZERO32, &Op::IdentityExit(IdentityExit { from: P }), 0, None));
    assert!(bindings::binding_of(&s, &C).unwrap().is_none(), "C has left P");
    assert!(bindings::binding_of(&s, &k.address()).unwrap().is_some(), "K stays");
    assert!(delegations::get(&s, &made).unwrap().is_some());
    lands_approved(&mut s, &r, by_c(ZERO32, &Op::DelegationRevoke(revoke_of(&made)), 1, None));
    assert_eq!(delegations::get(&s, &made).unwrap(), None, "revoked");
    assert!(delegations::get(&s, &naming).unwrap().is_some());
    lands_approved(&mut s, &r, by_c(ZERO32, &Op::DelegationRenounce(revoke_of(&naming)), 2, None));
    assert_eq!(delegations::get(&s, &naming).unwrap(), None, "renounced");
}

/// A shared account's operations besides a transfer (`MEMBER_OPS`) with a
/// member contract wallet as entry 0, on co-signing's path: C signs with
/// keyType 3 and K co-signs, so S's rule, ALL [C, K] for MONEY, POLICY
/// and RECOVERY, is met. A POLICY_SET that eases MONEY waits,
/// POLICY_CANCEL takes it back, RECOVERY_START waits, and NONCE_SKIP moves
/// S's namespace on. Each lands, uses its approval and leaves its effect.
#[test]
fn a_shared_accounts_other_operations_by_a_contract_wallet() {
    let r = cosigning();
    let mut s = world();
    let k = member();
    shared(&mut s, &k);
    let members = vec![wallet_member(&C), wallet_member(&k.address())];
    let s_policy = |money| {
        let classes = vec![(class::MONEY, money), (class::POLICY, both()), (class::RECOVERY, both())];
        Policy::from_rules(members.clone(), classes)
    };
    policy::put(&mut s, &S, &AccountPolicy { policy: s_policy(both()), pending: None, seq: 0 }).unwrap();
    lands_approved(&mut s, &r, by_c(S, &Op::PolicySet(s_policy(either())), 0, Some(&k)));
    assert_eq!(waiting(&s, &S), Some(PendingPolicy::WEAKENING));
    let cancel = Op::PolicyCancel(PolicyCancel { kind: CANCEL_WEAKENING, proposal_id: ZERO32 });
    lands_approved(&mut s, &r, by_c(S, &cancel, 1, Some(&k)));
    assert_eq!(waiting(&s, &S), None);
    lands_approved(&mut s, &r, by_c(S, &Op::RecoveryStart(s_policy(both())), 2, Some(&k)));
    assert_eq!(waiting(&s, &S), Some(PendingPolicy::RECOVERY));
    let skip = Op::NonceSkip(NonceSkip { key_id: ZERO32, lane: 0, new_next: 10 });
    lands_approved(&mut s, &r, by_c(S, &skip, 3, Some(&k)));
    assert_eq!(chain_exec::nonce::expected(&s, &S, &ZERO32, 0), Ok(10));
}

/// A key member signs a shared account's transfer as entry 0 and C, a
/// member contract wallet, co-signs with keyType 3, its carried address,
/// on co-signing's path (`cosign::resolve`), for S's ALL [C, K]: the
/// transfer lands at TO, uses C's approval, and the envelope proves C with
/// APPROVAL_SIGNER.
#[test]
fn a_contract_wallet_co_signs_for_a_shared_account() {
    let r = cosigning();
    let mut s = world();
    let k = member();
    shared(&mut s, &k);
    let before = money::balance(&s, HolderKind::Principal, &S, &cur()).unwrap();
    lands_approved(&mut s, &r, with_c(&k, S, &pay(10 * ONE), 0));
    let after = money::balance(&s, HolderKind::Principal, &S, &cur()).unwrap();
    assert!(after <= before - 10 * ONE, "{before} {after}");
    assert_eq!(money::balance(&s, HolderKind::Address, &address_word(&TO), &cur()).unwrap(), 10 * ONE);
    let receivable = chain_state::state::StateView::get(&s, &keys::receivable(&C)).unwrap();
    assert_eq!(receivable, Some(vec![0x09, 0x04, 0x00, 0x02, 0x02]));
    assert_eq!(chain_exec::approvals::is_approval_signer(&s, &C), Ok(true));
}

/// A verifier that counts its secp256k1 recoveries, each answered as
/// `Native` answers it.
#[derive(Default)]
struct Counting(Cell<usize>);

impl Verifier for Counting {
    fn recover_secp256k1(&self, digest: &B32, sig: &[u8; 65]) -> Result<[u8; 20], SigError> {
        self.0.set(self.0.get() + 1);
        Native.recover_secp256k1(digest, sig)
    }

    fn verify_ed25519(&self, public_key: &[u8; 32], msg: &[u8], sig: &[u8; 64]) -> Result<(), SigError> {
        Native.verify_ed25519(public_key, msg, sig)
    }
}

/// Step 8 over a list that holds a keyType-3 entry recovers each
/// signature once, as sigWork pays: K's entry 0 of a shared account's
/// transfer that C co-signs with keyType 3 is recovered by the first pass,
/// and the third pass is answered from it (`approvals::AnsweredOnce`).
/// Admission hands the first pass's list on (`tx::admit_listed`), the
/// list C approved, and execution uses C's approval by it, recovering
/// nothing (`approvals::use_records`; a debug build checks the list).
#[test]
fn each_signature_is_recovered_once() {
    let r = cosigning();
    let mut s = world();
    let k = member();
    shared(&mut s, &k);
    let (t, list) = with_c(&k, S, &pay(10 * ONE), 0);
    let change = approve(&mut s, &t, &list);
    let counting = Counting::default();
    let raw = t.encode().unwrap();
    let (adm, signers, listed) = tx::admit_listed(&s, &raw, &r, &block(), &counting).expect("admitted");
    assert_eq!(counting.0.get(), 1, "K's entry 0, once");
    assert_eq!(listed, list);
    let e = run_admitted(&s, &r, &adm, &signers, &listed).unwrap();
    assert_eq!((e.code, e.detail), (0, 0));
    s.apply(&e.diff).unwrap();
    assert_eq!(proven(&s, &change), None, "its approval used");
    // A list with no keyType-3 entry is verified once, by the third pass,
    // and hands on no list.
    fund(&mut s, &k);
    let plain = Counting::default();
    let by_k = send_to(&k, &TO, ONE, 0);
    let listed = tx::admit_listed(&s, &by_k, &r, &block(), &plain).map(|(_, _, l)| l);
    assert_eq!(listed, Ok(Vec::new()));
    assert_eq!(plain.0.get(), 1, "K's entry 0, once");
}

/// A shared account's operations besides a transfer (`MEMBER_OPS`) with C,
/// a member contract wallet, as a co-signer: K signs entry 0 and C
/// co-signs with keyType 3, its carried address, so S's rule, ALL [C, K]
/// for MONEY, POLICY and RECOVERY, is met only with C. A POLICY_SET that
/// eases MONEY waits, POLICY_CANCEL takes it back, RECOVERY_START waits,
/// and NONCE_SKIP moves S's namespace on. Each lands, uses C's approval
/// and leaves its effect.
#[test]
fn a_contract_wallet_co_signs_a_shared_accounts_other_operations() {
    let r = cosigning();
    let mut s = world();
    let k = member();
    shared(&mut s, &k);
    let members = vec![wallet_member(&C), wallet_member(&k.address())];
    let s_policy = |money| {
        let classes = vec![(class::MONEY, money), (class::POLICY, both()), (class::RECOVERY, both())];
        Policy::from_rules(members.clone(), classes)
    };
    policy::put(&mut s, &S, &AccountPolicy { policy: s_policy(both()), pending: None, seq: 0 }).unwrap();
    lands_approved(&mut s, &r, with_c(&k, S, &Op::PolicySet(s_policy(either())), 0));
    assert_eq!(waiting(&s, &S), Some(PendingPolicy::WEAKENING));
    let cancel = Op::PolicyCancel(PolicyCancel { kind: CANCEL_WEAKENING, proposal_id: ZERO32 });
    lands_approved(&mut s, &r, with_c(&k, S, &cancel, 1));
    assert_eq!(waiting(&s, &S), None);
    lands_approved(&mut s, &r, with_c(&k, S, &Op::RecoveryStart(s_policy(both())), 2));
    assert_eq!(waiting(&s, &S), Some(PendingPolicy::RECOVERY));
    let skip = Op::NonceSkip(NonceSkip { key_id: ZERO32, lane: 0, new_next: 10 });
    lands_approved(&mut s, &r, with_c(&k, S, &skip, 3));
    assert_eq!(chain_exec::nonce::expected(&s, &S, &ZERO32, 0), Ok(10));
    assert_eq!(chain_exec::approvals::is_approval_signer(&s, &C), Ok(true));
}

/// A key wallet whose own rules (rule version 9) name a contract wallet:
/// K signs entry 0 at principal zero and C co-signs with keyType 3, for
/// K's MONEY, POLICY and RECOVERY ALL [K, C] (`wallet::resolve`), on each
/// operation of COSIGNER_ZERO_OPS. K claims the credit held for it, pays
/// TO (the credit is held for TO, as an address account's credit to an
/// address that never signed is held), eases MONEY (the change waits),
/// takes that back and starts a recovery, its starters K and C. Each
/// lands, uses C's approval and leaves its effect.
#[test]
fn a_contract_wallet_co_signs_under_a_key_wallets_own_rules() {
    let r = cosigning();
    let mut s = world();
    let (k, sender) = (member(), prover());
    money::credit(&mut s, HolderKind::Address, &k.key_id(), &cur(), 1_000 * ONE).unwrap();
    // The prover's transfer to K, which has never signed, is held for it,
    // the prover's first held credit.
    let send = Op::BalanceTransfer(BalanceTransfer {
        asset_id: cur(),
        amount: 100 * ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: k.key_id(),
        memo: [0; 32],
    });
    let mut t = SignedTx {
        network_id: NETWORK,
        header: header(1, sender.key_id(), 0),
        op_type: send.code(),
        op_version: 1,
        body: send.to_value(),
        signatures: vec![],
    };
    t.signatures = vec![sender.entry(&t.tx_id().unwrap())];
    lands(&mut s, &r, &t.encode().unwrap());
    let held = chain_tx::ids::pending_id(&sender.key_id(), 0);
    assert!(records::exists(&s, &keys::pending(&held)).unwrap(), "held for K");
    // K's own rules, member 0 K and member 1 C.
    let members = vec![wallet_member(&k.address()), wallet_member(&C)];
    let k_rules = |money| {
        let classes = vec![(class::MONEY, money), (class::POLICY, both()), (class::RECOVERY, both())];
        WalletPolicy::from_rules(members.clone(), classes, 0, 7)
    };
    wallet::put(&mut s, &k.address(), &WalletRecord::first(k_rules(both())), false).unwrap();
    let claim = Op::PendingClaim(PendingClaim { pending_ids: vec![held] });
    lands_approved(&mut s, &r, with_c(&k, ZERO32, &claim, 0));
    assert!(!records::exists(&s, &keys::pending(&held)).unwrap(), "claimed");
    lands_approved(&mut s, &r, with_c(&k, ZERO32, &pay(10 * ONE), 1));
    // Held for TO, K's first held credit as a sender; TO has none to spend.
    let for_to = chain_tx::ids::pending_id(&k.key_id(), 0);
    assert_eq!(money::balance(&s, HolderKind::Pending, &for_to, &cur()).unwrap(), 10 * ONE, "held for TO");
    assert_eq!(money::balance(&s, HolderKind::Address, &address_word(&TO), &cur()).unwrap(), 0);
    lands_approved(&mut s, &r, with_c(&k, ZERO32, &Op::PolicySet2(k_rules(either())), 2));
    assert_eq!(waiting_on(&s, &k.address()), Some(PendingPolicy::WEAKENING));
    let cancel = Op::PolicyCancel(PolicyCancel { kind: CANCEL_WEAKENING, proposal_id: ZERO32 });
    lands_approved(&mut s, &r, with_c(&k, ZERO32, &cancel, 3));
    assert_eq!(waiting_on(&s, &k.address()), None);
    let recovery = Op::RecoveryStart2(RecoveryStart2 { policy: k_rules(both()), starters: 0b11 });
    lands_approved(&mut s, &r, with_c(&k, ZERO32, &recovery, 4));
    assert_eq!(waiting_on(&s, &k.address()), Some(PendingPolicy::RECOVERY));
    assert_eq!(chain_exec::approvals::is_approval_signer(&s, &C), Ok(true));
}

// The one way to sign (rule version 18): an address signs by key or by
// approval, never both, and its Receivable says which.

/// X, a key wallet whose key the tests hold, standing in for a contract
/// wallet at a colliding address: it can sign both ways.
fn x() -> Wallet {
    Wallet::from_seed(b"rv20 approvals one way X")
}

/// W, a key wallet that never signed.
fn w() -> Wallet {
    Wallet::from_seed(b"rv20 approvals one way W")
}

/// `w`'s side by its Receivable, `None` before it signs.
fn side(s: &State, w: &[u8; 20]) -> Option<Side> {
    chain_exec::approvals::side_of(s, w).unwrap()
}

/// `w`'s Receivable, as stored.
fn receivable(s: &State, w: &[u8; 20]) -> Option<Vec<u8>> {
    chain_state::state::StateView::get(s, &keys::receivable(w)).unwrap()
}

/// `w` an approval signer, as its proof or the envelope leaves it.
fn mark_approval(s: &mut State, w: &[u8; 20]) {
    chain_exec::approvals::prove_signer(s, w).unwrap();
}

fn fund(s: &mut State, w: &Wallet) {
    money::credit(s, HolderKind::Address, &w.key_id(), &cur(), 1_000 * ONE).unwrap();
}

fn key_on_approval(item: u32) -> Result<(), Reject> {
    Err(Reject::signatures(codes::KEY_ON_APPROVAL_WALLET, item))
}

fn approval_on_key(item: u32) -> Result<(), Reject> {
    Err(Reject::signatures(codes::APPROVAL_ON_KEY_WALLET, item))
}

/// `op` under header `h`, entry 0 signed by `by`, then `more`, each made
/// from the transaction's id.
fn signed_tx(h: TxHeader, op: &Op, by: &Wallet, more: impl Fn(&B32) -> Vec<SigEntry>) -> SignedTx {
    let mut t = SignedTx {
        network_id: NETWORK,
        header: h,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let id = t.tx_id().unwrap();
    t.signatures = vec![by.entry(&id)];
    t.signatures.extend(more(&id));
    t
}

fn signed(h: TxHeader, op: &Op, by: &Wallet, more: impl Fn(&B32) -> Vec<SigEntry>) -> Vec<u8> {
    signed_tx(h, op, by, more).encode().unwrap()
}

/// `w`'s entry over the transaction's id in role `role`.
fn as_role(role: u8, w: &Wallet, id: &B32) -> SigEntry {
    SigEntry { role, ..w.entry(id) }
}

/// Key wallet `w`'s own transfer of ONE to TO at `nonce`.
fn by_key(w: &Wallet, nonce: u64) -> Vec<u8> {
    signed(header(1, w.key_id(), nonce), &pay(ONE), w, |_| vec![])
}

/// Key wallet `from`'s transfer of `amount` to `to` at `nonce`.
fn send_to(from: &Wallet, to: &[u8; 20], amount: u128, nonce: u64) -> Vec<u8> {
    let op = Op::BalanceTransfer(BalanceTransfer {
        asset_id: cur(),
        amount,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(to),
        memo: [0; 32],
    });
    signed(header(1, from.key_id(), nonce), &op, from, |_| vec![])
}

/// S, a shared account of `members`, MONEY and POLICY ALL of both.
fn shared_of(s: &mut State, members: [[u8; 20]; 2]) {
    let members = members.iter().map(wallet_member).collect();
    let pol = Policy::from_rules(members, vec![(class::MONEY, both()), (class::POLICY, both())]);
    let sp = Principal { kind: Principal::SHARED, status: Principal::ACTIVE, ..Principal::default() };
    typed::put(s, &keys::principal(&S), &sp).unwrap();
    policy::put(s, &S, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
}

/// P, an identity of K: K bound, a key signer and funded.
fn k_in_p(s: &mut State, k: &Wallet) {
    let pr =
        Principal { kind: Principal::PERSON, status: Principal::ACTIVE, anchor: k.address(), ..Principal::default() };
    typed::put(s, &keys::principal(&P), &pr).unwrap();
    membership::bind(s, &P, &k.address(), membership::VIA_JOINED, 0, 1, false).unwrap();
    records::write(s, &keys::receivable(&k.address()), vec![]).unwrap();
    fund(s, k);
}

/// Key after approval: once X signs by approval, a key signature by X
/// fails KEY_ON_APPROVAL_WALLET (0x021A) at step 8, naming its entry, as
/// entry 0 (item 1) and as a co-signer of S (item 2). Nothing is written:
/// X's value stays byte for byte.
#[test]
fn a_key_signature_for_an_approval_signer_is_refused() {
    let (r, x, k) = (cosigning(), x(), member());
    let mut s = world();
    fund(&mut s, &x);
    mark_approval(&mut s, &x.address());
    let was = receivable(&s, &x.address());
    assert_eq!(charged(&s, &r, &by_key(&x, 0)).map(|_| ()), key_on_approval(1));
    shared_of(&mut s, [k.address(), x.address()]);
    let h = TxHeader { principal: S, ..header(1, k.key_id(), 0) };
    let co = signed(h, &pay(ONE), &k, |id| vec![x.cosigner_entry(id)]);
    assert_eq!(charged(&s, &r, &co).map(|_| ()), key_on_approval(2));
    assert_eq!(receivable(&s, &x.address()), was);
}

/// Every key role on an approval signer's address, each refused 0x021A at
/// step 8 naming its item, before step 9 reads the operation's own rules:
/// fee mode 2's sponsor, IDENTITY_JOIN's joiner, IDENTITY_MERGE's source,
/// POLICY_SET2's NEW_SIGNER, and a WALLET_COSIGNER entry's key address and
/// its wallet, each item 2; and entry 0's key address under a wallet's own
/// rules, item 1.
#[test]
fn every_key_role_refuses_an_approval_signer() {
    let (x, w, k) = (x(), w(), member());
    let mut s = world();
    k_in_p(&mut s, &k);
    mark_approval(&mut s, &x.address());
    let at = |principal: B32| TxHeader { principal, ..header(1, k.key_id(), 0) };
    let refused = |r: &Rules, s: &State, raw: &[u8], item: u32, what: &str| {
        assert_eq!(charged(s, r, raw).map(|_| ()), key_on_approval(item), "{what}");
    };
    // Fee mode 2's sponsor: SponsorApproval over (txId, maxFee).
    let h = TxHeader { fee_mode: 2, sponsor_ref: x.key_id(), ..at(ZERO32) };
    let max_fee = h.max_fee;
    let sponsored = signed(h, &pay(ONE), &k, |id| {
        let digest = chain_tx::sponsor::approval_digest(&NETWORK, id, max_fee);
        vec![SigEntry { role: ROLE_SPONSOR, key_type: 1, sig: x.sign(&digest).to_vec(), proof: vec![] }]
    });
    refused(&rules(), &s, &sponsored, 2, "the sponsor");
    // IDENTITY_JOIN's joiner, into P.
    let join = Op::IdentityJoin(IdentityJoin { wallet: x.address() });
    let joined = signed(at(P), &join, &k, |id| vec![as_role(ROLE_JOINER, &x, id)]);
    refused(&rules(), &s, &joined, 2, "the joiner");
    // IDENTITY_MERGE's source, into P.
    let merge = Op::IdentityMerge(IdentityMerge { from: [0x9f; 32], keep_handle: 0, max_units: 0 });
    let merged = signed(at(P), &merge, &k, |id| vec![as_role(ROLE_MERGE_SOURCE, &x, id)]);
    refused(&rules(), &s, &merged, 2, "the merge source");
    // POLICY_SET2's NEW_SIGNER, a member of K's new rules.
    let members = vec![wallet_member(&k.address()), wallet_member(&x.address())];
    let k_rules = WalletPolicy::from_rules(members, vec![(class::MONEY, both()), (class::POLICY, both())], 0, 7);
    let set = signed(at(ZERO32), &Op::PolicySet2(k_rules), &k, |id| vec![as_role(ROLE_NEW_SIGNER, &x, id)]);
    refused(&rules(), &s, &set, 2, "the new signer");
    // Role 8 for S: X's key for W's wallet, then W's key for X's wallet.
    shared_of(&mut s, [k.address(), w.address()]);
    let role8_key = signed(at(S), &pay(ONE), &k, |id| vec![x.wallet_cosigner_entry(id, &w.address(), &NETWORK)]);
    refused(&cosigning(), &s, &role8_key, 2, "role 8's key address");
    shared_of(&mut s, [k.address(), x.address()]);
    let role8_wallet = signed(at(S), &pay(ONE), &k, |id| vec![w.wallet_cosigner_entry(id, &x.address(), &NETWORK)]);
    refused(&cosigning(), &s, &role8_wallet, 2, "role 8's wallet");
    // Entry 0's key address under W's own rules, which name X.
    let members = vec![wallet_member(&w.address()), wallet_member(&x.address())];
    let w_rules = WalletPolicy::from_rules(members, vec![(class::MONEY, either()), (class::POLICY, both())], 0, 7);
    wallet::put(&mut s, &w.address(), &WalletRecord::first(w_rules), false).unwrap();
    let by_x = signed(header(1, w.key_id(), 0), &pay(ONE), &x, |_| vec![]);
    refused(&rules(), &s, &by_x, 1, "entry 0's key under W's rules");
}

/// Within one list the first entry for an address sets its way, as its
/// first signature would: C co-signs S's transfer by approval (item 2),
/// its approval of the list on record, then W's key acts for C's wallet
/// through a WALLET_COSIGNER entry (item 3), which would prove C by key.
/// No Receivable is there, yet the role-8 entry fails
/// KEY_ON_APPROVAL_WALLET (0x021A) at its item, so the envelope never
/// proves one address both ways.
#[test]
fn the_first_entry_for_an_address_sets_its_way() {
    let (r, k, w) = (cosigning(), member(), w());
    let mut s = world();
    shared_of(&mut s, [k.address(), C]);
    let h = TxHeader { principal: S, ..header(1, k.key_id(), 0) };
    let t = signed_tx(h, &pay(ONE), &k, |id| {
        let c = SigEntry { role: ROLE_COSIGNER, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: C.to_vec() };
        vec![c, w.wallet_cosigner_entry(id, &C, &NETWORK)]
    });
    let role8 = ListEntry { wallet: Some(C), ..ListEntry::new(chain_tx::cosign::ROLE, 1, w.address()) };
    let list = [ListEntry::new(0, 1, k.address()), ListEntry::new(ROLE_COSIGNER, KEY_TYPE_CONTRACT, C), role8];
    approve(&mut s, &t, &list);
    assert_eq!((side(&s, &C), side(&s, &w.address())), (None, None), "neither has signed");
    assert_eq!(charged(&s, &r, &t.encode().unwrap()).map(|_| ()), key_on_approval(3));
}

/// Approval after key, and the records that exist: C with a key signer's
/// Receivable (version 1, as a key signature or a validator authorization
/// writes it, or a champion's wallet's, bit 0 alone) proves no approval.
/// APPROVAL_PROVE fails APPROVER_SIGNS_BY_KEY (0x2128) at field 1, its fee
/// charged, and writes nothing, C's value byte for byte. A keyType-3 entry
/// for C fails APPROVAL_ON_KEY_WALLET (0x021B) at its item even with an
/// approval on record: entry 0, item 1, and a co-signer, item 2.
#[test]
fn an_approval_for_a_key_signer_is_refused() {
    let t = transfer(10 * ONE, 0);
    let (id, change) = approval(&t, &own());
    let k = member();
    let (co, list) = with_c(&k, S, &pay(ONE), 0);
    type Mark = fn(&mut State);
    let marks: [(&str, Mark); 2] = [
        ("version 1", |s: &mut State| records::write(s, &keys::receivable(&C), vec![]).unwrap()),
        ("a champion's wallet", |s: &mut State| chain_exec::champions::mark_wallet(s, &C).unwrap()),
    ];
    for (what, mark) in marks {
        let mut s = world();
        mark(&mut s);
        let was = receivable(&s, &C);
        assert_eq!(side(&s, &C), Some(Side::Key), "{what}");
        put_facts(&mut s, &change);
        let e = executed(&mut s, &rules(), &prove(&id, 0));
        assert_eq!((e.code, e.detail), (codes::APPROVER_SIGNS_BY_KEY, 1 << 16), "{what}");
        assert_eq!((proven(&s, &change), receivable(&s, &C)), (None, was), "{what}");
        approve(&mut s, &t, &own());
        assert_eq!(charged(&s, &rules(), &t.encode().unwrap()).map(|_| ()), approval_on_key(1), "{what}");
        shared(&mut s, &k);
        approve(&mut s, &co, &list);
        assert_eq!(charged(&s, &cosigning(), &co.encode().unwrap()).map(|_| ()), approval_on_key(2), "{what}");
    }
}

/// Key after proof (the race): X proves an approval by APPROVAL_PROVE,
/// which marks it an approval signer; a key signature by X is then refused
/// 0x021A at entry 0, before the approved transaction runs and after. A
/// repeat proof over the live record keeps the mark, and the approval
/// serves the keyType-3 transfer it was proven for.
#[test]
fn a_key_signature_after_a_proof_is_refused() {
    let (r, x) = (rules(), x());
    let mut s = world();
    fund(&mut s, &x);
    let t = transfer_of(&x.address(), 10 * ONE, 0);
    let (id, change) = approval(&t, &[ListEntry::new(0, KEY_TYPE_CONTRACT, x.address())]);
    put_facts_of(&mut s, &x.address(), &change, FACTS);
    lands(&mut s, &r, &prove_of(&x.address(), &id, 0));
    assert_eq!(side(&s, &x.address()), Some(Side::Approval), "the proof marks X");
    assert_eq!(charged(&s, &r, &by_key(&x, 1)).map(|_| ()), key_on_approval(1));
    lands(&mut s, &r, &prove_of(&x.address(), &id, 1));
    assert_eq!(side(&s, &x.address()), Some(Side::Approval), "a repeat proof keeps it");
    lands(&mut s, &r, &t.encode().unwrap());
    assert_eq!(charged(&s, &r, &by_key(&x, 1)).map(|_| ()), key_on_approval(1));
}

/// The gate closed after marks exist: at rule version 18 with
/// approvalsContract zero, so no keyType-3 entry stands, a key signature
/// by an approval signer is still refused 0x021A, as entry 0 and as a
/// co-signer.
#[test]
fn the_gate_closed_still_refuses_keys_of_approval_signers() {
    let closed = |r: Rules| Rules { approvals_contract: [0; 20], ..r };
    let (x, k) = (x(), member());
    assert!(!ap::contract_wallets(&closed(rules())) && !ap::gate_open(&closed(cosigning())));
    let mut s = world();
    fund(&mut s, &x);
    mark_approval(&mut s, &x.address());
    assert_eq!(charged(&s, &closed(rules()), &by_key(&x, 0)).map(|_| ()), key_on_approval(1));
    shared_of(&mut s, [k.address(), x.address()]);
    let h = TxHeader { principal: S, ..header(1, k.key_id(), 0) };
    let co = signed(h, &pay(ONE), &k, |id| vec![x.cosigner_entry(id)]);
    assert_eq!(charged(&s, &closed(cosigning()), &co).map(|_| ()), key_on_approval(2));
}

/// EIP-7702: an account whose code is a delegation's facts proves no
/// approval (0x2125, field 1); the failed proof marks nothing, and the
/// address keeps signing by key.
#[test]
fn an_eip_7702_account_keeps_signing_by_key() {
    let (r, x) = (rules(), x());
    let mut s = world();
    fund(&mut s, &x);
    let t = transfer_of(&x.address(), ONE, 0);
    let (id, change) = approval(&t, &[ListEntry::new(0, KEY_TYPE_CONTRACT, x.address())]);
    put_facts_of(&mut s, &x.address(), &change, ap::DELEGATION_FACTS);
    let e = executed(&mut s, &r, &prove_of(&x.address(), &id, 0));
    assert_eq!((e.code, e.detail), (codes::APPROVER_NOT_COUNTED, 1 << 16));
    assert_eq!(side(&s, &x.address()), None);
    lands(&mut s, &r, &by_key(&x, 0));
    assert_eq!(side(&s, &x.address()), Some(Side::Key));
}

/// A key's first use needs no proof: X, with no Receivable and no
/// Ethereum facts, signs by key, its transfer lands, and the envelope
/// gives it a version 1 Receivable, a key signer's.
#[test]
fn a_keys_first_use_needs_no_proof() {
    let (r, x) = (rules(), x());
    let mut s = world();
    fund(&mut s, &x);
    assert_eq!((receivable(&s, &x.address()), side(&s, &x.address())), (None, None));
    lands(&mut s, &r, &by_key(&x, 0));
    let v1 = records::encode_value(keys::family::RECEIVABLE, vec![]).unwrap();
    assert_eq!((receivable(&s, &x.address()), side(&s, &x.address())), (Some(v1), Some(Side::Key)));
}

/// Below rule version 18 the one-way pass reads nothing: a key signature
/// by an address an approval signer's mark sits on is admitted at rule
/// version 17, where no such mark can be written.
#[test]
fn the_rule_version_before_runs_no_one_way_pass() {
    let x = x();
    let before = Rules { version: ap::RULE_VERSION - 1, ..rules() };
    let mut s = world();
    fund(&mut s, &x);
    mark_approval(&mut s, &x.address());
    let h = TxHeader { rule_version: ap::RULE_VERSION - 1, ..header(1, x.key_id(), 0) };
    let raw = signed(h, &pay(ONE), &x, |_| vec![]);
    assert!(tx::admit_signed_at(&s, &raw, &before, &block(), &Native).is_ok());
    assert_eq!(charged(&s, &rules(), &by_key(&x, 0)).map(|_| ()), key_on_approval(1), "rule version 18");
}

/// C3's effects: a credit to C before its proof is held for it, since C
/// never signed. The proof's mark is a Receivable, so a credit after it
/// lands in C's address account at once, while the credit held before
/// stays Pending until C claims it.
#[test]
fn after_a_proof_a_credit_reaches_the_wallet() {
    let r = rules();
    let k = member();
    let mut s = world();
    fund(&mut s, &k);
    lands(&mut s, &r, &send_to(&k, &C, 5 * ONE, 0));
    let first = chain_tx::ids::pending_id(&k.key_id(), 0);
    assert!(records::exists(&s, &keys::pending(&first)).unwrap(), "held for C");
    let t = transfer(ONE, 0);
    let (id, change) = approval(&t, &own());
    put_facts(&mut s, &change);
    lands(&mut s, &r, &prove(&id, 0));
    assert_eq!(side(&s, &C), Some(Side::Approval));
    let before = money::balance(&s, HolderKind::Address, &address_word(&C), &cur()).unwrap();
    lands(&mut s, &r, &send_to(&k, &C, 7 * ONE, 1));
    let after = money::balance(&s, HolderKind::Address, &address_word(&C), &cur()).unwrap();
    assert_eq!(after, before + 7 * ONE, "credited at once");
    assert!(!records::exists(&s, &keys::pending(&chain_tx::ids::pending_id(&k.key_id(), 1))).unwrap());
    assert!(records::exists(&s, &keys::pending(&first)).unwrap(), "the held credit stays Pending");
}

const DAY: u32 = 20_833;

/// A proposal of S, a shared account of C and K whose MONEY rule is both
/// of them once a day before T0 has passed (a time node, so payments go by
/// proposal), to pay TO ONE, created by K for P at opVersion 2, which rule
/// version 15 put in place of opVersion 1, with TDH day DAY applied and
/// held: the state, the lists, the proposal's id and its terms as
/// PROPOSAL_APPROVE at opVersion 1 signs them.
fn proposal_world(r: &Rules) -> (State, HeldLists, B32, ProposalCreate) {
    let k = member();
    let mut s = world();
    k_in_p(&mut s, &k);
    shared(&mut s, &k);
    let mut money = both();
    money.push(PolicyNode::new(node::AFTER, vec![], (T0 - 86_400_000).to_be_bytes().to_vec()));
    money.push(PolicyNode::new(node::ALL, vec![2, 3], vec![]));
    let members = vec![wallet_member(&C), wallet_member(&k.address())];
    let pol = Policy::from_rules(members, vec![(class::MONEY, money), (class::POLICY, both())]);
    policy::put(&mut s, &S, &AccountPolicy { policy: pol, pending: None, seq: 0 }).unwrap();
    let mut held = HeldLists::new();
    let lists = held.insert_lists(DAY, Lists::default()).unwrap();
    typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: DAY }).unwrap();
    typed::put(&mut s, &keys::tdh_day(DAY), &TdhDay { wallet_root: lists.wallet_root, ..TdhDay::default() }).unwrap();
    let action = BalanceTransfer {
        asset_id: cur(),
        amount: ONE,
        recipient_kind: RECIPIENT_ADDRESS,
        recipient: address_word(&TO),
        memo: [0; 32],
    };
    let terms = ProposalCreate { account: S, expires_at: T0 + 10 * 86_400_000, op_type: 0x0901, action };
    let create = ProposalCreate2 {
        account: S,
        expires_at: terms.expires_at,
        action: Action::Transfer(terms.action.clone()),
        creator_indices: vec![],
    };
    let h = TxHeader { principal: P, ..header(1, k.key_id(), 0) };
    let t = signed_tx(h, &Op::ProposalCreate2(Box::new(create)), &k, |_| vec![]);
    let e = charged_in(&s, r, &held, &t.encode().unwrap()).unwrap();
    assert_eq!((e.code, e.detail), (0, 0), "PROPOSAL_CREATE");
    s.apply(&e.diff).unwrap();
    let id = chain_tx::ids::object_id(&t.tx_id().unwrap(), 0, chain_tx::ids::kind::PROPOSAL);
    (s, held, id, terms)
}

/// K's PROPOSAL_APPROVE for P at `nonce` carrying `by`'s approvals.
fn approvals_of(id: &B32, terms: &ProposalCreate, by: &[&Wallet], nonce: u64) -> Vec<u8> {
    let k = member();
    let digest = chain_tx::shared::approve_digest(&NETWORK, id, terms);
    let approvals = by.iter().map(|w| w.sign(&digest).to_vec()).collect();
    let op = Op::ProposalApprove(ProposalApprove { proposal_id: *id, approvals });
    signed(TxHeader { principal: P, ..header(1, k.key_id(), nonce) }, &op, &k, |_| vec![])
}

/// Reverse gap (a): W, an imported wallet that never signed, approves S's
/// proposal by key through PROPOSAL_APPROVE, which from rule version 18
/// writes W's key mark, a version 1 Receivable, at the state price. W's
/// APPROVAL_PROVE then fails APPROVER_SIGNS_BY_KEY (0x2128), field 1, and
/// writes nothing. An approval signer's approval in PROPOSAL_APPROVE fails
/// 0x220C at its position, and leaves its mark as it was.
#[test]
fn an_approval_by_key_in_a_proposal_marks_the_approver() {
    let r = rules();
    let (mut s, held, id, terms) = proposal_world(&r);
    let (w, x) = (w(), x());
    let q = [0x9f; 32];
    let pr =
        Principal { kind: Principal::PERSON, status: Principal::ACTIVE, anchor: w.address(), ..Principal::default() };
    typed::put(&mut s, &keys::principal(&q), &pr).unwrap();
    membership::bind(&mut s, &q, &w.address(), membership::VIA_IMPORTED, 0, 1, false).unwrap();
    assert_eq!(side(&s, &w.address()), None, "never signed");
    let e = charged_in(&s, &r, &held, &approvals_of(&id, &terms, &[&w], 1)).unwrap();
    assert_eq!((e.code, e.detail), (0, 0), "PROPOSAL_APPROVE");
    s.apply(&e.diff).unwrap();
    let v1 = records::encode_value(keys::family::RECEIVABLE, vec![]).unwrap();
    assert_eq!((receivable(&s, &w.address()), side(&s, &w.address())), (Some(v1.clone()), Some(Side::Key)));
    let w_id = [0x42; 32];
    let w_change = ap::change_id(1, &w_id);
    put_facts_of(&mut s, &w.address(), &w_change, FACTS);
    let e = executed(&mut s, &r, &prove_of(&w.address(), &w_id, 0));
    assert_eq!((e.code, e.detail), (codes::APPROVER_SIGNS_BY_KEY, 1 << 16));
    assert!(!records::exists(&s, &keys::eth_approval_proven(&w.address(), &w_change)).unwrap());
    assert_eq!(receivable(&s, &w.address()), Some(v1));
    // The body path: an approval signer's approval, at position 1.
    mark_approval(&mut s, &x.address());
    let was = receivable(&s, &x.address());
    let e = charged_in(&s, &r, &held, &approvals_of(&id, &terms, &[&x], 2)).unwrap();
    assert_eq!((e.code, e.detail), (codes::PROPOSAL_APPROVAL_INVALID, (2 << 16) | 1));
    s.apply(&e.diff).unwrap();
    assert_eq!(receivable(&s, &x.address()), was);
}

fn joint_facts_of(s: &mut State, w: &[u8; 20], change: &B32, facts: u64) {
    let header = EthHeader { timestamp: ap::APPROVAL_FACTS_UNTIL - 1, ..EthHeader::default() };
    typed::put(s, &keys::eth_header(H), &header).unwrap();
    let slot = keys::eth_slot(H, &APPROVALS_CONTRACT, &ap::prove_slot(w, &chain_tx::ids::NETWORK_ID_CHAIN_1, change));
    typed::put(s, &slot, &EthSlot { proven: 1, word: ap::word(B, facts), expires_ms: u64::MAX }).unwrap();
    let account = EthAccount { exists: 1, code_hash: [0x77; 32], expires_ms: u64::MAX, ..EthAccount::default() };
    typed::put(s, &keys::eth_account(G, w), &account).unwrap();
}

fn joint_delegate_rules() -> Rules {
    let mut r = Rules::v1(chain_tx::ids::NETWORK_ID_CHAIN_1);
    for v in 1..=19 {
        r.version = v;
        r.define(chain_tx::versions::definition(v).unwrap());
        if let Some(delta) = chain_tx::versions::entry_params(v) {
            r.apply_params(&delta).unwrap();
        }
        if v < 19 {
            assert!(!r.wallet_delegates());
            assert!(!r.runs(0x0126, 1) && !r.runs(0x0127, 1));
        }
    }
    assert!(r.joint_19() && r.wallet_delegates());
    assert_eq!(r.approvals_contract, [0; 20]);
    r
}

fn joint_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::from("0x");
    for byte in bytes {
        write!(s, "{byte:02x}").unwrap();
    }
    s
}

#[test]
fn joint_delegates_renounce_domain_and_wire() {
    use chain_tx::wallet_delegates as wd;
    let r = joint_delegate_rules();
    let signer = Wallet::from_seed(b"site-only renunciation fixture");
    let op = Op::WalletDelegateRenounce(wd::WalletDelegateRenounce { wallet: C });
    let mut tx = SignedTx {
        network_id: NETWORK,
        header: TxHeader { rule_version: 19, ..header(1, signer.key_id(), 0) },
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let old_id = tx.tx_id().unwrap();
    assert_eq!(joint_hex(&old_id), "0x5366b7d72ab78efa6fa9e4176ea732ac97c24bec9fbd368cf62040ebaede234f");
    tx.signatures.push(signer.entry(&old_id));
    assert!(SignedTx::decode_admitted(&tx.encode().unwrap(), &r).is_err());
    // Never sign for chain 1. Verify wire admission with the old domain's
    // signature, then reject the stale signature during authentication.
    tx.network_id = chain_tx::ids::NETWORK_ID_CHAIN_1;
    assert_ne!(tx.tx_id().unwrap(), old_id);
    let raw = tx.encode().unwrap();
    assert!(SignedTx::decode(&raw).is_err());
    let decoded = SignedTx::decode_admitted(&raw, &r).unwrap();
    assert_eq!(decoded.op_type, 0x0127);
    let mut st = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut st, &keys::identity_import(), &done).unwrap();
    money::credit(&mut st, HolderKind::Address, &signer.key_id(), &r.currency_asset, 1_000 * ONE).unwrap();
    chain_exec::wallet_delegates::write_record(&mut st, &C, signer.address(), T0).unwrap();
    let before = st.roots();
    assert!(charged(&st, &r, &raw).is_err());
    assert_eq!(st.roots(), before);
}

#[test]
fn joint_delegates_gate_roles_and_sponsor() {
    use chain_tx::wallet_delegates as wd;
    let mut r = joint_delegate_rules();
    let reject = Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
    let key = |kt| TxHeader { rule_version: 19, nonce_lane: 15, ..header(kt, address_word(&C), 0) };
    for op in wd::OPS {
        assert!(r.accepts_op(op, 1) && ap::runs(&r, op, 1));
        assert!(!wd::ops_open(&r, op, 2));
    }
    for contract in [[0; 20], [1; 20]] {
        r.approvals_contract = contract;
        assert!(!ap::prove_open(&r) && !wd::signs(&r));
        assert_eq!(ap::check_key_type(&key(3), 0x0126, &r), reject);
        assert_eq!(wd::check_key_type(&key(24), &r), reject);
        assert_eq!(ap::key_faults(&r, &|_| true).contains(&ap::CONTRACT_FAULT), contract != [0; 20]);
    }
    r.approvals_contract = APPROVALS_CONTRACT;
    assert!(wd::signs(&r) && ap::prove_open(&r));
    assert_eq!(wd::check_exceptions(&key(3), 0x0126, &r), Ok(()));
    for kt in [1, 5, 6, 24] {
        assert_eq!(wd::check_exceptions(&key(kt), 0x0126, &r), reject);
    }
    for kt in [1, 5, 6] {
        assert_eq!(wd::check_exceptions(&key(kt), 0x0127, &r), Ok(()));
    }
    for kt in [3, 24] {
        assert_eq!(wd::check_exceptions(&key(kt), 0x0127, &r), reject);
        for op in wd::ETHEREUM_OPS {
            assert_eq!(wd::check_exceptions(&key(kt), op, &r), reject);
        }
        let mut e = SigEntry {
            role: ROLE_SPONSOR,
            key_type: kt,
            proof: C.to_vec(),
            sig: if kt == 24 { vec![1; 65] } else { vec![] },
        };
        assert!(!wd::entry_form(&e));
        for role in wd::LATER_ROLES {
            e.role = role;
            assert!(wd::entry_form(&e));
            e.proof.pop();
            assert!(!wd::entry_form(&e));
            e.proof = C.to_vec();
        }
    }
}

#[test]
fn joint_delegates_prove_expire_consume_rotate_and_leave() {
    let mut r = joint_delegate_rules();
    r.approvals_contract = APPROVALS_CONTRACT;
    assert!(r.joint_19());
    assert!(ap::key_faults(&r, &|_| true).is_empty());
    use chain_exec::{approvals, handlers::Cx, meter::Meter, wallet_delegates, Signer};
    use chain_tx::wallet_delegates::{self as wd, WalletDelegateSet};

    assert!(wd::signs(&r) && ap::prove_open(&r));
    let mut s = State::new();
    let done = IdentityImport { file_hash: [1; 32], count: 3, next: 3, start_ms: 0, done_height: 2 };
    typed::put(&mut s, &keys::identity_import(), &done).unwrap();
    money::credit(&mut s, HolderKind::Address, &address_word(&C), &r.currency_asset, 1000 * ONE).unwrap();
    let appoint = |delegate, nonce| {
        let op = Op::WalletDelegateSet(WalletDelegateSet { delegate });
        SignedTx {
            network_id: chain_tx::ids::NETWORK_ID_CHAIN_1,
            header: TxHeader {
                rule_version: r.version,
                nonce_lane: 15,
                ..header(KEY_TYPE_CONTRACT, address_word(&C), nonce)
            },
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![SigEntry { role: 0, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: vec![] }],
        }
    };
    let intended = appoint(TO, 0);
    let bytes = intended.encode().unwrap();
    let old = SignedTx { network_id: NETWORK, ..appoint(TO, 0) };
    let old_id = old.tx_id().unwrap();
    assert_eq!(joint_hex(&old_id), "0x0eba27ee1eb1be0bb06a5757d6373c857bed97dbbdb13ebf3bb79b15c818de59");
    assert_ne!(old_id, intended.tx_id().unwrap());
    assert!(SignedTx::decode(&bytes).is_err());
    let mut wrong_domain = bytes.clone();
    wrong_domain[4..36].copy_from_slice(&NETWORK);
    assert!(charged(&s, &r, &wrong_domain).is_err());
    let closed = Rules { approvals_contract: [0; 20], ..r.clone() };
    assert_eq!(charged(&s, &closed, &bytes).map(|_| ()), Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)));
    let other = appoint([8; 20], 0);
    let (id, change) = approval(&intended, &own());
    assert_ne!(approval(&other, &own()), (id, change));
    assert_eq!(charged(&s, &r, &bytes).map(|_| ()), no_approval());
    let cx = Cx {
        header: &TxHeader { rule_version: r.version, ..header(1, address_word(&[4; 20]), 0) },
        tx_id: &[5; 32],
        signer: &Signer::PreIdentity { address: [4; 20] },
        block: &block(),
        params: &Params::new(r.clone()),
        tdh: &HeldLists::new(),
        rosters: &chain_exec::consensus::NoRosters,
        meter: &Meter::unlimited(),
        fee: None,
        entry_ordinal: &EntryOrdinal::new(),
        cosigners: &[],
        signer_key: None,
        signed: &[],
    };
    let request = ApprovalProve { wallet: C, kind: 1, id, number: H, code_at: G };
    assert!(matches!(approvals::prove(&mut s, &cx, &request), Err(Fail::Rule(_))));
    assert!(proven(&s, &change).is_none());
    joint_facts_of(&mut s, &C, &change, FACTS);
    approvals::prove(&mut s, &cx, &request).unwrap();
    assert_eq!(
        proven(&s, &change),
        Some(EthApprovalProven {
            expires_ms: block().time_ms + ap::ETH_APPROVAL_LIFETIME_MS,
            number: H,
            eth_block: B,
            code_at: G,
            facts: FACTS
        })
    );
    assert_eq!(charged(&s, &r, &other.encode().unwrap()).map(|_| ()), no_approval());
    assert_eq!(wallet_delegates::record(&s, &C).unwrap(), None);
    let mut expiry = s.copy_full();
    let mut rec = proven(&s, &change).unwrap();
    rec.expires_ms = block().time_ms;
    typed::put(&mut expiry, &keys::eth_approval_proven(&C, &change), &rec).unwrap();
    assert_eq!(charged(&expiry, &r, &bytes).map(|_| ()), no_approval());
    let frozen = Rules { eth_input_frozen: 1, ..r.clone() };
    assert_eq!(charged(&s, &frozen, &bytes).map(|_| ()), no_approval());
    let balance = |st: &State| money::balance(st, HolderKind::Address, &address_word(&C), &r.currency_asset).unwrap();
    let before = balance(&s);
    let paid = executed(&mut s, &r, &bytes);
    assert_eq!((paid.code, paid.detail), (0, 0));
    let debit = paid.fee.unwrap().charge;
    assert!(debit > 0);
    assert_eq!(before - balance(&s), debit);
    println!("JOINT_DELEGATE_V1 set {} {}", joint_hex(&intended.tx_id().unwrap()), debit);
    // The closed gate retains the record but the key cannot authorize.
    assert!(wallet_delegates::signers_wait(&closed) && !wd::signs(&closed));
    assert_eq!(wallet_delegates::wallet_delegate(&s, &closed, &C).unwrap(), Some(TO));
    assert_eq!(wallet_delegates::wallet_delegate(&s, &frozen, &C).unwrap(), None);
    assert!(!wallet_delegates::signers_wait(&r));
    assert_eq!(wallet_delegates::wallet_delegate(&s, &r, &C).unwrap(), Some(TO));
    let observed = wallet_delegates::record(&s, &C).unwrap().unwrap();
    assert_eq!((observed.delegate, observed.seq), (TO, 1));
    assert_eq!(proven(&s, &change), None);
    assert_eq!(charged(&s, &r, &bytes).map(|_| ()), no_approval());

    // Rotation, removal and reappointment cannot revive an earlier term,
    // even when the same address returns.
    for (nonce, delegate) in [(1, [8; 20]), (2, [0; 20]), (3, TO)] {
        let tx = appoint(delegate, nonce);
        let (id, change) = approval(&tx, &own());
        let raw = tx.encode().unwrap();
        assert_eq!(charged(&s, &r, &raw).map(|_| ()), no_approval());
        joint_facts_of(&mut s, &C, &change, FACTS);
        approvals::prove(&mut s, &cx, &ApprovalProve { wallet: C, kind: 1, id, number: H, code_at: G }).unwrap();
        lands(&mut s, &r, &raw);
        let rec = wallet_delegates::record(&s, &C).unwrap().unwrap();
        assert_eq!((rec.delegate, rec.seq), (delegate, nonce + 1));
        assert!(!wallet_delegates::term_holds(&s, &C, 1).unwrap());
        assert!(wallet_delegates::term_holds(&s, &C, nonce + 1).unwrap());
        assert_eq!(wallet_delegates::wallet_delegate(&s, &r, &C).unwrap(), (delegate != [0; 20]).then_some(delegate));
        assert!(proven(&s, &change).is_none());
    }
    // The current delegate can give up this authority even while
    // Ethereum input is frozen. Neither a former delegate nor a replay
    // can change the sequence. Test the handler with a known signer.
    let frozen = Params::new(Rules { eth_input_frozen: 1, ..r.clone() });
    let resign = |state: &mut State, address: [u8; 20]| {
        let h = TxHeader { rule_version: r.version, ..header(1, address_word(&address), 0) };
        let signer = Signer::PreIdentity { address };
        let resign_cx = Cx { header: &h, signer: &signer, params: &frozen, ..cx };
        wallet_delegates::renounce(state, &resign_cx, &wd::WalletDelegateRenounce { wallet: C })
    };
    let reject = || Err(Fail::Rule(Reject::field(wd::NOT_DELEGATE, 1, 0)));
    let before = s.roots();
    assert_eq!(resign(&mut s, [8; 20]), reject());
    assert_eq!(s.roots(), before);
    assert_eq!(resign(&mut s, TO), Ok(()));
    let end = wallet_delegates::record(&s, &C).unwrap().unwrap();
    assert_eq!((end.delegate, end.seq), ([0; 20], 5));
    let after = s.roots();
    assert_eq!(resign(&mut s, TO), reject());
    assert_eq!(s.roots(), after);
}
