//! The test signers and one valid transaction of each operation, shared
//! by the admission tests and the pinned vectors: rule version 1's
//! BALANCE_TRANSFER and the later rule versions' operations
//! (`Rules::with_later_ops`).

use chain_tx::hash::{address_word, keccak256, B32, ZERO32};
use chain_tx::ids::{self, NETWORK_ID_VALIDATOR_2};
use chain_tx::ops::{self, code, BudgetLimit, Op};
use chain_tx::shared::{self, Policy, PolicyMember, PolicyNode};
use chain_tx::testing::{SessionKey, Wallet};
use chain_tx::{Rules, SignedTx, TxHeader};

pub const T0: u64 = 1_800_000_000_000;
pub const HOUR: u64 = 3_600_000;
pub const DAY: u64 = 24 * HOUR;

/// The rule set these tests' operations run under: rule version 1's
/// values with the later rule versions' operations open
/// (`Rules::with_later_ops`, CHAIN-SPEC's [L] text). Rule version 1 itself,
/// gated to BALANCE_TRANSFER between address accounts, is `gated()`.
pub fn rules() -> Rules {
    Rules::with_later_ops(NETWORK_ID_VALIDATOR_2)
}

/// Rule version 1, gated (CHAIN-SPEC 1.3).
#[allow(dead_code)]
pub fn gated() -> Rules {
    Rules::v1(NETWORK_ID_VALIDATOR_2)
}

pub fn wallet() -> Wallet {
    Wallet::from_seed(b"rc15 wallet")
}

pub fn session() -> SessionKey {
    SessionKey::from_seed(b"rc15 session key")
}

/// Two more members of the shared account, in ascending address order as
/// co-signers are listed (CHAIN-SPEC 1.9).
pub fn cosigners() -> [Wallet; 2] {
    let mut w = [Wallet::from_seed(b"rc15 co-signer 1"), Wallet::from_seed(b"rc15 co-signer 2")];
    w.sort_by_key(|w| w.address());
    w
}

/// `n` co-signers, seeds "rc15 co-signer 1" to `n`, ascending by address.
pub fn many_cosigners(n: usize) -> Vec<Wallet> {
    let mut w: Vec<Wallet> = (1..=n).map(|i| Wallet::from_seed(format!("rc15 co-signer {i}").as_bytes())).collect();
    w.sort_by_key(|w| w.address());
    w
}

/// A shared account (CHAIN-SPEC 1.9).
pub fn shared_account() -> B32 {
    keccak256(b"rc15 shared account")
}

/// A transaction for the shared account, role 0 the wallet.
pub fn shared_header() -> TxHeader {
    TxHeader { principal: shared_account(), ..wallet_header() }
}

pub fn member_node(i: u8) -> PolicyNode {
    PolicyNode::new(shared::node::MEMBER, vec![], vec![i])
}

/// k of the first `n` members.
pub fn k_of(k: u8, n: u8) -> Vec<PolicyNode> {
    let mut nodes: Vec<PolicyNode> = (0..n).map(member_node).collect();
    nodes.push(PolicyNode::new(shared::node::AT_LEAST, (0..n).collect(), vec![k]));
    nodes
}

/// The shared account's policy: the wallet and the two co-signers; MONEY
/// 2 of 3, POLICY 3 of 3, RECOVERY 2 of 3.
pub fn member_policy() -> Policy {
    let [c1, c2] = cosigners();
    Policy::from_rules(
        [wallet(), c1, c2].iter().map(|w| PolicyMember { kind: shared::MEMBER_WALLET, id: w.key_id() }).collect(),
        vec![
            (shared::class::MONEY, k_of(2, 3)),
            (shared::class::POLICY, k_of(3, 3)),
            (shared::class::RECOVERY, k_of(2, 3)),
        ],
    )
}

pub fn principal() -> B32 {
    keccak256(b"rc15 principal")
}

pub fn grant_id() -> B32 {
    keccak256(b"rc15 grant")
}

pub fn wallet_header() -> TxHeader {
    TxHeader {
        rule_version: 1,
        principal: principal(),
        key_type: 1,
        key_id: wallet().key_id(),
        not_before: T0,
        expires_at: T0 + HOUR,
        fee_mode: 3,
        max_fee: 10u128.pow(18),
        max_work: 100_000,
        ..TxHeader::default()
    }
}

pub fn session_header() -> TxHeader {
    TxHeader { key_type: 2, key_id: session().key_id(), auth_ref: grant_id(), ..wallet_header() }
}

/// A signed transaction's wire bytes.
pub fn signed(h: TxHeader, op: &Op) -> Vec<u8> {
    cosigned(h, op, &[])
}

/// A signed transaction's wire bytes, with co-signer entries after role 0
/// in the order given.
pub fn cosigned(h: TxHeader, op: &Op, cosigners: &[Wallet]) -> Vec<u8> {
    let mut tx = SignedTx {
        network_id: NETWORK_ID_VALIDATOR_2,
        header: h,
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![match tx.header.key_type {
        2 => session().entry(&id),
        _ => wallet().entry(&id),
    }];
    tx.signatures.extend(cosigners.iter().map(|w| w.cosigner_entry(&id)));
    tx.encode().unwrap()
}

pub fn transfer() -> Op {
    Op::BalanceTransfer(ops::BalanceTransfer {
        asset_id: ids::asset_fake6529(),
        amount: 5 * 10u128.pow(18),
        recipient_kind: ops::RECIPIENT_ADDRESS,
        recipient: address_word(&[0x22; 20]),
        memo: ZERO32,
    })
}

pub fn rating() -> Op {
    Op::RatingSet(ops::RatingSet {
        matter: ops::MATTER_REP,
        target_kind: ops::TARGET_PRINCIPAL,
        target: keccak256(b"someone"),
        category: ids::category_id("Art"),
        category_name: "Art".into(),
        value: -40,
        prior_version: 0,
    })
}

pub fn grant() -> ops::CapabilityGrant {
    let k = session();
    ops::CapabilityGrant {
        grantee_kind: ops::GRANTEE_KEY,
        grantee: k.key_id(),
        grantee_key_type: 2,
        grantee_public_key: k.public_key().to_vec(),
        ops: vec![code::PROFILE_REPLACE, code::RATING_SET],
        flags: 0,
        scopes: vec![],
        budgets: vec![
            BudgetLimit { kind: 1, asset_id: ZERO32, limit: 1_000 },
            BudgetLimit { kind: 2, asset_id: ZERO32, limit: 1_000 },
            BudgetLimit { kind: 4, asset_id: ids::asset_fake6529(), limit: 10u128.pow(18) },
        ],
        not_before: 0,
        expires_at: T0 + 90 * DAY,
        accept_mode: ops::ACCEPT_NONE,
    }
}

pub fn identity_create() -> (TxHeader, Op) {
    let h = TxHeader { principal: ZERO32, ..wallet_header() };
    let op = Op::IdentityCreate(ops::IdentityCreate {
        legacy_id: [0; 16],
        handle: "first_name".into(),
        profile_doc_cid: vec![],
    });
    (h, op)
}

pub fn policy_set() -> Op {
    Op::PolicySet(member_policy())
}

pub fn recovery_start() -> Op {
    Op::RecoveryStart(member_policy())
}

pub fn shared_create() -> Op {
    Op::SharedCreate(member_policy())
}

pub fn policy_cancel() -> Op {
    Op::PolicyCancel(ops::PolicyCancel { kind: ops::CANCEL_WEAKENING, proposal_id: ZERO32 })
}

pub fn proposal_id() -> B32 {
    keccak256(b"rc15 proposal")
}

/// A proposal of the shared account: the transfer, for 14 days.
pub fn proposal_terms() -> ops::ProposalCreate {
    let Op::BalanceTransfer(action) = transfer() else { unreachable!() };
    ops::ProposalCreate {
        account: shared_account(),
        expires_at: T0 + 14 * DAY,
        op_type: code::BALANCE_TRANSFER,
        action,
    }
}

pub fn proposal_create() -> Op {
    Op::ProposalCreate(proposal_terms())
}

/// Two approvals: the co-signers' signatures over the approval digest of
/// `proposal_terms` under `proposal_id`.
pub fn proposal_approve() -> Op {
    let digest = shared::approve_digest(&NETWORK_ID_VALIDATOR_2, &proposal_id(), &proposal_terms());
    Op::ProposalApprove(ops::ProposalApprove {
        proposal_id: proposal_id(),
        approvals: cosigners().iter().map(|w| w.sign(&digest).to_vec()).collect(),
    })
}

/// An EXECUTE listing approvers 0 and 1 for node 0.
pub fn proposal_execute() -> Op {
    Op::ProposalExecute(ops::ProposalExecute {
        proposal_id: proposal_id(),
        rep_reads: vec![ops::RepRead { node: 0, approver: 0 }, ops::RepRead { node: 0, approver: 1 }],
    })
}

/// A route of two shares: an account and an address.
pub fn payout_set() -> ops::PayoutSet {
    ops::PayoutSet {
        validator_key_id: ZERO32,
        recipients: vec![
            ops::PayoutRecipient { kind: ops::RECIPIENT_PRINCIPAL, id: keccak256(b"a friend's account"), bps: 2_500 },
            ops::PayoutRecipient { kind: ops::RECIPIENT_ADDRESS, id: address_word(&[0x33; 20]), bps: 7_500 },
        ],
    }
}

/// A claim of two pending credits.
pub fn pending_claim() -> Op {
    let mut ids = vec![ids::pending_id(&keccak256(b"a sender"), 0), ids::pending_id(&keccak256(b"a sender"), 1)];
    ids.sort();
    Op::PendingClaim(ops::PendingClaim { pending_ids: ids })
}

/// The first set, one valid signed transaction each, in FIRST_SET's order.
pub fn valid_set() -> Vec<Vec<u8>> {
    let (h, ic) = identity_create();
    vec![
        signed(h, &ic),
        signed(session_header(), &Op::ProfileReplace(ops::ProfileReplace { expected_version: 0, doc_cid: cid() })),
        signed(
            wallet_header(),
            &Op::HandleClaim(ops::HandleClaim { handle: "new_name".into(), expected_current: "old_name".into() }),
        ),
        signed(wallet_header(), &Op::NonceSkip(ops::NonceSkip { key_id: session().key_id(), lane: 1, new_next: 9 })),
        signed(wallet_header(), &Op::CapabilityGrant(grant())),
        signed(
            session_header(),
            &Op::CapabilityRevoke(ops::CapabilityRevoke {
                grant_id: grant_id(),
                expected_version: 1,
                p2p_seq_cutoff: 0,
            }),
        ),
        signed(session_header(), &rating()),
        signed(wallet_header(), &transfer()),
        // The shared account's POLICY rule: all three members.
        cosigned(shared_header(), &policy_set(), &cosigners()),
        // Its RECOVERY rule: two of them.
        cosigned(shared_header(), &recovery_start(), &cosigners()[..1]),
        signed(wallet_header(), &proposal_create()),
        signed(wallet_header(), &proposal_approve()),
        signed(wallet_header(), &shared_create()),
        cosigned(shared_header(), &policy_cancel(), &cosigners()),
        signed(wallet_header(), &proposal_execute()),
        signed(wallet_header(), &Op::PayoutSet(payout_set())),
        // An address no account has bound claims for principal zero.
        signed(TxHeader { principal: ZERO32, ..wallet_header() }, &pending_claim()),
        signed(wallet_header(), &Op::IdentityKeep),
        signed(wallet_header(), &Op::IdentityLeave),
    ]
}

pub fn cid() -> Vec<u8> {
    let mut c = vec![0x01, 0x55, 0x12, 0x20];
    c.extend([0x5a; 32]);
    c
}

/// P40 as written, before rule version 1 narrows it: every grant form,
/// fee modes 0-3, allowance units, and the given currency asset, which fees are paid in.
pub fn p40_rules(network_id: B32, currency_asset: B32) -> Rules {
    let reg = chain_tx::schema::registry();
    let mut grant_ops: Vec<u16> =
        reg.ops().iter().filter(|o| o.form == chain_tx::schema::Form::Envelope).map(|o| o.code).collect();
    grant_ops.push(code::DISCUSS);
    let mut r = Rules::with_later_ops(network_id);
    r.ops.extend([(code::ACCOUNT_CONTROL_CHANGE, 1), (code::CAPABILITY_ACCEPT, 1)]);
    // P40 §2.4 addition 2's wallet-only set, which P40 checks when it
    // resolves the signer.
    r.wallet_only_ops = vec![code::IDENTITY_CREATE, code::ACCOUNT_CONTROL_CHANGE, code::CAPABILITY_GRANT];
    r.fee_modes = vec![0, 1, 2, 3];
    r.pre_identity_fee_modes = vec![0, 2];
    r.grantee_kinds = vec![ops::GRANTEE_KEY, ops::GRANTEE_PRINCIPAL];
    r.accept_modes = vec![ops::ACCEPT_NONE, ops::ACCEPT_REQUIRED];
    r.grant_flags = ops::FLAG_PROXY_USE;
    r.grant_scopes = true;
    r.grant_ops = grant_ops;
    r.budget_kinds = vec![1, 2, 3, 4];
    r.grant_fee_budget_required = false;
    r.grant_rating_budget_required = false;
    r.allowance_units = true;
    r.currency_asset = currency_asset;
    r
}
