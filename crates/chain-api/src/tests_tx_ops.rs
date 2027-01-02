//! The operations' rows ([`crate::tx_ops`]): every operation's fields from a
//! real transaction, built from its typed body and encoded with chain-tx's
//! codec, then read back the way `GET /chain/tx/{id}` reads a block's item,
//! to the exact JSON; who signed, as the header says; and the table's
//! completeness against chain-tx's operations, so an operation can't reach
//! a block without its row.
//!
//! A family that adds an operation adds its case to [`cases`].

use chain_tx::ai_channels as ach;
use chain_tx::ai_ops::{self as ao, ServingGrant, ServingGrantOwn, ServingGrantPost};
use chain_tx::asset_ops as aso;
use chain_tx::champions as ch;
use chain_tx::content_ops as cto;
use chain_tx::curation as cu;
use chain_tx::envelope::SignedTx;
use chain_tx::escrow as eo;
use chain_tx::eth_ops as etho;
use chain_tx::hash::{address_word, keccak256, B32};
use chain_tx::header::{SigEntry, TxHeader, ROLE_COSIGNER, ROLE_JOINER, ROLE_MERGE_SOURCE};
use chain_tx::ids::{self, kind};
use chain_tx::market_ops as mo;
use chain_tx::merges as mg;
use chain_tx::mls_devices as md;
use chain_tx::nft_ops as no;
use chain_tx::ops::{self, code, Op};
use chain_tx::private_groups as pg;
use chain_tx::ptdh_ops as po;
use chain_tx::schema::{registry, Form, Value as Ce};
use chain_tx::shared::{class, Policy, PolicyMember, PolicyNode, MEMBER_HELPER, MEMBER_WALLET};
use chain_tx::sponsor as so;
use chain_tx::statements as st;
use chain_tx::testing::{P256Wallet, Passkey, SessionKey, Wallet};
use chain_tx::versions::{self, Definition};
use chain_tx::wallet_delegates::{self as wd, KEY_TYPE_DELEGATE};
use chain_tx::wallet_rules::{self as wr, RecoveryStart2, WalletLock, WalletPolicy};
use chain_tx::wave_ops as wo;
use node_api::chain::{SignerRole, TxOp, TxSigner};
use node_api::hex::{h, h32};
use serde_json::{json, Value};

use crate::tx_ops::{self, entry, Tx, ENTRIES, NOT_RUN};

/// An identity: header field 2 of an identity's transaction.
const P: B32 = [0x1d; 32];
const E: u128 = 1_000_000_000_000_000_000;
/// 2^256 - 1, a token ID as NFTDelegation's uint256 writes it.
const MAX_U256: &str = "115792089237316195423570985008687907853269984665640564039457584007913129639935";

fn x32(n: u8) -> String {
    h32(&[n; 32])
}

fn x20(n: u8) -> String {
    h(&[n; 20])
}

fn word(n: u8) -> B32 {
    address_word(&[n; 20])
}

/// The ID of the `i`-th object of `k` the transaction `tx_id` makes.
fn made(tx_id: &B32, i: u32, k: u16) -> String {
    h32(&ids::object_id(tx_id, i, k))
}

fn wallet() -> Wallet {
    Wallet::from_seed(b"tx_ops signer")
}

/// The signing wallet's address, as the JSON writes it.
fn signer() -> String {
    h(&wallet().address())
}

/// A CIDv1 (raw, sha2-256).
fn cid() -> Vec<u8> {
    [&[0x01, 0x55, 0x12, 0x20][..], &[0xc1; 32]].concat()
}

fn header(principal: B32) -> TxHeader {
    TxHeader {
        rule_version: 7,
        principal,
        key_type: 1,
        key_id: wallet().key_id(),
        nonce: 3,
        not_before: 1_000,
        expires_at: 61_000,
        fee_mode: 3,
        max_fee: E,
        max_work: 100_000,
        ..TxHeader::default()
    }
}

/// A transaction of `op` under `header`, its signature list `sigs` (given
/// its txId): its bytes as a block stores them, and its txId.
fn encoded(op: &Op, header: TxHeader, sigs: impl Fn(&B32) -> Vec<SigEntry>) -> (Vec<u8>, B32) {
    let mut tx = SignedTx {
        network_id: if chain_tx::schema::POOL_OPS.contains(&op.code()) {
            [7; 32]
        } else if uses_joint(op.code(), op.version()) {
            ids::NETWORK_ID_CHAIN_1
        } else {
            [0x4e; 32]
        },
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: Vec::new(),
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = sigs(&id);
    (tx.encode().unwrap(), id)
}

/// One operation's case: its body, its principal, and the JSON its row
/// gives, from the txId.
struct Case {
    op: Op,
    principal: B32,
    want: Box<dyn Fn(&B32) -> Value>,
}

fn case(op: Op, principal: B32, want: impl Fn(&B32) -> Value + 'static) -> Case {
    Case { op, principal, want: Box::new(want) }
}

// The dependency includes its synthetic fixtures for tests. They must not
// enable any additional payment path in the ordinary wallet.
#[cfg(not(feature = "test-clock"))]
#[test]
fn ordinary_wallet_has_no_offline_payment_profile() {
    use chain_tx::actions::agent_grants::Profile;
    let r = Profile::Paid.rules();
    assert!(r.private_ticket_payments());
    for &(op, version) in &r.ops {
        assert!(!crate::send::ticket_payment(&r, op, version));
    }
}

/// Use the original field expectations with another schedule and signer.
#[cfg(feature = "test-clock")]
pub(crate) fn check_examples(mut check: impl FnMut(&Op, TxHeader, &Wallet, &dyn Fn(&B32) -> Value)) {
    let w = wallet();
    for c in cases() {
        check(&c.op, header(c.principal), &w, &*c.want);
    }
}

fn transfer_to(kind: u8, recipient: B32, memo: B32) -> ops::BalanceTransfer {
    ops::BalanceTransfer { asset_id: [0xa5; 32], amount: 7 * E, recipient_kind: kind, recipient, memo }
}

fn policy() -> Policy {
    Policy {
        version: 1,
        members: vec![PolicyMember { kind: 1, id: word(0xa1) }, PolicyMember { kind: 1, id: word(0xa2) }],
        nodes: vec![PolicyNode { class: 1, op: 1, inputs: vec![], arg: vec![0] }],
    }
}

fn policy_json(name: &str) -> Value {
    json!({
        "type": name,
        "version": 1,
        "members": [ { "kind": "wallet", "id": x20(0xa1) }, { "kind": "wallet", "id": x20(0xa2) } ],
        "nodes": 1
    })
}

/// A wallet's rules (Policy version 2, rule version 9): two signers and a
/// recovery helper; EVERYDAY the first alone, up to 100 a day; MONEY both
/// signers; RECOVERY the second or the helper; a 7-day delay; the second
/// signer may stop a recovery alone.
fn policy2() -> WalletPolicy {
    let member = |i: u8| PolicyNode::new(1, vec![], vec![i]);
    let any = |of: Vec<u8>| {
        let mut n: Vec<PolicyNode> = of.iter().map(|i| member(*i)).collect();
        n.push(PolicyNode::new(4, (0..of.len() as u8).collect(), vec![1]));
        n
    };
    let both = {
        let mut n = vec![member(0), member(1)];
        n.push(PolicyNode::new(4, vec![0, 1], vec![2]));
        n
    };
    let members = vec![
        PolicyMember { kind: MEMBER_WALLET, id: word(0xa1) },
        PolicyMember { kind: MEMBER_WALLET, id: word(0xa2) },
        PolicyMember { kind: MEMBER_HELPER, id: word(0xa3) },
    ];
    let rules = vec![
        (class::MONEY, both.clone()),
        (class::POLICY, both),
        (class::RECOVERY, any(vec![1, 2])),
        (class::EVERYDAY, vec![member(0)]),
    ];
    WalletPolicy::from_rules(members, rules, 100 * E, 7).with_solo_stop(1)
}

/// `policy2`'s fields, as a row writes them.
fn policy2_json() -> Value {
    json!({
        "version": 2,
        "members": [
            { "kind": 1, "kind_name": "wallet", "id": x20(0xa1) },
            { "kind": 1, "kind_name": "wallet", "id": x20(0xa2) },
            { "kind": 3, "kind_name": "helper", "id": x20(0xa3) }
        ],
        "nodes": policy2().policy.nodes.len(),
        "classes": ["money", "policy", "recovery", "everyday"],
        "daily_limit": "100000000000000000000",
        "recovery_delay_days": 7,
        "solo_stop": x20(0xa2)
    })
}

fn rating(matter: u8, name: &str, value: i64) -> ops::RatingSet {
    let category = if name.is_empty() { [0; 32] } else { ids::category_id(name) };
    ops::RatingSet {
        matter,
        target_kind: ops::TARGET_PRINCIPAL,
        target: [0x1e; 32],
        category,
        category_name: name.into(),
        value,
        prior_version: 2,
    }
}

fn group(n: u8) -> wo::GroupRef {
    wo::GroupRef { group_id: [n; 32], version: 0 }
}

fn config() -> wo::DecisionConfig {
    wo::DecisionConfig {
        kind: wo::decision::RANK,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -10,
        max_vote: 10,
        per_entry_cap: 100,
        voting_start: 1_000,
        voting_end: 2_000,
        first_result: 2_000,
        gaps: vec![60_000],
        rolling: true,
        winners_per_result: 1,
        ballots: 1,
        max_winners: 1,
        ..wo::DecisionConfig::default()
    }
}

fn config_json() -> Value {
    json!({
        "kind": "rank", "credit_source": "tdh", "credit_param": null, "creditor": null,
        "credit_scope": "decision", "credit_mode": "current", "min_vote": "-10", "max_vote": "10",
        "per_entry_cap": "100", "participation_start": 0, "participation_end": 0, "voting_start": 1000,
        "voting_end": 2000, "first_result": 2000, "gaps": ["60000"], "rolling": true, "schedule_end": 0,
        "time_lock": "0", "winners_per_result": 1, "max_entries_per_author": 0, "outcome_template_hash": null,
        "ballots": "public", "threshold": "0", "hold_ms": "0", "max_winners": 1
    })
}

/// A decision's credit source reads as its word. 2 and 3 are reserved and
/// have none, so they read null, as any code the row doesn't name.
#[test]
fn a_decisions_credit_source_reads_as_its_word_or_null() {
    let source = |s: u8| {
        let decision = Box::new(wo::DecisionConfig { credit_source: s, ..config() });
        let create = wo::DecisionCreate {
            wave_id: [0x77; 32],
            expected_version: 1,
            vote_group: group(0x7d),
            decision,
            ..wo::DecisionCreate::default()
        };
        let (_, op, _) = read_back(&case(Op::DecisionCreate(Box::new(create)), P, |_| Value::Null));
        op.unwrap().fields["config"]["credit_source"].clone()
    };
    let words: Vec<Value> = (1..=5).map(source).collect();
    assert_eq!(words, vec![json!("tdh"), Value::Null, Value::Null, json!("rep"), json!("card_set_tdh")]);
}

/// Every row's case, and more than one where a row reads its body two
/// ways.
/// A made-up Ethereum header of block `n` in Prague's 21 fields, as RLP:
/// what `eth_proof::header_fields` reads its number and roots from.
fn eth_header(n: u64) -> Vec<u8> {
    fn s(b: &[u8]) -> Vec<u8> {
        match b.len() {
            1 if b[0] < 0x80 => b.to_vec(),
            l if l <= 55 => [&[0x80 + l as u8][..], b].concat(),
            l => {
                let lb: Vec<u8> = (l as u32).to_be_bytes().into_iter().skip_while(|x| *x == 0).collect();
                [&[0xb7 + lb.len() as u8][..], &lb, b].concat()
            }
        }
    }
    fn int(v: u64) -> Vec<u8> {
        let b: Vec<u8> = v.to_be_bytes().into_iter().skip_while(|x| *x == 0).collect();
        s(&b)
    }
    let fields = [
        s(&[1; 32]),
        s(&[2; 32]),
        s(&[0xfe; 20]),
        s(&[3; 32]),
        s(&[4; 32]),
        s(&[5; 32]),
        s(&[0; 256]),
        int(0),
        int(n),
        int(30_000_000),
        int(0),
        int(1_796_000_000 + 2 * n),
        s(&[]),
        s(&[6; 32]),
        s(&[0; 8]),
        int(7),
        s(&[8; 32]),
        int(0),
        int(0),
        s(&[9; 32]),
        s(&[10; 32]),
    ]
    .concat();
    let len = u16::try_from(fields.len()).expect("a header under 64 KiB").to_be_bytes();
    [&[0xf9][..], &len, &fields].concat()
}

fn cases() -> Vec<Case> {
    let zero = [0; 32];
    let token_1234 = {
        let mut t = [0; 32];
        t[30..].copy_from_slice(&1234u16.to_be_bytes());
        t
    };
    vec![
        // ---- identities and profiles
        case(
            Op::IdentityCreate(ops::IdentityCreate {
                legacy_id: [0; 16],
                handle: "holder4".into(),
                profile_doc_cid: vec![],
            }),
            zero,
            |id| {
                json!({ "type": "identity_create", "identity": h32(&ids::object_id(id, 0, kind::PRINCIPAL)),
                        "handle": "holder4", "legacy_id": null, "doc_cid": null })
            },
        ),
        case(
            Op::IdentityCreate(ops::IdentityCreate {
                legacy_id: [0x0a; 16],
                handle: String::new(),
                profile_doc_cid: cid(),
            }),
            zero,
            |id| {
                json!({ "type": "identity_create", "identity": h32(&ids::object_id(id, 0, kind::PRINCIPAL)),
                        "handle": null, "legacy_id": "0a0a0a0a-0a0a-0a0a-0a0a-0a0a0a0a0a0a", "doc_cid": h(&cid()) })
            },
        ),
        case(
            Op::ProfileReplace(ops::ProfileReplace { expected_version: 4, doc_cid: cid() }),
            P,
            |_| json!({ "type": "profile_replace", "version": 4, "doc_cid": h(&cid()) }),
        ),
        case(
            Op::ProfileReplace(ops::ProfileReplace { expected_version: 5, doc_cid: vec![] }),
            P,
            |_| json!({ "type": "profile_replace", "version": 5, "doc_cid": null }),
        ),
        case(
            Op::HandleClaim(ops::HandleClaim { handle: "holder5".into(), expected_current: "holder4".into() }),
            P,
            |_| json!({ "type": "handle_claim", "handle": "holder5", "previous": "holder4" }),
        ),
        case(
            Op::HandleClaim(ops::HandleClaim { handle: "holder4".into(), expected_current: String::new() }),
            P,
            |_| json!({ "type": "handle_claim", "handle": "holder4", "previous": null }),
        ),
        case(
            Op::AccountControlChange(ops::AccountControlChange {
                expected_anchor: [0xa1; 20],
                new_anchor: [0xa2; 20],
                expected_funds_policy: ops::FUNDS_ANY_BOUND,
                new_funds_policy: ops::FUNDS_ANCHOR_ONLY,
            }),
            P,
            |_| {
                json!({ "type": "account_control_change", "anchor": x20(0xa2), "previous_anchor": x20(0xa1),
                        "funds_policy": "anchor_only", "previous_funds_policy": "any_bound" })
            },
        ),
        case(Op::PolicySet(policy()), P, |_| policy_json("policy_set")),
        case(Op::RecoveryStart(policy()), P, |_| policy_json("recovery_start")),
        // A wallet's, at opVersion 2 and principal zero (rule version 9).
        case(Op::PolicySet2(policy2()), [0; 32], |_| {
            let mut v = policy2_json();
            v["type"] = json!("policy_set");
            v["words"] = json!("Wallet rules set: 2 signers and 1 recovery helper; everyday payments up to 100 a day");
            v
        }),
        case(Op::RecoveryStart2(RecoveryStart2 { policy: policy2(), starters: 0b110 }), [0; 32], |_| {
            let mut v = policy2_json();
            v["type"] = json!("recovery_start");
            v["starters"] = json!([1, 2]);
            v["words"] = json!("Recovery started by 2 signers; the new rules have 2 signers and 1 recovery helper");
            v
        }),
        case(
            Op::WalletLock(WalletLock { action: wr::LOCK }),
            [0; 32],
            |_| json!({ "type": "wallet_lock", "action": "lock", "words": "Wallet locked" }),
        ),
        case(
            Op::WalletLock(WalletLock { action: wr::UNLOCK }),
            [0; 32],
            |_| json!({ "type": "wallet_lock", "action": "unlock", "words": "Wallet unlocked" }),
        ),
        // Rule version 17 (delayed large payments): a hold of a payment, and
        // a cancel of one hold.
        case(
            Op::PaymentHold(chain_tx::holds::PaymentHold {
                action: chain_tx::holds::HOLD,
                op_type: code::BALANCE_TRANSFER,
                op_version: 1,
                body: vec![1, 2, 3],
                hold_id: [0; 32],
            }),
            [0; 32],
            |_| {
                json!({ "type": "payment_hold", "action": "hold", "held_op_type": 0x0901, "held_op": "balance_transfer",
                        "held_op_version": 1, "held_body": "0x010203", "hold_id": null })
            },
        ),
        case(
            Op::PaymentHold(chain_tx::holds::PaymentHold {
                action: chain_tx::holds::CANCEL,
                hold_id: [7; 32],
                ..Default::default()
            }),
            [0; 32],
            |_| {
                json!({ "type": "payment_hold", "action": "cancel", "held_op_type": 0, "held_op": "0x0000",
                        "held_op_version": 0, "held_body": null, "hold_id": h32(&[7; 32]) })
            },
        ),
        // Rule version 18 (6529 Approvals v2 on Ethereum): a wallet's
        // approval of a transaction, proven from held Ethereum headers.
        case(
            Op::ApprovalProve(chain_tx::approvals::ApprovalProve {
                wallet: [0xa7; 20],
                kind: chain_tx::approvals::kind::TRANSACTION,
                id: [0x3c; 32],
                number: 21_000_000,
                code_at: 20_999_000,
            }),
            [0; 32],
            |_| {
                json!({ "type": "approval_prove", "wallet": x20(0xa7), "kind": "transaction",
                        "approval": h32(&[0x3c; 32]), "ethereum_block": "21000000", "code_block": "20999000" })
            },
        ),
        case(
            Op::ValidatorSeatSet(chain_tx::validator_seat::ValidatorSeatSet { account: word(0xa3) }),
            P,
            |_| json!({ "type": "validator_seat_set", "account": x20(0xa3), "words": "Validator seat set" }),
        ),
        case(
            Op::ValidatorSeatSet(chain_tx::validator_seat::ValidatorSeatSet { account: [0; 32] }),
            P,
            |_| json!({ "type": "validator_seat_set", "account": null, "words": "Validator seat cleared" }),
        ),
        case(
            Op::PolicyCancel(ops::PolicyCancel { kind: ops::CANCEL_RECOVERY, proposal_id: [0; 32] }),
            [0; 32],
            |_| json!({ "type": "policy_cancel", "kind": "recovery", "proposal": null, "words": "Recovery stopped" }),
        ),
        case(
            Op::PolicyCancel(ops::PolicyCancel { kind: ops::CANCEL_WEAKENING, proposal_id: [0; 32] }),
            [0; 32],
            |_| {
                json!({ "type": "policy_cancel", "kind": "weakening", "proposal": null,
                        "words": "Waiting change stopped" })
            },
        ),
        case(Op::SharedCreate(policy()), P, |id| {
            let mut v = policy_json("shared_create");
            v["account"] = json!(made(id, 0, kind::PRINCIPAL));
            v
        }),
        case(
            Op::ProposalCreate(ops::ProposalCreate {
                account: [0x5a; 32],
                expires_at: 90_000,
                op_type: code::BALANCE_TRANSFER,
                action: transfer_to(ops::RECIPIENT_ADDRESS, word(0xb1), zero),
            }),
            P,
            |id| {
                json!({ "type": "proposal_create", "proposal": h32(&ids::proposal_id(id)), "account": x32(0x5a),
                        "expires_at": 90000,
                        "action": { "type": "balance_transfer", "recipient": x20(0xb1), "recipient_kind": "address",
                                    "amount": "7000000000000000000", "asset": x32(0xa5), "memo": null } })
            },
        ),
        case(
            Op::NetworkCreate(chain_tx::network::NetworkCreate {
                account: chain_tx::network::account(),
                expires_at: 90000,
                action: chain_tx::network::NetworkAction::main_stage(zero),
                creator_indices: vec![1],
            }),
            P,
            |id| {
                json!({"type":"proposal_create","account":h32(&chain_tx::network::account()),"expires_at":90000,
        "proposal":h32(&ids::proposal_id(id)), "action":{"type":"main_stage_set","opVersion":1,"decision":null}})
            },
        ),
        case(
            Op::ProposalApprove2(chain_tx::network::ProposalApprove2 {
                proposal_id: [0x5b; 32],
                entries: vec![chain_tx::network::ApprovalEntry {
                    form: 1,
                    account: P,
                    indices: vec![0],
                    proof: vec![1; 65],
                    co_proofs: vec![],
                }],
            }),
            P,
            |_| json!({"type":"proposal_approve","proposal":x32(0x5b),"approvals":1,"action":{"type":"network_proposal"}}),
        ),
        case(
            Op::ProposalExecute2([0x5b; 32]),
            P,
            |_| json!({"type":"proposal_execute","proposal":x32(0x5b),"action":{"type":"network_proposal"}}),
        ),
        // Rule version 15's form (N3.9): PROPOSAL_CREATE at opVersion 2, its
        // action a listed pair's, named by type and opVersion.
        case(
            Op::ProposalCreate2(Box::new(chain_tx::proposal_actions::ProposalCreate2 {
                account: [0x5a; 32],
                expires_at: 90_000,
                action: chain_tx::proposal_actions::Action::Transfer(transfer_to(
                    ops::RECIPIENT_ADDRESS,
                    word(0xb1),
                    zero,
                )),
                creator_indices: Vec::new(),
            })),
            P,
            |id| {
                json!({ "type": "proposal_create", "proposal": h32(&ids::proposal_id(id)), "account": x32(0x5a),
                        "expires_at": 90000, "action": { "type": "balance_transfer", "opVersion": 1 } })
            },
        ),
        // PROPOSAL_APPROVE at opVersion 3 (N3.9): a member's own approval of
        // a listed pair's action, with the expiry it signs and its act.
        case(
            Op::ProposalApprove3(Box::new(chain_tx::proposal_actions::ProposalApprove3 {
                proposal_id: [0x5b; 32],
                account: [0x5a; 32],
                action: chain_tx::proposal_actions::Action::PolicyCancel(ops::PolicyCancel {
                    kind: ops::CANCEL_WEAKENING,
                    proposal_id: zero,
                }),
                expires_at: 90_000,
                act: chain_tx::proposal_actions::ACT_APPROVE,
            })),
            P,
            |_| {
                json!({ "type": "proposal_approve", "proposal": x32(0x5b), "account": x32(0x5a),
                        "expires_at": 90000, "action": { "type": "policy_cancel", "opVersion": 1 }, "act": "approve" })
            },
        ),
        // PROPOSAL_EXECUTE at opVersion 3 (N3.9): it names its pair.
        case(
            Op::ProposalExecute3(chain_tx::proposal_actions::ProposalExecute3 {
                proposal_id: [0x5b; 32],
                op_type: code::POLICY_CANCEL,
                op_version: 1,
            }),
            P,
            |_| {
                json!({ "type": "proposal_execute", "proposal": x32(0x5b),
                        "action": { "type": "policy_cancel", "opVersion": 1 } })
            },
        ),
        case(
            Op::ProposalApprove(ops::ProposalApprove { proposal_id: [0x5b; 32], approvals: vec![vec![0x11; 65]; 2] }),
            P,
            |_| json!({ "type": "proposal_approve", "proposal": x32(0x5b), "approvals": 2 }),
        ),
        case(
            Op::PolicyCancel(ops::PolicyCancel { kind: ops::CANCEL_PROPOSAL, proposal_id: [0x5b; 32] }),
            P,
            |_| json!({ "type": "policy_cancel", "kind": "proposal", "proposal": x32(0x5b) }),
        ),
        case(
            Op::PolicyCancel(ops::PolicyCancel { kind: ops::CANCEL_WEAKENING, proposal_id: zero }),
            P,
            |_| json!({ "type": "policy_cancel", "kind": "weakening", "proposal": null }),
        ),
        case(
            Op::ProposalExecute(ops::ProposalExecute {
                proposal_id: [0x5b; 32],
                rep_reads: vec![ops::RepRead { node: 1, approver: 0 }],
            }),
            P,
            |_| json!({ "type": "proposal_execute", "proposal": x32(0x5b), "rep_reads": 1 }),
        ),
        case(Op::IdentityKeep, P, |_| json!({ "type": "identity_keep", "wallet": signer() })),
        case(Op::IdentityLeave, P, |_| json!({ "type": "identity_leave", "wallet": signer() })),
        case(
            Op::IdentityJoin(ops::IdentityJoin { wallet: [0xa3; 20] }),
            P,
            |_| json!({ "type": "identity_join", "wallet": x20(0xa3) }),
        ),
        case(
            Op::IdentityRemove(ops::IdentityRemove { wallet: [0xa3; 20] }),
            P,
            |_| json!({ "type": "identity_remove", "wallet": x20(0xa3) }),
        ),
        // ---- identity merges (rule version 10)
        case(Op::IdentityMerge(mg::IdentityMerge { from: [0x2e; 32], keep_handle: 1, max_units: 8 }), P, |id| {
            json!({ "type": "identity_merge", "merge": made(id, 0, kind::MERGE), "into": x32(0x1d),
                        "from": x32(0x2e), "handles": "swapped", "max_units": 8 })
        }),
        case(Op::IdentityMerge(mg::IdentityMerge { from: [0x2e; 32], keep_handle: 0, max_units: 0 }), P, |id| {
            json!({ "type": "identity_merge", "merge": made(id, 0, kind::MERGE), "into": x32(0x1d),
                        "from": x32(0x2e), "handles": "kept", "max_units": 0 })
        }),
        case(
            Op::IdentityMergeStep(mg::IdentityMergeStep { into: [0x1d; 32], max_units: 48 }),
            zero,
            |_| json!({ "type": "identity_merge_step", "into": x32(0x1d), "max_units": 48 }),
        ),
        // ---- profile statements (rule version 10)
        case(
            Op::ProfileStatementSet(st::ProfileStatementSet {
                slot: 3,
                expected_version: 0,
                statement_type: 0x0101,
                content_hash: [0xc7; 32],
            }),
            P,
            |_| {
                json!({ "type": "profile_statement_set", "statement": h32(&st::statement_id(&P, 3)), "slot": 3,
                        "version": 0, "statement_type": 257, "statement_class": "profile",
                        "content_hash": x32(0xc7), "set_by": "wallet" })
            },
        ),
        case(
            Op::ProfileStatementSet(st::ProfileStatementSet {
                slot: 64,
                expected_version: 2,
                statement_type: 0x8001,
                content_hash: [0xc8; 32],
            }),
            P,
            |_| {
                json!({ "type": "profile_statement_set", "statement": h32(&st::statement_id(&P, 64)), "slot": 64,
                        "version": 2, "statement_type": 32769, "statement_class": "wallet_only",
                        "content_hash": x32(0xc8), "set_by": "wallet" })
            },
        ),
        case(Op::ProfileStatementRemove(st::ProfileStatementRemove { slot: 3, expected_version: 5 }), P, |_| {
            json!({ "type": "profile_statement_remove", "statement": h32(&st::statement_id(&P, 3)), "slot": 3,
                        "version": 5 })
        }),
        // ---- delegations
        case(
            Op::DelegationSet(ops::DelegationSet {
                collection: [0xc0; 20],
                delegate: [0xd0; 20],
                use_case: ops::use_case::MINTING,
                all_tokens: 0,
                token_id: token_1234,
                expiry: u64::MAX,
            }),
            P,
            |_| {
                json!({ "type": "delegation_set", "scope": "identity", "holder": x32(0x1d), "collection": x20(0xc0),
                        "all_collections": false, "delegate": x20(0xd0), "use_case": 2, "all_tokens": false,
                        "token_id": "1234", "expiry_s": "18446744073709551615" })
            },
        ),
        case(
            Op::DelegationSet(ops::DelegationSet {
                collection: ops::ALL_COLLECTIONS,
                delegate: [0xd0; 20],
                use_case: ops::use_case::ALL,
                all_tokens: 1,
                token_id: zero,
                expiry: 0,
            }),
            zero,
            |_| {
                json!({ "type": "delegation_set", "scope": "wallet", "holder": signer(), "collection": x20(0x88),
                        "all_collections": true, "delegate": x20(0xd0), "use_case": 1, "all_tokens": true,
                        "token_id": null, "expiry_s": null })
            },
        ),
        case(
            Op::DelegationRevoke(ops::DelegationRevoke {
                scope: ops::SCOPE_ADDRESS,
                holder: word(0xa1),
                collection: [0xc0; 20],
                delegate: [0xd0; 20],
                use_case: ops::use_case::SUB_DELEGATION,
                all_tokens: 0,
                token_id: [0xff; 32],
            }),
            zero,
            |_| {
                json!({ "type": "delegation_revoke", "scope": "wallet", "holder": x20(0xa1), "collection": x20(0xc0),
                        "all_collections": false, "delegate": x20(0xd0), "use_case": 998, "all_tokens": false,
                        "token_id": MAX_U256 })
            },
        ),
        // ---- the identity extras
        case(
            Op::HandleRelease(chain_tx::identity_extras::HandleRelease { expected_current: "alice_1".into() }),
            P,
            |_| json!({ "type": "handle_release", "handle": "alice_1" }),
        ),
        case(
            Op::IdentityExit(chain_tx::identity_extras::IdentityExit { from: P }),
            zero,
            |_| json!({ "type": "identity_exit", "identity": x32(0x1d) }),
        ),
        case(
            Op::DelegationManagerSet(chain_tx::identity_extras::DelegationManagerSet {
                scope: ops::SCOPE_IDENTITY,
                holder: P,
                collection: [0xc0; 20],
                delegate: [0xd0; 20],
                use_case: 3,
                all_tokens: 0,
                token_id: [0xff; 32],
                expiry: 1_800_000_000,
            }),
            zero,
            |_| {
                json!({ "type": "delegation_manager_set", "scope": "identity", "holder": x32(0x1d),
                        "collection": x20(0xc0), "all_collections": false, "delegate": x20(0xd0), "use_case": 3,
                        "all_tokens": false, "token_id": MAX_U256, "expiry_s": "1800000000" })
            },
        ),
        case(
            Op::DelegationManagerRevoke(ops::DelegationRevoke {
                scope: ops::SCOPE_ADDRESS,
                holder: word(0xa1),
                collection: [0xc0; 20],
                delegate: [0xd0; 20],
                use_case: 3,
                all_tokens: 0,
                token_id: [0xff; 32],
            }),
            zero,
            |_| {
                json!({ "type": "delegation_manager_revoke", "scope": "wallet", "holder": x20(0xa1),
                        "collection": x20(0xc0), "all_collections": false, "delegate": x20(0xd0), "use_case": 3,
                        "all_tokens": false, "token_id": MAX_U256 })
            },
        ),
        case(
            Op::DelegationRenounce(ops::DelegationRevoke {
                scope: ops::SCOPE_ADDRESS,
                holder: word(0xa1),
                collection: [0xc0; 20],
                delegate: [0xd0; 20],
                use_case: ops::use_case::SUB_DELEGATION,
                all_tokens: 0,
                token_id: [0xff; 32],
            }),
            zero,
            |_| {
                json!({ "type": "delegation_renounce", "scope": "wallet", "holder": x20(0xa1),
                        "collection": x20(0xc0), "all_collections": false, "delegate": x20(0xd0), "use_case": 998,
                        "all_tokens": false, "token_id": MAX_U256 })
            },
        ),
        // ---- keys and grants
        case(
            Op::NonceSkip(ops::NonceSkip { key_id: [0x6b; 32], lane: 2, new_next: u64::MAX }),
            P,
            |_| json!({ "type": "nonce_skip", "key_id": x32(0x6b), "lane": 2, "next": "18446744073709551615" }),
        ),
        case(
            Op::CapabilityGrant(ops::CapabilityGrant {
                grantee_kind: ops::GRANTEE_KEY,
                grantee: [0x6c; 32],
                grantee_key_type: 2,
                grantee_public_key: vec![0x6d; 32],
                ops: vec![code::PROFILE_REPLACE, code::RATING_SET],
                flags: ops::FLAG_PROXY_USE,
                scopes: vec![ops::Scope { object_kind: kind::WAVE, object_id: [0x77; 32] }],
                budgets: vec![
                    ops::BudgetLimit { kind: ops::budget::NIC, asset_id: zero, limit: 50 },
                    ops::BudgetLimit { kind: ops::budget::FEE, asset_id: [0xa5; 32], limit: E },
                ],
                not_before: 1_000,
                expires_at: 2_000,
                accept_mode: ops::ACCEPT_NONE,
            }),
            P,
            |id| {
                json!({ "type": "capability_grant", "grant": made(id, 0, kind::CAPABILITY), "grantee_kind": "key",
                        "grantee": x32(0x6c), "grantee_key_type": 2, "grantee_key_type_name": "ed25519",
                        "grantee_public_key": h(&[0x6d; 32]), "ops": ["profile_replace", "rating_set"], "flags": 1,
                        "flag_names": ["proxy_use"],
                        "scopes": [ { "object_kind": 0x0501, "object_kind_name": "wave", "object": x32(0x77) } ],
                        "budgets": [ { "kind": "nic", "asset": null, "limit": "50" },
                                     { "kind": "fee", "asset": x32(0xa5), "limit": "1000000000000000000" } ],
                        "not_before": 1000, "expires_at": 2000, "accept_mode": "none" })
            },
        ),
        case(
            Op::CapabilityAccept(ops::CapabilityAccept { grant_id: [0x6e; 32], expected_version: 1, accept: true }),
            P,
            |_| json!({ "type": "capability_accept", "grant": x32(0x6e), "version": 1, "accept": true }),
        ),
        case(
            Op::CapabilityRevoke(ops::CapabilityRevoke {
                grant_id: [0x6e; 32],
                expected_version: 2,
                p2p_seq_cutoff: 0,
            }),
            P,
            |_| json!({ "type": "capability_revoke", "grant": x32(0x6e), "version": 2, "p2p_seq_cutoff": null }),
        ),
        case(
            Op::CapabilityRevoke(ops::CapabilityRevoke {
                grant_id: [0x6e; 32],
                expected_version: 2,
                p2p_seq_cutoff: 9,
            }),
            P,
            |_| json!({ "type": "capability_revoke", "grant": x32(0x6e), "version": 2, "p2p_seq_cutoff": "9" }),
        ),
        // A contract wallet's delegate (rule version 19): named, the term
        // ended by its wallet, and renounced by the delegate.
        case(
            Op::WalletDelegateSet(wd::WalletDelegateSet { delegate: [0xd1; 20] }),
            [0; 32],
            |_| json!({ "type": "wallet_delegate_set", "delegate": x20(0xd1) }),
        ),
        case(
            Op::WalletDelegateSet(wd::WalletDelegateSet { delegate: [0; 20] }),
            [0; 32],
            |_| json!({ "type": "wallet_delegate_set", "delegate": null }),
        ),
        case(
            Op::WalletDelegateRenounce(wd::WalletDelegateRenounce { wallet: [0x3c; 20] }),
            [0; 32],
            |_| json!({ "type": "wallet_delegate_renounce", "wallet": x20(0x3c) }),
        ),
        // ---- messaging devices
        case(
            Op::MlsDeviceSet(md::MlsDeviceSet {
                key_id: [0x6b; 32],
                mls_sig_key: [0x58; 32],
                suites: vec![0x004E],
                last_resort_kp: vec![0x6f; 4],
                inbox: vec![0x70; 3],
                expires_at: 5_000_000,
                expected_version: 0,
            }),
            P,
            |_| {
                json!({ "type": "mls_device_set", "key_id": x32(0x6b), "mls_sig_key": x32(0x58), "suites": [78],
                        "last_resort_kp": "0x6f6f6f6f", "inbox": "0x707070", "expires_at": 5_000_000, "version": 0 })
            },
        ),
        case(
            Op::MlsDeviceRemove(md::MlsDeviceRemove { key_id: [0x6b; 32], expected_version: 2 }),
            P,
            |_| json!({ "type": "mls_device_remove", "key_id": x32(0x6b), "version": 2 }),
        ),
        // ---- private groups
        case(
            Op::PrivateGroupCreate(pg::PrivateGroupCreate {
                wave_id: [0x80; 32],
                class: pg::RULE,
                disclosure: pg::PUBLIC,
                commit_key: [0x81; 32],
                inbox_key: [0x82; 32],
                relay: [0x83; 32],
                day_cap: 3 * E,
                pay_until_ms: 90_000,
            }),
            P,
            |id| {
                json!({ "type": "private_group_create", "group": made(id, 0, kind::PRIVATE_GROUP),
                        "wave": x32(0x80), "class": "rule", "disclosure": "public", "commit_key": x32(0x81),
                        "inbox_key": x32(0x82), "relay": x32(0x83), "day_cap": "3000000000000000000",
                        "pay_until": 90_000 })
            },
        ),
        case(
            Op::KeyEpochCommit(Box::new(pg::KeyEpochCommit {
                g: [0x84; 32],
                n: 6,
                ref_slot: 41,
                entry_hash: [0x85; 32],
                epoch_commitment: [0x86; 32],
                next_key: [0x87; 32],
                next_inbox: [0x88; 32],
                next_relay: [0x89; 32],
            })),
            P,
            |_| {
                json!({ "type": "key_epoch_commit", "group": x32(0x84), "epoch": 6, "form": "joiner",
                        "ref_slot": "41", "entry_hash": x32(0x85), "epoch_commitment": x32(0x86),
                        "next_key": x32(0x87), "next_inbox": x32(0x88), "next_relay": x32(0x89) })
            },
        ),
        case(
            Op::KeyEpochProposal(pg::KeyEpochProposal { g: [0x84; 32], n: 6, index: 2, entry_hash: [0x8a; 32] }),
            P,
            |_| {
                json!({ "type": "key_epoch_proposal", "group": x32(0x84), "epoch": 6, "index": 2,
                        "entry_hash": x32(0x8a) })
            },
        ),
        case(
            Op::KeyEpochRepair(pg::KeyEpochRepair {
                g: [0x84; 32],
                m: 4,
                new_key: [0x8b; 32],
                cause: pg::CAUSE_ABSENT,
            }),
            P,
            |_| json!({ "type": "key_epoch_repair", "group": x32(0x84), "to_epoch": 4, "new_key": x32(0x8b), "cause": "absent" }),
        ),
        case(
            Op::PrivateGroupRestart(pg::PrivateGroupRestart {
                g: [0x84; 32],
                expected_epoch: 6,
                expected_policy_version: 2,
                class: pg::INVITE,
                disclosure: pg::SEALED,
                commit_key: [0x8c; 32],
                inbox_key: [0x8d; 32],
                relay: [0x8e; 32],
                day_cap: 5,
                pay_until_ms: 70_000,
            }),
            P,
            |id| {
                json!({ "type": "private_group_restart", "group": x32(0x84),
                        "successor": made(id, 0, kind::PRIVATE_GROUP), "epoch": 6, "policy_version": 2,
                        "class": "invite", "disclosure": "sealed", "commit_key": x32(0x8c), "inbox_key": x32(0x8d),
                        "relay": x32(0x8e), "day_cap": "5", "pay_until": 70_000 })
            },
        ),
        case(
            Op::PrivateGroupPayerSet(pg::PrivateGroupPayerSet { g: [0x84; 32], day_cap: 0, pay_until_ms: 80_000 }),
            P,
            |_| json!({ "type": "private_group_payer_set", "group": x32(0x84), "day_cap": "0", "pay_until": 80_000 }),
        ),
        // ---- groups and roles
        case(
            Op::GroupCreate(wo::GroupCreate {
                controller: P,
                visibility: wo::group::PUBLIC,
                def_hash: zero,
                predicate_mode: wo::group::ALL_CLAUSES,
                clauses: vec![wo::Clause {
                    metric: wo::group::REP,
                    category: [0x7c; 32],
                    rater: zero,
                    min: -5,
                    max: 100,
                }],
                includes: vec![wo::Member { kind: wo::group::PRINCIPAL, value: [0x1e; 32] }],
                excludes: vec![wo::Member { kind: wo::group::ADDRESS, value: word(0xa4) }],
            }),
            P,
            |id| {
                json!({ "type": "group_create", "group": made(id, 0, kind::GROUP), "controller": x32(0x1d),
                        "visibility": "public", "def_hash": null,
                        "predicate_mode": "all_clauses",
                        "clauses": [ { "metric": "rep", "category": x32(0x7c), "rater": null, "min": "-5",
                                       "max": "100" } ],
                        "includes": [ { "kind": "identity", "member": x32(0x1e) } ],
                        "excludes": [ { "kind": "address", "member": x20(0xa4) } ] })
            },
        ),
        case(
            Op::GroupReplace(wo::GroupReplace {
                group_id: [0x7d; 32],
                expected_version: 3,
                def_hash: [0x7e; 32],
                predicate_mode: wo::group::LIST_ONLY,
                ..wo::GroupReplace::default()
            }),
            P,
            |_| {
                json!({ "type": "group_replace", "group": x32(0x7d), "version": 3, "controller": null,
                        "def_hash": x32(0x7e), "predicate_mode": "list_only", "clauses": [], "includes": [],
                        "excludes": [] })
            },
        ),
        case(
            Op::RoleGrant(wo::RoleGrant {
                scope_id: [0x77; 32],
                role: wo::role::MODERATOR,
                member: [0x1e; 32],
                expires_at: 5_000,
                expected_version: 1,
            }),
            P,
            |_| {
                json!({ "type": "role_grant", "scope": x32(0x77), "role": "moderator", "member": x32(0x1e),
                        "expires_at": 5000, "version": 1 })
            },
        ),
        case(
            Op::RoleRevoke(wo::RoleRevoke {
                scope_id: [0x77; 32],
                role: wo::role::ADMIN,
                member: word(0xa4),
                expected_version: 2,
            }),
            P,
            |_| {
                json!({ "type": "role_revoke", "scope": x32(0x77), "role": "admin", "member": x20(0xa4),
                        "version": 2 })
            },
        ),
        // ---- waves
        case(
            Op::WaveCreate(wo::WaveCreate {
                wave_type: wo::wave::CHAT,
                read_group: group(0x7d),
                metadata_cid: cid(),
                ..wo::WaveCreate::default()
            }),
            P,
            |id| {
                json!({ "type": "wave_create", "wave": made(id, 0, kind::WAVE), "wave_type": "chat", "controller": null,
                        "read_group": { "group": x32(0x7d), "version": 0 }, "post_group": null, "admin_group": null,
                        "metadata_cid": h(&cid()) })
            },
        ),
        case(
            Op::WavePolicyReplace(Box::new(wo::WavePolicyReplace {
                wave_id: [0x77; 32],
                expected_version: 2,
                new_controller: P,
                ..wo::WavePolicyReplace::default()
            })),
            P,
            |_| {
                json!({ "type": "wave_policy_replace", "wave": x32(0x77), "version": 2, "decision": null,
                        "config_version": 0, "controller": x32(0x1d), "read_group": null, "post_group": null,
                        "admin_group": null, "submit_group": null, "vote_group": null, "metadata_cid": null,
                        "config": null })
            },
        ),
        case(
            Op::WavePolicyReplace(Box::new(wo::WavePolicyReplace {
                wave_id: [0x77; 32],
                expected_version: 2,
                decision_id: [0x79; 32],
                expected_config_version: 4,
                vote_group: group(0x7d),
                decision: Some(Box::new(config())),
                ..wo::WavePolicyReplace::default()
            })),
            P,
            |_| {
                json!({ "type": "wave_policy_replace", "wave": x32(0x77), "version": 2, "decision": x32(0x79),
                        "config_version": 4, "controller": null, "read_group": null, "post_group": null,
                        "admin_group": null, "submit_group": null,
                        "vote_group": { "group": x32(0x7d), "version": 0 }, "metadata_cid": null,
                        "config": config_json() })
            },
        ),
        case(
            Op::WaveClose(wo::WaveClose { wave_id: [0x77; 32], expected_version: 3, disposition: wo::wave::ARCHIVE }),
            P,
            |_| json!({ "type": "wave_close", "wave": x32(0x77), "version": 3, "disposition": "archive" }),
        ),
        case(
            Op::ModerationDecide(wo::ModerationDecide {
                wave_id: [0x77; 32],
                policy_version: 1,
                action: wo::wave::DISQUALIFY,
                subjects: vec![wo::SubjectRef { subject_id: [0x78; 32], version: 1 }],
                reason_hash: zero,
                until: 0,
            }),
            P,
            |_| {
                json!({ "type": "moderation_decide", "wave": x32(0x77), "policy_version": 1, "action": "disqualify",
                        "subjects": [ { "subject": x32(0x78), "version": 1 } ], "reason_hash": null, "until": 0 })
            },
        ),
        // ---- decisions, entries, votes and polls
        case(
            Op::WavePauseSet(wo::WavePauseSet {
                decision_id: [0x79; 32],
                expected_config_version: 1,
                pause_id: 1,
                expected_pause_version: 0,
                start: 1_000,
                end: 2_000,
                reason: 3,
            }),
            P,
            |_| {
                json!({ "type": "wave_pause_set", "decision": x32(0x79), "config_version": 1, "pause_id": 1,
                        "pause_version": 0, "start": 1000, "end": 2000, "reason": 3 })
            },
        ),
        case(
            Op::WavePauseRemove(wo::WavePauseRemove {
                decision_id: [0x79; 32],
                pause_id: 1,
                expected_pause_version: 1,
            }),
            P,
            |_| json!({ "type": "wave_pause_remove", "decision": x32(0x79), "pause_id": 1, "pause_version": 1 }),
        ),
        case(
            Op::DecisionOpen(wo::DecisionOpen {
                decision_id: [0x79; 32],
                expected_config_version: 2,
                work_credit_au: 10,
                work_fund_tokens: E,
            }),
            P,
            |_| {
                json!({ "type": "decision_open", "decision": x32(0x79), "config_version": 2, "work_credit_au": "10",
                        "work_fund_tokens": "1000000000000000000" })
            },
        ),
        case(
            Op::SubmissionCreate(wo::SubmissionCreate {
                decision_id: [0x79; 32],
                expected_config_version: 2,
                manifest_hash: [0x7a; 32],
                content_cid: cid(),
            }),
            P,
            |id| {
                json!({ "type": "submission_create", "entry": made(id, 0, kind::ENTRY), "decision": x32(0x79),
                        "config_version": 2,
                        "manifest_hash": x32(0x7a), "content_cid": h(&cid()) })
            },
        ),
        case(
            Op::SubmissionWithdraw(wo::SubmissionWithdraw { entry_id: [0x7b; 32], expected_version: 1 }),
            P,
            |_| json!({ "type": "submission_withdraw", "entry": x32(0x7b), "version": 1 }),
        ),
        case(
            Op::VoteSet(wo::VoteSet {
                decision_id: [0x79; 32],
                expected_config_version: 2,
                entry_id: [0x7b; 32],
                amount: -3,
                prior_vote_version: 0,
                budget_scope: 1,
            }),
            P,
            |_| {
                json!({ "type": "vote_set", "decision": x32(0x79), "config_version": 2, "entry": x32(0x7b),
                        "amount": "-3", "prior_version": "0", "budget_scope": "decision" })
            },
        ),
        case(
            Op::PollCreate(wo::PollCreate {
                wave_id: [0x77; 32],
                options_hash: [0x7f; 32],
                option_count: 3,
                max_choices: 1,
                close_time: 9_000,
                min_tdh: 0,
                only_posters: false,
                snapshot_day: 20_786,
            }),
            P,
            |id| {
                json!({ "type": "poll_create", "poll": made(id, 0, kind::POLL), "wave": x32(0x77),
                        "options_hash": x32(0x7f), "option_count": 3,
                        "max_choices": 1, "close_time": 9000, "min_tdh": "0", "only_posters": false,
                        "snapshot_day": 20786 })
            },
        ),
        case(
            Op::PollBallotSet(wo::PollBallotSet {
                poll_id: [0x80; 32],
                selection: 2,
                prior_version: 0,
                wallet: [0xa1; 20],
            }),
            P,
            |_| {
                json!({ "type": "poll_ballot_set", "poll": x32(0x80), "selection": 2, "prior_version": 0,
                        "wallet": x20(0xa1) })
            },
        ),
        case(
            Op::SettlementRequest(wo::SettlementRequest { decision_id: [0x79; 32], occurrence: 1, max_entries: 50 }),
            zero,
            |_| json!({ "type": "settlement_request", "decision": x32(0x79), "occurrence": 1, "max_entries": 50 }),
        ),
        case(
            Op::VoteRelease(wo::VoteRelease { decision_id: [0x79; 32], voter: P }),
            zero,
            |_| json!({ "type": "vote_release", "decision": x32(0x79), "voter": x32(0x1d) }),
        ),
        case(
            Op::DecisionCreate(Box::new(wo::DecisionCreate {
                wave_id: [0x77; 32],
                expected_version: 1,
                vote_group: group(0x7d),
                decision: Box::new(config()),
                ..wo::DecisionCreate::default()
            })),
            P,
            |id| {
                json!({ "type": "decision_create", "decision": made(id, 0, kind::DECISION), "wave": x32(0x77),
                        "version": 1, "submit_group": null,
                        "vote_group": { "group": x32(0x7d), "version": 0 }, "metadata_cid": null,
                        "config": config_json() })
            },
        ),
        case(
            Op::DecisionArchive(wo::DecisionArchive {
                decision_id: [0x79; 32],
                expected_config_version: 3,
                disposition: wo::wave::ARCHIVE,
            }),
            P,
            |_| {
                json!({ "type": "decision_archive", "decision": x32(0x79), "config_version": 3,
                        "disposition": "archive" })
            },
        ),
        case(
            Op::SubmissionEdit(wo::SubmissionEdit {
                entry_id: [0x7b; 32],
                expected_version: 1,
                manifest_hash: [0x7a; 32],
                content_cid: cid(),
            }),
            P,
            |id| {
                json!({ "type": "submission_edit", "entry": made(id, 0, kind::ENTRY), "replaces": x32(0x7b),
                        "version": 1, "manifest_hash": x32(0x7a), "content_cid": h(&cid()) })
            },
        ),
        // The decision export (rule version 18): a line, then a stop, a
        // zero line with no notice or window.
        case(
            Op::DecisionExportSet(wo::DecisionExportSet {
                wave_id: [0x78; 32],
                decision_id: [0x79; 32],
                expected_export_version: 2,
                export_line: [0x5a; 20],
                export_notice_sec: 86_400,
                export_window_sec: 604_800,
            }),
            P,
            |_| {
                json!({ "type": "decision_export_set", "wave": x32(0x78), "decision": x32(0x79),
                        "export_version": 2, "export_line": x20(0x5a), "notice_s": 86_400,
                        "window_s": 604_800 })
            },
        ),
        case(
            Op::DecisionExportSet(wo::DecisionExportSet {
                wave_id: [0x78; 32],
                decision_id: [0x79; 32],
                expected_export_version: 3,
                ..Default::default()
            }),
            P,
            |_| {
                json!({ "type": "decision_export_set", "wave": x32(0x78), "decision": x32(0x79),
                        "export_version": 3, "export_line": null, "notice_s": 0, "window_s": 0 })
            },
        ),
        // ---- curation
        case(
            Op::CurationCreate(cu::CurationCreate {
                wave_id: [0x77; 32],
                expected_version: 2,
                curators: group(0x7d),
                metadata_cid: cid(),
                order_key: [0x80; 16],
            }),
            P,
            |id| {
                json!({ "type": "curation_create", "curation": made(id, 0, kind::CURATION), "wave": x32(0x77),
                        "wave_version": 2, "curators": { "group": x32(0x7d), "version": 0 },
                        "metadata_cid": h(&cid()), "order_key": h(&[0x80; 16]) })
            },
        ),
        case(
            Op::CurationReplace(cu::CurationReplace {
                curation_id: [0x7a; 32],
                expected_version: 1,
                curators: wo::GroupRef { group_id: [0x7d; 32], version: 3 },
                metadata_cid: cid(),
                order_key: [0x40; 16],
            }),
            P,
            |_| {
                json!({ "type": "curation_replace", "curation": x32(0x7a), "version": 1,
                        "curators": { "group": x32(0x7d), "version": 3 }, "metadata_cid": h(&cid()),
                        "order_key": h(&[0x40; 16]) })
            },
        ),
        case(
            Op::CurationClose(cu::CurationClose { curation_id: [0x7a; 32], expected_version: 2 }),
            P,
            |_| json!({ "type": "curation_close", "curation": x32(0x7a), "version": 2 }),
        ),
        case(
            Op::CurationEntrySet(cu::CurationEntrySet {
                curation_id: [0x7a; 32],
                expected_curation_version: 2,
                item_id: [0x7b; 32],
                act: cu::act::SET,
                expected_version: 0,
                order_key: [0x40; 16],
            }),
            P,
            |_| {
                json!({ "type": "curation_entry_set", "curation": x32(0x7a), "curation_version": 2,
                        "entry": x32(0x7b), "act": "set", "version": 0, "order_key": h(&[0x40; 16]) })
            },
        ),
        case(
            Op::CurationEntrySet(cu::CurationEntrySet {
                curation_id: [0x7a; 32],
                expected_curation_version: 2,
                item_id: [0x7b; 32],
                act: cu::act::REMOVE,
                expected_version: 3,
                order_key: [0; 16],
            }),
            P,
            |_| {
                json!({ "type": "curation_entry_set", "curation": x32(0x7a), "curation_version": 2,
                        "entry": x32(0x7b), "act": "remove", "version": 3, "order_key": h(&[0; 16]) })
            },
        ),
        case(
            Op::CurationPostSet(cu::CurationPostSet {
                curation_id: [0x7a; 32],
                expected_curation_version: 2,
                post_id: [0x7b; 32],
                act: cu::act::SET,
                expected_version: 0,
                order_key: [0x40; 16],
            }),
            P,
            |_| {
                json!({ "type": "curation_post_set", "curation": x32(0x7a), "curation_version": 2,
                        "post": x32(0x7b), "act": "set", "version": 0, "order_key": h(&[0x40; 16]) })
            },
        ),
        case(
            Op::CurationPostSet(cu::CurationPostSet {
                curation_id: [0x7a; 32],
                expected_curation_version: 2,
                post_id: [0x7b; 32],
                act: cu::act::REMOVE,
                expected_version: 3,
                order_key: [0; 16],
            }),
            P,
            |_| {
                json!({ "type": "curation_post_set", "curation": x32(0x7a), "curation_version": 2,
                        "post": x32(0x7b), "act": "remove", "version": 3, "order_key": h(&[0; 16]) })
            },
        ),
        // ---- REP and NIC
        case(Op::RatingSet(rating(ops::MATTER_REP, "Art", 500)), P, |_| {
            json!({ "type": "rating_set", "matter": "rep", "target_kind": "identity", "target": x32(0x1e),
                    "category": h32(&ids::category_id("Art")), "category_name": "Art", "value": "500",
                    "prior_version": "2" })
        }),
        case(Op::RatingSet(rating(ops::MATTER_NIC, "", -20)), P, |_| {
            json!({ "type": "rating_set", "matter": "nic", "target_kind": "identity", "target": x32(0x1e),
                    "category": null, "category_name": null, "value": "-20", "prior_version": "2" })
        }),
        // ---- proxy TDH
        case(
            Op::PtdhGrant(Box::new(po::PtdhGrant {
                scope: po::GrantScope {
                    flags: po::scope::NIC | po::scope::REP,
                    categories: vec![[0x7c; 32]],
                    ..po::GrantScope::default()
                },
                end_day: 20_800,
                grantees: vec![
                    po::PtdhGrantee { kind: po::grantee::PRINCIPAL, id: [0x1e; 32] },
                    po::PtdhGrantee { kind: po::grantee::ADDRESS, id: word(0xa4) },
                ],
                amounts: vec![1_000],
            })),
            P,
            |id| {
                json!({ "type": "ptdh_grant",
                        "scope": { "flags": 6, "flag_names": ["nic", "rep"], "categories": [x32(0x7c)],
                                   "rep_waves": [], "waves": [], "decisions": [] },
                        "end_day": 20800,
                        "grantees": [ { "kind": "identity", "grantee": x32(0x1e),
                                        "grant": made(id, 0, kind::PTDH_GRANT) },
                                      { "kind": "address", "grantee": x20(0xa4),
                                        "grant": made(id, 1, kind::PTDH_GRANT) } ],
                        "amounts": ["1000"] })
            },
        ),
        case(
            Op::PtdhRevoke(po::PtdhRevoke { grant_ids: vec![[0x81; 32]] }),
            P,
            |_| json!({ "type": "ptdh_revoke", "grants": [x32(0x81)] }),
        ),
        case(
            Op::PtdhEndSet(po::PtdhEndSet { grant_id: [0x81; 32], end_day: 0 }),
            P,
            |_| json!({ "type": "ptdh_end_set", "grant": x32(0x81), "end_day": 0 }),
        ),
        case(
            Op::PtdhRate(po::PtdhRate { rating: rating(ops::MATTER_REP, "Art", 7), grant_id: [0x81; 32] }),
            zero,
            |_| {
                json!({ "type": "ptdh_rate", "matter": "rep", "target_kind": "identity", "target": x32(0x1e),
                        "category": h32(&ids::category_id("Art")), "category_name": "Art", "value": "7",
                        "prior_version": "2", "grant": x32(0x81) })
            },
        ),
        // ---- money, payouts and awards
        case(Op::BalanceTransfer(transfer_to(ops::RECIPIENT_ADDRESS, word(0xb1), zero)), zero, |_| {
            json!({ "type": "balance_transfer", "recipient": x20(0xb1), "recipient_kind": "address",
                    "amount": "7000000000000000000", "asset": x32(0xa5), "memo": null })
        }),
        case(Op::BalanceTransfer(transfer_to(ops::RECIPIENT_PRINCIPAL, [0x1e; 32], [0x3c; 32])), P, |_| {
            json!({ "type": "balance_transfer", "recipient": x32(0x1e), "recipient_kind": "identity",
                    "amount": "7000000000000000000", "asset": x32(0xa5), "memo": x32(0x3c) })
        }),
        case(
            Op::PayoutSet(ops::PayoutSet {
                validator_key_id: zero,
                recipients: vec![
                    ops::PayoutRecipient { kind: ops::RECIPIENT_PRINCIPAL, id: [0x1e; 32], bps: 2_500 },
                    ops::PayoutRecipient { kind: ops::RECIPIENT_ADDRESS, id: word(0xa4), bps: 7_500 },
                ],
            }),
            P,
            |_| {
                json!({ "type": "payout_set", "validator_key": null,
                        "recipients": [ { "kind": "identity", "recipient": x32(0x1e), "bps": 2500 },
                                        { "kind": "address", "recipient": x20(0xa4), "bps": 7500 } ] })
            },
        ),
        case(
            Op::PendingClaim(ops::PendingClaim { pending_ids: vec![[0x82; 32], [0x83; 32]] }),
            zero,
            |_| json!({ "type": "pending_claim", "pending": [x32(0x82), x32(0x83)] }),
        ),
        case(
            Op::AwardDeliverySet(ops::AwardDeliverySet { mode: ops::MODE_CLAIM }),
            zero,
            |_| json!({ "type": "award_delivery_set", "mode": "claim" }),
        ),
        case(
            Op::AwardClaim(ops::AwardClaim { amount: 0, max_credits: 8 }),
            zero,
            |_| json!({ "type": "award_claim", "amount": "0", "all": true, "max_credits": 8 }),
        ),
        case(
            Op::AwardClaim(ops::AwardClaim { amount: 3 * E, max_credits: 8 }),
            zero,
            |_| json!({ "type": "award_claim", "amount": "3000000000000000000", "all": false, "max_credits": 8 }),
        ),
        // ---- 6529 AI's model list
        case(Op::ModelRegister(Box::new(model())), zero, |_| {
            json!({ "type": "model_register", "model": h32(&chain_tx::ai_models::model_id(&model()).unwrap()),
                    "kind": "model", "inputs": 1, "input_names": ["text"], "outputs": 3,
                    "output_names": ["text", "embedding"], "files_cid": h(&cid()), "cid_profile": 1,
                    "files_root": x32(0x6f), "total_bytes": "4294967296", "license_id": 1, "license": "Apache-2.0",
                    "license_class": "permissive", "conditions": 1, "condition_names": ["carry_license"],
                    "engines": 5, "engine_names": ["llama_cpp", "vllm"], "manifest_cid": h(&manifest()),
                    "manifest_sha256": x32(0xc2), "base_model": null, "relation": "none", "audit_refs": 0 })
        }),
        case(
            Op::ModelRegister(Box::new(chain_tx::ai_models::ModelRegister {
                kind: chain_tx::ai_models::kind::AGENT_IMAGE,
                inputs: 0,
                outputs: 0,
                engines: 0,
                license_id: 0,
                license_class: chain_tx::ai_models::license_class::NON_COMMERCIAL,
                conditions: (1 << 10) | (1 << 14),
                base_model_id: [0x77; 32],
                relation: chain_tx::ai_models::relation::FINE_TUNED,
                ..model()
            })),
            zero,
            |_| {
                let m = chain_tx::ai_models::ModelRegister {
                    kind: chain_tx::ai_models::kind::AGENT_IMAGE,
                    inputs: 0,
                    outputs: 0,
                    engines: 0,
                    license_id: 0,
                    license_class: chain_tx::ai_models::license_class::NON_COMMERCIAL,
                    conditions: (1 << 10) | (1 << 14),
                    base_model_id: [0x77; 32],
                    relation: chain_tx::ai_models::relation::FINE_TUNED,
                    ..model()
                };
                json!({ "type": "model_register", "model": h32(&chain_tx::ai_models::model_id(&m).unwrap()),
                        "kind": "agent_image", "inputs": 0, "input_names": [], "outputs": 0, "output_names": [],
                        "files_cid": h(&cid()), "cid_profile": 1, "files_root": x32(0x6f),
                        "total_bytes": "4294967296", "license_id": 0, "license": "OTHER",
                        "license_class": "non_commercial", "conditions": 17408,
                        "condition_names": ["non_commercial_base", "changeable_terms"], "engines": 0,
                        "engine_names": [], "manifest_cid": h(&manifest()), "manifest_sha256": x32(0xc2),
                        "base_model": x32(0x77), "relation": "fine_tuned", "audit_refs": 0 })
            },
        ),
        case(
            Op::ModelWithdraw(chain_tx::ai_models::ModelWithdraw { model_id: [0x78; 32] }),
            zero,
            |_| json!({ "type": "model_withdraw", "model": x32(0x78) }),
        ),
        // ---- 6529 AI's providers
        case(
            Op::ProviderRegister(ao::ProviderRegister {
                offers: ao::offer::INFERENCE | ao::offer::IPFS,
                classes: ao::class::FLOAT | ao::class::UPSTREAM,
                doc_cid: cid(),
                doc_hash: [0x44; 32],
                contact: vec![contact(1), contact(2)],
            }),
            zero,
            |_| {
                json!({ "type": "provider_register", "offers": 9, "offer_names": ["inference", "ipfs"],
                        "classes": 9, "class_names": ["float", "upstream"], "doc_cid": h(&cid()),
                        "doc_hash": x32(0x44), "contact": [h(&contact(1)), h(&contact(2))] })
            },
        ),
        case(
            Op::ProviderUpdate(ao::ProviderUpdate {
                expected_version: 3,
                offers: ao::offer::VM,
                classes: ao::class::TEE,
                doc_cid: vec![],
                doc_hash: [0; 32],
                pause: ao::pause::PAUSE,
                contact: vec![contact(1)],
            }),
            zero,
            |_| {
                json!({ "type": "provider_update", "version": 3, "offers": 2, "offer_names": ["vm"], "classes": 4,
                        "class_names": ["tee"], "doc_cid": null, "doc_hash": null, "contact": [h(&contact(1))],
                        "pause": "pause" })
            },
        ),
        case(
            Op::ServingGrant(ServingGrant::Post(ServingGrantPost {
                account: [0x5e; 20],
                auth_version: 4,
                keys: vec![[0x71; 32], [0x72; 32]],
                key_proofs: vec![vec![0x91; 64]],
                key_count: 2,
                post_before: 1_797_000_000_000,
                anchor_epoch: 1_373,
                anchor_mix: [0x53; 32],
                signature: vec![0x5a; 65],
            })),
            zero,
            |_| {
                json!({ "type": "serving_grant", "form": "signed", "provider": x20(0x5e), "number": "4",
                        "keys": [x32(0x71), x32(0x72)], "key_proofs": [h(&[0x91; 64])], "key_count": 2,
                        "post_before": 1_797_000_000_000_u64, "anchor_epoch": "1373", "anchor_mix": x32(0x53),
                        "signature": h(&[0x5a; 65]) })
            },
        ),
        case(
            Op::ServingGrant(ServingGrant::Own(ServingGrantOwn {
                account: [0x5e; 20],
                auth_version: 5,
                keys: vec![],
                key_proofs: vec![],
                key_count: 0,
                post_before: 1_797_000_000_000,
                post_before_seconds: 1_797_000_000,
            })),
            zero,
            |_| {
                json!({ "type": "serving_grant", "form": "own", "provider": x20(0x5e), "number": "5", "keys": [],
                        "key_proofs": [], "key_count": 0, "post_before": 1_797_000_000_000_u64,
                        "post_before_s": 1_797_000_000_u64 })
            },
        ),
        // ---- 6529 AI's paid channels: an opening under each kind of
        // voucher key, a claim, and a close each side sends
        case(
            Op::ChannelOpen(ach::ChannelOpen {
                provider: word(0x5e),
                amount: 5 * E,
                expires_at: 1_802_010_330_000,
                key_type: ach::KEY_ED25519,
                key: [0x0d; 32],
            }),
            zero,
            |id| {
                json!({ "type": "channel_open", "channel": made(id, 0, kind::CHANNEL), "provider": x20(0x5e),
                        "amount": "5000000000000000000", "expires_at": 1_802_010_330_000_u64, "voucher_key_type": 2,
                        "voucher_key_type_name": "ed25519", "voucher_key": x32(0x0d) })
            },
        ),
        case(
            Op::ChannelOpen(ach::ChannelOpen {
                provider: word(0x5e),
                amount: E / 10,
                expires_at: 1_799_591_160_000,
                key_type: ach::KEY_SECP256K1,
                key: word(0x3c),
            }),
            zero,
            |id| {
                json!({ "type": "channel_open", "channel": made(id, 0, kind::CHANNEL), "provider": x20(0x5e),
                        "amount": "100000000000000000", "expires_at": 1_799_591_160_000_u64, "voucher_key_type": 1,
                        "voucher_key_type_name": "secp256k1", "voucher_key": x20(0x3c) })
            },
        ),
        case(
            Op::ChannelClaim(ach::ChannelClaim {
                channel_id: [0xda; 32],
                cumulative: 2 * E,
                increase: E / 2,
                seq: 2,
                last_receipt: [0x6c; 32],
                issued_at: 1_799_419_380_000,
                signature: vec![0x0b; 64],
            }),
            zero,
            |_| {
                json!({ "type": "channel_claim", "channel": x32(0xda), "cumulative": "2000000000000000000",
                        "increase": "500000000000000000", "seq": "2", "last_receipt": x32(0x6c),
                        "issued_at": 1_799_419_380_000_u64, "signature": h(&[0x0b; 64]) })
            },
        ),
        case(
            Op::ChannelClaim(ach::ChannelClaim {
                channel_id: [0xff; 32],
                cumulative: 4 * E / 10,
                increase: 4 * E / 10,
                seq: 1,
                last_receipt: [0; 32],
                issued_at: 1_799_419_440_000,
                signature: vec![0xbe; 65],
            }),
            zero,
            |_| {
                json!({ "type": "channel_claim", "channel": x32(0xff), "cumulative": "400000000000000000",
                        "increase": "400000000000000000", "seq": "1", "last_receipt": null,
                        "issued_at": 1_799_419_440_000_u64, "signature": h(&[0xbe; 65]) })
            },
        ),
        case(
            Op::ChannelCloseCoop(ach::ChannelCloseCoop {
                channel_id: [0xda; 32],
                final_paid: 35 * E / 10,
                payer_sig: vec![0x4f; 64],
                provider_sig: vec![],
                valid_until: 1_799_423_550_000,
            }),
            zero,
            |_| {
                json!({ "type": "channel_close_coop", "channel": x32(0xda), "final_paid": "3500000000000000000",
                        "payer_sig": h(&[0x4f; 64]), "provider_sig": null, "valid_until": 1_799_423_550_000_u64 })
            },
        ),
        case(
            Op::ChannelCloseCoop(ach::ChannelCloseCoop {
                channel_id: [0x32; 32],
                final_paid: E / 2,
                payer_sig: vec![],
                provider_sig: vec![0x94; 65],
                valid_until: 1_799_424_090_000,
            }),
            zero,
            |_| {
                json!({ "type": "channel_close_coop", "channel": x32(0x32), "final_paid": "500000000000000000",
                        "payer_sig": null, "provider_sig": h(&[0x94; 65]), "valid_until": 1_799_424_090_000_u64 })
            },
        ),
        // ---- founder-run champions (rule version 17): a champion made; a
        // store's root, encrypted and not; a change of the cap with a
        // pause, of the charter with an unpause, and of the charter alone
        case(
            Op::ChampionList(Box::new(chain_tx::champion_keys::ChampionList {
                champion: [0x11; 32],
                term: 2,
                seat_table: [0x22; 32],
                attempt: 1,
                step: 1,
                turn: 3,
                digest: [0x33; 32],
                mark: 0,
                sender_day: 41,
                sender_index: 5,
                seats: vec![1],
                out: vec![2],
                endorsers: vec![3],
                signature: vec![0xaa; 96],
            })),
            P,
            |_| {
                json!({"type":"champion_list","champion":x32(0x11),"term":2,"seat_table":x32(0x22),
                "attempt":1,"step":1,"turn":3,"digest":x32(0x33),"mark":0,"sender_day":41,"sender_index":5,
                "seats":"0x01","out":"0x02","endorsers":"0x03","signature":h(&[0xaa;96])})
            },
        ),
        case(
            Op::ChampionRelease(chain_tx::champion_keys::ChampionRelease { champion: [0x11; 32] }),
            P,
            |_| json!({"type":"champion_release","champion":x32(0x11)}),
        ),
        case(
            Op::ChampionCreate(ch::ChampionCreate {
                champion: [0x1c; 32],
                charter_hash: [0xc4; 32],
                daily_out_cap: 25 * E,
                consent: vec![0x5c; 65],
            }),
            P,
            |_| {
                json!({ "type": "champion_create", "champion": x32(0x1c), "charter_hash": x32(0xc4),
                        "daily_out_cap": "25000000000000000000", "consent": h(&[0x5c; 65]) })
            },
        ),
        case(
            Op::StoreRootSet(ch::StoreRootSet {
                store: 2,
                flags: ch::STORE_ENCRYPTED,
                version: 3,
                cid: cid(),
                size_bytes: 1_048_576,
            }),
            [0x1c; 32],
            |_| {
                json!({ "type": "store_root_set", "store": 2, "flags": 1, "flag_names": ["encrypted"], "version": 3,
                        "cid": h(&cid()), "size_bytes": "1048576" })
            },
        ),
        case(
            Op::StoreRootSet(ch::StoreRootSet { store: 0, flags: 0, version: 1, cid: cid(), size_bytes: 0 }),
            [0x1c; 32],
            |_| {
                json!({ "type": "store_root_set", "store": 0, "flags": 0, "flag_names": [], "version": 1,
                        "cid": h(&cid()), "size_bytes": "0" })
            },
        ),
        case(
            Op::ChampionUpdate(ch::ChampionUpdate {
                champion: [0x1c; 32],
                fields: ch::UPDATE_CAP | ch::UPDATE_PAUSED,
                charter_hash: [0; 32],
                daily_out_cap: 5 * E,
                paused: 1,
            }),
            P,
            |_| {
                json!({ "type": "champion_update", "champion": x32(0x1c), "fields": 6,
                        "field_names": ["daily_out_cap", "paused"], "charter_hash": null,
                        "daily_out_cap": "5000000000000000000", "pause": "pause" })
            },
        ),
        case(
            Op::ChampionUpdate(ch::ChampionUpdate {
                champion: [0x1c; 32],
                fields: ch::UPDATE_CHARTER | ch::UPDATE_PAUSED,
                charter_hash: [0xc5; 32],
                daily_out_cap: 0,
                paused: 0,
            }),
            P,
            |_| {
                json!({ "type": "champion_update", "champion": x32(0x1c), "fields": 5,
                        "field_names": ["charter_hash", "paused"], "charter_hash": x32(0xc5),
                        "daily_out_cap": null, "pause": "resume" })
            },
        ),
        case(
            Op::ChampionUpdate(ch::ChampionUpdate {
                champion: [0x1c; 32],
                fields: ch::UPDATE_CHARTER,
                charter_hash: [0xc6; 32],
                daily_out_cap: 0,
                paused: 0,
            }),
            P,
            |_| {
                json!({ "type": "champion_update", "champion": x32(0x1c), "fields": 1, "field_names": ["charter_hash"],
                        "charter_hash": x32(0xc6), "daily_out_cap": null, "pause": "keep" })
            },
        ),
        // ---- escrow: a held payment a wallet controls, a prize, and the
        // four actions on an escrow
        case(
            Op::EscrowCreate(Box::new(eo::EscrowCreate {
                template: eo::template::CONTROLLED,
                asset_id: [0xa5; 32],
                target: 3 * E,
                initial_amount: E,
                controller_kind: eo::controller::ADDRESS,
                controller: word(0xc1),
                decision_id: zero,
                result_time: 0,
                deadline: 1_800_000_000_000,
                refund_to: [0; 20],
                payouts: vec![
                    eo::EscrowPayout { rank: 0, payee: [0xb1; 20], amount: E },
                    eo::EscrowPayout { rank: 0, payee: [0xb2; 20], amount: 2 * E },
                ],
            })),
            zero,
            |id| {
                json!({ "type": "escrow_create", "escrow": made(id, 0, kind::ESCROW), "template": "controlled",
                        "asset": x32(0xa5), "target": "3000000000000000000", "initial_amount": "1000000000000000000",
                        "controller_kind": "address", "controller": x20(0xc1), "decision": null, "result_time": null,
                        "deadline": 1_800_000_000_000u64, "refund_to": null,
                        "payouts": [ { "rank": 0, "payee": x20(0xb1), "amount": "1000000000000000000" },
                                     { "rank": 0, "payee": x20(0xb2), "amount": "2000000000000000000" } ] })
            },
        ),
        case(
            Op::EscrowCreate(Box::new(eo::EscrowCreate {
                template: eo::template::DECISION_PRIZE,
                asset_id: [0xa5; 32],
                target: 5 * E,
                initial_amount: 5 * E,
                controller_kind: eo::controller::NONE,
                controller: zero,
                decision_id: [0xde; 32],
                result_time: 1_790_000_000_000,
                deadline: 1_800_000_000_000,
                refund_to: [0xf1; 20],
                payouts: vec![
                    eo::EscrowPayout { rank: 1, payee: [0; 20], amount: 4 * E },
                    eo::EscrowPayout { rank: 2, payee: [0; 20], amount: E },
                ],
            })),
            P,
            |id| {
                json!({ "type": "escrow_create", "escrow": made(id, 0, kind::ESCROW), "template": "prize",
                        "asset": x32(0xa5), "target": "5000000000000000000", "initial_amount": "5000000000000000000",
                        "controller_kind": null, "controller": null, "decision": x32(0xde),
                        "result_time": 1_790_000_000_000u64, "deadline": 1_800_000_000_000u64, "refund_to": x20(0xf1),
                        "payouts": [ { "rank": 1, "payee": null, "amount": "4000000000000000000" },
                                     { "rank": 2, "payee": null, "amount": "1000000000000000000" } ] })
            },
        ),
        case(
            Op::EscrowFund(eo::EscrowFund { escrow_id: [0xe5; 32], amount: 2 * E }),
            zero,
            |_| json!({ "type": "escrow_fund", "escrow": x32(0xe5), "amount": "2000000000000000000" }),
        ),
        case(
            Op::EscrowRelease(eo::EscrowRelease { escrow_id: [0xe5; 32] }),
            P,
            |_| json!({ "type": "escrow_release", "escrow": x32(0xe5) }),
        ),
        case(
            Op::EscrowRefund(eo::EscrowRefund { escrow_id: [0xe5; 32] }),
            zero,
            |_| json!({ "type": "escrow_refund", "escrow": x32(0xe5) }),
        ),
        case(
            Op::EscrowCancel(eo::EscrowCancel { escrow_id: [0xe5; 32] }),
            zero,
            |_| json!({ "type": "escrow_cancel", "escrow": x32(0xe5) }),
        ),
        // ---- fee sponsors: an allowance for an identity and a wallet, and
        // its end
        case(
            Op::FeeSponsorSet(Box::new(so::FeeSponsorSet {
                beneficiaries: vec![
                    wo::Member { kind: so::member::PRINCIPAL, value: [0x1e; 32] },
                    wo::Member { kind: so::member::ADDRESS, value: word(0xb1) },
                ],
                ops: vec![code::RATING_SET, code::BALANCE_TRANSFER],
                per_action_cap: E,
                per_beneficiary_cap: 0,
                total_cap: 10 * E,
                per_beneficiary_day_cap: 2 * E,
                per_beneficiary_day_fail_cap: E / 2,
                flags: so::flags::COVERS_FAILURES | so::flags::ALLOWS_TIPS,
                expires_at: 1_800_000_000_000,
            })),
            zero,
            |id| {
                json!({ "type": "fee_sponsor_set", "allowance": made(id, 0, kind::SPONSOR_ALLOWANCE),
                        "beneficiaries": [ { "kind": "identity", "member": x32(0x1e) },
                                           { "kind": "address", "member": x20(0xb1) } ],
                        "ops": ["rating_set", "balance_transfer"], "per_action_cap": "1000000000000000000",
                        "per_beneficiary_cap": "0", "total_cap": "10000000000000000000",
                        "per_beneficiary_day_cap": "2000000000000000000",
                        "per_beneficiary_day_fail_cap": "500000000000000000", "flags": 5,
                        "flag_names": ["covers_failures", "allows_tips"], "expires_at": 1_800_000_000_000u64 })
            },
        ),
        case(
            Op::FeeSponsorRevoke(so::FeeSponsorRevoke { allowance_id: [0xa7; 32] }),
            zero,
            |_| json!({ "type": "fee_sponsor_revoke", "allowance": x32(0xa7) }),
        ),
        case(
            Op::BatchTransfer(chain_tx::batch::BatchTransfer {
                asset_id: [0xa5; 32],
                outputs: vec![
                    chain_tx::batch::BatchOutput { to: [0xb1; 20], amount: 2 * E },
                    chain_tx::batch::BatchOutput { to: [0xb2; 20], amount: 5 * E },
                ],
            }),
            zero,
            |_| {
                json!({ "type": "batch_transfer", "asset": x32(0xa5), "total": "7000000000000000000",
                        "outputs": [ { "recipient": x20(0xb1), "amount": "2000000000000000000" },
                                     { "recipient": x20(0xb2), "amount": "5000000000000000000" } ] })
            },
        ),
        case(
            Op::PoolCreate(chain_tx::pool_ops::PoolCreate {
                asset_a: [1; 32],
                asset_b: [2; 32],
                amount_a: E,
                amount_b: E * 2,
                fee_bps: 30,
            }),
            [0; 32],
            |id| {
                json!({"type":"pool_create", "pool":made(id, 0, 0x1801),
                "asset_a":x32(1),"asset_b":x32(2),"amount_a":"1000000000000000000",
                "amount_b":"2000000000000000000","fee_bps":30})
            },
        ),
        case(
            Op::PoolAddLiquidity(chain_tx::pool_ops::PoolAddLiquidity {
                pool_id: [3; 32],
                max_a: 400,
                max_b: 500,
                min_shares: 100,
            }),
            [0; 32],
            |_| json!({"type":"pool_add_liquidity","pool":x32(3),"max_a":"400","max_b":"500","min_shares":"100"}),
        ),
        case(
            Op::PoolRemoveLiquidity(chain_tx::pool_ops::PoolRemoveLiquidity {
                pool_id: [3; 32],
                shares: 300,
                min_a: 50,
                min_b: 80,
            }),
            [0; 32],
            |_| json!({"type":"pool_remove_liquidity","pool":x32(3),"shares":"300","min_a":"50","min_b":"80"}),
        ),
        case(
            Op::PoolSwap(chain_tx::pool_ops::PoolSwap {
                pool_id: [3; 32],
                asset_in: [1; 32],
                amount_in: E,
                min_out: 42,
            }),
            [0; 32],
            |_| json!({"type":"pool_swap","pool":x32(3),"asset_in":x32(1),"amount_in":"1000000000000000000","min_out":"42"}),
        ),
        // ---- created assets (rule version 12)
        case(
            Op::AssetCreate(aso::AssetCreate {
                symbol: "MEME".into(),
                decimals: 18,
                cap: 1_000 * E,
                supply_mode: aso::supply::CAPPED,
                initial_supply: 100 * E,
                metadata_cid: vec![],
            }),
            P,
            |id| {
                json!({ "type": "asset_create", "asset": made(id, 0, kind::ASSET), "symbol": "MEME", "decimals": 18,
                        "cap": "1000000000000000000000", "supply": "capped",
                        "initial_supply": "100000000000000000000", "metadata_cid": null })
            },
        ),
        case(
            Op::AssetCreate(aso::AssetCreate {
                symbol: "FIX".into(),
                decimals: 0,
                cap: 21,
                supply_mode: aso::supply::FIXED,
                initial_supply: 21,
                metadata_cid: vec![0x01, 0x55, 0x12, 0x20, 7, 7],
            }),
            P,
            |id| {
                json!({ "type": "asset_create", "asset": made(id, 0, kind::ASSET), "symbol": "FIX", "decimals": 0,
                        "cap": "21", "supply": "fixed", "initial_supply": "21", "metadata_cid": "0x015512200707" })
            },
        ),
        case(
            Op::AssetMint(aso::AssetMint {
                asset_id: [0xa7; 32],
                amount: 5 * E,
                recipient_kind: ops::RECIPIENT_ADDRESS,
                recipient: word(0xb1),
            }),
            P,
            |_| {
                json!({ "type": "asset_mint", "asset": x32(0xa7), "amount": "5000000000000000000",
                        "recipient": x20(0xb1), "recipient_kind": "address" })
            },
        ),
        case(
            Op::AssetBurn(aso::AssetBurn { asset_id: [0xa7; 32], amount: E }),
            zero,
            |_| json!({ "type": "asset_burn", "asset": x32(0xa7), "amount": "1000000000000000000" }),
        ),
        // The bridge (rule version 18, P61 1.26): a lock's recipient word
        // holds an address, a burn's does not.
        case(
            Op::BridgeLock(chain_tx::bridge_ops::BridgeLock {
                line_id: [0x6b; 32],
                amount: 5 * E,
                recipient: word(0xb0),
            }),
            zero,
            |_| {
                json!({ "type": "bridge_lock", "line": x32(0x6b), "amount": "5000000000000000000",
                        "recipient": x20(0xb0) })
            },
        ),
        case(
            Op::BridgeBurn(chain_tx::bridge_ops::BridgeBurn { line_id: [0x5d; 32], amount: E, recipient: [0x01; 32] }),
            zero,
            |_| json!({ "type": "bridge_burn", "line": x32(0x5d), "amount": "1000000000000000000", "recipient": x32(0x01) }),
        ),
        case(
            Op::BridgeRefund(chain_tx::bridge_ops::BridgeRefund { n: 7 }),
            zero,
            |_| json!({ "type": "bridge_refund", "transfer": "7" }),
        ),
        // The decision export and the delivery jobs (rule version 18, P61
        // 1.31): DECISION_EXPORT of a principal's wallet or at principal
        // zero; the jobs at principal zero alone.
        case(
            Op::DecisionExport(chain_tx::delivery_ops::DecisionExport {
                decision_id: [0x79; 32],
                d: 1_796_000_000_000,
            }),
            zero,
            |_| json!({ "type": "decision_export", "decision": x32(0x79), "at": "1796000000000" }),
        ),
        case(
            Op::DeliveryJobFund(chain_tx::delivery_ops::DeliveryJobFund {
                index: 12,
                start_amount: E / 5,
                max_amount: 2 * E,
                rise_sec: 21_600,
            }),
            zero,
            |_| {
                json!({ "type": "delivery_job_fund", "entry": "12", "start": "200000000000000000",
                        "max": "2000000000000000000", "rise_seconds": 21_600 })
            },
        ),
        case(
            Op::DeliveryFeeClaim(chain_tx::delivery_ops::DeliveryFeeClaim { job_id: [0x4a; 32] }),
            zero,
            |_| json!({ "type": "delivery_fee_claim", "job": x32(0x4a) }),
        ),
        case(
            Op::DeliveryJobSettle(chain_tx::delivery_ops::DeliveryJobSettle { job_id: [0x4b; 32] }),
            zero,
            |_| json!({ "type": "delivery_job_settle", "job": x32(0x4b) }),
        ),
        // ---- the 6529 NFT (rule version 12)
        case(
            Op::CollectionCreate(no::CollectionCreate {
                conservation_tier: no::tier::CONSERVATION_WAIVED,
                delay_days: 3,
                bans: no::Bans(vec![no::power::ROYALTY, no::power::REVOKE]),
                metadata_cid: cid(),
            }),
            P,
            |id| {
                json!({ "type": "collection_create", "collection": made(id, 0, kind::COLLECTION),
                        "conservation_tier": "waived", "delay_days": 3, "bans": ["royalty", "revoke"],
                        "metadata_cid": format!("0x01551220{}", "c1".repeat(32)) })
            },
        ),
        case(Op::WorkCreate(Box::new(work_create())), P, |id| {
            json!({ "type": "work_create", "work": made(id, 0, kind::WORK), "collection": null,
                    "has_controller": false, "creators": [x32(0x1d), x32(0x1e)],
                    "content_root": x32(0xc0), "manifest_hash": x32(0xc2), "content_cid": null,
                    "storage": "external", "mutability": "frozen", "conservation_tier": "waived",
                    "floor": 0, "rights": { "basis": "public_domain", "licensor": null, "from_ms": 0,
                    "to_ms": 0, "instrument": null, "grants": 0x5555_5555u32, "widen_mask": 0 },
                    "powers": [ { "power": "mint", "holder": "creator", "rule": "primary" },
                                { "power": "add_class", "holder": "creator", "rule": "primary" } ],
                    "delay_days": 0,
                    "primary_split": [ { "recipient": x20(0xb1), "recipient_kind": "address", "bps": 9000 },
                                       { "recipient": x20(0xb2), "recipient_kind": "address", "bps": 1000 } ],
                    "resale_split": [ { "recipient": x20(0xb1), "recipient_kind": "address", "bps": 10000 } ],
                    "no_export": false, "re_edition_of": null })
        }),
        case(
            Op::WorkCreate(Box::new(no::WorkCreate {
                collection_id: [0xc7; 32],
                has_controller: 1,
                conservation_tier: no::tier::UNDECLARED,
                re_edition_of: [0xc8; 32],
                powers: vec![no::PowerTerm {
                    power: no::power::MINT,
                    holder: no::holder::CONTROLLER,
                    rule: no::rule::NONE,
                }],
                ..work_create()
            })),
            P,
            |id| {
                let mut w = json!({ "type": "work_create", "work": made(id, 0, kind::WORK), "collection": x32(0xc7),
                    "has_controller": true, "creators": [x32(0x1d), x32(0x1e)],
                    "content_root": x32(0xc0), "manifest_hash": x32(0xc2), "content_cid": null,
                    "storage": "external", "mutability": "frozen", "conservation_tier": "undeclared",
                    "floor": 0, "rights": { "basis": "public_domain", "licensor": null, "from_ms": 0,
                    "to_ms": 0, "instrument": null, "grants": 0x5555_5555u32, "widen_mask": 0 },
                    "powers": [ { "power": "mint", "holder": "controller", "rule": "none" } ],
                    "delay_days": 0, "no_export": false, "re_edition_of": x32(0xc8) });
                w["primary_split"] = json!([ { "recipient": x20(0xb1), "recipient_kind": "address", "bps": 9000 },
                                             { "recipient": x20(0xb2), "recipient_kind": "address", "bps": 1000 } ]);
                w["resale_split"] = json!([ { "recipient": x20(0xb1), "recipient_kind": "address", "bps": 10000 } ]);
                w
            },
        ),
        case(
            Op::ClassAdd(Box::new(no::ClassAdd {
                work_id: [0xc3; 32],
                role: no::role::EDITION,
                variation: no::variation::IDENTICAL,
                supply_rule: no::supply::FIXED,
                cap: 100,
                numbering: no::numbering::AT_MINT,
                binding: no::binding::FREE,
                gift_rule: no::gift::FREE,
                resale: no::ResaleTerms {
                    base: no::resale_base::PRICE,
                    rate_bps: 500,
                    max_per_sale: 3 * E,
                    ..no::ResaleTerms::default()
                },
                ..no::ClassAdd::default()
            })),
            P,
            |_| {
                json!({ "type": "class_add", "work": x32(0xc3), "role": "edition", "variation": "identical",
                        "supply": "fixed", "cap": "100", "start_ms": 0, "end_ms": 0, "decision": null,
                        "units_per_award": "0", "numbering": "numbered", "binding": "free", "sale": "none",
                        "price": "0", "gift": "free", "gift_fee": "0", "sale_floor": "0",
                        "resale": { "base": "price", "rate_bps": 500, "price_rate_bps": 0, "min_per_sale": "0",
                                    "max_per_sale": "3000000000000000000", "term_end_ms": 0 },
                        "per_mint_max": 0 })
            },
        ),
        case(
            Op::ClassAdd(Box::new(no::ClassAdd {
                work_id: [0xc3; 32],
                role: no::role::ORIGINAL,
                variation: no::variation::IDENTICAL,
                supply_rule: no::supply::FIXED,
                cap: 1,
                numbering: no::numbering::AT_MINT,
                binding: no::binding::FREE,
                gift_rule: no::gift::FREE,
                ..no::ClassAdd::default()
            })),
            P,
            |_| {
                json!({ "type": "class_add", "work": x32(0xc3), "role": "original", "variation": "identical",
                        "supply": "fixed", "cap": "1", "start_ms": 0, "end_ms": 0, "decision": null,
                        "units_per_award": "0", "numbering": "numbered", "binding": "free", "sale": "none",
                        "price": "0", "gift": "free", "gift_fee": "0", "sale_floor": "0", "resale": null,
                        "per_mint_max": 0 })
            },
        ),
        case(
            Op::CreatorAccept(no::CreatorAccept {
                work_id: [0xc3; 32],
                manifest_hash: [0xc2; 32],
                class_count: 2,
                floor: 0x110,
                accept: no::accept::ACCEPT,
            }),
            P,
            |_| {
                json!({ "type": "creator_accept", "work": x32(0xc3), "manifest_hash": x32(0xc2),
                        "class_count": 2, "floor": 0x110, "accept": true })
            },
        ),
        case(
            Op::CreatorAccept(no::CreatorAccept {
                work_id: [0xc3; 32],
                manifest_hash: [0xc2; 32],
                class_count: 1,
                floor: 0x110,
                accept: no::accept::REFUSE,
            }),
            P,
            |_| {
                json!({ "type": "creator_accept", "work": x32(0xc3), "manifest_hash": x32(0xc2),
                        "class_count": 1, "floor": 0x110, "accept": false })
            },
        ),
        case(
            Op::NftMint(no::NftMint {
                work_id: [0xc3; 32],
                class_index: 2,
                mints: vec![
                    no::MintEntry { recipient_kind: no::recipient::ADDRESS, recipient: word(0xb1), quantity: 3 },
                    no::MintEntry { recipient_kind: no::recipient::ADDRESS, recipient: word(0xb2), quantity: 1 },
                ],
                ..no::NftMint::default()
            }),
            P,
            |_| {
                json!({ "type": "nft_mint", "work": x32(0xc3), "class_index": 2,
                        "mints": [ { "recipient": x20(0xb1), "recipient_kind": "address", "quantity": "3" },
                                   { "recipient": x20(0xb2), "recipient_kind": "address", "quantity": "1" } ],
                        "quantity": "4", "pay": "0" })
            },
        ),
        case(
            Op::NftTransfer(no::NftTransfer {
                work_id: [0xc3; 32],
                class_index: 2,
                serial: 4,
                quantity: 1,
                recipient_kind: no::recipient::ADDRESS,
                recipient: word(0xb2),
                ..no::NftTransfer::default()
            }),
            zero,
            |_| {
                json!({ "type": "nft_transfer", "work": x32(0xc3), "class_index": 2, "serial": "4",
                        "quantity": "1", "from": signer(), "recipient": x20(0xb2),
                        "recipient_kind": "address", "as_receipt": false, "fee": "0" })
            },
        ),
        case(Op::NftBurn(no::NftBurn { work_id: [0xc3; 32], class_index: 1, serial: 0, quantity: 2 }), zero, |_| {
            json!({ "type": "nft_burn", "work": x32(0xc3), "class_index": 1, "serial": "0", "quantity": "2",
                        "from": signer() })
        }),
        case(
            Op::ReceiptAccept(no::ReceiptAccept { receipt_id: [0xd1; 32], fee: 0 }),
            zero,
            |_| json!({ "type": "receipt_accept", "receipt": x32(0xd1), "taker": signer(), "fee": "0" }),
        ),
        // ---- the 6529 NFT's content changes (rule version 18)
        case(
            Op::WorkCreate(Box::new(no::WorkCreate {
                mutability: no::mutability::PROPOSE,
                powers: vec![
                    no::PowerTerm { power: no::power::MINT, holder: no::holder::CREATOR, rule: no::rule::PRIMARY },
                    no::PowerTerm { power: no::power::EDIT, holder: no::holder::CREATOR, rule: no::rule::PRIMARY },
                ],
                delay_days: 7,
                ..work_create()
            })),
            P,
            |id| {
                let mut w = json!({ "type": "work_create", "work": made(id, 0, kind::WORK), "collection": null,
                    "has_controller": false, "creators": [x32(0x1d), x32(0x1e)],
                    "content_root": x32(0xc0), "manifest_hash": x32(0xc2), "content_cid": null,
                    "storage": "external", "mutability": "propose", "conservation_tier": "waived",
                    "floor": 0, "rights": { "basis": "public_domain", "licensor": null, "from_ms": 0,
                    "to_ms": 0, "instrument": null, "grants": 0x5555_5555u32, "widen_mask": 0 },
                    "powers": [ { "power": "mint", "holder": "creator", "rule": "primary" },
                                { "power": "edit", "holder": "creator", "rule": "primary" } ],
                    "delay_days": 7, "no_export": false, "re_edition_of": null });
                w["primary_split"] = json!([ { "recipient": x20(0xb1), "recipient_kind": "address", "bps": 9000 },
                                             { "recipient": x20(0xb2), "recipient_kind": "address", "bps": 1000 } ]);
                w["resale_split"] = json!([ { "recipient": x20(0xb1), "recipient_kind": "address", "bps": 10000 } ]);
                w
            },
        ),
        case(
            Op::PowerRenounce(cto::PowerRenounce {
                object_kind: cto::object_kind::WORK,
                object_id: [0xc3; 32],
                power: no::power::EDIT,
                creator: cto::HOLDER_PATH,
            }),
            P,
            |_| {
                json!({ "type": "power_renounce", "object_kind": "work", "object": x32(0xc3), "power": "edit",
                        "creator": null })
            },
        ),
        case(
            Op::PowerRenounce(cto::PowerRenounce {
                object_kind: cto::object_kind::WORK,
                object_id: [0xc3; 32],
                power: no::power::EDIT,
                creator: 1,
            }),
            P,
            |_| {
                json!({ "type": "power_renounce", "object_kind": "work", "object": x32(0xc3), "power": "edit",
                        "creator": 1 })
            },
        ),
        // A kind and a power rule version 18 doesn't open read as null.
        case(
            Op::PowerRenounce(cto::PowerRenounce {
                object_kind: cto::object_kind::COLLECTION,
                object_id: [0xc3; 32],
                power: no::power::ROYALTY,
                creator: cto::HOLDER_PATH,
            }),
            P,
            |_| {
                json!({ "type": "power_renounce", "object_kind": null, "object": x32(0xc3), "power": null,
                        "creator": null })
            },
        ),
        case(
            Op::ContentSet(cto::ContentSet {
                work_id: [0xc3; 32],
                act: cto::act::OFFER,
                manifest_hash: [0xc4; 32],
                content_root: [0xc5; 32],
                content_cid: cid(),
                note_hash: [0xc6; 32],
            }),
            P,
            |_| {
                json!({ "type": "content_set", "work": x32(0xc3), "act": "offer", "manifest_hash": x32(0xc4),
                        "content_root": x32(0xc5), "content_cid": format!("0x01551220{}", "c1".repeat(32)),
                        "note_hash": x32(0xc6) })
            },
        ),
        case(
            Op::ContentSet(cto::ContentSet {
                work_id: [0xc3; 32],
                act: cto::act::FREEZE,
                ..cto::ContentSet::default()
            }),
            P,
            |_| {
                json!({ "type": "content_set", "work": x32(0xc3), "act": "freeze", "manifest_hash": null,
                        "content_root": null, "content_cid": null, "note_hash": null })
            },
        ),
        case(
            Op::PowerCancel(cto::PowerCancel {
                object_kind: cto::object_kind::WORK,
                object_id: [0xc3; 32],
                slot: cto::slot::POWER,
                index: no::power::EDIT,
                creator: 0,
            }),
            P,
            |_| {
                json!({ "type": "power_cancel", "object_kind": "work", "object": x32(0xc3),
                        "undoes": "power_ending", "power": "edit", "creator": 0 })
            },
        ),
        case(
            Op::PowerCancel(cto::PowerCancel {
                object_kind: cto::object_kind::WORK,
                object_id: [0xc3; 32],
                slot: cto::slot::MODE_FREEZE,
                index: 0,
                creator: cto::HOLDER_PATH,
            }),
            P,
            |_| {
                json!({ "type": "power_cancel", "object_kind": "work", "object": x32(0xc3), "undoes": "freeze",
                        "power": null, "creator": null })
            },
        ),
        case(
            Op::ContentAccept(cto::ContentAccept { work_id: [0xc3; 32], class_index: 2, serial: 4, version: 3 }),
            zero,
            |_| {
                json!({ "type": "content_accept", "work": x32(0xc3), "class_index": 2, "serial": "4",
                        "content_version": 3, "holder": signer() })
            },
        ),
        // ---- the Ethereum input (rule version 13)
        case(
            Op::ExternalCheckpointSubmit(etho::ExternalCheckpointSubmit {
                header: eth_header(3_583),
                via: etho::via::CHILD,
                child: eth_header(3_584),
                anchor: 0,
            }),
            zero,
            |_| {
                json!({ "type": "external_checkpoint_submit", "ethereum_block": "3583",
                        "ethereum_hash": h32(&keccak256(&eth_header(3_583))), "via": "child",
                        "header": h(&eth_header(3_583)), "child": h(&eth_header(3_584)), "anchor": null })
            },
        ),
        case(
            Op::ExternalCheckpointSubmit(etho::ExternalCheckpointSubmit {
                header: eth_header(3_576),
                via: etho::via::HISTORY,
                child: vec![],
                anchor: 3_584,
            }),
            zero,
            |_| {
                json!({ "type": "external_checkpoint_submit", "ethereum_block": "3576",
                        "ethereum_hash": h32(&keccak256(&eth_header(3_576))), "via": "history",
                        "header": h(&eth_header(3_576)), "child": null, "anchor": "3584" })
            },
        ),
        case(
            Op::ExternalCheckpointSubmit(etho::ExternalCheckpointSubmit {
                header: vec![0xc0],
                via: 9,
                child: vec![],
                anchor: 0,
            }),
            zero,
            |_| {
                json!({ "type": "external_checkpoint_submit", "ethereum_block": null, "ethereum_hash": null,
                        "via": null, "header": "0xc0", "child": null, "anchor": null })
            },
        ),
        case(
            Op::ExternalInputSubmit(etho::ExternalInputSubmit {
                trie: 1,
                number: 3_584,
                account: [0x5e; 20],
                key: [0; 32],
                skip: 2,
                nodes: vec![vec![0xc1, 0x80], vec![0x82, 0x01, 0x02]],
                log_pos: 0,
                line: 0,
                last: 0,
            }),
            zero,
            |_| {
                json!({ "type": "external_input_submit", "ethereum_block": "3584", "step": "account",
                        "account": x20(0x5e), "key": null, "receipt": null, "log": null, "skip_nibbles": 2,
                        "nodes": ["0xc180", "0x820102"], "line": 0, "part": null })
            },
        ),
        case(
            Op::ExternalInputSubmit(etho::ExternalInputSubmit {
                trie: 2,
                number: 3_584,
                account: [0x5e; 20],
                key: [7; 32],
                skip: 0,
                nodes: vec![],
                log_pos: 0,
                line: 0,
                last: 0,
            }),
            zero,
            |_| {
                json!({ "type": "external_input_submit", "ethereum_block": "3584", "step": "storage_slot",
                        "account": x20(0x5e), "key": x32(7), "receipt": null, "log": null, "skip_nibbles": 0,
                        "nodes": [], "line": 0, "part": null })
            },
        ),
        case(
            Op::ExternalInputSubmit(etho::ExternalInputSubmit {
                trie: 4,
                number: 3_579,
                account: [0; 20],
                key: {
                    let mut k = [0; 32];
                    k[31] = 12;
                    k
                },
                skip: 0,
                nodes: vec![vec![0xab; 3]],
                log_pos: 1,
                line: 0,
                last: 0,
            }),
            zero,
            |_| {
                let mut k = [0; 32];
                k[31] = 12;
                json!({ "type": "external_input_submit", "ethereum_block": "3579", "step": "receipt_part",
                        "account": null, "key": h32(&k), "receipt": 12, "log": 1, "skip_nibbles": 0,
                        "nodes": ["0xababab"], "line": 0, "part": "middle" })
            },
        ),
        // ---- the 6529 NFT market (rule version 14)
        case(
            Op::OrderCreate(Box::new(mo::OrderCreate {
                side: mo::side::SELL,
                work_id: [0x91; 32],
                class_index: 2,
                serial: 7,
                quantity: 1,
                unit_price: 3 * E,
                end_unit_price: E,
                pay_asset: [0xa5; 32],
                start_ms: 0,
                expires_ms: 90_000,
                taker: word(0xb1),
                maker_fee: mo::Fee::default(),
                bind: [0x92; 32],
                min_keep: 0,
            })),
            zero,
            |id| {
                json!({ "type": "order_create", "order": made(id, 0, kind::ORDER), "maker": signer(), "side": "sell",
                        "work": x32(0x91), "class_index": 2, "serial": "7", "quantity": "1",
                        "unit_price": "3000000000000000000", "end_unit_price": "1000000000000000000",
                        "pay_asset": x32(0xa5), "start_ms": 0, "expires_ms": 90000, "taker": x20(0xb1),
                        "maker_fee": null, "bind": x32(0x92), "min_keep": "0" })
            },
        ),
        case(
            Op::OrderCancel(mo::OrderCancel {
                orders: vec![
                    mo::OrderCancelEntry { form: mo::form::STORED, reference: [0x93; 32], start_ms: 0, expires_ms: 0 },
                    mo::OrderCancelEntry { form: mo::form::SIGNED, reference: [0x94; 32], start_ms: 1, expires_ms: 2 },
                ],
            }),
            zero,
            |_| {
                json!({ "type": "order_cancel", "orders": [
                    { "form": "stored", "order": x32(0x93), "start_ms": 0, "expires_ms": 0 },
                    { "form": "signed", "order": x32(0x94), "start_ms": 1, "expires_ms": 2 },
                ] })
            },
        ),
        case(
            Op::OrderFill(Box::new(mo::OrderFill {
                order_ref: [0x93; 32],
                quantity: 4,
                serial: 0,
                limit: 9 * E,
                taker_fee: mo::Fee { recipient: word(0xb2), bps: 250, flat: 5 },
                signed: vec![],
                co_sigs: vec![],
            })),
            zero,
            |_| {
                json!({ "type": "order_fill", "order": x32(0x93), "buyer": signer(), "quantity": "4", "serial": "0",
                        "limit": "9000000000000000000",
                        "taker_fee": { "recipient": x20(0xb2), "bps": 250, "flat": "5" },
                        "signed_order": null, "co_signatures": 0 })
            },
        ),
    ]
}

/// A WORK_CREATE body of two creators, standing alone, in the public
/// domain, its first creator holding MINT and ADD_CLASS.
fn work_create() -> no::WorkCreate {
    let share = |n: u8, bps: u16| no::Share { recipient_kind: no::recipient::ADDRESS, recipient: word(n), bps };
    let first = |power: u8| no::PowerTerm { power, holder: no::holder::CREATOR, rule: no::rule::PRIMARY };
    no::WorkCreate {
        creators: vec![[0x1d; 32], [0x1e; 32]],
        content_root: [0xc0; 32],
        manifest_hash: [0xc2; 32],
        storage_grade: no::storage_grade::EXTERNAL,
        mutability: no::mutability::FROZEN,
        conservation_tier: no::tier::CONSERVATION_WAIVED,
        rights: no::Rights { basis: 4, grants: 0x5555_5555, ..no::Rights::default() },
        powers: vec![first(no::power::MINT), first(no::power::ADD_CLASS)],
        primary_split: vec![share(0xb1, 9_000), share(0xb2, 1_000)],
        resale_split: vec![share(0xb1, 10_000)],
        ..no::WorkCreate::default()
    }
}

/// A model list entry: a text model with files, run by llama.cpp and
/// vLLM, under Apache-2.0.
fn model() -> chain_tx::ai_models::ModelRegister {
    chain_tx::ai_models::ModelRegister {
        kind: chain_tx::ai_models::kind::MODEL,
        inputs: 1,
        outputs: 3,
        files_cid: cid(),
        cid_profile: 1,
        files_root: [0x6f; 32],
        total_bytes: 1 << 32,
        license_id: 1,
        license_class: chain_tx::ai_models::license_class::PERMISSIVE,
        conditions: 1,
        engines: 5,
        manifest_cid: manifest(),
        manifest_sha256: [0xc2; 32],
        base_model_id: [0; 32],
        relation: 0,
        audit_ref: vec![],
    }
}

/// A raw CIDv1 of a manifest: 36 bytes, sha2-256 of 0xc2s.
fn manifest() -> Vec<u8> {
    [&[0x01, 0x55, 0x12, 0x20][..], &[0xc2; 32]].concat()
}

/// A provider's contact address: a binary multiaddr, /ip4/192.0.2.n/tcp/443.
fn contact(n: u8) -> Vec<u8> {
    vec![0x04, 192, 0, 2, n, 0x06, 0x01, 0xbb]
}

/// `case`'s transaction, signed by the test wallet, read back as the route
/// reads its block's item: its operation's JSON and its signers.
fn read_back(c: &Case) -> (B32, Option<TxOp>, Vec<TxSigner>) {
    let mut hd = header(c.principal);
    if chain_tx::schema::POOL_OPS.contains(&c.op.code()) {
        hd.rule_version = 19;
        let (bytes, id) = encoded(&c.op, hd, |id| vec![wallet().entry(id)]);
        let r = chain_tx::rules::Rules::rule19_preview([7; 32]);
        assert!(r.private_base_19() && r.runs(c.op.code(), 1));
        let code = c.op.code();
        assert!(!versions::definition(18).unwrap().runs(code, 1));
        let joint = joint_fixture(19);
        assert!(joint.runs(code, 1));
        // The rehearsal wallet signed for a different network. A matching
        // operation number does not make its item a joint transaction.
        assert!(tx_ops::read_indexed(&bytes, &id, code, Some(&joint)).is_none());
        let mut current = SignedTx {
            network_id: joint.network_id,
            header: TxHeader { rule_version: 19, ..header(c.principal) },
            op_type: code,
            op_version: 1,
            body: c.op.to_value(),
            signatures: Vec::new(),
        };
        let current_id = current.tx_id().unwrap();
        current.signatures = vec![wallet().entry(&current_id)];
        let item = current.encode().unwrap();
        assert_ne!(current_id, id);
        assert!(tx_ops::read(&item, &current_id).is_none());
        let admitted = SignedTx::decode_admitted(&item, &joint).unwrap();
        assert_eq!(admitted.tx_id().unwrap(), current_id);
        assert_eq!(admitted.op_type, code);
        assert!(tx_ops::op_of(&admitted, &current_id).is_some());
        assert!(tx_ops::read(&bytes, &id).is_none());
        let tx = SignedTx::decode_admitted(&bytes, &r).unwrap();
        assert_eq!(tx.tx_id().unwrap(), id);
        return (id, tx_ops::op_of(&tx, &id), tx_ops::signers_of(&tx));
    }
    if uses_joint(c.op.code(), c.op.version()) {
        hd.rule_version = 19;
        let r = joint_fixture(19);
        let (bytes, id) = encoded(&c.op, hd, |id| vec![wallet().entry(id)]);
        assert!(tx_ops::read_indexed(&bytes, &[0xff; 32], c.op.code(), Some(&r)).is_none());
        let mut other = r.clone();
        other.network_id = [0x4e; 32];
        if tx_ops::read(&bytes, &id).is_none() {
            assert!(tx_ops::read_indexed(&bytes, &id, c.op.code(), None).is_none());
            assert!(tx_ops::read_indexed(&bytes, &id, c.op.code(), Some(&other)).is_none());
        }
        let (op, signers) = tx_ops::read_indexed(&bytes, &id, c.op.code(), Some(&r)).unwrap();
        return (id, op, signers);
    }
    if chain_tx::champion_keys::OPS.contains(&c.op.code()) {
        hd.rule_version = 19;
    }
    let (bytes, id) = encoded(&c.op, hd, |id| vec![wallet().entry(id)]);
    let (op, signers) = tx_ops::read(&bytes, &id).unwrap_or_else(|| panic!("{:?} doesn't read back", c.op));
    (id, op, signers)
}

/// Each case's operation reads back from its bytes to exactly its JSON,
/// `type` first among equals; no row names a field `type`.
#[test]
fn each_operation_reads_back_to_its_fields() {
    for c in cases() {
        let (id, op, _) = read_back(&c);
        let op = op.unwrap_or_else(|| panic!("0x{:04x}: no op", c.op.code()));
        assert!(!op.fields.contains_key("type"), "{}: a field named type", op.kind);
        assert_eq!(serde_json::to_value(&op).unwrap(), (c.want)(&id), "0x{:04x}", c.op.code());
    }
}

/// Every operation chain-tx can decode, and every operation any rule
/// version of the first chain runs (and rule set L's), has its row, under
/// chain-tx's name in lower case; [`NOT_RUN`] holds only operations no
/// rule version runs, which have no row. Each code has one row.
#[test]
fn every_operation_has_a_row() {
    let names = |c: u16| registry().op(c).map(|d| d.name.to_ascii_lowercase());
    for d in registry().ops().iter().filter(|d| d.form == Form::Envelope) {
        if NOT_RUN.contains(&d.code) {
            continue;
        }
        let e = entry(d.code)
            .unwrap_or_else(|| panic!("0x{:04x} {}: no row in tx_ops::ENTRIES; add one, and its case", d.code, d.name));
        assert_eq!(Some(e.name.to_string()), names(d.code), "0x{:04x}'s name", d.code);
    }
    // Each (code, opVersion) a rule version runs: a row reads its code, and
    // its opVersion is one op_of's gate opens. This holds the table to that
    // gate: no rule version before 15, and not rule set L, runs one of
    // proposal actions' three forms. Each pair keeps the rule version that
    // runs it (none for rule set L's). That op_of reads each form is the
    // read-back cases' to show.
    let mut runs: Vec<(Option<u32>, u16, u16)> =
        Definition::later().ops.iter().map(|&(c, ver)| (None, c, ver)).collect();
    let mut v = 1;
    while let Some(def) = versions::definition(v) {
        runs.extend(def.ops.iter().map(|&(c, ver)| (Some(v), c, ver)));
        v += 1;
    }
    assert!(v > 8, "the first chain's rule versions and the switch");
    let draft = chain_tx::rules::Rules::rule19_preview([7; 32]);
    runs.extend(draft.ops.iter().map(|&(c, ver)| (Some(draft.version), c, ver)));
    for (at, c, version) in &runs {
        // These revisions use the block's registry in read_indexed, not
        // the earlier body for the same operation number in op_of.
        if chain_tx::beyond::VERSIONS.contains(&(*c, *version))
            || chain_tx::actions::HIGH_FILLS.contains(&(*c, *version))
        {
            assert!(!NOT_RUN.contains(c));
            let r = joint_fixture(at.expect("first chain revision"));
            // The unscheduled currency switch inherits the table, but
            // does not opt in to any of the new revisions.
            if r.version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
                assert!(!chain_tx::actions::active(&r));
                assert!(!r.accepts_op(*c, *version));
                assert!(chain_tx::envelope::wallet_form_registry_in(&r.network_id, r.version, *c, *version, Some(&r),)
                    .is_err());
                continue;
            }
            assert!(chain_tx::actions::active(&r));
            let reg = chain_tx::envelope::wallet_form_registry_in(&r.network_id, r.version, *c, *version, Some(&r))
                .unwrap()
                .unwrap();
            let (name, primary) = match (*c, *version) {
                (0x140e, 2) => ("ORDER_FILL", "OrderFill2"),
                (0x142c, 2) => ("BASKET_FILL", "BasketFill2"),
                _ => {
                    let row = chain_tx::devnet::version_row(*c, *version).unwrap();
                    (row.name, row.primary)
                }
            };
            assert_eq!(reg.op(*c).unwrap().name, name);
            assert_eq!(reg.primary_type(*c, *version), Some(primary));
            let tx = SignedTx {
                network_id: r.network_id,
                header: TxHeader { rule_version: r.version, ..header(P) },
                op_type: *c,
                op_version: *version,
                body: reg.zero(&reg.fields(primary).unwrap()[1].1),
                signatures: vec![],
            };
            assert_eq!(tx.action_registry(&r).unwrap().primary_type(*c, *version), Some(primary));
            // An empty request cannot be read as its predecessor.
            let wire = tx.encode().unwrap();
            let id = tx.tx_id().unwrap();
            assert!(tx_ops::read_indexed(&wire, &id, *c, Some(&r)).is_none());
            continue;
        }
        if chain_tx::binding_release::FORMS.contains(&(*c, *version)) || (*c, *version) == (code::MIXED_REQUEST, 1) {
            assert!(at.is_some_and(|v| v >= 19));
            assert!(!NOT_RUN.contains(c));
            selected_row(at.unwrap(), *c, *version);
            continue;
        }
        if *version == 2 && matches!(*c, 0x1405 | 0x1411 | 0x1440 | 0x1441 | 0x0b08) {
            // The first-version record layout must never be used for version two.
            assert!(at.is_some_and(|v| v >= 19));
            assert!(versions::JOINT_OPS.contains(&(*c, *version)) || *c == 0x0b08);
            let reg = if *c == 0x0b08 {
                chain_tx::schema::joint_delivery_registry()
            } else {
                chain_tx::schema::joint_registry()
            };
            let name = reg.primary_type(*c, *version).unwrap();
            let tx = SignedTx {
                network_id: ids::NETWORK_ID_CHAIN_1,
                header: TxHeader { rule_version: at.unwrap(), ..header(P) },
                op_type: *c,
                op_version: *version,
                body: reg.zero(&reg.fields(name).unwrap()[1].1),
                signatures: vec![],
            };
            let r = joint_fixture(at.unwrap());
            let row = tx_ops::read_indexed(&tx.encode().unwrap(), &tx.tx_id().unwrap(), *c, Some(&r));
            assert!(row.and_then(|(op, _)| op).is_none());
            continue;
        }
        let selected = match (*c, *version) {
            (0x1020, 1) => Some("AnchorPost"),
            (0x1103, 3) => Some("ChampionAct3"),
            (0x1103, 4) => Some("ChampionAct4"),
            (0x110d, 2) => Some("MandateSet2"),
            (0x1112, 3) => Some("KeyCommitteeReshare3"),
            (0x1113, 1) => Some("ChampionVote"),
            (0x1113, 2) => Some("ChampionVote2"),
            (0x1114, 1) => Some("ChampionFinding"),
            _ => None,
        };
        if let Some(primary) = selected {
            assert!(at.is_some_and(|v| v >= 19));
            assert!(!NOT_RUN.contains(c));
            assert!(entry(*c).is_none());
            let row = chain_tx::devnet::row(*c).unwrap();
            let reg = if *c == 0x1020 {
                chain_tx::schema::joint_registry()
            } else {
                chain_tx::envelope::champion_registry(&ids::NETWORK_ID_CHAIN_1, at.unwrap(), *c, *version).unwrap()
            };
            assert_eq!(reg.op(*c).unwrap().name, row.name);
            assert_eq!(reg.primary_type(*c, *version), Some(primary));
            continue;
        }
        if let Some(row) = chain_tx::devnet::row(*c) {
            assert!(entry(*c).is_none());
            let schema = chain_tx::schema::devnet_registry();
            assert_eq!(schema.op(*c).unwrap().name, row.name);
            if (*c, *version) == (0x1107, 2) {
                assert_eq!(schema.primary_type(*c, 1), Some(row.primary));
                assert_eq!(chain_tx::schema::joint_registry().primary_type(*c, 2), Some("ConstitutionAmend2"));
            } else {
                assert_eq!(schema.primary_type(*c, *version), Some(row.primary));
            }
            assert!(at.is_some_and(|v| v >= 19));
        } else {
            assert!(entry(*c).is_some(), "0x{c:04x}, which rule versions run, has no row");
        }
        assert!(!NOT_RUN.contains(c), "0x{c:04x} is run: it needs a row, not a place in NOT_RUN");
        // op_of reads opVersion 1, and POLICY_SET's and RECOVERY_START's 2
        // (rule version 9's wallet rules).
        let v2 = *version == wr::OP_VERSION_2 && matches!(*c, code::POLICY_SET | code::RECOVERY_START);
        // From row 15, proposal actions' three forms (N3.9): PROPOSAL_CREATE
        // 2, PROPOSAL_APPROVE 3 and PROPOSAL_EXECUTE 3, which op_of reads
        // as ProposalCreate2, ProposalApprove3 and ProposalExecute3.
        let pa = at.is_some_and(|at| at >= chain_tx::proposal_actions::RULE_VERSION)
            && chain_tx::proposal_actions::OPS.contains(&(*c, *version));
        let network = at.is_some_and(|at| at >= 19) && chain_tx::network::OPS.contains(&(*c, *version));
        assert!(
            *version == 1 || v2 || pa || network || ((*c, *version) == (0x1107, 2) && at.is_some_and(|v| v >= 19)),
            "0x{c:04x} runs at opVersion {version}, which op_of doesn't read"
        );
    }
    for c in NOT_RUN {
        assert!(entry(c).is_none() && registry().op(c).is_some(), "0x{c:04x}");
    }
    let mut codes: Vec<u16> = ENTRIES.iter().map(|e| e.code).collect();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), ENTRIES.len(), "a code with two rows");
    for e in ENTRIES {
        assert_eq!(Some(e.name.to_string()), names(e.code), "0x{:04x}: a row for a code chain-tx doesn't name", e.code);
    }
}

/// Every row has a case, so its fields are pinned to exact JSON.
#[test]
fn every_row_has_a_case() {
    let cased: Vec<u16> = cases().iter().map(|c| c.op.code()).collect();
    for e in ENTRIES {
        assert!(cased.contains(&e.code), "{} (0x{:04x}): no case in tests_tx_ops::cases", e.name, e.code);
    }
}

/// A market row's `maker` and `buyer` are the signing wallet whether it
/// signs as key type 1, 5 or 6, with no grant (1.29); a session key is no
/// wallet, so the row names none.
#[test]
fn a_market_row_names_a_wallet_of_any_key_type() {
    let market = [code::ORDER_CREATE, code::ORDER_FILL];
    let mut seen = 0;
    for c in cases().into_iter().filter(|c| market.contains(&c.op.code())) {
        let role = if c.op.code() == code::ORDER_CREATE { "maker" } else { "buyer" };
        let e = entry(c.op.code()).unwrap();
        let signed = [(1, [0; 32], json!(x20(0xa1))), (5, [0; 32], json!(x20(0xa1))), (6, [0; 32], json!(x20(0xa1)))];
        let session = (2, [0x6a; 32], Value::Null);
        for (key_type, auth_ref, want) in signed.into_iter().chain([session]) {
            let h = TxHeader { key_type, key_id: word(0xa1), auth_ref, ..header([0; 32]) };
            let fields = (e.fields)(&c.op, &Tx { header: &h, tx_id: &[0x33; 32] }).unwrap();
            assert_eq!(fields[role], want, "{} key type {key_type}", e.name);
            seen += 1;
        }
    }
    assert_eq!(seen, 8);
}

/// A row reads its own operation's body only: given another's, none.
#[test]
fn a_row_refuses_another_operations_body() {
    let h = header(P);
    let tx = Tx { header: &h, tx_id: &[0x33; 32] };
    for c in cases() {
        for e in ENTRIES.iter().filter(|e| e.code != c.op.code()) {
            assert!((e.fields)(&c.op, &tx).is_none(), "{} read 0x{:04x}'s body", e.name, c.op.code());
        }
    }
}

/// The signer, as the header names it: a wallet's address; a session
/// key's ID and its grant; a secp256k1 session key's address, never as a
/// wallet.
#[test]
fn the_signer_is_what_the_header_names() {
    let transfer = Op::BalanceTransfer(transfer_to(ops::RECIPIENT_ADDRESS, word(0xb1), [0; 32]));
    let (_, _, signers) = read_back(&case(transfer, [0; 32], |_| Value::Null));
    assert_eq!(
        serde_json::to_value(&signers).unwrap(),
        json!([ { "role": "signer", "key_type": 1, "key_id": h32(&wallet().key_id()), "wallet": signer(),
                  "session_key": null, "grant": null } ])
    );
    let key = SessionKey::from_seed(b"tx_ops session");
    let rate = Op::RatingSet(rating(ops::MATTER_REP, "Art", 1));
    let session = TxHeader { key_type: 2, key_id: key.key_id(), auth_ref: [0x6e; 32], ..header(P) };
    let (bytes, id) = encoded(&rate, session, |id| vec![key.entry(id)]);
    let (_, signers) = tx_ops::read(&bytes, &id).unwrap();
    assert_eq!(
        serde_json::to_value(&signers).unwrap(),
        json!([ { "role": "signer", "key_type": 2, "key_id": h32(&key.key_id()), "wallet": null,
                  "session_key": h32(&key.key_id()), "grant": x32(0x6e) } ])
    );
    let secp = TxHeader { auth_ref: [0x6e; 32], ..header(P) };
    let (bytes, id) = encoded(&rate, secp, |id| vec![wallet().entry(id)]);
    let (_, signers) = tx_ops::read(&bytes, &id).unwrap();
    assert_eq!((signers[0].wallet.clone(), signers[0].session_key.clone()), (None, Some(signer())));
}

/// A group's epoch key (key type 4, P61 "Private groups") signs for the
/// group: its commit reads as the "epoch_key" form, and its signer is the
/// key, no wallet and no session key.
#[test]
fn a_group_s_epoch_key_signs_as_no_wallet() {
    let key = SessionKey::from_seed(b"tx_ops epoch key");
    let g = [0x84; 32];
    let commit = Op::KeyEpochCommit(Box::new(pg::KeyEpochCommit {
        g,
        n: 6,
        ref_slot: 41,
        entry_hash: [0x85; 32],
        epoch_commitment: [0x86; 32],
        next_key: [0x87; 32],
        next_inbox: [0x88; 32],
        next_relay: [0x89; 32],
    }));
    let key_id = pg::epoch_key_id(&key.public_key());
    let h = TxHeader { principal: g, key_type: pg::KEY_TYPE_EPOCH, key_id, nonce: 6, ..header(P) };
    let entry =
        |id: &B32| vec![SigEntry { role: 0, key_type: pg::KEY_TYPE_EPOCH, sig: key.sign(id).to_vec(), proof: vec![] }];
    let (bytes, id) = encoded(&commit, h, entry);
    let (op, signers) = tx_ops::read(&bytes, &id).unwrap();
    assert_eq!(op.map(|o| o.fields["form"].clone()), Some(json!("epoch_key")));
    assert_eq!(
        serde_json::to_value(&signers).unwrap(),
        json!([ { "role": "signer", "key_type": 4, "key_id": h32(&key_id), "wallet": null, "session_key": null,
                  "grant": null } ])
    );
}

/// The other signatures are named by their role alone: a joining wallet,
/// a co-signer.
#[test]
fn the_other_signatures_go_by_their_role() {
    let joiner = Wallet::from_seed(b"tx_ops joiner");
    let join = Op::IdentityJoin(ops::IdentityJoin { wallet: joiner.address() });
    let (bytes, id) =
        encoded(&join, header(P), |id| vec![wallet().entry(id), SigEntry { role: ROLE_JOINER, ..joiner.entry(id) }]);
    let (op, signers) = tx_ops::read(&bytes, &id).unwrap();
    assert_eq!(op.map(|o| o.fields["wallet"].clone()), Some(json!(h(&joiner.address()))));
    assert_eq!(signers.iter().map(|s| s.role).collect::<Vec<_>>(), vec![SignerRole::Signer, SignerRole::Joiner]);
    assert_eq!(
        serde_json::to_value(&signers[1]).unwrap(),
        json!({ "role": "joiner", "key_type": 1, "key_id": null, "wallet": null, "session_key": null, "grant": null })
    );
    let cosigner = Wallet::from_seed(b"tx_ops cosigner");
    let transfer = Op::BalanceTransfer(transfer_to(ops::RECIPIENT_ADDRESS, word(0xb1), [0; 32]));
    let (bytes, id) = encoded(&transfer, header(P), |id| {
        vec![wallet().entry(id), SigEntry { role: ROLE_COSIGNER, ..cosigner.entry(id) }]
    });
    let (_, signers) = tx_ops::read(&bytes, &id).unwrap();
    assert_eq!(signers.iter().map(|s| s.role).collect::<Vec<_>>(), vec![SignerRole::Signer, SignerRole::Cosigner]);
    // A merge: the other wallet of the identity that stays as a co-signer,
    // each wallet of the identity that ends as a merge source.
    let source = Wallet::from_seed(b"tx_ops merge source");
    let merge = Op::IdentityMerge(mg::IdentityMerge { from: [0x2e; 32], keep_handle: 0, max_units: 0 });
    let (bytes, id) = encoded(&merge, header(P), |id| {
        vec![
            wallet().entry(id),
            SigEntry { role: ROLE_COSIGNER, ..cosigner.entry(id) },
            SigEntry { role: ROLE_MERGE_SOURCE, ..source.entry(id) },
        ]
    });
    let (_, signers) = tx_ops::read(&bytes, &id).unwrap();
    assert_eq!(
        signers.iter().map(|s| s.role).collect::<Vec<_>>(),
        vec![SignerRole::Signer, SignerRole::Cosigner, SignerRole::MergeSource]
    );
    assert_eq!(serde_json::to_value(signers[2].role).unwrap(), json!("merge_source"));
}

/// A statement set by a session key says `device`, as the Statement
/// record's setBy 2 and the statements read do; a wallet's says `wallet`.
#[test]
fn a_statement_says_which_kind_of_key_set_it() {
    let key = SessionKey::from_seed(b"tx_ops session");
    let set = Op::ProfileStatementSet(st::ProfileStatementSet {
        slot: 1,
        expected_version: 1,
        statement_type: 0x0001,
        content_hash: [0xc9; 32],
    });
    let session = TxHeader { key_type: 2, key_id: key.key_id(), auth_ref: [0x6e; 32], ..header(P) };
    let (bytes, id) = encoded(&set, session, |id| vec![key.entry(id)]);
    let (op, signers) = tx_ops::read(&bytes, &id).unwrap();
    assert_eq!(op.map(|o| o.fields["set_by"].clone()), Some(json!("device")));
    assert_eq!(signers[0].session_key, Some(h32(&key.key_id())));
    let secp = TxHeader { auth_ref: [0x6e; 32], ..header(P) };
    let (bytes, id) = encoded(&set, secp, |id| vec![wallet().entry(id)]);
    assert_eq!(tx_ops::read(&bytes, &id).unwrap().0.map(|o| o.fields["set_by"].clone()), Some(json!("device")));
    let (bytes, id) = encoded(&set, header(P), |id| vec![wallet().entry(id)]);
    assert_eq!(tx_ops::read(&bytes, &id).unwrap().0.map(|o| o.fields["set_by"].clone()), Some(json!("wallet")));
}

/// An item that isn't the transaction asked for, or doesn't decode, gives
/// nothing; an opVersion with no typed body gives signers but no op.
#[test]
fn only_the_transaction_asked_for_reads() {
    let c = case(Op::IdentityLeave, P, |_| Value::Null);
    let (bytes, id) = encoded(&c.op, header(P), |id| vec![wallet().entry(id)]);
    assert!(tx_ops::read(&bytes, &id).is_some());
    assert!(tx_ops::read(&bytes, &[0x77; 32]).is_none(), "another txId");
    assert!(tx_ops::read(&bytes[..bytes.len() - 1], &id).is_none(), "cut short");
    assert!(tx_ops::read(b"not a transaction", &id).is_none());
    // IDENTITY_CREATE at opVersion 2, a schema chain-tx registers and no
    // rule version runs: its signers, and no op.
    let mut v2 = match Op::IdentityCreate(ops::IdentityCreate {
        legacy_id: [0; 16],
        handle: "holder4".into(),
        profile_doc_cid: vec![],
    })
    .to_value()
    {
        Ce::Struct(f) => f,
        _ => unreachable!("a body is a struct"),
    };
    v2.extend([
        Ce::Bytes(vec![0; 32]),
        Ce::Uint(0),
        Ce::Bytes(vec![]),
        Ce::List(vec![]),
        Ce::Uint(0),
        Ce::List(vec![]),
        Ce::List(vec![]),
        Ce::Uint(0),
        Ce::Uint(0),
    ]);
    let mut tx = SignedTx {
        network_id: [0x4e; 32],
        header: header([0; 32]),
        op_type: code::IDENTITY_CREATE,
        op_version: 2,
        body: Ce::Struct(v2),
        signatures: Vec::new(),
    };
    let id = tx.tx_id().unwrap();
    tx.signatures = vec![wallet().entry(&id)];
    let (op, signers) = tx_ops::read(&tx.encode().unwrap(), &id).expect("it decodes");
    assert_eq!((op, signers.len()), (None, 1));
}

/// A wallet signing with keyType 5 or 6 (rule version 9) is named as a
/// wallet, its key type with it; a NEW_SIGNER entry goes by its role.
#[test]
fn a_passkey_wallet_and_a_new_signer_are_named() {
    let pk = Passkey::new(b"tx_ops passkey", "6529.io");
    let code = P256Wallet::from_seed(b"tx_ops recovery code");
    let set = Op::PolicySet2(policy2());
    let h6 = TxHeader { principal: [0; 32], key_type: 6, key_id: pk.key_id(), ..header(P) };
    let (bytes, id) =
        encoded(&set, h6, |id| vec![pk.entry(id), SigEntry { role: wr::ROLE_NEW_SIGNER, ..code.entry(id) }]);
    let (op, signers) = tx_ops::read(&bytes, &id).unwrap();
    assert_eq!(op.map(|o| o.kind), Some("policy_set".to_string()), "opVersion 2 reads");
    assert_eq!(
        serde_json::to_value(&signers).unwrap(),
        json!([
            { "role": "signer", "key_type": 6, "key_id": h32(&pk.key_id()), "wallet": h(&pk.address()),
              "session_key": null, "grant": null },
            { "role": "new_signer", "key_type": 5, "key_id": null, "wallet": null, "session_key": null, "grant": null }
        ])
    );
}

/// What the signer `hd`, with entry 0 from `entry`, names as the signing
/// wallet, `want` in each place: IDENTITY_KEEP's and IDENTITY_LEAVE's
/// `wallet` and a wallet's own DELEGATION_SET's `holder` (principal zero),
/// which `signing_wallet` gives, and the signer row's `wallet`, which
/// `signers_of` gives. The two name the same wallet for the same key
/// types, so a merge that narrows either one fails here.
fn names_the_signing_wallet(hd: &TxHeader, entry: impl Fn(&B32) -> SigEntry, want: &Value) {
    let own = Op::DelegationSet(ops::DelegationSet {
        collection: ops::ALL_COLLECTIONS,
        delegate: [0xd0; 20],
        use_case: ops::use_case::ALL,
        all_tokens: 1,
        token_id: [0; 32],
        expiry: 0,
    });
    let places = [(Op::IdentityKeep, P, "wallet"), (Op::IdentityLeave, P, "wallet"), (own, [0; 32], "holder")];
    for (op, principal, field) in places {
        let (code, kt) = (op.code(), hd.key_type);
        let (bytes, id) = encoded(&op, TxHeader { principal, ..hd.clone() }, |id| vec![entry(id)]);
        let (op, signers) = tx_ops::read(&bytes, &id).unwrap_or_else(|| panic!("0x{code:04x} doesn't read back"));
        let op = op.unwrap_or_else(|| panic!("0x{code:04x}: no op"));
        assert_eq!(&op.fields[field], want, "0x{code:04x}'s {field}, key type {kt}");
        let row = serde_json::to_value(&signers[0].wallet).unwrap();
        assert_eq!(&row, want, "0x{code:04x}'s signer row, key type {kt}");
    }
}

/// Key type 1, a wallet's secp256k1 key with no grant: its address.
#[test]
fn key_type_1_names_its_wallet() {
    names_the_signing_wallet(&header(P), |id| wallet().entry(id), &json!(signer()));
}

/// Key type 3, a contract wallet (P61 rule version 14): the address its
/// keyId names, as for key type 1. No rule version of this table admits
/// it yet; the row is ready for the one that does.
#[test]
fn key_type_3_names_its_contract_wallet() {
    let contract = [0xc3; 20];
    let hd = TxHeader { rule_version: 14, key_type: 3, key_id: address_word(&contract), ..header(P) };
    let entry = |_: &B32| SigEntry { role: 0, key_type: 3, sig: vec![0; 65], proof: vec![] };
    names_the_signing_wallet(&hd, entry, &json!(x20(0xc3)));
}

/// Key type 24, a contract wallet's delegate (rule version 19): the
/// contract wallet its keyId names, for which the delegate's key signs,
/// never the delegate's own address.
#[test]
fn key_type_24_names_the_wallet_it_signs_for() {
    let contract = [0xc4; 20];
    let hd = TxHeader { rule_version: 19, key_type: KEY_TYPE_DELEGATE, key_id: address_word(&contract), ..header(P) };
    let entry = |_: &B32| SigEntry { role: 0, key_type: KEY_TYPE_DELEGATE, sig: vec![0; 65], proof: vec![] };
    names_the_signing_wallet(&hd, entry, &json!(x20(0xc4)));
}

/// Key type 5, a raw P-256 key (rule version 9): the wallet whose keyId it
/// is, the key's address.
#[test]
fn key_type_5_names_its_wallet() {
    let key = P256Wallet::from_seed(b"tx_ops signing wallet raw key");
    let hd = TxHeader { rule_version: 9, key_type: 5, key_id: key.key_id(), ..header(P) };
    names_the_signing_wallet(&hd, |id| key.entry(id), &json!(h(&key.address())));
}

/// Key type 6, a passkey (rule version 9): the wallet whose keyId it is,
/// the passkey's address.
#[test]
fn key_type_6_names_its_wallet() {
    let pk = Passkey::new(b"tx_ops signing wallet passkey", "example.com");
    let hd = TxHeader { rule_version: 9, key_type: 6, key_id: pk.key_id(), ..header(P) };
    names_the_signing_wallet(&hd, |id| pk.entry(id), &json!(h(&pk.address())));
}

/// A wallet with its own policy (rule version 9) signing through a member
/// passkey: keyId is the wallet W, entry 0 the member's key, whose own
/// address is not W. Every place names W, keyId's wallet, never the
/// member key's address.
#[test]
fn a_wallet_with_a_policy_is_named_not_its_member_key() {
    let w = Wallet::from_seed(b"tx_ops signing wallet with a policy").address();
    let member = Passkey::new(b"tx_ops signing wallet member passkey", "example.com");
    assert_ne!(member.address(), w, "the member's key is not the wallet");
    let hd = TxHeader { rule_version: 9, key_type: 6, key_id: address_word(&w), ..header(P) };
    names_the_signing_wallet(&hd, |id| member.entry(id), &json!(h(&w)));
}

/// A session key is no wallet: key type 2, and key type 1 naming a grant,
/// name none. (No admitted transaction has one sign these operations:
/// they are wallet-only, and a session key never has principal zero.)
#[test]
fn a_session_key_names_no_wallet() {
    let key = SessionKey::from_seed(b"tx_ops signing wallet session");
    let ed = TxHeader { key_type: 2, key_id: key.key_id(), auth_ref: [0x6e; 32], ..header(P) };
    names_the_signing_wallet(&ed, |id| key.entry(id), &Value::Null);
    let secp = TxHeader { auth_ref: [0x6e; 32], ..header(P) };
    names_the_signing_wallet(&secp, |id| wallet().entry(id), &Value::Null);
}

/// Amounts in words keep at most four decimals.
#[test]
fn a_daily_limit_reads_in_whole_units() {
    let words = |limit: u128| {
        let p = WalletPolicy { daily_limit: limit, ..policy2() };
        let (_, op, _) = read_back(&case(Op::PolicySet2(p), [0; 32], |_| Value::Null));
        op.unwrap().fields["words"].as_str().unwrap().rsplit("up to ").next().unwrap().to_string()
    };
    assert_eq!(words(100 * E), "100 a day");
    assert_eq!(words(E / 2), "0.5 a day");
    assert_eq!(words(E + E / 1_000), "1.001 a day");
    assert_eq!(words(E / 100_000), "0 a day");
}

#[test]
fn indexed_payment_uses_only_the_selected_blocks_definition() {
    use chain_tx::rules::Rules;
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    r.version = 19;
    r.define(versions::definition(19).unwrap());
    r.apply_params(&Rules::joint_entry()).unwrap();
    assert!(r.joint_19());
    let mut tx = SignedTx {
        network_id: r.network_id,
        header: TxHeader { rule_version: 19, ..header(P) },
        op_type: 0x0b11,
        op_version: 1,
        body: Ce::Struct(vec![Ce::Bytes(vec![17; 32]), Ce::Uint(E * 5 / 2)]),
        signatures: vec![],
    };
    let id = tx.tx_id().unwrap();
    tx.signatures.push(wallet().entry(&id));
    let bytes = tx.encode().unwrap();
    let (op, signers) = tx_ops::read_indexed(&bytes, &id, 0x0b11, Some(&r)).unwrap();
    assert_eq!(signers.len(), 1);
    let body = serde_json::to_value(op.unwrap()).unwrap();
    assert_eq!(body, json!({"type":"standing_topup","standingId":x32(17),"amount":"2500000000000000000"}));
    assert!(tx_ops::read_indexed(&bytes, &[0; 32], 0x0b11, Some(&r)).is_none());
    assert!(tx_ops::read_indexed(&bytes, &id, 0x0b12, Some(&r)).is_none());
    assert!(tx_ops::read_indexed(&bytes, &id, 0x0b11, None).is_none());
    assert!(tx_ops::read_indexed(&bytes[1..], &id, 0x0b11, Some(&r)).is_none());
    let mut other = r.clone();
    other.network_id = [3; 32];
    assert!(tx_ops::read_indexed(&bytes, &id, 0x0b11, Some(&other)).is_none());
    other = r.clone();
    other.version = 18;
    assert!(tx_ops::read_indexed(&bytes, &id, 0x0b11, Some(&other)).is_none());

    tx.op_type = 0x0b07;
    tx.header.principal = [0; 32];
    tx.body = Ce::Struct(vec![Ce::Bytes(vec![17; 32]), Ce::Bytes(vec![19; 32])]);
    tx.signatures.clear();
    let claim = tx.tx_id().unwrap();
    tx.signatures.push(wallet().entry(&claim));
    let (op, _) = tx_ops::read_indexed(&tx.encode().unwrap(), &claim, 0x0b07, Some(&r)).unwrap();
    assert_eq!(
        serde_json::to_value(op).unwrap(),
        json!({"type":"hashlock_claim","lockId":x32(17),"detailsOmitted":true})
    );
}

#[test]
fn indexed_reader_recognizes_joint_shapes_without_claiming_admission() {
    use chain_tx::{rules::Rules, schema::joint_registry};
    let mut r = Rules::v1(ids::NETWORK_ID_CHAIN_1);
    r.version = 19;
    r.define(versions::definition(19).unwrap());
    r.apply_params(&Rules::joint_entry()).unwrap();
    let reg = joint_registry();
    let mut read = 0;
    let mut result_only = Vec::new();
    for &(code, v) in &versions::JOINT_OPS {
        if v != 1 || matches!(code, 0x1420 | 0x1421 | 0x1464..=0x1466) {
            continue;
        }
        let name = reg.primary_type(code, v).unwrap();
        let body = &reg.fields(name).unwrap()[1].1;
        let mut tx = SignedTx {
            network_id: r.network_id,
            header: TxHeader { rule_version: 19, ..header(P) },
            op_type: code,
            op_version: v,
            body: reg.zero(body),
            signatures: vec![],
        };
        if matches!(code, 0x1020 | 0x1113 | 0x1114) {
            // Zero values have the right field types but not these forms.
            let malformed = tx.encode().unwrap();
            let bad_id = tx.tx_id().unwrap();
            assert!(tx_ops::read_indexed(&malformed, &bad_id, code, Some(&r)).is_none());
            let b = Ce::b32(&[7; 32]);
            let z = Ce::b32(&[0; 32]);
            use Ce::{Bytes, Struct, Uint as U};
            tx.body = match code {
                0x1020 => {
                    tx.header.principal = [0; 32];
                    Struct(vec![U(3), U(7), U(2), U(65535), b, U(8), U(0), U(0), Bytes(vec![])])
                }
                0x1113 => Struct(vec![b, U(8)]),
                0x1114 => Struct(vec![b, U(1), U(0), z.clone(), z, U(0), U(0), U(0), U(0), Bytes(vec![0, 1])]),
                _ => unreachable!(),
            };
        }
        let id = tx.tx_id().unwrap();
        tx.signatures.push(wallet().entry(&id));
        let bytes = tx.encode().unwrap();
        let op = tx_ops::read_indexed(&bytes, &id, code, Some(&r)).and_then(|x| x.0);
        if matches!(code, 0x1020 | 0x1113 | 0x1114) {
            assert!(tx_ops::read_indexed(&bytes, &id, code, None).is_none());
            let switched = joint_fixture(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION);
            assert!(tx_ops::read_indexed(&bytes, &id, code, Some(&switched)).is_none());
            assert!(tx_ops::read_indexed(&bytes, &[0; 32], code, Some(&r)).is_none());
            let row = op.as_ref().unwrap_or_else(|| panic!("missing {code:04x}"));
            match code {
                0x1020 => {
                    assert_eq!(row.kind, "anchor_post");
                    assert_eq!(row.fields["namespace"], 3);
                    assert_eq!(row.fields["root"], x32(7));
                    assert_eq!(row.fields["leafCount"], 8);
                    assert!(!row.fields.contains_key("listCid"));
                    assert_eq!(row.fields["detailsOmitted"], true);
                }
                0x1113 => assert_eq!(row.fields["choice"], 8),
                0x1114 => {
                    assert_eq!(row.fields["action"], 1);
                    assert!(!row.fields.contains_key("evidence"));
                    assert_eq!(row.fields["detailsOmitted"], true);
                }
                _ => unreachable!(),
            }
        }
        if matches!(code, 0x1014 | 0x101b) {
            // Only a matching execution can establish a result. The
            // indexed operation reader does not return ticket contents.
            assert!(op.is_none());
            assert!(tx_ops::read(&bytes, &id).is_none());
            assert!(tx_ops::read_indexed(&bytes, &id, code, None).is_none());
            assert!(tx_ops::read_indexed(&bytes, &id, code, Some(&r)).is_none());
            result_only.push(code);
        } else {
            assert!(op.is_some(), "{code:04x}");
            read += 1;
        }
    }
    assert_eq!(read, 58);
    assert_eq!(result_only, [0x1014, 0x101b]);
}

#[test]
fn champion_index_requires_the_selected_form_and_preserves_locked_fields() {
    use chain_tx::schema::Value as Ce;
    let b = |n| Ce::b32(&[n; 32]);
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        let rules = joint_fixture(version);
        let other = joint_fixture(if version == 19 { chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION } else { 19 });
        let body = Ce::Struct(vec![
            b(1),
            Ce::Uint(1),
            Ce::Uint(0),
            Ce::Bool(true),
            b(2),
            b(3),
            b(4),
            Ce::Uint(1_900_000_000_000),
            b(5),
            b(6),
            b(7),
            b(7),
            b(8),
            b(9),
        ]);
        let mut tx = SignedTx {
            network_id: rules.network_id,
            header: TxHeader { rule_version: version, ..header(P) },
            op_type: 0x1107,
            op_version: 2,
            body,
            signatures: vec![SigEntry { role: 0, key_type: 1, sig: vec![0; 65], proof: vec![] }],
        };
        let bytes = tx.encode().unwrap();
        let id = tx.tx_id().unwrap();
        let data = crate::send::typed_data(&tx).unwrap();
        assert_eq!(data["primaryType"], "ConstitutionAmend2");
        let (row, signers) = tx_ops::read_indexed(&bytes, &id, 0x1107, Some(&rules)).unwrap();
        assert_eq!(signers.len(), 1);
        let op = row.unwrap();
        assert_eq!(op.kind, "constitution_amend");
        assert_eq!(op.fields.len(), 14);
        assert_eq!(&op.fields, data["message"]["body"].as_object().unwrap());
        assert_eq!(op.fields["champion"], x32(1));
        assert_eq!(op.fields["version"], 1);
        assert_eq!(op.fields["revision"], 0);
        assert_eq!(op.fields["founderEdits"], true);
        assert_eq!(op.fields["donationSale"], x32(2));
        assert_eq!(op.fields["dissolutionRule"], x32(3));
        assert_eq!(op.fields["destination"], x32(4));
        assert_eq!(op.fields["dissolveAt"], "1900000000000");
        assert_eq!(op.fields["sealedOpening"], x32(5));
        assert_eq!(op.fields["fixedTerms"], x32(6));
        assert_eq!(op.fields["originalText"], x32(7));
        assert_eq!(op.fields["previousText"], x32(7));
        assert_eq!(op.fields["nextText"], x32(8));
        assert_eq!(op.fields["creationCharter"], x32(9));
        assert!(tx_ops::read(&bytes, &id).is_none());
        assert!(tx_ops::read_indexed(&bytes, &id, 0x1107, None).is_none());
        assert!(tx_ops::read_indexed(&bytes, &id, 0x1107, Some(&other)).is_none());
        assert!(tx_ops::read_indexed(&bytes, &[0; 32], 0x1107, Some(&rules)).is_none());
        for code in [0x1106, 0x1110] {
            assert!(tx_ops::read_indexed(&bytes, &id, code, Some(&rules)).is_none());
        }
        tx.network_id = [7; 32];
        assert!(crate::send::typed_data(&tx).is_none());
        tx.network_id = rules.network_id;
        tx.body = Ce::Struct(vec![b(1), Ce::Uint(1)]);
        assert!(crate::send::typed_data(&tx).is_none());
        tx.op_version = 1;
        assert!(!rules.accepts_op(0x1107, 1));
        assert!(crate::send::typed_data(&tx).is_none());
    }
}

#[test]
fn outbound_details_require_the_nested_form_and_matching_block_rules() {
    check_outbound_details(20, 21);
    check_outbound_details(21, 20);
}

fn check_outbound_details(version: u32, other_version: u32) {
    use chain_tx::network::{account, NetworkAction, NetworkCreate, Outbound, OUTBOUND};
    let action = Outbound {
        destination_chain_id: 9_007_199_254_740_993,
        receiver: [7; 20],
        action_type: [8; 32],
        payload_hash: [9; 32],
        valid_from_ms: 1_900_000_000_001,
        valid_until_ms: 1_900_086_400_003,
    };
    let op = Op::NetworkCreate(NetworkCreate {
        account: account(),
        expires_at: 90_000,
        action: NetworkAction { pair: OUTBOUND, body: action.value() },
        creator_indices: vec![1],
    });
    let rules = joint_fixture(version);
    let (item, id) = encoded(&op, TxHeader { rule_version: version, ..header(P) }, |_| vec![]);
    let read = |r| tx_ops::read_indexed(&item, &id, op.code(), r);
    let row = read(Some(&rules)).unwrap().0.unwrap();
    assert_eq!(row.kind, "proposal_create");
    assert_eq!(
        row.fields["action"],
        json!({
            "type": "outboundAuthorize", "opVersion": 1,
            "destination_chain_id": "9007199254740993", "receiver": h(&action.receiver),
            "action_type": x32(8), "payload_hash": x32(9),
            "valid_from_ms": "1900000000001", "valid_until_ms": "1900086400003"
        })
    );
    assert!(read(None).is_none());
    assert!(tx_ops::op_of(&SignedTx::decode_admitted(&item, &rules).unwrap(), &id).is_none());
    assert!(tx_ops::read_indexed(&item, &id, OUTBOUND.0, Some(&rules)).is_none());
    assert!(tx_ops::read_indexed(&item, &[0; 32], op.code(), Some(&rules)).is_none());
    let mut wrong = rules.clone();
    wrong.currency_asset = ids::asset_6529();
    assert!(read(Some(&wrong)).is_none());
    let mut unknown = rules.clone();
    unknown.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION + 1;
    for other in [
        unknown,
        joint_fixture(19),
        joint_fixture(other_version),
        joint_fixture(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION),
        chain_tx::rules::Rules::rule19_preview([7; 32]),
    ] {
        assert!(tx_ops::read_indexed(&item, &id, op.code(), Some(&other)).is_none());
    }
}

#[test]
fn ordinary_v18_proposal_keeps_its_row_through_rule_21() {
    let c = cases().into_iter().find(|c| matches!(c.op, Op::ProposalCreate2(_))).unwrap();
    let mut h = header(c.principal);
    h.rule_version = 18;
    let (bytes, id) = encoded(&c.op, h, |id| vec![wallet().entry(id)]);
    let old = tx_ops::read(&bytes, &id).unwrap().0.unwrap();
    for version in [19, 20, 21] {
        let r = joint_fixture(version);
        let new = tx_ops::read_indexed(&bytes, &id, c.op.code(), Some(&r)).unwrap().0.unwrap();
        assert_eq!(old.kind, new.kind);
        assert_eq!(old.fields, new.fields);
        assert!(tx_ops::read_indexed(&bytes, &id, 0x0109, Some(&r)).is_none());
        assert!(tx_ops::read_indexed(&bytes, &[0; 32], c.op.code(), Some(&r)).is_none());
    }
}
fn uses_joint(code: u16, version: u16) -> bool {
    chain_tx::network::OPS.contains(&(code, version)) || (version == 1 && matches!(code, 0x0126 | 0x0127 | 0x0509))
}
pub(crate) const JOINT_VERSIONS: [u32; 4] = [19, 20, 21, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION];

pub(crate) fn joint_fixture(version: u32) -> chain_tx::rules::Rules {
    let mut r = chain_tx::rules::Rules::v1(ids::NETWORK_ID_CHAIN_1);
    for v in 1..=version.min(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION - 1) {
        r.version = v;
        r.define(versions::definition(v).unwrap());
        if let Some(delta) = versions::entry_params(v) {
            r.apply_params(&delta).unwrap();
        }
    }
    if version == chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
        r.version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
        r.define(versions::definition(version).unwrap());
        r.currency_asset = ids::asset_6529();
        r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
    }
    assert_eq!(version, r.version);
    assert!(r.joint_19());
    r
}

fn selected_row(version: u32, code: u16, form: u16) {
    use chain_tx::binding_release as release;
    use chain_tx::mixed::{MixedRequest, MIXED_REQUEST};
    let rules = joint_fixture(version);
    assert!(rules.accepts_op(code, form));
    let (registry, body, kind, want) = match (code, form) {
        (release::OPEN, 1) => (
            chain_tx::schema::binding_registry(),
            Ce::Struct(vec![Ce::b32(&[0x31; 32]), Ce::Uint(2), Ce::Uint(1), Ce::Uint(3), Ce::Uint(456)]),
            "bind_release",
            json!({"workId": x32(0x31), "classIndex": 2, "step": 1, "move": 3, "value": "456"}),
        ),
        (release::CANCEL, 2) => (
            chain_tx::schema::binding_registry(),
            Ce::Struct(vec![
                Ce::Uint(cto::object_kind::WORK.into()),
                Ce::b32(&[0x31; 32]),
                Ce::Uint(release::SLOT.into()),
                Ce::Uint(2),
                Ce::Uint(cto::HOLDER_PATH.into()),
                Ce::b32(&[0x32; 32]),
            ]),
            "power_cancel",
            json!({"workId": x32(0x31), "classIndex": 2, "slot": 7, "releaseTxId": x32(0x32)}),
        ),
        (MIXED_REQUEST, 1) => (
            chain_tx::schema::mixed_registry(),
            Op::MixedRequest(MixedRequest {
                entries: vec![
                    Op::RatingSet(rating(ops::MATTER_REP, "Art", 500)),
                    Op::RatingSet(rating(ops::MATTER_NIC, "", -20)),
                ],
            })
            .to_value(),
            "mixed_request",
            json!({"count": 2, "opTypes": [code::RATING_SET, code::RATING_SET], "detailsOmitted": true}),
        ),
        _ => unreachable!(),
    };
    assert_eq!(registry.op(code).unwrap().name.to_ascii_lowercase(), kind);
    assert!(registry.primary_type(code, form).is_some());
    let tx = SignedTx {
        network_id: rules.network_id,
        header: TxHeader { rule_version: version, ..header(P) },
        op_type: code,
        op_version: form,
        body,
        signatures: vec![],
    };
    let item = tx.encode().unwrap();
    let id = tx.tx_id().unwrap();
    let (row, signers) = tx_ops::read_indexed(&item, &id, code, Some(&rules)).expect("selected transaction");
    let row = row.expect("typed operation");
    assert_eq!(row.kind, kind);
    assert_eq!(Value::Object(row.fields), want);
    assert!(signers.is_empty());
    assert!(tx_ops::read_indexed(&item, &id, code, None).is_none());
    assert!(tx_ops::read_indexed(&item, &[0; 32], code, Some(&rules)).is_none());
    let other = joint_fixture(if version == 19 { chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION } else { 19 });
    assert!(tx_ops::read_indexed(&item, &id, code, Some(&other)).is_none());
    let mut missing = rules.clone();
    missing.ops.retain(|&pair| pair != (code, form));
    assert!(tx_ops::read_indexed(&item, &id, code, Some(&missing)).is_none());
}

#[test]
fn indexed_release_and_mixed_require_the_exact_active_definition() {
    for version in [19, chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION] {
        for (code, form) in chain_tx::binding_release::FORMS {
            selected_row(version, code, form);
        }
        selected_row(version, code::MIXED_REQUEST, 1);
    }
}
