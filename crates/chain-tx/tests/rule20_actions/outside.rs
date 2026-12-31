//! These codes have no standalone or proposed transaction on either clock.
//! A historical schema, permission or signature purpose can still exist.
use super::{common::v1, first_chain_at};
use chain_tx::{
    actions, admit, codes, envelope, ids, network,
    ops::{self, code},
    proposal_actions as pa,
    schema::Value,
    sig::recover_secp256k1,
    testing::Wallet,
    Op, Reject, Rules, SignedTx, TxHeader,
};

const OUTSIDE: [u16; 33] = [
    0x0104, 0x0107, 0x010D, 0x010E, 0x0111, 0x0133, 0x0302, 0x05F0, 0x0902, 0x0BF0, 0x0C01, 0x0C02, 0x0C03, 0x0C04,
    0x0D06, 0x0E01, 0x0E02, 0x1033, 0x10F0, 0x10F1, 0x10F2, 0x1102, 0x1104, 0x1105, 0x1109, 0x1111, 0x1303, 0x140F,
    0x1458, 0x1459, 0x145A, 0x1462, 0x1463,
];
const EXPIRES: u64 = v1::T0 + 14 * v1::DAY;
const ACCOUNT: [u8; 32] = [0x44; 32];
const PROPOSAL: [u8; 32] = [0x55; 32];

struct Sender<'a> {
    rules: &'a Rules,
    wallet: Wallet,
    header: TxHeader,
}

impl<'a> Sender<'a> {
    fn new(rules: &'a Rules) -> Self {
        let header = TxHeader { rule_version: rules.version, max_work: rules.max_tx_work, ..v1::wallet_header() };
        Self { rules, wallet: v1::wallet(), header }
    }

    fn prefix(&self, code: u16, version: u16) -> Vec<u8> {
        let mut bytes = envelope::SCHEMA_SIGNED_TX.to_be_bytes().to_vec();
        bytes.extend(envelope::SCHEMA_VERSION.to_be_bytes());
        bytes.extend(self.rules.network_id);
        self.header.encode(&mut bytes);
        bytes.extend(code.to_be_bytes());
        bytes.extend(version.to_be_bytes());
        bytes
    }

    fn signed(&self, op_type: u16, op_version: u16, body: Value) -> Vec<u8> {
        let mut tx = SignedTx {
            network_id: self.rules.network_id,
            header: self.header.clone(),
            op_type,
            op_version,
            body,
            signatures: vec![],
        };
        let digest = tx.tx_id().unwrap();
        let sig = self.wallet.entry(&digest);
        assert_eq!(recover_secp256k1(&digest, sig.sig.as_slice().try_into().unwrap()).unwrap(), self.wallet.address());
        tx.signatures.push(sig);
        let bytes = tx.encode().unwrap();
        assert!(bytes.starts_with(&self.prefix(op_type, op_version)));
        bytes
    }

    fn operation(&self, op: &Op) -> Vec<u8> {
        self.signed(op.code(), op.version(), op.to_value())
    }

    fn accepted(&self, op: Op) {
        let a = admit(&self.operation(&op), self.rules).unwrap();
        assert_eq!(a.op, op);
    }

    // No primary type exists for the unlisted action inside CREATE or APPROVE.
    // End exactly at the selector and require the field-3 error before field 5.
    fn proposed(&self, pair: (u16, u16)) -> (Reject, Reject) {
        let expected = Reject::field(codes::BAD_ENUM, 3, 0);
        let creation = |account| {
            let mut b = self.prefix(code::PROPOSAL_CREATE, pa::CREATE_VERSION);
            b.extend(account);
            b.extend(EXPIRES.to_be_bytes());
            b.extend(pair.0.to_be_bytes());
            b.extend(pair.1.to_be_bytes());
            admit(&b, self.rules).unwrap_err()
        };
        let created = creation(ACCOUNT);
        assert_eq!(created, expected);
        assert_eq!(creation(network::account()), created);
        let mut b = self.prefix(code::PROPOSAL_APPROVE, pa::APPROVE_VERSION);
        b.extend(PROPOSAL);
        b.extend(ACCOUNT);
        b.extend(pair.0.to_be_bytes());
        b.extend(pair.1.to_be_bytes());
        let approval = admit(&b, self.rules).unwrap_err();
        assert_eq!(approval, expected);
        (created, approval)
    }
}

// Retained wire examples, including withdrawn requests, the earlier L
// profile, validator evidence, upgrades and the private audit rehearsal.
fn example(c: u16, version: u16) -> Option<Value> {
    use Value::{Bytes, Struct, Uint};
    if version != 1 {
        return None;
    }
    let b32 = Value::b32;
    Some(match c {
        0x0104 => Op::AccountControlChange(ops::AccountControlChange {
            expected_anchor: [1; 20],
            new_anchor: [2; 20],
            expected_funds_policy: 1,
            new_funds_policy: 2,
        })
        .to_value(),
        0x010D => Op::IdentityKeep.to_value(),
        0x010E => Op::IdentityLeave.to_value(),
        0x0302 => Op::CapabilityAccept(ops::CapabilityAccept { grant_id: [4; 32], expected_version: 1, accept: true })
            .to_value(),
        0x0902 => Op::PayoutSet(v1::payout_set()).to_value(),
        0x0C04 => Struct(vec![Uint(1), b32(&[7; 32]), Uint(32), Uint(1), Bytes(vec![1]), Bytes(vec![2])]),
        0x0E01 => {
            Struct(vec![Uint(21), b32(&[5; 32]), Uint(8192), Uint(20), b32(&[7; 32]), b32(&[8; 32]), b32(&[9; 32])])
        }
        0x0E02 => Struct(vec![Uint(21), b32(&[5; 32]), b32(&[9; 32])]),
        0x1033 => Struct(vec![b32(&[7; 32])]),
        _ => return None,
    })
}

fn execute((op_type, op_version): (u16, u16)) -> Op {
    Op::ProposalExecute3(pa::ProposalExecute3 { proposal_id: PROPOSAL, op_type, op_version })
}

#[test]
fn earlier_profiles_retain_their_own_signed_forms() {
    let legacy = v1::rules();
    let trial = Rules::rule19_devnet([7; 32]);
    assert!(trial.private_full_19());
    for (rules, code) in [(&legacy, 0x010D), (&legacy, 0x010E), (&legacy, 0x0902), (&trial, 0x1033)] {
        let bytes = Sender::new(rules).signed(code, 1, example(code, 1).unwrap());
        assert_eq!(admit(&bytes, rules).unwrap().op.code(), code);
    }
}

#[test]
fn off_chain_grants_do_not_enable_standalone_requests() {
    use actions::agent_grants::{Profile, IDENTIFY, PAY_SIGN, TICKET_SIGN};
    let p40 = v1::p40_rules(ids::NETWORK_ID_VALIDATOR_2, ids::asset_fake6529());
    for (rules, rights) in [
        (p40, vec![code::DISCUSS]),
        (Profile::Bids.rules(), vec![PAY_SIGN, IDENTIFY]),
        (Profile::Paid.rules(), vec![PAY_SIGN, TICKET_SIGN, IDENTIFY]),
    ] {
        let sender = Sender::new(&rules);
        for &right in &rights {
            assert!(rules.grant_ops.contains(&right));
            assert!(!rules.accepts_op(right, 1));
            assert_eq!(admit(&sender.prefix(right, 1), &rules).unwrap_err(), Reject::new(codes::UNKNOWN_OP));
        }
        sender.accepted(Op::CapabilityGrant(ops::CapabilityGrant {
            ops: rights,
            budgets: vec![],
            expires_at: EXPIRES,
            ..v1::grant()
        }));
    }
}

#[test]
fn never_admit_as_a_transaction_or_a_proposal() {
    let released = first_chain_at(19);
    let combined = actions::rules(&Rules::v1(actions::NET));
    assert!(OUTSIDE.windows(2).all(|w| w[0] < w[1]));
    let max = released.ops.iter().chain(&combined.ops).map(|&(_, v)| v).max().unwrap();
    for (name, rules) in [("released", &released), ("combined", &combined)] {
        let sender = Sender::new(rules);
        // Check the same sender and header on admitted shared and NETWORK proposals.
        let action = pa::Action::Transfer(ops::BalanceTransfer {
            asset_id: rules.currency_asset,
            amount: 1,
            recipient_kind: ops::RECIPIENT_PRINCIPAL,
            recipient: [6; 32],
            memo: [0; 32],
        });
        sender.accepted(Op::ProposalCreate2(Box::new(pa::ProposalCreate2 {
            account: ACCOUNT,
            expires_at: EXPIRES,
            action: action.clone(),
            creator_indices: vec![],
        })));
        sender.accepted(Op::ProposalApprove3(Box::new(pa::ProposalApprove3 {
            proposal_id: PROPOSAL,
            account: ACCOUNT,
            action,
            expires_at: EXPIRES,
            act: pa::ACT_APPROVE,
        })));
        sender.accepted(execute(pa::PAIR_TRANSFER));
        sender.accepted(Op::NetworkCreate(network::NetworkCreate {
            account: network::account(),
            expires_at: EXPIRES,
            action: network::NetworkAction::main_stage([6; 32]),
            creator_indices: vec![1],
        }));
        // The retired creation only names a code. Its transfer suffix
        // cannot be used to introduce any of the withheld proposals.
        assert!(!rules.accepts_op(pa::RETIRED.0, pa::RETIRED.1));

        for code in OUTSIDE {
            // Check the entire direct, NETWORK and shared lists by code.
            assert!(!rules.ops.iter().any(|p| p.0 == code));
            assert!(!network::listed_pairs(rules).any(|p| p.0 == code));
            assert!(!pa::PAIRS.iter().any(|(p, _)| p.0 == code));
            let old = Op::ProposalCreate(ops::ProposalCreate { op_type: code, ..v1::proposal_terms() });
            let bytes = sender.operation(&old);
            assert_eq!(admit(&bytes, rules).unwrap_err(), Reject::new(codes::UNKNOWN_VERSION));
            let direct = Reject::new(match code {
                0x0104 | 0x010D | 0x010E | 0x0302 | 0x0902 | 0x0C04 | 0x0E01 | 0x0E02 => codes::UNKNOWN_VERSION,
                _ => codes::UNKNOWN_OP,
            });
            // Try every version number in use, zero, one past the last, and u16::MAX.
            for v in (0..=max + 1).chain([u16::MAX]) {
                let pair = (code, v);
                assert!(!rules.accepts_op(code, v));
                assert!(!network::listed(rules, pair));
                let status = admit(&sender.prefix(code, v), rules).unwrap_err();
                assert_eq!(status, direct, "{name} {code:04X}.{v}");
                let kind = if let Some(body) = example(code, v) {
                    let bytes = sender.signed(code, v, body);
                    // The generic codec knows eight of these envelopes. Only
                    // the older private rehearsal has an audit appeal type.
                    if code == 0x1033 {
                        assert_eq!(SignedTx::decode(&bytes).unwrap_err(), Reject::new(codes::UNKNOWN_OP));
                    } else {
                        assert_eq!(SignedTx::decode(&bytes).unwrap().encode().unwrap(), bytes);
                    }
                    assert_eq!(admit(&bytes, rules).unwrap_err(), status);
                    "signed"
                } else {
                    "selector"
                };
                let (created, approved) = sender.proposed(pair);
                let execution = sender.operation(&execute(pair));
                SignedTx::decode_admitted(&execution, rules).unwrap();
                let refusal = admit(&execution, rules).unwrap_err();
                assert_eq!(refusal, Reject::field(codes::APPROVAL_FORM, 2, 0));
                println!(
                    "OUTSIDE|{name}|{code:04X}|{v}|{:04X}|{}|{:04X}|{}|{:04X}|{}|{kind}|{:04X}|{}",
                    status.code,
                    status.detail,
                    created.code,
                    created.detail,
                    approved.code,
                    approved.detail,
                    refusal.code,
                    refusal.detail
                );
            }
        }
    }
}
