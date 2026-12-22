//! Rule version 10's identity extras at admission (`identity_extras`):
//! step 1 under the rule sets that don't run them (0x0107 before the body),
//! step 5's signers (all five wallet-only; IDENTITY_EXIT with principal
//! zero alone, HANDLE_RELEASE with a principal alone, the three delegation
//! operations with either), one signature and keyType 1, step 6's rules
//! through the wire, the opWork and step 9's stateless work bound, and the
//! bodies' round trip.

use chain_tx::codes::{self, Reject};
use chain_tx::envelope::admit;
use chain_tx::hash::{address_word, ZERO32};
use chain_tx::header::{SigEntry, ROLE_SIGNER};
use chain_tx::identity_extras as ie;
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::ops::{code, DelegationRevoke, Op, ALL_COLLECTIONS, SCOPE_ADDRESS, SCOPE_IDENTITY};
use chain_tx::testing::Wallet;
use chain_tx::{work, Rules, TxHeader};

mod common;

use common::v1::*;

/// The pTDH row's rule set with the family's `open` over its definition
/// (`identity_extras::test_definition`), as a schedule entry raising to
/// the family's row puts it in force.
fn rv9() -> Rules {
    let mut r = Rules::ptdh_preview(NETWORK_ID_VALIDATOR_2);
    r.define(&ie::test_definition());
    r
}

/// The rule set the reference runs the five on (`identity_extras::
/// reference_rules`): no handle limits, no identity policies.
fn reference() -> Rules {
    ie::reference_rules(NETWORK_ID_VALIDATOR_2)
}

fn ptdh() -> Rules {
    Rules::ptdh_preview(NETWORK_ID_VALIDATOR_2)
}

/// A wallet of the principal.
fn header() -> TxHeader {
    TxHeader { max_work: 1_000_000, ..wallet_header() }
}

/// The same wallet as its address account.
fn zero() -> TxHeader {
    TxHeader { principal: ZERO32, ..header() }
}

fn holder() -> [u8; 32] {
    address_word(&[0x11; 20])
}

fn key(use_case: u16) -> DelegationRevoke {
    DelegationRevoke {
        scope: SCOPE_ADDRESS,
        holder: holder(),
        collection: ALL_COLLECTIONS,
        delegate: wallet().address(),
        use_case,
        all_tokens: 1,
        token_id: ZERO32,
    }
}

fn release() -> Op {
    Op::HandleRelease(ie::HandleRelease { expected_current: "alice_1".into() })
}

fn exit() -> Op {
    Op::IdentityExit(ie::IdentityExit { from: principal() })
}

fn manager_set() -> Op {
    Op::DelegationManagerSet(ie::DelegationManagerSet {
        scope: SCOPE_ADDRESS,
        holder: holder(),
        collection: ALL_COLLECTIONS,
        delegate: [0xde; 20],
        use_case: 3,
        all_tokens: 1,
        token_id: ZERO32,
        expiry: 0,
    })
}

/// One valid body of each, with the header it takes: the delegate that
/// renounces is the signing wallet (step 6).
fn bodies() -> Vec<(TxHeader, Op)> {
    vec![
        (header(), release()),
        (zero(), exit()),
        (zero(), manager_set()),
        (header(), Op::DelegationManagerRevoke(DelegationRevoke { delegate: [0xde; 20], ..key(5) })),
        (zero(), Op::DelegationRenounce(key(998))),
    ]
}

#[test]
fn open_runs_the_five_and_no_row_before_does() {
    for (h, op) in bodies() {
        let c = op.code();
        let a = admit(&signed(h.clone(), &op), &rv9()).unwrap_or_else(|r| panic!("0x{c:04X}: {r}"));
        assert_eq!(a.op, op, "0x{c:04X} decodes as signed");
        // Step 1: defined, not run, before the body.
        for r in [ptdh(), Rules::row7_preview(NETWORK_ID_VALIDATOR_2), rules(), gated()] {
            assert_eq!(admit(&signed(h.clone(), &op), &r).map(|_| ()), Err(Reject::new(codes::UNKNOWN_VERSION)));
        }
    }
}

/// Header row 2 and the signer rule: no session key signs any of them
/// (0x020D, header field 3); IDENTITY_EXIT takes principal zero alone and
/// HANDLE_RELEASE a principal alone (0x020C, header field 2), which comes
/// first; the delegation three take either.
#[test]
fn step_5_principals_and_wallets_only() {
    let r = rv9();
    let pre = Err(Reject::header(codes::PRE_IDENTITY_OP, 2));
    for (_, op) in bodies() {
        let c = op.code();
        let go = |h: TxHeader| admit(&signed(h, &op), &r).map(|_| ());
        let session = go(TxHeader { max_work: 1_000_000, ..session_header() });
        let (by_zero, by_p) = (go(zero()), go(header()));
        match c {
            code::IDENTITY_EXIT => {
                assert_eq!((by_zero, by_p, session), (Ok(()), pre, pre), "0x{c:04X}");
            }
            code::HANDLE_RELEASE => {
                assert_eq!((by_zero, by_p), (pre, Ok(())), "0x{c:04X}");
                assert_eq!(session, Err(Reject::header(codes::WALLET_ONLY_OP, 3)), "0x{c:04X}");
            }
            _ => {
                assert_eq!((by_zero, by_p), (Ok(()), Ok(())), "0x{c:04X}: either principal");
                assert_eq!(session, Err(Reject::header(codes::WALLET_ONLY_OP, 3)), "0x{c:04X}");
            }
        }
    }
}

/// One signature: a co-signer entry fails 0x010F naming entry 2, with
/// principal zero (no account to co-sign for) or with a principal (rule
/// version 9 opens no policy, so `max_cosigners` is 0). keyType 3 is not
/// rule version 10's (0x0204, header field 3).
#[test]
fn one_signature_of_key_type_1() {
    let r = reference();
    let other = Wallet::from_seed(b"identity extras co-signer");
    for (h, op) in bodies() {
        let c = op.code();
        let two = admit(&cosigned(h.clone(), &op, std::slice::from_ref(&other)), &r).map(|_| ());
        assert_eq!(two, Err(Reject::signatures(codes::SIGNATURE_LIST, 2)), "0x{c:04X}");
        let k3 = admit(&signed(TxHeader { key_type: 3, ..h }, &op), &r).map(|_| ());
        assert_eq!(k3, Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3)), "0x{c:04X}");
    }
}

/// Step 6 through the wire: the first fault of each body.
#[test]
fn step_6_through_admission() {
    let r = rv9();
    let go = |h: TxHeader, op: &Op| admit(&signed(h, op), &r).map(|_| ());
    let f = |code: u16, n: u32| Err(Reject::field(code, n, 0));
    let empty = Op::HandleRelease(ie::HandleRelease { expected_current: String::new() });
    assert_eq!(go(header(), &empty), f(codes::BAD_TEXT, 1));
    assert_eq!(go(zero(), &Op::IdentityExit(ie::IdentityExit { from: ZERO32 })), f(codes::FIELD_RULE, 1));
    let Op::DelegationManagerSet(m) = manager_set() else { unreachable!() };
    let own = Op::DelegationManagerSet(ie::DelegationManagerSet { use_case: 998, ..m });
    assert_eq!(go(zero(), &own), f(codes::BAD_ENUM, 5), "a manager never writes a 998");
    let identity = ie::DelegationManagerSet { scope: SCOPE_IDENTITY, holder: [0xa1; 32], ..m };
    let identity = Op::DelegationManagerSet(identity);
    assert_eq!(go(zero(), &identity), Ok(()), "an identity holder is any non-zero word");
    let primary = Op::DelegationManagerRevoke(DelegationRevoke { delegate: [0xde; 20], ..key(997) });
    assert_eq!(go(header(), &primary), f(codes::BAD_ENUM, 5), "a manager never deletes a 997");
    let theirs = Op::DelegationRenounce(DelegationRevoke { delegate: [0xde; 20], ..key(3) });
    assert_eq!(go(zero(), &theirs), f(codes::FIELD_RULE, 4), "only what names the signer");
}

/// P61's Work lines (the reference) by rule version
/// 6's method, under the family's rule set: each opWork, its admission opWork
/// (IDENTITY_EXIT's anchor move over 15 wallets and, under the pTDH row,
/// its receiving mask, as IDENTITY_REMOVE's), the handler's worst new
/// state the bound adds, and step 9's least `maxWork` with one secp256k1
/// signature and no policy: the admission opWork, 90,000 and the
/// envelope's 236 bytes and the handler's at 50 RU. The text gives the
/// exit 106,200 and 214,500, without the pTDH row's 4,600 (P65 12).
#[test]
fn op_work_and_the_work_bound() {
    let r = reference();
    assert_eq!((r.prices().read(), r.prices().absent(), r.state_ru_per_byte), (3_700, 2_400, 50));
    let sig = [SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![0; 65], proof: vec![] }];
    let want: [(u16, u64, u64, u64, u64); 5] = [
        (code::HANDLE_RELEASE, 56_200, 56_200, 451, 180_550),
        (code::IDENTITY_EXIT, 50_700, 50_700 + 15 * 3_700 + 4_600, 130, 219_100),
        (code::DELEGATION_MANAGER_SET, 58_300, 58_300, 583, 189_250),
        (code::DELEGATION_MANAGER_REVOKE, 58_300, 58_300, 0, 160_100),
        (code::DELEGATION_RENOUNCE, 36_000, 36_000, 0, 137_800),
    ];
    for ((_, op), (c, base, admission, bytes, bound)) in bodies().into_iter().zip(want) {
        assert_eq!(op.code(), c);
        assert_eq!(work::base_op_work_in(c, &r), Some(base), "0x{c:04X}: opWork");
        assert_eq!(work::admission_op_work(&op, &r), Some(admission), "0x{c:04X}: admission opWork");
        assert_eq!(work::handler_bound_bytes_under(&op, &r), bytes, "0x{c:04X}: the handler's worst state");
        assert_eq!(work::admission_bound(&op, &sig, &r, false), Some(bound), "0x{c:04X}: the least maxWork");
        assert_eq!(bound, admission + 90_000 + (236 + bytes) * 50);
    }
    // The exit's admission adds to its opWork what IDENTITY_REMOVE's adds
    // to its own: the anchor's move and the pTDH row's receiving mask.
    let remove = Op::IdentityRemove(chain_tx::ops::IdentityRemove { wallet: [1; 20] });
    let extra = |op: &Op| work::admission_op_work(op, &r).unwrap() - work::base_op_work_in(op.code(), &r).unwrap();
    assert_eq!(extra(&exit()), extra(&remove));
    assert_eq!(work::op_work_extra(code::IDENTITY_EXIT), work::op_work_extra(code::IDENTITY_REMOVE));
    // E15: under the identity extras HANDLE_CLAIM reads HandleTakeBack and
    // the Handle it names, at its start and in its admission, and its
    // bound adds the record a rename writes, 121 bytes; without them,
    // neither.
    let claim =
        Op::HandleClaim(chain_tx::ops::HandleClaim { handle: "alice_2".into(), expected_current: String::new() });
    // The table's composed rule set (`rv9`) beside the same without the
    // extras (`ptdh`): rule version 8's handle limits are in both, 54,900
    // and 7,400 at the start, 173,300 and 7,400 in admission.
    let (c, p) = (rv9(), ptdh());
    let start = |r: &Rules| work::base_op_work_in(code::HANDLE_CLAIM, r).unwrap();
    let admission = |r: &Rules| work::admission_op_work(&claim, r).unwrap();
    assert_eq!((start(&c), admission(&c)), (start(&p) + 7_400, admission(&p) + 7_400));
    assert_eq!((start(&c), admission(&c)), (62_300, 180_700));
    assert_eq!((work::handler_bound_bytes_under(&claim, &c), work::handler_bound_bytes_under(&claim, &p)), (121, 0));
    assert_eq!(ie::TAKE_BACK_STATE_BYTES, 121);
    // Under the table's row 9, identity policies (P61 1.9), an exit is an
    // unbinding as IDENTITY_REMOVE's: 1.9's reads in its admission and the
    // policy rewrite in its bound, as the remove's; and from row 14, where
    // the seat runs, its read of the seat (`seat_admission::exit_extra`).
    assert!(c.identity_policies() && !r.identity_policies());
    let most = work::unbinding_policy_most(c.prices());
    let seat = chain_tx::seat_admission::exit_extra(&c);
    assert_eq!(seat, 3_700);
    assert_eq!(work::admission_op_work(&exit(), &c), Some(work::admission_op_work(&exit(), &r).unwrap() + most + seat));
    assert_eq!(work::handler_bound_bytes_under(&exit(), &c), 130 + work::POLICY_REWRITE_GROWTH_BYTES);
}

/// Each bound, with the policy read at its most, stays under `maxTxWork`.
#[test]
fn every_bound_is_under_max_tx_work() {
    let r = rv9();
    let sig = [SigEntry { role: ROLE_SIGNER, key_type: 1, sig: vec![0; 65], proof: vec![] }];
    for (_, op) in bodies() {
        assert!(work::admission_bound(&op, &sig, &r, true).unwrap() < r.max_tx_work, "0x{:04X}", op.code());
    }
}

/// Each body's zero value types and survives its schema value, as
/// admission's "every run operation is typed" asks of a rule version's
/// operations.
#[test]
fn every_zero_body_is_typed() {
    let reg = chain_tx::schema::registry();
    for c in ie::OPS {
        let body = format!("{}Body", reg.primary_type(c, 1).unwrap());
        let name = reg.struct_names().find(|n| *n == body).unwrap();
        let zero = reg.zero(&chain_tx::schema::Ty::Struct(name));
        let op = Op::from_value(c, &zero).unwrap_or_else(|| panic!("0x{c:04X} has no typed body"));
        assert_eq!((op.code(), op.to_value()), (c, zero), "0x{c:04X}");
    }
}
