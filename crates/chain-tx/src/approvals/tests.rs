//! The module's own parts: the rule version and the gate, APPROVAL_PROVE's
//! body, bytes and step 6, and what step 5 makes of keyType 3 in the header
//! and in the signature list, entry 0 and co-signers, on every path the
//! list takes. Below rule version 18 keyType 3 is refused as before. The
//! vectors are tests/approvals_v2_vectors.rs's.

use super::*;
use crate::envelope::{check_header, check_signature_list, Admitted, SignedTx};
use crate::header::{ROLE_JOINER, ROLE_MERGE_SOURCE, ROLE_SPONSOR, ROLE_WALLET_COSIGNER};
use crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
use crate::versions::{self, Definition};

/// Entry 0's wallet, and two co-signers' in ascending order.
const W: [u8; 20] = [0xa1; 20];
const C1: [u8; 20] = [0xb2; 20];
const C2: [u8; 20] = [0xc3; 20];
const NOW: u64 = 1_800_000_000_000;

/// The rule versions on either side of the section's.
const BEFORE: u32 = RULE_VERSION - 1;
const AFTER: u32 = RULE_VERSION + 1;

/// Rule version 18's rule set as champion key creation's tests compose it:
/// the champions' preview, co-signing opened at 17, key creation at 18.
fn rv18() -> Rules {
    let r = Rules::champions_preview([3; 32]);
    let r = crate::cosign::opened(Rules { version: crate::cosign::FROM_RULE_VERSION, ..r }, 17);
    crate::champion_keys::opened(Rules { version: crate::champion_keys::RULE_VERSION, ..r })
}

/// `r` at rule version `version` with key type 3 in its list, the
/// definition's flag set, the gate open and room for 15 co-signers: what
/// the row that opens the section gives it, short of APPROVAL_PROVE.
fn listing_3(version: u32, r: Rules) -> Rules {
    let mut r = Rules { version, eth_approvals: true, max_cosigners: 15, approvals_contract: APPROVALS_CONTRACT, ..r };
    if !r.key_types.contains(&KEY_TYPE_CONTRACT) {
        r.key_types.push(KEY_TYPE_CONTRACT);
    }
    r
}

/// Over rule version 18's rule set, where role 8 is open.
fn at(version: u32) -> Rules {
    listing_3(version, rv18())
}

/// Over the champions' preview, where role 8 is not open, so the list
/// takes the paths it took before rule version 17.
fn plain(version: u32) -> Rules {
    listing_3(version, Rules::champions_preview([3; 32]))
}

fn header(key_type: u8) -> TxHeader {
    TxHeader {
        rule_version: RULE_VERSION,
        principal: [7; 32],
        key_type,
        key_id: address_word(&W),
        not_before: NOW,
        expires_at: NOW + 60_000,
        fee_mode: 3,
        max_work: 1_000,
        ..TxHeader::default()
    }
}

fn tx(op_type: u16, header: TxHeader, signatures: Vec<SigEntry>) -> SignedTx {
    SignedTx { network_id: [3; 32], header, op_type, op_version: 1, body: Value::Struct(vec![]), signatures }
}

/// A keyType-1 entry of `role`, of its key type's length.
fn k1(role: u8) -> SigEntry {
    SigEntry { role, key_type: 1, sig: vec![0; 65], proof: vec![] }
}

/// A keyType-3 entry of `role` with `proof` and an empty `sig`.
fn k3(role: u8, proof: &[u8]) -> SigEntry {
    SigEntry { role, key_type: KEY_TYPE_CONTRACT, sig: vec![], proof: proof.to_vec() }
}

fn item(i: u32) -> Result<(), Reject> {
    Err(Reject::signatures(codes::SIGNATURE_LIST, i))
}

/// The section opens in one row, rule version 18's: keyType 3,
/// APPROVAL_PROVE and the definition's flag are in no row below it, nor in
/// rule set L, and in that row and every later one, the switch's included,
/// which takes the last row's definition: row 18 opens it. Over a rule
/// set, keyType 3 stands only where the flag, the rule version, the key
/// type and the gate all hold.
#[test]
fn the_rows_that_list_key_type_3() {
    assert_eq!(RULE_VERSION, 18);
    assert_eq!(RULE_VERSION, crate::champion_keys::RULE_VERSION);
    assert_eq!(KEY_TYPE_CONTRACT, 3);
    let rows = u32::try_from(versions::FIRST_CHAIN.len()).unwrap();
    assert!(rows >= RULE_VERSION, "the table holds row 18");
    for v in 1..=FIRST_CHAIN_SWITCH_RULE_VERSION {
        let d = versions::definition(v).expect("a row");
        let want = v.min(rows) >= RULE_VERSION;
        assert_eq!(d.key_types.contains(&KEY_TYPE_CONTRACT), want, "rule version {v}");
        assert_eq!(d.ops.contains(&(APPROVAL_PROVE, 1)), want, "rule version {v}");
        assert_eq!(d.eth_approvals, want, "rule version {v}");
    }
    assert!(!Definition::later().key_types.contains(&KEY_TYPE_CONTRACT), "rule set L");
    assert!(!Definition::later().eth_approvals, "rule set L");
    assert!(!contract_wallets(&Rules::with_later_ops([3; 32])));
    assert!(!contract_wallets(&rv18()));
    // The rule version without the flag opens nothing.
    assert!(!contract_wallets(&Rules { eth_approvals: false, ..at(RULE_VERSION) }));
    assert!(contract_wallets(&at(RULE_VERSION)) && contract_wallets(&at(AFTER)));
    // Listed and flagged below rule version 18, it stays closed.
    assert!(at(BEFORE).key_types.contains(&KEY_TYPE_CONTRACT) && !contract_wallets(&at(BEFORE)));
    let unlisted = Rules { key_types: vec![1, 2], ..at(RULE_VERSION) };
    assert!(!contract_wallets(&unlisted));
    // The gate closed: approvalsContract zero.
    assert!(!contract_wallets(&Rules { approvals_contract: [0; 20], ..at(RULE_VERSION) }));
}

#[test]
fn the_selectors_by_kind() {
    assert_eq!(selector(kind::TRANSACTION), Some(SELECTOR_APPROVE_TRANSACTION));
    assert_eq!(selector(kind::VALIDATOR_KEYS), Some(SELECTOR_APPROVE_VALIDATOR_KEYS));
    assert_eq!(selector(kind::PROPOSAL), Some(SELECTOR_APPROVE_PROPOSAL));
    assert_eq!((selector(0), selector(4)), (None, None));
}

// ------------------------------------------------------------ the body

fn prove() -> ApprovalProve {
    ApprovalProve { wallet: [0x2a; 20], kind: 1, id: [0x11; 32], number: 12_310_560, code_at: 12_310_549 }
}

/// The body's CE: wallet, kind, id, number and codeAt in that order, 69
/// bytes, and only those bytes decode.
#[test]
fn the_body_and_its_bytes() {
    assert_eq!(APPROVAL_PROVE, 0x0128);
    assert_eq!(ApprovalProve::FIELDS.to_vec(), vec!["wallet", "kind", "id", "number", "codeAt"]);
    let names: Vec<&str> = body_fields().iter().map(|(n, _)| *n).collect();
    assert_eq!(names, ApprovalProve::FIELDS.to_vec());
    let t = "ApprovalProveBody(address wallet,uint8 kind,bytes32 id,uint64 number,uint64 codeAt)";
    assert_eq!(body_registry().encode_type(BODY_STRUCT), t);
    assert_eq!(body_registry().type_hash(BODY_STRUCT), keccak256(t.as_bytes()));
    let o = prove();
    let b = encode_body(&o);
    let mut want = o.wallet.to_vec();
    want.push(o.kind);
    want.extend_from_slice(&o.id);
    want.extend_from_slice(&o.number.to_be_bytes());
    want.extend_from_slice(&o.code_at.to_be_bytes());
    assert_eq!((b.len(), &b), (69, &want));
    assert_eq!(decode_body(&b), Ok(o.clone()));
    assert_eq!(ApprovalProve::from_fields(&o.to_fields()), Some(o));
    // A byte short cuts codeAt, field 5; a byte over is left over.
    assert_eq!(decode_body(&b[..68]), Err(Reject::field(codes::MALFORMED, 5, 0)));
    let mut long = b.clone();
    long.push(0);
    assert_eq!(decode_body(&long), Err(Reject::new(codes::TRAILING_BYTES)));
}

/// Step 6 in field order: each rule fails alone, naming its field, and of
/// two faults the lower field is named. Kind 1 alone passes; codeAt has no
/// rule here.
#[test]
fn step_6_in_field_order() {
    let ok = prove();
    assert_eq!(check_prove(&ok), Ok(()));
    let f = |c, n| Err(Reject::field(c, n, 0));
    assert_eq!(check_prove(&ApprovalProve { wallet: [0; 20], ..ok.clone() }), f(codes::FIELD_RULE, 1));
    for k in [0, kind::VALIDATOR_KEYS, kind::PROPOSAL, 4, u8::MAX] {
        assert_eq!(check_prove(&ApprovalProve { kind: k, ..ok.clone() }), f(codes::BAD_ENUM, 2), "kind {k}");
    }
    assert_eq!(check_prove(&ApprovalProve { id: ZERO32, ..ok.clone() }), f(codes::FIELD_RULE, 3));
    assert_eq!(check_prove(&ApprovalProve { number: 0, ..ok.clone() }), f(codes::FIELD_RULE, 4));
    assert_eq!(check_prove(&ApprovalProve { code_at: 0, ..ok.clone() }), f(codes::FIELD_RULE, 5));
    assert_eq!(check_prove(&ApprovalProve { code_at: u64::MAX, ..ok.clone() }), Ok(()));
    let two = ApprovalProve { wallet: [0; 20], number: 0, ..ok.clone() };
    assert_eq!(check_prove(&two), f(codes::FIELD_RULE, 1));
    let two = ApprovalProve { kind: 2, id: ZERO32, ..ok };
    assert_eq!(check_prove(&two), f(codes::BAD_ENUM, 2));
}

// ------------------------------------------------------------ the header

/// Header row 3 admits keyType 3 from rule version 18 alone, where the
/// definition lists it and the gate is open; rows 4 and 5 hold it to an
/// address word and no `authRef`. KeyType 1's header passes at 17 and 18
/// alike. Row 3 also holds it to the list's operations
/// (`where_entry_0_of_key_type_3_stands`).
#[test]
fn key_type_3_in_the_header() {
    let refused = Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
    let send = |h: TxHeader| tx(code::BALANCE_TRANSFER, h, vec![]);
    for r in [at(BEFORE), at(RULE_VERSION)] {
        assert_eq!(check_header(&send(header(1)), &r), Ok(()), "a key wallet at {}", r.version);
    }
    assert_eq!(check_header(&send(header(3)), &at(RULE_VERSION)), Ok(()));
    assert_eq!(check_header(&send(header(3)), &at(AFTER)), Ok(()));
    assert_eq!(check_header(&send(header(3)), &at(BEFORE)), refused, "listed, below rule version 18");
    let mut unlisted = at(RULE_VERSION);
    unlisted.key_types.retain(|t| *t != KEY_TYPE_CONTRACT);
    assert_eq!(check_header(&send(header(3)), &unlisted), refused, "not listed");
    assert_eq!(check_header(&send(header(3)), &rv18()), refused, "rule version 18 without the approvals");
    let closed = Rules { approvals_contract: [0; 20], ..at(RULE_VERSION) };
    assert_eq!(check_header(&send(header(3)), &closed), refused, "the gate closed");
    let with_grant = TxHeader { auth_ref: [9; 32], ..header(3) };
    assert_eq!(check_header(&send(with_grant), &at(RULE_VERSION)), Err(Reject::header(codes::HEADER_RULE, 5)));
    let no_word = TxHeader { key_id: [0xff; 32], ..header(3) };
    assert_eq!(check_header(&send(no_word), &at(RULE_VERSION)), Err(Reject::header(codes::HEADER_RULE, 4)));
    assert_eq!(check_key_type(&header(1), code::BALANCE_TRANSFER, &at(BEFORE)), Ok(()), "nothing for keyType 1");
}

/// Header row 6 keeps lane 15 of a contract wallet's own address account
/// (`KEPT_LANE`): a keyType-3 entry 0 with principal zero signs in lanes 0
/// to 14, and lane 15 fails 0x010E naming header field 6, as lane 16 does,
/// after row 5. A shared account's lane 15 is its own, and a key wallet's
/// stays open.
#[test]
fn lane_15_of_a_contract_wallets_own_account_is_kept() {
    let r = at(RULE_VERSION);
    let lane = Err(Reject::header(codes::HEADER_RULE, 6));
    let own = TxHeader { principal: ZERO32, ..header(3) };
    let send = |h: TxHeader| check_header(&tx(code::BALANCE_TRANSFER, h, vec![]), &r);
    assert_eq!(KEPT_LANE, 15);
    for nonce_lane in 0..KEPT_LANE {
        assert_eq!(send(TxHeader { nonce_lane, ..own.clone() }), Ok(()), "lane {nonce_lane}");
    }
    assert_eq!(send(TxHeader { nonce_lane: 15, ..own.clone() }), lane);
    assert_eq!(send(TxHeader { nonce_lane: 16, ..own.clone() }), lane);
    // Row 5 first: a grant in lane 15 fails naming field 5.
    let grant = TxHeader { nonce_lane: 15, auth_ref: [9; 32], ..own };
    assert_eq!(send(grant), Err(Reject::header(codes::HEADER_RULE, 5)));
    assert_eq!(send(TxHeader { nonce_lane: 15, ..header(3) }), Ok(()), "a shared account's lane 15");
    let key_wallet = TxHeader { principal: ZERO32, nonce_lane: 15, ..header(1) };
    assert_eq!(send(key_wallet), Ok(()), "a key wallet's lane 15");
}

// ------------------------------------------------------------ the list

#[test]
fn the_entry_forms() {
    let h = header(3);
    let e0 = k3(ROLE_SIGNER, &[]);
    assert!(entry_form(&e0));
    assert_eq!(entry_wallet(&e0, &h), Some(W));
    let co = k3(ROLE_COSIGNER, &C1);
    assert!(entry_form(&co));
    assert_eq!(entry_wallet(&co, &h), Some(C1));
    let bad = [
        k3(ROLE_SIGNER, &C1),
        SigEntry { sig: vec![0; 65], ..e0.clone() },
        k3(ROLE_COSIGNER, &[]),
        k3(ROLE_COSIGNER, &[0; 20]),
        k3(ROLE_COSIGNER, &C1[..19]),
        k3(ROLE_COSIGNER, &[1; 21]),
        SigEntry { sig: vec![1], ..co.clone() },
        k3(ROLE_SPONSOR, &C1),
        k3(ROLE_JOINER, &C1),
        k3(ROLE_MERGE_SOURCE, &C1),
        k3(crate::wallet_rules::ROLE_NEW_SIGNER, &C1),
        k3(ROLE_WALLET_COSIGNER, &C1),
        SigEntry { key_type: 1, ..co.clone() },
    ];
    for (i, s) in bad.iter().enumerate() {
        assert!(!entry_form(s), "{i}");
        assert_eq!(entry_wallet(s, &h), None, "{i}");
    }
    assert_eq!(entry_wallet(&e0, &TxHeader { key_id: [0xff; 32], ..h }), None, "a keyId that is no address word");
}

/// Entry 0 of keyType 3 and keyType-3 co-signers in their forms, on the
/// list's own path (role 8 is never open for a keyType-3 entry 0), from
/// rule version 18; below it a keyType-3 co-signer is refused as before.
#[test]
fn a_contract_wallet_as_entry_0_and_as_co_signers() {
    let send = |list: Vec<SigEntry>| tx(code::BALANCE_TRANSFER, header(3), list);
    let e0 = k3(ROLE_SIGNER, &[]);
    for r in [at(RULE_VERSION), plain(RULE_VERSION)] {
        assert_eq!(check_signature_list(&send(vec![e0.clone()]), &r), Ok(()));
        let three = vec![e0.clone(), k3(ROLE_COSIGNER, &C1), k1(ROLE_COSIGNER)];
        assert_eq!(check_signature_list(&send(three), &r), Ok(()));
        let both = vec![e0.clone(), k3(ROLE_COSIGNER, &C1), k3(ROLE_COSIGNER, &C2)];
        assert_eq!(check_signature_list(&send(both), &r), Ok(()));
        // Entry 0 with a proof or a signature, and a co-signer out of form.
        assert_eq!(check_signature_list(&send(vec![k3(ROLE_SIGNER, &W)]), &r), item(1));
        let signed0 = SigEntry { sig: vec![0; 65], ..e0.clone() };
        assert_eq!(check_signature_list(&send(vec![signed0]), &r), item(1));
        for proof in [&[][..], &[0; 20][..], &C1[..19], &[1; 21][..]] {
            let list = vec![e0.clone(), k3(ROLE_COSIGNER, proof)];
            assert_eq!(check_signature_list(&send(list), &r), item(2), "proof of {} bytes", proof.len());
        }
        let signed = SigEntry { sig: vec![0; 65], ..k3(ROLE_COSIGNER, &C1) };
        assert_eq!(check_signature_list(&send(vec![e0.clone(), signed]), &r), item(2));
    }
    for r in [at(BEFORE), plain(BEFORE)] {
        let list = vec![e0.clone(), k3(ROLE_COSIGNER, &C1)];
        assert_eq!(check_signature_list(&send(list), &r), item(2), "rule version 17");
        let keys = vec![e0.clone(), k1(ROLE_COSIGNER)];
        assert_eq!(check_signature_list(&send(keys), &r), Ok(()), "keyType 1 co-signers as before");
    }
}

/// A key wallet's entry 0 with a keyType-3 co-signer: through role 8's
/// path (`at`) and the path before it (`plain`); a keyType-3 role-8 entry
/// is refused; keyType 1 co-signers pass at 17 and 18 alike.
#[test]
fn a_contract_wallet_co_signing_for_a_key_wallet() {
    let send = |list: Vec<SigEntry>| tx(code::BALANCE_TRANSFER, header(1), list);
    for r in [at(RULE_VERSION), plain(RULE_VERSION)] {
        let list = vec![k1(ROLE_SIGNER), k3(ROLE_COSIGNER, &C1), k1(ROLE_COSIGNER)];
        assert_eq!(check_signature_list(&send(list), &r), Ok(()), "{}", r.wallet_cosign_open());
    }
    for r in [at(BEFORE), plain(BEFORE)] {
        let list = vec![k1(ROLE_SIGNER), k3(ROLE_COSIGNER, &C1)];
        assert_eq!(check_signature_list(&send(list), &r), item(2));
    }
    for r in [at(BEFORE), at(RULE_VERSION), plain(BEFORE), plain(RULE_VERSION)] {
        assert_eq!(check_signature_list(&send(vec![k1(ROLE_SIGNER), k1(ROLE_COSIGNER)]), &r), Ok(()));
    }
    let role8 = vec![k1(ROLE_SIGNER), k3(ROLE_WALLET_COSIGNER, &C1)];
    assert_eq!(check_signature_list(&send(role8), &at(RULE_VERSION)), item(2));
}

/// Never a sponsor, a joiner or a merge source; nor a co-signer on
/// IDENTITY_JOIN or IDENTITY_MERGE, neither being an operation the list
/// names for one: 0x010F naming it, as at rule version 17.
#[test]
fn never_a_sponsor_a_joiner_or_a_merge_source() {
    let mode2 = TxHeader { fee_mode: 2, sponsor_ref: address_word(&C2), ..header(1) };
    let sponsored = |list| tx(code::BALANCE_TRANSFER, mode2.clone(), list);
    let join = |list| tx(code::IDENTITY_JOIN, header(1), list);
    let merge = |list| tx(code::IDENTITY_MERGE, header(1), list);
    for r in [at(RULE_VERSION), plain(RULE_VERSION)] {
        assert_eq!(check_signature_list(&sponsored(vec![k1(ROLE_SIGNER), k1(ROLE_SPONSOR)]), &r), Ok(()));
        assert_eq!(check_signature_list(&sponsored(vec![k1(ROLE_SIGNER), k3(ROLE_SPONSOR, &C1)]), &r), item(2));
        let sponsor_then_3 = vec![k1(ROLE_SIGNER), k1(ROLE_SPONSOR), k3(ROLE_COSIGNER, &C1)];
        assert_eq!(check_signature_list(&sponsored(sponsor_then_3), &r), Ok(()));
        assert_eq!(check_signature_list(&join(vec![k1(ROLE_SIGNER), k3(ROLE_JOINER, &C1)]), &r), item(2));
        let joined = vec![k1(ROLE_SIGNER), k1(ROLE_JOINER), k3(ROLE_COSIGNER, &C1)];
        assert_eq!(check_signature_list(&join(joined), &r), item(3));
        let merged = vec![k1(ROLE_SIGNER), k3(ROLE_COSIGNER, &C1), k1(ROLE_MERGE_SOURCE)];
        assert_eq!(check_signature_list(&merge(merged), &r), item(2));
        let keys = vec![k1(ROLE_SIGNER), k1(ROLE_COSIGNER), k1(ROLE_MERGE_SOURCE)];
        assert_eq!(check_signature_list(&merge(keys), &r), Ok(()));
        let source3 = vec![k1(ROLE_SIGNER), k3(ROLE_MERGE_SOURCE, &C1)];
        assert_eq!(check_signature_list(&merge(source3), &r), item(2));
    }
    for r in [at(BEFORE), plain(BEFORE)] {
        let merged = vec![k1(ROLE_SIGNER), k3(ROLE_COSIGNER, &C1), k1(ROLE_MERGE_SOURCE)];
        assert_eq!(check_signature_list(&merge(merged), &r), item(2), "rule version 17");
        let joined = vec![k1(ROLE_SIGNER), k1(ROLE_JOINER), k3(ROLE_COSIGNER, &C1)];
        assert_eq!(check_signature_list(&join(joined), &r), item(3), "rule version 17");
    }
}

// ------------------------------------------------------------ step 5's list

/// Some operations no entry of keyType 3 signs, APPROVAL_PROVE among them.
const NEVER: [u16; 9] = [
    code::DELEGATION_SET,
    code::PROFILE_STATEMENT_SET,
    APPROVAL_PROVE,
    code::PROVIDER_REGISTER,
    code::IDENTITY_CREATE,
    code::CAPABILITY_GRANT,
    code::EXTERNAL_CHECKPOINT_SUBMIT,
    code::EXTERNAL_INPUT_SUBMIT,
    code::IDENTITY_MERGE,
];

/// Where entry 0 of keyType 3 stands: with principal zero on its own
/// account's five operations, with a principal on a shared account's five;
/// else 0x0204, header field 3 (`0x01030000`), in header row 3 with its
/// other rules, so before row 2's 0x020C and rows 4 and 5's 0x010E: a
/// shared account's PENDING_CLAIM fails row 3, not row 2.
#[test]
fn where_entry_0_of_key_type_3_stands() {
    let r = at(RULE_VERSION);
    let refused = Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
    assert_eq!(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3).detail, 0x0103_0000);
    let own = TxHeader { principal: ZERO32, ..header(3) };
    let member = header(3);
    for op in OWN_OPS {
        assert!(entry0_signs(&ZERO32, op), "0x{op:04X}");
        assert_eq!(check_key_type(&own, op, &r), Ok(()), "own 0x{op:04X}");
    }
    for op in MEMBER_OPS {
        assert!(entry0_signs(&[7; 32], op), "0x{op:04X}");
        assert_eq!(check_key_type(&member, op, &r), Ok(()), "member 0x{op:04X}");
    }
    // Its own account's policy and nonce operations, and with a principal
    // its own account's three others.
    let own_not = [code::NONCE_SKIP, code::POLICY_SET, code::RECOVERY_START, code::POLICY_CANCEL];
    let member_not = [code::PENDING_CLAIM, code::IDENTITY_EXIT, code::DELEGATION_REVOKE, code::DELEGATION_RENOUNCE];
    for op in NEVER.into_iter().chain(own_not) {
        assert_eq!(check_key_type(&own, op, &r), refused, "own 0x{op:04X}");
        assert_eq!(check_header(&tx(op, own.clone(), vec![]), &r), refused, "own 0x{op:04X}");
    }
    for op in NEVER.into_iter().chain(member_not) {
        assert_eq!(check_key_type(&member, op, &r), refused, "member 0x{op:04X}");
        assert_eq!(check_header(&tx(op, member.clone(), vec![]), &r), refused, "member 0x{op:04X}");
    }
    // Row 3 before rows 4 and 5: with a keyId that is no address word, or
    // an authRef, its own account's POLICY_SET and a member's IDENTITY_EXIT
    // fail 0x0204; a member's BALANCE_TRANSFER, which row 3 takes, 0x010E.
    for (h, op) in [(own.clone(), code::POLICY_SET), (member.clone(), code::IDENTITY_EXIT)] {
        assert_eq!(check_header(&tx(op, TxHeader { key_id: [0xff; 32], ..h.clone() }, vec![]), &r), refused);
        assert_eq!(check_header(&tx(op, TxHeader { auth_ref: [9; 32], ..h }, vec![]), &r), refused);
    }
    let sent = |h| check_header(&tx(code::BALANCE_TRANSFER, h, vec![]), &r);
    assert_eq!(sent(TxHeader { key_id: [0xff; 32], ..member.clone() }), Err(Reject::header(codes::HEADER_RULE, 4)));
    assert_eq!(sent(TxHeader { auth_ref: [9; 32], ..member.clone() }), Err(Reject::header(codes::HEADER_RULE, 5)));
    // The gate closed: nothing, the list's operations included.
    let closed = Rules { approvals_contract: [0; 20], ..at(RULE_VERSION) };
    assert_eq!(check_key_type(&own, code::BALANCE_TRANSFER, &closed), refused);
    assert_eq!(check_key_type(&header(1), code::DELEGATION_SET, &at(BEFORE)), Ok(()), "nothing for keyType 1");
}

/// Where a keyType-3 co-signer stands: with a principal on a shared
/// account's five operations, with principal zero on the five a key
/// wallet's own rules take, behind a key wallet or a contract wallet; else
/// 0x010F at its item, in the signature list's rule, on the list's own
/// path and on role 8's.
#[test]
fn where_a_key_type_3_co_signer_stands() {
    for op in MEMBER_OPS {
        assert!(cosigner_signs(&[7; 32], op), "0x{op:04X}");
    }
    for op in COSIGNER_ZERO_OPS {
        assert!(cosigner_signs(&ZERO32, op), "0x{op:04X}");
    }
    // PENDING_CLAIM's principal is always zero; NONCE_SKIP has no
    // principal-zero form (1.29).
    assert!(!cosigner_signs(&[7; 32], code::PENDING_CLAIM) && !cosigner_signs(&ZERO32, code::NONCE_SKIP));
    for op in NEVER.into_iter().chain([code::IDENTITY_EXIT, code::DELEGATION_REVOKE, code::IDENTITY_JOIN]) {
        assert!(!cosigner_signs(&ZERO32, op) && !cosigner_signs(&[7; 32], op), "0x{op:04X}");
    }
    let co = vec![k1(ROLE_SIGNER), k1(ROLE_COSIGNER), k3(ROLE_COSIGNER, &C1)];
    for r in [at(RULE_VERSION), plain(RULE_VERSION)] {
        for p in [ZERO32, [7; 32]] {
            let key = TxHeader { principal: p, ..header(1) };
            for op in [code::BALANCE_TRANSFER, code::POLICY_SET] {
                assert_eq!(check_signature_list(&tx(op, key.clone(), co.clone()), &r), Ok(()), "0x{op:04X}");
            }
            let others = [code::DELEGATION_SET, code::DELEGATION_REVOKE, code::CAPABILITY_GRANT, code::IDENTITY_EXIT];
            for op in others {
                assert_eq!(check_signature_list(&tx(op, key.clone(), co.clone()), &r), item(3), "0x{op:04X}");
                let keys = co[..2].to_vec();
                assert_eq!(check_signature_list(&tx(op, key.clone(), keys), &r), Ok(()), "no keyType 3");
            }
        }
    }
    // Behind a contract wallet's entry 0: its own account's IDENTITY_EXIT
    // takes no keyType-3 co-signer; a shared account's POLICY_SET does.
    let both = vec![k3(ROLE_SIGNER, &[]), k3(ROLE_COSIGNER, &C1)];
    let own = TxHeader { principal: ZERO32, ..header(3) };
    assert_eq!(check_signature_list(&tx(code::IDENTITY_EXIT, own, both.clone()), &at(RULE_VERSION)), item(2));
    assert_eq!(check_signature_list(&tx(code::POLICY_SET, header(3), both.clone()), &at(RULE_VERSION)), Ok(()));
    assert!(holds_contract(&both) && !holds_contract(&co[..2]));
}

/// APPROVAL_PROVE is wallet-only: a session key fails 0x010E, header field
/// 5, with principal zero, whose rule refuses its `authRef` first, and
/// 0x020D, header field 3 (`0x01030000`), with a principal; a wallet with
/// either passes the header.
#[test]
fn approval_prove_by_a_session_key() {
    let r = opened(at(RULE_VERSION), APPROVALS_CONTRACT);
    let send = |h: TxHeader| check_header(&tx(APPROVAL_PROVE, h, vec![]), &r);
    let session = TxHeader { key_type: 2, key_id: [5; 32], auth_ref: [9; 32], ..header(1) };
    let secp = TxHeader { auth_ref: [9; 32], ..header(1) };
    for h in [session, secp] {
        assert_eq!(send(TxHeader { principal: ZERO32, ..h.clone() }), Err(Reject::header(codes::HEADER_RULE, 5)));
        assert_eq!(send(h), Err(Reject::header(codes::WALLET_ONLY_OP, 3)));
    }
    assert_eq!(Reject::header(codes::WALLET_ONLY_OP, 3).detail, 0x0103_0000);
    assert_eq!(send(header(1)), Ok(()), "a bound wallet, p");
    assert_eq!(send(TxHeader { principal: ZERO32, ..header(1) }), Ok(()), "the wallet, principal zero");
    // A shared account is never its principal: 1.9's list of a shared
    // account's operations leaves it out, so step 9 refuses it (0x0205,
    // header field 2).
    assert!(!crate::envelope::SHARED_ACCOUNT_OPS.contains(&APPROVAL_PROVE));
}

/// Step 5 in admission's order (`envelope::admit`: the header rows, then
/// the signature list) for a keyType-1 entry 0 and a keyType-3 co-signer:
/// a shared account's PENDING_CLAIM, and NONCE_SKIP at principal zero,
/// fail header row 2, 0x020C (`0x01020000`), before the list's 0x010F,
/// which row 2 leaves unchanged; under a key wallet's own rules, principal
/// zero, the co-signer stands on BALANCE_TRANSFER, PENDING_CLAIM,
/// POLICY_SET, RECOVERY_START and POLICY_CANCEL.
#[test]
fn a_key_type_3_co_signer_and_header_row_2() {
    let r = at(RULE_VERSION);
    let co = vec![k1(ROLE_SIGNER), k3(ROLE_COSIGNER, &C1)];
    let sent = |op: u16, principal: B32| tx(op, TxHeader { principal, ..header(1) }, co.clone());
    let step5 = |t: &SignedTx| check_header(t, &r).and_then(|()| check_signature_list(t, &r));
    let row2 = Err(Reject::header(codes::PRE_IDENTITY_OP, 2));
    assert_eq!(Reject::header(codes::PRE_IDENTITY_OP, 2).detail, 0x0102_0000);
    for (op, p) in [(code::PENDING_CLAIM, [7; 32]), (code::NONCE_SKIP, ZERO32)] {
        assert_eq!(step5(&sent(op, p)), row2, "0x{op:04X}");
        assert_eq!(check_signature_list(&sent(op, p), &r), item(2), "the list alone, 0x{op:04X}");
    }
    for op in COSIGNER_ZERO_OPS {
        assert_eq!(check_signature_list(&sent(op, ZERO32), &r), Ok(()), "principal zero, 0x{op:04X}");
    }
    for op in [code::BALANCE_TRANSFER, code::PENDING_CLAIM] {
        assert_eq!(step5(&sent(op, ZERO32)), Ok(()), "principal zero, 0x{op:04X}");
    }
    for op in MEMBER_OPS {
        assert_eq!(step5(&sent(op, [7; 32])), Ok(()), "a principal, 0x{op:04X}");
    }
}

/// APPROVAL_PROVE's signers are each of keyType 1, the section's own rule;
/// rule version 18 does not open it to 1.29's key types 5 and 6, though
/// 0x0D01 and 0x0D02 take them (1.20): entry 0 of keyType 5 or 6 fails
/// 0x0204, header field 3 (`0x01030000`), in header row 3, with principal
/// zero and with p, as keyType 3 does; a co-signer or a role-8 entry of
/// another key type fails 0x010F at its item. Every other operation keeps
/// keyTypes 5 and 6.
#[test]
fn approval_prove_by_key_type_1_alone() {
    /// An entry of a passkey's key type, its `sig` of that length.
    fn passkey(role: u8, key_type: u8, proof: usize) -> SigEntry {
        SigEntry { role, key_type, sig: vec![0; 64], proof: vec![3; proof] }
    }
    let r = opened(at(RULE_VERSION), APPROVALS_CONTRACT);
    assert!(r.key_types.contains(&KEY_TYPE_P256) && r.key_types.contains(&KEY_TYPE_WEBAUTHN));
    assert!(key_type_1_only(APPROVAL_PROVE) && !key_type_1_only(code::BALANCE_TRANSFER));
    let refused = Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
    for p in [ZERO32, [7; 32]] {
        for kt in [KEY_TYPE_P256, KEY_TYPE_WEBAUTHN] {
            let h = TxHeader { principal: p, ..header(kt) };
            assert_eq!(check_key_type(&h, APPROVAL_PROVE, &r), refused, "keyType {kt}");
            assert_eq!(check_header(&tx(APPROVAL_PROVE, h.clone(), vec![]), &r), refused, "keyType {kt}");
            assert_eq!(check_key_type(&h, code::BALANCE_TRANSFER, &r), Ok(()), "keyType {kt} elsewhere");
        }
        let h = TxHeader { principal: p, ..header(3) };
        assert_eq!(check_header(&tx(APPROVAL_PROVE, h, vec![]), &r), refused, "keyType 3");
        let h = TxHeader { principal: p, ..header(1) };
        assert_eq!(check_header(&tx(APPROVAL_PROVE, h, vec![]), &r), Ok(()), "keyType 1");
    }
    // The list, with p, where co-signers and role 8 are open.
    let key = TxHeader { principal: [7; 32], ..header(1) };
    let with = |s: SigEntry| tx(APPROVAL_PROVE, key.clone(), vec![k1(ROLE_SIGNER), s]);
    assert_eq!(check_signature_list(&with(k1(ROLE_COSIGNER)), &r), Ok(()));
    let w8 = SigEntry { proof: C2.to_vec(), ..k1(ROLE_WALLET_COSIGNER) };
    assert_eq!(check_signature_list(&with(w8), &r), Ok(()), "a role-8 entry of keyType 1");
    for kt in [KEY_TYPE_P256, KEY_TYPE_WEBAUTHN] {
        assert_eq!(check_signature_list(&with(passkey(ROLE_COSIGNER, kt, 0)), &r), item(2), "a co-signer, {kt}");
        assert_eq!(check_signature_list(&with(passkey(ROLE_WALLET_COSIGNER, kt, 53)), &r), item(2), "role 8, {kt}");
        let role8 = vec![k1(ROLE_SIGNER), passkey(ROLE_WALLET_COSIGNER, kt, 53)];
        let other = tx(code::BALANCE_TRANSFER, key.clone(), role8);
        assert_eq!(check_signature_list(&other, &r), Ok(()), "role 8 elsewhere, {kt}");
    }
    assert_eq!(check_signature_list(&with(k3(ROLE_COSIGNER, &C1)), &r), item(2), "keyType 3");
}

/// Role 8 is never open behind a keyType-3 entry 0: a role-8 entry fails
/// 0x010F naming the first of them, behind a co-signer or not, where a key
/// wallet's entry 0 takes the same list.
#[test]
fn no_role_8_behind_a_contract_wallet() {
    let r = at(RULE_VERSION);
    let w8 = SigEntry { proof: C2.to_vec(), ..k1(ROLE_WALLET_COSIGNER) };
    let lists = [
        (vec![w8.clone()], 2),
        (vec![k1(ROLE_COSIGNER), w8.clone(), w8.clone()], 3),
        (vec![k3(ROLE_COSIGNER, &C1), w8.clone()], 3),
    ];
    for (rest, first8) in lists {
        let key = [vec![k1(ROLE_SIGNER)], rest.clone()].concat();
        assert_eq!(check_signature_list(&tx(code::BALANCE_TRANSFER, header(1), key), &r), Ok(()));
        let contract = [vec![k3(ROLE_SIGNER, &[])], rest].concat();
        assert_eq!(check_signature_list(&tx(code::BALANCE_TRANSFER, header(3), contract), &r), item(first8));
    }
}

// ------------------------------------------------------------ signersHash

/// A list's signersHash with role-8 entries: a keyType-1 entry 0, a
/// keyType-3 co-signer and two role-8 entries for a member wallet M. Each
/// role-8 item is 66 bytes, its wallet word after its address word; every
/// other item 34. A role-8 entry that names another wallet, its key
/// signing again for it under the same txId, gives another signersHash,
/// so the contract wallet's approval no longer counts.
#[test]
fn signers_hash_with_role_8_entries() {
    const M: [u8; 20] = [0xd4; 20];
    const K1: [u8; 20] = [0xe5; 20];
    const K2: [u8; 20] = [0xf6; 20];
    fn role8(k: [u8; 20], w: [u8; 20]) -> ListEntry {
        ListEntry { role: ROLE_WALLET_COSIGNER, key_type: 1, address: k, wallet: Some(w), key: None }
    }
    let (e0, co) = (ListEntry::new(ROLE_SIGNER, 1, W), ListEntry::new(ROLE_COSIGNER, 3, C1));
    let list = [e0, co, role8(K1, M), role8(K2, M)];
    let mut b = Vec::new();
    for (role, key_type, a) in [(0u8, 1u8, W), (2, 3, C1)] {
        b.push(role);
        b.push(key_type);
        b.extend_from_slice(&address_word(&a));
    }
    for k in [K1, K2] {
        b.extend_from_slice(&[ROLE_WALLET_COSIGNER, 1]);
        b.extend_from_slice(&address_word(&k));
        b.extend_from_slice(&address_word(&M));
    }
    assert_eq!(b.len(), 34 + 34 + 66 + 66);
    assert_eq!(signers_hash(&list), keccak256(&b));
    let tx_id = [0x5a; 32];
    let change = change_id(kind::TRANSACTION, &approval_id(&tx_id, &signers_hash(&list)));
    assert_eq!(used(&tx_id, &list), vec![(2, C1, change)]);
    // The same key, for another wallet.
    let mut swapped = list;
    swapped[3] = role8(K2, C2);
    assert_ne!(signers_hash(&swapped), signers_hash(&list));
    assert_ne!(used(&tx_id, &swapped)[0].2, change);
    // A list with no keyType-3 entry uses nothing; entry 0 of keyType 3 is
    // item 1.
    assert!(used(&tx_id, &[ListEntry::new(ROLE_SIGNER, 1, W)]).is_empty());
    assert_eq!(used(&tx_id, &[ListEntry::new(ROLE_SIGNER, 3, W)])[0].0, 1);
}

// ------------------------------------------------------------ the row

/// `open` adds APPROVAL_PROVE at opVersion 1, as a wallet-only operation
/// taken at principal zero or p, and keyType 3, once each, and sets the
/// definition's flag, which moves its digest; it does not hold
/// APPROVAL_PROVE to principal zero, and nothing else moves.
#[test]
fn open_adds_the_operation_and_the_key_type_once() {
    let before = Definition::of(&rv18());
    let mut d = before.clone();
    assert!(!d.ops.contains(&(APPROVAL_PROVE, 1)) && !d.eth_approvals);
    open(&mut d);
    open(&mut d);
    assert!(d.eth_approvals);
    assert_ne!(d.digest(), Definition { eth_approvals: false, ..d.clone() }.digest());
    let back = Definition {
        ops: before.ops.clone(),
        key_types: before.key_types.clone(),
        wallet_only_ops: before.wallet_only_ops.clone(),
        principal_zero_ops: before.principal_zero_ops.clone(),
        eth_approvals: false,
        ..d.clone()
    };
    assert_eq!(back, before, "nothing else moves");
    assert_eq!(d.ops.iter().filter(|o| **o == (APPROVAL_PROVE, 1)).count(), 1);
    assert_eq!(d.key_types.iter().filter(|t| **t == KEY_TYPE_CONTRACT).count(), 1);
    assert_eq!(d.wallet_only_ops.iter().filter(|c| **c == APPROVAL_PROVE).count(), 1);
    assert_eq!(d.principal_zero_ops.iter().filter(|c| **c == APPROVAL_PROVE).count(), 1);
    assert!(!d.principal_zero_only_ops.contains(&APPROVAL_PROVE));
}

/// Step 1 takes APPROVAL_PROVE from rule version 18 with the gate open
/// alone (`runs`, `prove_open`); every other operation as the rule set
/// runs it.
#[test]
fn step_1_takes_approval_prove_with_the_gate_open() {
    let r = opened(at(RULE_VERSION), APPROVALS_CONTRACT);
    assert!(prove_open(&r) && runs(&r, APPROVAL_PROVE, 1));
    assert!(!runs(&r, APPROVAL_PROVE, 2));
    let closed = opened(at(RULE_VERSION), [0; 20]);
    assert!(!prove_open(&closed) && !runs(&closed, APPROVAL_PROVE, 1));
    assert_eq!(runs(&closed, code::BALANCE_TRANSFER, 1), closed.runs(code::BALANCE_TRANSFER, 1));
    assert!(!prove_open(&opened(at(BEFORE), APPROVALS_CONTRACT)), "the rule version before");
    assert!(!prove_open(&at(RULE_VERSION)), "a definition that does not run it");
}

/// The row's keys: all three with the operation or none, the lifetime in
/// its range, and approvalsContract zero or the contract's one address.
/// Its entry sets them after maxTxWork, which it raises to 6,150,000.
#[test]
fn the_rows_keys_and_their_faults() {
    let all = |k: u16| KEYS.contains(&k);
    let none = |_: u16| false;
    for contract in [[0; 20], APPROVALS_CONTRACT] {
        assert_eq!(key_faults(&opened(at(RULE_VERSION), contract), &all), Vec::<&str>::new());
    }
    assert_eq!(key_faults(&opened(at(RULE_VERSION), [1; 20]), &all), vec![CONTRACT_FAULT]);
    let mut near = APPROVALS_CONTRACT;
    near[19] ^= 1;
    assert_eq!(key_faults(&opened(at(RULE_VERSION), near), &all), vec![CONTRACT_FAULT]);
    assert_eq!(key_faults(&opened(at(RULE_VERSION), APPROVALS_CONTRACT), &none), vec![ONE_GATE_FAULT]);
    let two = |k: u16| k != crate::params::APPROVAL_FACTS_UNTIL && KEYS.contains(&k);
    assert_eq!(key_faults(&opened(at(RULE_VERSION), APPROVALS_CONTRACT), &two), vec![ONE_GATE_FAULT]);
    // Keys without the operation, its lifetime 0; neither, nothing to say.
    let keys_alone = Rules { approvals_contract: [0; 20], ..at(RULE_VERSION) };
    assert_eq!(key_faults(&keys_alone, &all), vec![ONE_GATE_FAULT, LIFETIME_FAULT]);
    assert_eq!(key_faults(&at(RULE_VERSION), &none), Vec::<&str>::new());
    let (least, most) = (LIFETIME_LEAST, LIFETIME_MOST);
    for (ms, ok) in [(least - 1, false), (least, true), (most, true), (most + 1, false)] {
        let r = Rules { eth_approval_lifetime_ms: ms, ..opened(at(RULE_VERSION), APPROVALS_CONTRACT) };
        assert_eq!(key_faults(&r, &all).is_empty(), ok, "{ms}");
    }
    // The entry: maxTxWork raised to 6,150,000, then the row's three keys.
    let p = entry_params(&APPROVALS_CONTRACT);
    let keys: Vec<u16> = p.iter().map(|(k, _)| *k).collect();
    assert_eq!(&keys[1..], &KEYS[..]);
    assert_eq!(keys, vec![0x0603, 0x0639, 0x063A, 0x063B]);
    assert_eq!(p[0].1, 6_150_000u64.to_be_bytes().to_vec());
    assert_eq!(p[1].1, 604_800_000u64.to_be_bytes().to_vec());
    assert_eq!(p[2].1, APPROVALS_CONTRACT.to_vec());
    assert_eq!(p[3].1, 1_799_971_200u64.to_be_bytes().to_vec());
    assert_eq!(entry_params(&[0; 20])[2].1, vec![0; 20]);
    assert_eq!(opened(at(RULE_VERSION), APPROVALS_CONTRACT).max_tx_work, MAX_TX_WORK_ENTRY);
}

/// 5.4's figures: opWork with its seven reads, the bound's 600 bytes,
/// sigWork, the end's price, and the least maxWork at 50 RU a byte. The
/// one way to sign adds the wallet's Receivable read to the opWork, 3,700
/// over six reads' 62,900, and its 91-byte mark to the bound, 509 before.
#[test]
fn the_prices() {
    assert_eq!(PROVE_OP_WORK, PROVE_ENVELOPE + 7 * 3_700 + PROVE_COMPUTE);
    assert_eq!((PROVE_OP_WORK, PROVE_ENVELOPE, PROVE_COMPUTE), (66_600, 25_700, 15_000));
    assert_eq!(PROVE_OP_WORK - 3_700, 62_900, "six reads, before the one way to sign");
    assert_eq!(RECORD_BYTES, 54 + 44 + 64);
    assert_eq!(RECEIVABLE_BYTES, 22 + 5 + 64);
    assert_eq!(PROVE_STATE_BYTES, 600);
    assert_eq!(PROVE_STATE_BYTES - RECEIVABLE_BYTES, 509);
    assert_eq!(SIG_WORK, 3_700 + SIG_COMPUTE);
    assert_eq!(PROVEN_END_RU, 3_700 + PROVEN_END_COMPUTE);
    assert_eq!(least_max_work(50), 198_400);
    assert_eq!(least_max_work(50) - 3_700 - 91 * 50, 190_150, "before the one way to sign");
    assert_eq!(PROVEN_END_DATA_BYTES, 32);
}

/// Step 9 bounds APPROVAL_PROVE's new state at the section's 600 bytes
/// (`work::handler_bound_bytes_under`), whatever the body.
#[test]
fn the_handler_bound_is_prove_state_bytes() {
    let r = opened(at(RULE_VERSION), APPROVALS_CONTRACT);
    for o in [prove(), ApprovalProve::default()] {
        let op = crate::ops::Op::ApprovalProve(o);
        assert_eq!(crate::work::handler_bound_bytes_under(&op, &r), PROVE_STATE_BYTES, "{op:?}");
    }
}

/// A wallet's own rules class APPROVAL_PROVE EVERYDAY, as it moves no
/// money but its fee. It is an arm of `wallet_op`: neither `EVERYDAY_OPS`
/// nor `CLASSES` lists the code, so without the arm the class fails
/// closed. Step 9's reading under the section's rule set gives the same.
#[test]
fn a_wallets_rules_class_it_everyday() {
    use crate::wallet_rules::{fixed_class, wallet_op, wallet_op_in, EscrowRead, WalletOp};
    let r = opened(at(RULE_VERSION), APPROVALS_CONTRACT);
    let op = crate::ops::Op::ApprovalProve(prove());
    assert_eq!(fixed_class(APPROVAL_PROVE), None, "no table lists it");
    assert_eq!(wallet_op(&op, NOW, &r.currency_asset), Some(WalletOp::Everyday));
    assert_eq!(wallet_op_in(&op, NOW, &r, EscrowRead::NotRead), Some(WalletOp::Everyday));
}

/// The row's three keys (`KEYS`) are registered from rule version 18, the
/// row that opens the section, and in the switch after it; no rule version
/// before it registers any, and rule set L none.
#[test]
fn the_keys_are_registered_from_row_18() {
    for v in 1..=FIRST_CHAIN_SWITCH_RULE_VERSION {
        let held = KEYS.iter().filter(|k| crate::params::is_registered(v, **k)).count();
        assert_eq!(held, if v >= RULE_VERSION { KEYS.len() } else { 0 }, "rule version {v}");
    }
    assert!(KEYS.iter().all(|k| !crate::params::registered_keys_l(1).contains(k)), "rule set L");
}

/// The executor derives a keyType-3 entry 0's key address as step 8 finds
/// it, keyId's (`wallet_rules::derived_role0`), so execution's signer
/// checks read what admission's read: a shared account's member, W's own
/// rules, co-signing's path. A keyType-3 co-signer is neither role 0 nor
/// a NEW_SIGNER entry, so it derives nothing there.
#[test]
fn a_contract_wallets_entry_0_derives_keyids_address() {
    use crate::wallet_rules::{derived_new_signers, derived_role0};
    let t = tx(code::BALANCE_TRANSFER, header(KEY_TYPE_CONTRACT), vec![k3(ROLE_SIGNER, &[]), k3(ROLE_COSIGNER, &C1)]);
    let a = Admitted { tx: t, op: crate::ops::Op::IdentityKeep, tx_id: [0x7d; 32], size: 0 };
    assert_eq!(derived_role0(&a), Some(W));
    assert_eq!(derived_role0(&a), a.signer_address());
    assert!(derived_new_signers(&a).is_empty());
}

/// The envelope's worst new state: 237 bytes when entry 0 is keyType 3,
/// whose Receivable carries APPROVAL_SIGNER's one byte more, else 236, a
/// keyType-3 co-signer's list included. APPROVAL_PROVE's own figures keep
/// 236, since keyType 1 alone signs it. The decoder takes Receivable's
/// bits 0 and 1.
#[test]
fn the_envelope_state_of_a_contract_wallets_entry_0() {
    use crate::work::{envelope_state_bytes, CONTRACT_ENVELOPE_STATE_BYTES, ENVELOPE_STATE_BYTES as ENVELOPE};
    assert_eq!((ENVELOPE, CONTRACT_ENVELOPE_STATE_BYTES), (236, 237));
    assert_eq!(envelope_state_bytes(&[k3(0, &[])]), 237);
    assert_eq!(envelope_state_bytes(&[k3(0, &[]), k3(ROLE_COSIGNER, &C1)]), 237);
    assert_eq!(envelope_state_bytes(&[k1(0), k3(ROLE_COSIGNER, &C1)]), 236);
    assert_eq!(envelope_state_bytes(&[k1(0)]), 236);
    assert_eq!(envelope_state_bytes(&[]), 236);
    assert_eq!(ENVELOPE_STATE_BYTES, ENVELOPE);
    assert_eq!(RECEIVABLE_APPROVAL_SIGNER, 1 << 1);
    assert_eq!(crate::champions::RECEIVABLE_FLAGS, 0b11);
}

// ------------------------------------------------------------ the handler

/// The handler's pure checks: every 0x2125 detail names its field alone,
/// `field << 16`, item 0 (P40 2.6).
#[test]
fn the_handlers_checks_and_their_detail_words() {
    // A fn, not a closure: it stands beside checks of two result types.
    fn not_counted<T>(field: u32) -> Result<T, Reject> {
        Err(Reject { code: APPROVER_NOT_COUNTED, detail: field << 16 })
    }
    assert_eq!(check_facts_until(1_799_971_199, APPROVAL_FACTS_UNTIL), Ok(()));
    assert_eq!(check_facts_until(APPROVAL_FACTS_UNTIL, APPROVAL_FACTS_UNTIL), not_counted(4));
    let contract = code_facts(&[0x60, 0x80, 0x60, 0x40]);
    assert_eq!(classify_facts(contract), Facts::Contract);
    let h = 12_310_560;
    assert_eq!(check_word(&word(h, contract), h), Ok(Approval { block: h, facts: contract }));
    assert_eq!(check_word(&word(1, contract), h), Ok(Approval { block: 1, facts: contract }));
    let w = |code: u16, field: u32| Err(Reject { code, detail: field << 16 });
    assert_eq!(check_word(&ZERO32, h), w(codes::NOT_FOUND, 3));
    assert_eq!(check_word(&word(h + 1, contract), h), w(codes::INVALID_PROOF, 4));
    let mut high = word(h, contract);
    high[16] = 1;
    assert_eq!(check_word(&high, h), w(codes::INVALID_PROOF, 4));
    assert_eq!(check_word(&word(0, contract), h), w(codes::INVALID_PROOF, 4));
    // A delegation and a shape no reviewed fork writes share one word.
    assert_eq!(check_word(&word(h, DELEGATION_FACTS), h), not_counted(1));
    assert_eq!(check_word(&word(h, (5 << 24) | 0x00ef_0000), h), not_counted(1));
    assert_eq!(check_word(&word(h, 0), h), not_counted(1));
    // codeAt below B; code at codeAt. The two failures share one word.
    assert_eq!(check_code_at(h - 1, h), Ok(()));
    assert_eq!(check_code_at(h, h), not_counted(5));
    assert_eq!(check_code(1, &[7; 32]), Ok(()));
    assert_eq!(check_code(0, &[7; 32]), not_counted(5));
    assert_eq!(check_code(1, &EMPTY_CODE_HASH), not_counted(5));
    assert_eq!(EMPTY_CODE_HASH, keccak256(&[]));
    // A record live above the block's time; frozen, nothing counts.
    assert!(live(Some(11), 10) && !live(Some(10), 10) && !live(None, 10));
    assert!(eth_approved(0, Some(11), 10) && !eth_approved(1, Some(11), 10) && !eth_approved(0, Some(10), 10));
    assert_eq!(record_end(10, ETH_APPROVAL_LIFETIME_MS), Some(604_800_010));
    assert_eq!(record_end(u64::MAX, 1), None);
    assert_eq!(prove_slot(&W, &[3; 32], &[4; 32]), slot(&W, &[3; 32], &[4; 32], ROOT_WITH_CODE));
}

/// Step 8's third pass over keyType-3 co-signers, once their approvals are
/// on record: the addresses their proofs carry, strictly ascending and
/// none of them entry 0's, else 0x010F naming the entry.
#[test]
fn co_signers_in_order_once_approved() {
    use crate::envelope::{verify_signature_under, Admitted, WalletPolicy};
    let r = at(RULE_VERSION);
    let pass3 = |list: Vec<SigEntry>| {
        let a = Admitted {
            tx: tx(code::BALANCE_TRANSFER, header(3), list),
            op: crate::ops::Op::IdentityKeep,
            tx_id: [0x7d; 32],
            size: 0,
        };
        verify_signature_under(&a, None, WalletPolicy::Absent, &r, &crate::sig::Native)
    };
    let e0 = k3(ROLE_SIGNER, &[]);
    let ok = pass3(vec![e0.clone(), k3(ROLE_COSIGNER, &C1), k3(ROLE_COSIGNER, &C2)]).unwrap();
    assert_eq!((ok.signer(), ok.cosigners()), (Some(W), &[C1, C2][..]));
    assert_eq!(pass3(vec![e0.clone(), k3(ROLE_COSIGNER, &C2), k3(ROLE_COSIGNER, &C1)]).map(|_| ()), item(3));
    assert_eq!(pass3(vec![e0.clone(), k3(ROLE_COSIGNER, &C1), k3(ROLE_COSIGNER, &C1)]).map(|_| ()), item(3));
    assert_eq!(pass3(vec![e0, k3(ROLE_COSIGNER, &W)]).map(|_| ()), item(2));
}

/// 1.29's one-key rule covers keyTypes 5 and 6 alone, beside contract
/// wallets' entries as without them (a case from the first Approvals
/// proposal, at rule version 14): a keyType-5 entry 0 with two keyType-3
/// co-signers passes step 8's third pass; a keyType-6 co-signer carrying
/// entry 0's P-256 key is 0x010F at its item; one contract wallet twice is
/// the order rule's 0x010F.
#[test]
fn the_one_key_rule_beside_contract_wallets() {
    use crate::envelope::{verify_signature_under, Admitted, WalletPolicy};
    use crate::testing::{P256Wallet, Passkey};
    let r = at(RULE_VERSION);
    let seed: &[u8] = b"approvals v2 one P-256 key";
    let (w5, pk6) = (P256Wallet::from_seed(seed), Passkey::new(seed, "6529.io"));
    let h = TxHeader { key_id: w5.key_id(), ..header(crate::passkeys::KEY_TYPE_P256) };
    // Step 8 verifies each entry over the Admitted's txId; the empty body
    // here has none of its own.
    let id = [0x6b; 32];
    let pass3 = |later: Vec<SigEntry>| {
        let list = [vec![w5.entry(&id)], later].concat();
        let t = tx(code::BALANCE_TRANSFER, h.clone(), list);
        let a = Admitted { tx: t, op: crate::ops::Op::IdentityKeep, tx_id: id, size: 0 };
        verify_signature_under(&a, None, WalletPolicy::Absent, &r, &crate::sig::Native)
    };
    let two = pass3(vec![k3(ROLE_COSIGNER, &C1), k3(ROLE_COSIGNER, &C2)]).unwrap();
    assert_eq!(two.cosigners(), &[C1, C2][..]);
    // The same key again as a keyType-6 co-signer, the co-signers ascending.
    let mut again = vec![(C1, k3(ROLE_COSIGNER, &C1)), (pk6.address(), pk6.cosigner_entry(&id))];
    again.sort_by_key(|(a, _)| *a);
    let at6 = again.iter().position(|(_, e)| e.key_type == crate::passkeys::KEY_TYPE_WEBAUTHN).unwrap() as u32 + 2;
    assert_eq!(pass3(again.into_iter().map(|(_, e)| e).collect()).map(|_| ()), item(at6));
    assert_eq!(pass3(vec![k3(ROLE_COSIGNER, &C1), k3(ROLE_COSIGNER, &C1)]).map(|_| ()), item(3));
}
