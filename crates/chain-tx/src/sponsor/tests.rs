use super::*;
use crate::hash::address_word;
use crate::versions;

const SIGNER: [u8; 20] = [0xa1; 20];
const DAY: u64 = 86_400_000;
const NOW: u64 = 1_800_000_000_000;

fn header() -> TxHeader {
    TxHeader { key_type: 1, key_id: address_word(&SIGNER), not_before: NOW, ..TxHeader::default() }
}

fn rules() -> Rules {
    opened(Rules::with_later_ops([0; 32]), false)
}

fn set() -> FeeSponsorSet {
    FeeSponsorSet {
        beneficiaries: vec![
            Member { kind: member::PRINCIPAL, value: [0x50; 32] },
            Member { kind: member::ADDRESS, value: address_word(&[0x01; 20]) },
        ],
        ops: vec![code::RATING_SET, code::BALANCE_TRANSFER],
        per_action_cap: 10,
        per_beneficiary_cap: 0,
        total_cap: 100,
        per_beneficiary_day_cap: 0,
        per_beneficiary_day_fail_cap: 0,
        flags: 0,
        expires_at: NOW + 30 * DAY,
    }
}

/// The row that refuses a mode-2 sponsor with rules (P61 1.34, the network
/// draft A): rule version 12's, and every row after it.
const FIRST_NO_RULES_ROW: u32 = 12;

/// The first row that may open the fee sponsors: rule version 11, escrow's
/// and the fee sponsors' row. A row the table composes before it never
/// does; the test starts from rule version 7's row, shipped, which never
/// opens them, so a composed row 11 doesn't move it.
const FIRST_OPENING_ROW: u32 = 11;

#[test]
fn open_adds_two_wallet_only_operations_mode_1_and_holder_kind_5() {
    for v in 1..=versions::FIRST_CHAIN.len() as u32 {
        let d = versions::definition(v).expect("a row");
        let opens = OPS.iter().any(|c| d.runs(*c, 1)) || d.fee_modes.contains(&1);
        assert!(v >= FIRST_OPENING_ROW || !opens, "rule version {v} opens the fee sponsors");
    }
    let base = versions::definition(7).expect("rule version 7's row").clone();
    let mut d = base.clone();
    open(&mut d);
    for c in OPS {
        assert!(d.runs(c, 1) && !base.runs(c, 1), "0x{c:04X}");
        assert!(d.wallet_only_ops.contains(&c) && d.principal_zero_ops.contains(&c), "0x{c:04X}");
        assert!(!d.principal_zero_only_ops.contains(&c), "0x{c:04X}: an identity signs it too");
        assert!(!d.grant_ops.contains(&c), "0x{c:04X}: no session key");
    }
    assert!(d.held_money);
    assert_eq!((d.fee_modes.as_slice(), d.pre_identity_fee_modes.as_slice()), (&[1, 3][..], &[1, 3][..]));
    let mut again = d.clone();
    open(&mut again);
    assert_eq!(again, d, "a second open changes nothing");
    let mut m2 = d.clone();
    open_mode2(&mut m2);
    assert_eq!((m2.fee_modes.as_slice(), m2.pre_identity_fee_modes.as_slice()), (&[1, 2, 3][..], &[1, 2, 3][..]));
    let back = Definition {
        fee_modes: d.fee_modes.clone(),
        pre_identity_fee_modes: d.pre_identity_fee_modes.clone(),
        ..m2.clone()
    };
    assert_eq!(back, d, "mode 2 is the fee modes alone");
    let mut m2b = m2.clone();
    open_mode2(&mut m2b);
    assert_eq!(m2b, m2);
    assert_ne!(d.digest(), base.digest());
    assert_ne!(m2.digest(), d.digest());
}

#[test]
fn entry_params_are_the_sections_constants() {
    let p = entry_params();
    assert_eq!(p.iter().map(|(k, _)| *k).collect::<Vec<_>>(), KEYS_SPONSOR);
    assert_eq!(p[0].1, 31_536_000_000u64.to_be_bytes().to_vec(), "maxSponsorMs, uint64: 365 days");
    assert_eq!(p[1].1, vec![3], "sponsorFailStrikes, uint8");
    let r = rules();
    assert_eq!((r.max_sponsor_ms, r.sponsor_fail_strikes), (365 * DAY, 3));
}

#[test]
fn key_faults_hold_only_where_the_keys_are_registered() {
    let mut r = rules();
    r.max_sponsor_ms = 365 * DAY + 1;
    r.sponsor_fail_strikes = 0;
    assert!(key_faults(&r, &|_| false).is_empty(), "no row registers the keys yet");
    let only = |k: u16| move |x: u16| x == k;
    assert_eq!(key_faults(&r, &only(0x0651)), ["maxSponsorMs at most 31,536,000,000, 365 days (fee sponsors)"]);
    assert_eq!(key_faults(&r, &only(0x0652)), ["sponsorFailStrikes at least 1 (fee sponsors)"]);
    assert!(key_faults(&rules(), &|_| true).is_empty(), "the entry's values pass");
    // Rules::faults runs them only where a rule set registers the keys,
    // and rule set L registers neither.
    assert_eq!(r.faults_test_only(), rules().faults_test_only());
}

#[test]
fn step_6_of_a_set_in_field_order() {
    let (h, r) = (header(), rules());
    assert_eq!(check_set(&set(), &h, &r), Ok(()));
    let bad = |f: &dyn Fn(&mut FeeSponsorSet)| {
        let mut o = set();
        f(&mut o);
        check_set(&o, &h, &r).unwrap_err()
    };
    let field = |code, field, item| Reject::field(code, field, item);
    assert_eq!(bad(&|o| o.beneficiaries.clear()), field(codes::FIELD_BOUND, 1, 0));
    assert_eq!(bad(&|o| o.beneficiaries[1].kind = 3), field(codes::BAD_ENUM, 1, 2));
    assert_eq!(bad(&|o| o.beneficiaries[0].value = ZERO32), field(codes::FIELD_RULE, 1, 1));
    assert_eq!(bad(&|o| o.beneficiaries[1].value = [0x01; 32]), field(codes::FIELD_RULE, 1, 2), "not a word");
    assert_eq!(bad(&|o| o.beneficiaries[1].value = h.key_id), field(codes::FIELD_RULE, 1, 2), "the sponsor");
    assert_eq!(bad(&|o| o.ops.clear()), field(codes::FIELD_BOUND, 2, 0));
    assert_eq!(bad(&|o| o.ops.push(code::PENDING_CLAIM)), field(codes::FIELD_RULE, 2, 3));
    assert_eq!(bad(&|o| o.ops[0] = code::FEE_SPONSOR_SET), field(codes::FIELD_RULE, 2, 1));
    assert_eq!(bad(&|o| o.ops[1] = 0x0B06), field(codes::FIELD_RULE, 2, 2), "not accepted");
    assert_eq!(bad(&|o| o.per_action_cap = 0), field(codes::FIELD_BOUND, 3, 0));
    assert_eq!(bad(&|o| o.per_beneficiary_cap = r.max_amount + 1), field(codes::FIELD_BOUND, 4, 0));
    assert_eq!(bad(&|o| o.total_cap = 0), field(codes::FIELD_BOUND, 5, 0));
    assert_eq!(bad(&|o| o.per_beneficiary_day_cap = r.max_amount + 1), field(codes::FIELD_BOUND, 6, 0));
    assert_eq!(bad(&|o| o.per_beneficiary_day_fail_cap = r.max_amount + 1), field(codes::FIELD_BOUND, 7, 0));
    assert_eq!(bad(&|o| o.per_beneficiary_day_fail_cap = 1), field(codes::FIELD_RULE, 7, 0), "no COVERS_FAILURES");
    assert_eq!(bad(&|o| o.flags = flags::COVERS_FAILURES), field(codes::FIELD_RULE, 7, 0), "no fail cap");
    assert_eq!(bad(&|o| o.flags = flags::ALLOWS_TIPS), field(codes::FIELD_RULE, 8, 0), "tips alone");
    assert_eq!(bad(&|o| o.expires_at = NOW), field(codes::FIELD_RULE, 9, 0));
    assert_eq!(bad(&|o| o.expires_at = NOW + 365 * DAY + 1), field(codes::FIELD_RULE, 9, 0));
    let mut ok = set();
    ok.flags = 5;
    ok.per_beneficiary_day_fail_cap = 1;
    ok.expires_at = NOW + 365 * DAY;
    // ALLOWS_TIPS needs a day cap: 0x010D naming field 8.
    assert_eq!(check_set(&ok, &h, &r), Err(field(codes::FIELD_RULE, 8, 0)), "tips with no day cap");
    ok.per_beneficiary_day_cap = 1;
    assert_eq!(check_set(&ok, &h, &r), Ok(()));
    assert_eq!(check_revoke(&FeeSponsorRevoke { allowance_id: ZERO32 }), Err(field(codes::FIELD_RULE, 1, 0)));
    assert_eq!(check_revoke(&FeeSponsorRevoke { allowance_id: [1; 32] }), Ok(()));
}

#[test]
fn step_5_modes_and_the_sponsor_reference() {
    for op in NO_SPONSOR {
        assert!(mode_refused(op, 1) && mode_refused(op, 2) && !mode_refused(op, 3), "0x{op:04X}");
    }
    assert!(!mode_refused(code::IDENTITY_JOIN, 1) && mode_refused(code::IDENTITY_JOIN, 2));
    assert!(!mode_refused(code::BALANCE_TRANSFER, 1) && !mode_refused(code::BALANCE_TRANSFER, 2));
    let h = |mode: u8, r: B32| TxHeader { fee_mode: mode, sponsor_ref: r, ..header() };
    let sponsor = address_word(&[0x5b; 20]);
    assert_eq!(check_ref(&h(2, sponsor)), Ok(()));
    assert_eq!(mode2_sponsor(&h(2, sponsor)), Some([0x5b; 20]));
    assert_eq!(mode2_sponsor(&h(1, sponsor)), None);
    let field12 = Err(Reject::header(codes::HEADER_RULE, 12));
    assert_eq!(check_ref(&h(2, address_word(&SIGNER))), field12, "the sponsor is entry 0");
    assert_eq!(check_ref(&h(2, [0x5b; 32])), field12, "not an address word");
    assert_eq!(check_ref(&h(1, [0x5b; 32])), Ok(()), "mode 1: an allowanceId");
}

#[test]
fn the_approval_is_one_transactions_and_one_fees() {
    let (n, t) = ([0x25; 32], [0x11; 32]);
    let d = approval_digest(&n, &t, 100);
    assert_ne!(d, approval_digest(&n, &[0x12; 32], 100), "another transaction");
    assert_ne!(d, approval_digest(&n, &t, 101), "another maxFee");
    assert_ne!(d, approval_digest(&[0x26; 32], &t, 100), "another network");
    let v = Value::Struct(vec![Value::b32(&t), Value::Uint(100)]);
    let msg = registry().hash_struct("SponsorApproval", &v).unwrap();
    assert_eq!(d, keccak256_parts(&[b"\x19\x01", &domain_separator(&n), &msg]));
}

#[test]
fn the_bodies_round_trip() {
    let o = set();
    assert_eq!(FeeSponsorSet::from_fields(&o.to_fields()), Some(o));
    let r = FeeSponsorRevoke { allowance_id: [9; 32] };
    assert_eq!(FeeSponsorRevoke::from_fields(&r.to_fields()), Some(r));
}

#[test]
fn mode_2s_list_is_checked_in_order() {
    // Entry 0, then the sponsor's entry 1, then any further entry: the
    // first fault names its entry.
    use crate::envelope::{check_signature_list, SignedTx};
    use crate::header::{SigEntry, ROLE_COSIGNER, ROLE_SIGNER};
    let entry = |role| SigEntry { role, key_type: 1, sig: vec![0; 65], proof: vec![] };
    let h = TxHeader { fee_mode: 2, sponsor_ref: address_word(&[0x5b; 20]), ..header() };
    let tx = |signatures| SignedTx {
        network_id: [0; 32],
        header: h.clone(),
        op_type: code::BALANCE_TRANSFER,
        op_version: 1,
        body: Value::Struct(vec![]),
        signatures,
    };
    let r = rules();
    let item = |i| Err(Reject::signatures(codes::SIGNATURE_LIST, i));
    let (signer, sponsor, other) = (entry(ROLE_SIGNER), entry(crate::header::ROLE_SPONSOR), entry(ROLE_COSIGNER));
    assert_eq!(check_signature_list(&tx(vec![signer.clone(), sponsor.clone()]), &r), Ok(()));
    assert_eq!(check_signature_list(&tx(vec![signer.clone()]), &r), item(2), "no sponsor entry");
    assert_eq!(
        check_signature_list(&tx(vec![signer.clone(), other.clone(), other.clone()]), &r),
        item(2),
        "a wrong entry 1 before a third entry"
    );
    // The sponsor's entry is keyType 1 alone: a P-256 or WebAuthn one, well
    // formed for its key type, is a wrong entry 1.
    for key_type in [crate::passkeys::KEY_TYPE_P256, crate::passkeys::KEY_TYPE_WEBAUTHN] {
        let passkey = SigEntry { key_type, sig: vec![0; 64], ..sponsor.clone() };
        assert_eq!(check_signature_list(&tx(vec![signer.clone(), passkey]), &r), item(2), "keyType {key_type}");
    }
    assert_eq!(check_signature_list(&tx(vec![signer, sponsor.clone(), other]), &r), item(3), "a third entry");
    assert_eq!(check_signature_list(&tx(vec![sponsor]), &r), item(1), "a wrong entry 0 before a missing entry 1");
}

/// Rule version 12's refusal of a mode-2 sponsor with rules
/// (`open_mode2_no_rules`): no row before rule version 12 sets the flag,
/// nor rule set L, and every row from it does; opening it sets that one
/// field, twice is once, and the digest moves with it.
#[test]
fn a_mode_2_sponsor_with_rules_is_refused_from_rule_version_12_alone() {
    for v in 1..=versions::FIRST_CHAIN.len() as u32 {
        let d = versions::definition(v).expect("a row");
        assert_eq!(d.mode2_no_rules, v >= FIRST_NO_RULES_ROW, "rule version {v}");
    }
    assert!(!Definition::later().mode2_no_rules, "rule set L");
    let base = versions::definition(11).expect("rule version 11's row").clone();
    let mut d = base.clone();
    open_mode2_no_rules(&mut d);
    assert!(d.mode2_no_rules);
    assert_eq!(Definition { mode2_no_rules: false, ..d.clone() }, base, "nothing else moves");
    let mut again = d.clone();
    open_mode2_no_rules(&mut again);
    assert_eq!(again, d, "a second open changes nothing");
    assert_ne!(d.digest(), base.digest());
    let r = opened(Rules::with_later_ops([1; 32]), true);
    assert!(!r.mode2_no_rules() && r.clone().with_mode2_no_rules().mode2_no_rules());
    let both = Definition::of(&r.clone().with_mode2_no_rules());
    assert_eq!(both, Definition { mode2_no_rules: true, ..Definition::of(&r) }, "its definition, the flag set");
}
