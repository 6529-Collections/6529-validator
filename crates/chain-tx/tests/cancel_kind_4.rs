//! POLICY_CANCEL of kind 4, an identity's pending control change (P61
//! 1.40, "The definition", and 5.5's step 6 table;
//! 1.9's POLICY_CANCEL points to it): step 6 takes it only under a rule
//! set that runs the control rule, with a change's id and a principal. At
//! principal zero, a wallet's own address account, it names no identity
//! and no change. Each refusal is 0x010D naming field 1, free, at every
//! rule version of the first chain.

use chain_tx::codes;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{Op, PolicyCancel, CANCEL_CONTROL};
use chain_tx::rules::Rules;

const NET: B32 = [0x4c; 32];
/// Step 6's refusal naming field 1: 0x010D, field 1 in the detail's high
/// half.
const FIELD_1: (u16, u32) = (0x010D, 65_536);

/// The first chain's rule version `v`: its row's definition and its
/// registry over rule version 1's values.
fn rules_at(v: u32) -> Rules {
    let mut r = Rules { version: v, ..Rules::v1(NET) };
    r.define(chain_tx::versions::definition(v).expect("a row of the table"));
    r
}

fn word(hex: &str) -> B32 {
    let hex = hex.strip_prefix("0x").expect("0x");
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex");
    }
    out
}

/// What step 6 makes of a POLICY_CANCEL of `kind` naming `id`, at
/// `principal`, under `r`: (code, detail), as the vectors write it.
fn step6(r: &Rules, principal: B32, kind: u8, id: B32) -> (u16, u32) {
    let op = Op::PolicyCancel(PolicyCancel { kind, proposal_id: id });
    match op.check(&TxHeader { principal, ..TxHeader::default() }, r) {
        Ok(()) => (0, 0),
        Err(reject) => (reject.code, reject.detail),
    }
}

/// One case of `vectors-control-cancel.json`: its name, controlRule,
/// principal, kind, proposalId, code and detail.
struct Case {
    name: &'static str,
    control: bool,
    principal: &'static str,
    kind: u8,
    id: &'static str,
    code: u16,
    detail: u32,
}

const fn case(name: &'static str, control: bool, principal: &'static str, kind: u8, id: &'static str) -> Case {
    Case { name, control, principal, kind, id, code: 0, detail: 0 }
}

const fn refused(c: Case) -> Case {
    Case { code: 269, detail: 65_536, ..c }
}

const P: &str = "0x4c35668ed378a102a18ddf469f27b76b468951a1d296b33aa331ea5d381825fd";
const CHANGE: &str = "0xaee853a371428f2c26ef7017bcdbf4b81998bacaeaaa3ebbde8c01bdf7e94cf3";
const Z: &str = "0x0000000000000000000000000000000000000000000000000000000000000000";

/// Six cancellation cases. Code 269 is 0x010D. A detail of 65,536 points to field 1.
const CASES: [Case; 6] = [
    case("kind 4 under the control rule, for an identity: passes", true, P, 4, CHANGE),
    refused(case("kind 4 under the control rule at principal zero: field 1", true, Z, 4, CHANGE)),
    refused(case("kind 4 under the control rule with a zero id: field 1", true, P, 4, Z)),
    refused(case("kind 4 without the control rule: field 1", false, P, 4, CHANGE)),
    case("kind 1 at principal zero, the wallet's own cancel: passes", true, Z, 1, Z),
    case("kind 3 at principal zero with a proposal id: passes step 6", true, Z, 3, CHANGE),
];

#[test]
fn the_control_cancel_vectors_pass_at_rule_versions_10_11_and_12() {
    // A case with controlRule true runs under rule versions 11 and 12, the
    // first chain's rule sets that run the control rule; one with it false
    // under rule version 10, the last that doesn't.
    assert_eq!(FIELD_1, (codes::FIELD_RULE, 1 << 16));
    let mut ran = 0;
    for c in &CASES {
        let versions: &[u32] = if c.control { &[11, 12] } else { &[10] };
        for &v in versions {
            let r = rules_at(v);
            assert_eq!(r.control_rule(), c.control, "rule version {v}");
            let got = step6(&r, word(c.principal), c.kind, word(c.id));
            assert_eq!(got, (c.code, c.detail), "{}, rule version {v}", c.name);
            ran += 1;
        }
    }
    assert_eq!(ran, 11, "five cases at two rule versions, one at one");
}

#[test]
fn a_kind_4_cancel_names_an_identity_never_principal_zero() {
    let p = [0x9a; 32];
    let id = [0x7c; 32];
    for v in [10u32, 11, 12] {
        let r = rules_at(v);
        assert_eq!(r.control_rule(), v >= 11, "rule version {v}: the control rule from 11");
        assert_eq!(step6(&r, ZERO32, CANCEL_CONTROL, id), FIELD_1, "rule version {v}, principal zero");
        let for_p = step6(&r, p, CANCEL_CONTROL, id);
        if r.control_rule() {
            assert_eq!(for_p, (0, 0), "rule version {v}, an identity's");
        } else {
            assert_eq!(for_p, FIELD_1, "rule version {v}: no control rule, no kind 4");
        }
    }
}
