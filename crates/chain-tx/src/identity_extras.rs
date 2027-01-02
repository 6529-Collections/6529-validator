//! Identity operations added in Rule 10. HANDLE_RELEASE (0x0130), IDENTITY_EXIT
//! (0x0112), DELEGATION_MANAGER_SET (0x0122), DELEGATION_MANAGER_REVOKE
//! (0x0123) and DELEGATION_RENOUNCE (0x0124), proposed for rule version 10.
//! What the family puts in a rule version's definition (`open`), its part
//! of that row's entry (`entry_params`: none), the bodies and their step-6
//! rules. Integration calls `open` from the `define` of the row that opens
//! the family and composes that row with the other families' (the network's
//! spec flip assigns the row its number); this module names no rule
//! version, and nothing here or in chain-exec reads one: the handlers act
//! where the definition holds the five.
//!
//! - **Operations**, each at opVersion 1.
//! - **Signers**: all five wallet-only (a session key fails 0x020D at step
//!   5), one signature, keyType 1, 5 or 6 (the passkeys rule version 9
//!   opens; no keyType 3). A signing wallet with its own rules signs by its
//!   class (`wallet_rules::wallet_op`): HANDLE_RELEASE, IDENTITY_EXIT and
//!   DELEGATION_MANAGER_SET POLICY, the manager revoke and the renounce
//!   DELEGATION_REVOKE's.
//! - **Header row 2**: IDENTITY_EXIT takes principal zero alone (0x020C
//!   for any other), its fee from the leaving wallet's address account;
//!   the three delegation operations take principal zero or the principal
//!   of the identity the wallet is bound to, which decides who pays;
//!   HANDLE_RELEASE takes the identity's principal.
//! - **Fees**: the general path (`chain-exec`'s `fees`): nothing here is
//!   particular to an operation.
//! - **Entry**: none. HANDLE_RELEASE reads `handleCooldownMs` and
//!   IDENTITY_EXIT `rejoinWaitMs`, both row 6's.
//!
//! The handlers are chain-exec's (`handlers::identity_extras`).

use crate::codes::{self, Reject};
use crate::hash::{word_address, B32, ZERO32};
use crate::header::TxHeader;
use crate::ops::{code, use_case, DelegationRevoke, DelegationSet, SCOPE_ADDRESS, SCOPE_IDENTITY};
use crate::params::Param;
use crate::schema::Value;
use crate::text;
use crate::versions::Definition;

/// The five operations, in the order `open` adds them.
pub const OPS: [u16; 5] = [
    code::HANDLE_RELEASE,
    code::IDENTITY_EXIT,
    code::DELEGATION_MANAGER_SET,
    code::DELEGATION_MANAGER_REVOKE,
    code::DELEGATION_RENOUNCE,
];

/// The operations a wallet signs with principal zero (header row 2).
pub const PRINCIPAL_ZERO_OPS: [u16; 4] =
    [code::IDENTITY_EXIT, code::DELEGATION_MANAGER_SET, code::DELEGATION_MANAGER_REVOKE, code::DELEGATION_RENOUNCE];

/// The operation a wallet signs with principal zero alone: IDENTITY_EXIT,
/// whose `from` names the identity it leaves.
pub const PRINCIPAL_ZERO_ONLY_OPS: [u16; 1] = [code::IDENTITY_EXIT];

/// Puts the five operations into `d`, over the definition before it: all
/// wallet-only, none in a grant's list, principal zero as header row 2
/// gives it. Adding them twice changes nothing.
pub fn open(d: &mut Definition) {
    fn add(list: &mut Vec<u16>, c: u16) {
        if !list.contains(&c) {
            list.push(c);
        }
    }
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        add(&mut d.wallet_only_ops, c);
    }
    for c in PRINCIPAL_ZERO_OPS {
        add(&mut d.principal_zero_ops, c);
    }
    for c in PRINCIPAL_ZERO_ONLY_OPS {
        add(&mut d.principal_zero_only_ops, c);
    }
    // The safety rules of the operations before it (`Rules::identity_extras`).
    d.identity_extras = true;
}

/// A delegation's longest term from the identity extras on: 366 days, in
/// seconds (31,622,400).
pub const MAX_TERM_S: u64 = 366 * 86_400;

/// `HandleTakeBack[p]` with a 15-byte handle (E15), as 5.4 sizes a
/// record: a 34-byte key, a 23-byte value (its family, version and the
/// handle's 4-byte length and bytes) and 64. HANDLE_RELEASE's bound and,
/// under the identity extras, HANDLE_CLAIM's count it.
pub const TAKE_BACK_STATE_BYTES: u64 = 121;

/// The manager test's existence test for an AccountPolicy (a protected
/// holder): nothing is decoded, and it is priced by 5.4's size step at the
/// record's largest, 4,022 value bytes, one price in every table. The test
/// makes two at most, the holder's own record and, with scope 2, that of
/// the identity the holder wallet is bound to; DELEGATION_MANAGER_SET's
/// and _REVOKE's opWork include both.
pub const MANAGER_PROTECTION_TEST: u64 = 5_600;

/// Whether `expiry`, Unix seconds, is a term the identity extras allow at
/// block time `now_ms`: not 0, after the block's time in seconds, and at
/// most `MAX_TERM_S` after it.
pub fn term_ok(expiry: u64, now_ms: u64) -> bool {
    let now = now_ms / 1_000;
    expiry != 0 && expiry > now && expiry - now <= MAX_TERM_S
}

/// The family's part of its row's entry: none. It registers no key:
/// HANDLE_RELEASE reads `handleCooldownMs` and IDENTITY_EXIT `rejoinWaitMs`,
/// both rule version 6's, at the values in force.
pub fn entry_params() -> Vec<Param> {
    Vec::new()
}

/// The definition the tests drive the five through: `open` over the first
/// chain's row 16, the last before rule version 17's, which opens delayed
/// large payments, the champions and co-signing, so that row and any later
/// one leave these tests as they were. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn test_definition() -> Definition {
    let mut d = crate::versions::definition(16).expect("the table's row 16").clone();
    open(&mut d);
    d
}

/// The rule set the reference runs the five on, which its vectors pin:
/// P65's own rule set, pTDH over row 7 (`Rules::ptdh_over_row_7`), with
/// `open` over its definition, so none of the table's rows 8 and 9 (no
/// handle limits, no identity policies, no passkeys). Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn reference_rules(network_id: crate::hash::B32) -> crate::rules::Rules {
    let mut r = crate::rules::Rules::ptdh_over_row_7(network_id);
    let mut d = Definition::of(&r);
    open(&mut d);
    r.define(&d);
    r
}

/// HANDLE_RELEASE: `HandleReleaseBody(string expectedCurrent)`, the
/// identity's current handle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleRelease {
    pub expected_current: String,
}

/// IDENTITY_EXIT: `IdentityExitBody(bytes32 from)`, the identity the
/// signing wallet leaves. The signature binds the exit to it, so an exit
/// signed for one identity never takes the wallet out of another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdentityExit {
    pub from: B32,
}

/// DELEGATION_MANAGER_SET: `DelegationManagerSetBody(uint8 scope, bytes32
/// holder, address collection, address delegate, uint16 useCase, uint8
/// allTokens, bytes32 tokenId, uint64 expiry)`: the holder whose manager
/// signs, then DELEGATION_SET's six fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelegationManagerSet {
    pub scope: u8,
    /// A principal for scope 1, a wallet's address word for scope 2.
    pub holder: B32,
    pub collection: [u8; 20],
    pub delegate: [u8; 20],
    pub use_case: u16,
    pub all_tokens: u8,
    pub token_id: B32,
    pub expiry: u64,
}

impl DelegationManagerSet {
    /// DELEGATION_SET's six fields of the body.
    pub fn record(&self) -> DelegationSet {
        DelegationSet {
            collection: self.collection,
            delegate: self.delegate,
            use_case: self.use_case,
            all_tokens: self.all_tokens,
            token_id: self.token_id,
            expiry: self.expiry,
        }
    }

    pub(crate) fn from_fields(f: &[Value]) -> Option<DelegationManagerSet> {
        let u = |v: &Value| v.as_uint();
        Some(DelegationManagerSet {
            scope: u(f.first()?)?.try_into().ok()?,
            holder: f.get(1)?.as_b32()?,
            collection: f.get(2)?.as_bytes()?.try_into().ok()?,
            delegate: f.get(3)?.as_bytes()?.try_into().ok()?,
            use_case: u(f.get(4)?)?.try_into().ok()?,
            all_tokens: u(f.get(5)?)?.try_into().ok()?,
            token_id: f.get(6)?.as_b32()?,
            expiry: u(f.get(7)?)?.try_into().ok()?,
        })
    }

    pub(crate) fn to_fields(self) -> Vec<Value> {
        vec![
            Value::Uint(self.scope.into()),
            Value::b32(&self.holder),
            Value::Bytes(self.collection.to_vec()),
            Value::Bytes(self.delegate.to_vec()),
            Value::Uint(self.use_case.into()),
            Value::Uint(self.all_tokens.into()),
            Value::b32(&self.token_id),
            Value::Uint(self.expiry.into()),
        ]
    }
}

/// HANDLE_RELEASE's original step 6 for ordinary handles.
pub fn check_handle_release(o: &HandleRelease) -> Result<(), Reject> {
    check_current(text::is_handle(&o.expected_current))
}

/// Check the complete signed spelling against the executing rules.
pub fn check_handle_release_at(o: &HandleRelease, rules: &crate::rules::Rules) -> Result<(), Reject> {
    check_current(text::is_handle_at(&o.expected_current, rules))
}

/// An identity with no handle has nothing to release (0x010B, field 1).
fn check_current(valid: bool) -> Result<(), Reject> {
    if !valid {
        return Err(Reject::field(codes::BAD_TEXT, 1, 0));
    }
    Ok(())
}

/// IDENTITY_EXIT's step 6: `from` non-zero (0x010D, field 1).
pub fn check_identity_exit(o: &IdentityExit) -> Result<(), Reject> {
    if o.from == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    Ok(())
}

/// The holder's two fields, the first two of each delegation body here:
/// `scope` 1 or 2 (0x010A, field 1), with no test of the principal;
/// `holder` non-zero, and an address word with scope 2 (0x010D, field 2).
fn check_holder(scope: u8, holder: &B32) -> Result<(), Reject> {
    if !matches!(scope, SCOPE_IDENTITY | SCOPE_ADDRESS) {
        return Err(Reject::field(codes::BAD_ENUM, 1, 0));
    }
    if *holder == ZERO32 || (scope == SCOPE_ADDRESS && word_address(holder).is_none()) {
        return Err(Reject::field(codes::FIELD_RULE, 2, 0));
    }
    Ok(())
}

/// DELEGATION_MANAGER_SET's step 6, in field order: the holder's fields,
/// then DELEGATION_SET's with `useCase` 2 to 16 (0x010A, field 5), so a
/// manager never writes use case 1, 17, a 997 or a 998 record. `expiry`
/// is the handler's (its term, 0x2123).
pub fn check_manager_set(o: &DelegationManagerSet) -> Result<(), Reject> {
    check_holder(o.scope, &o.holder)?;
    let ok = use_case::manager_settable(o.use_case);
    crate::ops::check_record_fields(3, &o.collection, &o.delegate, ok, o.all_tokens, &o.token_id)
}

/// DELEGATION_MANAGER_REVOKE's step 6: DELEGATION_MANAGER_SET's rules on
/// fields 1 to 4, 6 and 7, and `useCase` 1 to 996 (0x010A, field 5), so a
/// manager clears any imported record but a 997 or a 998.
pub fn check_manager_revoke(o: &DelegationRevoke) -> Result<(), Reject> {
    check_holder(o.scope, &o.holder)?;
    let ok = use_case::manager_revocable(o.use_case);
    crate::ops::check_record_fields(3, &o.collection, &o.delegate, ok, o.all_tokens, &o.token_id)
}

/// DELEGATION_RENOUNCE's step 6, in field order: the holder's fields;
/// `collection` non-zero (0x010D, field 3); `delegate` the address of the
/// header's `keyId` (0x010D, field 4), so a delegate renounces only what
/// names it, with no state read; `useCase` 1 to 998 (0x010A, field 5);
/// `allTokens` 0 or 1 (0x010A, field 6); `tokenId` zero when `allTokens`
/// is 1 (0x010D, field 7).
pub fn check_renounce(o: &DelegationRevoke, h: &TxHeader) -> Result<(), Reject> {
    check_holder(o.scope, &o.holder)?;
    if o.collection == [0; 20] {
        return Err(Reject::field(codes::FIELD_RULE, 3, 0));
    }
    if word_address(&h.key_id) != Some(o.delegate) {
        return Err(Reject::field(codes::FIELD_RULE, 4, 0));
    }
    let ok = use_case::revocable(o.use_case);
    crate::ops::check_record_fields(3, &o.collection, &o.delegate, ok, o.all_tokens, &o.token_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{address_word, hex};
    use crate::ops::{Op, ALL_COLLECTIONS};
    use crate::rules::Rules;
    use crate::schema::registry;

    /// The pTDH row's rule set with `open` over its definition, as a
    /// schedule entry raising to the family's row puts it in force.
    fn rules9() -> Rules {
        let mut r = Rules::ptdh_preview([0; 32]);
        r.define(&test_definition());
        r
    }

    #[test]
    fn no_entry_params() {
        assert!(entry_params().is_empty(), "the family registers no key");
    }

    /// A2's term: not 0, after the block's second, at most 366 days on.
    #[test]
    fn the_term() {
        let now_ms = 1_800_000_000_123;
        let now = now_ms / 1_000;
        assert_eq!(MAX_TERM_S, 31_622_400);
        for (expiry, ok) in [
            (0, false),
            (now - 1, false),
            (now, false),
            (now + 1, true),
            (now + MAX_TERM_S, true),
            (now + MAX_TERM_S + 1, false),
            (u64::MAX, false),
        ] {
            assert_eq!(term_ok(expiry, now_ms), ok, "expiry {expiry}");
        }
    }

    #[test]
    fn open_adds_the_five_and_nothing_else() {
        // Row 9 with proxy TDH alone: what `open` adds is the same over any
        // definition without the five, and row 10 (`versions::row10`) opens
        // them after proxy TDH, proposals, merges and statements.
        let mut before = crate::versions::definition(crate::ptdh::RULE_VERSION - 1).expect("row 9").clone();
        crate::ptdh::open(&mut before);
        let ptdh = &before;
        let mut d = ptdh.clone();
        open(&mut d);
        let d = &d;
        for c in OPS {
            assert!(d.runs(c, 1) && !ptdh.runs(c, 1), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c), "0x{c:04X}: wallet-only");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X}: no grant lists it");
            assert_eq!(d.principal_zero_ops.contains(&c), c != code::HANDLE_RELEASE, "0x{c:04X}");
            assert_eq!(d.principal_zero_only_ops.contains(&c), c == code::IDENTITY_EXIT, "0x{c:04X}");
            assert!(!crate::ops::ADDRESS_ACCOUNT_OPS.contains(&c), "0x{c:04X}: no 0x2101 at step 9");
        }
        assert_eq!(d.ops.len(), ptdh.ops.len() + 5);
        assert!(ptdh.ops.iter().all(|o| d.ops.contains(o)));
        // keyType 1 and session keys alone: no keyType 3 at rule version 10.
        assert_eq!(d.key_types, ptdh.key_types);
        assert!(!d.key_types.contains(&3));
        // The flag of the safety rules, set; the definitions before it don't
        // hold it, and their digests stay as pinned.
        assert!(d.identity_extras && !ptdh.identity_extras);
        assert_ne!(d.digest(), Definition { identity_extras: false, ..d.clone() }.digest());
        // Nothing else moves: the keys, fees, grant rules and prices.
        let back = Definition {
            ops: ptdh.ops.clone(),
            wallet_only_ops: ptdh.wallet_only_ops.clone(),
            principal_zero_ops: ptdh.principal_zero_ops.clone(),
            principal_zero_only_ops: ptdh.principal_zero_only_ops.clone(),
            identity_extras: false,
            ..d.clone()
        };
        assert_eq!(&back, ptdh);
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(&again, d, "a second open changes nothing");
        // The tests' definition is `open` over the table's row 16, and
        // row 10 runs the five.
        assert!(OPS.iter().all(|c| test_definition().runs(*c, 1)));
        let ten = crate::versions::definition(10).unwrap();
        assert!(OPS.iter().all(|c| ten.runs(*c, 1)) && ten.identity_extras, "row 10 opens the identity extras");
    }

    /// The EIP-712 types: each body's field list, its type hash, and each
    /// primary type the header and its body (P28 7.6), whose type hash P61
    /// gives (the reference).
    #[test]
    fn the_eip712_types() {
        let r = registry();
        let revoke_fields = "(uint8 scope,bytes32 holder,address collection,address delegate,uint16 useCase,\
                             uint8 allTokens,bytes32 tokenId)";
        let want = [
            (
                code::HANDLE_RELEASE,
                "HandleReleaseBody(string expectedCurrent)".to_string(),
                "0xda051ae46cbc1ca4c71fc22457a609b853fdde3c116338a0e4f79006dd41e993",
            ),
            (
                code::IDENTITY_EXIT,
                "IdentityExitBody(bytes32 from)".to_string(),
                "0x0d589a57648bcc27c0463b48b1b50ad5230283f4458c6e3a381d7d24ef5ab538",
            ),
            (
                code::DELEGATION_MANAGER_SET,
                "DelegationManagerSetBody(uint8 scope,bytes32 holder,address collection,address delegate,\
                 uint16 useCase,uint8 allTokens,bytes32 tokenId,uint64 expiry)"
                    .to_string(),
                "0x8e49e7e1a53405d6296d0af970c00949b0df69e02e3bb59301cf4a15d760aac7",
            ),
            (
                code::DELEGATION_MANAGER_REVOKE,
                format!("DelegationManagerRevokeBody{revoke_fields}"),
                "0x9a1110c1aecfd0a58575a272f91d6fd84792382428ed7cecbb6653fac5d6d63c",
            ),
            (
                code::DELEGATION_RENOUNCE,
                format!("DelegationRenounceBody{revoke_fields}"),
                "0x8f47f6046839edd7a19fb9f0c6875afd9d438a580746b79098f1e616ccd590bc",
            ),
        ];
        for (c, body, hash) in want {
            let primary = r.primary_type(c, 1).expect("a primary type");
            let name = format!("{primary}Body");
            assert_eq!(r.encode_type(&name), body, "0x{c:04X}");
            assert_eq!(hex(&r.type_hash(&name)), hash, "0x{c:04X}");
            assert!(r.encode_type(primary).starts_with(&format!("{primary}(TxHeader header,{primary}Body body)")));
        }
        let primaries = [
            ("HandleRelease", "0xcb737236a2b770ee1807210344197495b420e66a3075e7a4ea6f45a7eca3c9df"),
            ("IdentityExit", "0x72c1b6016ecc3e6b80b346774cc6c5f2227b83392c687988a4713aa07834f044"),
            ("DelegationManagerSet", "0x9cee20f214a61e6ccfc45186a5ff3703163ec9d7163b322d6520d7d4921ae1ed"),
            ("DelegationManagerRevoke", "0x67fe5ad9bad6d1352e87a01b1e2e555723b3da08931a2654781b754b1bd23184"),
            ("DelegationRenounce", "0xd170c63235545f5216c3d65aa45f5a1ac151645e48cc8b1b4f5713f0c327a57c"),
        ];
        for (name, hash) in primaries {
            assert_eq!(hex(&r.type_hash(name)), hash, "{name}");
        }
        let names: Vec<&str> = OPS.iter().map(|c| r.op(*c).unwrap().name).collect();
        assert_eq!(
            names,
            [
                "HANDLE_RELEASE",
                "IDENTITY_EXIT",
                "DELEGATION_MANAGER_SET",
                "DELEGATION_MANAGER_REVOKE",
                "DELEGATION_RENOUNCE"
            ]
        );
    }

    const DELEGATE: [u8; 20] = [0xde; 20];

    fn key_header() -> TxHeader {
        TxHeader { key_type: 1, key_id: address_word(&DELEGATE), ..TxHeader::default() }
    }

    fn manager_set() -> DelegationManagerSet {
        DelegationManagerSet {
            scope: SCOPE_ADDRESS,
            holder: address_word(&[0x11; 20]),
            collection: ALL_COLLECTIONS,
            delegate: DELEGATE,
            use_case: 3,
            all_tokens: 1,
            token_id: ZERO32,
            expiry: 0,
        }
    }

    fn revoke_key() -> DelegationRevoke {
        let m = manager_set();
        DelegationRevoke {
            scope: m.scope,
            holder: m.holder,
            collection: m.collection,
            delegate: m.delegate,
            use_case: m.use_case,
            all_tokens: m.all_tokens,
            token_id: m.token_id,
        }
    }

    fn field(code: u16, f: u32) -> Result<(), Reject> {
        Err(Reject::field(code, f, 0))
    }

    #[test]
    fn handle_release_and_exit_step_6() {
        let (h, r) = (key_header(), rules9());
        let release = |s: &str| Op::HandleRelease(HandleRelease { expected_current: s.into() }).check(&h, &r);
        assert_eq!(release("alice_1"), Ok(()));
        assert_eq!(release(""), field(codes::BAD_TEXT, 1), "no handle to release");
        assert_eq!(release("Alice"), field(codes::BAD_TEXT, 1), "not a handle");
        assert_eq!(release("abcdefghijklmnop"), field(codes::BAD_TEXT, 1), "16 bytes");
        let exit = |from: B32| Op::IdentityExit(IdentityExit { from }).check(&h, &r);
        assert_eq!(exit([7; 32]), Ok(()));
        assert_eq!(exit(ZERO32), field(codes::FIELD_RULE, 1));
    }

    #[test]
    fn manager_set_step_6_in_field_order() {
        let (h, r) = (key_header(), rules9());
        let go = |m: DelegationManagerSet| Op::DelegationManagerSet(m).check(&h, &r);
        let m = manager_set();
        assert_eq!(go(m), Ok(()));
        assert_eq!(go(DelegationManagerSet { scope: SCOPE_IDENTITY, holder: [0xa1; 32], ..m }), Ok(()));
        assert_eq!(go(DelegationManagerSet { scope: 0, ..m }), field(codes::BAD_ENUM, 1));
        assert_eq!(go(DelegationManagerSet { scope: 3, holder: ZERO32, ..m }), field(codes::BAD_ENUM, 1));
        assert_eq!(go(DelegationManagerSet { holder: ZERO32, ..m }), field(codes::FIELD_RULE, 2));
        assert_eq!(go(DelegationManagerSet { holder: [0xa1; 32], ..m }), field(codes::FIELD_RULE, 2), "no address");
        assert_eq!(go(DelegationManagerSet { collection: [0; 20], ..m }), field(codes::FIELD_RULE, 3));
        assert_eq!(go(DelegationManagerSet { delegate: [0; 20], ..m }), field(codes::FIELD_RULE, 4));
        // A4: 2 to 16 alone.
        for u in [2, 3, 16] {
            assert_eq!(go(DelegationManagerSet { use_case: u, ..m }), Ok(()), "use case {u}");
        }
        for u in [0, 1, 17, 18, 996, 997, 998, 999] {
            assert_eq!(go(DelegationManagerSet { use_case: u, ..m }), field(codes::BAD_ENUM, 5), "use case {u}");
        }
        assert_eq!(go(DelegationManagerSet { all_tokens: 2, ..m }), field(codes::BAD_ENUM, 6));
        assert_eq!(go(DelegationManagerSet { token_id: [1; 32], ..m }), field(codes::FIELD_RULE, 7));
        assert_eq!(go(DelegationManagerSet { all_tokens: 0, token_id: [1; 32], ..m }), Ok(()));
        assert_eq!(go(DelegationManagerSet { expiry: u64::MAX, ..m }), Ok(()), "any expiry");
        // The first fault in field order.
        assert_eq!(
            go(DelegationManagerSet { holder: ZERO32, collection: [0; 20], use_case: 998, ..m }),
            field(codes::FIELD_RULE, 2)
        );
        // Principal zero or p: step 6 reads neither.
        let p = TxHeader { principal: [0xa1; 32], ..key_header() };
        assert_eq!(Op::DelegationManagerSet(m).check(&p, &r), Ok(()));
    }

    #[test]
    fn manager_revoke_step_6() {
        let (h, r) = (key_header(), rules9());
        let go = |k: DelegationRevoke| Op::DelegationManagerRevoke(k).check(&h, &r);
        let k = revoke_key();
        assert_eq!(go(k), Ok(()));
        assert_eq!(go(DelegationRevoke { scope: 9, ..k }), field(codes::BAD_ENUM, 1));
        assert_eq!(go(DelegationRevoke { holder: [0xff; 32], ..k }), field(codes::FIELD_RULE, 2));
        assert_eq!(go(DelegationRevoke { collection: [0; 20], ..k }), field(codes::FIELD_RULE, 3));
        assert_eq!(go(DelegationRevoke { delegate: [0; 20], ..k }), field(codes::FIELD_RULE, 4));
        for u in [1, 17, 18, 996] {
            assert_eq!(go(DelegationRevoke { use_case: u, ..k }), Ok(()), "use case {u}");
        }
        for u in [0, 997, 998, 999] {
            assert_eq!(go(DelegationRevoke { use_case: u, ..k }), field(codes::BAD_ENUM, 5), "use case {u}");
        }
        assert_eq!(go(DelegationRevoke { all_tokens: 2, ..k }), field(codes::BAD_ENUM, 6));
        assert_eq!(go(DelegationRevoke { token_id: [1; 32], ..k }), field(codes::FIELD_RULE, 7));
    }

    #[test]
    fn renounce_step_6_ties_the_delegate_to_the_key() {
        let (h, r) = (key_header(), rules9());
        let go = |k: DelegationRevoke, h: &TxHeader| Op::DelegationRenounce(k).check(h, &r);
        let k = revoke_key();
        assert_eq!(go(k, &h), Ok(()));
        // Scope 1 with principal zero, scope 2 with a principal: no test.
        assert_eq!(go(DelegationRevoke { scope: SCOPE_IDENTITY, holder: [0xa1; 32], ..k }, &h), Ok(()));
        let p = TxHeader { principal: [0xa1; 32], ..key_header() };
        assert_eq!(go(k, &p), Ok(()));
        assert_eq!(go(DelegationRevoke { scope: 0, ..k }, &h), field(codes::BAD_ENUM, 1));
        assert_eq!(go(DelegationRevoke { holder: ZERO32, ..k }, &h), field(codes::FIELD_RULE, 2));
        assert_eq!(go(DelegationRevoke { collection: [0; 20], ..k }, &h), field(codes::FIELD_RULE, 3));
        // Another delegate than the signing key's address, zero included.
        assert_eq!(go(DelegationRevoke { delegate: [0xdf; 20], ..k }, &h), field(codes::FIELD_RULE, 4));
        assert_eq!(go(DelegationRevoke { delegate: [0; 20], ..k }, &h), field(codes::FIELD_RULE, 4));
        let other = TxHeader { key_id: address_word(&[0x22; 20]), ..key_header() };
        assert_eq!(go(k, &other), field(codes::FIELD_RULE, 4));
        for u in [1, 996, 997, 998] {
            assert_eq!(go(DelegationRevoke { use_case: u, ..k }, &h), Ok(()), "use case {u}");
        }
        for u in [0, 999] {
            assert_eq!(go(DelegationRevoke { use_case: u, ..k }, &h), field(codes::BAD_ENUM, 5), "use case {u}");
        }
        assert_eq!(go(DelegationRevoke { all_tokens: 2, ..k }, &h), field(codes::BAD_ENUM, 6));
        assert_eq!(go(DelegationRevoke { token_id: [1; 32], ..k }, &h), field(codes::FIELD_RULE, 7));
    }

    #[test]
    fn the_bodies_round_trip() {
        let k = revoke_key();
        for op in [
            Op::HandleRelease(HandleRelease { expected_current: "alice_1".into() }),
            Op::IdentityExit(IdentityExit { from: [7; 32] }),
            Op::DelegationManagerSet(manager_set()),
            Op::DelegationManagerRevoke(k),
            Op::DelegationRenounce(k),
        ] {
            let c = op.code();
            assert_eq!(Op::from_value(c, &op.to_value()), Some(op.clone()), "0x{c:04X}");
            let primary = registry().primary_type(c, 1).unwrap();
            let body = registry().fields(&format!("{primary}Body")).unwrap();
            assert_eq!(op.to_value().as_struct().unwrap().len(), body.len(), "0x{c:04X}");
        }
        assert_eq!(manager_set().record().use_case, 3);
    }
}
