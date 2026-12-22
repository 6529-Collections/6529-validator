//! Profile statements: PROFILE_STATEMENT_SET (0x0131) and
//! PROFILE_STATEMENT_REMOVE (0x0132), the catalogue's entries adopted as
//! D192, from P24 section 3, P31's Statement (family 0x0106) and P37 DR1
//! to DR3. What they put in a rule version's definition (`open`), the
//! params a row that opens them carries (`entry_params`, none), their
//! bodies and their step-6 rules. No table row holds them yet: the row
//! that opens them calls `open` from its `define`.
//!
//! - **Operations**, each at opVersion 1: PROFILE_STATEMENT_SET records a
//!   commitment to one signed, typed statement of the profile in one of 64
//!   slots, or revises it; PROFILE_STATEMENT_REMOVE deletes it. The record
//!   is `Statement[(principalId, statementId)] = (type, version,
//!   contentHash, setBy)`, `statementId` the slot's `DerivedId(principalId,
//!   slot, 0x0106)` (`statement_id`), `setBy` 1 when a bound wallet signed
//!   the SET and 2 when a session key did (chain-exec's handler).
//! - **Signers**: a bound wallet (keyType 1 with no `authRef`) or a
//!   session key whose grant lists the operation. Neither is wallet-only.
//!   Both join the codes a grant may list (`grant_ops`), so a grant lists
//!   them only when it is made under a rule set that runs them: step 5's
//!   grant rule refuses a code the rule set in force doesn't list (0x010D,
//!   field 5), and no grant in force gains a right its wallet did not sign
//!   (hook 18).
//! - **The wallet-only class**: statement types 0x8000 to 0xFFFF stay with
//!   the wallet. A session key cannot set one (step 6, check 2.1 here:
//!   0x020D, field 3), nor overwrite or remove a slot that holds one (the
//!   handlers' check 4.1: 0x1004, field 1).
//! - **Principal** the identity; not governed (`shared::class_of`).
//! - **Prices**: `work::statements_op_work`, the same in every table.
//! - `minTxRuleVersion` stays: no signed operation changes meaning.

use crate::codes::{self, Reject};
use crate::hash::{B32, ZERO32};
use crate::header::TxHeader;
use crate::ids;
use crate::ops::code;
use crate::params::Param;
use crate::schema::Value;
use crate::versions::Definition;
use crate::wave_ops::{body, BodyField};

/// The two operations, in the order `open` adds them.
pub const OPS: [u16; 2] = [code::PROFILE_STATEMENT_SET, code::PROFILE_STATEMENT_REMOVE];

/// A principal's slots: 1 to 64 (field 1). A slot holds one statement, so
/// 64 bound a principal's statements with no counter.
pub const SLOTS: u8 = 64;

/// The first type of the wallet-only class, 0x8000 to 0xFFFF: statements
/// that claim something about the holder. Types 0x0001 to 0x7FFF are
/// profile content, which a session key may sign too. The chain reads a
/// type's class and nothing else.
pub const WALLET_ONLY_FROM: u16 = 0x8000;

/// The most `expectedVersion` PROFILE_STATEMENT_SET takes: 2^32 - 2, so
/// the next version exists.
pub const MAX_EXPECTED_VERSION: u32 = u32::MAX - 1;

/// Whether statement type `t` is of the wallet-only class.
pub const fn is_wallet_only(t: u16) -> bool {
    t >= WALLET_ONLY_FROM
}

/// A slot's statement id: `DerivedId(principalId, slot, 0x0106)`.
pub fn statement_id(principal: &B32, slot: u8) -> B32 {
    ids::derived_id(principal, u64::from(slot), ids::kind::STATEMENT)
}

/// Puts the statements' operations into `d`, over the definition before
/// it: both at opVersion 1, and both in a session key's grant list. Adding
/// them twice changes nothing.
pub fn open(d: &mut Definition) {
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        if !d.grant_ops.contains(&c) {
            d.grant_ops.push(c);
        }
    }
}

/// The entry params a row that opens the statements carries for them:
/// none. They add no schedule key (no `params::KEYS_STATEMENTS`), so they
/// add nothing to the row's `keys_added` or its entry.
pub fn entry_params() -> Vec<Param> {
    Vec::new()
}

body! {
    /// PROFILE_STATEMENT_SET's body: `ProfileStatementSetBody(uint8 slot,
    /// uint32 expectedVersion,uint16 type,bytes32 contentHash)`.
    #[derive(Copy)]
    ProfileStatementSet {
        /// 1 to 64.
        slot: u8 = "slot",
        /// The slot's version, 0 when empty; at most 2^32 - 2.
        expected_version: u32 = "expectedVersion",
        /// Non-zero; the chain reads its class (`is_wallet_only`).
        statement_type: u16 = "type",
        /// Non-zero: `H("6529.OffchainDoc.v1", 2, nonce,
        /// keccak256(docBytes))`, P40 5.2's commitment, docClass 2. The
        /// chain checks only that it is not zero.
        content_hash: B32 = "contentHash",
    }
}

body! {
    /// PROFILE_STATEMENT_REMOVE's body: `ProfileStatementRemoveBody(uint8
    /// slot,uint32 expectedVersion)`.
    #[derive(Copy)]
    ProfileStatementRemove {
        /// 1 to 64.
        slot: u8 = "slot",
        /// The stored version: at least 1.
        expected_version: u32 = "expectedVersion",
    }
}

/// PROFILE_STATEMENT_SET's step 6, in field order: `slot` 1 to 64 (0x0109,
/// field 1); `expectedVersion` at most 2^32 - 2 (0x0109, field 2); `type`
/// non-zero (0x010D, field 3); `contentHash` non-zero (0x010D, field 4).
/// Then check 2.1, after the four field rules: a session key as signer
/// (`authRef` present) with `type` in the wallet-only class fails 0x020D,
/// field 3. It reads the header beside the body, as NONCE_SKIP's 0x020E
/// does, so it runs here, where the body is decoded, and carries step 5's
/// wallet-only code.
pub fn check_set(o: &ProfileStatementSet, h: &TxHeader) -> Result<(), Reject> {
    if !(1..=SLOTS).contains(&o.slot) {
        return Err(Reject::field(codes::FIELD_BOUND, 1, 0));
    }
    if o.expected_version > MAX_EXPECTED_VERSION {
        return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
    }
    if o.statement_type == 0 {
        return Err(Reject::field(codes::FIELD_RULE, 3, 0));
    }
    if o.content_hash == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 4, 0));
    }
    if h.is_session_key() && is_wallet_only(o.statement_type) {
        return Err(Reject::field(codes::WALLET_ONLY_OP, 3, 0));
    }
    Ok(())
}

/// PROFILE_STATEMENT_REMOVE's step 6, in field order: `slot` 1 to 64
/// (0x0109, field 1); `expectedVersion` at least 1 (0x0109, field 2). It
/// has no 0x020D: whether the slot holds a wallet-only type is state, the
/// handler's check 4.1.
pub fn check_remove(o: &ProfileStatementRemove) -> Result<(), Reject> {
    if !(1..=SLOTS).contains(&o.slot) {
        return Err(Reject::field(codes::FIELD_BOUND, 1, 0));
    }
    if o.expected_version == 0 {
        return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::{hex, keccak256};
    use crate::ops::Op;
    use crate::rules::Rules;
    use crate::schema::registry;

    /// Rule version 7's definition, the last row before the pTDH row that
    /// every lane's rule set holds, as a base to open over.
    fn base() -> Definition {
        crate::versions::definition(7).expect("the table's row 7").clone()
    }

    fn opened() -> Definition {
        let mut d = base();
        open(&mut d);
        d
    }

    /// `r` with the statements opened over its definition.
    fn rules_opened(r: &Rules) -> Rules {
        let mut d = Definition::of(r);
        open(&mut d);
        let mut out = r.clone();
        out.define(&d);
        out
    }

    #[test]
    fn open_adds_the_two_operations_and_their_grant_codes_only() {
        let (before, d) = (base(), opened());
        for c in OPS {
            assert!(d.runs(c, 1) && !before.runs(c, 1), "0x{c:04X}");
            assert!(d.grant_ops.contains(&c) && !before.grant_ops.contains(&c), "0x{c:04X}");
            assert!(!d.wallet_only_ops.contains(&c), "0x{c:04X}: a session key may sign it");
            assert!(!d.principal_zero_ops.contains(&c), "0x{c:04X}: the identity's");
            assert!(!d.principal_zero_only_ops.contains(&c), "0x{c:04X}");
            assert!(!crate::ops::ADDRESS_ACCOUNT_OPS.contains(&c), "0x{c:04X}");
            assert_eq!(crate::shared::class_of(c), None, "0x{c:04X}: not governed");
        }
        assert_eq!(d.ops.len(), before.ops.len() + 2);
        assert_eq!(d.grant_ops.len(), before.grant_ops.len() + 2);
        // Nothing else moves: the keys, fees, signers, grant rules, prices.
        let back = Definition { ops: before.ops.clone(), grant_ops: before.grant_ops.clone(), ..d.clone() };
        assert_eq!(back, before);
        let mut again = d.clone();
        open(&mut again);
        assert_eq!(again, d, "a second open changes nothing");
        // Over a row that has them already, as a later row's would be.
        let mut twice = opened();
        open(&mut twice);
        assert_eq!(twice.digest(), d.digest());
    }

    #[test]
    fn they_add_no_key() {
        assert!(entry_params().is_empty());
        // A rule set with them opened registers the keys it had, no more.
        let r = Rules::row7_preview([1; 32]);
        assert_eq!(rules_opened(&r).keys_in_force(), r.keys_in_force());
    }

    /// The estimate (`work::statements_op_work`): rule version 6's method,
    /// PROFILE_REPLACE's row and one present read more for the wallet that
    /// pays when the identity's leftover falls short (6.3, D196), 41,000 at
    /// rule version 6's prices and rule version 1's, which share the read
    /// prices; admission the same (P61, "Profile statements: rule version
    /// 10", Work; vectors-statements.json's `prices`).
    #[test]
    fn the_estimated_price() {
        use crate::work::{admission_op_work, base_op_work_in};
        let w1 = Rules::row7_preview([1; 32]);
        assert_eq!(w1.price_table, crate::rules::PriceTable::W1);
        let replace = base_op_work_in(code::PROFILE_REPLACE, &w1).unwrap();
        assert_eq!(replace, 37_300, "PROFILE_REPLACE's row");
        assert_eq!(replace + w1.prices().read(), 41_000, "and the paying wallet's Balance");
        let set = Op::ProfileStatementSet(ProfileStatementSet {
            slot: 1,
            expected_version: 0,
            statement_type: 1,
            content_hash: [7; 32],
        });
        let remove = Op::ProfileStatementRemove(ProfileStatementRemove { slot: 1, expected_version: 1 });
        for r in [w1, rules_opened(&Rules::v1([1; 32]))] {
            for op in [&set, &remove] {
                let c = op.code();
                assert_eq!(base_op_work_in(c, &r), Some(41_000), "0x{c:04X}");
                assert_eq!(admission_op_work(op, &r), Some(41_000), "0x{c:04X}");
            }
        }
    }

    #[test]
    fn the_bounds_and_classes() {
        assert_eq!((SLOTS, WALLET_ONLY_FROM, MAX_EXPECTED_VERSION), (64, 0x8000, 0xFFFF_FFFE));
        assert!(!is_wallet_only(0x0001) && !is_wallet_only(0x7FFF));
        assert!(is_wallet_only(0x8000) && is_wallet_only(0xFFFF));
        // A slot's id: DerivedId(p, slot, 0x0106), distinct for each slot
        // and principal.
        let p = [0xa1; 32];
        assert_eq!(statement_id(&p, 3), ids::derived_id(&p, 3, 0x0106));
        let all: std::collections::BTreeSet<B32> = (1..=SLOTS).map(|s| statement_id(&p, s)).collect();
        assert_eq!(all.len(), 64);
        assert_ne!(statement_id(&p, 1), statement_id(&[0xa2; 32], 1));
    }

    fn set(slot: u8, expected_version: u32, statement_type: u16, content_hash: B32) -> ProfileStatementSet {
        ProfileStatementSet { slot, expected_version, statement_type, content_hash }
    }

    fn wallet() -> TxHeader {
        TxHeader { principal: [0xa1; 32], key_type: 1, key_id: [0x11; 32], ..TxHeader::default() }
    }

    fn session() -> TxHeader {
        TxHeader { key_type: 2, key_id: [0x5a; 32], auth_ref: [0x6a; 32], ..wallet() }
    }

    fn secp_session() -> TxHeader {
        TxHeader { key_type: 1, auth_ref: [0x6a; 32], ..wallet() }
    }

    #[test]
    fn set_step_6_in_field_order() {
        let (w, h) = (wallet(), [7; 32]);
        let field = |c, f| Err(Reject::field(c, f, 0));
        assert_eq!(check_set(&set(1, 0, 1, h), &w), Ok(()));
        assert_eq!(check_set(&set(64, MAX_EXPECTED_VERSION, 0xFFFF, h), &w), Ok(()));
        // Field 1: 1 to 64.
        for slot in [0, 65, 255] {
            assert_eq!(check_set(&set(slot, 0, 1, h), &w), field(codes::FIELD_BOUND, 1), "slot {slot}");
        }
        // Field 2: at most 2^32 - 2.
        assert_eq!(check_set(&set(1, u32::MAX, 1, h), &w), field(codes::FIELD_BOUND, 2));
        // Field 3: non-zero.
        assert_eq!(check_set(&set(1, 0, 0, h), &w), field(codes::FIELD_RULE, 3));
        // Field 4: non-zero.
        assert_eq!(check_set(&set(1, 0, 1, ZERO32), &w), field(codes::FIELD_RULE, 4));
        // In field order: the first fault names its field.
        assert_eq!(check_set(&set(0, u32::MAX, 0, ZERO32), &w), field(codes::FIELD_BOUND, 1));
        assert_eq!(check_set(&set(1, u32::MAX, 0, ZERO32), &w), field(codes::FIELD_BOUND, 2));
        assert_eq!(check_set(&set(1, 0, 0, ZERO32), &w), field(codes::FIELD_RULE, 3));
    }

    #[test]
    fn check_2_1_closes_the_wallet_only_class_to_a_session_key() {
        let h = [7; 32];
        let wallet_only = |hd: &TxHeader, t| check_set(&set(2, 0, t, h), hd);
        // A wallet sets either class.
        assert_eq!(wallet_only(&wallet(), 0x8000), Ok(()));
        assert_eq!(wallet_only(&wallet(), 0x7FFF), Ok(()));
        // A session key, Ed25519 or secp256k1 (an authRef present), sets
        // profile content and nothing of the wallet-only class.
        for hd in [session(), secp_session()] {
            assert_eq!(wallet_only(&hd, 0x0001), Ok(()));
            assert_eq!(wallet_only(&hd, 0x7FFF), Ok(()));
            for t in [0x8000, 0x8001, 0xFFFF] {
                assert_eq!(wallet_only(&hd, t), Err(Reject::field(codes::WALLET_ONLY_OP, 3, 0)), "0x{t:04X}");
            }
        }
        // After the four field rules: a field fault comes first.
        let s = session();
        assert_eq!(check_set(&set(0, 0, 0x8000, h), &s), Err(Reject::field(codes::FIELD_BOUND, 1, 0)));
        assert_eq!(check_set(&set(1, 0, 0x8000, ZERO32), &s), Err(Reject::field(codes::FIELD_RULE, 4, 0)));
    }

    #[test]
    fn remove_step_6_in_field_order() {
        let r = |slot, expected_version| check_remove(&ProfileStatementRemove { slot, expected_version });
        assert_eq!(r(1, 1), Ok(()));
        assert_eq!(r(64, u32::MAX), Ok(()));
        for slot in [0, 65, 255] {
            assert_eq!(r(slot, 1), Err(Reject::field(codes::FIELD_BOUND, 1, 0)), "slot {slot}");
        }
        assert_eq!(r(1, 0), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
        assert_eq!(r(0, 0), Err(Reject::field(codes::FIELD_BOUND, 1, 0)));
    }

    /// Step 6 through `Op::check`, with any rule set: neither rule reads a
    /// rule value.
    #[test]
    fn op_check_runs_them() {
        let r = Rules::row7_preview([1; 32]);
        let s = Op::ProfileStatementSet(set(1, 0, 0x8000, [7; 32]));
        assert_eq!(s.check(&wallet(), &r), Ok(()));
        assert_eq!(s.check(&session(), &r), Err(Reject::field(codes::WALLET_ONLY_OP, 3, 0)));
        let rm = Op::ProfileStatementRemove(ProfileStatementRemove { slot: 1, expected_version: 0 });
        assert_eq!(rm.check(&session(), &r), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
    }

    /// The bodies decode from their schema values and back; a value that
    /// doesn't fit a field's type has no typed body.
    #[test]
    fn decode_round_trips_and_bounds() {
        use crate::schema::Value;
        let s = set(64, 0xFFFF_FFFE, 0x8001, [9; 32]);
        let op = Op::ProfileStatementSet(s);
        assert_eq!(op.code(), code::PROFILE_STATEMENT_SET);
        assert_eq!(Op::from_value(code::PROFILE_STATEMENT_SET, &op.to_value()), Some(op.clone()));
        let rm = Op::ProfileStatementRemove(ProfileStatementRemove { slot: 3, expected_version: 7 });
        assert_eq!(rm.code(), code::PROFILE_STATEMENT_REMOVE);
        assert_eq!(Op::from_value(code::PROFILE_STATEMENT_REMOVE, &rm.to_value()), Some(rm.clone()));
        // Each field's type bounds it before step 6: a slot past uint8, a
        // version past uint32, a type past uint16, a hash of 31 bytes.
        let v = |slot: u128, ver: u128, t: u128, h: Vec<u8>| {
            Value::Struct(vec![Value::Uint(slot), Value::Uint(ver), Value::Uint(t), Value::Bytes(h)])
        };
        let f = |x: Value| Op::from_value(code::PROFILE_STATEMENT_SET, &x);
        assert!(f(v(64, 1, 1, vec![9; 32])).is_some());
        assert_eq!(f(v(256, 1, 1, vec![9; 32])), None);
        assert_eq!(f(v(1, 1 << 32, 1, vec![9; 32])), None);
        assert_eq!(f(v(1, 1, 1 << 16, vec![9; 32])), None);
        assert_eq!(f(v(1, 1, 1, vec![9; 31])), None);
        // A field short or over.
        assert_eq!(Op::from_value(code::PROFILE_STATEMENT_REMOVE, &Value::Struct(vec![Value::Uint(1)])), None);
        let over = Value::Struct(vec![Value::Uint(1), Value::Uint(1), Value::Uint(1)]);
        assert_eq!(Op::from_value(code::PROFILE_STATEMENT_REMOVE, &over), None);
        // The CE bytes: 1 + 4 + 2 + 32 = 39 for SET, 1 + 4 = 5 for REMOVE,
        // the body sizes the catalogue gives.
        let r = registry();
        let ty = |name: &str| crate::schema::Ty::Struct(r.struct_names().find(|n| *n == name).unwrap());
        assert_eq!(r.encode_vec(&ty("ProfileStatementSetBody"), &op.to_value()).unwrap().len(), 39);
        assert_eq!(r.encode_vec(&ty("ProfileStatementRemoveBody"), &rm.to_value()).unwrap().len(), 5);
    }

    /// The EIP-712 types (P28 7.6, P40 appendix A's form): each body's
    /// field list, and its primary type the header and the body; their
    /// type hashes, computed apart with keccak256 over the strings below.
    #[test]
    fn the_eip712_types_and_type_hashes() {
        let r = registry();
        let want = [
            (
                code::PROFILE_STATEMENT_SET,
                "PROFILE_STATEMENT_SET",
                "ProfileStatementSet",
                "ProfileStatementSetBody(uint8 slot,uint32 expectedVersion,uint16 type,bytes32 contentHash)",
                "0x61d8077331cd0ab45444780451efdf0cee39f048fcd9b6c9351f74b4d04fd749",
                "0xa63cc5e3004b600ec2d6bbd2db012b9fe9a8918f7399988ee08b27af96a4ed7a",
            ),
            (
                code::PROFILE_STATEMENT_REMOVE,
                "PROFILE_STATEMENT_REMOVE",
                "ProfileStatementRemove",
                "ProfileStatementRemoveBody(uint8 slot,uint32 expectedVersion)",
                "0x614f65064ffcc368b0ae0b1509be1ecb57940bdb99d3037e6ee74bd80621cb24",
                "0x92d98bdfec8a7f68e79e4efad3c0c403afb06f50975230d50a7d864b91da7cac",
            ),
        ];
        for (c, name, primary, body, body_hash, type_hash) in want {
            let o = r.op(c).expect("a registry row");
            assert_eq!((o.name, o.form), (name, crate::schema::Form::Envelope), "0x{c:04X}");
            assert_eq!(r.primary_type(c, 1), Some(primary), "0x{c:04X}");
            let body_name = format!("{primary}Body");
            assert_eq!(r.encode_type(&body_name), body, "0x{c:04X}");
            assert_eq!(r.type_hash(&body_name), keccak256(body.as_bytes()), "0x{c:04X}");
            assert_eq!(hex(&r.type_hash(&body_name)), body_hash, "0x{c:04X}");
            let full = r.encode_type(primary);
            assert!(full.starts_with(&format!("{primary}(TxHeader header,{primary}Body body){body}TxHeader(")));
            assert_eq!(hex(&r.type_hash(primary)), type_hash, "0x{c:04X}");
        }
    }
}
