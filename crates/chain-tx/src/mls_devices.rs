//! Messaging devices (P61, "Messaging devices and records", which rule
//! version 18 opens): what MLS_DEVICE_SET and MLS_DEVICE_REMOVE put in a
//! rule version's definition (`open`), their bodies and their step-6
//! rules. A device record ties a session key of an identity to the
//! device's public MLS signature key, its suites, its last-resort
//! KeyPackage and its inbox (P35 2.3, 2.4; catalogue A.3). The handlers
//! and the MlsDevice records are chain-exec's. Line numbers below are
//! the draft's.
//!
//! - **Operations**, each at opVersion 1: MLS_DEVICE_SET (0x0210) and
//!   MLS_DEVICE_REMOVE (0x0211) (lines 26026-26034).
//! - **Signers** (TQ-A5, lines 26036-26050): a bound wallet of p sets any
//!   field of any ACTIVE key's record, or removes it; the session key
//!   whose keyId is the body's, when its grant lists 0x0210, replaces
//!   `lastResortKP`, `inbox` and `expiresAt` of a record that exists.
//!   Step 6 holds a session key to its own record (0x020E, `check_set`,
//!   `check_remove`); step 9 lets it remove that record with no listing
//!   (1.4's check 3, `envelope::check_session_key`, lines 26081-26084 at
//!   draft A). A grant may list 0x0210 with its FEE budget alone; a
//!   CAPABILITY_GRANT that lists 0x0211, or 0x0210 under a rule set
//!   without devices, fails its own step 6 (0x010D, field 5 and the item),
//!   as any code the rule set does not let a grant list (lines 26074-26080
//!   at draft A). Lines 25663 and 25685 there name that refusal's step as
//!   5; the reference makes it at the grant's step 6
//!   (`envelope.check_grant_rule1`), as `ops::check_grant` does, and both
//!   give the same inadmissible code and detail.
//! - **Header row 2**: principal p only (0x020C for principal zero).
//! - **No schedule key** (lines 26065-26068). The section
//!   registers no key and sets none: `entry_params` is empty. Its limits
//!   are constants of the rule version (`KP_MAX`, `INBOX_MAX`,
//!   `SUITES_MAX`, `LIFETIME_MS`, lines 26603-26610); a later
//!   rule version can change one.
//! - **Gate**: a rule set **has devices** when it accepts opType 0x0210
//!   (`Rules::devices`, lines 26062-26064). Every rule of the
//!   section that is not an operation's own (CAPABILITY_REVOKE's,
//!   GRANT_END's and MERGE_WORK's step 3 deletion of the key's record,
//!   their prices, and the commit rule's two unit kinds) reads that, never
//!   a version number.
//!   Row 18 of the table calls `open` over row 17's definition (`opened`
//!   composes it for a test).
//! - **Prices** (5.4, rule version 7's method, lines 26372-26419 at
//!   draft A): `work::base_op_work_at`, the compute here; MLS_DEVICE_SET's
//!   work bound adds its worst new record (`RECORD_MAX_BYTES`,
//!   `work::handler_bound_bytes_under`).
//! - `minTxRuleVersion` stays: the rule version only widens.
//! - **Records** (RECORD_APPEND 0x1A01, RECORD_CORRECT 0x1A02) are not
//!   here. Their numbers are provisional and open only once a use is
//!   decided (lines 26015-26017 and 26069-26072); until then
//!   step 1 refuses both 0x0106.

use crate::codes::{self, Reject};
use crate::hash::{B32, ZERO32};
use crate::header::TxHeader;
use crate::ops::code;
use crate::params::Param;
#[cfg(any(test, feature = "test-clock"))]
use crate::rules::Rules;
use crate::schema::Value;
use crate::versions::Definition;
use crate::wave_ops::{body, BodyField};

/// The rule version that opens messaging devices, as the section names it
/// (line 26006). No rule reads it: every rule of
/// the section is gated on `Rules::devices`. The tests compose rule
/// version 18 with it.
pub const RULE_VERSION: u32 = 18;

/// The two operations, in the order `open` adds them.
pub const OPS: [u16; 2] = [code::MLS_DEVICE_SET, code::MLS_DEVICE_REMOVE];

/// The operation a session key's grant may list beside the codes of the
/// rule set before (1.3): MLS_DEVICE_SET, with its FEE budget alone.
/// MLS_DEVICE_REMOVE is never listed: the key removes its own record with
/// no listing, and no other key may remove it.
pub const GRANT_OPS: [u16; 1] = [code::MLS_DEVICE_SET];

/// A last-resort KeyPackage's CE maximum, bytes: 6529.io's is 2,772 on
/// suite 0x004E (OpenMLS 0.9.1), and the cap leaves 300 bytes for a longer
/// credential.
pub const KP_MAX: u32 = 3_072;
/// An inbox locator's CE maximum, bytes: a provider's key id, never a host
/// name or an address.
pub const INBOX_MAX: u32 = 128;
/// The most suites a record names, each a non-zero uint16.
pub const SUITES_MAX: u32 = 4;
/// A record's `expiresAt` is at most this long after the block's time: 90
/// days, in milliseconds.
pub const LIFETIME_MS: u64 = 90 * 86_400_000;

/// `MlsDevice.status`: every record is ACTIVE (the section deletes a
/// record rather than mark it REMOVED, as P31 did).
pub const ACTIVE: u8 = 1;

/// MLS_DEVICE_SET's compute (5.4): CAPABILITY_GRANT's 18,200, which covers
/// 1.4's key check, rounded up for hashing a value of up to 3,269 bytes.
/// An estimate on the 9 November basis until the calibrated run measures
/// it.
pub const SET_COMPUTE: u64 = 20_000;
/// MLS_DEVICE_REMOVE's compute: PROFILE_REPLACE's, for one record.
pub const REMOVE_COMPUTE: u64 = 10_300;

/// MlsDevice's largest value (4.1), bytes: the record's family and schema
/// version (4), `version` (4), `mlsSigKey` (32), 4 suites (4 + 8), a
/// KeyPackage of 3,072 bytes (4 + 3,072), an inbox of 128 (4 + 128),
/// `expiresAt` (8) and `status` (1).
pub const VALUE_MAX_BYTES: u64 =
    4 + 4 + 32 + (4 + 2 * SUITES_MAX as u64) + (4 + KP_MAX as u64) + (4 + INBOX_MAX as u64) + 8 + 1;
/// MlsDevice's largest record by 5.4's size: its key (family, principal
/// and keyId, 66 bytes), its largest value and 64. MLS_DEVICE_SET's work
/// bound adds it, as BALANCE_TRANSFER's adds its 564 (5.4), so an
/// admitted set never runs out in its handler.
pub const RECORD_MAX_BYTES: u64 = (2 + 32 + 32) + VALUE_MAX_BYTES + 64;

body! {
    /// MLS_DEVICE_SET's body (opType 0x0210): the record
    /// `MlsDevice[(p, keyId)]` as the signer sets it. `expectedVersion` is
    /// 0 to create.
    MlsDeviceSet {
        /// The device's session key of p.
        key_id: B32 = "keyId",
        /// The device's MLS signature key, Ed25519, apart from the session
        /// key (P35 2.3).
        mls_sig_key: B32 = "mlsSigKey",
        /// MLS ciphersuite numbers, strictly ascending (a CE set).
        suites: Vec<u16> = "suites",
        /// The device's last-resort KeyPackage, never parsed.
        last_resort_kp: Vec<u8> = "lastResortKP",
        /// Its inbox provider's locator; may be empty.
        inbox: Vec<u8> = "inbox",
        /// Milliseconds, as a grant's.
        expires_at: u64 = "expiresAt",
        expected_version: u32 = "expectedVersion",
    }
}

body! {
    /// MLS_DEVICE_REMOVE's body (opType 0x0211).
    MlsDeviceRemove {
        key_id: B32 = "keyId",
        expected_version: u32 = "expectedVersion",
    }
}

/// Puts messaging devices into `d`, over the definition before it:
/// MLS_DEVICE_SET and MLS_DEVICE_REMOVE at opVersion 1, neither
/// wallet-only, neither at principal zero, and MLS_DEVICE_SET in a grant's
/// list. It sets no flag: the operation is the gate (`Rules::devices`). It
/// only adds, and opening it twice changes nothing.
pub fn open(d: &mut Definition) {
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
    }
    for c in GRANT_OPS {
        if !d.grant_ops.contains(&c) {
            d.grant_ops.push(c);
        }
    }
}

/// The section's entry params (3.3): none. It registers no key and its
/// entry sets none.
pub fn entry_params() -> Vec<Param> {
    Vec::new()
}

/// `r` with `open` put in force over its definition, whose price table it
/// keeps; its rule version and values stay as they were. A test composes
/// rule version 18 with it over rule version 17's rule set. Test-only, as
/// `champion_keys::opened` is.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(mut r: Rules) -> Rules {
    let mut d = Definition::of(&r);
    open(&mut d);
    r.define(&d);
    r
}

fn rule(field: u32, item: u32) -> Reject {
    Reject::field(codes::FIELD_RULE, field, item)
}

fn bound(field: u32) -> Reject {
    Reject::field(codes::FIELD_BOUND, field, 0)
}

/// MLS_DEVICE_SET's step 6, in field order, with 5.5's codes (lines
/// 26234-26251):
/// 1. `keyId` non-zero (0x010D); with an `authRef`, the header's `keyId`
///    (0x020E, as NONCE_SKIP's rule): a session key sets only its own
///    record;
/// 2. `mlsSigKey` a strict Ed25519 encoding of a point not of small order,
///    1.4's enrollment check (0x010D): with a small-order key anyone could
///    sign as the device;
/// 3. at least one suite (0x0109), each non-zero (0x010D and the item);
/// 4. `lastResortKP` not empty (0x0109);
/// 5. `inbox` has no rule beyond its CE maximum;
/// 6. `expiresAt` non-zero (0x010D);
/// 7. with an `authRef`, `expectedVersion` at least 1 (0x0109): a session
///    key never creates.
///
/// Step 1 has held `suites` strictly ascending (0x010C) and within 4,
/// `lastResortKP` within 3,072 bytes and `inbox` within 128 (0x0109).
pub fn check_set(o: &MlsDeviceSet, h: &TxHeader) -> Result<(), Reject> {
    let session = h.auth_ref != ZERO32;
    if o.key_id == ZERO32 {
        return Err(rule(1, 0));
    }
    if session && o.key_id != h.key_id {
        return Err(Reject::field(codes::NAMESPACE_NOT_OWN, 1, 0));
    }
    if !crate::sig::is_enrollable_ed25519_key(&o.mls_sig_key) {
        return Err(rule(2, 0));
    }
    if o.suites.is_empty() {
        return Err(bound(3));
    }
    if let Some(i) = o.suites.iter().position(|s| *s == 0) {
        return Err(rule(3, i as u32 + 1));
    }
    if o.last_resort_kp.is_empty() {
        return Err(bound(4));
    }
    if o.expires_at == 0 {
        return Err(rule(6, 0));
    }
    if session && o.expected_version == 0 {
        return Err(bound(7));
    }
    Ok(())
}

/// MLS_DEVICE_REMOVE's step 6, in field order (lines 26299-26301 at
/// the reference):
/// `keyId` non-zero (0x010D, field 1); with an `authRef`, the header's
/// `keyId` (0x020E, field 1): a key removes only its own record;
/// `expectedVersion` at least 1 (0x0109, field 2).
pub fn check_remove(o: &MlsDeviceRemove, h: &TxHeader) -> Result<(), Reject> {
    if o.key_id == ZERO32 {
        return Err(rule(1, 0));
    }
    if h.auth_ref != ZERO32 && o.key_id != h.key_id {
        return Err(Reject::field(codes::NAMESPACE_NOT_OWN, 1, 0));
    }
    if o.expected_version == 0 {
        return Err(bound(2));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::keccak256;
    use crate::ops::Op;
    use crate::schema::registry;

    /// The Ed25519 base point: strict, and of prime order.
    const BASE: B32 = [
        0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    ];
    const KEY: B32 = [0x5a; 32];

    fn set() -> MlsDeviceSet {
        MlsDeviceSet {
            key_id: KEY,
            mls_sig_key: BASE,
            suites: vec![0x004E],
            last_resort_kp: vec![7; 2_772],
            inbox: vec![1; 32],
            expires_at: 1_000,
            expected_version: 0,
        }
    }

    fn wallet() -> TxHeader {
        TxHeader { principal: [1; 32], key_type: 1, key_id: [2; 32], ..TxHeader::default() }
    }

    fn session() -> TxHeader {
        TxHeader { principal: [1; 32], key_type: 2, key_id: KEY, auth_ref: [3; 32], ..TxHeader::default() }
    }

    #[test]
    fn open_adds_both_once() {
        let mut d = Definition::later().clone();
        let before = d.clone();
        open(&mut d);
        let again = d.clone();
        open(&mut d);
        assert_eq!(d, again, "a second open changes nothing");
        for c in OPS {
            assert!(d.runs(c, 1) && !before.runs(c, 1), "0x{c:04X}");
            assert!(!d.wallet_only_ops.contains(&c), "0x{c:04X}: a session key signs it");
            assert!(!d.principal_zero_ops.contains(&c), "0x{c:04X}: principal p only");
        }
        assert!(d.grant_ops.contains(&code::MLS_DEVICE_SET) && !d.grant_ops.contains(&code::MLS_DEVICE_REMOVE));
        assert_eq!(d.ops.len(), before.ops.len() + 2);
        assert_eq!(d.grant_ops.len(), before.grant_ops.len() + 1);
        // Nothing else of the definition moves.
        let back = Definition { ops: before.ops.clone(), grant_ops: before.grant_ops.clone(), ..d.clone() };
        assert_eq!(back, before);
        assert!(entry_params().is_empty(), "no schedule key");
    }

    /// The gate reads the operation, never a version number: the
    /// champions' rule set at rule version 17 (`Rules::champions_preview`),
    /// raised to rule version 18, has no devices until `open` puts them
    /// in, and with them only the definition moves.
    #[test]
    fn the_gate_reads_the_operation() {
        let r17 = Rules::champions_preview([1; 32]);
        let at18 = Rules { version: RULE_VERSION, ..r17.clone() };
        let with = opened(at18.clone());
        assert!(with.devices() && with.runs(code::MLS_DEVICE_SET, 1) && with.runs(code::MLS_DEVICE_REMOVE, 1));
        assert!(!r17.devices() && !at18.devices());
        assert!(!Rules::ptdh_preview([1; 32]).devices() && !Rules::v1([1; 32]).devices());
        // Only the definition moved: every value is rule version 17's.
        let mut back = with.clone();
        back.define(&Definition::of(&at18));
        assert_eq!(back, at18);
        // Row 18 opens it, and the switch keeps it; no row before does.
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let d = crate::versions::definition(v).unwrap();
            let open = v >= RULE_VERSION;
            assert!(OPS.iter().all(|c| d.runs(*c, 1) == open), "rule version {v}");
        }
    }

    #[test]
    fn the_sizes() {
        assert_eq!((VALUE_MAX_BYTES, RECORD_MAX_BYTES), (3_269, 3_399));
        assert_eq!(LIFETIME_MS, 7_776_000_000);
    }

    #[test]
    fn step_6_in_field_order() {
        let (w, s) = (wallet(), session());
        assert_eq!(check_set(&set(), &w), Ok(()));
        assert_eq!(check_set(&MlsDeviceSet { inbox: vec![], ..set() }, &w), Ok(()), "an empty inbox");
        let fault = |o: MlsDeviceSet, h: &TxHeader| check_set(&o, h).unwrap_err();
        assert_eq!(fault(MlsDeviceSet { key_id: ZERO32, ..set() }, &w), Reject::field(codes::FIELD_RULE, 1, 0));
        assert_eq!(
            fault(MlsDeviceSet { key_id: [9; 32], expected_version: 1, ..set() }, &s),
            Reject::field(codes::NAMESPACE_NOT_OWN, 1, 0)
        );
        // The identity: of small order.
        let mut identity = [0u8; 32];
        identity[0] = 1;
        assert_eq!(fault(MlsDeviceSet { mls_sig_key: identity, ..set() }, &w), Reject::field(codes::FIELD_RULE, 2, 0));
        assert_eq!(fault(MlsDeviceSet { suites: vec![], ..set() }, &w), Reject::field(codes::FIELD_BOUND, 3, 0));
        assert_eq!(fault(MlsDeviceSet { suites: vec![0, 1], ..set() }, &w), Reject::field(codes::FIELD_RULE, 3, 1));
        assert_eq!(
            fault(MlsDeviceSet { last_resort_kp: vec![], ..set() }, &w),
            Reject::field(codes::FIELD_BOUND, 4, 0)
        );
        assert_eq!(fault(MlsDeviceSet { expires_at: 0, ..set() }, &w), Reject::field(codes::FIELD_RULE, 6, 0));
        assert_eq!(fault(set(), &s), Reject::field(codes::FIELD_BOUND, 7, 0), "a session key never creates");
        assert_eq!(check_set(&MlsDeviceSet { expected_version: 1, ..set() }, &s), Ok(()));
        // The order: keyId before the key before the suites.
        assert_eq!(
            fault(MlsDeviceSet { key_id: ZERO32, mls_sig_key: identity, suites: vec![], ..set() }, &w),
            Reject::field(codes::FIELD_RULE, 1, 0)
        );
        let rm = |key_id, expected_version| MlsDeviceRemove { key_id, expected_version };
        assert_eq!(check_remove(&rm(KEY, 1), &w), Ok(()));
        assert_eq!(check_remove(&rm(KEY, 1), &s), Ok(()));
        assert_eq!(check_remove(&rm(ZERO32, 1), &w), Err(Reject::field(codes::FIELD_RULE, 1, 0)));
        assert_eq!(check_remove(&rm([9; 32], 1), &s), Err(Reject::field(codes::NAMESPACE_NOT_OWN, 1, 0)));
        assert_eq!(check_remove(&rm(KEY, 0), &w), Err(Reject::field(codes::FIELD_BOUND, 2, 0)));
    }

    /// The section's EIP-712 types (its "EIP-712" paragraph, lines
    /// 26612-26619), and the body round trip through
    /// the schema.
    #[test]
    fn the_eip712_types_and_the_bodies() {
        let r = registry();
        for (c, primary, body) in [
            (
                code::MLS_DEVICE_SET,
                "MlsDeviceSet",
                "MlsDeviceSetBody(bytes32 keyId,bytes32 mlsSigKey,uint16[] suites,bytes lastResortKP,bytes inbox,\
                 uint64 expiresAt,uint32 expectedVersion)",
            ),
            (code::MLS_DEVICE_REMOVE, "MlsDeviceRemove", "MlsDeviceRemoveBody(bytes32 keyId,uint32 expectedVersion)"),
        ] {
            assert_eq!(r.primary_type(c, 1), Some(primary), "0x{c:04X}");
            assert_eq!(r.encode_type(&format!("{primary}Body")), body, "0x{c:04X}");
            assert_eq!(r.type_hash(&format!("{primary}Body")), keccak256(body.as_bytes()));
            assert!(r.encode_type(primary).starts_with(&format!("{primary}(TxHeader header,{primary}Body body)")));
        }
        assert_eq!(
            (r.op(code::MLS_DEVICE_SET).unwrap().name, r.op(code::MLS_DEVICE_REMOVE).unwrap().name),
            ("MLS_DEVICE_SET", "MLS_DEVICE_REMOVE")
        );
        let op = Op::MlsDeviceSet(set());
        assert_eq!(Op::from_value(code::MLS_DEVICE_SET, &op.to_value()), Some(op.clone()));
        assert_eq!(op.code(), code::MLS_DEVICE_SET);
        let rm = Op::MlsDeviceRemove(MlsDeviceRemove { key_id: KEY, expected_version: 3 });
        assert_eq!(Op::from_value(code::MLS_DEVICE_REMOVE, &rm.to_value()), Some(rm));
    }
}
