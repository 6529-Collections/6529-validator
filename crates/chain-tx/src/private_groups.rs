//! Private groups (P61, "Private groups"), which open at rule version 18
//! (`RULE_VERSION`): what
//! PRIVATE_GROUP_CREATE, KEY_EPOCH_COMMIT, KEY_EPOCH_PROPOSAL,
//! KEY_EPOCH_REPAIR, PRIVATE_GROUP_RESTART and
//! PRIVATE_GROUP_PAYER_SET put in a rule version's definition (`open`),
//! their bodies and step-6 rules, key type 4's step 5 (the key-epoch
//! envelope), the section's constants and its prices. The chain orders one
//! 32-byte fingerprint of each MLS key change of a private wave's group;
//! the bytes travel on the relays (TQ-C8). The handlers, the key-epoch
//! envelope's steps 8 and 9 and the records are chain-exec's.
//!
//! - **Operations**, each at opVersion 1: 0x0510 to 0x0515.
//! - **Key type 4, GROUP_EPOCH** (1.2, 1.3 rows 3, 4 and 11, 1.4): the
//!   group's epoch key, Ed25519, signs KEY_EPOCH_COMMIT and
//!   KEY_EPOCH_PROPOSAL of its own group and nothing else. Its principal
//!   is the group handle g, its nonce the group's epoch, and the group's
//!   payer pays. `open` adds 4 to the key types; `key_type_allowed` holds
//!   it to those two operations (0x0204), and holds KEY_EPOCH_PROPOSAL to
//!   it alone.
//! - **The wallet's operations.** 0x0510, 0x0513, 0x0514, 0x0515 and
//!   KEY_EPOCH_COMMIT's joiner form are a bound wallet's: `open` lists all
//!   six as wallet-only, so a session key fails 0x020D at step 5, and no
//!   grant lists them.
//! - **No schedule key.** Every limit is a constant of the rule version
//!   (`MAX_COMMITS_PER_HOUR` and the rest); `entry_params` is empty.
//! - **Gate**: a rule set **has private groups** when it accepts opType
//!   0x0511 (`Rules::private_groups`). Key type 4, the key-epoch envelope
//!   and the mempool's key-epoch slots read that, never a version number.
//! - `minTxRuleVersion` stays: the rule version only admits what earlier
//!   ones refused.

use crate::codes::{self, Reject};
use crate::envelope::SignedTx;
use crate::hash::{B32, ZERO32};
use crate::header::ROLE_SIGNER;
use crate::ops::{code, Op};
use crate::params::Param;
use crate::rules::Rules;
use crate::schema::Value;
use crate::versions::Definition;
use crate::wave_ops::{body, BodyField};
use crate::work::Prices;

/// The rule version that brings private groups onto the chain: P61's
/// "Private groups" opens them at the rule version its openings name
/// (the network's openings.py, `PGROUPS_FROM`), and this number moves with
/// it if they wait for a later one. No rule reads it: the gate is the rule
/// set's operations (`Rules::private_groups`). The row that opens them
/// calls `open` over the definition before it, and the tests compose
/// them at this number (`opened`).
pub const RULE_VERSION: u32 = 18;

/// The six operations, in the order `open` adds them.
pub const OPS: [u16; 6] = [
    code::PRIVATE_GROUP_CREATE,
    code::KEY_EPOCH_COMMIT,
    code::KEY_EPOCH_PROPOSAL,
    code::KEY_EPOCH_REPAIR,
    code::PRIVATE_GROUP_RESTART,
    code::PRIVATE_GROUP_PAYER_SET,
];

/// The operations the epoch key signs (1.3 row 3): KEY_EPOCH_COMMIT, which
/// a wallet also signs in its joiner form, and KEY_EPOCH_PROPOSAL.
pub const EPOCH_KEY_OPS: [u16; 2] = [code::KEY_EPOCH_COMMIT, code::KEY_EPOCH_PROPOSAL];

/// Key type 4, GROUP_EPOCH (P28 §7.8, 9.3).
pub const KEY_TYPE_EPOCH: u8 = 4;

/// The registry numbers that P61 assigns to private groups (9.3): its
/// operations, its codes and its two new families. P31's KeyEpoch,
/// PrivateGroup and ProposalEntry families, the group handle's object kind
/// 0x0509 (PrivateGroup's family, P40 3.5) and key type 4 (P28 7.8) are
/// assigned already.
pub const NUMBERS: [(&str, u16); 26] = [
    ("opType", 0x0510),
    ("opType", 0x0511),
    ("opType", 0x0512),
    ("opType", 0x0513),
    ("opType", 0x0514),
    ("opType", 0x0515),
    ("error", 0x2510),
    ("error", 0x2511),
    ("error", 0x2512),
    ("error", 0x2513),
    ("error", 0x2514),
    ("error", 0x2515),
    ("error", 0x2516),
    ("error", 0x2517),
    ("error", 0x2518),
    ("error", 0x2519),
    ("error", 0x251A),
    ("error", 0x251B),
    ("error", 0x251C),
    ("error", 0x251D),
    ("error", 0x251E),
    ("error", 0x251F),
    ("error", 0x2520),
    ("error", 0x2521),
    ("family", 0x050C),
    ("family", 0x050D),
];

// ------------------------------------------------------------- constants

/// MAX_COMMITS_PER_HOUR: commits a group takes in one tumbling window of
/// an hour, joiner commits included. Proposals have their own bound.
pub const MAX_COMMITS_PER_HOUR: u16 = 12;
/// MAX_PROPOSALS_PER_EPOCH.
pub const MAX_PROPOSALS_PER_EPOCH: u16 = 8;
/// W_FINAL: a KeyEpoch record is FINAL once the block's time is this long
/// after its inclusion; also each identity's repair and join mark.
pub const W_FINAL: u64 = 3_600_000;
/// T_EXCL: a repairer's exclusive time, and the restart rate.
pub const T_EXCL: u64 = 900_000;
/// REF_MAX_AGE: the most `slotStart(s) - slotStart(refSlot)` may be.
///
/// It is time, not slots, while the mempool's hold (3.2's `holdMs`, plus a
/// wait of up to `holdRandomWaitMs`) is a share of the slot. A key-epoch
/// entry drafted at the head, its refSlot the head's slot, is proposable
/// at a node only once its hold has passed, and valid only in blocks whose
/// window still admits its refSlot. So its liveness needs
/// `holdMs + holdRandomWaitMs + slotMs + LEAD_MS <= REF_MAX_AGE - slotMs`,
/// with one slot to read, sign and send and chain-node's proposer lead: on
/// the shipped chain's clock 20 + 20 + 30 + 2 = 72 s against 570 s, which
/// a test holds for every row. A clock of 240 s slots that keeps mainnet's
/// hold shares, as a devnet's does, fails it, 562 s against 360 s: an
/// entry lands only when its block's proposer holds it past its hold in
/// time, so a client sends it again.
pub const REF_MAX_AGE: u64 = 600_000;
/// REWIND_MAX: the deepest a repair rewinds, in epochs.
pub const REWIND_MAX: u32 = 24;
/// KEEP: the KeyEpoch records a group holds at most.
pub const KEEP: u32 = 25;
/// The tumbling window's length.
pub const HOUR_MS: u64 = 3_600_000;
/// A cycle day.
pub const DAY_MS: u64 = 86_400_000;
/// The key-epoch nonce's most, so epoch n + 1 fits a uint32: 2^32 - 2.
pub const NONCE_MAX: u64 = u32::MAX as u64 - 1;
/// `payUntilMs` is at most this long after the block's time: 365 days.
pub const PAY_MAX_MS: u64 = 365 * DAY_MS;

/// `PrivateGroup.class`.
pub const INVITE: u8 = 1;
pub const RULE: u8 = 2;
/// `PrivateGroup.disclosure` (P35's `rosterDisclosure`).
pub const SEALED: u8 = 1;
pub const PUBLIC: u8 = 2;
/// `PrivateGroup.keySource`.
pub const EXPORTER: u8 = 1;
pub const REPAIR: u8 = 2;
/// `PrivateGroup.status`.
pub const ACTIVE: u8 = 1;
pub const RESTARTED: u8 = 2;
/// `KeyEpoch.status`.
pub const PENDING: u8 = 1;
pub const REPAIRED: u8 = 2;
/// KEY_EPOCH_REPAIR's `cause`: it changes no check.
pub const CAUSE_INVALID: u8 = 1;
pub const CAUSE_ABSENT: u8 = 2;

// ------------------------------------------------------------------ bodies

body! {
    /// PRIVATE_GROUP_CREATE's body (opType 0x0510): a wave's group at epoch
    /// 0, its signer the group's payer.
    PrivateGroupCreate {
        wave_id: B32 = "waveId",
        /// 1 INVITE, 2 RULE.
        class: u8 = "class",
        /// 1 SEALED, 2 PUBLIC.
        disclosure: u8 = "disclosure",
        /// pub(K_0), the epoch key's public half.
        commit_key: B32 = "commitKey",
        /// pub(inbox_0), X25519.
        inbox_key: B32 = "inboxKey",
        relay: B32 = "relay",
        /// The payer's day cap, in the currency in force.
        day_cap: u128 = "dayCap",
        /// When the payer stops paying: after the block's time, at most
        /// 365 days on.
        pay_until_ms: u64 = "payUntilMs",
    }
}

body! {
    /// KEY_EPOCH_COMMIT's body (opType 0x0511): the fingerprint of the one
    /// MLS commit that moves group g from epoch n to n + 1, and epoch n +
    /// 1's keys.
    KeyEpochCommit {
        g: B32 = "g",
        n: u32 = "n",
        ref_slot: u64 = "refSlot",
        /// keccak256 of the wrapped, padded commit.
        entry_hash: B32 = "entryHash",
        epoch_commitment: B32 = "epochCommitment",
        next_key: B32 = "nextKey",
        next_inbox: B32 = "nextInbox",
        next_relay: B32 = "nextRelay",
    }
}

body! {
    /// KEY_EPOCH_PROPOSAL's body (opType 0x0512): the fingerprint of a
    /// wrapped MLS proposal for epoch n.
    KeyEpochProposal {
        g: B32 = "g",
        n: u32 = "n",
        index: u16 = "index",
        entry_hash: B32 = "entryHash",
    }
}

body! {
    /// KEY_EPOCH_REPAIR's body (opType 0x0513): group g rewound to epoch m,
    /// its key the repairer's.
    KeyEpochRepair {
        g: B32 = "g",
        m: u32 = "m",
        new_key: B32 = "newKey",
        /// 1 INVALID, 2 ABSENT.
        cause: u8 = "cause",
    }
}

body! {
    /// PRIVATE_GROUP_RESTART's body (opType 0x0514): group g retired, and
    /// its successor as PRIVATE_GROUP_CREATE writes a group.
    PrivateGroupRestart {
        g: B32 = "g",
        expected_epoch: u32 = "expectedEpoch",
        expected_policy_version: u32 = "expectedPolicyVersion",
        class: u8 = "class",
        disclosure: u8 = "disclosure",
        commit_key: B32 = "commitKey",
        inbox_key: B32 = "inboxKey",
        relay: B32 = "relay",
        day_cap: u128 = "dayCap",
        pay_until_ms: u64 = "payUntilMs",
    }
}

body! {
    /// PRIVATE_GROUP_PAYER_SET's body (opType 0x0515): the payer's own cap
    /// and end date, or a manager's take-over.
    PrivateGroupPayerSet {
        g: B32 = "g",
        day_cap: u128 = "dayCap",
        pay_until_ms: u64 = "payUntilMs",
    }
}

// -------------------------------------------------------------- definition

/// Puts private groups into `d`, over the definition of the rule version
/// before `RULE_VERSION`: the six operations at opVersion 1, each
/// wallet-only (a session key fails 0x020D; no grant lists one), and key
/// type 4, which `key_type_allowed` holds to KEY_EPOCH_COMMIT and
/// KEY_EPOCH_PROPOSAL. Adding them twice changes nothing.
pub fn open(d: &mut Definition) {
    for c in OPS {
        if !d.ops.contains(&(c, 1)) {
            d.ops.push((c, 1));
        }
        if !d.wallet_only_ops.contains(&c) {
            d.wallet_only_ops.push(c);
        }
    }
    if !d.key_types.contains(&KEY_TYPE_EPOCH) {
        d.key_types.push(KEY_TYPE_EPOCH);
    }
}

/// The rule version's entry params (3.3): none. It registers no key and
/// its entry sets none.
pub fn entry_params() -> Vec<Param> {
    Vec::new()
}

/// `r` with `open` put in force over its definition, whose price table it
/// keeps; its rule version and values stay as they were. A test composes
/// `RULE_VERSION` with it over the rule set before it. Test-only, as
/// `champion_keys::opened` is.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(mut r: Rules) -> Rules {
    let mut d = Definition::of(&r);
    open(&mut d);
    r.define(&d);
    r
}

/// A rule set with private groups, for tests: `Rules::ptdh_preview`'s
/// values and definition with rule version 9's passkey wallets (key types 5
/// and 6, which every rule set with private groups opens), the messaging
/// devices (`mls_devices::opened`) and this module's `open` over it. No
/// version number is read. Test-only.
#[cfg(any(test, feature = "test-clock"))]
pub fn preview(network_id: B32) -> Rules {
    let mut r = crate::mls_devices::opened(crate::rules::Rules::ptdh_preview(network_id));
    let mut d = Definition::of(&r);
    crate::passkeys::open(&mut d);
    open(&mut d);
    r.define(&d);
    r
}

// ------------------------------------------------ who signs under a policy

/// A wallet's operation's class under a wallet's version 2 policy (1.29;
/// "Who signs under a policy").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalletClass {
    /// The everyday rule, which a live lock stops.
    Everyday,
    /// The money rule.
    Money,
    /// The revoke exception: any one member that is not a helper, locked or
    /// not.
    Revoke,
}

/// The class of a wallet's operation of the section under a wallet's
/// version 2 policy, from the operation and its body alone: CREATE and
/// RESTART MONEY; PAYER_SET MONEY with a non-zero cap, the revoke exception
/// at cap 0, which only narrows a standing permission to spend; REPAIR and
/// KEY_EPOCH_COMMIT's joiner form EVERYDAY. `None` for any other operation,
/// KEY_EPOCH_PROPOSAL among them: no wallet signs it, as step 5 refuses
/// every key type but 4, and an epoch key's commit never reaches a policy.
pub fn wallet_class(op: &Op) -> Option<WalletClass> {
    Some(match op {
        Op::PrivateGroupCreate(_) | Op::PrivateGroupRestart(_) => WalletClass::Money,
        Op::PrivateGroupPayerSet(o) if o.day_cap == 0 => WalletClass::Revoke,
        Op::PrivateGroupPayerSet(_) => WalletClass::Money,
        Op::KeyEpochRepair(_) | Op::KeyEpochCommit(_) => WalletClass::Everyday,
        _ => return None,
    })
}

/// 1.29's "Safety transactions are never starved", from `RULE_VERSION`
/// (passkeys.py's `group_stop_free`): a PRIVATE_GROUP_PAYER_SET at cap 0
/// (`new_cap`) is free of the daily fee allowances, p's and W's, when step
/// 9 finds its group ACTIVE (`active`), the group's wave OPEN
/// (`wave_open`), the signer p the group's payer (`signer_is_payer`) and
/// the group's cap now (`cap_now`) non-zero. Such a stop cannot fail in its
/// handler, and only MONEY's signers end it, so state bounds it. Any other
/// cap-0 PAYER_SET counts as usual, a second stop among them. chain-exec's
/// `private_groups::safety_stop` reads the group and its wave for it.
pub fn group_stop_free(
    op_type: u16,
    new_cap: u128,
    active: bool,
    wave_open: bool,
    signer_is_payer: bool,
    cap_now: u128,
) -> bool {
    op_type == code::PRIVATE_GROUP_PAYER_SET && new_cap == 0 && active && wave_open && signer_is_payer && cap_now != 0
}

/// The class an identity's policy (1.9, 1.30) gives a wallet's operation of
/// the section: MONEY for CREATE, RESTART and a PAYER_SET with a non-zero
/// cap, each of which names a payer with a cap, a standing permission to
/// spend; `None` for the rest, which one bound wallet signs, PAYER_SET at
/// cap 0 among them.
pub fn identity_class(op: &Op) -> Option<u8> {
    match op {
        Op::PrivateGroupCreate(_) | Op::PrivateGroupRestart(_) => Some(crate::shared::class::MONEY),
        Op::PrivateGroupPayerSet(o) if o.day_cap != 0 => Some(crate::shared::class::MONEY),
        _ => None,
    }
}

// ---------------------------------------------------------------- step 5

/// 1.3's header row 3 under a rule set with private groups:
/// KEY_EPOCH_PROPOSAL takes key type 4 only; KEY_EPOCH_COMMIT 4, or for its
/// joiner form a wallet's key type: 1, and 5 or 6 where `rules` lists them
/// (rule version 9's passkey wallets, `envelope::wallet_key_type`); every
/// other operation anything but 4, the rule set's key types holding it to
/// the ones it lists as before. Any other is 0x0204, header field 3.
pub fn key_type_allowed(op_type: u16, key_type: u8, rules: &Rules) -> bool {
    match op_type {
        code::KEY_EPOCH_PROPOSAL => key_type == KEY_TYPE_EPOCH,
        code::KEY_EPOCH_COMMIT => key_type == KEY_TYPE_EPOCH || crate::envelope::wallet_key_type(key_type, rules),
        _ => key_type != KEY_TYPE_EPOCH,
    }
}

/// The key-epoch envelope's step 5 (stateless), in place of 1.3's rows for
/// key type 4, in the reference's order (`step5_epoch`), each with its
/// header field: `principal` non-zero (0x020C, 2); `authRef` absent,
/// `nonceLane` 0 and `nonce` at most 2^32 - 2 (0x010E, 5, 6 or 7); the
/// validity window (0x0304, 9); `ethRef` absent (0x010E, 10); `feeMode`
/// defined (0x010A, 11) and 3 (0x0309, 11); `sponsorRef` absent (0x010E,
/// 12); `tipPerRU` 0 (0x0213, 15); `maxWork` at least the bound B (0x1009,
/// 14) and at most `B + B div 10` and `maxTxWork` (0x030A, 14). The key
/// type, row 3, is `envelope::check_header`'s, before this. B is a
/// constant of the rule set's values, so this reads no state.
pub fn check_epoch_header(tx: &SignedTx, rules: &Rules) -> Result<(), Reject> {
    let h = &tx.header;
    if h.principal == ZERO32 {
        return Err(Reject::header(codes::PRE_IDENTITY_OP, 2));
    }
    if h.auth_ref != ZERO32 {
        return Err(Reject::header(codes::HEADER_RULE, 5));
    }
    if h.nonce_lane != 0 {
        return Err(Reject::header(codes::HEADER_RULE, 6));
    }
    if h.nonce > NONCE_MAX {
        return Err(Reject::header(codes::HEADER_RULE, 7));
    }
    if h.not_before >= h.expires_at || h.expires_at - h.not_before > rules.max_validity_ms {
        return Err(Reject::header(codes::VALIDITY_TOO_LONG, 9));
    }
    if h.has_eth_ref() {
        return Err(Reject::header(codes::HEADER_RULE, 10));
    }
    if h.fee_mode > 3 {
        return Err(Reject::header(codes::BAD_ENUM, 11));
    }
    if h.fee_mode != 3 {
        return Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11));
    }
    if h.sponsor_ref != ZERO32 {
        return Err(Reject::header(codes::HEADER_RULE, 12));
    }
    if h.tip_per_ru != 0 {
        return Err(Reject::header(codes::TIP_NEEDS_MONEY, 15));
    }
    let (least, most) = max_work_range(tx.op_type, rules).ok_or(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3))?;
    if h.max_work < least {
        return Err(Reject::header(codes::WORK_EXHAUSTED, 14));
    }
    if h.max_work > most {
        return Err(Reject::header(codes::WORK_TOO_HIGH, 14));
    }
    Ok(())
}

/// The key-epoch envelope's signature list (step 5): entry 0, role 0, key
/// type 4, a 64-byte `sig` and an empty proof, else 0x010F item 1; a second
/// entry 0x010F item 2.
pub fn check_epoch_signatures(tx: &SignedTx) -> Result<(), Reject> {
    let ok = tx.signatures.first().is_some_and(|s| {
        s.role == ROLE_SIGNER && s.key_type == KEY_TYPE_EPOCH && s.sig.len() == 64 && s.proof.is_empty()
    });
    if !ok {
        return Err(Reject::signatures(codes::SIGNATURE_LIST, 1));
    }
    if tx.signatures.len() > 1 {
        return Err(Reject::signatures(codes::SIGNATURE_LIST, 2));
    }
    Ok(())
}

/// The keyId of a group's key (1.3 row 4): `H("6529.KeyId.v1", uint8 4,
/// keccak256(commitKey))`, which step 8 checks.
pub fn epoch_key_id(commit_key: &B32) -> B32 {
    crate::ids::key_id(KEY_TYPE_EPOCH, commit_key)
}

// ---------------------------------------------------------------- step 6

fn rule(field: u32) -> Reject {
    Reject::field(codes::FIELD_RULE, field, 0)
}

fn enumerated(field: u32) -> Reject {
    Reject::field(codes::BAD_ENUM, field, 0)
}

/// A key a body installs (`commitKey`, `nextKey`, `newKey`) meets 1.4's
/// enrollment rule: a strict, canonical Ed25519 encoding of a point A with
/// [8]A not the identity. Anyone could sign for a small-order key.
pub fn strict_key(k: &B32) -> bool {
    crate::sig::is_enrollable_ed25519_key(k)
}

/// The group fields PRIVATE_GROUP_CREATE and PRIVATE_GROUP_RESTART share,
/// in field order from `first`, the body's number for `class`: `class` and
/// `disclosure` 1 or 2 (0x010A), PUBLIC only with RULE (0x010D on
/// `disclosure`), `commitKey` strict (0x010D), `inboxKey` and `relay`
/// non-zero (0x010D), `dayCap` at least 1 (0x0109).
fn check_group_fields(
    first: u32,
    class: u8,
    disclosure: u8,
    commit_key: &B32,
    inbox_key: &B32,
    relay: &B32,
    day_cap: u128,
) -> Result<(), Reject> {
    if !matches!(class, INVITE | RULE) {
        return Err(enumerated(first));
    }
    if !matches!(disclosure, SEALED | PUBLIC) {
        return Err(enumerated(first + 1));
    }
    if disclosure == PUBLIC && class != RULE {
        return Err(rule(first + 1));
    }
    if !strict_key(commit_key) {
        return Err(rule(first + 2));
    }
    if *inbox_key == ZERO32 {
        return Err(rule(first + 3));
    }
    if *relay == ZERO32 {
        return Err(rule(first + 4));
    }
    if day_cap == 0 {
        return Err(Reject::field(codes::FIELD_BOUND, first + 5, 0));
    }
    Ok(())
}

/// PRIVATE_GROUP_CREATE's step 6, in field order: `waveId` non-zero
/// (0x010D, 1), then the group fields 2 to 7. `payUntilMs` is a handler's
/// check, which reads the block's time.
pub fn check_create(o: &PrivateGroupCreate) -> Result<(), Reject> {
    if o.wave_id == ZERO32 {
        return Err(rule(1));
    }
    check_group_fields(2, o.class, o.disclosure, &o.commit_key, &o.inbox_key, &o.relay, o.day_cap)
}

/// KEY_EPOCH_COMMIT's step 6, both forms, in field order: `g` non-zero
/// (0x010D, 1); `n` at most 2^32 - 2, so n + 1 fits (0x0109, 2: the joiner
/// form's nonce is p's, so its body carries the bound); `entryHash` and
/// `epochCommitment` non-zero (0x010D, 4 and 5); `nextKey` strict (0x010D,
/// 6); `nextInbox` and `nextRelay` non-zero (0x010D, 7 and 8).
pub fn check_commit(o: &KeyEpochCommit) -> Result<(), Reject> {
    if o.g == ZERO32 {
        return Err(rule(1));
    }
    if u64::from(o.n) > NONCE_MAX {
        return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
    }
    if o.entry_hash == ZERO32 {
        return Err(rule(4));
    }
    if o.epoch_commitment == ZERO32 {
        return Err(rule(5));
    }
    if !strict_key(&o.next_key) {
        return Err(rule(6));
    }
    if o.next_inbox == ZERO32 {
        return Err(rule(7));
    }
    if o.next_relay == ZERO32 {
        return Err(rule(8));
    }
    Ok(())
}

/// KEY_EPOCH_PROPOSAL's step 6: `g` non-zero (0x010D, 1); `entryHash`
/// non-zero (0x010D, 4).
pub fn check_proposal(o: &KeyEpochProposal) -> Result<(), Reject> {
    if o.g == ZERO32 {
        return Err(rule(1));
    }
    if o.entry_hash == ZERO32 {
        return Err(rule(4));
    }
    Ok(())
}

/// KEY_EPOCH_REPAIR's step 6: `g` non-zero (0x010D, 1); `newKey` strict
/// (0x010D, 3); `cause` 1 or 2 (0x010A, 4).
pub fn check_repair(o: &KeyEpochRepair) -> Result<(), Reject> {
    if o.g == ZERO32 {
        return Err(rule(1));
    }
    if !strict_key(&o.new_key) {
        return Err(rule(3));
    }
    if !matches!(o.cause, CAUSE_INVALID | CAUSE_ABSENT) {
        return Err(enumerated(4));
    }
    Ok(())
}

/// PRIVATE_GROUP_RESTART's step 6: `g` non-zero (0x010D, 1), then
/// PRIVATE_GROUP_CREATE's group rules on fields 4 to 9.
pub fn check_restart(o: &PrivateGroupRestart) -> Result<(), Reject> {
    if o.g == ZERO32 {
        return Err(rule(1));
    }
    check_group_fields(4, o.class, o.disclosure, &o.commit_key, &o.inbox_key, &o.relay, o.day_cap)
}

/// PRIVATE_GROUP_PAYER_SET's step 6: `g` non-zero (0x010D, 1). A cap of 0
/// is the payer's stop; a manager's must be non-zero, which only the
/// handler, knowing the payer, can check.
pub fn check_payer_set(o: &PrivateGroupPayerSet) -> Result<(), Reject> {
    if o.g == ZERO32 {
        return Err(rule(1));
    }
    Ok(())
}

/// `payUntilMs` after the block's time `now_ms` and at most 365 days on,
/// never computing past 2^64: CREATE's field 8, RESTART's 10 and
/// PAYER_SET's 3, each 0x0109 in its handler.
pub fn pay_until_ok(pay_until_ms: u64, now_ms: u64) -> bool {
    now_ms < pay_until_ms && pay_until_ms - now_ms <= PAY_MAX_MS
}

// ------------------------------------------------------------------- times

/// The tumbling window after its roll at block time `now_ms`:
/// `(windowStartMs, commitsInWindow)`.
pub fn window_rolled(window_start_ms: u64, commits: u16, now_ms: u64) -> (u64, u16) {
    match now_ms >= window_start_ms.saturating_add(HOUR_MS) {
        true => (now_ms, 0),
        false => (window_start_ms, commits),
    }
}

/// Whether the window is full at `now_ms`: 12 commits within its hour.
pub fn window_full(window_start_ms: u64, commits: u16, now_ms: u64) -> bool {
    window_rolled(window_start_ms, commits, now_ms).1 >= MAX_COMMITS_PER_HOUR
}

/// `(day, daySpent)` after the day roll on day `today`.
pub fn day_rolled(day: u32, day_spent: u128, today: u32) -> (u32, u128) {
    match today > day {
        true => (today, 0),
        false => (day, day_spent),
    }
}

/// Whether a KeyEpoch record included at `included_ms` is FINAL at
/// `now_ms`.
pub fn is_final(included_ms: u64, now_ms: u64) -> bool {
    now_ms >= included_ms.saturating_add(W_FINAL)
}

/// An identity's hourly mark (a repair's or a joiner's): absent (0), or at
/// least W_FINAL old at `now_ms`.
pub fn mark_ok(last_ms: u64, now_ms: u64) -> bool {
    last_ms == 0 || now_ms >= last_ms.saturating_add(W_FINAL)
}

/// The reference slot's window on the block's slot clock (3.4): the
/// block's slot `slot`, and `oldest`, the first slot r with `slotStart(slot)
/// - slotStart(r) <= REF_MAX_AGE`. A `refSlot` passes when it is at least
/// `oldest` and below `slot`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RefSlots {
    pub slot: u64,
    pub oldest: u64,
}

impl RefSlots {
    /// The block at `slot` on schedule `sched`: `None` with no entry in
    /// force or past u64. slotStart rises with the slot, so `oldest` is the
    /// slot in progress at `slotStart(slot) - REF_MAX_AGE`, or the one
    /// after it when that slot started earlier; slot 0 before the first
    /// entry.
    pub fn at(sched: &crate::schedule::Schedule, slot: u64) -> Option<RefSlots> {
        let t = sched.slot_start_ms(slot)?;
        let floor = t.saturating_sub(REF_MAX_AGE);
        let oldest = match sched.slot_at_ms(floor) {
            None => 0,
            Some(r) if sched.slot_start_ms(r)? < floor => r.checked_add(1)?,
            Some(r) => r,
        };
        Some(RefSlots { slot, oldest })
    }

    /// The same on a clock of one entry, every slot `slot_ms` long, as the
    /// reference's vectors run it.
    pub fn uniform(slot: u64, slot_ms: u64) -> RefSlots {
        let back = REF_MAX_AGE.checked_div(slot_ms).unwrap_or(0);
        RefSlots { slot, oldest: slot.saturating_sub(back) }
    }

    /// Whether `ref_slot` is below the block's slot and within REF_MAX_AGE
    /// of it.
    pub fn admits(&self, ref_slot: u64) -> bool {
        (self.oldest..self.slot).contains(&ref_slot)
    }
}

// ------------------------------------------------------------------ prices

/// One row of 5.4's table for the section (rule version 7's method).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Row {
    Create,
    /// KEY_EPOCH_COMMIT signed by the epoch key.
    Commit,
    /// KEY_EPOCH_COMMIT's joiner form, a wallet's.
    Joiner,
    Proposal,
    Repair,
    Restart,
    PayerSet,
}

/// The records the epoch key's envelope reads, each priced present
/// whichever source pays: PrivateGroup, WavesImport, the wave, the payer's
/// Principal, `payerWallet`'s AddressBinding and both of the payer's
/// sources.
pub const EPOCH_ENVELOPE_RECORDS: u64 = 7;

/// The most records a commit's clean-up reads: the KeyEpoch record it
/// deletes and its 8 ProposalEntry rows.
pub const CLEANUP_MAX: u64 = 1 + MAX_PROPOSALS_PER_EPOCH as u64;

/// 1.15's membership tests at their worst (5.4, vector `membershipWorst`):
/// `isMember` 68 reads, `isManager` 69, 16 of them wallets.
pub const IS_MEMBER_MAX: u64 = 68;
pub const IS_MANAGER_MAX: u64 = 69;
pub const WALLETS_MAX: u64 = 16;

/// Each row's compute, an estimate on the 9 November basis.
pub const fn compute(row: Row) -> u64 {
    match row {
        Row::Create | Row::Restart => 20_000,
        Row::Commit | Row::Joiner | Row::Repair => 15_000,
        Row::Proposal | Row::PayerSet => 10_000,
    }
}

/// Each row's own reads in its fixed part, (present, absent).
pub const fn own_reads(row: Row) -> (u64, u64) {
    match row {
        // Wave present, WaveGroup absent.
        Row::Create => (1, 1),
        // KeyEpoch (g, n) and (g, n + 1).
        Row::Commit => (2, 0),
        // PrivateGroup, the wave, KeyEpoch (g, n) and (g, n + 1), GroupMark.
        Row::Joiner => (5, 0),
        // KeyEpoch (g, n).
        Row::Proposal => (1, 0),
        // PrivateGroup, the wave, GroupMark.
        Row::Repair => (3, 0),
        // PrivateGroup, the wave, WaveGroup.
        Row::Restart => (3, 0),
        // PrivateGroup, the wave.
        Row::PayerSet => (2, 0),
    }
}

/// The envelope a row's fixed part counts: the epoch key's seven reads, or
/// rule version 7's for a wallet of p (rule version 6's wallet envelope
/// and the WavesImport read, 25,700).
pub fn envelope(row: Row, p: &Prices) -> u64 {
    match row {
        Row::Commit | Row::Proposal => EPOCH_ENVELOPE_RECORDS * p.read(),
        _ => crate::work::V6Signer::Wallet.envelope(p.read(), p.absent()) + p.read(),
    }
}

/// A row's opWork when its handler starts (5.4's second column): the
/// envelope, its own reads and its compute. At 3,700 and 2,400: CREATE
/// 51,800, the epoch key's commit 48,300, the joiner's 59,200, PROPOSAL
/// 39,600, REPAIR 51,800, RESTART 56,800, PAYER_SET 43,100.
pub fn base(row: Row, p: &Prices) -> u64 {
    let (present, absent) = own_reads(row);
    envelope(row, p) + present * p.read() + absent * p.absent() + compute(row)
}

/// A row's admission opWork (5.4's third column): the fixed part, and at
/// their worst what it adds as it goes: the epoch key's entries the paying
/// wallet's policy read at its largest (`WALLET_POLICY_READ_MAX`, step 9's
/// reserve check, 1.29), a commit with its clean-up (a record and its 8
/// rows); the joiner's `isMember` and clean-up; a repair's `isManager`,
/// `isMember` past the wallets `isManager` read, its check-5 reads and 24
/// rewound records with 8 rows each; a restart's `isManager` and 25
/// records with 8 rows each; a payer change's `isManager`. At 3,700 a read:
/// CREATE 51,800, the epoch key's commit 129,840, the joiner's 344,100,
/// PROPOSAL 87,840, REPAIR 1,302,400, RESTART 1,144,600, PAYER_SET 298,400.
///
/// Its arithmetic, `base`'s and `envelope`'s are unchecked, and need not
/// be: every term is a price times a constant count, and no row's sum
/// passes 346 present reads (REPAIR's), 4 absent reads and 68,240 of
/// compute and the policy read, so nothing passes 2^64 until a price
/// passes 5 x 10^16. The compiled price tables are the only source of
/// `p`, and their prices are at most 3,700 a read and 2,400 an absent one
/// (`tests::the_prices_at_every_table`).
pub fn admission(row: Row, p: &Prices) -> u64 {
    let r = p.read();
    let rows = u64::from(MAX_PROPOSALS_PER_EPOCH);
    let policy = crate::wallet_rules::WALLET_POLICY_READ_MAX;
    let extra = match row {
        Row::Create => 0,
        Row::Proposal => policy,
        Row::Commit => CLEANUP_MAX * r + policy,
        Row::Joiner => (IS_MEMBER_MAX + CLEANUP_MAX) * r,
        Row::Repair => {
            let rewind = u64::from(REWIND_MAX);
            (IS_MANAGER_MAX + IS_MEMBER_MAX - WALLETS_MAX) * r + (1 + rewind + rewind * rows) * r
        }
        Row::Restart => (IS_MANAGER_MAX + u64::from(KEEP) * (1 + rows)) * r,
        Row::PayerSet => IS_MANAGER_MAX * r,
    };
    base(row, p) + extra
}

/// The records' sizes by 5.4 (4.1's key, value and 64), as chain-state's
/// families give them: PrivateGroup 460, KeyEpoch 221, ProposalEntry 148,
/// WaveGroup 134, GroupMark 150.
pub const PRIVATE_GROUP_BYTES: u64 = 460;
pub const KEY_EPOCH_BYTES: u64 = 221;
pub const PROPOSAL_ENTRY_BYTES: u64 = 148;
pub const WAVE_GROUP_BYTES: u64 = 134;
pub const GROUP_MARK_BYTES: u64 = 150;

/// A row's worst new state, bytes: CREATE a PrivateGroup, its KeyEpoch and
/// a WaveGroup; a commit a KeyEpoch, the joiner's a GroupMark more; a
/// proposal a ProposalEntry; a repair a GroupMark; a restart the
/// successor's PrivateGroup and KeyEpoch; a payer change none.
pub const fn new_state(row: Row) -> u64 {
    match row {
        Row::Create => PRIVATE_GROUP_BYTES + KEY_EPOCH_BYTES + WAVE_GROUP_BYTES,
        Row::Commit => KEY_EPOCH_BYTES,
        Row::Joiner => KEY_EPOCH_BYTES + GROUP_MARK_BYTES,
        Row::Proposal => PROPOSAL_ENTRY_BYTES,
        Row::Repair => GROUP_MARK_BYTES,
        Row::Restart => PRIVATE_GROUP_BYTES + KEY_EPOCH_BYTES,
        Row::PayerSet => 0,
    }
}

/// The row of a wallet-signed operation of the section; `None` for any
/// other operation. KEY_EPOCH_COMMIT here is its joiner form: the epoch
/// key's runs only in the key-epoch envelope.
pub fn wallet_row(op_type: u16) -> Option<Row> {
    Some(match op_type {
        code::PRIVATE_GROUP_CREATE => Row::Create,
        code::KEY_EPOCH_COMMIT => Row::Joiner,
        code::KEY_EPOCH_REPAIR => Row::Repair,
        code::PRIVATE_GROUP_RESTART => Row::Restart,
        code::PRIVATE_GROUP_PAYER_SET => Row::PayerSet,
        _ => return None,
    })
}

/// The row of an operation the epoch key signs; `None` for any other.
pub fn epoch_row(op_type: u16) -> Option<Row> {
    Some(match op_type {
        code::KEY_EPOCH_COMMIT => Row::Commit,
        code::KEY_EPOCH_PROPOSAL => Row::Proposal,
        _ => return None,
    })
}

/// The key-epoch bound B of an operation the epoch key signs: its
/// admission opWork, `sigWork` 20,000 and its effects' worst new state at
/// `stateRuPerByte`; the envelope writes none. At 50 RU a byte: a commit
/// 129,840 + 20,000 + 221 x 50 = 160,890, a proposal 87,840 + 20,000 + 148
/// x 50 = 115,240. `None` for any other operation.
pub fn epoch_bound(op_type: u16, rules: &Rules) -> Option<u64> {
    let row = epoch_row(op_type)?;
    admission(row, rules.prices())
        .checked_add(crate::work::ED25519_SIG_WORK)?
        .checked_add(new_state(row).checked_mul(u64::from(rules.state_ru_per_byte))?)
}

/// The `maxWork` the key-epoch envelope admits for an operation the epoch
/// key signs: from B up to `B + B div 10` and `maxTxWork`.
pub fn max_work_range(op_type: u16, rules: &Rules) -> Option<(u64, u64)> {
    let b = epoch_bound(op_type, rules)?;
    Some((b, b.checked_add(b / 10)?.min(rules.max_tx_work)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::keccak256;
    use crate::header::{SigEntry, TxHeader};
    use crate::ops::Op;
    use crate::rules::PriceTable;
    use crate::schema::registry;

    /// The Ed25519 base point: strict, and of prime order.
    const BASE_POINT: B32 = [
        0x58, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
        0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    ];

    /// The identity point: of small order.
    fn identity() -> B32 {
        let mut k = [0u8; 32];
        k[0] = 1;
        k
    }

    fn create() -> PrivateGroupCreate {
        PrivateGroupCreate {
            wave_id: [1; 32],
            class: RULE,
            disclosure: PUBLIC,
            commit_key: BASE_POINT,
            inbox_key: [2; 32],
            relay: [3; 32],
            day_cap: 1,
            pay_until_ms: 5,
        }
    }

    fn commit() -> KeyEpochCommit {
        KeyEpochCommit {
            g: [1; 32],
            n: 0,
            ref_slot: 1,
            entry_hash: [2; 32],
            epoch_commitment: [3; 32],
            next_key: BASE_POINT,
            next_inbox: [4; 32],
            next_relay: [5; 32],
        }
    }

    #[test]
    fn open_adds_everything_once() {
        let mut d = Definition::later().clone();
        crate::mls_devices::open(&mut d);
        let before = d.clone();
        open(&mut d);
        let again = d.clone();
        open(&mut d);
        assert_eq!(d, again, "a second open changes nothing");
        for c in OPS {
            assert!(d.runs(c, 1) && !before.runs(c, 1), "0x{c:04X}");
            assert!(d.wallet_only_ops.contains(&c), "0x{c:04X}: no session key signs it");
            assert!(!d.grant_ops.contains(&c), "0x{c:04X}: no grant lists it");
            assert!(!d.principal_zero_ops.contains(&c), "0x{c:04X}: principal p or g only");
        }
        assert_eq!(d.ops.len(), before.ops.len() + 6);
        assert!(d.key_types.contains(&KEY_TYPE_EPOCH) && !before.key_types.contains(&KEY_TYPE_EPOCH));
        // Nothing else of the definition moves.
        let back = Definition {
            ops: before.ops.clone(),
            wallet_only_ops: before.wallet_only_ops.clone(),
            key_types: before.key_types.clone(),
            ..d.clone()
        };
        assert_eq!(back, before);
        assert!(entry_params().is_empty(), "no schedule key");
    }

    /// The rule version that opens them, and the composition its row
    /// makes: champion key creation's rule set, then `open` over it at
    /// `RULE_VERSION`, the price table kept. Row 18 of the table opens
    /// them and key type 4, without champion key creation, and the switch
    /// keeps them; no row before does, and no rule reads the number.
    #[test]
    fn they_open_at_rule_version_18_over_champion_key_creation() {
        assert_eq!(RULE_VERSION, 18);
        const { assert!(RULE_VERSION >= crate::champion_keys::RULE_VERSION) };
        let before = crate::champion_keys::opened(Rules::champions_preview([3; 32]));
        assert!(before.champion_keys() && !before.private_groups());
        let r = opened(Rules { version: RULE_VERSION, ..before.clone() });
        assert_eq!((r.version, &r.price_table), (RULE_VERSION, &before.price_table));
        assert!(r.private_groups() && r.champion_keys() && r.key_types.contains(&KEY_TYPE_EPOCH));
        for v in 1..=crate::rules::FIRST_CHAIN_SWITCH_RULE_VERSION {
            let d = crate::versions::definition(v).expect("a row");
            let open = v >= RULE_VERSION;
            assert!(OPS.iter().all(|c| d.runs(*c, 1) == open), "rule version {v}");
            assert_eq!(d.key_types.contains(&KEY_TYPE_EPOCH), open, "rule version {v}");
            assert_eq!(d.champion_keys, v >= 19, "rule version {v}");
        }
    }

    #[test]
    fn the_gate_reads_the_operation() {
        let with = preview([1; 32]);
        assert!(with.private_groups() && OPS.iter().all(|c| with.runs(*c, 1)));
        assert!(with.key_types.contains(&KEY_TYPE_EPOCH));
        assert!(!crate::mls_devices::opened(crate::rules::Rules::ptdh_preview([1; 32])).private_groups());
        assert!(!Rules::ptdh_preview([1; 32]).private_groups() && !Rules::v1([1; 32]).private_groups());
        assert!(!Rules::with_later_ops([1; 32]).private_groups());
        // Without private groups key type 4 is no key type at all.
        assert!(!Rules::ptdh_preview([1; 32]).key_types.contains(&KEY_TYPE_EPOCH));
    }

    /// `preview` without rule version 9's passkey wallets: key types 1, 2
    /// and 4.
    fn without_passkeys() -> Rules {
        let mut r = crate::mls_devices::opened(crate::rules::Rules::ptdh_preview([1; 32]));
        let mut d = Definition::of(&r);
        open(&mut d);
        r.define(&d);
        r
    }

    #[test]
    fn row_3_key_types() {
        let (plain, passkeys) = (without_passkeys(), preview([1; 32]));
        assert!(passkeys.key_types.contains(&5) && passkeys.key_types.contains(&6));
        assert!(!plain.key_types.contains(&5) && !plain.key_types.contains(&6));
        for r in [&plain, &passkeys] {
            for kt in 0..=7u8 {
                // A wallet's key type: 1, and 5 or 6 where the rule set
                // lists them.
                let wallet = kt == 1 || (matches!(kt, 5 | 6) && r.key_types.contains(&kt));
                assert_eq!(key_type_allowed(code::KEY_EPOCH_PROPOSAL, kt, r), kt == 4, "{kt}");
                assert_eq!(key_type_allowed(code::KEY_EPOCH_COMMIT, kt, r), kt == 4 || wallet, "{kt}");
                for c in [code::PRIVATE_GROUP_CREATE, code::KEY_EPOCH_REPAIR, code::BALANCE_TRANSFER, code::VOTE_SET] {
                    assert_eq!(key_type_allowed(c, kt, r), kt != 4, "0x{c:04X} {kt}");
                }
            }
        }
        // KEY_EPOCH_PROPOSAL is the epoch key's alone: no wallet signs it,
        // passkeys or not. The joiner's commit takes 5 and 6 only where the
        // rule set lists them.
        for kt in [1, 5, 6] {
            assert!(!key_type_allowed(code::KEY_EPOCH_PROPOSAL, kt, &passkeys), "{kt}");
            assert!(key_type_allowed(code::KEY_EPOCH_COMMIT, kt, &passkeys), "{kt}");
        }
        assert!(
            !key_type_allowed(code::KEY_EPOCH_COMMIT, 5, &plain)
                && !key_type_allowed(code::KEY_EPOCH_COMMIT, 6, &plain)
        );
    }

    /// Every number in the section is assigned. None remains behind a
    /// proposed operation once rule version 18 opens the section.
    #[test]
    fn the_claims_assign_every_private_group_number() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors/spec/claims-specs.tsv");
        let claims = std::fs::read_to_string(path).unwrap();
        let mut found = Vec::new();
        for line in claims.lines() {
            let c: Vec<_> = line.split('\t').collect();
            if c.get(4) == Some(&"Private groups") {
                assert_eq!(c[5], "assigned", "{line}");
                found.push((c[0], u16::from_str_radix(c[1].strip_prefix("0x").unwrap(), 16).unwrap()));
            }
        }
        let mut expected = NUMBERS;
        found.sort_unstable();
        expected.sort_unstable();
        assert_eq!(found, expected);
        for (space, number, gate) in crate::proposed::IN_USE {
            assert!(!NUMBERS.iter().any(|(s, n)| s == space && u32::from(*n) == *number));
            assert!(gate.0 != "opType" || !OPS.iter().any(|c| u32::from(*c) == gate.1));
        }
    }

    #[test]
    fn the_section_s_numbers() {
        assert_eq!(&NUMBERS[..6], &OPS.map(|c| ("opType", c))[..]);
        let errors: Vec<u16> = NUMBERS.iter().filter(|(s, _)| *s == "error").map(|(_, x)| *x).collect();
        assert_eq!(errors, (0x2510..=0x2521).collect::<Vec<u16>>());
        assert_eq!(&NUMBERS[24..], &[("family", 0x050C), ("family", 0x050D)]);
        // The group handle's object kind is PrivateGroup's family, assigned
        // with P40: no number of the section's own.
        assert_eq!(crate::ids::kind::PRIVATE_GROUP, 0x0509);
        assert!(!NUMBERS.iter().any(|(s, _)| *s == "objectKind"));
    }

    #[test]
    fn step_6_in_field_order() {
        assert_eq!(check_create(&create()), Ok(()));
        let f = |o: PrivateGroupCreate| check_create(&o).unwrap_err();
        assert_eq!(f(PrivateGroupCreate { wave_id: ZERO32, ..create() }), Reject::field(codes::FIELD_RULE, 1, 0));
        assert_eq!(f(PrivateGroupCreate { class: 3, ..create() }), Reject::field(codes::BAD_ENUM, 2, 0));
        assert_eq!(f(PrivateGroupCreate { disclosure: 0, ..create() }), Reject::field(codes::BAD_ENUM, 3, 0));
        assert_eq!(f(PrivateGroupCreate { class: INVITE, ..create() }), Reject::field(codes::FIELD_RULE, 3, 0));
        assert_eq!(check_create(&PrivateGroupCreate { class: INVITE, disclosure: SEALED, ..create() }), Ok(()));
        assert_eq!(
            f(PrivateGroupCreate { commit_key: identity(), ..create() }),
            Reject::field(codes::FIELD_RULE, 4, 0)
        );
        assert_eq!(f(PrivateGroupCreate { inbox_key: ZERO32, ..create() }), Reject::field(codes::FIELD_RULE, 5, 0));
        assert_eq!(f(PrivateGroupCreate { relay: ZERO32, ..create() }), Reject::field(codes::FIELD_RULE, 6, 0));
        assert_eq!(f(PrivateGroupCreate { day_cap: 0, ..create() }), Reject::field(codes::FIELD_BOUND, 7, 0));
        // The order: the wave before the class before the key.
        assert_eq!(
            f(PrivateGroupCreate { wave_id: ZERO32, class: 0, commit_key: identity(), ..create() }),
            Reject::field(codes::FIELD_RULE, 1, 0)
        );
        // RESTART's group fields are 4 to 9.
        let r = PrivateGroupRestart {
            g: [9; 32],
            expected_epoch: 0,
            expected_policy_version: 1,
            class: INVITE,
            disclosure: PUBLIC,
            commit_key: BASE_POINT,
            inbox_key: [2; 32],
            relay: [3; 32],
            day_cap: 0,
            pay_until_ms: 0,
        };
        assert_eq!(check_restart(&r), Err(Reject::field(codes::FIELD_RULE, 5, 0)));
        assert_eq!(check_restart(&PrivateGroupRestart { g: ZERO32, ..r.clone() }), Err(rule(1)));
        let r = PrivateGroupRestart { class: RULE, ..r };
        assert_eq!(check_restart(&r), Err(Reject::field(codes::FIELD_BOUND, 9, 0)));
        assert_eq!(check_restart(&PrivateGroupRestart { day_cap: 1, ..r }), Ok(()));
        // KEY_EPOCH_COMMIT.
        assert_eq!(check_commit(&commit()), Ok(()));
        let c = |o: KeyEpochCommit| check_commit(&o).unwrap_err();
        assert_eq!(c(KeyEpochCommit { g: ZERO32, ..commit() }), rule(1));
        assert_eq!(c(KeyEpochCommit { n: u32::MAX, ..commit() }), Reject::field(codes::FIELD_BOUND, 2, 0));
        assert_eq!(check_commit(&KeyEpochCommit { n: u32::MAX - 1, ..commit() }), Ok(()));
        assert_eq!(c(KeyEpochCommit { entry_hash: ZERO32, ..commit() }), rule(4));
        assert_eq!(c(KeyEpochCommit { epoch_commitment: ZERO32, ..commit() }), rule(5));
        assert_eq!(c(KeyEpochCommit { next_key: identity(), ..commit() }), rule(6));
        assert_eq!(c(KeyEpochCommit { next_inbox: ZERO32, ..commit() }), rule(7));
        assert_eq!(c(KeyEpochCommit { next_relay: ZERO32, ..commit() }), rule(8));
        // KEY_EPOCH_PROPOSAL, KEY_EPOCH_REPAIR, PRIVATE_GROUP_PAYER_SET.
        let p = KeyEpochProposal { g: [1; 32], n: 3, index: 9, entry_hash: [2; 32] };
        assert_eq!(check_proposal(&p), Ok(()), "the index is a state check");
        assert_eq!(check_proposal(&KeyEpochProposal { g: ZERO32, ..p.clone() }), Err(rule(1)));
        assert_eq!(check_proposal(&KeyEpochProposal { entry_hash: ZERO32, ..p }), Err(rule(4)));
        let rp = KeyEpochRepair { g: [1; 32], m: 0, new_key: BASE_POINT, cause: CAUSE_ABSENT };
        assert_eq!(check_repair(&rp), Ok(()));
        assert_eq!(check_repair(&KeyEpochRepair { g: ZERO32, ..rp.clone() }), Err(rule(1)));
        assert_eq!(check_repair(&KeyEpochRepair { new_key: identity(), ..rp.clone() }), Err(rule(3)));
        assert_eq!(check_repair(&KeyEpochRepair { cause: 3, ..rp }), Err(enumerated(4)));
        let ps = PrivateGroupPayerSet { g: [1; 32], day_cap: 0, pay_until_ms: 0 };
        assert_eq!(check_payer_set(&ps), Ok(()));
        assert_eq!(check_payer_set(&PrivateGroupPayerSet { g: ZERO32, ..ps }), Err(rule(1)));
    }

    #[test]
    fn times() {
        assert_eq!(window_rolled(1_000, 12, 1_000 + HOUR_MS - 1), (1_000, 12));
        assert_eq!(window_rolled(1_000, 12, 1_000 + HOUR_MS), (1_000 + HOUR_MS, 0));
        assert!(window_full(1_000, 12, 1_000) && !window_full(1_000, 11, 1_000));
        assert_eq!(day_rolled(5, 9, 5), (5, 9));
        assert_eq!(day_rolled(5, 9, 6), (6, 0));
        assert!(is_final(10, 10 + W_FINAL) && !is_final(10, 9 + W_FINAL));
        assert!(mark_ok(0, 1) && mark_ok(10, 10 + W_FINAL) && !mark_ok(10, 9 + W_FINAL));
        assert!(pay_until_ok(11, 10) && !pay_until_ok(10, 10) && pay_until_ok(10 + PAY_MAX_MS, 10));
        assert!(!pay_until_ok(11 + PAY_MAX_MS, 10) && !pay_until_ok(5, 10));
        assert_eq!(PAY_MAX_MS, 31_536_000_000);
        // 30-second slots: 20 slots back.
        let r = RefSlots::uniform(1_037, 30_000);
        assert_eq!(r, RefSlots { slot: 1_037, oldest: 1_017 });
        assert!(r.admits(1_017) && r.admits(1_036) && !r.admits(1_016) && !r.admits(1_037));
        assert_eq!(RefSlots::uniform(3, 30_000).oldest, 0);
    }

    /// 5.4's rows at rule version 7's read prices: the section's price
    /// table, and the two bounds the key-epoch envelope admits.
    #[test]
    fn the_prices() {
        let rules = preview([1; 32]);
        let p = rules.prices();
        assert_eq!((p.read(), p.absent(), rules.state_ru_per_byte), (3_700, 2_400, 50));
        let rows = [Row::Create, Row::Commit, Row::Joiner, Row::Proposal, Row::Repair, Row::Restart, Row::PayerSet];
        assert_eq!(rows.map(|r| base(r, p)), [51_800, 48_300, 59_200, 39_600, 51_800, 56_800, 43_100]);
        assert_eq!(rows.map(|r| admission(r, p)), [51_800, 129_840, 344_100, 87_840, 1_302_400, 1_144_600, 298_400]);
        assert_eq!(rows.map(new_state), [815, 221, 371, 148, 150, 681, 0]);
        assert_eq!(epoch_bound(code::KEY_EPOCH_COMMIT, &rules), Some(160_890));
        assert_eq!(epoch_bound(code::KEY_EPOCH_PROPOSAL, &rules), Some(115_240));
        assert_eq!(max_work_range(code::KEY_EPOCH_COMMIT, &rules), Some((160_890, 176_979)));
        assert_eq!(max_work_range(code::KEY_EPOCH_PROPOSAL, &rules), Some((115_240, 126_764)));
        assert_eq!(epoch_bound(code::KEY_EPOCH_REPAIR, &rules), None);
        assert_eq!(wallet_row(code::KEY_EPOCH_COMMIT), Some(Row::Joiner));
        assert_eq!(wallet_row(code::KEY_EPOCH_PROPOSAL), None);
    }

    /// The rows at every compiled price table (rule version 1's, rule set
    /// L's and rule version 6's), where `admission`'s doc bounds them: each
    /// table's prices at most 3,700 a read and 2,400 an absent one; each
    /// row's envelope below its fixed part, at or below its admission
    /// opWork; and the largest admission REPAIR's 1,302,400, under rule
    /// version 1's and rule version 6's prices alike. The sums run with
    /// overflow checks in tests.
    #[test]
    fn the_prices_at_every_table() {
        let rows = [Row::Create, Row::Commit, Row::Joiner, Row::Proposal, Row::Repair, Row::Restart, Row::PayerSet];
        let mut largest = Vec::new();
        for table in [PriceTable::V1, PriceTable::L, PriceTable::W1] {
            let rules = Rules { price_table: table, ..preview([1; 32]) };
            let p = rules.prices();
            assert!(p.read() <= 3_700 && p.absent() <= 2_400, "{table:?}");
            for row in rows {
                let (e, b, a) = (envelope(row, p), base(row, p), admission(row, p));
                assert!(e < b && b <= a, "{table:?} {row:?}");
            }
            let most = rows.into_iter().max_by_key(|r| admission(*r, p)).unwrap();
            largest.push((table, most, admission(most, p)));
        }
        let at_l = admission(Row::Repair, Rules { price_table: PriceTable::L, ..preview([1; 32]) }.prices());
        assert_eq!(
            largest,
            [
                (PriceTable::V1, Row::Repair, 1_302_400),
                (PriceTable::L, Row::Repair, at_l),
                (PriceTable::W1, Row::Repair, 1_302_400),
            ]
        );
        assert!(at_l < 1_302_400);
    }

    fn epoch_tx(op: Op) -> SignedTx {
        let rules = preview([1; 32]);
        let (least, _) = max_work_range(op.code(), &rules).unwrap();
        SignedTx {
            network_id: rules.network_id,
            header: TxHeader {
                rule_version: rules.version,
                principal: [1; 32],
                key_type: KEY_TYPE_EPOCH,
                key_id: epoch_key_id(&BASE_POINT),
                nonce: 3,
                not_before: 1,
                expires_at: 2,
                fee_mode: 3,
                max_work: least,
                ..TxHeader::default()
            },
            op_type: op.code(),
            op_version: 1,
            body: op.to_value(),
            signatures: vec![SigEntry { role: ROLE_SIGNER, key_type: KEY_TYPE_EPOCH, sig: vec![0; 64], proof: vec![] }],
        }
    }

    /// The reference slot's window on a schedule's clock (`RefSlots::at`,
    /// what blocks and the mempool read) against the vectors' uniform clock
    /// (`uniform`). One entry: the same window at every slot, and near
    /// genesis it starts at slot 0. Across a change from 30 s to 10 s slots
    /// the window counts REF_MAX_AGE's time, not slots: 300 s after the
    /// change it reaches 10 slots of 30 s back; 1,000 slots on, 60 of 10 s.
    #[test]
    fn the_reference_slots_window_on_the_schedule() {
        use crate::schedule::{Entry, Schedule};
        let r = Rules::v1([5; 32]);
        let slot_ms = u64::from(r.slot_ms);
        assert_eq!(slot_ms, 30_000);
        let t0 = u64::from(r.issuance_start_day) * DAY_MS;
        let e0 = Entry::new(1, r.params(), 0, t0);
        let one = Schedule::new(vec![e0.clone()], [5; 32]);
        for slot in [0, 1, 5, 19, 20, 21, 1_000, 2_880] {
            assert_eq!(RefSlots::at(&one, slot), Some(RefSlots::uniform(slot, slot_ms)), "{slot}");
        }
        assert_eq!(RefSlots::at(&one, 5).map(|w| w.oldest), Some(0), "near genesis");
        assert!(RefSlots::at(&one, 21).unwrap().admits(1) && !RefSlots::at(&one, 21).unwrap().admits(0));
        let day_slots = DAY_MS / slot_ms;
        let e1 = Entry::new(1, vec![(0x0101, 10_000u32.to_be_bytes().to_vec())], day_slots, t0 + DAY_MS);
        let two = Schedule::new(vec![e0, e1], [5; 32]);
        let s = day_slots + 30;
        assert_eq!(RefSlots::at(&two, s), Some(RefSlots { slot: s, oldest: day_slots - 10 }));
        let s = day_slots + 1_000;
        assert_eq!(RefSlots::at(&two, s), Some(RefSlots::uniform(s, 10_000)));
    }

    /// chain-node's `driver::proposer::LEAD_MS`: a proposer builds its block
    /// this long before its slot starts. chain-tx does not depend on
    /// chain-node, so the figure is written here.
    const PROPOSER_LEAD_MS: u64 = 2_000;

    /// REF_MAX_AGE's liveness bound (its doc): a key-epoch entry drafted at
    /// the head is proposable everywhere before the last block that admits
    /// its refSlot.
    fn key_epoch_live(slot_ms: u64, hold_ms: u64, wait_ms: u64) -> bool {
        hold_ms + wait_ms + slot_ms + PROPOSER_LEAD_MS <= REF_MAX_AGE.saturating_sub(slot_ms)
    }

    /// The bound on the shipped chain's clock, rule version 1's values and
    /// every row of the first chain's table that sets `slotMs` (0x0101),
    /// `holdMs` (0x0301) or `holdRandomWaitMs` (0x030A): on mainnet
    /// 20 + 20 + 30 + 2 = 72 s against 570 s. A devnet's 240 s slot, its
    /// holds at mainnet's share of the slot (2/3 each), fails it by design,
    /// 160 + 160 + 240 + 2 = 562 s against 360 s, which is why the devnet
    /// case sends a key-epoch commit again when no block takes it. A rule
    /// change that breaks key-epoch liveness on the shipped clock fails
    /// here.
    #[test]
    fn a_key_epoch_entry_outlives_the_hold_on_the_shipped_clock() {
        let v1 = Rules::v1([1; 32]);
        let (mut slot, mut hold, mut wait) =
            (u64::from(v1.slot_ms), u64::from(v1.hold_ms), u64::from(v1.hold_random_wait_ms));
        assert_eq!((slot, hold, wait), (30_000, 20_000, 20_000));
        assert_eq!((hold + wait + slot + PROPOSER_LEAD_MS, REF_MAX_AGE - slot), (72_000, 570_000));
        assert!(key_epoch_live(slot, hold, wait), "rule version 1");
        let u32_of = |v: &[u8]| u64::from(u32::from_be_bytes(v.try_into().expect("a uint32")));
        for v in 2..=crate::versions::FIRST_CHAIN.len() as u32 {
            for (key, value) in crate::versions::entry_params(v).expect("a row's entry") {
                match key {
                    0x0101 => slot = u32_of(&value),
                    0x0301 => hold = u32_of(&value),
                    0x030A => wait = u32_of(&value),
                    _ => {}
                }
            }
            assert!(key_epoch_live(slot, hold, wait), "rule version {v}: {slot} ms slots, a {hold} + {wait} ms hold");
        }
        // A devnet's 240 s slot with mainnet's hold shares: fails by design.
        let share = |x: u64| x * 240_000 / 30_000;
        assert_eq!((share(20_000), share(20_000)), (160_000, 160_000));
        assert_eq!((160_000 + 160_000 + 240_000 + PROPOSER_LEAD_MS, REF_MAX_AGE - 240_000), (562_000, 360_000));
        assert!(!key_epoch_live(240_000, 160_000, 160_000));
    }

    /// With fee modes 1 and 2 open (rule version 11's fee sponsors, 1.34) a
    /// sponsor never pays an epoch key's entry: fee mode 3 alone (0x0309,
    /// header field 11) and no sponsorRef (0x010E, field 12), through the
    /// envelope's step 5 as through the key-epoch rows.
    #[test]
    fn sponsors_never_pay_an_epoch_key() {
        let mut rules = preview([1; 32]);
        let mut d = Definition::of(&rules);
        d.fee_modes = vec![1, 2, 3];
        rules.define(&d);
        assert_eq!(rules.fee_modes, [1, 2, 3]);
        let tx = epoch_tx(Op::KeyEpochCommit(Box::new(commit())));
        let step5 = |f: &dyn Fn(&mut TxHeader)| {
            let mut t = tx.clone();
            f(&mut t.header);
            crate::envelope::check_header(&t, &rules)
        };
        assert_eq!(step5(&|_| {}), Ok(()));
        for mode in [1, 2] {
            assert_eq!(step5(&|h| h.fee_mode = mode), Err(Reject::header(codes::FEE_MODE_NOT_ALLOWED, 11)), "{mode}");
        }
        assert_eq!(step5(&|h| h.sponsor_ref = [1; 32]), Err(Reject::header(codes::HEADER_RULE, 12)));
    }

    /// The key-epoch envelope's step 5, one fault each, in its order.
    #[test]
    fn the_epoch_header() {
        let rules = preview([1; 32]);
        let tx = epoch_tx(Op::KeyEpochCommit(Box::new(commit())));
        assert_eq!(check_epoch_header(&tx, &rules), Ok(()));
        assert_eq!(check_epoch_signatures(&tx), Ok(()));
        let with = |f: &dyn Fn(&mut TxHeader)| {
            let mut t = tx.clone();
            f(&mut t.header);
            check_epoch_header(&t, &rules)
        };
        let h = |c, n| Err(Reject::header(c, n));
        assert_eq!(with(&|h| h.principal = ZERO32), h(codes::PRE_IDENTITY_OP, 2));
        assert_eq!(with(&|h| h.auth_ref = [1; 32]), h(codes::HEADER_RULE, 5));
        assert_eq!(with(&|h| h.nonce_lane = 1), h(codes::HEADER_RULE, 6));
        assert_eq!(with(&|h| h.nonce = NONCE_MAX + 1), h(codes::HEADER_RULE, 7));
        assert_eq!(with(&|h| h.nonce = NONCE_MAX), Ok(()));
        assert_eq!(with(&|h| h.expires_at = 1), h(codes::VALIDITY_TOO_LONG, 9));
        assert_eq!(with(&|h| h.eth_ref_number = 1), h(codes::HEADER_RULE, 10));
        assert_eq!(with(&|h| h.fee_mode = 4), h(codes::BAD_ENUM, 11));
        assert_eq!(with(&|h| h.fee_mode = 2), h(codes::FEE_MODE_NOT_ALLOWED, 11));
        assert_eq!(with(&|h| h.fee_mode = 0), h(codes::FEE_MODE_NOT_ALLOWED, 11));
        assert_eq!(with(&|h| h.sponsor_ref = [1; 32]), h(codes::HEADER_RULE, 12));
        assert_eq!(with(&|h| h.tip_per_ru = 1), h(codes::TIP_NEEDS_MONEY, 15));
        assert_eq!(with(&|h| h.max_work = 160_889), h(codes::WORK_EXHAUSTED, 14));
        assert_eq!(with(&|h| h.max_work = 176_979), Ok(()));
        assert_eq!(with(&|h| h.max_work = 176_980), h(codes::WORK_TOO_HIGH, 14));
        // The order: the principal before the tip before the work.
        assert_eq!(
            with(&|h| {
                h.principal = ZERO32;
                h.tip_per_ru = 1;
                h.max_work = 0
            }),
            h(codes::PRE_IDENTITY_OP, 2)
        );
        // feeMode (field 11) before sponsorRef (12): a sponsor named in
        // another fee mode is refused for the mode.
        assert_eq!(
            with(&|h| {
                h.fee_mode = 2;
                h.sponsor_ref = [1; 32]
            }),
            h(codes::FEE_MODE_NOT_ALLOWED, 11)
        );
        assert_eq!(
            with(&|h| {
                h.fee_mode = 4;
                h.sponsor_ref = [1; 32]
            }),
            h(codes::BAD_ENUM, 11)
        );
        let sigs = |s: Vec<SigEntry>| check_epoch_signatures(&SignedTx { signatures: s, ..tx.clone() });
        let e = |role, key_type, len: usize, proof: Vec<u8>| SigEntry { role, key_type, sig: vec![0; len], proof };
        assert_eq!(sigs(vec![]), Err(Reject::signatures(codes::SIGNATURE_LIST, 1)));
        assert_eq!(sigs(vec![e(1, 4, 64, vec![])]), Err(Reject::signatures(codes::SIGNATURE_LIST, 1)));
        assert_eq!(sigs(vec![e(0, 2, 64, vec![])]), Err(Reject::signatures(codes::SIGNATURE_LIST, 1)));
        assert_eq!(sigs(vec![e(0, 4, 65, vec![])]), Err(Reject::signatures(codes::SIGNATURE_LIST, 1)));
        assert_eq!(sigs(vec![e(0, 4, 64, vec![1])]), Err(Reject::signatures(codes::SIGNATURE_LIST, 1)));
        assert_eq!(
            sigs(vec![e(0, 4, 64, vec![]), e(2, 1, 65, vec![])]),
            Err(Reject::signatures(codes::SIGNATURE_LIST, 2))
        );
    }

    /// The section's EIP-712 types (its "EIP-712" paragraph), and the body
    /// round trip through the schema.
    #[test]
    fn the_eip712_types_and_the_bodies() {
        let r = registry();
        for (c, primary, body) in [
            (
                code::PRIVATE_GROUP_CREATE,
                "PrivateGroupCreate",
                "PrivateGroupCreateBody(bytes32 waveId,uint8 class,uint8 disclosure,bytes32 commitKey,\
                 bytes32 inboxKey,bytes32 relay,uint128 dayCap,uint64 payUntilMs)",
            ),
            (
                code::KEY_EPOCH_COMMIT,
                "KeyEpochCommit",
                "KeyEpochCommitBody(bytes32 g,uint32 n,uint64 refSlot,bytes32 entryHash,bytes32 epochCommitment,\
                 bytes32 nextKey,bytes32 nextInbox,bytes32 nextRelay)",
            ),
            (
                code::KEY_EPOCH_PROPOSAL,
                "KeyEpochProposal",
                "KeyEpochProposalBody(bytes32 g,uint32 n,uint16 index,bytes32 entryHash)",
            ),
            (
                code::KEY_EPOCH_REPAIR,
                "KeyEpochRepair",
                "KeyEpochRepairBody(bytes32 g,uint32 m,bytes32 newKey,uint8 cause)",
            ),
            (
                code::PRIVATE_GROUP_RESTART,
                "PrivateGroupRestart",
                "PrivateGroupRestartBody(bytes32 g,uint32 expectedEpoch,uint32 expectedPolicyVersion,uint8 class,\
                 uint8 disclosure,bytes32 commitKey,bytes32 inboxKey,bytes32 relay,uint128 dayCap,uint64 payUntilMs)",
            ),
            (
                code::PRIVATE_GROUP_PAYER_SET,
                "PrivateGroupPayerSet",
                "PrivateGroupPayerSetBody(bytes32 g,uint128 dayCap,uint64 payUntilMs)",
            ),
        ] {
            assert_eq!(r.primary_type(c, 1), Some(primary), "0x{c:04X}");
            assert_eq!(r.encode_type(&format!("{primary}Body")), body, "0x{c:04X}");
            assert_eq!(r.type_hash(&format!("{primary}Body")), keccak256(body.as_bytes()));
            assert!(r.encode_type(primary).starts_with(&format!("{primary}(TxHeader header,{primary}Body body)")));
        }
        let bodies = [
            Op::PrivateGroupCreate(create()),
            Op::KeyEpochCommit(Box::new(commit())),
            Op::KeyEpochProposal(KeyEpochProposal { g: [1; 32], n: 2, index: 3, entry_hash: [4; 32] }),
            Op::KeyEpochRepair(KeyEpochRepair { g: [1; 32], m: 2, new_key: BASE_POINT, cause: 1 }),
            Op::PrivateGroupRestart(PrivateGroupRestart {
                g: [1; 32],
                expected_epoch: 2,
                expected_policy_version: 3,
                class: INVITE,
                disclosure: SEALED,
                commit_key: BASE_POINT,
                inbox_key: [4; 32],
                relay: [5; 32],
                day_cap: 6,
                pay_until_ms: 7,
            }),
            Op::PrivateGroupPayerSet(PrivateGroupPayerSet { g: [1; 32], day_cap: 2, pay_until_ms: 3 }),
        ];
        assert!(bodies.iter().map(Op::code).eq(OPS), "a body of each of the six operations");
        for op in bodies {
            assert_eq!(Op::from_value(op.code(), &op.to_value()), Some(op.clone()));
        }
        let names: Vec<&str> = OPS.iter().map(|c| r.op(*c).unwrap().name).collect();
        assert_eq!(
            names,
            [
                "PRIVATE_GROUP_CREATE",
                "KEY_EPOCH_COMMIT",
                "KEY_EPOCH_PROPOSAL",
                "KEY_EPOCH_REPAIR",
                "PRIVATE_GROUP_RESTART",
                "PRIVATE_GROUP_PAYER_SET"
            ]
        );
    }
}
