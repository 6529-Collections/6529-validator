//! The operation schemas as data, and the two encodings every schema has:
//! canonical encoding (CE, the network P28 §2.6) and EIP-712 (P28 §7.6).
//!
//! The tables are a port of P40's `operation-vectors.py`: every struct, its
//! fields in order, and each field's CE type with its schema maximum, with
//! the thirteen operations CHAIN-SPEC (P61) adds,
//! 1.9-1.12's nine, 1.13's AWARD_DELIVERY_SET and AWARD_CLAIM, and 5.7's
//! IDENTITY_KEEP and IDENTITY_LEAVE (`P61_OPS`). One
//! table drives encodeType, typeHash, hashStruct, the CE encoder and the
//! strict CE decoder, so the three can't drift apart. Typed bodies for the
//! operations the chain runs are in `ops.rs`.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use crate::codes::{self, Reject};
use crate::hash::{address_word, int_word, keccak256, keccak256_parts, uint_word, B32};

/// A CE type with its schema maximum (P28 §2.6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Ty {
    /// `uintN`, N in 8, 16, 32, 64, 128, or 256 for a value that fits in
    /// 128 bits (EIP-712 domains elsewhere; no chain schema uses it).
    Uint(u16),
    /// `intN`, two's complement, N in 8, 16, 32, 64, 128.
    Int(u16),
    Bool,
    /// 20 bytes.
    Address,
    /// `bytesN`, N from 1 to 32.
    BytesN(u8),
    /// `bytes` of at most this many bytes.
    Bytes(u32),
    /// `string` of at most this many bytes, UTF-8.
    Str(u32),
    /// `list<T>` of at most this many items.
    List(Box<Ty>, u32),
    /// `set<T>`: a list strictly ascending by encoded bytes.
    Set(Box<Ty>, u32),
    /// `optional<T>`: absent if and only if zero.
    Opt(Box<Ty>),
    /// A named struct of the registry.
    Struct(&'static str),
}

/// A decoded value. An optional holds its inner value directly, zero
/// meaning absent, as P28 §7.6 maps it to EIP-712.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Uint(u128),
    Int(i128),
    Bool(bool),
    /// `bytesN`, `address` and `bytes`.
    Bytes(Vec<u8>),
    Str(String),
    /// `list<T>` and `set<T>`.
    List(Vec<Value>),
    /// A struct's field values, in schema order.
    Struct(Vec<Value>),
}

impl Value {
    pub fn b32(v: &B32) -> Value {
        Value::Bytes(v.to_vec())
    }

    pub fn as_uint(&self) -> Option<u128> {
        match self {
            Value::Uint(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i128> {
        match self {
            Value::Int(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_b32(&self) -> Option<B32> {
        self.as_bytes()?.try_into().ok()
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Value::Str(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_list(&self) -> Option<&[Value]> {
        match self {
            Value::List(v) => Some(v),
            _ => None,
        }
    }

    pub fn as_struct(&self) -> Option<&[Value]> {
        match self {
            Value::Struct(v) => Some(v),
            _ => None,
        }
    }
}

/// A value that doesn't fit its type: the wrong shape, out of range, over
/// its maximum, or a set out of order. Encoding is for values this program
/// built, so this is a bug in the caller, never a verdict on a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EncodeError(pub String);

impl core::fmt::Display for EncodeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "value does not fit its schema: {}", self.0)
    }
}

impl std::error::Error for EncodeError {}

fn bad<T>(what: impl Into<String>) -> Result<T, EncodeError> {
    Err(EncodeError(what.into()))
}

/// A struct's fields, in order.
pub type Fields = Vec<(&'static str, Ty)>;

/// How an operation code is carried (P40 §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    /// A SignedTx envelope with an EIP-712 primary type.
    Envelope,
    /// A validator message (0x4002).
    ValidatorMessage,
    /// No native transaction.
    None,
}

/// One row of P40 §3.2.
#[derive(Clone, Debug)]
pub struct OpDef {
    pub code: u16,
    pub name: &'static str,
    /// The EIP-712 primary type of opVersion 1; its body is `<primary>Body`.
    /// For a variant body, the first case's.
    pub primary: Option<&'static str>,
    pub form: Form,
    /// A variant body's cases at opVersion 1, each with its primary type
    /// (SERVING_GRANT's, `SERVING_GRANT_CASES`); empty for every other
    /// operation.
    pub cases: &'static [(u16, &'static str)],
}

/// The struct and operation tables, with each struct's encodeType and
/// typeHash computed once.
pub struct Registry {
    structs: BTreeMap<&'static str, Fields>,
    encode_types: BTreeMap<&'static str, String>,
    type_hashes: BTreeMap<&'static str, B32>,
    ops: Vec<OpDef>,
}

/// The registry, built on first use.
pub fn registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| Registry::build(true, false))
}

/// Wire input without a verified rehearsal profile has only the historical
/// schemas. In particular, no operation version may select NETWORK structs.
pub(crate) fn wire_registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| Registry::build(false, false))
}

pub(crate) fn display_registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| Registry::build(false, true))
}

pub fn devnet_registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| {
        let mut structs = registry().structs.clone();
        let mut ops = registry().ops.clone();
        for (name, fields) in crate::devnet::nested() {
            assert!(structs.insert(name, fields).is_none(), "duplicate type {name}");
        }
        let rows = crate::devnet::ROWS.iter().chain(crate::devnet::ADDITIONS);
        for row in rows {
            let (code, name, primary) = (row.code, row.name, row.primary);
            assert!(!ops.iter().any(|op| op.code == code || op.name == name), "duplicate operation {name}");
            let body = body_name(primary);
            let fields = row.fields().expect("an admitted operation needs a schema");
            if matches!(code, 0x0d03 | 0x0d04) {
                assert_eq!(structs.get(body), Some(&fields), "different NETWORK form for {body}");
            } else {
                assert!(structs.insert(body, fields).is_none(), "duplicate body {body}");
            }
            assert!(
                structs.insert(primary, vec![("header", st("TxHeader")), ("body", st(body))]).is_none(),
                "duplicate type {primary}"
            );
            ops.push(OpDef { code, name, primary: Some(primary), form: Form::Envelope, cases: &[] });
        }
        ops.sort_by_key(|op| op.code);
        Registry::finish(structs, ops)
    })
}

fn u(n: u16) -> Ty {
    Ty::Uint(n)
}
fn i(n: u16) -> Ty {
    Ty::Int(n)
}
fn bn(n: u8) -> Ty {
    Ty::BytesN(n)
}
fn bytes(m: u32) -> Ty {
    Ty::Bytes(m)
}
fn string(m: u32) -> Ty {
    Ty::Str(m)
}
fn list(t: Ty, m: u32) -> Ty {
    Ty::List(Box::new(t), m)
}
fn set(t: Ty, m: u32) -> Ty {
    Ty::Set(Box::new(t), m)
}
fn opt(t: Ty) -> Ty {
    Ty::Opt(Box::new(t))
}
fn st(name: &'static str) -> Ty {
    Ty::Struct(name)
}

/// P40 §5.2: a content identifier is CE `bytes` of at most 64 bytes.
fn cid() -> Ty {
    bytes(64)
}

/// P40 §11.5 and P30 §7.2: one signed engine message with its signature.
pub const MAX_EVIDENCE_ITEM: u32 = 5120;

/// PAYOUT_SET's CE maximum of recipients (CHAIN-SPEC 1.11), which
/// PayoutRoute's lists share (4.3). A rule value (`maxPayoutRecipients`,
/// 32 in rule version 1) bounds a route further at step 6.
pub const MAX_PAYOUT_LIST: u32 = 64;

/// The operations CHAIN-SPEC (P61) 1.9-1.13 and 5.7 add to P40 §3.2's
/// table. Their schemas are P61's reference's, not P40's vector script's.
pub const P61_OPS: [u16; 15] = [
    0x0105, 0x0106, 0x0108, 0x0109, 0x010A, 0x010B, 0x010C, 0x010D, 0x010E, 0x010F, 0x0110, 0x0902, 0x0903, 0x0904,
    0x0905,
];

/// The operations rule version 6 adds (P61 1.14), from the identity
/// groups' reserved blocks: DELEGATION_SET and DELEGATION_REVOKE. P40's
/// vectors, which this crate pins, predate them.
pub const P61_V6_OPS: [u16; 2] = [0x0120, 0x0121];

/// The operations rule version 7 adds to P40 §3.2's table (P61 1.16):
/// POLL_CREATE, POLL_BALLOT_SET, SETTLEMENT_REQUEST and VOTE_RELEASE, the
/// catalogue's C.9 numbers. Their schemas are P61's; P40's vectors,
/// which this crate pins, predate them.
pub const P61_V7_OPS: [u16; 4] = [0x0607, 0x0608, 0x0609, 0x060A];

/// The operation submission edits add (P61, "Submission edits: rule
/// version 17"): SUBMISSION_EDIT, the
/// catalogue's C.9 number after DECISION_EXPORT_SET's. Its schema is P61's;
/// P40's vectors, which this crate pins, predate it.
pub const RV17_EDIT_OPS: [u16; 1] = [0x060C];

/// The operations the pTDH row adds (P65 section 10), in block 0x08:
/// PTDH_GRANT, PTDH_REVOKE, PTDH_END_SET and PTDH_RATE. Their
/// schemas are P65's; the vectors this crate pins predate them.
pub const P65_OPS: [u16; 4] = [0x0801, 0x0802, 0x0803, 0x0804];

/// The operations rule version 10's identity extras add
/// (`identity_extras`), from the identity groups' and P24's reserved
/// blocks: IDENTITY_EXIT, DELEGATION_MANAGER_SET,
/// DELEGATION_MANAGER_REVOKE, DELEGATION_RENOUNCE and HANDLE_RELEASE. The
/// vectors this crate pins predate them.
pub const P61_V9_OPS: [u16; 5] = [0x0112, 0x0122, 0x0123, 0x0124, 0x0130];

/// The profile statements' operations (D192, the catalogue's 0x0131 and
/// 0x0132, from P24's other identity operations' block):
/// PROFILE_STATEMENT_SET and PROFILE_STATEMENT_REMOVE. Their schemas are
/// the catalogue's; the vectors this crate pins predate them.
pub const STATEMENT_OPS: [u16; 2] = [0x0131, 0x0132];

/// The identity merges' operations (P61, "Identity merges: rule version
/// 10"), from the identity groups' reserved block: IDENTITY_MERGE and
/// IDENTITY_MERGE_STEP. Their schemas are the section's; the vectors this
/// crate pins predate them.
pub const MERGE_OPS: [u16; 2] = [0x0113, 0x0114];

/// The operations the AI row adds (P61 1.17), in 6529 AI's module 0x10:
/// PROVIDER_REGISTER, PROVIDER_UPDATE and SERVING_GRANT. Their schemas are
/// 6529 AI's docs/chain-transactions.md, P61 1.17 as revised;
/// the vectors this crate pins from the spec predate them.
pub const P_AI_OPS: [u16; 3] = [0x1004, 0x1005, 0x1009];

/// The operations the model list adds (6529 AI's part A), in module 0x10:
/// MODEL_REGISTER and MODEL_WITHDRAW. Their schemas are 6529 AI's
/// docs/chain-transactions-a.md (`ai_models`); the vectors this
/// crate pins from the spec predate them.
pub const P_AI_MODELS_OPS: [u16; 2] = [0x1001, 0x1002];

/// The operations 6529 AI's paid channels add (P61 "6529 AI's paid
/// channels: rule version 15"), in module 0x10: CHANNEL_OPEN, CHANNEL_CLAIM
/// and CHANNEL_CLOSE_COOP. Their schemas are the section's
/// (`ai_channels`); the vectors this crate pins from the spec predate them.
pub const P_AI_CHANNELS_OPS: [u16; 3] = [0x1010, 0x1012, 0x1013];

/// The operations founder-run champions add (P61 "Founder-run champions:
/// rule version 17"), in the champions' module 0x11:
/// CHAMPION_CREATE, STORE_ROOT_SET and CHAMPION_UPDATE. Their schemas are
/// 6529 AI's champions page's (`champions`); the vectors this crate pins
/// from the spec predate them.
pub const CHAMPION_OPS: [u16; 3] = [0x1101, 0x1134, 0x1135];

/// The operations champion key creation adds (P61 "Champion key creation
/// on the chain: rule version 18", proposed), in the champions' module
/// 0x11: CHAMPION_LIST and CHAMPION_RELEASE. Their schemas are the
/// section's (`champion_keys`); the vectors this crate pins from the spec
/// predate them.
pub const CHAMPION_KEY_OPS: [u16; 2] = [0x1136, 0x1137];

/// The operations curation adds (P61 "Curation", proposed until the row
/// that opens it composes), the next free codes of the waves' module 0x05
/// (the catalogue's C.8): CURATION_CREATE, CURATION_REPLACE,
/// CURATION_CLOSE, CURATION_ENTRY_SET and the proposed CURATION_POST_SET. Their schemas are P61's
/// (`curation`); P40's vectors, which this crate pins, predate them.
pub const CURATION_OPS: [u16; 5] = [0x0505, 0x0506, 0x0507, 0x0508, 0x0509];

/// The operations messaging devices add (P61 "Messaging devices and
/// records", rule version 18, proposed), in the keys module 0x02:
/// MLS_DEVICE_SET and MLS_DEVICE_REMOVE. Their
/// schemas are the section's (`mls_devices`); the vectors this crate pins
/// from P40 predate them. The section's records (0x1A01, 0x1A02) stay
/// reserved and have no schema here.
pub const DEVICE_OPS: [u16; 2] = [0x0210, 0x0211];

/// The operation the decision export adds (P61 1.28 "Decision export",
/// rule version 18, proposed), in the decisions' module 0x06:
/// DECISION_EXPORT_SET. Its schema is the section's
/// (`decisions_export`); P40's vectors, which this crate pins, predate it.
pub const EXPORT_OPS: [u16; 1] = [0x060B];

/// The operation contract wallets' approvals add (P61 "6529 Approvals v2
/// on Ethereum: rule version 18", proposed): APPROVAL_PROVE. Its schema is
/// the section's (`approvals`); the vectors this crate pins from the spec
/// predate it.
pub const APPROVAL_OPS: [u16; 1] = [0x0128];

/// SERVING_GRANT's cases (1.17): its body is a CE variant, `uint16 case`
/// then the case's fields, and each case is its own EIP-712 primary type,
/// whose body struct is `<primary>Body`. Case 1 is the signed form, posted
/// by any account; case 2 the provider's own. Step 1 refuses another case
/// with 0x010A. The first case's type is the operation's row's.
pub const SERVING_GRANT_CASES: [(u16, &str); 2] = [(1, "ServingGrantPost"), (2, "ServingGrantOwn")];

/// SERVING_GRANT's CE maxima (1.17): 60 keys and 24 proofs of at most 64
/// bytes. 60 keys is also the most a Provider record lists.
pub const MAX_GRANT_KEYS: u32 = 60;
pub const MAX_GRANT_PROOFS: u32 = 24;

/// A provider's contact addresses in a body (P61 1.17): CE's at most 3,
/// each at most 64 bytes, the room for forms a later opVersion adds; step
/// 6 holds each to the five forms, at most 39 bytes.
pub const MAX_CONTACTS: u32 = 3;
pub const MAX_CONTACT_BYTES: u32 = 64;

/// SERVING_GRANT's body fields in both cases (1.17, as 6529 AI's
/// docs/chain-transactions.md revises it): `account`,
/// `authVersion`, `keys`, `keyProofs`, `keyCount`, `postBefore`, then the
/// case's own from field 7: the signed form's anchor (`anchorEpoch`,
/// `anchorMix`) and `signature`, the own form's `postBeforeSeconds`.
fn serving_grant_fields(own: Fields) -> Fields {
    let mut f = vec![
        ("account", Ty::Address),
        ("authVersion", u(64)),
        ("keys", list(bn(32), MAX_GRANT_KEYS)),
        ("keyProofs", list(bytes(64), MAX_GRANT_PROOFS)),
        ("keyCount", u(8)),
        ("postBefore", u(64)),
    ];
    f.extend(own);
    f
}
/// The operations escrow adds (P61 "Escrow: rule version 11"), P24's five
/// in P40's reserved block: ESCROW_CREATE, ESCROW_FUND, ESCROW_RELEASE,
/// ESCROW_REFUND and ESCROW_CANCEL. Their schemas are P61's; P40's vectors
/// reserve the block with no schema.
pub const P61_ESCROW_OPS: [u16; 5] = [0x0B01, 0x0B02, 0x0B03, 0x0B04, 0x0B05];

/// The operations rule version 12 adds for created assets (catalogue F.1,
/// module 0x14): ASSET_CREATE, ASSET_MINT and ASSET_BURN. Their schemas are
/// the catalogue's; the vectors this crate pins predate them.
pub const ASSET_OPS: [u16; 3] = [0x1401, 0x1402, 0x1403];

/// The operations rule version 19 adds for pools (P61 "Pools", module
/// 0x15): POOL_CREATE, POOL_ADD_LIQUIDITY, POOL_REMOVE_LIQUIDITY and
/// POOL_SWAP. Their schemas are P61's; the vectors this crate pins predate
/// them.
pub const POOL_OPS: [u16; 4] = [0x1501, 0x1502, 0x1503, 0x1504];

/// The operations rule version 12 adds for the 6529 NFT (catalogue NF1,
/// module 0x14): COLLECTION_CREATE, WORK_CREATE, NFT_MINT, NFT_TRANSFER,
/// NFT_BURN, CREATOR_ACCEPT and CLASS_ADD. Their schemas are the
/// catalogue's; the vectors this crate pins predate them.
pub const NFT_OPS: [u16; 8] = [0x1405, 0x1407, 0x1408, 0x1409, 0x140A, 0x1410, 0x1411, 0x1413];

/// The operations rule version 13 defines (P61 "Reading Ethereum by
/// proof"): P40's EXTERNAL_CHECKPOINT_SUBMIT and EXTERNAL_INPUT_SUBMIT, at
/// opVersion 1 with P61's bodies. P40's vectors, which this crate pins,
/// predate them.
pub const ETH_INPUT_OPS: [u16; 2] = [0x0D01, 0x0D02];

/// The operations of the bridge (P61 1.26, rule version 18): BRIDGE_LOCK,
/// BRIDGE_BURN and BRIDGE_REFUND, at opVersion 1, in the catalogue's module
/// 0x13; 0x1303 stays reserved.
pub const BRIDGE_OPS: [u16; 3] = [0x1301, 0x1302, 0x1304];

/// The operations of the decision export and the delivery jobs (P61 1.31,
/// rule version 18): DECISION_EXPORT, DELIVERY_JOB_FUND,
/// DELIVERY_FEE_CLAIM and DELIVERY_JOB_SETTLE, at opVersion 1, in P40's
/// module 0x0D after the Ethereum input's two. Their schemas are the
/// section's (`delivery_ops`); P40's vectors, which this crate pins,
/// predate them.
pub const DELIVERY_OPS: [u16; 4] = [0x0D09, 0x0D0A, 0x0D0B, 0x0D0C];

/// The operation the network account's section adds (P61 "The network
/// account and the Main Stage", rule version 19, proposed): MAIN_STAGE_SET,
/// 0x0D08, at opVersion 1, in P40's module 0x0D before the decision
/// export's. It is only ever a NETWORK proposal's action: no rule version
/// runs it as a transaction, so step 1 refuses it (0x0107).
pub const NETWORK_OPS: [u16; 1] = [0x0D08];

/// Rule 9 added WALLET_LOCK (0x0140) to the identity operations
/// after DELEGATION_REVOKE. Its schema is in `wallet_rules`.
pub const RV9_WALLET_OPS: [u16; 1] = [0x0140];

/// The operations rule version 14 adds for the 6529 NFT market (catalogue
/// NF2, module 0x14): ORDER_CREATE, ORDER_CANCEL and ORDER_FILL. Their
/// schemas are the catalogue's, ORDER_FILL's signed order carried as bytes
/// (P28 7.6); the vectors this crate pins predate them.
pub const MARKET_OPS: [u16; 3] = [0x140C, 0x140D, 0x140E];

/// The operations rule version 18's content changes add (`content`; the
/// catalogue's NF1 and NF3, module 0x14, proposed): POWER_RENOUNCE,
/// CONTENT_SET, POWER_CANCEL and CONTENT_ACCEPT. Their schemas are the
/// catalogue's; the vectors this crate pins predate them.
pub const CONTENT_OPS: [u16; 4] = [0x1406, 0x140B, 0x1415, 0x1430];
/// The operation rule version 12's validator seat adds (the reference,
/// the pin; `validator_seat`): VALIDATOR_SEAT_SET,
/// 0x0141, after WALLET_LOCK. Its schema is that section's; no vector pins
/// it yet.
pub const RV12_SEAT_OPS: [u16; 1] = [0x0141];

/// The operation delayed large payments add (P61, rule version 17;
/// `holds`): PAYMENT_HOLD, 0x0142, after WALLET_LOCK
/// in the identity module's block. Its body's typeHash is the section's,
/// 0x5fef...57b7 (holds' tests).
pub const RV17_HOLD_OPS: [u16; 1] = [0x0142];

/// The operation batch payments add (P61 "Batch payments", rule version
/// 18; `batch`): BATCH_TRANSFER, 0x0909, after AWARD_CLAIM in the payments'
/// module. Its schema is the section's; the vectors this crate pins from
/// the spec's section 1.8 predate it, and vectors-batch.json's typeHash
/// checks it (`batch`'s tests).
pub const P61_BATCH_OPS: [u16; 1] = [0x0909];
/// The operations P61's "Private groups" adds at rule version 18, from
/// P58's reserved row of module 0x05:
/// PRIVATE_GROUP_CREATE, KEY_EPOCH_COMMIT, KEY_EPOCH_PROPOSAL,
/// KEY_EPOCH_REPAIR, PRIVATE_GROUP_RESTART and PRIVATE_GROUP_PAYER_SET.
/// Their schemas are P61's; the vectors this crate pins predate them.
pub const P61_V17_OPS: [u16; 6] = [0x0510, 0x0511, 0x0512, 0x0513, 0x0514, 0x0515];

/// An account's policy (CHAIN-SPEC 1.9): CE maxima of its lists, 16
/// members and 96 nodes, and the 32 nodes one class's run may hold (step
/// 6).
pub const MAX_POLICY_MEMBERS: u32 = 16;
pub const MAX_POLICY_NODES: u32 = 96;
pub const MAX_RULE_NODES: u32 = 32;
pub const MAX_NODE_INPUTS: u32 = 16;
/// A node's argument: 64 bytes in CE (CHAIN-SPEC 1.9), the spec lane's
/// ruling of 2026-11-08, so REP_SUM's 50 and REP_COUNT's 48 fit.
pub const MAX_NODE_ARG: u32 = 64;
/// PROPOSAL_APPROVE's approvals in one batch, each at most 65 bytes in CE
/// and exactly 65 at step 6 (CHAIN-SPEC 1.12).
pub const MAX_APPROVALS: u32 = 48;
pub const APPROVAL_BYTES: u32 = 65;
/// PROPOSAL_EXECUTE's REP reads, the most one EXECUTE carries (1.12).
pub const MAX_REP_READS: u32 = 256;

/// `Policy`'s fields (CHAIN-SPEC 1.9), which POLICY_SET's, RECOVERY_START's
/// and SHARED_CREATE's bodies carry themselves.
fn policy_fields() -> Fields {
    vec![
        ("version", u(8)),
        ("members", list(st("PolicyMember"), MAX_POLICY_MEMBERS)),
        ("nodes", list(st("PolicyNode"), MAX_POLICY_NODES)),
    ]
}

/// Policy version 2's fields (rule version 9, proposed, `wallet_rules`):
/// 1.9's three, then `dailyLimit`, `recoveryDelayDays` and `soloStop`.
/// POLICY_SET's opVersion 2 body carries them themselves, as opVersion 1's
/// carries Policy's; RECOVERY_START's adds `starters`.
pub fn policy2_fields() -> Fields {
    let mut f = policy_fields();
    f.push(("dailyLimit", u(128)));
    f.push(("recoveryDelayDays", u(16)));
    f.push(("soloStop", u(8)));
    f
}

impl Registry {
    fn build(proposals: bool, display: bool) -> Registry {
        let mut s: BTreeMap<&'static str, Fields> = BTreeMap::new();
        s.insert("EIP712Domain", vec![("name", string(64)), ("version", string(8)), ("salt", bn(32))]);
        s.insert(
            "TxHeader",
            vec![
                ("ruleVersion", u(32)),
                ("principal", bn(32)),
                ("keyType", u(8)),
                ("keyId", bn(32)),
                ("authRef", bn(32)),
                ("nonceLane", u(32)),
                ("nonce", u(64)),
                ("notBefore", u(64)),
                ("expiresAt", u(64)),
                ("ethRefNumber", u(64)),
                ("ethRefHash", bn(32)),
                ("feeMode", u(8)),
                ("sponsorRef", bn(32)),
                ("maxFee", u(128)),
                ("maxWork", u(64)),
                ("tipPerRU", u(128)),
            ],
        );
        s.insert("SponsorApproval", vec![("txId", bn(32)), ("maxFee", u(128))]);
        s.insert("GroupRef", vec![("groupId", bn(32)), ("version", u(32))]);
        s.insert("Scope", vec![("objectKind", u(16)), ("objectId", bn(32))]);
        s.insert("BudgetLimit", vec![("kind", u(8)), ("assetId", bn(32)), ("limit", u(128))]);
        // P40's group member, which the two group operations name.
        s.insert("Member", vec![("kind", u(8)), ("value", bn(32))]);
        s.insert(
            "Clause",
            vec![("metric", u(8)), ("category", bn(32)), ("rater", bn(32)), ("min", i(64)), ("max", i(64))],
        );
        s.insert("SubjectRef", vec![("subjectId", bn(32)), ("version", u(32))]);
        // P65 section 2: a grant's scope, its four lists `list`, not `set`,
        // since step 6 names an item out of order (0x010D), and P65 10's
        // grantee.
        let scope_list = || list(bn(32), crate::ptdh_ops::MAX_SCOPE_LIST);
        s.insert(
            "GrantScope",
            vec![
                ("flags", u(8)),
                ("categories", scope_list()),
                ("repWaves", scope_list()),
                ("waves", scope_list()),
                ("decisions", scope_list()),
            ],
        );
        s.insert("PtdhGrantee", vec![("kind", u(8)), ("id", bn(32))]);
        // The catalogue's NF1 (rule version 12): a power a work lists, a
        // split's share, a work's rights statement, a class's resale terms
        // and one entry of NFT_MINT.
        s.insert("PowerTerm", vec![("power", u(8)), ("holder", u(8)), ("rule", u(8))]);
        s.insert("Share", vec![("recipientKind", u(8)), ("recipient", bn(32)), ("bps", u(16))]);
        s.insert(
            "Rights",
            vec![
                ("basis", u(8)),
                ("licensor", bn(32)),
                ("fromMs", u(64)),
                ("toMs", u(64)),
                ("instrument", bn(32)),
                ("grants", u(32)),
                ("widenMask", u(16)),
            ],
        );
        s.insert(
            "ResaleTerms",
            vec![
                ("base", u(8)),
                ("rateBps", u(16)),
                ("priceRateBps", u(16)),
                ("minPerSale", u(128)),
                ("maxPerSale", u(128)),
                ("termEndMs", u(64)),
            ],
        );
        s.insert("MintEntry", vec![("recipientKind", u(8)), ("recipient", bn(32)), ("quantity", u(64))]);
        // 6529 AI's part A: an entry's reference to its proved build (part
        // D), at most 4 proof kinds, which MODEL_REGISTER carries at most
        // once.
        s.insert(
            "AuditRef",
            vec![
                ("intFilesRoot", bn(32)),
                ("intSpecSha256", bn(32)),
                ("intrefBuild", bn(32)),
                ("commitScheme", u(16)),
                ("proverConfigRoot", bn(32)),
                ("maxContext", u(32)),
                ("decodeModes", u(8)),
                ("proofKinds", list(u(16), crate::ai_models::MAX_PROOF_KINDS)),
            ],
        );
        // P61 "Escrow: rule version 11": a payout of ESCROW_CREATE.
        s.insert("EscrowPayout", vec![("rank", u(8)), ("payee", Ty::Address), ("amount", u(128))]);
        // The catalogue's NF2 (rule version 14): a marketplace fee and one
        // entry of ORDER_CANCEL.
        s.insert("Fee", vec![("recipient", bn(32)), ("bps", u(16)), ("flat", u(128))]);
        s.insert("OrderCancelEntry", vec![("form", u(8)), ("ref", bn(32)), ("startMs", u(64)), ("expiresMs", u(64))]);
        // CHAIN-SPEC 1.12: a REP read of PROPOSAL_EXECUTE, and the message an
        // approval signs. ApproveProposal is no transaction's type.
        s.insert("RepRead", vec![("node", u(8)), ("approver", u(32))]);
        // Founder-run champions (rule version 17): what a champion's wallet
        // signs to consent to CHAMPION_CREATE, in the transactions' domain.
        // ChampionConsent is no transaction's type.
        s.insert(
            "ChampionConsent",
            vec![("champion", bn(32)), ("founder", bn(32)), ("charterHash", bn(32)), ("dailyOutCap", u(128))],
        );
        s.insert(
            "ApproveProposal",
            vec![
                ("proposalId", bn(32)),
                ("account", bn(32)),
                ("opType", u(16)),
                ("action", st("BalanceTransferBody")),
                ("expiresAt", u(64)),
            ],
        );
        // CHAIN-SPEC 1.11: one share of a payout route.
        s.insert("PayoutRecipient", vec![("kind", u(8)), ("id", bn(32)), ("bps", u(16))]);
        // P61 "Batch payments" (rule version 18): one payment of a batch.
        s.insert("BatchOutput", vec![("to", Ty::Address), ("amount", u(128))]);
        // CHAIN-SPEC 1.9: an account's policy, flat. POLICY_SET,
        // RECOVERY_START and SHARED_CREATE carry Policy's fields as their
        // bodies; Policy itself is the state's and policyHash's form.
        s.insert("PolicyMember", vec![("kind", u(8)), ("id", bn(32))]);
        s.insert(
            "PolicyNode",
            vec![("class", u(8)), ("op", u(8)), ("inputs", list(u(8), MAX_NODE_INPUTS)), ("arg", bytes(MAX_NODE_ARG))],
        );
        s.insert("Policy", policy_fields());
        // Rule version 9 (proposed): an address account's Policy version 2,
        // the state's form of it.
        s.insert("Policy2", policy2_fields());
        s.insert(
            "DecisionConfig",
            vec![
                ("kind", u(8)),
                ("creditSource", u(8)),
                ("creditParam", bn(32)),
                ("creditor", opt(bn(32))),
                ("creditScope", u(8)),
                ("creditMode", u(8)),
                ("minVote", i(64)),
                ("maxVote", i(64)),
                ("perEntryCap", u(64)),
                ("participationStart", u(64)),
                ("participationEnd", u(64)),
                ("votingStart", u(64)),
                ("votingEnd", u(64)),
                ("firstResult", u(64)),
                ("gaps", list(u(64), 16)),
                ("rolling", Ty::Bool),
                ("scheduleEnd", u(64)),
                ("timeLock", u(64)),
                ("winnersPerResult", u(8)),
                ("maxEntriesPerAuthor", u(8)),
                ("outcomeTemplateHash", bn(32)),
                // P61 1.16 (rule version 7): the catalogue's PC1 and the
                // minimal APPROVE. No rule version accepted DECISION_CREATE
                // before, so they join opVersion 1.
                ("ballots", u(8)),
                ("threshold", i(64)),
                ("holdMs", u(64)),
                ("maxWinners", u(32)),
            ],
        );

        // A delegation record's key (P61 1.14): DELEGATION_REVOKE's body, and
        // rule version 10's manager revoke and renounce.
        let delegation_key = || -> Fields {
            vec![
                ("scope", u(8)),
                ("holder", bn(32)),
                ("collection", Ty::Address),
                ("delegate", Ty::Address),
                ("useCase", u(16)),
                ("allTokens", u(8)),
                ("tokenId", bn(32)),
            ]
        };
        let groups_hub =
            || vec![("readGroup", st("GroupRef")), ("postGroup", st("GroupRef")), ("adminGroup", st("GroupRef"))];
        let groups_decision = || vec![("submitGroup", st("GroupRef")), ("voteGroup", st("GroupRef"))];

        // (code, name, primary type, body fields, form): P40 §3.2.
        type OpRow = (u16, &'static str, Option<&'static str>, Option<Fields>, Form);
        let identity_create: Fields = vec![("legacyId", opt(bn(16))), ("handle", string(15)), ("profileDocCid", cid())];
        let rows: Vec<OpRow> = vec![
            (0x0b06, "HASHLOCK_CREATE", Some("HashlockCreate"), crate::r19_bridge::fields(0x0b06), Form::Envelope),
            (0x0b07, "HASHLOCK_CLAIM", Some("HashlockClaim"), crate::r19_bridge::fields(0x0b07), Form::Envelope),
            (0x0b08, "HASHLOCK_REFUND", Some("HashlockRefund"), crate::r19_bridge::fields(0x0b08), Form::Envelope),
            (0x1006, "PROVIDER_BOND_ADD", Some("ProviderBondAdd"), crate::ai_payments::fields(0x1006), Form::Envelope),
            (0x1007, "PROVIDER_EXIT", Some("ProviderExit"), crate::ai_payments::fields(0x1007), Form::Envelope),
            (
                0x1008,
                "PROVIDER_BOND_WITHDRAW",
                Some("ProviderBondWithdraw"),
                crate::ai_payments::fields(0x1008),
                Form::Envelope,
            ),
            (0x1011, "CHANNEL_TOPUP", Some("ChannelTopup"), crate::ai_payments::fields(0x1011), Form::Envelope),
            (0x1016, "PAY_KEYS_UPDATE", Some("PayKeysUpdate"), crate::ai_payments::fields(0x1016), Form::Envelope),
            (0x1018, "DEPOSIT_FUND", Some("DepositFund"), crate::ai_payments::fields(0x1018), Form::Envelope),
            (0x1019, "DEPOSIT_UNLOCK", Some("DepositUnlock"), crate::ai_payments::fields(0x1019), Form::Envelope),
            (
                0x1014,
                "CHANNEL_CLOSE_START",
                Some("ChannelCloseStart"),
                crate::ai_payments::fields(0x1014),
                Form::Envelope,
            ),
            (0x101b, "TICKET_REDEEM", Some("TicketRedeem"), crate::ai_payments::fields(0x101b), Form::Envelope),
            (0x101a, "DEPOSIT_WITHDRAW", Some("DepositWithdraw"), crate::ai_payments::fields(0x101a), Form::Envelope),
            (0x0b10, "STANDING_OPEN", Some("StandingOpen"), crate::standing::fields(0x0b10), Form::Envelope),
            (0x0b11, "STANDING_TOPUP", Some("StandingTopup"), crate::standing::fields(0x0b11), Form::Envelope),
            (0x0b12, "STANDING_STOP", Some("StandingStop"), crate::standing::fields(0x0b12), Form::Envelope),
            (0x0b13, "STANDING_JOIN", Some("StandingJoin"), crate::standing::fields(0x0b13), Form::Envelope),
            (0x0b14, "STORE_PROVE", Some("StoreProve"), crate::standing::fields(0x0b14), Form::Envelope),
            (0x0b15, "STANDING_CLAIM", Some("StandingClaim"), crate::standing::fields(0x0b15), Form::Envelope),
            (0x0b16, "STANDING_LEAVE", Some("StandingLeave"), crate::standing::fields(0x0b16), Form::Envelope),
            (0x0b17, "STORE_CREATE", Some("StoreCreate"), crate::standing::fields(0x0b17), Form::Envelope),
            (0x0b18, "STORE_MOVE", Some("StoreMove"), crate::standing::fields(0x0b18), Form::Envelope),
            (0x1404, "ASSET_CONFIGURE", Some("AssetConfigure"), crate::r19_assets::fields(0x1404), Form::Envelope),
            (0x1412, "CLASS_CLOSE", Some("ClassClose"), crate::nft_works::fields(0x1412), Form::Envelope),
            (0x1414, "RECEIPT_REFUSE", Some("ReceiptRefuse"), crate::nft_works::fields(0x1414), Form::Envelope),
            (0x1416, "CONTROL_OFFER", Some("ControlOffer"), crate::nft_works::fields(0x1416), Form::Envelope),
            (0x1417, "CONTROL_ACCEPT", Some("ControlAccept"), crate::nft_works::fields(0x1417), Form::Envelope),
            (0x1434, "BLOB_PUT", Some("BlobPut"), crate::nft_works::fields(0x1434), Form::Envelope),
            (0x1106, "CHARTER_AMEND", Some("CharterAmend"), crate::champion_lifecycle::fields(0x1106), Form::Envelope),
            (
                0x1108,
                "FOUNDER_RESIGN",
                Some("FounderResign"),
                crate::champion_lifecycle::fields(0x1108),
                Form::Envelope,
            ),
            (0x110a, "RUNNER_OPT_IN", Some("RunnerOptIn"), crate::champion_lifecycle::fields(0x110a), Form::Envelope),
            (
                0x110b,
                "WATCHER_REGISTER",
                Some("WatcherRegister"),
                crate::champion_lifecycle::fields(0x110b),
                Form::Envelope,
            ),
            (
                0x110c,
                "EXECUTOR_REGISTER",
                Some("ExecutorRegister"),
                crate::champion_lifecycle::fields(0x110c),
                Form::Envelope,
            ),
            (
                0x1110,
                "CHAMPION_DISSOLVE",
                Some("ChampionDissolve"),
                crate::champion_lifecycle::fields(0x1110),
                Form::Envelope,
            ),
            (
                0x1114,
                "CHAMPION_FINDING",
                Some("ChampionFinding"),
                crate::champion_governance::fields(0x1114),
                Form::Envelope,
            ),
            (0x1427, "RESALE_LOWER", Some("ResaleLower"), crate::market_ext::fields(0x1427), Form::Envelope),
            (0x144b, "RECIPE_RUN", Some("RecipeRun"), crate::nft_rights::fields(0x144b), Form::Envelope),
            (0x144c, "COMPOSE_DECLARE", Some("ComposeDeclare"), crate::nft_rights::fields(0x144c), Form::Envelope),
            (0x144d, "RECIPE_DECLARE", Some("RecipeDeclare"), crate::nft_rights::fields(0x144d), Form::Envelope),
            (0x144e, "CITE", Some("Cite"), crate::nft_rights::fields(0x144e), Form::Envelope),
            (0x1431, "STATE_FIRE", Some("StateFire"), crate::nft_works::fields(0x1431), Form::Envelope),
            (0x1432, "MACHINE_SET", Some("MachineSet"), crate::nft_works::fields(0x1432), Form::Envelope),
            (0x1433, "SCRIPT_SET", Some("ScriptSet"), crate::nft_works::fields(0x1433), Form::Envelope),
            (0x1437, "CONSERVE", Some("Conserve"), crate::nft_works::fields(0x1437), Form::Envelope),
            (0x1438, "ENDOW_PAY", Some("EndowPay"), crate::nft_works::fields(0x1438), Form::Envelope),
            (0x1439, "ENDOW_DRAW", Some("EndowDraw"), crate::nft_works::fields(0x1439), Form::Envelope),
            (0x143a, "ATTEST", Some("Attest"), crate::nft_works::fields(0x143a), Form::Envelope),
            (0x143b, "ATTEST_REVOKE", Some("AttestRevoke"), crate::nft_works::fields(0x143b), Form::Envelope),
            (0x143c, "ATTEST_ACCEPT", Some("AttestAccept"), crate::nft_works::fields(0x143c), Form::Envelope),
            (0x143d, "CATALOGUE_SET", Some("CatalogueSet"), crate::nft_works::fields(0x143d), Form::Envelope),
            (0x143e, "INDIVIDUATE", Some("Individuate"), crate::nft_works::fields(0x143e), Form::Envelope),
            (0x1442, "LOCK", Some("Lock"), crate::nft_rights::fields(0x1442), Form::Envelope),
            (0x1443, "UNLOCK", Some("Unlock"), crate::nft_rights::fields(0x1443), Form::Envelope),
            (
                0x0906,
                "SPEND_ALLOWANCE_SET",
                Some("SpendAllowanceSet"),
                crate::r19_assets::fields(0x0906),
                Form::Envelope,
            ),
            (
                0x0907,
                "SPEND_ALLOWANCE_REVOKE",
                Some("SpendAllowanceRevoke"),
                crate::r19_assets::fields(0x0907),
                Form::Envelope,
            ),
            (
                0x0908,
                "ALLOWANCE_TRANSFER",
                Some("AllowanceTransfer"),
                crate::r19_assets::fields(0x0908),
                Form::Envelope,
            ),
            (0x1420, "ORDER_CANCEL_ALL", Some("OrderCancelAll"), crate::market_orders::fields(0x1420), Form::Envelope),
            (0x1421, "BATCH_FILL", Some("BatchFill"), crate::market_orders::fields(0x1421), Form::Envelope),
            (0x1440, "RIGHT_GRANT", Some("RightGrant"), crate::nft_rights::fields(0x1440), Form::Envelope),
            (0x1441, "RIGHT_END", Some("RightEnd"), crate::nft_rights::fields(0x1441), Form::Envelope),
            (
                0x1464,
                "ATTESTOR_SET_CREATE",
                Some("AttestorSetCreate"),
                crate::nft_rights::fields(0x1464),
                Form::Envelope,
            ),
            (0x1465, "CUSTODY_ATTEST", Some("CustodyAttest"), crate::nft_rights::fields(0x1465), Form::Envelope),
            (0x1466, "SEAL_OPEN", Some("SealOpen"), crate::nft_rights::fields(0x1466), Form::Envelope),
            (0x0101, "IDENTITY_CREATE", Some("IdentityCreate"), Some(identity_create.clone()), Form::Envelope),
            (
                0x0102,
                "PROFILE_REPLACE",
                Some("ProfileReplace"),
                Some(vec![("expectedVersion", u(32)), ("docCid", cid())]),
                Form::Envelope,
            ),
            (
                0x0103,
                "HANDLE_CLAIM",
                Some("HandleClaim"),
                Some(vec![("handle", string(15)), ("expectedCurrent", string(15))]),
                Form::Envelope,
            ),
            (
                0x0104,
                "ACCOUNT_CONTROL_CHANGE",
                Some("AccountControlChange"),
                Some(vec![
                    ("expectedAnchor", Ty::Address),
                    ("newAnchor", Ty::Address),
                    ("expectedFundsPolicy", u(8)),
                    ("newFundsPolicy", u(8)),
                ]),
                Form::Envelope,
            ),
            // CHAIN-SPEC 1.9: shared accounts.
            (0x0105, "POLICY_SET", Some("PolicySet"), Some(policy_fields()), Form::Envelope),
            (0x0106, "RECOVERY_START", Some("RecoveryStart"), Some(policy_fields()), Form::Envelope),
            (
                0x0108,
                "PROPOSAL_CREATE",
                Some("ProposalCreate"),
                Some(vec![
                    ("account", bn(32)),
                    ("expiresAt", u(64)),
                    ("opType", u(16)),
                    ("action", st("BalanceTransferBody")),
                ]),
                Form::Envelope,
            ),
            (
                0x0109,
                "PROPOSAL_APPROVE",
                Some("ProposalApprove"),
                Some(vec![("proposalId", bn(32)), ("approvals", list(bytes(APPROVAL_BYTES), MAX_APPROVALS))]),
                Form::Envelope,
            ),
            (0x010A, "SHARED_CREATE", Some("SharedCreate"), Some(policy_fields()), Form::Envelope),
            (
                0x010B,
                "POLICY_CANCEL",
                Some("PolicyCancel"),
                Some(vec![("kind", u(8)), ("proposalId", bn(32))]),
                Form::Envelope,
            ),
            (
                0x010C,
                "PROPOSAL_EXECUTE",
                Some("ProposalExecute"),
                Some(vec![("proposalId", bn(32)), ("repReads", set(st("RepRead"), MAX_REP_READS))]),
                Form::Envelope,
            ),
            // CHAIN-SPEC 5.7: a HELD identity's wallets, with empty bodies.
            (0x010D, "IDENTITY_KEEP", Some("IdentityKeep"), Some(vec![]), Form::Envelope),
            (0x010E, "IDENTITY_LEAVE", Some("IdentityLeave"), Some(vec![]), Form::Envelope),
            // CHAIN-SPEC 1.14, rule version 6: native membership.
            (0x010F, "IDENTITY_JOIN", Some("IdentityJoin"), Some(vec![("wallet", Ty::Address)]), Form::Envelope),
            (0x0110, "IDENTITY_REMOVE", Some("IdentityRemove"), Some(vec![("wallet", Ty::Address)]), Form::Envelope),
            // Rule version 10: a wallet leaves the identity `from` at its own
            // cost.
            (0x0112, "IDENTITY_EXIT", Some("IdentityExit"), Some(vec![("from", bn(32))]), Form::Envelope),
            // Identity merges (P61, rule version 10): a merge of `from` into
            // the principal, and more of its units.
            (
                0x0113,
                "IDENTITY_MERGE",
                Some("IdentityMerge"),
                Some(vec![("from", bn(32)), ("keepHandle", u(8)), ("maxUnits", u(16))]),
                Form::Envelope,
            ),
            (
                0x0114,
                "IDENTITY_MERGE_STEP",
                Some("IdentityMergeStep"),
                Some(vec![("into", bn(32)), ("maxUnits", u(16))]),
                Form::Envelope,
            ),
            // P61 1.14 (rule version 6): NFTDelegation's records.
            (
                0x0120,
                "DELEGATION_SET",
                Some("DelegationSet"),
                Some(vec![
                    ("collection", Ty::Address),
                    ("delegate", Ty::Address),
                    ("useCase", u(16)),
                    ("allTokens", u(8)),
                    ("tokenId", bn(32)),
                    ("expiry", u(64)),
                ]),
                Form::Envelope,
            ),
            (
                0x0121,
                "DELEGATION_REVOKE",
                Some("DelegationRevoke"),
                Some(vec![
                    ("scope", u(8)),
                    ("holder", bn(32)),
                    ("collection", Ty::Address),
                    ("delegate", Ty::Address),
                    ("useCase", u(16)),
                    ("allTokens", u(8)),
                    ("tokenId", bn(32)),
                ]),
                Form::Envelope,
            ),
            // Rule version 10: a manager's records for its holder, and a
            // delegate renouncing one that names it; the record's key as
            // DELEGATION_REVOKE carries it.
            (
                0x0122,
                "DELEGATION_MANAGER_SET",
                Some("DelegationManagerSet"),
                Some(vec![
                    ("scope", u(8)),
                    ("holder", bn(32)),
                    ("collection", Ty::Address),
                    ("delegate", Ty::Address),
                    ("useCase", u(16)),
                    ("allTokens", u(8)),
                    ("tokenId", bn(32)),
                    ("expiry", u(64)),
                ]),
                Form::Envelope,
            ),
            (
                0x0123,
                "DELEGATION_MANAGER_REVOKE",
                Some("DelegationManagerRevoke"),
                Some(delegation_key()),
                Form::Envelope,
            ),
            (0x0124, "DELEGATION_RENOUNCE", Some("DelegationRenounce"), Some(delegation_key()), Form::Envelope),
            // Rule version 18 (`approvals`, proposed): a contract wallet's
            // approval, proven from the word the approvals contract stored.
            (
                0x0128,
                "APPROVAL_PROVE",
                Some("ApprovalProve"),
                Some(vec![
                    ("wallet", Ty::Address),
                    ("kind", u(8)),
                    ("id", bn(32)),
                    ("number", u(64)),
                    ("codeAt", u(64)),
                ]),
                Form::Envelope,
            ),
            // Rule version 10: an identity gives up its handle.
            (
                0x0130,
                "HANDLE_RELEASE",
                Some("HandleRelease"),
                Some(vec![("expectedCurrent", string(15))]),
                Form::Envelope,
            ),
            // Profile statements (D192): a slot's typed statement, by its
            // commitment, and its removal.
            (
                0x0131,
                "PROFILE_STATEMENT_SET",
                Some("ProfileStatementSet"),
                Some(vec![("slot", u(8)), ("expectedVersion", u(32)), ("type", u(16)), ("contentHash", bn(32))]),
                Form::Envelope,
            ),
            (
                0x0132,
                "PROFILE_STATEMENT_REMOVE",
                Some("ProfileStatementRemove"),
                Some(vec![("slot", u(8)), ("expectedVersion", u(32))]),
                Form::Envelope,
            ),
            // Rule version 9 (`wallet_rules`; the registry's row, assigned in
            // this tree's copy until the train's flip commit): a wallet's lock.
            (0x0140, "WALLET_LOCK", Some("WalletLock"), Some(vec![("action", u(8))]), Form::Envelope),
            // Rule version 12 (`validator_seat`): the account that
            // may hold the identity's validator seat, or zero.
            (0x0141, "VALIDATOR_SEAT_SET", Some("ValidatorSeatSet"), Some(vec![("account", bn(32))]), Form::Envelope),
            // Delayed large payments (P61, rule version 17, `holds`): a hold of a
            // payment, the held operation's type, version and body bytes, and a
            // cancel by holdId. The definition that opens it is rule version
            // 17's (`holds::open`).
            (
                0x0142,
                "PAYMENT_HOLD",
                Some("PaymentHold"),
                Some(vec![
                    ("action", u(8)),
                    ("opType", u(16)),
                    ("opVersion", u(8)),
                    ("body", bytes(crate::holds::MAX_HELD_BODY_BYTES)),
                    ("holdId", bn(32)),
                ]),
                Form::Envelope,
            ),
            (
                0x0201,
                "NONCE_SKIP",
                Some("NonceSkip"),
                Some(vec![("keyId", bn(32)), ("lane", u(32)), ("newNext", u(64))]),
                Form::Envelope,
            ),
            // P61 "Messaging devices and records" (rule version 18):
            // `suites` is a set of at most 4; the KeyPackage and the inbox
            // are bytes of at most 3,072 and 128 (`mls_devices`).
            (
                0x0210,
                "MLS_DEVICE_SET",
                Some("MlsDeviceSet"),
                Some(vec![
                    ("keyId", bn(32)),
                    ("mlsSigKey", bn(32)),
                    ("suites", set(u(16), crate::mls_devices::SUITES_MAX)),
                    ("lastResortKP", bytes(crate::mls_devices::KP_MAX)),
                    ("inbox", bytes(crate::mls_devices::INBOX_MAX)),
                    ("expiresAt", u(64)),
                    ("expectedVersion", u(32)),
                ]),
                Form::Envelope,
            ),
            (
                0x0211,
                "MLS_DEVICE_REMOVE",
                Some("MlsDeviceRemove"),
                Some(vec![("keyId", bn(32)), ("expectedVersion", u(32))]),
                Form::Envelope,
            ),
            (
                0x0301,
                "CAPABILITY_GRANT",
                Some("CapabilityGrant"),
                Some(vec![
                    ("granteeKind", u(8)),
                    ("grantee", bn(32)),
                    ("granteeKeyType", u(8)),
                    ("granteePublicKey", bytes(128)),
                    ("ops", set(u(16), 32)),
                    ("flags", u(16)),
                    ("scopes", set(st("Scope"), 8)),
                    ("budgets", set(st("BudgetLimit"), 4)),
                    ("notBefore", u(64)),
                    ("expiresAt", u(64)),
                    ("acceptMode", u(8)),
                ]),
                Form::Envelope,
            ),
            (
                0x0302,
                "CAPABILITY_ACCEPT",
                Some("CapabilityAccept"),
                Some(vec![("grantId", bn(32)), ("expectedVersion", u(32)), ("accept", Ty::Bool)]),
                Form::Envelope,
            ),
            (
                0x0303,
                "CAPABILITY_REVOKE",
                Some("CapabilityRevoke"),
                Some(vec![("grantId", bn(32)), ("expectedVersion", u(32)), ("p2pSeqCutoff", opt(u(64)))]),
                Form::Envelope,
            ),
            (
                0x0401,
                "GROUP_CREATE",
                Some("GroupCreate"),
                Some(vec![
                    ("controller", opt(bn(32))),
                    ("visibility", u(8)),
                    ("defHash", opt(bn(32))),
                    ("predicateMode", u(8)),
                    ("clauses", set(st("Clause"), 16)),
                    ("includes", set(st("Member"), 16)),
                    ("excludes", set(st("Member"), 16)),
                ]),
                Form::Envelope,
            ),
            (
                0x0402,
                "GROUP_REPLACE",
                Some("GroupReplace"),
                Some(vec![
                    ("groupId", bn(32)),
                    ("expectedVersion", u(32)),
                    ("newController", opt(bn(32))),
                    ("defHash", opt(bn(32))),
                    ("predicateMode", u(8)),
                    ("clauses", set(st("Clause"), 16)),
                    ("includes", set(st("Member"), 16)),
                    ("excludes", set(st("Member"), 16)),
                ]),
                Form::Envelope,
            ),
            (
                0x0403,
                "ROLE_GRANT",
                Some("RoleGrant"),
                Some(vec![
                    ("scopeId", bn(32)),
                    ("role", u(8)),
                    ("member", bn(32)),
                    ("expiresAt", u(64)),
                    ("expectedVersion", u(32)),
                ]),
                Form::Envelope,
            ),
            (
                0x0404,
                "ROLE_REVOKE",
                Some("RoleRevoke"),
                Some(vec![("scopeId", bn(32)), ("role", u(8)), ("member", bn(32)), ("expectedVersion", u(32))]),
                Form::Envelope,
            ),
            (
                0x0501,
                "WAVE_CREATE",
                Some("WaveCreate"),
                Some(
                    [vec![("waveType", u(8)), ("controller", opt(bn(32)))], groups_hub(), vec![("metadataCid", cid())]]
                        .concat(),
                ),
                Form::Envelope,
            ),
            (
                0x0502,
                "WAVE_POLICY_REPLACE",
                Some("WavePolicyReplace"),
                Some(
                    [
                        vec![
                            ("waveId", bn(32)),
                            ("expectedVersion", u(32)),
                            ("decisionId", opt(bn(32))),
                            ("expectedConfigVersion", u(32)),
                            ("newController", opt(bn(32))),
                        ],
                        groups_hub(),
                        groups_decision(),
                        vec![("metadataCid", cid()), ("decision", opt(st("DecisionConfig")))],
                    ]
                    .concat(),
                ),
                Form::Envelope,
            ),
            (
                0x0503,
                "WAVE_CLOSE",
                Some("WaveClose"),
                Some(vec![("waveId", bn(32)), ("expectedVersion", u(32)), ("disposition", u(8))]),
                Form::Envelope,
            ),
            (
                0x0504,
                "MODERATION_DECIDE",
                Some("ModerationDecide"),
                Some(vec![
                    ("waveId", bn(32)),
                    ("policyVersion", u(32)),
                    ("action", u(8)),
                    ("subjects", set(st("SubjectRef"), 16)),
                    ("reasonHash", bn(32)),
                    ("until", u(64)),
                ]),
                Form::Envelope,
            ),
            // P61 "Curation" (proposed): a wave's curations.
            (
                0x0505,
                "CURATION_CREATE",
                Some("CurationCreate"),
                Some(vec![
                    ("waveId", bn(32)),
                    ("expectedVersion", u(32)),
                    ("curators", st("GroupRef")),
                    ("metadataCid", cid()),
                    ("orderKey", bn(16)),
                ]),
                Form::Envelope,
            ),
            (
                0x0506,
                "CURATION_REPLACE",
                Some("CurationReplace"),
                Some(vec![
                    ("curationId", bn(32)),
                    ("expectedVersion", u(32)),
                    ("curators", st("GroupRef")),
                    ("metadataCid", cid()),
                    ("orderKey", bn(16)),
                ]),
                Form::Envelope,
            ),
            (
                0x0507,
                "CURATION_CLOSE",
                Some("CurationClose"),
                Some(vec![("curationId", bn(32)), ("expectedVersion", u(32))]),
                Form::Envelope,
            ),
            (
                0x0508,
                "CURATION_ENTRY_SET",
                Some("CurationEntrySet"),
                Some(vec![
                    ("curationId", bn(32)),
                    ("expectedCurationVersion", u(32)),
                    ("itemId", bn(32)),
                    ("act", u(8)),
                    ("expectedVersion", u(32)),
                    ("orderKey", bn(16)),
                ]),
                Form::Envelope,
            ),
            (
                0x0509,
                "CURATION_POST_SET",
                Some("CurationPostSet"),
                Some(vec![
                    ("curationId", bn(32)),
                    ("expectedCurationVersion", u(32)),
                    ("postId", bn(32)),
                    ("act", u(8)),
                    ("expectedVersion", u(32)),
                    ("orderKey", bn(16)),
                ]),
                Form::Envelope,
            ),
            // P61 "Private groups" (`private_groups`). Every
            // field is fixed-width; the MLS bytes never ride in a body.
            (
                0x0510,
                "PRIVATE_GROUP_CREATE",
                Some("PrivateGroupCreate"),
                Some(vec![
                    ("waveId", bn(32)),
                    ("class", u(8)),
                    ("disclosure", u(8)),
                    ("commitKey", bn(32)),
                    ("inboxKey", bn(32)),
                    ("relay", bn(32)),
                    ("dayCap", u(128)),
                    ("payUntilMs", u(64)),
                ]),
                Form::Envelope,
            ),
            (
                0x0511,
                "KEY_EPOCH_COMMIT",
                Some("KeyEpochCommit"),
                Some(vec![
                    ("g", bn(32)),
                    ("n", u(32)),
                    ("refSlot", u(64)),
                    ("entryHash", bn(32)),
                    ("epochCommitment", bn(32)),
                    ("nextKey", bn(32)),
                    ("nextInbox", bn(32)),
                    ("nextRelay", bn(32)),
                ]),
                Form::Envelope,
            ),
            (
                0x0512,
                "KEY_EPOCH_PROPOSAL",
                Some("KeyEpochProposal"),
                Some(vec![("g", bn(32)), ("n", u(32)), ("index", u(16)), ("entryHash", bn(32))]),
                Form::Envelope,
            ),
            (
                0x0513,
                "KEY_EPOCH_REPAIR",
                Some("KeyEpochRepair"),
                Some(vec![("g", bn(32)), ("m", u(32)), ("newKey", bn(32)), ("cause", u(8))]),
                Form::Envelope,
            ),
            (
                0x0514,
                "PRIVATE_GROUP_RESTART",
                Some("PrivateGroupRestart"),
                Some(vec![
                    ("g", bn(32)),
                    ("expectedEpoch", u(32)),
                    ("expectedPolicyVersion", u(32)),
                    ("class", u(8)),
                    ("disclosure", u(8)),
                    ("commitKey", bn(32)),
                    ("inboxKey", bn(32)),
                    ("relay", bn(32)),
                    ("dayCap", u(128)),
                    ("payUntilMs", u(64)),
                ]),
                Form::Envelope,
            ),
            (
                0x0515,
                "PRIVATE_GROUP_PAYER_SET",
                Some("PrivateGroupPayerSet"),
                Some(vec![("g", bn(32)), ("dayCap", u(128)), ("payUntilMs", u(64))]),
                Form::Envelope,
            ),
            (
                0x0601,
                "WAVE_PAUSE_SET",
                Some("WavePauseSet"),
                Some(vec![
                    ("decisionId", bn(32)),
                    ("expectedConfigVersion", u(32)),
                    ("pauseId", u(32)),
                    ("expectedPauseVersion", u(32)),
                    ("start", u(64)),
                    ("end", u(64)),
                    ("reason", u(16)),
                ]),
                Form::Envelope,
            ),
            (
                0x0602,
                "WAVE_PAUSE_REMOVE",
                Some("WavePauseRemove"),
                Some(vec![("decisionId", bn(32)), ("pauseId", u(32)), ("expectedPauseVersion", u(32))]),
                Form::Envelope,
            ),
            (
                0x0603,
                "DECISION_OPEN",
                Some("DecisionOpen"),
                Some(vec![
                    ("decisionId", bn(32)),
                    ("expectedConfigVersion", u(32)),
                    ("workCreditAU", u(128)),
                    ("workFundTokens", u(128)),
                ]),
                Form::Envelope,
            ),
            (
                0x0604,
                "SUBMISSION_CREATE",
                Some("SubmissionCreate"),
                Some(vec![
                    ("decisionId", bn(32)),
                    ("expectedConfigVersion", u(32)),
                    ("manifestHash", bn(32)),
                    ("contentCid", cid()),
                ]),
                Form::Envelope,
            ),
            (
                0x0605,
                "SUBMISSION_WITHDRAW",
                Some("SubmissionWithdraw"),
                Some(vec![("entryId", bn(32)), ("expectedVersion", u(32))]),
                Form::Envelope,
            ),
            (
                0x0606,
                "VOTE_SET",
                Some("VoteSet"),
                Some(vec![
                    ("decisionId", bn(32)),
                    ("expectedConfigVersion", u(32)),
                    ("entryId", bn(32)),
                    ("amount", i(64)),
                    ("priorVoteVersion", u(64)),
                    ("budgetScope", u(8)),
                ]),
                Form::Envelope,
            ),
            // P61 1.16 (rule version 7): polls, the count's request and a
            // voter's release, the catalogue's C.4 and C.7 with lane B's
            // bodies (POLL_BALLOT_SET's `wallet`; VOTE_RELEASE by voter).
            (
                0x0607,
                "POLL_CREATE",
                Some("PollCreate"),
                Some(vec![
                    ("waveId", bn(32)),
                    ("optionsHash", bn(32)),
                    ("optionCount", u(8)),
                    ("maxChoices", u(8)),
                    ("closeTime", u(64)),
                    ("minTdh", u(64)),
                    ("onlyPosters", Ty::Bool),
                    ("snapshotDay", u(32)),
                ]),
                Form::Envelope,
            ),
            (
                0x0608,
                "POLL_BALLOT_SET",
                Some("PollBallotSet"),
                Some(vec![("pollId", bn(32)), ("selection", u(32)), ("priorVersion", u(32)), ("wallet", Ty::Address)]),
                Form::Envelope,
            ),
            (
                0x0609,
                "SETTLEMENT_REQUEST",
                Some("SettlementRequest"),
                Some(vec![("decisionId", bn(32)), ("occurrence", u(32)), ("maxEntries", u(16))]),
                Form::Envelope,
            ),
            (
                0x060A,
                "VOTE_RELEASE",
                Some("VoteRelease"),
                Some(vec![("decisionId", bn(32)), ("voter", bn(32))]),
                Form::Envelope,
            ),
            // P61 1.28 "Decision export" (rule version 18): a decision's
            // export settings (the draft rules in
            // draft C).
            (
                0x060B,
                "DECISION_EXPORT_SET",
                Some("DecisionExportSet"),
                Some(vec![
                    ("waveId", bn(32)),
                    ("decisionId", bn(32)),
                    ("expectedExportVersion", u(32)),
                    ("exportLine", Ty::Address),
                    ("exportNoticeSec", u(32)),
                    ("exportWindowSec", u(32)),
                ]),
                Form::Envelope,
            ),
            // P61 "Submission edits: rule version 17": an entry's new content.
            (
                0x060C,
                "SUBMISSION_EDIT",
                Some("SubmissionEdit"),
                Some(vec![
                    ("entryId", bn(32)),
                    ("expectedVersion", u(32)),
                    ("manifestHash", bn(32)),
                    ("contentCid", cid()),
                ]),
                Form::Envelope,
            ),
            (
                0x0610,
                "DECISION_CREATE",
                Some("DecisionCreate"),
                Some(
                    [
                        vec![("waveId", bn(32)), ("expectedVersion", u(32))],
                        groups_decision(),
                        vec![("metadataCid", cid()), ("decision", st("DecisionConfig"))],
                    ]
                    .concat(),
                ),
                Form::Envelope,
            ),
            (
                0x0611,
                "DECISION_ARCHIVE",
                Some("DecisionArchive"),
                Some(vec![("decisionId", bn(32)), ("expectedConfigVersion", u(32)), ("disposition", u(8))]),
                Form::Envelope,
            ),
            (
                0x0701,
                "RATING_SET",
                Some("RatingSet"),
                Some(vec![
                    ("matter", u(8)),
                    ("targetKind", u(8)),
                    ("target", bn(32)),
                    ("category", bn(32)),
                    ("categoryName", string(100)),
                    ("value", i(64)),
                    ("priorVersion", u(64)),
                ]),
                Form::Envelope,
            ),
            // P65 section 10 (the pTDH row): proxy TDH. PTDH_RATE is
            // RATING_SET's seven fields, then the grant.
            (
                0x0801,
                "PTDH_GRANT",
                Some("PtdhGrant"),
                Some(vec![
                    ("scope", st("GrantScope")),
                    ("endDay", u(32)),
                    ("grantees", list(st("PtdhGrantee"), crate::ptdh_ops::MAX_GRANTEES)),
                    ("amounts", list(u(64), crate::ptdh_ops::MAX_GRANTEES)),
                ]),
                Form::Envelope,
            ),
            (
                0x0802,
                "PTDH_REVOKE",
                Some("PtdhRevoke"),
                Some(vec![("grantIds", list(bn(32), crate::ptdh_ops::MAX_REVOKES))]),
                Form::Envelope,
            ),
            (
                0x0803,
                "PTDH_END_SET",
                Some("PtdhEndSet"),
                Some(vec![("grantId", bn(32)), ("endDay", u(32))]),
                Form::Envelope,
            ),
            (
                0x0804,
                "PTDH_RATE",
                Some("PtdhRate"),
                Some(vec![
                    ("matter", u(8)),
                    ("targetKind", u(8)),
                    ("target", bn(32)),
                    ("category", bn(32)),
                    ("categoryName", string(100)),
                    ("value", i(64)),
                    ("priorVersion", u(64)),
                    ("grantId", bn(32)),
                ]),
                Form::Envelope,
            ),
            (
                0x0901,
                "BALANCE_TRANSFER",
                Some("BalanceTransfer"),
                Some(vec![
                    ("assetId", bn(32)),
                    ("amount", u(128)),
                    ("recipientKind", u(8)),
                    ("recipient", bn(32)),
                    ("memo", opt(bn(32))),
                ]),
                Form::Envelope,
            ),
            // CHAIN-SPEC 1.11 and 1.10: payout routes and pending credits.
            (
                0x0902,
                "PAYOUT_SET",
                Some("PayoutSet"),
                Some(vec![("validatorKeyId", bn(32)), ("recipients", list(st("PayoutRecipient"), MAX_PAYOUT_LIST))]),
                Form::Envelope,
            ),
            (
                0x0903,
                "PENDING_CLAIM",
                Some("PendingClaim"),
                Some(vec![("pendingIds", set(bn(32), 16))]),
                Form::Envelope,
            ),
            // CHAIN-SPEC 1.13: award delivery.
            (0x0904, "AWARD_DELIVERY_SET", Some("AwardDeliverySet"), Some(vec![("mode", u(8))]), Form::Envelope),
            (
                0x0905,
                "AWARD_CLAIM",
                Some("AwardClaim"),
                Some(vec![("amount", u(128)), ("maxCredits", u(16))]),
                Form::Envelope,
            ),
            // P61 "Batch payments" (rule version 18): 1 to 32 outputs.
            (
                0x0909,
                "BATCH_TRANSFER",
                Some("BatchTransfer"),
                Some(vec![("assetId", bn(32)), ("outputs", list(st("BatchOutput"), crate::batch::MAX_OUTPUTS))]),
                Form::Envelope,
            ),
            // P61 "Fee sponsors: rule version 11": P61's form of P40 §10.2
            // and §10.3, P40's always-fixed fields and REVOKE's
            // expectedVersion dropped (no rule version accepted P40's).
            (
                0x0A01,
                "FEE_SPONSOR_SET",
                Some("FeeSponsorSet"),
                Some(vec![
                    ("beneficiaries", set(st("Member"), crate::sponsor::MAX_BENEFICIARIES)),
                    ("ops", set(u(16), crate::sponsor::MAX_OPS)),
                    ("perActionCap", u(128)),
                    ("perBeneficiaryCap", u(128)),
                    ("totalCap", u(128)),
                    ("perBeneficiaryDayCap", u(128)),
                    ("perBeneficiaryDayFailCap", u(128)),
                    ("flags", u(8)),
                    ("expiresAt", u(64)),
                ]),
                Form::Envelope,
            ),
            (
                0x0A02,
                "FEE_SPONSOR_REVOKE",
                Some("FeeSponsorRevoke"),
                Some(vec![("allowanceId", bn(32))]),
                Form::Envelope,
            ),
            // P61 "Escrow: rule version 11": P24's five operations.
            (
                0x0B01,
                "ESCROW_CREATE",
                Some("EscrowCreate"),
                Some(vec![
                    ("template", u(16)),
                    ("assetId", bn(32)),
                    ("target", u(128)),
                    ("initialAmount", u(128)),
                    ("controllerKind", u(8)),
                    ("controller", bn(32)),
                    ("decisionId", bn(32)),
                    ("resultTime", u(64)),
                    ("deadline", u(64)),
                    ("refundTo", Ty::Address),
                    ("payouts", list(st("EscrowPayout"), crate::escrow::MAX_PAYOUTS)),
                ]),
                Form::Envelope,
            ),
            (
                0x0B02,
                "ESCROW_FUND",
                Some("EscrowFund"),
                Some(vec![("escrowId", bn(32)), ("amount", u(128))]),
                Form::Envelope,
            ),
            (0x0B03, "ESCROW_RELEASE", Some("EscrowRelease"), Some(vec![("escrowId", bn(32))]), Form::Envelope),
            (0x0B04, "ESCROW_REFUND", Some("EscrowRefund"), Some(vec![("escrowId", bn(32))]), Form::Envelope),
            (0x0B05, "ESCROW_CANCEL", Some("EscrowCancel"), Some(vec![("escrowId", bn(32))]), Form::Envelope),
            (0x0C01, "VALIDATOR_ENROLL", None, None, Form::ValidatorMessage),
            (0x0C02, "VALIDATOR_CONFIGURE", None, None, Form::None),
            (0x0C03, "VALIDATOR_EXIT", None, None, Form::ValidatorMessage),
            (
                0x0C04,
                "MISBEHAVIOR_SUBMIT",
                Some("MisbehaviorSubmit"),
                Some(vec![
                    ("evidenceType", u(8)),
                    ("keyId", bn(32)),
                    ("height", u(64)),
                    ("round", u(32)),
                    ("itemA", bytes(MAX_EVIDENCE_ITEM)),
                    ("itemB", bytes(MAX_EVIDENCE_ITEM)),
                ]),
                Form::Envelope,
            ),
            // Rule version 13 (P61 "Reading Ethereum by proof"): a header
            // and its link, and one step of a trie path or one part of a
            // receipt's leaf.
            (
                0x0D01,
                "EXTERNAL_CHECKPOINT_SUBMIT",
                Some("ExternalCheckpointSubmit"),
                Some(vec![
                    ("header", bytes(crate::eth_ops::MAX_HEADER_BYTES)),
                    ("via", u(8)),
                    ("child", bytes(crate::eth_ops::MAX_HEADER_BYTES)),
                    ("anchor", u(64)),
                ]),
                Form::Envelope,
            ),
            (
                0x0D02,
                "EXTERNAL_INPUT_SUBMIT",
                Some("ExternalInputSubmit"),
                Some(vec![
                    ("trie", u(8)),
                    ("number", u(64)),
                    ("account", Ty::Address),
                    ("key", bn(32)),
                    ("skip", u(8)),
                    ("nodes", list(bytes(crate::eth_ops::MAX_NODE_BYTES), crate::eth_ops::MAX_NODES)),
                    ("logPos", u(16)),
                    ("line", u(16)),
                    ("last", u(8)),
                ]),
                Form::Envelope,
            ),
            // Rule version 19 (P61 "The network account and the Main
            // Stage", proposed): a NETWORK proposal's one action, which
            // names the Main Stage; never a transaction of its own.
            (0x0D08, "MAIN_STAGE_SET", Some("MainStageSet"), Some(vec![("decisionId", bn(32))]), Form::Envelope),
            // Rule version 18 (P61 1.31, "Decision export and delivery
            // jobs"): a decision's result into the outbox, and the bounties
            // on its pending entries.
            (
                0x0D09,
                "DECISION_EXPORT",
                Some("DecisionExport"),
                Some(vec![("decisionId", bn(32)), ("D", u(64))]),
                Form::Envelope,
            ),
            (
                0x0D0A,
                "DELIVERY_JOB_FUND",
                Some("DeliveryJobFund"),
                Some(vec![("index", u(64)), ("startAmount", u(128)), ("maxAmount", u(128)), ("riseSec", u(32))]),
                Form::Envelope,
            ),
            (0x0D0B, "DELIVERY_FEE_CLAIM", Some("DeliveryFeeClaim"), Some(vec![("jobId", bn(32))]), Form::Envelope),
            (0x0D0C, "DELIVERY_JOB_SETTLE", Some("DeliveryJobSettle"), Some(vec![("jobId", bn(32))]), Form::Envelope),
            (
                0x0E01,
                "PROTOCOL_UPGRADE_SCHEDULE",
                Some("ProtocolUpgradeSchedule"),
                Some(vec![
                    ("ruleVersion", u(32)),
                    ("ruleSetHash", bn(32)),
                    ("activationHeight", u(64)),
                    ("activationCycle", u(32)),
                    ("programIdsRoot", bn(32)),
                    ("migrationPlanHash", bn(32)),
                    ("approvalRef", bn(32)),
                ]),
                Form::Envelope,
            ),
            (
                0x0E02,
                "PROTOCOL_UPGRADE_CANCEL",
                Some("ProtocolUpgradeCancel"),
                Some(vec![("ruleVersion", u(32)), ("ruleSetHash", bn(32)), ("approvalRef", bn(32))]),
                Form::Envelope,
            ),
            // 6529 AI's part A, the model list (`ai_models`). Step 1's CE
            // maxima: each Cid 64 bytes, one AuditRef of at most 4 proof
            // kinds.
            (
                0x1001,
                "MODEL_REGISTER",
                Some("ModelRegister"),
                Some(vec![
                    ("kind", u(8)),
                    ("inputs", u(8)),
                    ("outputs", u(16)),
                    ("filesCid", cid()),
                    ("cidProfile", u(8)),
                    ("filesRoot", bn(32)),
                    ("totalBytes", u(64)),
                    ("licenseId", u(16)),
                    ("licenseClass", u(8)),
                    ("conditions", u(32)),
                    ("engines", u(16)),
                    ("manifestCid", cid()),
                    ("manifestSha256", bn(32)),
                    ("baseModelId", bn(32)),
                    ("relation", u(8)),
                    ("auditRef", list(st("AuditRef"), crate::ai_models::MAX_AUDIT_REFS)),
                ]),
                Form::Envelope,
            ),
            (0x1002, "MODEL_WITHDRAW", Some("ModelWithdraw"), Some(vec![("modelId", bn(32))]), Form::Envelope),
            // P61 1.17 (the AI row): 6529 AI's providers.
            // Step 1's CE maxima: `docCid` 64 bytes, 3 contacts of at most
            // 64 bytes each.
            (
                0x1004,
                "PROVIDER_REGISTER",
                Some("ProviderRegister"),
                Some(vec![
                    ("offers", u(8)),
                    ("classes", u(8)),
                    ("docCid", cid()),
                    ("docHash", bn(32)),
                    ("contact", list(bytes(MAX_CONTACT_BYTES), MAX_CONTACTS)),
                ]),
                Form::Envelope,
            ),
            (
                0x1005,
                "PROVIDER_UPDATE",
                Some("ProviderUpdate"),
                Some(vec![
                    ("expectedVersion", u(32)),
                    ("offers", u(8)),
                    ("classes", u(8)),
                    ("docCid", cid()),
                    ("docHash", bn(32)),
                    ("pause", u(8)),
                    ("contact", list(bytes(MAX_CONTACT_BYTES), MAX_CONTACTS)),
                ]),
                Form::Envelope,
            ),
            // SERVING_GRANT, a variant body (`SERVING_GRANT_CASES`): case 1,
            // the signed form, is the row's; case 2, the own form, follows
            // the rows. Step 1's CE maxima: 60 keys, 24 proofs of at most
            // 64 bytes, a signature of at most 65. The signed form names its
            // anchor, an ended epoch and its mix, as fields 7 and 8.
            (
                0x1009,
                "SERVING_GRANT",
                Some("ServingGrantPost"),
                Some(serving_grant_fields(vec![
                    ("anchorEpoch", u(64)),
                    ("anchorMix", bn(32)),
                    ("signature", bytes(65)),
                ])),
                Form::Envelope,
            ),
            // 6529 AI's paid channels (`ai_channels`, rule version 15).
            // Step 1's CE maxima: each signature 65 bytes.
            (
                0x1010,
                "CHANNEL_OPEN",
                Some("ChannelOpen"),
                Some(vec![
                    ("provider", bn(32)),
                    ("amount", u(128)),
                    ("expiresAt", u(64)),
                    ("keyType", u(8)),
                    ("key", bn(32)),
                ]),
                Form::Envelope,
            ),
            (
                0x1012,
                "CHANNEL_CLAIM",
                Some("ChannelClaim"),
                Some(vec![
                    ("channelId", bn(32)),
                    ("cumulative", u(128)),
                    ("increase", u(128)),
                    ("seq", u(64)),
                    ("lastReceipt", bn(32)),
                    ("issuedAt", u(64)),
                    ("signature", bytes(crate::ai_channels::SIG_MAX)),
                ]),
                Form::Envelope,
            ),
            (
                0x1013,
                "CHANNEL_CLOSE_COOP",
                Some("ChannelCloseCoop"),
                Some(vec![
                    ("channelId", bn(32)),
                    ("finalPaid", u(128)),
                    ("payerSig", bytes(crate::ai_channels::SIG_MAX)),
                    ("providerSig", bytes(crate::ai_channels::SIG_MAX)),
                    ("validUntil", u(64)),
                ]),
                Form::Envelope,
            ),
            // Founder-run champions (`champions`, rule version 17), module
            // 0x11. Step 1's CE maxima: the consent 65 bytes, a store root's
            // CID 64.
            (
                0x1101,
                "CHAMPION_CREATE",
                Some("ChampionCreate"),
                Some(vec![
                    ("champion", bn(32)),
                    ("charterHash", bn(32)),
                    ("dailyOutCap", u(128)),
                    ("consent", bytes(crate::champions::CONSENT_MAX)),
                ]),
                Form::Envelope,
            ),
            (
                0x1134,
                "STORE_ROOT_SET",
                Some("StoreRootSet"),
                Some(vec![
                    ("store", u(8)),
                    ("flags", u(8)),
                    ("version", u(32)),
                    ("cid", bytes(crate::champions::CID_MAX)),
                    ("sizeBytes", u(64)),
                ]),
                Form::Envelope,
            ),
            (
                0x1135,
                "CHAMPION_UPDATE",
                Some("ChampionUpdate"),
                Some(vec![
                    ("champion", bn(32)),
                    ("fields", u(8)),
                    ("charterHash", bn(32)),
                    ("dailyOutCap", u(128)),
                    ("paused", u(8)),
                ]),
                Form::Envelope,
            ),
            // Champion key creation (`champion_keys`, rule version 18),
            // module 0x11. A bitmap's maximum is a bit for each of a list's
            // 626 seats at most; the signature is one BLS aggregate.
            (
                0x1136,
                "CHAMPION_LIST",
                Some("ChampionList"),
                Some(vec![
                    ("champion", bn(32)),
                    ("term", u(32)),
                    ("seatTable", bn(32)),
                    ("attempt", u(32)),
                    ("step", u(8)),
                    ("turn", u(32)),
                    ("digest", bn(32)),
                    ("mark", u(8)),
                    ("senderDay", u(32)),
                    ("senderIndex", u(32)),
                    ("seats", bytes(crate::champion_keys::BITMAP_MAX)),
                    ("out", bytes(crate::champion_keys::BITMAP_MAX)),
                    ("endorsers", bytes(crate::champion_keys::BITMAP_MAX)),
                    ("signature", bytes(crate::champion_keys::SIGNATURE_BYTES)),
                ]),
                Form::Envelope,
            ),
            (0x1137, "CHAMPION_RELEASE", Some("ChampionRelease"), Some(vec![("champion", bn(32))]), Form::Envelope),
            // Rule version 18 (P61 1.26, "Bridge"): the bridge, the
            // catalogue's module 0x13; 0x1303 BRIDGE_CLAIM stays reserved and
            // unused.
            (
                0x1301,
                "BRIDGE_LOCK",
                Some("BridgeLock"),
                Some(vec![("lineId", bn(32)), ("amount", u(128)), ("recipient", bn(32))]),
                Form::Envelope,
            ),
            (
                0x1302,
                "BRIDGE_BURN",
                Some("BridgeBurn"),
                Some(vec![("lineId", bn(32)), ("amount", u(128)), ("recipient", bn(32))]),
                Form::Envelope,
            ),
            (0x1304, "BRIDGE_REFUND", Some("BridgeRefund"), Some(vec![("n", u(64))]), Form::Envelope),
            // Rule version 12 (catalogue F.1): created assets, module 0x14.
            // A symbol's CE maximum is 11 bytes; its alphabet is step 6's.
            (
                0x1401,
                "ASSET_CREATE",
                Some("AssetCreate"),
                Some(vec![
                    ("symbol", string(crate::asset_ops::MAX_SYMBOL)),
                    ("decimals", u(8)),
                    ("cap", u(128)),
                    ("supplyMode", u(8)),
                    ("initialSupply", u(128)),
                    ("metadataCid", cid()),
                ]),
                Form::Envelope,
            ),
            (
                0x1402,
                "ASSET_MINT",
                Some("AssetMint"),
                Some(vec![("assetId", bn(32)), ("amount", u(128)), ("recipientKind", u(8)), ("recipient", bn(32))]),
                Form::Envelope,
            ),
            (
                0x1403,
                "ASSET_BURN",
                Some("AssetBurn"),
                Some(vec![("assetId", bn(32)), ("amount", u(128))]),
                Form::Envelope,
            ),
            // Rule version 12 (catalogue NF1): the 6529 NFT's basic types,
            // their lists at the layouts' ceilings; the keys in force are
            // step 6's.
            (
                0x1405,
                "COLLECTION_CREATE",
                Some("CollectionCreate"),
                Some(vec![
                    ("conservationTier", u(8)),
                    ("delayDays", u(8)),
                    ("bans", set(u(8), crate::nft_ops::MAX_BANS_CE)),
                    ("metadataCid", cid()),
                ]),
                Form::Envelope,
            ),
            // Rule version 18 (`content`): a power's renounce.
            (
                0x1406,
                "POWER_RENOUNCE",
                Some("PowerRenounce"),
                Some(vec![("objectKind", u(8)), ("objectId", bn(32)), ("power", u(8)), ("creator", u(8))]),
                Form::Envelope,
            ),
            (
                0x1407,
                "WORK_CREATE",
                Some("WorkCreate"),
                Some(vec![
                    ("collectionId", bn(32)),
                    ("hasController", u(8)),
                    ("creators", list(bn(32), crate::nft_ops::MAX_CREATORS_CE)),
                    ("contentRoot", bn(32)),
                    ("manifestHash", bn(32)),
                    ("contentCid", cid()),
                    ("storageGrade", u(8)),
                    ("mutability", u(8)),
                    ("conservationTier", u(8)),
                    ("floor", u(16)),
                    ("rights", st("Rights")),
                    ("powers", set(st("PowerTerm"), crate::nft_ops::MAX_POWERS_CE)),
                    ("delayDays", u(8)),
                    ("primarySplit", list(st("Share"), crate::nft_ops::MAX_SHARES_CE)),
                    ("resaleSplit", list(st("Share"), crate::nft_ops::MAX_SHARES_CE)),
                    ("noExport", u(8)),
                    ("reEditionOf", bn(32)),
                ]),
                Form::Envelope,
            ),
            (
                0x1408,
                "NFT_MINT",
                Some("NftMint"),
                Some(vec![
                    ("workId", bn(32)),
                    ("classIndex", u(8)),
                    ("mints", list(st("MintEntry"), crate::nft_ops::MAX_MINTS_CE)),
                    ("pay", u(128)),
                    ("resultTime", u(64)),
                    ("awardIndex", u(32)),
                ]),
                Form::Envelope,
            ),
            (
                0x1409,
                "NFT_TRANSFER",
                Some("NftTransfer"),
                Some(vec![
                    ("workId", bn(32)),
                    ("classIndex", u(8)),
                    ("serial", u(64)),
                    ("quantity", u(64)),
                    ("recipientKind", u(8)),
                    ("recipient", bn(32)),
                    ("asReceipt", u(8)),
                    ("fee", u(128)),
                ]),
                Form::Envelope,
            ),
            (
                0x140A,
                "NFT_BURN",
                Some("NftBurn"),
                Some(vec![("workId", bn(32)), ("classIndex", u(8)), ("serial", u(64)), ("quantity", u(64))]),
                Form::Envelope,
            ),
            // Rule version 18 (`content`): an offer of a new version, or a
            // freeze.
            (
                0x140B,
                "CONTENT_SET",
                Some("ContentSet"),
                Some(vec![
                    ("workId", bn(32)),
                    ("act", u(8)),
                    ("manifestHash", bn(32)),
                    ("contentRoot", bn(32)),
                    ("contentCid", cid()),
                    ("noteHash", bn(32)),
                ]),
                Form::Envelope,
            ),
            // Rule version 14 (catalogue NF2): the 6529 NFT market.
            (
                0x140C,
                "ORDER_CREATE",
                Some("OrderCreate"),
                Some(vec![
                    ("side", u(8)),
                    ("workId", bn(32)),
                    ("classIndex", u(8)),
                    ("serial", u(64)),
                    ("quantity", u(64)),
                    ("unitPrice", u(128)),
                    ("endUnitPrice", u(128)),
                    ("payAsset", bn(32)),
                    ("startMs", u(64)),
                    ("expiresMs", u(64)),
                    ("taker", bn(32)),
                    ("makerFee", st("Fee")),
                    ("bind", bn(32)),
                    ("minKeep", u(128)),
                ]),
                Form::Envelope,
            ),
            (
                0x140D,
                "ORDER_CANCEL",
                Some("OrderCancel"),
                Some(vec![("orders", set(st("OrderCancelEntry"), crate::market_ops::MAX_CANCEL_ENTRIES))]),
                Form::Envelope,
            ),
            (
                0x140E,
                "ORDER_FILL",
                Some("OrderFill"),
                Some(vec![
                    ("orderRef", bn(32)),
                    ("quantity", u(64)),
                    ("serial", u(64)),
                    ("limit", u(128)),
                    ("takerFee", st("Fee")),
                    ("signed", opt(bytes(crate::market_ops::MAX_SIGNED_BYTES))),
                    ("coSigs", list(bytes(crate::market_ops::SIG_BYTES as u32), crate::market_ops::MAX_CO_SIGS)),
                ]),
                Form::Envelope,
            ),
            (
                0x1410,
                "CREATOR_ACCEPT",
                Some("CreatorAccept"),
                Some(vec![
                    ("workId", bn(32)),
                    ("manifestHash", bn(32)),
                    ("classCount", u(8)),
                    ("floor", u(16)),
                    ("accept", u(8)),
                ]),
                Form::Envelope,
            ),
            (
                0x1411,
                "CLASS_ADD",
                Some("ClassAdd"),
                Some(vec![
                    ("workId", bn(32)),
                    ("role", u(8)),
                    ("variation", u(8)),
                    ("supplyRule", u(8)),
                    ("cap", u(64)),
                    ("startMs", u(64)),
                    ("endMs", u(64)),
                    ("decisionId", bn(32)),
                    ("unitsPerAward", u(64)),
                    ("numbering", u(8)),
                    ("binding", u(8)),
                    ("saleHandler", u(8)),
                    ("price", u(128)),
                    ("giftRule", u(8)),
                    ("giftFee", u(128)),
                    ("saleFloor", u(128)),
                    ("resale", st("ResaleTerms")),
                    ("perMintMax", u(32)),
                ]),
                Form::Envelope,
            ),
            (
                0x1413,
                "RECEIPT_ACCEPT",
                Some("ReceiptAccept"),
                Some(vec![("receiptId", bn(32)), ("fee", u(128))]),
                Form::Envelope,
            ),
            // Rule version 18 (`content`): a delayed act's cancel, and a
            // holder's acceptance of a version.
            (
                0x1415,
                "POWER_CANCEL",
                Some("PowerCancel"),
                Some(vec![
                    ("objectKind", u(8)),
                    ("objectId", bn(32)),
                    ("slot", u(8)),
                    ("index", u(8)),
                    ("creator", u(8)),
                ]),
                Form::Envelope,
            ),
            (
                0x1430,
                "CONTENT_ACCEPT",
                Some("ContentAccept"),
                Some(vec![("workId", bn(32)), ("classIndex", u(8)), ("serial", u(64)), ("version", u(32))]),
                Form::Envelope,
            ),
            // Rule version 19 (P61 "Pools"): pools, module 0x15.
            (
                0x1501,
                "POOL_CREATE",
                Some("PoolCreate"),
                Some(vec![
                    ("assetA", bn(32)),
                    ("assetB", bn(32)),
                    ("amountA", u(128)),
                    ("amountB", u(128)),
                    ("feeBps", u(16)),
                ]),
                Form::Envelope,
            ),
            (
                0x1502,
                "POOL_ADD_LIQUIDITY",
                Some("PoolAddLiquidity"),
                Some(vec![("poolId", bn(32)), ("maxA", u(128)), ("maxB", u(128)), ("minShares", u(128))]),
                Form::Envelope,
            ),
            (
                0x1503,
                "POOL_REMOVE_LIQUIDITY",
                Some("PoolRemoveLiquidity"),
                Some(vec![("poolId", bn(32)), ("shares", u(128)), ("minA", u(128)), ("minB", u(128))]),
                Form::Envelope,
            ),
            (
                0x1504,
                "POOL_SWAP",
                Some("PoolSwap"),
                Some(vec![("poolId", bn(32)), ("assetIn", bn(32)), ("amountIn", u(128)), ("minOut", u(128))]),
                Form::Envelope,
            ),
        ];
        // Rule version 19 (`wallet_delegates`, proposed): a contract
        // wallet's delegate, appointed and renounced, in code order among
        // the rest. Their rows are that module's until the pinned registry
        // assigns their numbers (`wallet_delegates::op_rows`).
        let mut rows = rows;
        if display {
            for (name, fields) in crate::market_orders::nested() {
                assert!(s.insert(name, fields).is_none());
            }
            let (name, fields) = crate::nft_rights::nested().into_iter().find(|v| v.0 == "NftSetApproval").unwrap();
            assert!(s.insert(name, fields).is_none());
            for (name, fields) in crate::standing::nested() {
                assert!(s.insert(name, fields).is_none());
            }
            for (name, fields) in crate::nft_rights::nested() {
                if matches!(name, "NftClassRef" | "NftSlot" | "NftRecipeIn" | "NftRecipeOut" | "NftCite") {
                    assert!(s.insert(name, fields).is_none());
                }
            }
            for (name, fields) in crate::nft_works::nested() {
                if matches!(name, "Dep" | "State" | "Transition") {
                    assert!(s.insert(name, fields).is_none());
                }
            }
            for (name, fields) in crate::ai_payments::nested() {
                if matches!(name, "PayKeyAdd" | "TicketItem") {
                    assert!(s.insert(name, fields).is_none());
                }
            }
            let (name, fields) = crate::nft_rights::nested().into_iter().find(|v| v.0 == "NftGrant").unwrap();
            assert!(s.insert(name, fields).is_none());
        } else {
            rows.retain(|r| !matches!(r.0, 0x0b06..=0x0b08|0x0b10..=0x0b18|0x1006..=0x1008|0x1011|0x1014|0x1016|0x1018..=0x101b|0x1404|0x1412|0x1414|0x1416|0x1417|0x1431..=0x1434|0x1437..=0x143e|0x1106|0x1108|0x110a..=0x110c|0x1110|0x1114|0x1427|0x144b..=0x144e|0x1442|0x1443|0x0906..=0x0908 | 0x1420 | 0x1421 | 0x1440 | 0x1441 | 0x1464..=0x1466));
        }
        if proposals {
            rows.extend(crate::wallet_delegates::op_rows());
        } else {
            rows.retain(|r| !POOL_OPS.contains(&r.0) && !NETWORK_OPS.contains(&r.0) && r.0 != 0x0509);
        }
        rows.sort_by_key(|r| r.0);

        let mut ops = Vec::new();
        for (code, name, primary, fields, form) in rows {
            if let (Some(p), Some(f), Form::Envelope) = (primary, fields, form) {
                s.insert(body_name(p), f);
                s.insert(p, vec![("header", st("TxHeader")), ("body", st(body_name(p)))]);
            }
            let cases: &'static [(u16, &'static str)] =
                if code == crate::ops::code::SERVING_GRANT { &SERVING_GRANT_CASES } else { &[] };
            ops.push(OpDef { code, name, primary, form, cases });
        }
        // SERVING_GRANT's case 2, the own form, with `postBeforeSeconds` as
        // field 7.
        let own = SERVING_GRANT_CASES[1].1;
        s.insert(body_name(own), serving_grant_fields(vec![("postBeforeSeconds", u(64))]));
        s.insert(own, vec![("header", st("TxHeader")), ("body", st(body_name(own)))]);

        // IDENTITY_CREATE opVersion 2 (P41 §4.1, proposed, not adopted):
        // registered so its type hash is reproducible, never enabled.
        let mut v2 = identity_create;
        v2.extend([
            ("grantee", opt(bn(32))),
            ("granteeKeyType", u(8)),
            ("granteePublicKey", bytes(128)),
            ("ops", set(u(16), 32)),
            ("flags", u(16)),
            ("scopes", set(st("Scope"), 8)),
            ("budgets", set(st("BudgetLimit"), 4)),
            ("notBefore", u(64)),
            ("expiresAt", u(64)),
        ]);
        s.insert("IdentityCreate2Body", v2);
        s.insert("IdentityCreate2", vec![("header", st("TxHeader")), ("body", st("IdentityCreate2Body"))]);

        // POLICY_SET and RECOVERY_START at opVersion 2 (rule version 9,
        // proposed, `wallet_rules`): an address account's Policy version 2,
        // and RECOVERY_START's signed `starters`, a bitmask over member
        // indexes.
        s.insert("PolicySet2Body", policy2_fields());
        s.insert("PolicySet2", vec![("header", st("TxHeader")), ("body", st("PolicySet2Body"))]);
        let mut recovery2 = policy2_fields();
        recovery2.push(("starters", u(16)));
        s.insert("RecoveryStart2Body", recovery2);
        s.insert("RecoveryStart2", vec![("header", st("TxHeader")), ("body", st("RecoveryStart2Body"))]);

        // Rule version 15's forms (proposed, `proposal_actions`): for each
        // listed pair its create type, its member approval and their
        // bodies, for each rule change its bearer approval digest, and
        // PROPOSAL_EXECUTE opVersion 3's type and body. PROPOSAL_CREATE
        // opVersion 2 and PROPOSAL_APPROVE opVersion 3 are variant bodies
        // whose pair picks the primary type (`proposal_actions::variant_primary`).
        for (name, fields) in crate::proposal_actions::structs() {
            s.insert(name, fields);
        }

        // Rule version 19's NETWORK forms (proposed, `network`): the
        // catalogue's N3.15 types, PROPOSAL_CREATE opVersion 2's Main Stage
        // type, PROPOSAL_APPROVE and PROPOSAL_EXECUTE at opVersion 2, what
        // an approver signs, and what a contract wallet's delegate signs for
        // it.
        if proposals {
            for (name, fields) in crate::network::structs() {
                s.insert(name, fields);
            }
        }

        Registry::finish(s, ops)
    }

    /// The registry over these structs and operations, with each struct's
    /// encodeType and typeHash. Every struct a field names must be among
    /// them.
    fn finish(structs: BTreeMap<&'static str, Fields>, ops: Vec<OpDef>) -> Registry {
        fn named(t: &Ty, out: &mut Vec<&'static str>) {
            match t {
                Ty::Struct(n) => out.push(n),
                Ty::List(t, _) | Ty::Set(t, _) | Ty::Opt(t) => named(t, out),
                _ => {}
            }
        }
        for (name, fields) in &structs {
            let mut refs = Vec::new();
            for (_, t) in fields {
                named(t, &mut refs);
            }
            for r in refs {
                assert!(structs.contains_key(r), "struct {name} names {r}, which the registry doesn't hold");
            }
        }
        let mut r = Registry { structs, encode_types: BTreeMap::new(), type_hashes: BTreeMap::new(), ops };
        let names: Vec<&'static str> = r.structs.keys().copied().collect();
        for n in names {
            let et = r.compute_encode_type(n);
            r.type_hashes.insert(n, keccak256(et.as_bytes()));
            r.encode_types.insert(n, et);
        }
        r
    }

    /// A registry of other structs than P40's, with no operations: the
    /// CE codec for another schema, such as the state records'. Each name
    /// once, and a struct may name only structs of the same list; anything
    /// else is a bug in the caller's table, and this panics naming it.
    pub fn with_structs(structs: Vec<(&'static str, Fields)>) -> Registry {
        let mut map = BTreeMap::new();
        for (name, fields) in structs {
            assert!(map.insert(name, fields).is_none(), "struct {name} twice");
        }
        Registry::finish(map, Vec::new())
    }

    /// A struct's fields, or `None` for an unknown name.
    pub fn fields(&self, name: &str) -> Option<&Fields> {
        self.structs.get(name)
    }

    /// Every struct name, ascending.
    pub fn struct_names(&self) -> impl Iterator<Item = &'static str> + '_ {
        self.structs.keys().copied()
    }

    /// P40 §3.2's rows and P61's, in code order.
    pub fn ops(&self) -> &[OpDef] {
        &self.ops
    }

    /// The row of an operation code.
    pub fn op(&self, code: u16) -> Option<&OpDef> {
        self.ops.iter().find(|o| o.code == code)
    }

    /// A variant body's cases at (opType, opVersion), each with its
    /// primary type: SERVING_GRANT's at opVersion 1. `None` for a body
    /// that is no variant, or an opVersion with no schema.
    pub fn variant_cases(&self, op_type: u16, op_version: u16) -> Option<&'static [(u16, &'static str)]> {
        let d = self.op(op_type)?;
        (op_version == 1 && !d.cases.is_empty() && d.form == Form::Envelope).then_some(d.cases)
    }

    /// The EIP-712 primary type of (opType, opVersion) when its schema is
    /// written: `<Name>` for opVersion 1, `<Name><n>` for n >= 2 (P40 §3.7
    /// rule 2); a variant body's first case's (`variant_cases` gives each
    /// case's). Whether a rule version accepts it is the rules' question.
    pub fn primary_type(&self, op_type: u16, op_version: u16) -> Option<&'static str> {
        if op_type == crate::champion_governance::RESHARE && self.structs.contains_key("KeyCommitteeReshare3Body") {
            return (op_version == crate::champion_governance::rotation::VERSION).then_some("KeyCommitteeReshare3");
        }
        if op_type == crate::champion_lifecycle::ACT && self.structs.contains_key("ChampionAct4Body") {
            return (op_version == crate::champion_lifecycle::VOTED_ACT_VERSION).then_some("ChampionAct4");
        }
        if op_type == crate::champion_lifecycle::ACT && self.structs.contains_key("ChampionAct3Body") {
            return (op_version == crate::champion_lifecycle::PERSONAL_ACT_VERSION).then_some("ChampionAct3");
        }
        if op_type == 0x110d && self.structs.contains_key("MandateSet2Body") {
            return (op_version == 2).then_some("MandateSet2");
        }
        let base = self.op(op_type)?;
        if base.form != Form::Envelope {
            return None;
        }
        if op_type == crate::champion_lifecycle::CONSTITUTION && base.primary == Some("ConstitutionAmend2") {
            return (op_version == crate::champion_lifecycle::TEXT_AMEND_VERSION).then_some("ConstitutionAmend2");
        }
        let p = base.primary?;
        if op_version == 1 {
            return Some(p);
        }
        if op_type == crate::binding_release::CANCEL
            && op_version == 2
            && self.structs.contains_key("BindReleaseCancel")
        {
            return Some("BindReleaseCancel");
        }
        let name = format!("{p}{op_version}");
        self.structs.get_key_value(name.as_str()).map(|(k, _)| *k)
    }

    /// EIP-712 `encodeType`: the struct, then every struct it references,
    /// sorted by name.
    pub fn encode_type(&self, name: &str) -> &str {
        self.encode_types.get(name).map(String::as_str).unwrap_or_else(|| panic!("unknown struct {name}"))
    }

    /// EIP-712 `typeHash = keccak256(encodeType)`.
    pub fn type_hash(&self, name: &str) -> B32 {
        *self.type_hashes.get(name).unwrap_or_else(|| panic!("unknown struct {name}"))
    }

    fn compute_encode_type(&self, primary: &'static str) -> String {
        let mut deps = std::collections::BTreeSet::new();
        let mut todo = vec![primary];
        while let Some(n) = todo.pop() {
            for (_, t) in &self.structs[n] {
                if let Some(b) = t.struct_name() {
                    if b != primary && deps.insert(b) {
                        todo.push(b);
                    }
                }
            }
        }
        let mut out = String::new();
        for n in std::iter::once(primary).chain(deps) {
            out.push_str(n);
            out.push('(');
            let f: Vec<String> =
                self.structs[n].iter().map(|(fname, t)| format!("{} {fname}", t.eip712_name())).collect();
            out.push_str(&f.join(","));
            out.push(')');
        }
        out
    }

    /// EIP-712 `hashStruct(name, v)`.
    pub fn hash_struct(&self, name: &str, v: &Value) -> Result<B32, EncodeError> {
        let fields = self.fields(name).ok_or_else(|| EncodeError(format!("unknown struct {name}")))?;
        let vals = match v {
            Value::Struct(vals) if vals.len() == fields.len() => vals,
            _ => return bad(format!("{name}: expected {} fields", fields.len())),
        };
        let mut words = Vec::with_capacity(32 * (fields.len() + 1));
        words.extend_from_slice(&self.type_hash(name));
        for ((fname, t), fv) in fields.iter().zip(vals) {
            self.enc_data(t, fv, &mut words).map_err(|e| EncodeError(format!("{name}.{fname}: {}", e.0)))?;
        }
        Ok(keccak256(&words))
    }

    /// EIP-712 `encodeData` of one field, appended to `out`: one 32-byte
    /// word.
    fn enc_data(&self, t: &Ty, v: &Value, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.check(t, v)?;
        let word = match (t, v) {
            (Ty::Opt(inner), _) => return self.enc_data(inner, v, out),
            (Ty::Struct(n), _) => self.hash_struct(n, v)?,
            (Ty::Bytes(_), Value::Bytes(b)) => keccak256(b),
            (Ty::Str(_), Value::Str(s)) => keccak256(s.as_bytes()),
            (Ty::List(it, _) | Ty::Set(it, _), Value::List(items)) => {
                let mut words = Vec::with_capacity(32 * items.len());
                for x in items {
                    self.enc_data(it, x, &mut words)?;
                }
                keccak256(&words)
            }
            (Ty::Uint(_), Value::Uint(x)) => uint_word(*x),
            (Ty::Int(_), Value::Int(x)) => int_word(*x),
            (Ty::Bool, Value::Bool(x)) => uint_word(*x as u128),
            (Ty::Address, Value::Bytes(b)) => address_word(b.as_slice().try_into().expect("checked")),
            (Ty::BytesN(_), Value::Bytes(b)) => {
                let mut w = [0u8; 32];
                w[..b.len()].copy_from_slice(b);
                w
            }
            _ => return bad("shape"),
        };
        out.extend_from_slice(&word);
        Ok(())
    }

    /// Whether a value has its type's shape and range (sets are checked for
    /// order when encoded).
    fn check(&self, t: &Ty, v: &Value) -> Result<(), EncodeError> {
        match (t, v) {
            (Ty::Uint(n), Value::Uint(x)) => {
                if *n < 128 && *x >> n != 0 {
                    return bad(format!("{x} exceeds uint{n}"));
                }
            }
            (Ty::Int(n), Value::Int(x)) => {
                if *n < 128 {
                    let lim = 1i128 << (n - 1);
                    if *x < -lim || *x >= lim {
                        return bad(format!("{x} exceeds int{n}"));
                    }
                }
            }
            (Ty::Bool, Value::Bool(_)) => {}
            (Ty::Address, Value::Bytes(b)) if b.len() == 20 => {}
            (Ty::BytesN(n), Value::Bytes(b)) if b.len() == *n as usize => {}
            (Ty::Bytes(m), Value::Bytes(b)) => {
                if b.len() > *m as usize {
                    return bad(format!("{} bytes over {m}", b.len()));
                }
            }
            (Ty::Str(m), Value::Str(s)) => {
                if s.len() > *m as usize {
                    return bad(format!("{} bytes over {m}", s.len()));
                }
            }
            (Ty::List(_, m), Value::List(items)) => {
                if items.len() > *m as usize {
                    return bad(format!("{} items over {m}", items.len()));
                }
            }
            (Ty::Set(it, m), Value::List(items)) => {
                if items.len() > *m as usize {
                    return bad(format!("{} items over {m}", items.len()));
                }
                // Strictly ascending by encoding, so a set that has no CE form
                // has no hash either: nobody can sign one.
                let mut prev: Option<Vec<u8>> = None;
                for x in items {
                    let e = self.encode_vec(it, x)?;
                    if prev.as_ref().is_some_and(|p| *p >= e) {
                        return bad("set not strictly ascending");
                    }
                    prev = Some(e);
                }
            }
            (Ty::Opt(inner), _) => return self.check(inner, v),
            (Ty::Struct(_), Value::Struct(_)) => {}
            _ => return bad(format!("{v:?} is not a {t:?}")),
        }
        Ok(())
    }

    /// Whether a value is its type's zero: the value an absent optional
    /// holds (P28 §2.6, §7.6).
    pub fn is_zero(&self, t: &Ty, v: &Value) -> bool {
        match (t, v) {
            (Ty::Uint(_), Value::Uint(x)) => *x == 0,
            (Ty::Int(_), Value::Int(x)) => *x == 0,
            (Ty::Bool, Value::Bool(x)) => !x,
            (Ty::Address | Ty::BytesN(_), Value::Bytes(b)) => b.iter().all(|&x| x == 0),
            (Ty::Bytes(_), Value::Bytes(b)) => b.is_empty(),
            (Ty::Str(_), Value::Str(s)) => s.is_empty(),
            (Ty::List(..) | Ty::Set(..), Value::List(items)) => items.is_empty(),
            (Ty::Opt(inner), _) => self.is_zero(inner, v),
            (Ty::Struct(n), Value::Struct(vals)) => {
                let fields = &self.structs[n];
                fields.len() == vals.len() && fields.iter().zip(vals).all(|((_, ft), fv)| self.is_zero(ft, fv))
            }
            _ => false,
        }
    }

    /// The zero value of a type.
    pub fn zero(&self, t: &Ty) -> Value {
        match t {
            Ty::Uint(_) => Value::Uint(0),
            Ty::Int(_) => Value::Int(0),
            Ty::Bool => Value::Bool(false),
            Ty::Address => Value::Bytes(vec![0; 20]),
            Ty::BytesN(n) => Value::Bytes(vec![0; *n as usize]),
            Ty::Bytes(_) => Value::Bytes(Vec::new()),
            Ty::Str(_) => Value::Str(String::new()),
            Ty::List(..) | Ty::Set(..) => Value::List(Vec::new()),
            Ty::Opt(inner) => self.zero(inner),
            Ty::Struct(n) => Value::Struct(self.structs[n].iter().map(|(_, ft)| self.zero(ft)).collect()),
        }
    }

    /// CE of a value (P28 §2.6). A set must already be strictly ascending.
    pub fn encode(&self, t: &Ty, v: &Value, out: &mut Vec<u8>) -> Result<(), EncodeError> {
        self.check(t, v)?;
        match (t, v) {
            (Ty::Uint(256), Value::Uint(x)) => out.extend_from_slice(&uint_word(*x)),
            (Ty::Uint(n), Value::Uint(x)) => out.extend_from_slice(&x.to_be_bytes()[16 - (*n as usize / 8)..]),
            (Ty::Int(n), Value::Int(x)) => out.extend_from_slice(&x.to_be_bytes()[16 - (*n as usize / 8)..]),
            (Ty::Bool, Value::Bool(x)) => out.push(*x as u8),
            (Ty::Address | Ty::BytesN(_), Value::Bytes(b)) => out.extend_from_slice(b),
            (Ty::Bytes(_), Value::Bytes(b)) => {
                out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                out.extend_from_slice(b);
            }
            (Ty::Str(_), Value::Str(s)) => {
                out.extend_from_slice(&(s.len() as u32).to_be_bytes());
                out.extend_from_slice(s.as_bytes());
            }
            (Ty::List(it, _), Value::List(items)) => {
                out.extend_from_slice(&(items.len() as u32).to_be_bytes());
                for x in items {
                    self.encode(it, x, out)?;
                }
            }
            (Ty::Set(it, _), Value::List(items)) => {
                out.extend_from_slice(&(items.len() as u32).to_be_bytes());
                let mut prev: Option<Vec<u8>> = None;
                for x in items {
                    let mut e = Vec::new();
                    self.encode(it, x, &mut e)?;
                    if prev.as_ref().is_some_and(|p| *p >= e) {
                        return bad("set not strictly ascending");
                    }
                    out.extend_from_slice(&e);
                    prev = Some(e);
                }
            }
            (Ty::Opt(inner), _) => {
                if self.is_zero(inner, v) {
                    out.push(0);
                } else {
                    out.push(1);
                    self.encode(inner, v, out)?;
                }
            }
            (Ty::Struct(n), Value::Struct(vals)) => {
                let fields = &self.structs[n];
                if vals.len() != fields.len() {
                    return bad(format!("{n}: expected {} fields", fields.len()));
                }
                for ((_, ft), fv) in fields.iter().zip(vals) {
                    self.encode(ft, fv, out)?;
                }
            }
            _ => return bad("shape"),
        }
        Ok(())
    }

    /// CE of a value, as a new vector.
    pub fn encode_vec(&self, t: &Ty, v: &Value) -> Result<Vec<u8>, EncodeError> {
        let mut out = Vec::new();
        self.encode(t, v, &mut out)?;
        Ok(out)
    }

    /// Decodes one value of type `t`, rejecting every byte string but the
    /// canonical one (P28 §2.6): a length or count over the maximum
    /// (FIELD_BOUND), a set out of order or repeated (UNSORTED_SET), a bool
    /// other than 0 or 1, an optional tag other than 0 or 1, a present
    /// optional holding zero, or truncation (MALFORMED), and a string that
    /// is not UTF-8 or holds NUL (BAD_TEXT). The rest of P28 §2.5, the
    /// byte-order mark and the noncharacters, is CHAIN-SPEC §1.5's step 6
    /// (`envelope::admit`), so a noncharacter in a handle or a category
    /// name makes a block invalid, not a bad copy.
    pub fn decode(&self, t: &Ty, r: &mut Reader<'_>) -> Result<Value, u16> {
        Ok(match t {
            Ty::Uint(256) => {
                let b = r.take(32)?;
                if b[..16].iter().any(|&x| x != 0) {
                    return Err(codes::FIELD_BOUND);
                }
                Value::Uint(u128::from_be_bytes(b[16..].try_into().expect("16 bytes")))
            }
            Ty::Uint(n) => {
                let b = r.take(*n as usize / 8)?;
                let mut w = [0u8; 16];
                w[16 - b.len()..].copy_from_slice(b);
                Value::Uint(u128::from_be_bytes(w))
            }
            Ty::Int(n) => {
                let b = r.take(*n as usize / 8)?;
                let fill = if b[0] & 0x80 != 0 { 0xff } else { 0 };
                let mut w = [fill; 16];
                w[16 - b.len()..].copy_from_slice(b);
                Value::Int(i128::from_be_bytes(w))
            }
            Ty::Bool => match r.take(1)?[0] {
                0 => Value::Bool(false),
                1 => Value::Bool(true),
                _ => return Err(codes::MALFORMED),
            },
            Ty::Address => Value::Bytes(r.take(20)?.to_vec()),
            Ty::BytesN(n) => Value::Bytes(r.take(*n as usize)?.to_vec()),
            Ty::Bytes(m) => {
                let len = r.len_prefix(*m)?;
                Value::Bytes(r.take(len)?.to_vec())
            }
            Ty::Str(m) => {
                let len = r.len_prefix(*m)?;
                let b = r.take(len)?;
                let s = core::str::from_utf8(b).map_err(|_| codes::BAD_TEXT)?;
                if s.contains('\0') {
                    return Err(codes::BAD_TEXT);
                }
                Value::Str(s.to_owned())
            }
            Ty::List(it, m) => {
                let n = r.len_prefix(*m)?;
                let mut items = Vec::with_capacity(n);
                for _ in 0..n {
                    items.push(self.decode(it, r)?);
                }
                Value::List(items)
            }
            Ty::Set(it, m) => {
                let n = r.len_prefix(*m)?;
                let buf = r.buf;
                let mut items = Vec::with_capacity(n);
                let mut encs: Vec<(usize, usize)> = Vec::with_capacity(n);
                for _ in 0..n {
                    let start = r.pos;
                    items.push(self.decode(it, r)?);
                    encs.push((start, r.pos));
                }
                // The order once every item has decoded (P28 §2.6, as the
                // reference's decoder checks it).
                if encs.windows(2).any(|w| buf[w[0].0..w[0].1] >= buf[w[1].0..w[1].1]) {
                    return Err(codes::UNSORTED_SET);
                }
                Value::List(items)
            }
            Ty::Opt(inner) => match r.take(1)?[0] {
                0 => self.zero(inner),
                1 => {
                    let v = self.decode(inner, r)?;
                    if self.is_zero(inner, &v) {
                        return Err(codes::MALFORMED);
                    }
                    v
                }
                _ => return Err(codes::MALFORMED),
            },
            Ty::Struct(n) => {
                let mut vals = Vec::with_capacity(self.structs[n].len());
                for (_, ft) in &self.structs[n] {
                    vals.push(self.decode(ft, r)?);
                }
                Value::Struct(vals)
            }
        })
    }

    /// Decodes an operation body, struct `name`, giving each failure P40
    /// §2.6's detail: the body field, and the item of a list or set field
    /// or the field of an embedded struct.
    pub fn decode_body(&self, name: &str, r: &mut Reader<'_>) -> Result<Value, Reject> {
        let fields = self.fields(name).ok_or(Reject::new(codes::UNKNOWN_OP))?;
        let mut vals = Vec::with_capacity(fields.len());
        for (k, (_, ft)) in fields.iter().enumerate() {
            let f = k as u32 + 1;
            let v = match ft {
                Ty::List(it, m) | Ty::Set(it, m) => {
                    let n = r.len_prefix(*m).map_err(|c| Reject::field(c, f, 0))?;
                    if name == "MixedRequestBody" && n > r.remaining() / 8 {
                        return Err(Reject::field(codes::MALFORMED, f, 0));
                    }
                    let sorted = matches!(ft, Ty::Set(..));
                    let mut items = Vec::with_capacity(n);
                    let mut encs: Vec<(usize, usize)> = Vec::with_capacity(n);
                    for j in 0..n {
                        let at = |c| Reject::field(c, f, j as u32 + 1);
                        let start = r.pos;
                        items.push(self.decode(it, r).map_err(at)?);
                        encs.push((start, r.pos));
                    }
                    // A set's order once every item has decoded, naming the
                    // first item out of it.
                    if sorted {
                        let buf = r.buf;
                        if let Some(j) = encs.windows(2).position(|w| buf[w[0].0..w[0].1] >= buf[w[1].0..w[1].1]) {
                            return Err(Reject::field(codes::UNSORTED_SET, f, j as u32 + 2));
                        }
                    }
                    Value::List(items)
                }
                Ty::Struct(sn) => self.decode_embedded(sn, f, r)?,
                Ty::Opt(inner) if matches!(**inner, Ty::Struct(_)) => {
                    let Ty::Struct(sn) = **inner else { unreachable!() };
                    match r.take(1).map_err(|c| Reject::field(c, f, 0))?[0] {
                        0 => self.zero(inner),
                        1 => {
                            let v = self.decode_embedded(sn, f, r)?;
                            if self.is_zero(inner, &v) {
                                return Err(Reject::field(codes::MALFORMED, f, 0));
                            }
                            v
                        }
                        _ => return Err(Reject::field(codes::MALFORMED, f, 0)),
                    }
                }
                _ => self.decode(ft, r).map_err(|c| Reject::field(c, f, 0))?,
            };
            vals.push(v);
        }
        Ok(Value::Struct(vals))
    }

    /// An embedded struct of a body. P40 §2.6 names the field inside an
    /// embedded DecisionConfig in the detail; inside any other struct the
    /// detail names the body field alone.
    fn decode_embedded(&self, name: &str, f: u32, r: &mut Reader<'_>) -> Result<Value, Reject> {
        let mut vals = Vec::new();
        for (k, (_, ft)) in self.structs[name].iter().enumerate() {
            let i = if name == "DecisionConfig" { k as u32 + 1 } else { 0 };
            vals.push(self.decode(ft, r).map_err(|c| Reject::field(c, f, i))?);
        }
        Ok(Value::Struct(vals))
    }
}

/// `<Name>Body` for a primary type `<Name>`: leaked once per name at
/// registry build, so the tables can hold `&'static str` keys.
fn body_name(primary: &'static str) -> &'static str {
    Box::leak(format!("{primary}Body").into_boxed_str())
}

impl Ty {
    /// The EIP-712 type name (P28 §7.6): lists and sets are arrays, an
    /// optional is its inner type.
    pub fn eip712_name(&self) -> String {
        match self {
            Ty::Uint(n) => format!("uint{n}"),
            Ty::Int(n) => format!("int{n}"),
            Ty::Bool => "bool".into(),
            Ty::Address => "address".into(),
            Ty::BytesN(n) => format!("bytes{n}"),
            Ty::Bytes(_) => "bytes".into(),
            Ty::Str(_) => "string".into(),
            Ty::List(t, _) | Ty::Set(t, _) => format!("{}[]", t.eip712_name()),
            Ty::Opt(t) => t.eip712_name(),
            Ty::Struct(n) => (*n).into(),
        }
    }

    /// The struct a type names, through lists, sets and optionals.
    pub fn struct_name(&self) -> Option<&'static str> {
        match self {
            Ty::Struct(n) => Some(n),
            Ty::List(t, _) | Ty::Set(t, _) | Ty::Opt(t) => t.struct_name(),
            _ => None,
        }
    }
}

/// A cursor over CE bytes.
#[derive(Clone, Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Reader<'a> {
        Reader { buf, pos: 0 }
    }

    /// Bytes read so far.
    pub fn position(&self) -> usize {
        self.pos
    }

    /// Bytes left.
    pub fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }

    /// The next `n` bytes, or MALFORMED when fewer are left.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], u16> {
        if self.remaining() < n {
            return Err(codes::MALFORMED);
        }
        let b = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(b)
    }

    pub fn u8(&mut self) -> Result<u8, u16> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, u16> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2 bytes")))
    }

    pub fn u32(&mut self) -> Result<u32, u16> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4 bytes")))
    }

    pub fn u64(&mut self) -> Result<u64, u16> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().expect("8 bytes")))
    }

    pub fn u128(&mut self) -> Result<u128, u16> {
        Ok(u128::from_be_bytes(self.take(16)?.try_into().expect("16 bytes")))
    }

    pub fn b32(&mut self) -> Result<B32, u16> {
        Ok(self.take(32)?.try_into().expect("32 bytes"))
    }

    /// A uint32 length or count, at most `max` (FIELD_BOUND).
    pub fn len_prefix(&mut self, max: u32) -> Result<usize, u16> {
        let n = self.u32()?;
        if n > max {
            return Err(codes::FIELD_BOUND);
        }
        Ok(n as usize)
    }

    /// TRAILING_BYTES unless every byte was read.
    pub fn finish(&self) -> Result<(), u16> {
        if self.remaining() != 0 {
            return Err(codes::TRAILING_BYTES);
        }
        Ok(())
    }
}

/// keccak-256 of a CE encoding: a value's identity where P28 hashes CE.
pub fn ce_hash(t: &Ty, v: &Value) -> Result<B32, EncodeError> {
    let e = registry().encode_vec(t, v)?;
    Ok(keccak256_parts(&[&e]))
}

/// The two fill revisions append the guard to the original signed fields.
pub fn high_fill_registry() -> &'static Registry {
    static D: OnceLock<Registry> = OnceLock::new();
    D.get_or_init(|| {
        let mut structs = devnet_registry().structs.clone();
        for (previous, n, name, body) in [
            ("OrderFillBody", 7, "OrderFill2", "OrderFill2Body"),
            ("BasketFillBody", 6, "BasketFill2", "BasketFill2Body"),
        ] {
            let mut fields = structs[previous].clone();
            assert_eq!(fields.len(), n);
            fields.push(("minHigh", u(128)));
            assert!(structs.insert(body, fields).is_none());
            assert!(structs.insert(name, vec![("header", st("TxHeader")), ("body", st(body))]).is_none());
        }
        Registry::finish(structs, devnet_registry().ops.clone())
    })
}

/// A distinct private catalogue. Neither registry() nor devnet_registry() enrols CLASS_ADD v2.
pub fn declaration_registry() -> &'static Registry {
    static D: OnceLock<Registry> = OnceLock::new();
    D.get_or_init(|| {
        let mut structs = devnet_registry().structs.clone();
        let ops = devnet_registry().ops.clone();
        // ClassAdd2 is a separate signed type. Preserve ClassAdd's original field order.
        let mut class = structs["ClassAddBody"].clone();
        assert_eq!(class.len(), 18);
        let step = vec![("trigger", u(8)), ("at", u(64)), ("binding", u(8)), ("arg", u(64)), ("ref", bn(32))];
        assert!(structs.insert("Step", step).is_none());
        class.extend([
            ("payAsset", bn(32)),
            ("payLine", bn(32)),
            ("bindingArg", u(64)),
            ("bindingRef", bn(32)),
            ("schedule", list(st("Step"), 8)),
            ("compose", u(16)),
            ("noGrant", u(8)),
            ("endowFee", u(128)),
            ("twin", u(8)),
            ("custodianSet", bn(32)),
            ("custodyTermMs", u(64)),
            ("sealKind", u(8)),
            ("sealNetwork", bn(32)),
            ("sealAt", u(64)),
            ("sealedHash", bn(32)),
            ("plainHash", bn(32)),
            ("pot", u(8)),
            ("patronBps", u(16)),
            ("patronTo", u(8)),
            ("termsHash", bn(32)),
            ("equipParents", list(bn(32), 4)),
            ("capFee", u(8)),
            ("allowedFee", u(128)),
        ]);
        assert!(structs.insert("ClassAdd2Body", class).is_none());
        let primary = vec![("header", st("TxHeader")), ("body", st("ClassAdd2Body"))];
        assert!(structs.insert("ClassAdd2", primary).is_none());
        Registry::finish(structs, ops)
    })
}

/// Extended declarations are available only to the signed trial profile.
pub fn extended_work_registry() -> &'static Registry {
    static D: OnceLock<Registry> = OnceLock::new();
    D.get_or_init(|| {
        let orig = declaration_registry();
        let mut structs = orig.structs.clone();
        for (name, fields) in crate::beyond::classes::nested().into_iter().chain(crate::beyond::machine::nested()) {
            assert!(structs.insert(name, fields).is_none(), "duplicate work type {name}");
        }
        // Binding release was introduced outside the original declaration
        // table. Reuse the earlier definition so both editions are readable.
        let binding = binding_registry();
        let mut ops = orig.ops.clone();
        ops.push(binding.op(crate::binding_release::OPEN).expect("binding release").clone());
        ops.sort_by_key(|op| op.code);
        for name in ["BindReleaseBody", "BindRelease"] {
            assert!(structs.insert(name, binding.structs[name].clone()).is_none());
        }
        for &(code, version) in crate::beyond::VERSIONS {
            let row = crate::devnet::version_row(code, version).expect("known work revision");
            let name = row.primary;
            let body = body_name(name);
            let fields = crate::beyond::version_fields(code).expect("work fields");
            assert!(structs.insert(body, fields).is_none());
            assert!(structs.insert(name, vec![("header", st("TxHeader")), ("body", st(body))]).is_none());
        }
        Registry::finish(structs, ops)
    })
}

/// The per-version suffix preserves the ordinary primary name and field order.
pub fn delivery_registry() -> &'static Registry {
    static D: OnceLock<Registry> = OnceLock::new();
    D.get_or_init(|| {
        let mut structs = devnet_registry().structs.clone();
        let ops = devnet_registry().ops.clone();
        let delivery = vec![
            ("lockId", bn(32)),
            ("beneficiary", bn(32)),
            ("phase", u(8)),
            ("assetId", bn(32)),
            ("quantity", u(128)),
            ("destination", bn(32)),
            ("challenge", bn(32)),
            ("priorR", bn(32)),
            ("priorS", bn(32)),
            ("priorV", u(8)),
        ];
        assert!(structs.insert("HashlockRefund2Body", delivery).is_none());
        let primary = vec![("header", st("TxHeader")), ("body", st("HashlockRefund2Body"))];
        assert!(structs.insert("HashlockRefund2", primary).is_none());
        Registry::finish(structs, ops)
    })
}
pub fn joint_delivery_registry() -> &'static Registry {
    static D: OnceLock<Registry> = OnceLock::new();
    D.get_or_init(|| {
        let mut structs = joint_registry().structs.clone();
        let ops = joint_registry().ops.clone();
        let delivery = vec![
            ("lockId", bn(32)),
            ("beneficiary", bn(32)),
            ("phase", u(8)),
            ("assetId", bn(32)),
            ("quantity", u(128)),
            ("destination", bn(32)),
            ("challenge", bn(32)),
            ("priorR", bn(32)),
            ("priorS", bn(32)),
            ("priorV", u(8)),
        ];
        assert!(structs.insert("HashlockRefund2Body", delivery).is_none());
        let primary = vec![("header", st("TxHeader")), ("body", st("HashlockRefund2Body"))];
        assert!(structs.insert("HashlockRefund2", primary).is_none());
        Registry::finish(structs, ops)
    })
}

pub fn wallet_pool_registry() -> &'static Registry {
    static P: OnceLock<Registry> = OnceLock::new();
    P.get_or_init(|| {
        let mut structs = display_registry().structs.clone();
        let ops = display_registry().ops.clone();
        for (code, primary, body) in [
            (0x1405, "CollectionCreate2", "CollectionCreate2Body"),
            (0x1440, "RightGrant2", "RightGrant2Body"),
            (0x1441, "RightEnd2", "RightEnd2Body"),
        ] {
            let fields = crate::nft_rights::pool::fields(code).expect("wallet book body");
            assert!(structs.insert(body, fields).is_none());
            assert!(structs.insert(primary, vec![("header", st("TxHeader")), ("body", st(body))]).is_none());
        }
        Registry::finish(structs, ops)
    })
}

/// The two additional forms require a complete release profile.
/// Keep the ordinary rules and display table unchanged.
pub fn binding_registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| {
        let mut structs = joint_registry().structs.clone();
        let mut ops = joint_registry().ops.clone();
        let open = vec![("workId", bn(32)), ("classIndex", u(8)), ("step", u(8)), ("move", u(8)), ("value", u(128))];
        let mut cancel = structs["PowerCancelBody"].clone();
        cancel.push(("releaseTxId", bn(32)));
        assert!(structs.insert("BindReleaseBody", open).is_none());
        assert!(structs.insert("BindReleaseCancelBody", cancel).is_none());
        for (primary, body) in [("BindRelease", "BindReleaseBody"), ("BindReleaseCancel", "BindReleaseCancelBody")] {
            assert!(structs.insert(primary, vec![("header", st("TxHeader")), ("body", st(body))]).is_none());
        }
        ops.push(OpDef {
            code: crate::binding_release::OPEN,
            name: "BIND_RELEASE",
            primary: Some("BindRelease"),
            form: Form::Envelope,
            cases: &[],
        });
        ops.sort_by_key(|op| op.code);
        Registry::finish(structs, ops)
    })
}

/// Only the paired joint assignments, selected by an active Rule 19 or 20.
pub fn joint_registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| {
        let mut structs = wallet_pool_registry().structs.clone();
        let mut ops = wallet_pool_registry().ops.clone();
        let vote = crate::champion_governance::VOTE;
        assert!(ops.iter().all(|op| op.code != vote));
        ops.push(OpDef {
            code: vote,
            name: "CHAMPION_VOTE",
            primary: Some("ChampionVote"),
            form: Form::Envelope,
            cases: &[],
        });
        for (name, body, fields) in [
            ("ChampionVote", "ChampionVoteBody", crate::champion_governance::fields(vote).expect("vote body")),
            ("ChampionVote2", "ChampionVote2Body", crate::champion_governance::advance_fields()),
        ] {
            assert!(structs.insert(body, fields).is_none());
            assert!(structs.insert(name, vec![("header", st("TxHeader")), ("body", st(body))]).is_none());
        }
        assert!(!ops.iter().any(|op| op.code == crate::champion_anchor::CODE));
        ops.push(OpDef {
            code: crate::champion_anchor::CODE,
            name: "ANCHOR_POST",
            primary: Some("AnchorPost"),
            form: Form::Envelope,
            cases: &[],
        });
        assert!(structs.insert("AnchorPostBody", crate::champion_anchor::fields()).is_none());
        let anchor = vec![("header", st("TxHeader")), ("body", st("AnchorPostBody"))];
        assert!(structs.insert("AnchorPost", anchor).is_none());
        let code = crate::champion_lifecycle::CONSTITUTION;
        assert!(!ops.iter().any(|op| op.code == code));
        ops.push(OpDef {
            code,
            name: "CONSTITUTION_AMEND",
            primary: Some("ConstitutionAmend2"),
            form: Form::Envelope,
            cases: &[],
        });
        ops.sort_by_key(|op| op.code);
        assert!(structs.insert("ConstitutionAmend2Body", crate::champion_lifecycle::text_v2_fields()).is_none());
        let text = vec![("header", st("TxHeader")), ("body", st("ConstitutionAmend2Body"))];
        assert!(structs.insert("ConstitutionAmend2", text).is_none());
        // ClassAdd2 is a separate signed type. Preserve ClassAdd's original field order.
        let mut class = structs["ClassAddBody"].clone();
        assert_eq!(class.len(), 18);
        let step = vec![("trigger", u(8)), ("at", u(64)), ("binding", u(8)), ("arg", u(64)), ("ref", bn(32))];
        assert!(structs.insert("Step", step).is_none());
        class.extend([
            ("payAsset", bn(32)),
            ("payLine", bn(32)),
            ("bindingArg", u(64)),
            ("bindingRef", bn(32)),
            ("schedule", list(st("Step"), 8)),
            ("compose", u(16)),
            ("noGrant", u(8)),
            ("endowFee", u(128)),
            ("twin", u(8)),
            ("custodianSet", bn(32)),
            ("custodyTermMs", u(64)),
            ("sealKind", u(8)),
            ("sealNetwork", bn(32)),
            ("sealAt", u(64)),
            ("sealedHash", bn(32)),
            ("plainHash", bn(32)),
            ("pot", u(8)),
            ("patronBps", u(16)),
            ("patronTo", u(8)),
            ("termsHash", bn(32)),
            ("equipParents", list(bn(32), 4)),
            ("capFee", u(8)),
            ("allowedFee", u(128)),
        ]);
        assert!(structs.insert("ClassAdd2Body", class).is_none());
        let primary = vec![("header", st("TxHeader")), ("body", st("ClassAdd2Body"))];
        assert!(structs.insert("ClassAdd2", primary).is_none());

        Registry::finish(structs, ops)
    })
}

/// Historical wire schemas plus the two named delegate envelopes only.
pub(crate) fn joint_delegate_registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| {
        let mut structs = wire_registry().structs.clone();
        let mut ops = wire_registry().ops.clone();
        for (code, name, primary, fields, form) in crate::wallet_delegates::op_rows() {
            assert!(!ops.iter().any(|op| op.code == code || op.name == name));
            let primary = primary.expect("delegate operation primary");
            let body = body_name(primary);
            assert!(structs.insert(body, fields.expect("delegate operation fields")).is_none());
            assert!(structs.insert(primary, vec![("header", st("TxHeader")), ("body", st(body))]).is_none());
            ops.push(OpDef { code, name, primary: Some(primary), form, cases: &[] });
        }
        ops.sort_by_key(|op| op.code);
        Registry::finish(structs, ops)
    })
}

/// D272 bodies are visible to the explicit rule profile only.
pub fn mixed_registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| {
        let mut structs = wire_registry().structs.clone();
        let mut ops = wire_registry().ops.clone();
        let primary = "MixedRequest";
        let code = crate::mixed::MIXED_REQUEST;
        assert!(ops.iter().all(|o| o.code != code));
        let item = vec![("opType", u(16)), ("opVersion", u(16)), ("body", bytes(186))];
        assert!(structs.insert("MixedRequestItem", item).is_none());
        let body = vec![("entries", list(st("MixedRequestItem"), u32::from(u16::MAX)))];
        assert!(structs.insert("MixedRequestBody", body).is_none());
        let fields = vec![("header", st("TxHeader")), ("body", st("MixedRequestBody"))];
        assert!(structs.insert(primary, fields).is_none());
        ops.push(OpDef { code, name: "MIXED_REQUEST", primary: Some(primary), form: Form::Envelope, cases: &[] });
        ops.sort_by_key(|o| o.code);
        Registry::finish(structs, ops)
    })
}

/// Activation selects exactly one message type. No legacy or cross-version aliases.
pub(crate) fn rotation_registry() -> &'static Registry {
    use crate::champion_governance::{rotation, RESHARE};
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| {
        let mut structs = registry().structs.clone();
        assert!(structs.insert("KeyCommitteeReshare3Body", rotation::fields()).is_none());
        let primary = vec![("header", st("TxHeader")), ("body", st("KeyCommitteeReshare3Body"))];
        assert!(structs.insert(rotation::PRIMARY, primary).is_none());
        let op = OpDef {
            code: RESHARE,
            name: "KEY_COMMITTEE_RESHARE",
            primary: Some(rotation::PRIMARY),
            form: Form::Envelope,
            cases: &[],
        };
        Registry::finish(structs, vec![op])
    })
}

pub(crate) fn voted_act_registry() -> &'static Registry {
    use crate::champion_lifecycle as ch;
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| {
        let mut structs = registry().structs.clone();
        assert!(structs.insert("ChampionActVerdict", ch::fields(ch::ACT).unwrap()).is_none());
        assert!(structs.insert(ch::FEE_TERMS, ch::network_fee_fields()).is_none());
        assert!(structs.insert("ChampionAct4Body", ch::voted::fields()).is_none());
        let primary = vec![("header", st("TxHeader")), ("body", st("ChampionAct4Body"))];
        assert!(structs.insert("ChampionAct4", primary).is_none());
        let op = OpDef {
            code: ch::ACT,
            name: "CHAMPION_ACT",
            primary: Some("ChampionAct4"),
            form: Form::Envelope,
            cases: &[],
        };
        Registry::finish(structs, vec![op])
    })
}

/// Decode only a rule-selected personal ACT. Never add this to a generic wire registry.
pub(crate) fn personal_act_registry() -> &'static Registry {
    use crate::champion_lifecycle as ch;
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| {
        let mut structs = registry().structs.clone();
        let verdict = ch::fields(ch::ACT).expect("the existing service verdict");
        assert!(structs.insert("ChampionActVerdict", verdict).is_none());
        assert!(structs.insert(ch::FEE_TERMS, ch::network_fee_fields()).is_none());
        assert!(structs.insert("ChampionAct3Body", ch::personal_act_fields()).is_none());
        let primary = vec![("header", st("TxHeader")), ("body", st("ChampionAct3Body"))];
        assert!(structs.insert("ChampionAct3", primary).is_none());
        let op = OpDef {
            code: ch::ACT,
            name: "CHAMPION_ACT",
            primary: Some("ChampionAct3"),
            form: Form::Envelope,
            cases: &[],
        };
        Registry::finish(structs, vec![op])
    })
}

/// Dedicated catalogue. The previous MandateSet remains outside this decoder.
pub(crate) fn shared_issuer_registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| {
        let mut structs = registry().structs.clone();
        assert!(structs.insert("MandateSet2Body", vec![("action", Ty::Bytes(334))]).is_none());
        let primary = vec![("header", st("TxHeader")), ("body", st("MandateSet2Body"))];
        assert!(structs.insert("MandateSet2", primary).is_none());
        let op =
            OpDef { code: 0x110d, name: "MANDATE_SET", primary: Some("MandateSet2"), form: Form::Envelope, cases: &[] };
        Registry::finish(structs, vec![op])
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_registry_of_other_structs() {
        let r = Registry::with_structs(vec![
            ("Pair", vec![("a", u(8)), ("b", st("Inner"))]),
            ("Inner", vec![("x", bytes(4)), ("y", opt(bn(32)))]),
        ]);
        let v = Value::Struct(vec![
            Value::Uint(7),
            Value::Struct(vec![Value::Bytes(vec![1, 2]), Value::Bytes(vec![0; 32])]),
        ]);
        let bytes = r.encode_vec(&st("Pair"), &v).unwrap();
        assert_eq!(bytes, vec![7, 0, 0, 0, 2, 1, 2, 0]);
        assert_eq!(r.decode(&st("Pair"), &mut Reader::new(&bytes)), Ok(v));
        assert!(r.ops().is_empty() && r.fields("TxHeader").is_none());
    }

    fn reg() -> &'static Registry {
        registry()
    }

    #[test]
    fn registry_counts() {
        // P40 §3.2: 34 operations, 31 with an EIP-712 primary type; P61
        // adds four envelope operations, P65 and the profile statements
        // theirs, and private groups six more. Each type hash distinct;
        // module byte 0x01-0x0E, or 0x10 for the AI row's (P61 1.17) and
        // the model list's (6529 AI's part A), index 0x01-0x3F; in code
        // order.
        let ops = reg().ops();
        // Rule version 13 defines P40's two reserved Ethereum operations
        // (ETH_INPUT_OPS), which P40's 34 do not count.
        let p61 = P61_OPS.len()
            + P61_V6_OPS.len()
            + P61_V7_OPS.len()
            + RV17_EDIT_OPS.len()
            + P65_OPS.len()
            + P61_ESCROW_OPS.len()
            + RV9_WALLET_OPS.len()
            + RV17_HOLD_OPS.len()
            + P61_BATCH_OPS.len()
            + P61_V9_OPS.len()
            + STATEMENT_OPS.len()
            + MERGE_OPS.len()
            + P_AI_OPS.len()
            + ASSET_OPS.len()
            + NFT_OPS.len()
            + MARKET_OPS.len()
            + CONTENT_OPS.len()
            + P_AI_MODELS_OPS.len()
            + P_AI_CHANNELS_OPS.len()
            + CHAMPION_OPS.len()
            + CHAMPION_KEY_OPS.len()
            + CURATION_OPS.len()
            + DEVICE_OPS.len()
            + EXPORT_OPS.len()
            + APPROVAL_OPS.len()
            + crate::wallet_delegates::OPS.len()
            + RV12_SEAT_OPS.len()
            + ETH_INPUT_OPS.len()
            + P61_V17_OPS.len()
            + BRIDGE_OPS.len()
            + DELIVERY_OPS.len()
            + POOL_OPS.len()
            + NETWORK_OPS.len();
        assert_eq!(ops.len(), 34 + p61);
        assert!(ops.windows(2).all(|w| w[0].code < w[1].code));
        assert!(P61_OPS
            .iter()
            .chain(&P61_V6_OPS)
            .chain(&P61_V7_OPS)
            .chain(&RV17_EDIT_OPS)
            .chain(&P65_OPS)
            .chain(&STATEMENT_OPS)
            .chain(&MERGE_OPS)
            .chain(&P61_ESCROW_OPS)
            .chain(&RV9_WALLET_OPS)
            .chain(&RV17_HOLD_OPS)
            .chain(&P61_BATCH_OPS)
            .chain(&P61_V9_OPS)
            .chain(&P_AI_OPS)
            .chain(&ASSET_OPS)
            .chain(&NFT_OPS)
            .chain(&MARKET_OPS)
            .chain(&CONTENT_OPS)
            .chain(&P_AI_MODELS_OPS)
            .chain(&P_AI_CHANNELS_OPS)
            .chain(&CHAMPION_OPS)
            .chain(&CHAMPION_KEY_OPS)
            .chain(&CURATION_OPS)
            .chain(&DEVICE_OPS)
            .chain(&EXPORT_OPS)
            .chain(&APPROVAL_OPS)
            .chain(&crate::wallet_delegates::OPS)
            .chain(&RV12_SEAT_OPS)
            .chain(&ETH_INPUT_OPS)
            .chain(&P61_V17_OPS)
            .chain(&BRIDGE_OPS)
            .chain(&DELIVERY_OPS)
            .chain(&POOL_OPS)
            .chain(&NETWORK_OPS)
            .all(|c| reg().op(*c).is_some_and(|o| o.form == Form::Envelope)));
        let prims: Vec<_> = ops.iter().filter_map(|o| o.primary).collect();
        assert_eq!(prims.len(), 31 + p61);
        let hashes: std::collections::BTreeSet<_> = prims.iter().map(|p| reg().type_hash(p)).collect();
        assert_eq!(hashes.len(), 31 + p61);
        // P40's modules run to 0x0E; the catalogue's module 0x13 holds the
        // bridge and its module 0x14 the created assets, the 6529 NFT, its
        // market and its content changes, and module 0x15 the pools.
        for o in ops {
            // The registry opens indexes 0x40-0xEF, which P40 kept to 0x01-0x3F:
            // rule version 9's WALLET_LOCK is 0x0140 and rule version 12's
            // VALIDATOR_SEAT_SET 0x0141. Module 0x10 is the AI
            // row's (P61 1.17).
            let module = o.code >> 8;
            let top = if RV9_WALLET_OPS.contains(&o.code)
                || RV12_SEAT_OPS.contains(&o.code)
                || RV17_HOLD_OPS.contains(&o.code)
            {
                0xEF
            } else {
                0x3F
            };
            assert!(
                matches!(module, 0x01..=0x0E | 0x10)
                    || CHAMPION_OPS.contains(&o.code)
                    || CHAMPION_KEY_OPS.contains(&o.code)
                    || ASSET_OPS.contains(&o.code)
                    || NFT_OPS.contains(&o.code)
                    || MARKET_OPS.contains(&o.code)
                    || CONTENT_OPS.contains(&o.code)
                    || BRIDGE_OPS.contains(&o.code)
                    || POOL_OPS.contains(&o.code),
                "0x{:04X}",
                o.code
            );
            assert!((0x01..=top).contains(&(o.code & 0xff)), "0x{:04X}", o.code);
            let ai =
                P_AI_OPS.contains(&o.code) || P_AI_MODELS_OPS.contains(&o.code) || P_AI_CHANNELS_OPS.contains(&o.code);
            assert_eq!(module == 0x10, ai, "0x{:04X}", o.code);
        }
        assert_eq!(
            reg().encode_type("BridgeLockBody"),
            "BridgeLockBody(bytes32 lineId,uint128 amount,bytes32 recipient)"
        );
        assert_eq!(reg().encode_type("BridgeRefundBody"), "BridgeRefundBody(uint64 n)");
        assert_eq!(reg().encode_type("DecisionExportBody"), "DecisionExportBody(bytes32 decisionId,uint64 D)");
        assert_eq!(
            reg().encode_type("DeliveryJobFundBody"),
            "DeliveryJobFundBody(uint64 index,uint128 startAmount,uint128 maxAmount,uint32 riseSec)"
        );
        assert_eq!(reg().encode_type("DeliveryFeeClaimBody"), "DeliveryFeeClaimBody(bytes32 jobId)");
        assert_eq!(reg().encode_type("DeliveryJobSettleBody"), "DeliveryJobSettleBody(bytes32 jobId)");
    }

    #[test]
    fn nesting_at_most_two_levels() {
        // P28 §7.6: a body's structs reference no further struct. CHAIN-SPEC
        // 1.9's policy bodies carry Policy's fields themselves, so they nest
        // two levels too (body, then PolicyMember and PolicyNode).
        for o in reg().ops() {
            let Some(p) = o.primary else { continue };
            let body = format!("{p}Body");
            for (_, t) in reg().fields(&body).unwrap() {
                if let Some(s) = t.struct_name() {
                    for (_, g) in reg().fields(s).unwrap() {
                        assert!(g.struct_name().is_none(), "{body} nests three levels");
                    }
                }
            }
        }
    }

    #[test]
    fn approvals_are_bytes_in_eip712() {
        // CHAIN-SPEC 1.12: PROPOSAL_APPROVE's approvals are `bytes[]`, each
        // hashed by keccak256 as EIP-712 hashes `bytes`.
        let a = Value::Bytes(vec![7; 65]);
        let b = Value::Bytes(vec![9; 65]);
        let mut out = Vec::new();
        reg().enc_data(&list(bytes(65), 48), &Value::List(vec![a, b]), &mut out).unwrap();
        assert_eq!(out, keccak256_parts(&[&keccak256(&[7u8; 65]), &keccak256(&[9u8; 65])]).to_vec());
        assert_eq!(
            reg().encode_type("ProposalApproveBody"),
            "ProposalApproveBody(bytes32 proposalId,bytes[] approvals)"
        );
    }

    #[test]
    fn eip712_mail_example() {
        // The EIP-712 specification's own example, checked by P28's script.
        // Built with a private registry, since Mail is not a chain type.
        let mut r = Registry {
            structs: BTreeMap::new(),
            encode_types: BTreeMap::new(),
            type_hashes: BTreeMap::new(),
            ops: Vec::new(),
        };
        r.structs.insert("Person", vec![("name", string(64)), ("wallet", Ty::Address)]);
        r.structs.insert("Mail", vec![("from", st("Person")), ("to", st("Person")), ("contents", string(64))]);
        r.structs.insert(
            "EIP712Domain",
            vec![("name", string(64)), ("version", string(8)), ("chainId", u(256)), ("verifyingContract", Ty::Address)],
        );
        for n in ["Person", "Mail", "EIP712Domain"] {
            let et = r.compute_encode_type(n);
            r.type_hashes.insert(n, keccak256(et.as_bytes()));
            r.encode_types.insert(n, et);
        }
        assert_eq!(
            r.encode_type("Mail"),
            "Mail(Person from,Person to,string contents)Person(string name,address wallet)"
        );
        let person = |name: &str, w: &str| {
            Value::Struct(vec![Value::Str(name.into()), Value::Bytes(crate::hash::unhex(w).unwrap())])
        };
        let domain = Value::Struct(vec![
            Value::Str("Ether Mail".into()),
            Value::Str("1".into()),
            Value::Uint(1),
            Value::Bytes(vec![0xcc; 20]),
        ]);
        let mail = Value::Struct(vec![
            person("Cow", "cd2a3d9f938e13cd947ec05abc7fe734df8dd826"),
            person("Bob", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"),
            Value::Str("Hello, Bob!".into()),
        ]);
        let sep = r.hash_struct("EIP712Domain", &domain).unwrap();
        assert_eq!(crate::hash::hex(&sep), "0xf2cee375fa42b42143804025fc449deafd50cc031ca257e0b194a650a912090f");
        let digest = keccak256_parts(&[b"\x19\x01", &sep, &r.hash_struct("Mail", &mail).unwrap()]);
        assert_eq!(crate::hash::hex(&digest), "0xbe609aee343fb3c4b28e1df9e632fca64fcfaede20f02e86244efddf30957bd2");
    }

    #[test]
    fn arrays_hash_their_element_encodings() {
        // P40's script: encodeData of an array is keccak256 of the
        // concatenated element encodings (struct elements by hashStruct).
        let scope = Value::Struct(vec![Value::Uint(0x0501), Value::b32(&keccak256(b"example wave"))]);
        let enc = |t: &Ty, v: &Value| {
            let mut out = Vec::new();
            reg().enc_data(t, v, &mut out).map(|()| out)
        };
        let ty = set(st("Scope"), 8);
        let got = enc(&ty, &Value::List(vec![scope.clone()])).unwrap();
        assert_eq!(got, keccak256(&reg().hash_struct("Scope", &scope).unwrap()));
        let ops = set(u(16), 32);
        let got = enc(&ops, &Value::List(vec![Value::Uint(1), Value::Uint(2)])).unwrap();
        assert_eq!(got, keccak256_parts(&[&uint_word(1), &uint_word(2)]));
    }

    #[test]
    fn ce_rules() {
        let r = reg();
        // An absent optional is one zero byte; a present one is 0x01 and the
        // value; a present zero is malformed.
        let o = opt(bn(32));
        assert_eq!(r.encode_vec(&o, &Value::b32(&[0; 32])).unwrap(), vec![0]);
        let mut present_zero = vec![1];
        present_zero.extend([0u8; 32]);
        assert_eq!(r.decode(&o, &mut Reader::new(&present_zero)), Err(codes::MALFORMED));
        assert_eq!(r.decode(&o, &mut Reader::new(&[2])), Err(codes::MALFORMED));
        // Sets: strictly ascending, no duplicates, on both sides.
        let s = set(u(16), 4);
        assert!(r.encode_vec(&s, &Value::List(vec![Value::Uint(2), Value::Uint(1)])).is_err());
        assert!(r.encode_vec(&s, &Value::List(vec![Value::Uint(1), Value::Uint(1)])).is_err());
        let unsorted = [0, 0, 0, 2, 0, 2, 0, 1];
        assert_eq!(r.decode(&s, &mut Reader::new(&unsorted)), Err(codes::UNSORTED_SET));
        let dup = [0, 0, 0, 2, 0, 1, 0, 1];
        assert_eq!(r.decode(&s, &mut Reader::new(&dup)), Err(codes::UNSORTED_SET));
        // Counts and lengths over the maximum.
        let over = [0, 0, 0, 5];
        assert_eq!(r.decode(&s, &mut Reader::new(&over)), Err(codes::FIELD_BOUND));
        let long_str = [0, 0, 0, 16];
        assert_eq!(r.decode(&string(15), &mut Reader::new(&long_str)), Err(codes::FIELD_BOUND));
        // Truncation; bools other than 0 and 1.
        assert_eq!(r.decode(&u(64), &mut Reader::new(&[0; 7])), Err(codes::MALFORMED));
        assert_eq!(r.decode(&Ty::Bool, &mut Reader::new(&[2])), Err(codes::MALFORMED));
        // A string that is not UTF-8.
        assert_eq!(r.decode(&string(15), &mut Reader::new(&[0, 0, 0, 1, 0xff])), Err(codes::BAD_TEXT));
        // NUL is step 1's; a noncharacter or byte-order mark decodes, for
        // step 6 to refuse.
        assert_eq!(r.decode(&string(15), &mut Reader::new(&[0, 0, 0, 1, 0])), Err(codes::BAD_TEXT));
        for text in ["\u{fdd0}", "\u{feff}", "\u{1fffe}"] {
            let mut b = (text.len() as u32).to_be_bytes().to_vec();
            b.extend_from_slice(text.as_bytes());
            assert_eq!(r.decode(&string(15), &mut Reader::new(&b)), Ok(Value::Str(text.into())), "{text:?}");
        }
        // Signed integers: two's complement at their width.
        assert_eq!(r.encode_vec(&i(64), &Value::Int(-1234)).unwrap(), (-1234i64).to_be_bytes());
        assert_eq!(r.decode(&i(64), &mut Reader::new(&(-1234i64).to_be_bytes())), Ok(Value::Int(-1234)));
        assert!(r.encode_vec(&i(8), &Value::Int(128)).is_err());
        assert!(r.encode_vec(&u(8), &Value::Uint(256)).is_err());
    }

    #[test]
    fn body_details_name_the_field_and_item() {
        let r = reg();
        // CapabilityGrantBody field 5 (ops) with items 3, 1: item 2 is out of
        // order.
        let mut b = vec![1u8];
        b.extend([7u8; 32]);
        b.push(2);
        b.extend([0, 0, 0, 0]);
        b.extend([0, 0, 0, 2, 0, 3, 0, 1]);
        let e = r.decode_body("CapabilityGrantBody", &mut Reader::new(&b)).unwrap_err();
        assert_eq!(e, Reject::field(codes::UNSORTED_SET, 5, 2));
    }

    /// A set's order is checked once all its items decode, as CE's decoder
    /// (the reference's ce_decode) does: a set out of order whose last item
    /// is cut short is 0x0101 at that item, not 0x010C, in a body's field
    /// and in a set nested anywhere.
    #[test]
    fn a_set_is_ordered_after_its_items_decode() {
        let r = reg();
        // CapabilityGrantBody's ops: 3, 1, then one byte of a third item.
        let mut b = vec![1u8];
        b.extend([7u8; 32]);
        b.push(2);
        b.extend([0, 0, 0, 0]);
        b.extend([0, 0, 0, 3, 0, 3, 0, 1, 0]);
        let e = r.decode_body("CapabilityGrantBody", &mut Reader::new(&b)).unwrap_err();
        assert_eq!(e, Reject::field(codes::MALFORMED, 5, 3));
        // Whole and out of order: 0x010C, naming item 2.
        let n = b.len();
        b[n - 6] = 2;
        b.truncate(n - 1);
        let e = r.decode_body("CapabilityGrantBody", &mut Reader::new(&b)).unwrap_err();
        assert_eq!(e, Reject::field(codes::UNSORTED_SET, 5, 2));
        // A set of u16 on its own: out of order and cut is 0x0101.
        let t = set(u(16), 4);
        assert_eq!(r.decode(&t, &mut Reader::new(&[0, 0, 0, 2, 0, 3, 0])), Err(codes::MALFORMED));
        assert_eq!(r.decode(&t, &mut Reader::new(&[0, 0, 0, 2, 0, 3, 0, 1])), Err(codes::UNSORTED_SET));
        assert_eq!(
            r.decode(&t, &mut Reader::new(&[0, 0, 0, 2, 0, 1, 0, 3])),
            Ok(Value::List(vec![Value::Uint(1), Value::Uint(3)]))
        );
    }

    /// A WavePolicyReplace body whose `decision` (field 12, an optional
    /// DecisionConfig) is `config`, absent when `None`.
    fn wave_policy_replace(config: Option<Vec<u8>>) -> Vec<u8> {
        let r = reg();
        let fields = r.fields("WavePolicyReplaceBody").unwrap();
        let mut out = Vec::new();
        for (name, t) in fields {
            if *name == "decision" {
                match &config {
                    None => out.push(0),
                    Some(c) => {
                        out.push(1);
                        out.extend_from_slice(c);
                    }
                }
            } else {
                r.encode(t, &r.zero(t), &mut out).unwrap();
            }
        }
        out
    }

    #[test]
    fn embedded_structs() {
        let r = reg();
        let cfg_ty = st("DecisionConfig");
        let zero_cfg = r.encode_vec(&cfg_ty, &r.zero(&cfg_ty)).unwrap();
        assert_eq!(r.fields("WavePolicyReplaceBody").unwrap()[11].0, "decision");
        // Absent decodes; a present config holding zero is malformed.
        assert!(r.decode_body("WavePolicyReplaceBody", &mut Reader::new(&wave_policy_replace(None))).is_ok());
        let e = r.decode_body("WavePolicyReplaceBody", &mut Reader::new(&wave_policy_replace(Some(zero_cfg.clone()))));
        assert_eq!(e, Err(Reject::field(codes::MALFORMED, 12, 0)));
        // A field of the embedded config names its own number: `rolling`,
        // the config's field 16, a bool of 2.
        let mut cfg = zero_cfg.clone();
        let rolling_at = 1 + 1 + 32 + 1 + 1 + 1 + 8 + 8 + 8 + 8 * 5 + 4;
        cfg[0] = 1;
        cfg[rolling_at] = 2;
        let e = r.decode_body("WavePolicyReplaceBody", &mut Reader::new(&wave_policy_replace(Some(cfg))));
        assert_eq!(e, Err(Reject::field(codes::MALFORMED, 12, 16)));
        // DecisionCreateBody's `decision` (field 6) is embedded, not optional.
        let mut b = Vec::new();
        for (name, t) in r.fields("DecisionCreateBody").unwrap() {
            if *name != "decision" {
                r.encode(t, &r.zero(t), &mut b).unwrap();
            }
        }
        let mut over = zero_cfg;
        let gaps_at = 1 + 1 + 32 + 1 + 1 + 1 + 8 + 8 + 8 + 8 * 5;
        over[gaps_at..gaps_at + 4].copy_from_slice(&17u32.to_be_bytes());
        b.extend(over);
        let e = r.decode_body("DecisionCreateBody", &mut Reader::new(&b));
        assert_eq!(e, Err(Reject::field(codes::FIELD_BOUND, 6, 15)));
    }

    #[test]
    fn other_embedded_structs_name_the_body_field_only() {
        // P40 §2.6: the item number names a DecisionConfig's own field;
        // inside a GroupRef the detail is the body field alone. WaveCreate's
        // field 3, readGroup, cut short.
        let b = [1u8, 0, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7];
        let e = reg().decode_body("WaveCreateBody", &mut Reader::new(&b));
        assert_eq!(e, Err(Reject::field(codes::MALFORMED, 3, 0)));
    }

    #[test]
    fn unsorted_sets_have_no_hash() {
        // hashStruct refuses what CE refuses, so no tool can sign a value
        // that has no wire form.
        let ops = Value::List(vec![Value::Uint(2), Value::Uint(1)]);
        assert!(reg().enc_data(&set(u(16), 32), &ops, &mut Vec::new()).is_err());
        assert!(reg().enc_data(&list(u(16), 32), &ops, &mut Vec::new()).is_ok());
    }
}
