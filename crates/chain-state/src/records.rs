//! The records of rule version 1 (CHAIN-SPEC §4.1, §4.3): each family's
//! key and value fields, and their bytes.
//!
//! ```text
//! stateKey = uint16 family || CE(key fields)                    at most 128 bytes
//! value    = uint16 family || uint16 schemaVersion || CE(value fields)   at most 4,096
//! ```
//!
//! The CE codec is chain-tx's, over a registry of these families' structs
//! (`<Family>Key`, `<Family>Value`) and the structs nested in them
//! (Reservation, Scope, GrantBudget, PayoutRecipient, the settle's
//! AwardSplit; an account's Policy, PolicyMember, PolicyNode and
//! PendingPolicy; a proposal's WeightSum and BalanceTransferBody). A record
//! whose value fields are all zero is never stored, except a presence
//! family's, which has no value fields and whose
//! existence is the fact. PayoutRoute's lists hold at most 64 recipients,
//! PAYOUT_SET's CE maximum, and in a valid rule set at most
//! `maxPayoutRecipients`, at most 58 (CHAIN-SPEC 3.2), so a route with both
//! lists full is 4,076 bytes, within a value's 4,096 (4.1).

use std::sync::OnceLock;

use chain_tx::schema::{Fields, Reader, Registry, Ty, Value, MAX_PAYOUT_LIST};

use crate::keys::{family as f, family_of};
use crate::state::{StateError, StateView, StateWrite};
use crate::tree::RootClass;

/// The longest stateKey and value (§4.1).
pub const MAX_KEY: usize = crate::state::MAX_STATE_KEY;
pub const MAX_VALUE: usize = crate::state::MAX_VALUE;

/// The schema version rule version 1 writes and reads.
pub const SCHEMA_VERSION: u16 = 1;

/// Family ranges reserved for later sections (§4.3), inclusive. 0x091A
/// is CurrencySwitch (3.6), and move 4 took the rest of
/// section 7's range, 0x091B-0x091F, for 7.5's walk and off-roster list,
/// so section 7 reserves nothing.
///
/// Later consensus objects start after AuthSource's 0x0C24 (the network
/// draft A, after LapseBits' 0x0C23). Move 2 took
/// 0x0C1D-0x0C20, which this range held before, for 8.5's staged
/// evidence. The pinned section 4 vectors keep the range whole. The
/// registry assigns 0x0C27 to FenceScan and 0x0C29 to RosterHandover.
///
/// 6529 AI's range is group 0x12 less the three families the AI row
/// opens (P61 1.17, 4.3), Provider 0x1202, ServingKey 0x1203 and
/// ServingKeyOwner 0x1211, the model list's ModelEntry 0x1201 (6529 AI's
/// part A) and the paid channels' Channel 0x1204 (rule version 15,
/// proposed). So it is two ranges under one name.
pub const RESERVED: [(&str, u16, u16); 5] = [
    ("SafeLink (appendix C)", 0x0908, 0x0908),
    ("consensus objects, later (section 8)", 0x0C25, 0x0C2F),
    // Group 0x12, less index 0x80-0xFF, which no group gives a family
    // (section 9), and less the AI row's three, the model list's one and
    // the paid channels' Channel.
    ("6529 AI (section 9)", 0x1206, 0x1210),
    ("6529 AI (section 9)", 0x121B, 0x1242),
    ("6529 AI (section 9)", 0x1244, 0x127F),
];

/// One family: its ID, name, tree, and key and value fields.
#[derive(Clone, Debug)]
pub struct FamilyDef {
    pub id: u16,
    pub name: &'static str,
    pub class: RootClass,
    key_name: &'static str,
    value_name: &'static str,
}

impl FamilyDef {
    pub fn key_fields(&self) -> &'static Fields {
        registry().fields(self.key_name).expect("registered")
    }

    pub fn value_fields(&self) -> &'static Fields {
        registry().fields(self.value_name).expect("registered")
    }

    /// A presence family has no value fields: the record's existence is
    /// the fact.
    pub fn is_presence(&self) -> bool {
        self.value_fields().is_empty()
    }
}

/// Why a record's bytes are refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RecordError {
    /// A family rule version 1 doesn't have.
    UnknownFamily(u16),
    /// Fields that don't fit the family's schema.
    Schema(String),
    /// Bytes that don't decode exactly (P28's code for why).
    Decode(u16),
    /// A key over 128 bytes or a value over 4,096.
    TooLong,
    /// The family or its schema version does not match.
    Header,
}

impl core::fmt::Display for RecordError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            RecordError::UnknownFamily(id) => write!(f, "family 0x{id:04X} is not in rule version 1"),
            RecordError::Schema(why) => write!(f, "fields don't fit the schema: {why}"),
            RecordError::Decode(code) => write!(f, "bytes don't decode (0x{code:04X})"),
            RecordError::TooLong => f.write_str("a key over 128 bytes or a value over 4,096"),
            RecordError::Header => f.write_str("a value of another family or schema version"),
        }
    }
}

impl std::error::Error for RecordError {}

fn u(n: u16) -> Ty {
    Ty::Uint(n)
}
fn i(n: u16) -> Ty {
    Ty::Int(n)
}
fn b32() -> Ty {
    Ty::BytesN(32)
}
fn st(name: &'static str) -> Ty {
    Ty::Struct(name)
}

/// A struct's fields as chain-tx's registry defines them, so a record holds
/// it in the bytes a transaction carries.
fn tx_fields(name: &str) -> Fields {
    chain_tx::schema::registry().fields(name).unwrap_or_else(|| panic!("chain-tx defines {name}")).clone()
}

/// `Principal.mergedFrom`'s CE bound, `maxMergedAliases`' most (CHAIN-SPEC
/// 5.7).
pub const MAX_MERGED_FROM: u32 = 8;

/// `Provider.keys`' CE bound (P61 1.17, 4.3, as 6529 AI's
/// docs/chain-transactions.md revises it): SERVING_GRANT's key
/// list's most, 60, the record's `keys` being the indexes of the keys the
/// last grant lists.
pub const MAX_PROVIDER_KEYS: u32 = 60;

/// `TdhClean.pairs`' CE bound (rule version 5): the (day, round) pairs
/// holding attestation records. A round opens at most 8 (the window), and
/// the clean-up deletes at least one chunk a block, so a few are live at
/// once.
pub const MAX_TDH_CLEAN_PAIRS: u32 = 64;
/// `EthClean.pairs`' CE bound (rule version 13): a round's pairs are at
/// most the window's 8, so at most 16 are live while the clean-up keeps
/// up.
pub const MAX_ETH_CLEAN_PAIRS: u32 = 64;
/// `EthRound.signed`'s CE bound (rule version 13): `ceil(32,000 / 8)`, a
/// roster's most entries, as a SystemItem's `signers`.
pub const MAX_ETH_SIGNED_BYTES: u32 = 4_000;
/// `EthLeaf.sponge`'s CE bound (rule version 13): keccak-256's 200-byte
/// state and at most 135 pending bytes.
pub const MAX_ETH_SPONGE_BYTES: u32 = 335;
/// `Hold.seniors`' CE bound (CHAIN-SPEC 5.7).
pub const MAX_SENIORS: u32 = 16;
/// `ChampionStore.cid`'s CE bound (founder-run champions, rule version 17,
/// proposed): STORE_ROOT_SET's `cid`, at most 64 bytes.
pub const MAX_STORE_CID: u32 = 64;
/// `ChampionListLast.sent`'s CE bound (champion key creation, rule version
/// 18, proposed): a bit for each index of a day's roster, which holds at
/// most `MAX_ROSTER_KEYS`, 32,000, so 4,000 bytes. With the family, the
/// schema version and the other fields the value is 4,020, within 4.1's
/// 4,096.
pub const MAX_LIST_SENT: u32 = chain_tx::consensus::MAX_ROSTER_KEYS / 8;
/// ControlPending's lists' CE bound (the identity control rule): two
/// pending changes for each of the 16 wallets an identity can hold. A full
/// value is 32 x 32 + 32 x 20 bytes and two counts, within 4.1's 4,096.
pub const MAX_CONTROL_PENDING: u32 = 32;

/// ControlChange's co-signers' CE bound (the identity control rule): the
/// 15 role-2 entries a signature list holds beside entry 0.
pub const MAX_CONTROL_COSIGNERS: u32 = 15;
/// A version 2 ControlChange's `delegateSeqs` CE bound (rule version 19,
/// proposed): one number for each of a change's 16 signers at most.
pub const MAX_CONTROL_SIGNERS: u32 = MAX_CONTROL_COSIGNERS + 1;

/// `lockCooldown`'s CE bound (rule version 9, proposed): one entry per
/// member of a policy at most.
pub const MAX_LOCK_COOLDOWN: u32 = 16;

/// The values written at a schema version other than 1 (rule version 9,
/// proposed): (family, schemaVersion, value struct). An address account's
/// AccountPolicy is `schemaVersion` 2 (DESIGN B4); identities' and shared
/// accounts' stay version 1, which `encode_value` and `decode_value` keep.
/// From rule version 12 (the fence) a CandidateAt entry whose
/// `fenceFlipMs` isn't 0 is `schemaVersion` 2; every other entry stays
/// version 1, so no entry an earlier rule version wrote changes a byte.
/// From rule version 15 (proposed, shared account rule changes by
/// proposal) a Proposal is `schemaVersion` 2, the catalogue's N3.9 record
/// with `marks` last; rule version 10's records stay version 1.
/// From rule version 17 (founder-run champions, proposed) a champion's
/// Principal is `schemaVersion` 2, version 1's fields and a trailing
/// `flags` that isn't 0; every other Principal stays version 1. So is the
/// Receivable of a champion's one wallet, a presence record whose version
/// 2 carries `flags` (bit 0, a champion's wallet) that isn't 0, and from
/// rule version 18 (proposed) a contract wallet's, `flags` bit 1
/// (APPROVAL_SIGNER); every other Receivable stays version 1, no value
/// fields. A founder's Principal is version 2 too, `flags` bit 1. A version
/// 2 Principal or Receivable whose `flags` are 0 or set a bit no rule
/// defines is malformed, refused as a value that doesn't decode
/// (`flagged`).
/// From rule version 19 (proposed, a contract wallet's delegate), a
/// control change that a contract wallet signed, by its approval or its
/// delegate, is `schemaVersion` 2. Its value is version 1's fields, then
/// `flags` and `delegateSeqs`. Every other change stays version 1. A
/// version 2 change whose flags and numbers are not well formed is
/// malformed the same way.
///
/// Version 2 adds one field to a native Decision or Entry.
/// Old values keep their bytes. A version 1 Decision gives no evidence
/// about earlier Main Stage designations and a version 1 Entry names no act.
pub const LATER_SCHEMAS: [(u16, u16, &str); 9] = [
    (f::CLASS_TERMS, 2, "ClassTermsValue2"),
    (f::ACCOUNT_POLICY, 2, "AccountPolicyValue2"),
    (f::CANDIDATE_AT, 2, "CandidateAtValue2"),
    (f::PRINCIPAL, 2, "PrincipalValue2"),
    (f::PROPOSAL, 2, "ProposalValue2"),
    (f::RECEIVABLE, 2, "ReceivableValue2"),
    (f::CONTROL_CHANGE, 2, "ControlChangeValue2"),
    (f::DECISION, 2, "DecisionValue2"),
    (f::ENTRY, 2, "EntryValue2"),
];

/// ProposalAction's `action` CE bound (rule version 15, proposed): a
/// version 1 policy's 2,000 bytes (1.9).
pub const MAX_PROPOSAL_ACTION: u32 = 2_000;
/// A schemaVersion 2 Proposal's `action` CE bound (N3.9): 512 bytes.
pub const MAX_PROPOSAL_RECORD_ACTION: u32 = 512;
/// NetworkVotes' `bits` bound (rule version 19): ceil(32,000 / 8) bytes at
/// 3.2's bound on `maxRosterKeys`, so the value is at most 4,008 bytes.
pub const MAX_NETWORK_VOTES: u32 = 4_000;
/// ApprovalKeys' and `marks`' CE bound: a member's entry 0 and its 15
/// co-signers; one mark a member of 16.
pub const MAX_APPROVAL_KEYS: u32 = 16;
/// `EvidencePart.data`'s CE bound (CHAIN-SPEC 8.5): with the slot and the
/// header, a value of exactly 4,096 bytes, a value's most (4.1).
pub const MAX_EVIDENCE_PART: u32 = 4_080;
/// VestEntries' and ForfeitEntries' `list<VestEntry>` CE bound (7.4 under
/// vestRule 2): 90, `vestDivisor`'s most then, since a
/// bucket keeps its last `vestDivisor` days' entries. A full list's value
/// is 3,248 bytes, within 4.1's 4,096.
pub const MAX_VEST_ENTRIES: u32 = 90;

/// Principal's value fields at schemaVersion 1. Its version 2
/// (`PrincipalValue2`) adds a trailing `flags`.
fn principal_fields() -> Fields {
    vec![
        ("kind", u(8)),
        ("status", u(8)),
        ("createdHeight", u(64)),
        ("anchor", Ty::Address),
        ("handle", Ty::Str(15)),
        ("nonceFloor", u(64)),
        ("sessionKeys", u(16)),
        ("grants", u(16)),
        ("wallets", u(8)),
        // CHAIN-SPEC 5.7: the binding step's mark, and merges.
        ("reconcileDay", u(32)),
        ("mergedInto", Ty::Opt(Box::new(b32()))),
        ("mergedFrom", Ty::List(Box::new(b32()), MAX_MERGED_FROM)),
    ]
}

/// ControlChange's value fields at schemaVersion 1. Its version 2
/// (`ControlChangeValue2`) adds a trailing `flags` and `delegateSeqs`.
fn control_change_fields() -> Fields {
    vec![
        ("principalId", b32()),
        ("kind", u(8)),
        ("proposer", Ty::Address),
        ("wallet", Ty::Address),
        ("dueMs", u(64)),
        ("policy", Ty::Opt(Box::new(st("Policy")))),
        ("cosigners", Ty::List(Box::new(Ty::Address), MAX_CONTROL_COSIGNERS)),
        ("status", u(8)),
        ("reason", u(8)),
        ("lapsedMs", u(64)),
        ("signerKey", Ty::Address),
        ("path", u(8)),
    ]
}

/// (id, name, tree, key fields, value fields), as §4.3 lists them.
fn table() -> Vec<(u16, &'static str, &'static str, &'static str, Fields, Fields)> {
    let addr = || Ty::Address;
    vec![
        (f::META, "Meta", "MetaKey", "MetaValue", vec![], vec![("tdhCycleCurrent", u(32))]),
        (
            f::NUMBER_COUNTER,
            "NumberCounter",
            "NumberCounterKey",
            "NumberCounterValue",
            vec![("kind", u(8)), ("scope", b32())],
            vec![("next", u(64))],
        ),
        (
            f::NUMBER_TO_ID,
            "NumberToId",
            "NumberToIdKey",
            "NumberToIdValue",
            vec![("kind", u(8)), ("scope", b32()), ("number", u(64))],
            vec![("id", b32()), ("assignedHeight", u(64))],
        ),
        (
            f::ID_TO_NUMBER,
            "IdToNumber",
            "IdToNumberKey",
            "IdToNumberValue",
            vec![("kind", u(8)), ("scope", b32()), ("id", b32())],
            vec![("number", u(64)), ("assignedHeight", u(64))],
        ),
        (f::PRINCIPAL, "Principal", "PrincipalKey", "PrincipalValue", vec![("principalId", b32())], principal_fields()),
        (
            f::ADDRESS_BINDING,
            "AddressBinding",
            "AddressBindingKey",
            "AddressBindingValue",
            vec![("address", addr())],
            vec![("principalId", b32()), ("via", u(8)), ("cid", b32()), ("boundCycle", u(32)), ("index", u(8))],
        ),
        // CHAIN-SPEC 5.7: a principal's bound wallets as a list, entry i of
        // `Principal.wallets`; AddressBinding's `index` points back.
        (
            f::BOUND_AT,
            "BoundAt",
            "BoundAtKey",
            "BoundAtValue",
            vec![("principalId", b32()), ("i", u(8))],
            vec![("address", addr())],
        ),
        (
            f::PRINCIPAL_ADDRESS,
            "PrincipalAddress",
            "PrincipalAddressKey",
            "PrincipalAddressValue",
            vec![("principalId", b32()), ("address", addr())],
            vec![],
        ),
        (
            f::PROFILE,
            "Profile",
            "ProfileKey",
            "ProfileValue",
            vec![("principalId", b32())],
            vec![("version", u(32)), ("docCid", Ty::Bytes(64)), ("updatedHeight", u(64))],
        ),
        // D192: a profile statement's commitment, one a slot, and who set it
        // (setBy: 1 a bound wallet, 2 a session key).
        (
            f::STATEMENT,
            "Statement",
            "StatementKey",
            "StatementValue",
            vec![("principalId", b32()), ("statementId", b32())],
            vec![("type", u(16)), ("version", u(32)), ("contentHash", b32()), ("setBy", u(8))],
        ),
        (
            f::HANDLE,
            "Handle",
            "HandleKey",
            "HandleValue",
            vec![("handle", Ty::Str(15))],
            vec![("principalId", b32()), ("status", u(8)), ("since", u(64)), ("reservedUntil", u(64))],
        ),
        (
            f::LEGACY_ID,
            "LegacyId",
            "LegacyIdKey",
            "LegacyIdValue",
            vec![("kind", u(8)), ("uuid", Ty::BytesN(16))],
            vec![("objectId", b32()), ("reservation", Ty::Opt(Box::new(st("Reservation"))))],
        ),
        (
            f::SESSION_KEY,
            "SessionKey",
            "SessionKeyKey",
            "SessionKeyValue",
            vec![("principalId", b32()), ("keyId", b32())],
            vec![
                ("keyType", u(8)),
                ("publicKey", Ty::Bytes(128)),
                ("grantId", b32()),
                ("status", u(8)),
                ("addedHeight", u(64)),
                ("revokedHeight", u(64)),
                ("lanesUsed", u(16)),
            ],
        ),
        (
            f::NONCE,
            "Nonce",
            "NonceKey",
            "NonceValue",
            vec![("principalId", b32()), ("keyId", b32()), ("lane", u(32))],
            vec![("next", u(64))],
        ),
        // Messaging devices (P61 "Messaging devices and records", rule
        // version 18, proposed): P31's MlsDevice with that section's
        // layout, keyed by the identity and its session key, with no
        // Deposit and no REMOVED status, as a removed record is deleted. At
        // its CE maxima its value is 3,269 bytes (4.1). The section's
        // records (Record, 0x1D01) wait for the rule version that opens
        // them.
        (
            f::MLS_DEVICE,
            "MlsDevice",
            "MlsDeviceKey",
            "MlsDeviceValue",
            vec![("principalId", b32()), ("keyId", b32())],
            vec![
                ("version", u(32)),
                ("mlsSigKey", b32()),
                ("suites", Ty::Set(Box::new(u(16)), chain_tx::mls_devices::SUITES_MAX)),
                ("lastResortKP", Ty::Bytes(chain_tx::mls_devices::KP_MAX)),
                ("inbox", Ty::Bytes(chain_tx::mls_devices::INBOX_MAX)),
                ("expiresAt", u(64)),
                ("status", u(8)),
            ],
        ),
        (
            f::CAPABILITY,
            "Capability",
            "CapabilityKey",
            "CapabilityValue",
            vec![("grantId", b32())],
            vec![
                ("version", u(32)),
                ("grantor", b32()),
                ("granteeKind", u(8)),
                ("grantee", b32()),
                ("ops", Ty::Set(Box::new(u(16)), 32)),
                ("flags", u(16)),
                ("scopes", Ty::List(Box::new(st("Scope")), 8)),
                ("budgets", Ty::List(Box::new(st("GrantBudget")), 4)),
                ("notBefore", u(64)),
                ("expiresAt", u(64)),
                ("acceptMode", u(8)),
                ("status", u(8)),
                ("predecessor", Ty::Opt(Box::new(b32()))),
                ("createdHeight", u(64)),
            ],
        ),
        (
            f::AUTH_GRANT_SEEN,
            "AuthGrantSeen",
            "AuthGrantSeenKey",
            "AuthGrantSeenValue",
            vec![("grantId", b32())],
            vec![],
        ),
        (
            f::RATING,
            "Rating",
            "RatingKey",
            "RatingValue",
            vec![("rater", b32()), ("matter", u(8)), ("targetKind", u(8)), ("target", b32()), ("category", b32())],
            vec![("value", i(64)), ("updatedHeight", u(64)), ("viaGrant", Ty::Opt(Box::new(b32()))), ("index", u(32))],
        ),
        (
            f::RATING_BY_TARGET,
            "RatingByTarget",
            "RatingByTargetKey",
            "RatingByTargetValue",
            vec![("targetKind", u(8)), ("target", b32()), ("matter", u(8)), ("category", b32()), ("rater", b32())],
            vec![],
        ),
        (
            f::RATER_BUDGET,
            "RaterBudget",
            "RaterBudgetKey",
            "RaterBudgetValue",
            vec![("rater", b32()), ("matter", u(8))],
            vec![("spent", u(64)), ("count", u(32)), ("raterIndex", u(32))],
        ),
        (
            f::RATING_TOTAL,
            "RatingTotal",
            "RatingTotalKey",
            "RatingTotalValue",
            vec![("targetKind", u(8)), ("target", b32()), ("matter", u(8)), ("category", b32())],
            vec![("sum", i(128)), ("raters", u(64))],
        ),
        (
            f::CATEGORY,
            "Category",
            "CategoryKey",
            "CategoryValue",
            vec![("categoryId", b32())],
            vec![("name", Ty::Str(100)), ("createdHeight", u(64))],
        ),
        (
            f::BALANCE,
            "Balance",
            "BalanceKey",
            "BalanceValue",
            vec![("holderKind", u(8)), ("holder", b32()), ("assetId", b32())],
            vec![("amount", u(128))],
        ),
        (
            f::ASSET,
            "Asset",
            "AssetKey",
            "AssetValue",
            vec![("assetId", b32())],
            vec![
                ("kind", u(8)),
                ("decimals", u(8)),
                ("cap", u(128)),
                ("issued", u(128)),
                ("burned", u(128)),
                ("controller", b32()),
                ("symbol", Ty::Str(11)),
            ],
        ),
        // Move 4 (the reference, 7.5): a walk of more than one day, its
        // last day, and each later day's four splits and key count, fixed
        // at its start; the off-roster list, accounts whose list holds only
        // their own bucket, which the best-effort walk settles.
        (f::SETTLE_RANGE, "SettleRange", "SettleRangeKey", "SettleRangeValue", vec![], vec![("lastDay", u(32))]),
        (
            f::DAY_SPLITS,
            "DaySplits",
            "DaySplitsKey",
            "DaySplitsValue",
            vec![("day", u(32))],
            vec![
                ("proposerIssue", st("AwardSplit")),
                ("voterIssue", st("AwardSplit")),
                ("proposerReturn", st("AwardSplit")),
                ("voterReturn", st("AwardSplit")),
                ("keys", u(32)),
            ],
        ),
        (
            f::OFF_ROSTER_AT,
            "OffRosterAt",
            "OffRosterAtKey",
            "OffRosterAtValue",
            vec![("i", u(32))],
            vec![("account", b32())],
        ),
        (
            f::OFF_ROSTER_ACCOUNT,
            "OffRosterAccount",
            "OffRosterAccountKey",
            "OffRosterAccountValue",
            vec![("account", b32())],
            // Its place plus 1, so no record is all zero (4.1).
            vec![("place", u(32))],
        ),
        (
            f::OFF_ROSTER_WALK,
            "OffRosterWalk",
            "OffRosterWalkKey",
            "OffRosterWalkValue",
            vec![],
            vec![("count", u(32)), ("next", u(32)), ("left", u(32))],
        ),
        // 7.4 under vestRule 2 (rule version 3, D181): a
        // bucket's unvested amounts by the day they entered, at most
        // vestDivisor of them, ascending by day; and FORFEIT_POOL's, the
        // amounts it returns to the award budget.
        (
            f::VEST_ENTRIES,
            "VestEntries",
            "VestEntriesKey",
            "VestEntriesValue",
            vec![("account", b32()), ("keyId", b32())],
            vec![("entries", Ty::List(Box::new(st("VestEntry")), MAX_VEST_ENTRIES))],
        ),
        (
            f::FORFEIT_ENTRIES,
            "ForfeitEntries",
            "ForfeitEntriesKey",
            "ForfeitEntriesValue",
            vec![],
            vec![("entries", Ty::List(Box::new(st("VestEntry")), MAX_VEST_ENTRIES))],
        ),
        // Rule version 5's award rule (OWNER-4, D185): the keys that
        // attested a root of a TDH day, by award day. The settle's start
        // reads KeyAttest for each key of a day under the rule and deletes
        // the day's list.
        (f::ATTEST_DAY, "AttestDay", "AttestDayKey", "AttestDayValue", vec![("day", u(32))], vec![("keys", u(32))]),
        (
            f::KEY_ATTEST_AT,
            "KeyAttestAt",
            "KeyAttestAtKey",
            "KeyAttestAtValue",
            vec![("day", u(32)), ("i", u(32))],
            vec![("keyId", b32())],
        ),
        (f::KEY_ATTEST, "KeyAttest", "KeyAttestKey", "KeyAttestValue", vec![("day", u(32)), ("keyId", b32())], vec![]),
        // Rule version 13's marks' clean-up (P61 7.5): the marks stay past
        // their walk's start and go once their day has settled, a mark at a
        // time; MarkClean holds the day and how many have gone.
        (f::MARK_CLEAN, "MarkClean", "MarkCleanKey", "MarkCleanValue", vec![], vec![("day", u(32)), ("i", u(32))]),
        // P61 "Fee sponsors: rule version 11": a fee allowance, written once,
        // and a beneficiary's use of it.
        (
            f::SPONSOR_ALLOWANCE,
            "SponsorAllowance",
            "SponsorAllowanceKey",
            "SponsorAllowanceValue",
            vec![("allowanceId", b32())],
            vec![
                ("sponsor", addr()),
                ("assetId", b32()),
                ("beneficiaries", Ty::Set(Box::new(st("Member")), chain_tx::sponsor::MAX_BENEFICIARIES)),
                ("ops", Ty::Set(Box::new(u(16)), chain_tx::sponsor::MAX_OPS)),
                ("perActionCap", u(128)),
                ("perBeneficiaryCap", u(128)),
                ("totalCap", u(128)),
                ("perBeneficiaryDayCap", u(128)),
                ("perBeneficiaryDayFailCap", u(128)),
                ("flags", u(8)),
                ("expiresAt", u(64)),
            ],
        ),
        (
            f::SPONSOR_USE,
            "SponsorUse",
            "SponsorUseKey",
            "SponsorUseValue",
            vec![("allowanceId", b32()), ("slot", u(8))],
            vec![
                ("spent", u(128)),
                ("day", u(32)),
                ("daySpent", u(128)),
                ("dayFailures", u(8)),
                ("dayFailSpent", u(128)),
            ],
        ),
        (
            f::FEE_MARKET,
            "FeeMarket",
            "FeeMarketKey",
            "FeeMarketValue",
            vec![("resourceId", u(8))],
            vec![("baseFee", u(128))],
        ),
        (
            f::FEE_SHARE,
            "FeeShare",
            "FeeShareKey",
            "FeeShareValue",
            vec![("slot", u(64))],
            vec![("amount", u(128)), ("totalWeight", u(128)), ("paid", u(128)), ("nextSlot", u(64))],
        ),
        (
            f::FEE_SHARES,
            "FeeShares",
            "FeeSharesKey",
            "FeeSharesValue",
            vec![],
            vec![("oldestSlot", u(64)), ("newestSlot", u(64)), ("unassigned", u(128))],
        ),
        (
            f::TDH_DAY,
            "TdhDay",
            "TdhDayKey",
            "TdhDayValue",
            vec![("cycleDay", u(32))],
            vec![
                ("boundary", u(64)),
                ("tdhRuleId", b32()),
                ("cutoffNumber", u(64)),
                ("cutoffHash", b32()),
                ("cutoffTimestamp", u(64)),
                ("walletRoot", b32()),
                ("walletCount", u(32)),
                ("identityCount", u(32)),
                ("totalTDH", u(64)),
                ("tokenRoot", b32()),
                ("tokenCount", u(32)),
                ("changesRoot", b32()),
                ("changesCount", u(32)),
                // CHAIN-SPEC 5.3 and 5.7: the day's pair and actor lists.
                ("pairsRoot", b32()),
                ("pairsCount", u(32)),
                ("actorsRoot", b32()),
                ("actorsCount", u(32)),
            ],
        ),
        // Rule version 5 (one chain, design 2.3): TDH attestations. A
        // tally per day root and per agreed pair, each key's record of
        // (day, round), the root past the bar, the applied day's history
        // pair, and the clean-up's index and live pairs.
        (
            f::TDH_TALLY,
            "TdhTally",
            "TdhTallyKey",
            "TdhTallyValue",
            vec![("day", u(32)), ("round", u(32)), ("dayRoot", b32())],
            vec![("weight", u(64)), ("weightClass1", u(64)), ("weightClass2", u(64)), ("weightClass3", u(64))],
        ),
        (
            f::TDH_HIST_TALLY,
            "TdhHistTally",
            "TdhHistTallyKey",
            "TdhHistTallyValue",
            vec![("day", u(32)), ("round", u(32)), ("agreeRoot", b32())],
            vec![("weight", u(64))],
        ),
        (
            f::TDH_KEY_ROOT,
            "TdhKeyRoot",
            "TdhKeyRootKey",
            "TdhKeyRootValue",
            vec![("day", u(32)), ("round", u(32)), ("keyId", b32())],
            vec![("dayRoot", b32()), ("agreeRoot", b32()), ("sourceClass", u(8))],
        ),
        (
            f::TDH_PASSED,
            "TdhPassed",
            "TdhPassedKey",
            "TdhPassedValue",
            vec![("day", u(32)), ("round", u(32))],
            vec![("dayRoot", b32()), ("historyRoot", b32()), ("historyCount", u(64))],
        ),
        (
            f::TDH_HISTORY,
            "TdhHistory",
            "TdhHistoryKey",
            "TdhHistoryValue",
            vec![("day", u(32))],
            vec![("historyRoot", b32()), ("historyCount", u(64))],
        ),
        (
            f::TDH_ROUND,
            "TdhRound",
            "TdhRoundKey",
            "TdhRoundValue",
            vec![("day", u(32)), ("round", u(32))],
            vec![("keys", u(32))],
        ),
        (
            f::TDH_KEY_AT,
            "TdhKeyAt",
            "TdhKeyAtKey",
            "TdhKeyAtValue",
            vec![("day", u(32)), ("round", u(32)), ("i", u(32))],
            vec![("keyId", b32())],
        ),
        (
            f::TDH_CLEAN,
            "TdhClean",
            "TdhCleanKey",
            "TdhCleanValue",
            vec![],
            vec![("pairs", Ty::List(Box::new(u(64)), MAX_TDH_CLEAN_PAIRS))],
        ),
        // Rule version 13 (P61 "Ethereum input", "Reading Ethereum by
        // proof"): P31's EthHeader and EthInput with the catalogue's
        // fields, the proofs' records, and the head attestations'. Each
        // key's leading `chain` is P31's input-chain index, 0.
        (
            f::ETH_HEADER,
            "EthHeader",
            "EthHeaderKey",
            "EthHeaderValue",
            vec![("chain", u(8)), ("number", u(64))],
            vec![
                ("hash", b32()),
                ("stateRoot", b32()),
                ("receiptsRoot", b32()),
                ("timestamp", u(64)),
                ("source", u(8)),
                ("addedMs", u(64)),
                ("next", u(64)),
            ],
        ),
        (
            f::ETH_INPUT,
            "EthInput",
            "EthInputKey",
            "EthInputValue",
            vec![("chain", u(8))],
            vec![("seq", u(64)), ("head", st("EthHead")), ("eventTotal", u(64)), ("oldestHead", u(64))],
        ),
        (
            f::ETH_STEP,
            "EthStep",
            "EthStepKey",
            "EthStepValue",
            vec![("stepKey", b32())],
            vec![("nodeHash", b32()), ("expiresMs", u(64))],
        ),
        (
            f::ETH_ACCOUNT,
            "EthAccount",
            "EthAccountKey",
            "EthAccountValue",
            vec![("number", u(64)), ("account", addr())],
            // `balance` is the spec's uint256, held as its 32 big-endian
            // bytes: the same CE, and a devnet's balance may pass 2^128.
            vec![
                ("exists", u(8)),
                ("nonce", u(64)),
                ("balance", b32()),
                ("storageRoot", b32()),
                ("codeHash", b32()),
                ("expiresMs", u(64)),
            ],
        ),
        (
            f::ETH_SLOT,
            "EthSlot",
            "EthSlotKey",
            "EthSlotValue",
            vec![("number", u(64)), ("account", addr()), ("slot", b32())],
            vec![("proven", u(8)), ("word", b32()), ("expiresMs", u(64))],
        ),
        (
            f::ETH_LOG,
            "EthLog",
            "EthLogKey",
            "EthLogValue",
            vec![("number", u(64)), ("txIndex", u(16)), ("logPos", u(16))],
            vec![("status", u(8)), ("logHash", b32()), ("expiresMs", u(64))],
        ),
        (
            f::ETH_LEAF,
            "EthLeaf",
            "EthLeafKey",
            "EthLeafValue",
            vec![("prover", addr()), ("number", u(64)), ("txIndex", u(16)), ("logPos", u(16))],
            vec![
                ("leafHash", b32()),
                ("sponge", Ty::Bytes(MAX_ETH_SPONGE_BYTES)),
                ("absorbed", u(32)),
                ("item", u(16)),
                ("pass", u(32)),
                ("left", u(32)),
                ("found", u(8)),
                ("status", u(8)),
                ("logHash", b32()),
                ("expiresMs", u(64)),
            ],
        ),
        (
            f::ETH_TALLY,
            "EthTally",
            "EthTallyKey",
            "EthTallyValue",
            vec![("number", u(64)), ("round", u(32)), ("attestRoot", b32())],
            vec![("keys", u(32)), ("weight", u(64)), ("weightClass1", u(64)), ("weightClass2", u(64))],
        ),
        (
            f::ETH_ROUND,
            "EthRound",
            "EthRoundKey",
            "EthRoundValue",
            vec![("number", u(64)), ("round", u(32))],
            vec![("roots", u(32)), ("signed", Ty::Bytes(MAX_ETH_SIGNED_BYTES))],
        ),
        (
            f::ETH_ROOT_AT,
            "EthRootAt",
            "EthRootAtKey",
            "EthRootAtValue",
            vec![("number", u(64)), ("round", u(32)), ("i", u(32))],
            vec![("attestRoot", b32())],
        ),
        (
            f::ETH_CLEAN,
            "EthClean",
            "EthCleanKey",
            "EthCleanValue",
            vec![],
            vec![("pairs", Ty::List(Box::new(st("EthPair")), MAX_ETH_CLEAN_PAIRS))],
        ),
        // Rule version 18 (P61 1.24, "Listed contracts on the Ethereum
        // input"):
        // a line (185 bytes with 4.1's 64), the line of an address (92),
        // and the delivery's place (158 with `root`).
        (
            f::ETH_LINE,
            "EthLine",
            "EthLineKey",
            "EthLineValue",
            vec![("line", u(16))],
            vec![
                ("account", addr()),
                ("codeHash", b32()),
                ("role", u(8)),
                ("rank", u(8)),
                ("share", u(8)),
                ("state", u(8)),
                ("listedMs", u(64)),
                ("provenAt", u(64)),
                ("fromBlock", u(64)),
                ("endBlock", u(64)),
                ("endTime", u(64)),
                ("doneNumber", u(64)),
                ("doneTimestamp", u(64)),
                ("codeChanged", u(8)),
            ],
        ),
        (
            f::ETH_LINE_OF,
            "EthLineOf",
            "EthLineOfKey",
            "EthLineOfValue",
            vec![("account", addr())],
            vec![("line", u(16))],
        ),
        (
            f::ETH_DELIVER,
            "EthDeliver",
            "EthDeliverKey",
            "EthDeliverValue",
            vec![],
            vec![
                ("expect", b32()),
                ("delivered", u(32)),
                ("doneNumber", u(64)),
                ("doneTimestamp", u(64)),
                ("ending", u(32)),
                // The committed head's eventsRoot, which its itemLeaf reads
                // at completion.
                ("root", b32()),
            ],
        ),
        // Rule version 18 (P61 1.25, "Outbox"): an entry, the catalogue's fields
        // every one (331 bytes), the outbox's count (78) and a register's
        // last deadline (80).
        (
            f::OUTBOX_ENTRY,
            "OutboxEntry",
            "OutboxEntryKey",
            "OutboxEntryValue",
            vec![("index", u(64))],
            vec![
                ("issuerKind", u(8)),
                ("issuer", b32()),
                ("policyHash", b32()),
                ("line", addr()),
                ("seq", u(64)),
                ("kind", u(16)),
                ("dataHash", b32()),
                ("notBefore", u(64)),
                ("noticeSec", u(32)),
                ("expiresAt", u(64)),
                ("origin", b32()),
                ("hookRef", b32()),
                ("entryId", b32()),
                ("registerLine", u(16)),
                ("prevExpiresAt", u(64)),
            ],
        ),
        (f::OUTBOX_STATE, "OutboxState", "OutboxStateKey", "OutboxStateValue", vec![], vec![("count", u(64))]),
        (
            f::OUTBOX_REGISTER,
            "OutboxRegister",
            "OutboxRegisterKey",
            "OutboxRegisterValue",
            vec![("registerLine", u(16))],
            vec![("lastDeadline", u(64))],
        ),
        // Rule version 19 ("The network account and the Main Stage"): the
        // decision the NETWORK account names the Main Stage, absent while
        // none is named (102 bytes of new state at its first write).
        (f::MAIN_STAGE, "MainStage", "MainStageKey", "MainStageValue", vec![], vec![("decisionId", b32())]),
        // Rule version 18 (P61 1.31, "Decision export and delivery jobs",
        // "The records"): a result's export (111 bytes), a delivery job
        // (243) and an entry's jobs (114 with one, 210 with four).
        (
            f::RESULT_EXPORT,
            "ResultExport",
            "ResultExportKey",
            "ResultExportValue",
            vec![("resultId", b32())],
            vec![("index", u(64)), ("status", u(8))],
        ),
        (
            f::STANDING_RETIREMENT,
            "StandingRetirement",
            "StandingRetirementKey",
            "StandingRetirementValue",
            vec![],
            vec![("next", u(64)), ("stop", u(64))],
        ),
        (
            f::STANDING_PAY,
            "StandingPay",
            "StandingPayKey",
            "StandingPayValue",
            vec![("standingId", b32())],
            vec![
                ("funder", b32()),
                ("assetId", b32()),
                ("rate", u(128)),
                ("seats", u(16)),
                ("mode", u(8)),
                ("flags", u(8)),
                ("status", u(8)),
                ("seatBits", u(64)),
                ("participants", u(16)),
                ("startDay", u(32)),
                ("fundedThrough", u(32)),
                ("endDay", u(32)),
                ("spare", u(128)),
                ("storeId", b32()),
                ("note", b32()),
                ("createdMs", u(64)),
                ("condition", Ty::List(Box::new(st("StandingCondition")), 16)),
                ("watchers", Ty::List(Box::new(b32()), 16)),
                ("ring", Ty::List(Box::new(st("StandingDayTake")), 8)),
                ("fundingWallet", Ty::Address),
            ],
        ),
        (
            f::SEAT,
            "Seat",
            "SeatKey",
            "SeatValue",
            vec![("standingId", b32()), ("seat", u(16))],
            vec![
                ("holder", b32()),
                ("fromDay", u(32)),
                ("paidThrough", u(32)),
                ("checkedDay", u(32)),
                ("failDay", u(32)),
                ("joinBits", u(16)),
                ("merges", u(8)),
                ("payeeWallet", Ty::Address),
            ],
        ),
        (
            f::SEAT_OF,
            "SeatOf",
            "SeatOfKey",
            "SeatOfValue",
            vec![("standingId", b32()), ("principal", b32())],
            vec![("seatNo", u(16))],
        ),
        (
            f::STORE,
            "Store",
            "StoreKey",
            "StoreValue",
            vec![("storeId", b32())],
            vec![
                ("controller", b32()),
                ("auditDays", u(8)),
                ("openToAll", u(8)),
                ("follows", b32()),
                ("versionSeq", u(32)),
                ("cur", st("StoreVersion")),
                ("prev", st("StoreVersion")),
                ("prev2", st("StoreVersion")),
                ("openings", u(32)),
                ("openingsDay", u(32)),
                ("refs", u(32)),
                ("holdings", u(32)),
                ("leafHash", b32()),
                ("wakeSeq", u(64)),
            ],
        ),
        (
            f::STORE_HOLDING,
            "StoreHolding",
            "StoreHoldingKey",
            "StoreHoldingValue",
            vec![("storeId", b32()), ("principal", b32())],
            vec![
                ("sinceDay", u(32)),
                ("versionSeq", u(32)),
                ("lastAuditDay", u(32)),
                ("lastVoluntaryDay", u(32)),
                ("provenThrough", u(32)),
                ("lapsedDay", u(32)),
                ("uses", u(16)),
                ("serves", u(8)),
                ("serveDoc", b32()),
            ],
        ),
        (
            f::DAY_SEEDS,
            "DaySeeds",
            "DaySeedsKey",
            "DaySeedsValue",
            vec![("group", u(32))],
            vec![("seeds", Ty::List(Box::new(b32()), 32)), ("resumeDay", u(32))],
        ),
        (
            f::SEED_CURSOR,
            "SeedCursor",
            "SeedCursorKey",
            "SeedCursorValue",
            vec![],
            vec![
                ("lastDay", u(32)),
                ("askedDay", u(32)),
                ("askedHeight", u(64)),
                ("askedNetwork", b32()),
                ("askedRound", u(64)),
                ("dayHeight", u(64)),
                ("resumeDay", u(32)),
            ],
        ),
        (
            f::PROVEN_DAY,
            "ProvenDay",
            "ProvenDayKey",
            "ProvenDayValue",
            vec![("storeId", b32()), ("day", u(8))],
            vec![("day", u(32)), ("count", u(32))],
        ),
        (
            f::PARTICIPANT,
            "Participant",
            "ParticipantKey",
            "ParticipantValue",
            vec![("standingId", b32()), ("i", u(16))],
            vec![("principal", b32())],
        ),
        (
            f::PARTICIPANT_OF,
            "ParticipantOf",
            "ParticipantOfKey",
            "ParticipantOfValue",
            vec![("standingId", b32()), ("principal", b32())],
            vec![
                ("slotNo", u(16)),
                ("fromDay", u(32)),
                ("paidDay", u(32)),
                ("failDay", u(32)),
                ("joinBits", u(16)),
                ("merges", u(8)),
            ],
        ),
        (
            f::STORE_CREATE_RECEIPT,
            "StoreCreateReceipt",
            "StoreCreateReceiptKey",
            "StoreCreateReceiptValue",
            vec![("storeId", b32())],
            vec![
                ("childTxId", b32()),
                ("appRoot", b32()),
                ("registrationRoot", b32()),
                ("body", Ty::BytesN(154)),
                ("signature", Ty::BytesN(96)),
            ],
        ),
        (
            f::PERSONAL_LOCK,
            "PersonalLock",
            "PersonalLockKey",
            "PersonalLockValue",
            vec![("lockId", b32())],
            vec![
                ("originalSender", Ty::Address),
                ("originalRecipient", Ty::Address),
                ("assetId", b32()),
                ("amount", u(128)),
                ("hash", b32()),
                ("timeoutMs", u(64)),
                ("sender", b32()),
                ("recipient", b32()),
                ("phase", u(8)),
                ("resolvedMs", u(64)),
            ],
        ),
        (
            f::HASH_LOCK,
            "HashLock",
            "HashLockKey",
            "HashLockValue",
            vec![("lockId", b32())],
            vec![
                ("senderKind", u(8)),
                ("sender", b32()),
                ("recipient", b32()),
                ("assetId", b32()),
                ("amount", u(128)),
                ("hash", b32()),
                ("timeoutMs", u(64)),
            ],
        ),
        (
            f::DELIVERY_JOB,
            "DeliveryJob",
            "DeliveryJobKey",
            "DeliveryJobValue",
            vec![("jobId", b32())],
            vec![
                ("index", u(64)),
                ("funder", addr()),
                ("asset", b32()),
                ("startAmount", u(128)),
                ("maxAmount", u(128)),
                ("riseSec", u(32)),
                ("status", u(8)),
                ("relayer", addr()),
                ("pay", u(128)),
                ("claimEndMs", u(64)),
            ],
        ),
        (
            f::ENTRY_JOBS,
            "EntryJobs",
            "EntryJobsKey",
            "EntryJobsValue",
            vec![("index", u(64))],
            vec![("jobs", Ty::List(Box::new(b32()), 4))],
        ),
        // Rule version 18 (P61 1.26, "Bridge"): the catalogue's records, field
        // for field: a line (503 bytes with one contract), a transfer in
        // flight (175), a contract's line (148), the bridge's counts (86)
        // and a deposit not credited (112).
        (
            f::BRIDGE_LINE,
            "BridgeLine",
            "BridgeLineKey",
            "BridgeLineValue",
            vec![("lineId", b32())],
            vec![
                ("kind", u(8)),
                ("status", u(8)),
                ("assetId", b32()),
                ("remoteToken", b32()),
                ("contracts", Ty::List(Box::new(b32()), 3)),
                ("seen", Ty::List(Box::new(u(64)), 3)),
                ("registerLine", u(16)),
                ("forceIndex", u(8)),
                ("faults", u(32)),
                ("cap", u(128)),
                ("capBlock", u(64)),
                ("capLogIndex", u(32)),
                ("minAmount", u(128)),
                ("nextMin", u(128)),
                ("nextMinFromMs", u(64)),
                ("out", u(128)),
                ("refunded", u(128)),
                ("executed", u(128)),
                ("in", u(128)),
                ("destroyed", u(128)),
                ("short", u(128)),
                ("skipped", u(128)),
                ("lost", u(128)),
                ("remoteMin", u(128)),
                ("moveRegister", u(16)),
                ("moveIndex", u(8)),
                ("lineAddress", b32()),
                ("nextIndex", u(8)),
                ("forceAddress", b32()),
            ],
        ),
        (
            f::BRIDGE_TRANSFER,
            "BridgeTransfer",
            "BridgeTransferKey",
            "BridgeTransferValue",
            vec![("n", u(64))],
            vec![
                ("lineId", b32()),
                ("holderKind", u(8)),
                ("holder", b32()),
                ("amount", u(128)),
                ("outboxIndex", u(64)),
                ("expiresAtSec", u(64)),
            ],
        ),
        (
            f::BRIDGE_CONTRACT,
            "BridgeContract",
            "BridgeContractKey",
            "BridgeContractValue",
            vec![("addressWord", b32())],
            vec![
                ("lineId", b32()),
                ("index", u(8)),
                ("closedRegister", u(16)),
                ("openRegister", u(16)),
                ("withdrawn", u(8)),
                ("lastSeen", u(64)),
            ],
        ),
        (
            f::BRIDGE_STATE,
            "BridgeState",
            "BridgeStateKey",
            "BridgeStateValue",
            vec![],
            vec![("lines", u(32)), ("transferCount", u(64)), ("faults", u(32))],
        ),
        (
            f::BRIDGE_SKIP,
            "BridgeSkip",
            "BridgeSkipKey",
            "BridgeSkipValue",
            vec![("lineId", b32()), ("index", u(8)), ("seq", u(64))],
            vec![("reason", u(8))],
        ),
        (
            f::OUTBOUND_AUTHORIZATION,
            "OutboundAuthorization",
            "OutboundAuthorizationKey",
            "OutboundAuthorizationValue",
            vec![("eventId", b32())],
            vec![
                ("networkId", b32()),
                ("authority", b32()),
                ("proposalId", b32()),
                ("policyHash", b32()),
                ("actionHash", b32()),
                ("destinationChainId", u(64)),
                ("receiver", addr()),
                ("actionType", b32()),
                ("payloadHash", b32()),
                ("issuedAtMs", u(64)),
                ("validFromMs", u(64)),
                ("validUntilMs", u(64)),
            ],
        ),
        // Contract wallets' approvals (rule version 18, proposed): a
        // wallet's approval proven from the word the approvals contract
        // stored, until a transaction uses it or its end: its end, the
        // header H the word was proven at, the approval's block B, the
        // block G the wallet's code was proven at, and the word's code
        // facts. 162 bytes: a key of 54, a value of 44, and 64.
        (
            crate::keys::ETH_APPROVAL_PROVEN_FAMILY,
            "EthApprovalProven",
            "EthApprovalProvenKey",
            "EthApprovalProvenValue",
            vec![("wallet", addr()), ("changeId", b32())],
            vec![("expiresMs", u(64)), ("number", u(64)), ("ethBlock", u(64)), ("codeAt", u(64)), ("facts", u(64))],
        ),
        // A contract wallet's delegate (rule version 19, proposed): the
        // key address that signs for the wallet, when it was set, and the
        // number of writes, 1 at the first and one more at each. Never
        // deleted: an end writes the zero address. 126 bytes: a key of 22,
        // a value of 40, and 64.
        (
            crate::keys::WALLET_DELEGATE_FAMILY,
            "WalletDelegate",
            "WalletDelegateKey",
            "WalletDelegateValue",
            vec![("wallet", addr())],
            vec![("delegate", addr()), ("setAtMs", u(64)), ("seq", u(64))],
        ),
        // CHAIN-SPEC 1.9 and 1.12: an account's policy, a shared account's
        // or an identity's, and shared accounts' proposals. `seq` numbers
        // the policies in force (1.12's policyHash).
        (
            f::ACCOUNT_POLICY,
            "AccountPolicy",
            "AccountPolicyKey",
            "AccountPolicyValue",
            vec![("account", b32())],
            vec![("policy", st("Policy")), ("pending", Ty::Opt(Box::new(st("PendingPolicy")))), ("seq", u(64))],
        ),
        (
            f::PROPOSAL,
            "Proposal",
            "ProposalKey",
            "ProposalValue",
            vec![("proposalId", b32())],
            vec![
                ("account", b32()),
                ("nonMemberCreator", b32()),
                ("ruleVersion", u(32)),
                ("opType", u(16)),
                ("action", st("BalanceTransferBody")),
                ("policyHash", b32()),
                ("snapshotDay", u(32)),
                ("walletRoot", b32()),
                ("snapshotTotal", u(64)),
                ("createdMs", u(64)),
                ("expiresMs", u(64)),
                ("queuedMs", u(64)),
                ("status", u(8)),
                ("memberBits", u(16)),
                ("sums", Ty::List(Box::new(st("WeightSum")), 8)),
                ("approvals", u(32)),
            ],
        ),
        // One approver counts once: by its principal (kind 1) and by its
        // snapshot-day cluster (kind 2).
        (
            f::APPROVAL,
            "Approval",
            "ApprovalKey",
            "ApprovalValue",
            vec![("proposalId", b32()), ("kind", u(8)), ("id", b32())],
            vec![],
        ),
        (
            f::APPROVAL_AT,
            "ApprovalAt",
            "ApprovalAtKey",
            "ApprovalAtValue",
            vec![("proposalId", b32()), ("i", u(32))],
            vec![("principalId", b32()), ("cluster", b32())],
        ),
        // Open proposals: the account's and the non-members' under one
        // policy hash, and one creator's across policies (party, with
        // policyHash zero).
        (
            f::PROPOSAL_COUNT,
            "ProposalCount",
            "ProposalCountKey",
            "ProposalCountValue",
            vec![("account", b32()), ("policyHash", b32()), ("party", b32())],
            vec![("open", u(8))],
        ),
        // CHAIN-SPEC 5.7: bindings follow the TDH day. A pass copies its
        // day's four list roots and counts, and reads them whatever day the
        // rest of execution reads.
        (
            f::BINDING_SCAN,
            "BindingScan",
            "BindingScanKey",
            "BindingScanValue",
            vec![],
            vec![
                ("scanDay", u(32)),
                ("phase", u(8)),
                ("next", u(64)),
                ("finishedDay", u(32)),
                ("walletRoot", b32()),
                ("walletCount", u(32)),
                ("changesRoot", b32()),
                ("changesCount", u(32)),
                ("pairsRoot", b32()),
                ("pairsCount", u(32)),
                ("actorsRoot", b32()),
                ("actorsCount", u(32)),
            ],
        ),
        // A HELD identity's record, its KEEP senders and the wallets that
        // left it, and the one merge under way (CHAIN-SPEC 5.7).
        (
            f::HOLD,
            "Hold",
            "HoldKey",
            "HoldValue",
            vec![("principalId", b32())],
            vec![
                ("heldDay", u(32)),
                ("seniorAtHold", u(16)),
                ("keepEndsMs", u(64)),
                ("contested", u(8)),
                ("seniors", Ty::List(Box::new(addr()), MAX_SENIORS)),
            ],
        ),
        (f::KEEP, "Keep", "KeepKey", "KeepValue", vec![("principalId", b32()), ("address", addr())], vec![]),
        (
            f::LEFT,
            "Left",
            "LeftKey",
            "LeftValue",
            vec![("principalId", b32()), ("address", addr())],
            vec![("day", u(32))],
        ),
        (
            f::MERGE_WORK,
            "MergeWork",
            "MergeWorkKey",
            "MergeWorkValue",
            vec![],
            vec![("from", b32()), ("into", b32()), ("day", u(32)), ("stage", u(8)), ("matter", u(8)), ("next", u(64))],
        ),
        // P61 1.14, rule version 6: native membership's wait (LeftAt) and log
        // (MembershipLog, MembershipDay), the identity import's cursor, and
        // NFTDelegation's records with their indexes.
        (
            f::LEFT_AT,
            "LeftAt",
            "LeftAtKey",
            "LeftAtValue",
            vec![("address", addr())],
            vec![("leftMs", u(64)), ("from", b32())],
        ),
        // The identity control rule: a pending control change (`kind` 1
        // JOIN, 2 REMOVE, 3 FIRST_POLICY; `wallet` the joiner or the wallet
        // removed, zero for a first policy; `policy` a first policy's), and
        // an identity's pending changes with their proposers, the i-th of
        // `proposers` proposing the i-th of `changes`.
        (
            f::CONTROL_CHANGE,
            "ControlChange",
            "ControlChangeKey",
            "ControlChangeValue",
            vec![("changeId", b32())],
            control_change_fields(),
        ),
        (
            f::CONTROL_PENDING,
            "ControlPending",
            "ControlPendingKey",
            "ControlPendingValue",
            vec![("principalId", b32())],
            vec![
                ("changes", Ty::List(Box::new(b32()), MAX_CONTROL_PENDING)),
                ("proposers", Ty::List(Box::new(addr()), MAX_CONTROL_PENDING)),
                ("lapsed", Ty::List(Box::new(b32()), MAX_CONTROL_PENDING)),
            ],
        ),
        (
            f::IDENTITY_IMPORT,
            "IdentityImport",
            "IdentityImportKey",
            "IdentityImportValue",
            vec![],
            vec![("fileHash", b32()), ("count", u(64)), ("next", u(64)), ("startMs", u(64)), ("doneHeight", u(64))],
        ),
        // Never written; kept as the spec registers it, so 0x0116 is never reused.
        (
            f::XTDH_STANDING,
            "XtdhStanding",
            "XtdhStandingKey",
            "XtdhStandingValue",
            vec![("principalId", b32())],
            vec![("xtdh", u(64))],
        ),
        (
            f::MEMBERSHIP_LOG,
            "MembershipLog",
            "MembershipLogKey",
            "MembershipLogValue",
            vec![],
            vec![("head", b32()), ("changes", u(64)), ("wallets", u(32))],
        ),
        (
            f::MEMBERSHIP_DAY,
            "MembershipDay",
            "MembershipDayKey",
            "MembershipDayValue",
            vec![("day", u(32))],
            vec![("height", u(64)), ("head", b32()), ("changes", u(64)), ("wallets", u(32))],
        ),
        // The identity lead's ruling of 22 Nov: the identity switch's facts,
        // which the TDH programs read from state.
        (
            f::IDENTITY_SWITCH,
            "IdentitySwitch",
            "IdentitySwitchKey",
            "IdentitySwitchValue",
            vec![],
            vec![("dayC", u(32)), ("tdhDay", u(32)), ("freezeBlock", u(64)), ("fileHash", b32())],
        ),
        // P61, identity merges (rule version 10): the chain's queue of the
        // merges the rating scan has met, each place naming its MergeWork.
        (f::MERGE_DUE_AT, "MergeDueAt", "MergeDueAtKey", "MergeDueAtValue", vec![("i", u(64))], vec![("into", b32())]),
        (
            f::MERGE_DUE_QUEUE,
            "MergeDueQueue",
            "MergeDueQueueKey",
            "MergeDueQueueValue",
            vec![],
            vec![("head", u(64)), ("tail", u(64))],
        ),
        (
            f::DELEGATION,
            "Delegation",
            "DelegationKey",
            "DelegationValue",
            vec![
                ("scope", u(8)),
                ("holder", b32()),
                ("collection", addr()),
                ("delegate", addr()),
                ("useCase", u(16)),
                ("allTokens", u(8)),
                ("tokenId", b32()),
            ],
            vec![
                ("expiry", u(64)),
                ("source", u(8)),
                ("setHeight", u(64)),
                ("ethBlock", u(64)),
                ("logIndex", u(32)),
                ("setBy", addr()),
            ],
        ),
        (
            f::DELEGATION_BY_DELEGATE,
            "DelegationByDelegate",
            "DelegationByDelegateKey",
            "DelegationByDelegateValue",
            vec![
                ("delegate", addr()),
                ("scope", u(8)),
                ("holder", b32()),
                ("collection", addr()),
                ("useCase", u(16)),
                ("allTokens", u(8)),
                ("tokenId", b32()),
            ],
            vec![],
        ),
        (
            f::DELEGATION_BY_COLLECTION,
            "DelegationByCollection",
            "DelegationByCollectionKey",
            "DelegationByCollectionValue",
            vec![
                ("collection", addr()),
                ("scope", u(8)),
                ("holder", b32()),
                ("delegate", addr()),
                ("useCase", u(16)),
                ("allTokens", u(8)),
                ("tokenId", b32()),
            ],
            vec![],
        ),
        // P61 1.15 and 1.16, rule version 7: groups, roles, waves and
        // moderation, the waves import's cursor, the decisions half's
        // records and index lists, and a rating matter's rater count.
        // P31's DecisionEntry (0x0606) and VoteByEntry (0x0608) are not
        // written in rule version 7 and have no row.
        (
            f::GROUP,
            "Group",
            "GroupKey",
            "GroupValue",
            vec![("groupId", b32())],
            vec![
                ("version", u(32)),
                ("controller", b32()),
                ("visibility", u(8)),
                ("activeFrom", u(64)),
                ("origin", u(8)),
            ],
        ),
        (
            f::GROUP_DEF,
            "GroupDef",
            "GroupDefKey",
            "GroupDefValue",
            vec![("groupId", b32()), ("version", u(32))],
            vec![
                ("defHash", b32()),
                ("predicateMode", u(8)),
                ("clauses", Ty::List(Box::new(st("Clause")), 16)),
                ("includes", Ty::List(Box::new(st("Member")), 16)),
                ("excludes", Ty::List(Box::new(st("Member")), 16)),
                ("storedIncludes", u(32)),
                ("storedExcludes", u(32)),
                ("activationHeight", u(64)),
            ],
        ),
        (
            f::ROLE_GRANT,
            "RoleGrant",
            "RoleGrantKey",
            "RoleGrantValue",
            vec![("scopeId", b32()), ("role", u(8)), ("principalId", b32())],
            vec![("version", u(32)), ("grantedBy", b32()), ("expiresAt", u(64))],
        ),
        (
            f::GROUP_MEMBER,
            "GroupMember",
            "GroupMemberKey",
            "GroupMemberValue",
            vec![("groupId", b32()), ("version", u(32)), ("list", u(8)), ("kind", u(8)), ("value", b32())],
            vec![],
        ),
        (
            f::WAVE,
            "Wave",
            "WaveKey",
            "WaveValue",
            vec![("waveId", b32())],
            vec![
                ("version", u(32)),
                ("controller", b32()),
                ("type", u(8)),
                ("status", u(8)),
                ("readGroup", st("GroupRef")),
                ("postGroup", st("GroupRef")),
                ("adminGroup", st("GroupRef")),
                ("policyVersion", u(32)),
                ("policyHash", b32()),
                ("metadataCid", Ty::Bytes(64)),
                ("decisions", u(32)),
                ("origin", u(8)),
            ],
        ),
        (
            f::WAVE_POLICY,
            "WavePolicy",
            "WavePolicyKey",
            "WavePolicyValue",
            vec![("waveId", b32()), ("version", u(32))],
            vec![
                ("readGroup", st("GroupRef")),
                ("postGroup", st("GroupRef")),
                ("adminGroup", st("GroupRef")),
                ("activationHeight", u(64)),
            ],
        ),
        // P61 "Curation" (proposed): a wave's curations and their items.
        (
            f::CURATION,
            "Curation",
            "CurationKey",
            "CurationValue",
            vec![("curationId", b32())],
            vec![
                ("waveId", b32()),
                ("version", u(32)),
                ("curators", st("GroupRef")),
                ("metadataCid", Ty::Bytes(64)),
                ("orderKey", Ty::BytesN(16)),
                ("status", u(8)),
                ("entryCount", u(32)),
                ("origin", u(8)),
            ],
        ),
        (
            f::CURATION_ENTRY,
            "CurationEntry",
            "CurationEntryKey",
            "CurationEntryValue",
            vec![("curationId", b32()), ("itemId", b32())],
            vec![("orderKey", Ty::BytesN(16)), ("version", u(32))],
        ),
        (
            f::CURATION_POST,
            "CurationPost",
            "CurationPostKey",
            "CurationPostValue",
            vec![("curationId", b32()), ("postId", b32())],
            vec![("orderKey", Ty::BytesN(16)), ("version", u(32))],
        ),
        (
            f::MODERATION,
            "Moderation",
            "ModerationKey",
            "ModerationValue",
            vec![("scopeId", b32()), ("subjectId", b32())],
            vec![
                ("action", u(8)),
                ("version", u(32)),
                ("policyVersion", u(32)),
                ("until", u(64)),
                ("decidedBy", b32()),
                ("reasonHash", b32()),
            ],
        ),
        (
            f::WAVES_IMPORT,
            "WavesImport",
            "WavesImportKey",
            "WavesImportValue",
            vec![],
            vec![("fileHash", b32()), ("count", u(64)), ("next", u(64)), ("startMs", u(64)), ("doneHeight", u(64))],
        ),
        // P61 "Private groups": P31's PrivateGroup,
        // KeyEpoch and ProposalEntry with P61's layouts (no Deposit, no
        // heights, no `paddedLen`: times are stored milliseconds and the
        // reference is a slot), and the new WaveGroup and GroupMark. Every
        // field is fixed-width: PrivateGroup's value is 362 bytes, its
        // record 460 by 5.4's size; KeyEpoch 221, ProposalEntry 148,
        // WaveGroup 134 and GroupMark 150.
        (
            f::PRIVATE_GROUP,
            "PrivateGroup",
            "PrivateGroupKey",
            "PrivateGroupValue",
            vec![("g", b32())],
            vec![
                ("waveId", b32()),
                ("class", u(8)),
                ("disclosure", u(8)),
                ("epoch", u(32)),
                ("topEpoch", u(32)),
                ("commitKey", b32()),
                ("keySource", u(8)),
                ("repairer", b32()),
                ("exclusiveUntilMs", u(64)),
                ("inboxKey", b32()),
                ("relay", b32()),
                ("payer", b32()),
                ("payerWallet", addr()),
                ("payUntilMs", u(64)),
                ("capAsset", b32()),
                ("dayCap", u(128)),
                ("day", u(32)),
                ("daySpent", u(128)),
                ("windowStartMs", u(64)),
                ("commitsInWindow", u(16)),
                ("createdMs", u(64)),
                ("status", u(8)),
                ("successor", b32()),
            ],
        ),
        (
            f::KEY_EPOCH,
            "KeyEpoch",
            "KeyEpochKey",
            "KeyEpochValue",
            vec![("g", b32()), ("n", u(32))],
            vec![
                ("entryHash", b32()),
                ("epochCommitment", b32()),
                ("relay", b32()),
                ("refSlot", u(64)),
                ("includedMs", u(64)),
                ("status", u(8)),
                ("proposals", u(16)),
            ],
        ),
        (
            f::PROPOSAL_ENTRY,
            "ProposalEntry",
            "ProposalEntryKey",
            "ProposalEntryValue",
            vec![("g", b32()), ("n", u(32)), ("i", u(16))],
            vec![("entryHash", b32()), ("includedMs", u(64))],
        ),
        (f::WAVE_GROUP, "WaveGroup", "WaveGroupKey", "WaveGroupValue", vec![("waveId", b32())], vec![("g", b32())]),
        (
            f::GROUP_MARK,
            "GroupMark",
            "GroupMarkKey",
            "GroupMarkValue",
            vec![("g", b32()), ("principalId", b32())],
            vec![("lastRepairMs", u(64)), ("lastJoinMs", u(64))],
        ),
        (
            f::DECISION,
            "Decision",
            "DecisionKey",
            "DecisionValue",
            vec![("decisionId", b32())],
            vec![
                ("waveId", b32()),
                ("configVersion", u(32)),
                ("status", u(8)),
                ("frozen", Ty::Bool),
                ("origin", u(8)),
                ("submitGroup", st("GroupRef")),
                ("voteGroup", st("GroupRef")),
                ("config", st("DecisionConfig")),
                ("nextOccurrence", u(32)),
                ("nextResultTime", u(64)),
                ("phase", u(8)),
                ("activeEntries", u(32)),
                ("designation", u(8)),
                ("policyHash", b32()),
                ("pauseSeq", u(32)),
                ("livePauses", u(8)),
                ("leftHeight", u(64)),
            ],
        ),
        (
            f::PAUSE,
            "Pause",
            "PauseKey",
            "PauseValue",
            vec![("decisionId", b32()), ("pauseId", u(32))],
            vec![("start", u(64)), ("end", u(64)), ("reason", u(16)), ("version", u(32)), ("status", u(8))],
        ),
        (
            f::ENTRY,
            "Entry",
            "EntryKey",
            "EntryValue",
            vec![("entryId", b32())],
            vec![
                ("decisionId", b32()),
                ("author", b32()),
                ("version", u(32)),
                ("origin", u(8)),
                ("manifestHash", b32()),
                ("contentCid", Ty::Bytes(64)),
                ("status", u(8)),
                ("total", i(128)),
                ("integral", i(128)),
                ("tLast", u(64)),
                ("lastIncreaseTime", u(64)),
                ("lastIncreaseHeight", u(64)),
                ("lastIncreaseIndex", u(32)),
                ("historyFirst", u(32)),
                ("historyNext", u(32)),
                ("listIndex", u(32)),
                ("createdMs", u(64)),
                ("resultTime", u(64)),
                ("rank", u(8)),
            ],
        ),
        (
            f::ENTRY_HISTORY,
            "EntryHistory",
            "EntryHistoryKey",
            "EntryHistoryValue",
            vec![("entryId", b32()), ("seq", u(32))],
            vec![("t", u(64)), ("totalAfter", i(128)), ("integralAt", i(128))],
        ),
        (
            f::AUTHOR_ENTRIES,
            "AuthorEntries",
            "AuthorEntriesKey",
            "AuthorEntriesValue",
            vec![("decisionId", b32()), ("author", b32())],
            vec![("active", u(8))],
        ),
        (
            f::VOTE,
            "Vote",
            "VoteKey",
            "VoteValue",
            vec![("voter", b32()), ("decisionId", b32()), ("entryId", b32())],
            vec![("value", i(64)), ("updatedHeight", u(64)), ("index", u(32))],
        ),
        (
            f::VOTER_BUDGET,
            "VoterBudget",
            "VoterBudgetKey",
            "VoterBudgetValue",
            vec![("voter", b32()), ("decisionId", b32())],
            vec![
                ("spent", u(64)),
                ("activeVotes", u(32)),
                ("walkedHeight", u(64)),
                ("scanIndex", u(32)),
                ("peak", u(64)),
            ],
        ),
        (
            f::RESULT,
            "Result",
            "ResultKey",
            "ResultValue",
            vec![("id", b32()), ("D", u(64))],
            vec![
                ("occurrence", u(32)),
                ("status", u(8)),
                ("pauseId", u(32)),
                ("winners", Ty::List(Box::new(st("Winner")), 16)),
                ("outcomeHash", b32()),
                ("settledHeight", u(64)),
                ("stage", u(8)),
                ("next", u(32)),
                ("origin", u(8)),
            ],
        ),
        (
            f::POLL,
            "Poll",
            "PollKey",
            "PollValue",
            vec![("pollId", b32())],
            vec![
                ("waveId", b32()),
                ("optionsHash", b32()),
                ("optionCount", u(8)),
                ("maxChoices", u(8)),
                ("closeTime", u(64)),
                ("snapshotDay", u(32)),
                ("walletRoot", b32()),
                ("minTdh", u(64)),
                ("onlyPosters", Ty::Bool),
                ("status", u(8)),
                ("ballots", u(32)),
                ("tallies", Ty::List(Box::new(u(32)), 32)),
                ("origin", u(8)),
            ],
        ),
        (
            f::POLL_BALLOT,
            "PollBallot",
            "PollBallotKey",
            "PollBallotValue",
            vec![("pollId", b32()), ("cid", b32())],
            vec![("selection", u(32)), ("version", u(32))],
        ),
        (
            f::DECISION_POLICY,
            "DecisionPolicy",
            "DecisionPolicyKey",
            "DecisionPolicyValue",
            vec![("decisionId", b32()), ("version", u(32))],
            vec![
                ("submitGroup", st("GroupRef")),
                ("voteGroup", st("GroupRef")),
                ("metadataCid", Ty::Bytes(64)),
                ("config", st("DecisionConfig")),
                ("activationHeight", u(64)),
            ],
        ),
        (
            f::VOTE_AT,
            "VoteAt",
            "VoteAtKey",
            "VoteAtValue",
            vec![("voter", b32()), ("decisionId", b32()), ("i", u(32))],
            vec![("entryId", b32())],
        ),
        (
            f::VOTER_AT,
            "VoterAt",
            "VoterAtKey",
            "VoterAtValue",
            vec![("i", u(32))],
            vec![("voter", b32()), ("decisionId", b32())],
        ),
        (
            f::DECISION_ENTRY_AT,
            "DecisionEntryAt",
            "DecisionEntryAtKey",
            "DecisionEntryAtValue",
            vec![("decisionId", b32()), ("i", u(32))],
            vec![("entryId", b32())],
        ),
        (
            f::VOTE_REDUCE,
            "VoteReduce",
            "VoteReduceKey",
            "VoteReduceValue",
            vec![],
            vec![
                ("voter", b32()),
                ("decisionId", b32()),
                ("phase", u(8)),
                ("next", u(32)),
                ("num", u(64)),
                ("den", u(64)),
                ("startHeight", u(64)),
            ],
        ),
        (
            f::VOTE_SCAN,
            "VoteScan",
            "VoteScanKey",
            "VoteScanValue",
            vec![],
            vec![
                ("voters", u(32)),
                ("scanDay", u(32)),
                ("scanning", u(8)),
                ("scanNext", u(32)),
                ("finishedDay", u(32)),
            ],
        ),
        (f::POLL_COUNT, "PollCount", "PollCountKey", "PollCountValue", vec![("waveId", b32())], vec![("open", u(16))]),
        (
            f::PAUSE_AT,
            "PauseAt",
            "PauseAtKey",
            "PauseAtValue",
            vec![("decisionId", b32()), ("i", u(32))],
            vec![("pauseId", u(32)), ("start", u(64)), ("end", u(64))],
        ),
        // P61 "Decision export" (rule version 18, proposed): a decision's
        // export settings, by version from 1, and its last version. Only the
        // export reads them.
        (
            f::DECISION_EXPORT,
            "DecisionExport",
            "DecisionExportKey",
            "DecisionExportValue",
            vec![("decisionId", b32()), ("v", u(32))],
            vec![
                ("exportLine", addr()),
                ("exportNoticeSec", u(32)),
                ("exportWindowSec", u(32)),
                ("fromOccurrence", u(32)),
            ],
        ),
        (
            f::DECISION_EXPORT_HEAD,
            "DecisionExportHead",
            "DecisionExportHeadKey",
            "DecisionExportHeadValue",
            vec![("decisionId", b32())],
            vec![("v", u(32))],
        ),
        // Rule version 17's submission edits: what replaced an EDITED entry,
        // written once by SUBMISSION_EDIT and kept. No consensus rule reads it.
        (
            f::ENTRY_EDITED_TO,
            "EntryEditedTo",
            "EntryEditedToKey",
            "EntryEditedToValue",
            vec![("entryId", b32())],
            vec![("next", b32())],
        ),
        (
            f::RATER_COUNT,
            "RaterCount",
            "RaterCountKey",
            "RaterCountValue",
            vec![("matter", u(8))],
            vec![("raters", u(32))],
        ),
        // CHAIN-SPEC 1.9: the daily fee allowance of an account with a
        // policy. Read on another day, `spent` counts as 0.
        (
            f::FEE_SPEND,
            "FeeSpend",
            "FeeSpendKey",
            "FeeSpendValue",
            vec![("account", b32())],
            vec![("day", u(32)), ("spent", u(128))],
        ),
        // Rule version 9 (proposed, DESIGN B4): an address account's
        // EVERYDAY bucket, as its last EVERYDAY payment left it.
        (
            crate::keys::EVERYDAY_SPEND_FAMILY,
            "EverydaySpend",
            "EverydaySpendKey",
            "EverydaySpendValue",
            vec![("account", b32())],
            vec![("used", u(128)), ("atMs", u(64))],
        ),
        // Rule version 17 (proposed, P61 "Co-signing through a wallet's own
        // rules"): what a member wallet's phone alone approved of others'
        // money, with EverydaySpend's arithmetic at its daily limit.
        (
            crate::keys::CO_SPEND_FAMILY,
            "CoSpend",
            "CoSpendKey",
            "CoSpendValue",
            vec![("account", b32())],
            vec![("used", u(128)), ("atMs", u(64))],
        ),
        // Rule version 13 (P61 "Handle corrections: rule version 13",
        // proposed): the handle corrections' run, in IdentityImport's
        // layout, so the import runner reads it as every kind's cursor.
        (
            crate::keys::HANDLE_FIX_IMPORT_FAMILY,
            "HandleFixImport",
            "HandleFixImportKey",
            "HandleFixImportValue",
            vec![],
            vec![("fileHash", b32()), ("count", u(64)), ("next", u(64)), ("startMs", u(64)), ("doneHeight", u(64))],
        ),
        // Delayed large payments (P61, rule version 17): a
        // wallet's holds and the stamp of who can send and cancel them; its
        // window and its safety-tip bucket; and who started its pending
        // recovery.
        (
            crate::keys::HELD_PAYMENTS_FAMILY,
            "HeldPayments",
            "HeldPaymentsKey",
            "HeldPaymentsValue",
            vec![("account", b32())],
            vec![("stamp", b32()), ("holds", Ty::List(Box::new(st("HeldPayment")), 4))],
        ),
        (
            crate::keys::MONEY_SPEND_FAMILY,
            "MoneySpend",
            "MoneySpendKey",
            "MoneySpendValue",
            vec![("account", b32())],
            vec![("used", u(128)), ("atMs", u(64)), ("safetyUsed", u(128)), ("safetyAtMs", u(64))],
        ),
        (
            crate::keys::PENDING_STARTERS_FAMILY,
            "PendingStarters",
            "PendingStartersKey",
            "PendingStartersValue",
            vec![("account", b32())],
            vec![("appliesAtMs", u(64)), ("starters", Ty::List(Box::new(Ty::Address), 16))],
        ),
        // A policy's waiting change that an approval or a delegate signed
        // (rule version 19, proposed): its appliesAtMs, flags and terms,
        // one (wallet, seq) a delegate, and whether it waits or lapsed, why
        // and when. 125 + 28 x n bytes: a key of 34, a value of 27 + 28 x n
        // and 64.
        (
            crate::keys::PENDING_TERMS_FAMILY,
            "PendingTerms",
            "PendingTermsKey",
            "PendingTermsValue",
            vec![("account", b32())],
            vec![
                ("appliesAtMs", u(64)),
                ("flags", u(8)),
                ("terms", Ty::List(Box::new(st("PendingTerm")), 16)),
                ("status", u(8)),
                ("reason", u(8)),
                ("lapsedMs", u(64)),
            ],
        ),
        // P61, rule version 8: when an identity last claimed a handle, which
        // HANDLE_CLAIM's wait reads.
        (
            f::HANDLE_CLAIM_AT,
            "HandleClaimAt",
            "HandleClaimAtKey",
            "HandleClaimAtValue",
            vec![("principalId", b32())],
            vec![("lastClaimMs", u(64))],
        ),
        // P61's identity extras (E15): the one name an identity may take
        // back, the latest it gave up by a release or a rename.
        (
            f::HANDLE_TAKE_BACK,
            "HandleTakeBack",
            "HandleTakeBackKey",
            "HandleTakeBackValue",
            vec![("principalId", b32())],
            vec![("handle", Ty::Str(15))],
        ),
        // Rule version 12: the account an identity with a policy
        // names for its validator seat, an address word, and the height
        // VALIDATOR_SEAT_SET set it.
        (
            f::VALIDATOR_SEAT,
            "ValidatorSeat",
            "ValidatorSeatKey",
            "ValidatorSeatValue",
            vec![("principalId", b32())],
            vec![("account", b32()), ("setHeight", u(64))],
        ),
        // Shared account rule changes by proposal (rule version 15,
        // proposed): a POLICY_SET or RECOVERY_START proposal's action, its
        // body's CE, read only at execution; and the key addresses a
        // member's approval signed with, ascending, which it holds while it
        // counts.
        (
            f::PROPOSAL_ACTION,
            "ProposalAction",
            "ProposalActionKey",
            "ProposalActionValue",
            vec![("proposalId", b32())],
            vec![("action", Ty::Bytes(MAX_PROPOSAL_ACTION))],
        ),
        (
            f::APPROVAL_KEYS,
            "ApprovalKeys",
            "ApprovalKeysKey",
            "ApprovalKeysValue",
            vec![("proposalId", b32()), ("member", u(8))],
            vec![("keys", Ty::List(Box::new(Ty::BytesN(20)), MAX_APPROVAL_KEYS))],
        ),
        // The network account and the Main Stage (rule version 19): a
        // NETWORK proposal's votes, one bit a roster index of its snapshot,
        // ceil(snapshotKeys / 8) bytes, written at its create and deleted by
        // its PROPOSAL_END.
        (
            f::NETWORK_VOTES,
            "NetworkVotes",
            "NetworkVotesKey",
            "NetworkVotesValue",
            vec![("proposalId", b32())],
            vec![("bits", Ty::Bytes(MAX_NETWORK_VOTES))],
        ),
        // CHAIN-SPEC 5.6: the index lists the daily rating reduction walks.
        (
            f::RATING_AT,
            "RatingAt",
            "RatingAtKey",
            "RatingAtValue",
            vec![("rater", b32()), ("matter", u(8)), ("i", u(32))],
            vec![("targetKind", u(8)), ("target", b32()), ("category", b32())],
        ),
        (
            f::RATER_AT,
            "RaterAt",
            "RaterAtKey",
            "RaterAtValue",
            vec![("matter", u(8)), ("i", u(32))],
            vec![("rater", b32())],
        ),
        (
            f::RATING_SCAN,
            "RatingScan",
            "RatingScanKey",
            "RatingScanValue",
            vec![],
            vec![
                ("raters1", u(32)),
                ("raters2", u(32)),
                ("scanDay", u(32)),
                ("scanMatter", u(8)),
                ("scanNext", u(32)),
                ("finishedDay", u(32)),
            ],
        ),
        (
            f::RATING_REDUCE,
            "RatingReduce",
            "RatingReduceKey",
            "RatingReduceValue",
            vec![],
            vec![("rater", b32()), ("matter", u(8)), ("next", u(32)), ("num", u(64)), ("den", u(64))],
        ),
        // CHAIN-SPEC 1.10 and 1.11: pending credits and payout routes.
        (
            f::SPEND_ALLOWANCE,
            "SpendAllowance",
            "SpendAllowanceKey",
            "SpendAllowanceValue",
            vec![("owner", b32()), ("spender", b32()), ("assetId", b32())],
            vec![("amount", u(128)), ("spent", u(128)), ("ops", Ty::Set(Box::new(u(16)), 32)), ("expiresAt", u(64))],
        ),
        (f::RECEIVABLE, "Receivable", "ReceivableKey", "ReceivableValue", vec![("address", addr())], vec![]),
        (
            f::PENDING,
            "Pending",
            "PendingKey",
            "PendingValue",
            vec![("pendingId", b32())],
            vec![("recipient", addr()), ("sender", b32()), ("expiresMs", u(64))],
        ),
        (
            f::PENDING_COUNT,
            "PendingCount",
            "PendingCountKey",
            "PendingCountValue",
            vec![("side", u(8)), ("party", b32())],
            vec![("open", u(32)), ("nextSeq", u(64))],
        ),
        (
            f::PAYOUT_ROUTE,
            "PayoutRoute",
            "PayoutRouteKey",
            "PayoutRouteValue",
            vec![("principalId", b32()), ("validatorKeyId", b32())],
            vec![
                ("current", Ty::List(Box::new(st("PayoutRecipient")), MAX_PAYOUT_LIST)),
                ("next", Ty::List(Box::new(st("PayoutRecipient")), MAX_PAYOUT_LIST)),
                ("nextFromDay", u(32)),
            ],
        ),
        // CHAIN-SPEC section 7: the settle's cursor, the days' weights, the
        // settle's lists, the buckets and incidents.
        (
            f::SETTLE_CURSOR,
            "SettleCursor",
            "SettleCursorKey",
            "SettleCursorValue",
            vec![],
            vec![
                ("finishedDay", u(32)),
                ("day", u(32)),
                ("accounts", u(32)),
                // Move 4 (7.5, draft E): the settle's list's ranges, each
                // a prefix of it: the walk under way's, and the accounts
                // listed by the end of the day before the latest block's
                // day before, and by the end of the day before.
                ("walkEnd", u(32)),
                ("prevDayEnd", u(32)),
                ("dayEnd", u(32)),
                ("next", u(32)),
                ("bucketsLeft", u(32)),
                ("creditsLeft", u(16)),
                ("dayCreditsLeft", u(32)),
                ("step", u(8)),
                ("proposerIssue", st("AwardSplit")),
                ("voterIssue", st("AwardSplit")),
                ("proposerReturn", st("AwardSplit")),
                ("voterReturn", st("AwardSplit")),
            ],
        ),
        (
            f::AWARD_DAY,
            "AwardDay",
            "AwardDayKey",
            "AwardDayValue",
            vec![("day", u(32))],
            vec![("voteTotal", u(128)), ("keys", u(32))],
        ),
        (
            f::KEY_DAY,
            "KeyDay",
            "KeyDayKey",
            "KeyDayValue",
            vec![("day", u(32)), ("keyId", b32())],
            vec![("account", b32()), ("blocks", u(32)), ("votes", u(128)), ("index", u(32))],
        ),
        (
            f::KEY_DAY_AT,
            "KeyDayAt",
            "KeyDayAtKey",
            "KeyDayAtValue",
            vec![("day", u(32)), ("i", u(32))],
            vec![("keyId", b32())],
        ),
        (
            f::SETTLE_ACCOUNT,
            "SettleAccount",
            "SettleAccountKey",
            "SettleAccountValue",
            vec![("account", b32())],
            vec![("index", u(32)), ("buckets", u(32))],
        ),
        (
            f::SETTLE_ACCOUNT_AT,
            "SettleAccountAt",
            "SettleAccountAtKey",
            "SettleAccountAtValue",
            vec![("i", u(32))],
            vec![("account", b32())],
        ),
        (
            f::BUCKET,
            "Bucket",
            "BucketKey",
            "BucketValue",
            vec![("account", b32()), ("keyId", b32())],
            vec![
                ("index", u(32)),
                ("lastDay", u(32)),
                ("cycle", u(32)),
                ("award", u(128)),
                ("released", u(128)),
                ("fees", u(128)),
                ("forfeited", u(128)),
                ("charged", u(128)),
            ],
        ),
        (
            f::BUCKET_AT,
            "BucketAt",
            "BucketAtKey",
            "BucketAtValue",
            vec![("account", b32()), ("i", u(32))],
            vec![("keyId", b32())],
        ),
        (
            f::INCIDENT,
            "Incident",
            "IncidentKey",
            "IncidentValue",
            vec![("account", b32())],
            vec![
                ("fromDay", u(32)),
                ("toDay", u(32)),
                ("step", u(8)),
                ("excludedUntilDay", u(32)),
                ("lastIncidentDay", u(32)),
                ("prevIncidentDay", u(32)),
            ],
        ),
        // CHAIN-SPEC 1.13: an account's award delivery, mode 1 AUTO or 2
        // CLAIM. Its claimable is a Balance of holder kind 27, CLAIMABLE,
        // in the currency in force (3.6).
        (
            f::AWARD_DELIVERY,
            "AwardDelivery",
            "AwardDeliveryKey",
            "AwardDeliveryValue",
            vec![("account", b32())],
            vec![("mode", u(8))],
        ),
        // CHAIN-SPEC 3.6: the switch's deletion, its bounds and its
        // position; one record, while the deletion runs. offAccounts, the
        // off-roster list's length at the switch, since draft E (move 4).
        (
            f::CURRENCY_SWITCH,
            "CurrencySwitch",
            "CurrencySwitchKey",
            "CurrencySwitchValue",
            vec![],
            vec![
                ("retired", b32()),
                ("day", u(32)),
                ("phase", u(8)),
                ("next", u(64)),
                ("sub", u(64)),
                ("subEnd", u(64)),
                ("subject", b32()),
                ("fromDay", u(32)),
                ("accounts", u(32)),
                ("principals", u(64)),
                ("addresses", u(64)),
                ("queueFrom", u(64)),
                ("queueTo", u(64)),
                ("offAccounts", u(32)),
            ],
        ),
        // Rule version 18 (P61 1.31; 3.6): phase 7's bound, OutboxState's
        // `count` at the switch; one record, 78 bytes, until phase 7 ends.
        (f::SWITCH_JOBS, "SwitchJobs", "SwitchJobsKey", "SwitchJobsValue", vec![], vec![("jobsTo", u(64))]),
        (
            f::QUEUE,
            "Queue",
            "QueueKey",
            "QueueValue",
            vec![("queueId", u(8))],
            vec![("headBucket", u(64)), ("headSeq", u(64)), ("pending", u(64))],
        ),
        (
            f::QUEUE_ITEM,
            "QueueItem",
            "QueueItemKey",
            "QueueItemValue",
            vec![("queueId", u(8)), ("bucket", u(64)), ("seq", u(64))],
            vec![("kind", u(16)), ("dueTime", u(64)), ("objectRef", b32()), ("data", Ty::Bytes(64))],
        ),
        (
            f::WORK_CURSOR,
            "WorkCursor",
            "WorkCursorKey",
            "WorkCursorValue",
            vec![("kind", u(16)), ("subject", b32())],
            vec![("stage", u(8)), ("cursor", Ty::Bytes(128)), ("workDone", u(64))],
        ),
        (
            f::QUEUE_BUCKET,
            "QueueBucket",
            "QueueBucketKey",
            "QueueBucketValue",
            vec![("queueId", u(8)), ("bucket", u(64))],
            vec![("count", u(64))],
        ),
        // P61 1.17 (the AI row), 4.3's layouts: a provider's
        // record, keyed by its address word; one serving key's life under
        // one index; and a key's 32 bytes to its provider and newest index.
        // `keys` is CE's set, strictly ascending.
        (
            f::PROVIDER,
            "Provider",
            "ProviderKey",
            "ProviderValue",
            vec![("provider", b32())],
            vec![
                ("version", u(32)),
                ("status", u(8)),
                ("offers", u(8)),
                ("classes", u(8)),
                ("docCid", Ty::Bytes(64)),
                ("docHash", b32()),
                ("contact", Ty::List(Box::new(Ty::Bytes(64)), 3)),
                ("grantVersion", u(64)),
                ("registeredAt", u(64)),
                ("nextKeyIndex", u(16)),
                ("keys", Ty::Set(Box::new(u(16)), MAX_PROVIDER_KEYS)),
            ],
        ),
        (
            f::SERVING_KEY,
            "ServingKey",
            "ServingKeyKey",
            "ServingKeyValue",
            vec![("provider", b32()), ("keyIndex", u(16))],
            vec![("publicKey", b32()), ("activeFrom", u(64)), ("retiredAt", u(64))],
        ),
        (
            f::ANCHOR,
            "Anchor",
            "AnchorKey",
            "AnchorValue",
            vec![("namespace", u(16)), ("window", u(32)), ("poster", b32()), ("keyIndex", u(16))],
            vec![
                ("mode", u(8)),
                ("root", b32()),
                ("leafCount", u(32)),
                ("itemCount", u(64)),
                ("value", u(128)),
                ("listCid", Ty::Bytes(64)),
                ("postedAt", u(64)),
            ],
        ),
        (
            f::SERVING_KEY_OWNER,
            "ServingKeyOwner",
            "ServingKeyOwnerKey",
            "ServingKeyOwnerValue",
            vec![("publicKey", b32())],
            vec![("provider", b32()), ("keyIndex", u(16))],
        ),
        // 6529 AI's part A, the model list: an entry, keyed by its ID, holds
        // the address word that listed it last, its status, MODEL_REGISTER's
        // sixteen body fields as the body carries them, and its two times.
        // Never deleted.
        (
            f::MODEL_ENTRY,
            "ModelEntry",
            "ModelEntryKey",
            "ModelEntryValue",
            vec![("modelId", b32())],
            [vec![("registrant", b32()), ("status", u(8))], tx_fields("ModelRegisterBody")]
                .concat()
                .into_iter()
                .chain([("registeredAt", u(64)), ("withdrawnAt", u(64))])
                .collect(),
        ),
        // 6529 AI's paid channels (rule version 15, proposed): a channel,
        // keyed by ObjectId(txId, 0, 0x1204) of its CHANNEL_OPEN, holds its
        // payer's and provider's address words, the asset it was funded in,
        // what it locked and what the provider has taken, its voucher key,
        // and its three times. Deleted, with its Balance, when it closes.
        (
            f::CHANNEL,
            "Channel",
            "ChannelKey",
            "ChannelValue",
            vec![("channelId", b32())],
            vec![
                ("payer", b32()),
                ("provider", b32()),
                ("assetId", b32()),
                ("deposited", u(128)),
                ("paid", u(128)),
                ("keyType", u(8)),
                ("key", b32()),
                ("openedAt", u(64)),
                ("expiresAt", u(64)),
                ("settleAt", u(64)),
            ],
        ),
        (
            f::CHANNEL_COMMITMENT,
            "ChannelCommitment",
            "ChannelCommitmentKey",
            "ChannelCommitmentValue",
            vec![("assetId", b32()), ("channelId", b32())],
            vec![("tracked", u(128))],
        ),
        (
            f::WALLET_COMMITMENT,
            "WalletCommitment",
            "WalletCommitmentKey",
            "WalletCommitmentValue",
            vec![("assetId", b32()), ("payer", b32())],
            vec![("held", u(128))],
        ),
        (
            f::PAYER_CONVERSION,
            "PayerConversion",
            "PayerConversionKey",
            "PayerConversionValue",
            vec![],
            vec![("mode", u(8)), ("cut", u(64)), ("bucket", u(64)), ("seq", u(64)), ("stop", u(64))],
        ),
        (
            f::PROVIDER_BOND,
            "ProviderBond",
            "ProviderBondKey",
            "ProviderBondValue",
            vec![("assetId", b32()), ("provider", b32())],
            vec![("payload", Ty::Bytes(2150))],
        ),
        (
            f::CHANNEL_PAY_KEYS,
            "ChannelPayKeys",
            "ChannelPayKeysKey",
            "ChannelPayKeysValue",
            vec![("assetId", b32()), ("channelId", b32())],
            vec![("payload", Ty::Bytes(539))],
        ),
        (
            f::PAYMENT_RETIRE_HEAD,
            "PaymentRetireHead",
            "PaymentRetireHeadKey",
            "PaymentRetireHeadValue",
            vec![],
            vec![("kind", u(16)), ("id", b32())],
        ),
        (
            f::PAYMENT_RETIRE_LINK,
            "PaymentRetireLink",
            "PaymentRetireLinkKey",
            "PaymentRetireLinkValue",
            vec![("kind", u(16)), ("id", b32())],
            vec![("kind", u(16)), ("id", b32())],
        ),
        (
            f::DEPOSIT_ESCROW,
            "DepositEscrow",
            "DepositEscrowKey",
            "DepositEscrowValue",
            vec![("assetId", b32()), ("depositId", b32())],
            vec![("payload", Ty::Bytes(2019))],
        ),
        (
            f::REDEEMED_TICKET,
            "RedeemedTicket",
            "RedeemedTicketKey",
            "RedeemedTicketValue",
            vec![("assetId", b32()), ("ticketDigest", b32())],
            vec![("expiresAt", u(64)), ("paid", u(128))],
        ),
        (
            f::HALT_CLOCK,
            "HaltClock",
            "HaltClockKey",
            "HaltClockValue",
            vec![],
            vec![("haltedMs", u(64)), ("gaps", Ty::List(Box::new(st("Gap")), 32))],
        ),
        // Founder-run champions (rule version 17): a champion,
        // keyed by its principal id, holds its founder, its charter's hash,
        // its daily cap and what it has sent on `outDay`, fees included,
        // whether its founder has paused it, and its freeze's two times.
        // Never deleted.
        (
            f::CHAMPION,
            "Champion",
            "ChampionKey",
            "ChampionValue",
            vec![("champion", b32())],
            vec![
                ("founder", b32()),
                ("charterHash", b32()),
                ("dailyOutCap", u(128)),
                ("outDay", u(32)),
                ("outToday", u(128)),
                ("paused", u(8)),
                ("frozenSinceMs", u(64)),
                ("clearAtMs", u(64)),
            ],
        ),
        (
            f::MANDATE,
            "Mandate",
            "MandateKey",
            "MandateValue",
            vec![("champion", b32())],
            vec![
                ("network", b32()),
                ("organization", b32()),
                ("decision", b32()),
                ("sequence", u(32)),
                ("settledMs", u(64)),
                ("version", u(32)),
                ("protectedVersion", u(32)),
                ("charterHash", b32()),
                ("asset", b32()),
                ("targets", Ty::List(Box::new(b32()), 16)),
                ("verbs", Ty::List(Box::new(u(16)), 16)),
                ("perAct", u(128)),
                ("perPeriod", u(128)),
                ("periodMs", u(64)),
                ("counterparties", Ty::List(Box::new(b32()), 16)),
                ("kinds", Ty::List(Box::new(u(16)), 16)),
                ("kindLimits", Ty::List(Box::new(u(128)), 16)),
                ("memberCeiling", u(128)),
                ("model", b32()),
                ("coExecutive", b32()),
                ("coModel", b32()),
                ("reportMs", u(64)),
                ("fee", u(128)),
                ("expiresMs", u(64)),
                ("revokers", Ty::List(Box::new(b32()), 16)),
            ],
        ),
        (
            f::RUNNER_OPT_IN,
            "RunnerOptIn",
            "RunnerOptInKey",
            "RunnerOptInValue",
            vec![("champion", b32()), ("principal", b32())],
            vec![("version", u(32)), ("epoch", u(64)), ("before", u(8)), ("after", u(8))],
        ),
        (
            f::WATCHER,
            "Watcher",
            "WatcherKey",
            "WatcherValue",
            vec![("champion", b32()), ("principal", b32())],
            vec![("version", u(32)), ("epoch", u(64)), ("before", u(8)), ("after", u(8))],
        ),
        (
            f::EXECUTOR,
            "Executor",
            "ExecutorKey",
            "ExecutorValue",
            vec![("champion", b32()), ("principal", b32())],
            vec![("version", u(32)), ("epoch", u(64)), ("before", u(8)), ("after", u(8))],
        ),
        (
            f::FOUNDER_RESIGNATION,
            "FounderResignation",
            "FounderResignationKey",
            "FounderResignationValue",
            vec![("champion", b32())],
            vec![("founder", b32())],
        ),
        // Every champion, in order of creation: CHAMPION_CREATE appends one
        // at `ChampionScan.count`. Never deleted.
        (
            f::CHAMPION_AT,
            "ChampionAt",
            "ChampionAtKey",
            "ChampionAtValue",
            vec![("i", u(32))],
            vec![("champion", b32())],
        ),
        // The champions' count, and the daily champion pass's: the TDH day
        // a pass under way checks (0 when none is), its cursor, which walks
        // ChampionAt down, and the last day a pass finished.
        (
            f::CHAMPION_SCAN,
            "ChampionScan",
            "ChampionScanKey",
            "ChampionScanValue",
            vec![],
            vec![("count", u(32)), ("scanDay", u(32)), ("next", u(32)), ("finishedDay", u(32))],
        ),
        // One of a champion's knowledge stores: its flags, fixed by its first
        // root, and its last root's version, CID, size and block time.
        (
            f::CHAMPION_STORE,
            "ChampionStore",
            "ChampionStoreKey",
            "ChampionStoreValue",
            vec![("champion", b32()), ("store", u(8))],
            vec![
                ("flags", u(8)),
                ("version", u(32)),
                ("cid", Ty::Bytes(MAX_STORE_CID)),
                ("sizeBytes", u(64)),
                ("updatedMs", u(64)),
            ],
        ),
        // Champion key creation on the chain (rule version 18, proposed):
        // the slot and time of the block whose CHAMPION_RELEASE released
        // the champion, which its terms count from. Never deleted.
        (
            f::CHAMPION_RELEASE,
            "ChampionRelease",
            "ChampionReleaseKey",
            "ChampionReleaseValue",
            vec![("champion", b32())],
            vec![("slot", u(64)), ("timeMs", u(64))],
        ),
        // A term's key (rule version 18, proposed): the key its grant
        // stored, that grant and the block's time. Never deleted, so a
        // revoked key keeps its term.
        (
            f::CHAMPION_TERM_KEY,
            "ChampionTermKey",
            "ChampionTermKeyKey",
            "ChampionTermKeyValue",
            vec![("champion", b32()), ("term", u(32))],
            vec![("keyId", b32()), ("grantId", b32()), ("timeMs", u(64))],
        ),
        // The last list a champion's roster sent (rule version 18,
        // proposed): its window, its day and a bit for each roster index
        // that sent. One value a champion; the term key's grant deletes it.
        (
            f::CHAMPION_LIST_LAST,
            "ChampionListLast",
            "ChampionListLastKey",
            "ChampionListLastValue",
            vec![("champion", b32())],
            vec![("window", u(64)), ("day", u(32)), ("sent", Ty::Bytes(MAX_LIST_SENT))],
        ),
        (
            f::RANDAO_STATE,
            "RandaoState",
            "RandaoStateKey",
            "RandaoStateValue",
            vec![],
            vec![("mix", b32()), ("lastEpoch", u(64)), ("oldestEpoch", u(64)), ("genesisMix", b32())],
        ),
        (f::RANDAO_MIX, "RandaoMix", "RandaoMixKey", "RandaoMixValue", vec![("epoch", u(64))], vec![("mix", b32())]),
        // CHAIN-SPEC section 8: the authorizations and their
        // keys, the roster's candidates and scan, each day's roster,
        // checkpoints, participation, finality, and class S's fault days
        // and raise, all under registrationRoot (8.1, 8.3, 8.4, 8.5). An
        // account's incident state is its Incident record (7.2).
        (
            f::VALIDATOR_AUTH,
            "ValidatorAuth",
            "ValidatorAuthKey",
            "ValidatorAuthValue",
            vec![("account", b32())],
            vec![
                ("authVersion", u(64)),
                ("authDay", u(32)),
                ("wallet", Ty::Address),
                ("machineGroup", b32()),
                ("keys", u(8)),
                ("listed", u(8)),
                ("candidateAt", u(32)),
                ("weight", u(64)),
                ("weightDay", u(32)),
                ("authorizedMs", u(64)),
                ("lastVoteMs", u(64)),
            ],
        ),
        (
            f::KEY_AUTH,
            "KeyAuth",
            "KeyAuthKey",
            "KeyAuthValue",
            vec![("keyId", b32())],
            vec![
                ("account", b32()),
                ("pubkey", Ty::BytesN(48)),
                ("share", u(16)),
                ("status", u(8)),
                ("changedDay", u(32)),
                ("index", u(8)),
            ],
        ),
        (
            f::KEY_AUTH_AT,
            "KeyAuthAt",
            "KeyAuthAtKey",
            "KeyAuthAtValue",
            vec![("account", b32()), ("i", u(8))],
            vec![("keyId", b32())],
        ),
        (
            f::CANDIDATE_AT,
            "CandidateAt",
            "CandidateAtKey",
            "CandidateAtValue",
            vec![("i", u(32))],
            // draft G: a candidate and what the roster fix reads of it,
            // kept by the writes of its inputs (8.1's hook table); flags
            // ADDRESS 1, BOUND 2.
            vec![
                ("account", b32()),
                ("weight", u(64)),
                ("keys", u(8)),
                ("flags", u(8)),
                ("authorizedMs", u(64)),
                ("lastVoteMs", u(64)),
                ("excludedUntilDay", u(32)),
            ],
        ),
        (
            f::ROSTER_SCAN,
            "RosterScan",
            "RosterScanKey",
            "RosterScanValue",
            vec![],
            vec![
                ("scanDay", u(32)),
                ("next", u(32)),
                ("finishedDay", u(32)),
                ("candidates", u(32)),
                ("oldestRoster", u(32)),
            ],
        ),
        (
            f::ROSTER,
            "Roster",
            "RosterKey",
            "RosterValue",
            vec![("day", u(32))],
            vec![
                ("rosterRoot", b32()),
                ("top", b32()),
                ("keys", u(32)),
                ("accounts", u(32)),
                ("W", u(64)),
                ("X", u(64)),
                ("F", u(64)),
                ("flags", u(8)),
            ],
        ),
        (
            f::ROSTER_HANDOVER,
            "RosterHandover",
            "RosterHandoverKey",
            "RosterHandoverValue",
            vec![("day", u(32))],
            vec![
                ("priorRoot", b32()),
                ("activationSlot", u(64)),
                ("day", u(32)),
                ("rosterRoot", b32()),
                ("fixSchedule", b32()),
                ("ruleVersion", u(32)),
                ("suite", u(16)),
                ("count", u(32)),
                ("W", u(64)),
                ("X", u(64)),
                ("F", u(64)),
                ("flags", u(8)),
                ("membersHash", b32()),
                ("weightsHash", b32()),
            ],
        ),
        (
            f::CHECKPOINT,
            "Checkpoint",
            "CheckpointKey",
            "CheckpointValue",
            vec![("epoch", u(64))],
            vec![("root", b32())],
        ),
        (
            f::PARTICIPATION,
            "Participation",
            "ParticipationKey",
            "ParticipationValue",
            vec![("epoch", u(64))],
            vec![("bits", Ty::Bytes(4_000))],
        ),
        (
            f::FINALITY,
            "Finality",
            "FinalityKey",
            "FinalityValue",
            vec![],
            vec![
                ("bits", u(8)),
                ("prevJustified", st("ChainCheckpoint")),
                ("currJustified", st("ChainCheckpoint")),
                ("finalized", st("ChainCheckpoint")),
                ("prevTargetWeight", u(64)),
                ("currTargetWeight", u(64)),
                ("oldestEpoch", u(64)),
            ],
        ),
        (
            f::FAULT_DAY,
            "FaultDay",
            "FaultDayKey",
            "FaultDayValue",
            vec![("day", u(32))],
            vec![("weight", u(64)), ("safety", u(8)), ("bits", Ty::Bytes(4_000))],
        ),
        (
            f::FAULT_RAISE,
            "FaultRaise",
            "FaultRaiseKey",
            "FaultRaiseValue",
            vec![],
            vec![("day", u(32)), ("next", u(32))],
        ),
        // 8.5's staged evidence (move 2): foreign keys
        // by keyId, description parts by their hash, the expiry queue with
        // each write's slot, and its scan.
        //
        // Note: these are only the records' shapes. A ForeignKey or
        // EvidencePart lives 1,024 slots from its `slot` and past that reads
        // as absent (8.5), but `read` here returns what is stored whatever
        // its slot, so chain-exec applies the life on every read, and the
        // deletion at the end of FAULTS, at most 48 StagedAt entries a
        // block, oldest first. CE has no enumerations, so StagedAt's
        // `what` takes any uint8 here; chain-exec writes only 1 and 2.
        (
            f::FOREIGN_KEY,
            "ForeignKey",
            "ForeignKeyKey",
            "ForeignKeyValue",
            vec![("keyId", b32())],
            vec![("pubkey", Ty::BytesN(48)), ("slot", u(64))],
        ),
        (
            f::EVIDENCE_PART,
            "EvidencePart",
            "EvidencePartKey",
            "EvidencePartValue",
            vec![("partHash", b32())],
            // 4,080 bytes of data, so the value is at most 4,096 (4.1).
            vec![("slot", u(64)), ("data", Ty::Bytes(MAX_EVIDENCE_PART))],
        ),
        (
            f::STAGED_AT,
            "StagedAt",
            "StagedAtKey",
            "StagedAtValue",
            vec![("seq", u(32))],
            // `what`: 1 a ForeignKey by keyId, 2 an EvidencePart by
            // partHash.
            vec![("what", u(8)), ("id", b32()), ("slot", u(64))],
        ),
        (
            f::STAGED_SCAN,
            "StagedScan",
            "StagedScanKey",
            "StagedScanValue",
            vec![],
            vec![("next", u(32)), ("oldest", u(32))],
        ),
        (
            f::ACCOUNT_KEYS,
            "AccountKeys",
            "AccountKeysKey",
            "AccountKeysValue",
            vec![("account", b32())],
            vec![("keys", Ty::List(Box::new(st("NamedKey")), 64)), ("wallets", Ty::List(Box::new(Ty::Address), 16))],
        ),
        (
            f::LAPSE_SWEEP,
            "LapseSweep",
            "LapseSweepKey",
            "LapseSweepValue",
            vec![],
            // draft B: `leaseAtMs`, its encoding as draft G's `leaseMs`.
            vec![("leaseAtMs", u(64)), ("next", u(32))],
        ),
        (
            f::LAPSE_BITS,
            "LapseBits",
            "LapseBitsKey",
            "LapseBitsValue",
            vec![("chunk", u(32))],
            // 8.1: 32,000 list indices a chunk, bit b of byte b / 8 low
            // first, trailing zero bytes left out.
            vec![("bits", Ty::Bytes(4_000))],
        ),
        // P65 section 3 (the pTDH row).
        (
            f::PTDH_SCOPE,
            "PtdhScope",
            "PtdhScopeKey",
            "PtdhScopeValue",
            vec![("scopeId", b32())],
            vec![("refs", u(32)), ("scope", st("GrantScope"))],
        ),
        (
            f::PTDH_GRANT,
            "PtdhGrant",
            "PtdhGrantKey",
            "PtdhGrantValue",
            vec![("grantId", b32())],
            vec![
                ("grantor", b32()),
                ("granteeKind", u(8)),
                ("grantee", b32()),
                ("scopeId", b32()),
                ("amount", u(64)),
                ("held", u(64)),
                ("usedRep", u(64)),
                ("usedNic", u(64)),
                ("usedWaveRep", u(64)),
                ("endDay", u(32)),
                ("status", u(8)),
                ("votesEnded", u(8)),
                ("settleDay", u(32)),
                ("cutDay", u(32)),
                ("listIndex", u(32)),
            ],
        ),
        (
            f::PTDH_GRANT_AT,
            "PtdhGrantAt",
            "PtdhGrantAtKey",
            "PtdhGrantAtValue",
            vec![("grantor", b32()), ("i", u(32))],
            vec![("grantId", b32())],
        ),
        (
            f::PTDH_BY_GRANTEE,
            "PtdhByGrantee",
            "PtdhByGranteeKey",
            "PtdhByGranteeValue",
            vec![("kind", u(8)), ("grantee", b32()), ("grantId", b32())],
            vec![],
        ),
        (
            f::PTDH_OUT,
            "PtdhOut",
            "PtdhOutKey",
            "PtdhOutValue",
            vec![("grantor", b32()), ("kind", u(8)), ("id", b32())],
            vec![
                ("amount", u(64)),
                ("held", u(64)),
                ("grants", u(32)),
                ("narrowIndex", u(32)),
                ("waveId", b32()),
                ("reduceDay", u(32)),
                ("reduceDen", u(64)),
            ],
        ),
        (
            f::PTDH_IN,
            "PtdhIn",
            "PtdhInKey",
            "PtdhInValue",
            vec![("holderKind", u(8)), ("holder", b32()), ("kind", u(8)), ("id", b32())],
            vec![("amount", u(64)), ("grants", u(32))],
        ),
        (
            f::PTDH_HOLDER,
            "PtdhHolder",
            "PtdhHolderKey",
            "PtdhHolderValue",
            vec![("holderKind", u(8)), ("holder", b32())],
            vec![
                ("outU", u(64)),
                ("outA", u(64)),
                ("heldU", u(64)),
                ("heldA", u(64)),
                ("outRep", u(64)),
                ("outNic", u(64)),
                ("outWaveRep", u(64)),
                ("usedRep", u(64)),
                ("usedNic", u(64)),
                ("usedWaveRep", u(64)),
                ("decPeak", u(64)),
                ("inU", u(64)),
                ("inA", u(64)),
                ("grantsOut", u(32)),
                ("narrowKeys", u(32)),
                ("inKeys", u(32)),
                ("receivingMask", u(16)),
                ("grantorAt", u(32)),
                ("checkedDay", u(32)),
            ],
        ),
        (
            f::PTDH_NARROW_AT,
            "PtdhNarrowAt",
            "PtdhNarrowAtKey",
            "PtdhNarrowAtValue",
            vec![("grantor", b32()), ("i", u(32))],
            vec![("kind", u(8)), ("id", b32())],
        ),
        (
            f::PTDH_LIST,
            "PtdhList",
            "PtdhListKey",
            "PtdhListValue",
            vec![("list", u(8)), ("day", u(32)), ("i", u(32))],
            vec![("grantId", b32())],
        ),
        (
            f::PTDH_LIST_COUNT,
            "PtdhListCount",
            "PtdhListCountKey",
            "PtdhListCountValue",
            vec![("list", u(8)), ("day", u(32))],
            vec![("count", u(32))],
        ),
        (
            f::PTDH_GRANTOR_AT,
            "PtdhGrantorAt",
            "PtdhGrantorAtKey",
            "PtdhGrantorAtValue",
            vec![("i", u(32))],
            vec![("grantor", b32())],
        ),
        (
            f::PTDH_SCAN,
            "PtdhScan",
            "PtdhScanKey",
            "PtdhScanValue",
            vec![],
            vec![
                ("grantors", u(32)),
                ("scanDay", u(32)),
                ("phase", u(8)),
                ("next", u(32)),
                ("finishedDay", u(32)),
                ("lapseDay", u(32)),
                ("lapseNext", u(32)),
                ("settleCursor", u(32)),
                ("settleNext", u(32)),
                ("startMs", u(64)),
                ("lentNext", u(32)),
                ("groupTail", u(32)),
            ],
        ),
        (
            f::PTDH_REDUCE,
            "PtdhReduce",
            "PtdhReduceKey",
            "PtdhReduceValue",
            vec![],
            vec![
                ("grantor", b32()),
                ("day", u(32)),
                ("next", u(32)),
                ("numDec", u(64)),
                ("numBudget", u(64)),
                ("denRep", u(64)),
                ("denNic", u(64)),
                ("denWaveRep", u(64)),
                ("denDec", u(64)),
            ],
        ),
        (f::LENT_CUT, "LentCut", "LentCutKey", "LentCutValue", vec![], vec![("head", u(32)), ("tail", u(32))]),
        (
            f::LENT_CUT_AT,
            "LentCutAt",
            "LentCutAtKey",
            "LentCutAtValue",
            vec![("i", u(32))],
            vec![("p", b32()), ("day", u(32))],
        ),
        // P61 "Escrow: rule version 11": an escrow, its payouts stored whole.
        (
            f::ESCROW,
            "Escrow",
            "EscrowKey",
            "EscrowValue",
            vec![("escrowId", b32())],
            vec![
                ("template", u(16)),
                ("funder", addr()),
                ("controllerKind", u(8)),
                ("controller", b32()),
                ("assetId", b32()),
                ("target", u(128)),
                ("funded", u(128)),
                ("status", u(8)),
                ("decisionId", b32()),
                ("resultTime", u(64)),
                ("deadline", u(64)),
                ("refundTo", addr()),
                ("endRuns", u(8)),
                ("payouts", Ty::List(Box::new(st("EscrowPayout")), chain_tx::escrow::MAX_PAYOUTS)),
            ],
        ),
        // Rule version 12 (catalogue F.1): a created asset's AssetMeta,
        // written with its Asset by ASSET_CREATE. pendingController stays
        // zero until a rule version opens ASSET_CONFIGURE.
        (
            f::ASSET_META,
            "AssetMeta",
            "AssetMetaKey",
            "AssetMetaValue",
            vec![("assetId", b32())],
            vec![
                ("creator", b32()),
                ("pendingController", b32()),
                ("createdMs", u(64)),
                ("metadataCid", Ty::Bytes(64)),
            ],
        ),
        // Rule version 12 (catalogue NF1.2): the 6529 NFT, every layout whole
        // with its reserved fields written zero. Units sit at addresses: a
        // Holding's and an Owned counter's holder, and a Unit's, is an
        // address word.
        (
            f::COLLECTION,
            "Collection",
            "CollectionKey",
            "CollectionValue",
            vec![("collectionId", b32())],
            vec![
                ("controller", b32()),
                ("pendingController", b32()),
                ("offerMs", u(64)),
                ("offerWallet", b32()),
                ("creator", b32()),
                ("birthCurrency", b32()),
                ("bornMs", u(64)),
                ("workCount", u(64)),
                ("conservationTier", u(8)),
                ("delayDays", u(8)),
                ("workDelayMax", u(8)),
                ("bans", Ty::List(Box::new(st("Ban")), 32)),
                ("provenanceRoot", b32()),
                ("metadataCid", Ty::Bytes(64)),
                ("scriptRef", b32()),
                ("defaultsHash", b32()),
            ],
        ),
        (
            f::WORK,
            "Work",
            "WorkKey",
            "WorkValue",
            vec![("workId", b32())],
            vec![
                ("collectionId", b32()),
                ("maker", b32()),
                ("controller", b32()),
                ("pendingController", b32()),
                ("offerMs", u(64)),
                ("offerWallet", b32()),
                ("birthCurrency", b32()),
                ("bornMs", u(64)),
                ("status", u(8)),
                ("expiresMs", u(64)),
                ("lifeState", u(8)),
                ("creators", Ty::List(Box::new(b32()), 64)),
                ("accepted", u(64)),
                ("classCount", u(8)),
                ("hasOriginal", u(8)),
                ("unboundedClasses", u(8)),
                ("contentRoot", b32()),
                ("reEditionOf", b32()),
                ("manifestHash", b32()),
                ("contentCid", Ty::Bytes(64)),
                ("contentVersion", u(32)),
                ("storageGrade", u(8)),
                ("mutability", u(8)),
                ("nextMutability", u(8)),
                ("nextMutabilityMs", u(64)),
                ("modeActBy", b32()),
                ("modeActWallet", b32()),
                ("conservationTier", u(8)),
                ("floor", u(16)),
                ("rights", st("Rights")),
                ("nextGrants", u(32)),
                ("nextGrantsMs", u(64)),
                ("rightsActBy", b32()),
                ("rightsActWallet", b32()),
                ("noExport", u(8)),
                ("provenanceRoot", b32()),
                ("court", b32()),
                ("attestorSet", b32()),
                ("scriptRef", b32()),
                ("stateRoot", b32()),
            ],
        ),
        (
            f::HOLDING,
            "Holding",
            "HoldingKey",
            "HoldingValue",
            vec![("workId", b32()), ("classIndex", u(8)), ("holder", b32())],
            vec![
                ("quantity", u(64)),
                ("locked", u(64)),
                ("granted", u(64)),
                ("primaryQty", u(64)),
                ("unplacedQty", u(64)),
                ("openReceipts", u(32)),
                ("avgAcquiredMs", u(64)),
                ("lastUpdateMs", u(64)),
                ("qtyMs", u(128)),
                ("avgBasis", u(128)),
                ("patronCheckpoint", u(128)),
                ("lotsOut", u(64)),
                ("lots", Ty::List(Box::new(st("Lot")), 16)),
            ],
        ),
        (
            f::NFT_CLASS,
            "Class",
            "ClassKey",
            "ClassValue",
            vec![("workId", b32()), ("classIndex", u(8))],
            vec![
                ("role", u(8)),
                ("variation", u(8)),
                ("supplyRule", u(8)),
                ("cap", u(64)),
                ("minted", u(64)),
                ("burned", u(64)),
                ("pendingQty", u(64)),
                ("excludedQty", u(64)),
                ("startMs", u(64)),
                ("endMs", u(64)),
                ("perMintMax", u(32)),
                ("closesMs", u(64)),
                ("closeBy", b32()),
                ("closeWallet", b32()),
                ("decisionId", b32()),
                ("unitsPerAward", u(64)),
                ("numbering", u(8)),
                ("binding", u(8)),
                ("bindingArg", u(64)),
                ("bindingRef", b32()),
                ("scheduleSteps", u(8)),
                ("saleHandler", u(8)),
                ("price", u(128)),
                ("payAsset", b32()),
                ("perIdentityCap", u(64)),
                ("giftRule", u(8)),
                ("giftFee", u(128)),
                ("saleFloor", u(128)),
                ("resale", st("Resale")),
                ("nextResale", st("Resale")),
                ("nextResaleMs", u(64)),
                ("resaleActBy", b32()),
                ("resaleActWallet", b32()),
                ("lastPrice", u(128)),
                ("highPrice", u(128)),
                ("lowPrice", u(128)),
                ("volume", u(128)),
                ("saleCount", u(64)),
                ("patronBps", u(16)),
                ("patronIndex", u(128)),
                ("mintPass", b32()),
                ("endowFee", u(128)),
                ("storage", u(8)),
                ("compressedRoot", b32()),
            ],
        ),
        (
            f::BLOB,
            "Blob",
            "BlobKey",
            "BlobValue",
            vec![("blobRoot", b32())],
            vec![
                ("kind", u(8)),
                ("size", u(32)),
                ("merkleRoot", b32()),
                ("currency", b32()),
                ("stored", u(16)),
                ("opener", b32()),
                ("openedMs", u(64)),
                ("completeMs", u(64)),
            ],
        ),
        (
            f::BLOB_CHUNK,
            "BlobChunk",
            "BlobChunkKey",
            "BlobChunkValue",
            vec![("blobRoot", b32()), ("index", u(16))],
            vec![("chunk", Ty::Bytes(3072))],
        ),
        (
            f::COUNT,
            "Count",
            "CountKey",
            "CountValue",
            vec![("kind", u(8)), ("scopeId", b32()), ("index", u(8))],
            vec![("n", u(64))],
        ),
        (
            f::BLOB_AT,
            "BlobAt",
            "BlobAtKey",
            "BlobAtValue",
            vec![("currency", b32()), ("n", u(64))],
            vec![("blobRoot", b32())],
        ),
        (
            f::SCRIPT_SET,
            "ScriptSet",
            "ScriptSetKey",
            "ScriptSetValue",
            vec![("workId", b32())],
            vec![
                ("scriptGrade", u(8)),
                ("script", b32()),
                ("runtime", b32()),
                ("profileHash", b32()),
                ("deps", Ty::List(Box::new(st("Dep")), 16)),
                ("setBy", b32()),
                ("setMs", u(64)),
            ],
        ),
        (
            f::MACHINE,
            "Machine",
            "MachineKey",
            "MachineValue",
            vec![("workId", b32())],
            vec![
                ("scope", u(8)),
                ("workState", u(8)),
                ("machineHash", b32()),
                ("states", Ty::List(Box::new(st("State")), 20)),
                ("transitions", Ty::List(Box::new(st("Transition")), 40)),
                ("setBy", b32()),
            ],
        ),
        (
            f::CONS_EVENT,
            "ConsEvent",
            "ConsEventKey",
            "ConsEventValue",
            vec![("workId", b32()), ("seq", u(32))],
            vec![
                ("kind", u(8)),
                ("item", u(8)),
                ("family", u(8)),
                ("as", u(8)),
                ("capacity", u(8)),
                ("by", b32()),
                ("timeMs", u(64)),
                ("renditionHash", b32()),
                ("recordHash", b32()),
                ("cid", Ty::Bytes(64)),
                ("funding", u(8)),
                ("fromMs", u(64)),
                ("toMs", u(64)),
                ("cost", u(128)),
                ("drawn", u(128)),
            ],
        ),
        (
            f::ATTESTATION,
            "Attestation",
            "AttestationKey",
            "AttestationValue",
            vec![("attId", b32())],
            vec![
                ("issuer", b32()),
                ("subjectKind", u(8)),
                ("workId", b32()),
                ("classIndex", u(8)),
                ("serial", u(64)),
                ("schema", u(16)),
                ("lane", u(8)),
                ("bind", b32()),
                ("contentVersion", u(32)),
                ("issuedMs", u(64)),
                ("expiresMs", u(64)),
                ("revokedMs", u(64)),
                ("revocable", u(8)),
                ("listed", u(8)),
                ("docHash", b32()),
                ("ref", b32()),
                ("data", Ty::Bytes(2048)),
            ],
        ),
        (
            f::ATTEST_LIST,
            "AttestList",
            "AttestListKey",
            "AttestListValue",
            vec![("subjectKind", u(8)), ("subjectId", b32()), ("lane", u(8))],
            vec![("slots", Ty::List(Box::new(st("Slot")), 32))],
        ),
        (
            f::ATTEST_BY,
            "AttestBy",
            "AttestByKey",
            "AttestByValue",
            vec![("issuer", b32()), ("subjectId", b32()), ("schema", u(16))],
            vec![("ref", b32()), ("count", u(32))],
        ),
        (
            f::CATALOGUE,
            "Catalogue",
            "CatalogueKey",
            "CatalogueValue",
            vec![("principalId", b32()), ("workId", b32())],
            vec![("status", u(8)), ("timeMs", u(64)), ("noteHash", b32()), ("index", u(32))],
        ),
        (
            f::CATALOGUE_AT,
            "CatalogueAt",
            "CatalogueAtKey",
            "CatalogueAtValue",
            vec![("principalId", b32()), ("i", u(32))],
            vec![("workId", b32())],
        ),
        (
            f::UNIT_HOLD,
            "UnitHold",
            "UnitHoldKey",
            "UnitHoldValue",
            vec![("holdId", b32())],
            vec![
                ("kind", u(8)),
                ("holder", b32()),
                ("workId", b32()),
                ("classIndex", u(8)),
                ("serial", u(64)),
                ("quantity", u(64)),
                ("party", b32()),
                ("votes", u(8)),
                ("ref", b32()),
                ("untilMs", u(64)),
                ("madeMs", u(64)),
            ],
        ),
        (
            f::LOAN_CLOCK,
            "LoanClock",
            "LoanClockKey",
            "LoanClockValue",
            vec![("holdId", b32())],
            vec![("heldMs", u(64)), ("unsoldMs", u(64)), ("carriedWallet", b32()), ("priorPrincipal", b32())],
        ),
        (
            f::PENDING_TRANSFER_QUANTITY,
            "PendingTransferQuantity",
            "PendingTransferQuantityKey",
            "PendingTransferQuantityValue",
            vec![("workId", b32()), ("classIndex", u(8)), ("principal", b32())],
            vec![("quantity", u(64))],
        ),
        (
            f::LOAN_PRIOR_OWNER,
            "LoanPriorOwner",
            "LoanPriorOwnerKey",
            "LoanPriorOwnerValue",
            vec![("holdId", b32()), ("round", u(32))],
            vec![("priorPrincipal", b32())],
        ),
        (
            f::CLASS_TERMS,
            "ClassTerms",
            "ClassTermsKey",
            "ClassTermsValue",
            vec![("workId", b32()), ("classIndex", u(8))],
            vec![
                ("compose", u(16)),
                ("noGrant", u(8)),
                ("steps", Ty::List(Box::new(st("Step")), 8)),
                ("hasBirth", u(8)),
                ("birthBinding", u(8)),
                ("birthArg", u(64)),
                ("birthRef", b32()),
                ("relStep", u(8)),
                ("relMove", u(8)),
                ("relValue", u(128)),
                ("relMs", u(64)),
                ("relBy", b32()),
                ("relWallet", b32()),
                ("equipParents", Ty::List(Box::new(b32()), 4)),
                ("capFee", u(8)),
                ("allowedFee", u(128)),
            ],
        ),
        (
            f::COMPOSE,
            "Compose",
            "ComposeKey",
            "ComposeValue",
            vec![("workId", b32())],
            vec![("deriveBps", u(16)), ("recipeCount", u(8)), ("slots", Ty::List(Box::new(st("NftSlot")), 16))],
        ),
        (
            f::RECIPE,
            "Recipe",
            "RecipeKey",
            "RecipeValue",
            vec![("workId", b32()), ("recipeIndex", u(8))],
            vec![
                ("inputs", Ty::List(Box::new(st("NftRecipeIn")), 16)),
                ("outputs", Ty::List(Box::new(st("NftRecipeOut")), 8)),
                ("startMs", u(64)),
                ("endMs", u(64)),
                ("maxRuns", u(64)),
                ("runs", u(64)),
                ("basisBps", Ty::List(Box::new(u(16)), 8)),
            ],
        ),
        (
            f::CITATIONS,
            "Citations",
            "CitationsKey",
            "CitationsValue",
            vec![("workId", b32())],
            vec![("cites", Ty::List(Box::new(st("NftCite")), 16))],
        ),
        (
            f::WALLET_POOL_COLLECTION,
            "WalletPoolCollection",
            "WalletPoolCollectionKey",
            "WalletPoolCollectionValue",
            vec![("collectionId", b32())],
            vec![("walletPool", u(8))],
        ),
        (
            f::WALLET_HOLDING_BOOK,
            "WalletHoldingBook",
            "WalletHoldingBookKey",
            "WalletHoldingBookValue",
            vec![("workId", b32()), ("classIndex", u(8)), ("holder", b32())],
            vec![("held", u(64)), ("holds", u(16)), ("grants", Ty::List(Box::new(st("NftGrant")), 16))],
        ),
        (
            f::CLASS_WORLD,
            "ClassWorld",
            "ClassWorldKey",
            "ClassWorldValue",
            vec![("workId", b32()), ("classIndex", u(8))],
            vec![
                ("twin", u(8)),
                ("custodianSet", b32()),
                ("custodyTermMs", u(64)),
                ("sealKind", u(8)),
                ("sealNetwork", b32()),
                ("sealAt", u(64)),
                ("sealedHash", b32()),
                ("plainHash", b32()),
                ("openedMs", u(64)),
                ("opening", b32()),
            ],
        ),
        (
            f::CUSTODY,
            "Custody",
            "CustodyKey",
            "CustodyValue",
            vec![("workId", b32()), ("classIndex", u(8)), ("serial", u(64))],
            vec![
                ("auditMs", u(64)),
                ("validUntilMs", u(64)),
                ("reportHash", b32()),
                ("count", u(64)),
                ("statedBy", b32()),
            ],
        ),
        (
            f::ATTESTOR_SET,
            "AttestorSet",
            "AttestorSetKey",
            "AttestorSetValue",
            vec![("setId", b32())],
            vec![
                ("kind", u(8)),
                ("threshold", u(8)),
                ("maker", b32()),
                ("madeMs", u(64)),
                ("members", Ty::List(Box::new(b32()), 32)),
                ("metadataCid", Ty::Bytes(64)),
            ],
        ),
        (
            f::UNIT_RIGHTS,
            "UnitRights",
            "UnitRightsKey",
            "UnitRightsValue",
            vec![("workId", b32()), ("classIndex", u(8)), ("serial", u(64))],
            vec![("held", u(8)), ("grants", Ty::List(Box::new(st("NftGrant")), 16))],
        ),
        (
            f::UNIT,
            "Unit",
            "UnitKey",
            "UnitValue",
            vec![("workId", b32()), ("classIndex", u(8)), ("serial", u(64))],
            vec![
                ("holder", b32()),
                ("status", u(8)),
                ("flags", u(16)),
                ("lockRef", b32()),
                ("acquiredMs", u(64)),
                ("holderCount", u(32)),
                ("transferCount", u(32)),
                ("longestTenureMs", u(64)),
                ("totalHeldMs", u(64)),
                ("basis", u(128)),
                ("lastPrice", u(128)),
                ("highPrice", u(128)),
                ("saleCount", u(32)),
                ("lastSaleMs", u(64)),
                ("nonce", u(64)),
                ("historyRoot", b32()),
                ("mintRef", b32()),
                ("seed", b32()),
                ("seedState", u(8)),
                ("unitManifest", b32()),
                ("stateIndex", u(8)),
                ("contentVersion", u(32)),
                ("vaultHash", b32()),
            ],
        ),
        (
            f::COVENANT,
            "Covenant",
            "CovenantKey",
            "CovenantValue",
            vec![("workId", b32())],
            vec![("delayDays", u(8)), ("powers", Ty::List(Box::new(st("Power")), 32))],
        ),
        (
            f::RECEIPT,
            "Receipt",
            "ReceiptKey",
            "ReceiptValue",
            vec![("receiptId", b32())],
            vec![
                ("sender", b32()),
                ("recipient", b32()),
                ("workId", b32()),
                ("classIndex", u(8)),
                ("serial", u(64)),
                ("quantity", u(64)),
                ("origin", u(8)),
                ("expiresMs", u(64)),
                ("avgBasis", u(128)),
                ("primaryQty", u(64)),
                ("lots", Ty::List(Box::new(st("Lot")), 16)),
            ],
        ),
        (
            f::RECEIPT_COUNT,
            "ReceiptCount",
            "ReceiptCountKey",
            "ReceiptCountValue",
            vec![("side", u(8)), ("party", b32())],
            vec![("open", u(32))],
        ),
        (
            f::SPLIT,
            "Split",
            "SplitKey",
            "SplitValue",
            vec![("workId", b32()), ("kind", u(8))],
            vec![("shares", Ty::List(Box::new(st("Share")), 32))],
        ),
        (
            f::OWNED,
            "Owned",
            "OwnedKey",
            "OwnedValue",
            vec![("scope", u(8)), ("scopeId", b32()), ("holder", b32())],
            vec![
                ("quantity", u(128)),
                ("openReceipts", u(32)),
                ("avgAcquiredMs", u(64)),
                ("lastUpdateMs", u(64)),
                ("qtyMs", u(256)),
            ],
        ),
        (
            f::ORIGINAL_SEAL,
            "OriginalSeal",
            "OriginalSealKey",
            "OriginalSealValue",
            vec![("creator", b32()), ("contentRoot", b32())],
            vec![("workId", b32()), ("currency", b32())],
        ),
        // Rule version 14 (catalogue NF2.2, cleared by a batch auction): a
        // stored order, a maker's count and counter, and the block's held
        // fills, which the clearing step deletes. A maker and a buyer are
        // address words.
        (
            f::ORDER,
            "Order",
            "OrderKey",
            "OrderValue",
            vec![("orderId", b32())],
            vec![
                ("maker", b32()),
                ("side", u(8)),
                ("workId", b32()),
                ("classIndex", u(8)),
                ("serial", u(64)),
                ("quantity", u(64)),
                ("filled", u(64)),
                ("unitPrice", u(128)),
                ("endUnitPrice", u(128)),
                ("payAsset", b32()),
                ("startMs", u(64)),
                ("expiresMs", u(64)),
                ("taker", b32()),
                ("makerFee", st("Fee")),
                ("minKeep", u(128)),
                ("bind", b32()),
                ("counter", u(64)),
            ],
        ),
        (
            f::MAKER_ORDERS,
            "MakerOrders",
            "MakerOrdersKey",
            "MakerOrdersValue",
            vec![("maker", b32())],
            vec![("open", u(32)), ("counter", u(64))],
        ),
        (
            f::SALE,
            "Sale",
            "SaleKey",
            "SaleValue",
            vec![("workId", b32()), ("classIndex", u(8))],
            vec![
                ("payAsset", b32()),
                ("ladderBase", u(128)),
                ("breadthBps", u(16)),
                ("unitBound", u(16)),
                ("capRoom", u(64)),
                ("endMs", u(64)),
                ("settleByMs", u(64)),
                ("openBids", u(64)),
                ("levelQty", Ty::List(Box::new(u(64)), 128)),
                ("clearLevel", u(8)),
                ("count", u(64)),
                ("marginalFill", u(64)),
                ("clearPrice", u(128)),
                ("issuedQty", u(64)),
                ("closed", u(8)),
                ("stepBps", u(16)),
            ],
        ),
        (f::OPEN_SALES, "OpenSales", "OpenSalesKey", "OpenSalesValue", vec![("scopeId", b32())], vec![("open", u(32))]),
        (
            f::FILL,
            "Fill",
            "FillKey",
            "FillValue",
            vec![("itemId", b32()), ("buyer", b32())],
            vec![("orderId", b32()), ("quantity", u(64)), ("limit", u(128)), ("txId", b32())],
        ),
        (f::FILL_LIST, "FillList", "FillListKey", "FillListValue", vec![], vec![("count", u(32))]),
        (
            f::FILL_LIST_AT,
            "FillListAt",
            "FillListAtKey",
            "FillListAtValue",
            vec![("index", u(32))],
            vec![("itemId", b32()), ("buyer", b32())],
        ),
        // Rule version 18 (P61 "6529 NFT content changes: rule version 18",
        // its records; proposed numbers): a creator's standing renounce of a
        // power; a PROPOSE work's offered versions, from 2; the version a
        // holder's pooled units of a class show, 1 when absent; and a work's
        // Care record, whose `offers` counts the offers made on it, the
        // work's latest version being `offers + 1`. A holder is an address
        // word.
        (
            f::STANDING,
            "Standing",
            "StandingKey",
            "StandingValue",
            vec![("workId", b32()), ("power", u(8)), ("creator", u(8))],
            vec![("endsMs", u(64)), ("actWallet", b32())],
        ),
        (
            f::CONTENT_VERSION,
            "ContentVersion",
            "ContentVersionKey",
            "ContentVersionValue",
            vec![("workId", b32()), ("version", u(32))],
            vec![
                ("manifestHash", b32()),
                ("contentRoot", b32()),
                ("contentCid", Ty::Bytes(64)),
                ("noteHash", b32()),
                ("offeredBy", b32()),
                ("offeredMs", u(64)),
            ],
        ),
        (
            f::HOLDING_VERSION,
            "HoldingVersion",
            "HoldingVersionKey",
            "HoldingVersionValue",
            vec![("workId", b32()), ("classIndex", u(8)), ("holder", b32())],
            vec![("version", u(32))],
        ),
        (
            f::CARE,
            "Care",
            "CareKey",
            "CareValue",
            vec![("workId", b32())],
            vec![
                ("items", u(16)),
                ("eventCount", u(32)),
                ("mirrors", u(8)),
                ("holderMirrors", u(8)),
                ("paidIn", u(128)),
                ("drawn", u(128)),
                ("lastArtistDrawMs", u(64)),
                ("lastHolderDrawMs", u(64)),
                ("offers", u(32)),
                ("families", u(8)),
            ],
        ),
        // Rule version 19 (P61 "Pools"): pools. A Pool's heldA and heldB
        // count its held swaps' inputs and are 0 at every block's end.
        (
            f::POOL,
            "Pool",
            "PoolKey",
            "PoolValue",
            vec![("poolId", b32())],
            vec![
                ("assetA", b32()),
                ("assetB", b32()),
                ("lpAsset", b32()),
                ("feeBps", u(16)),
                ("poolVersion", u(8)),
                ("heldA", u(128)),
                ("heldB", u(128)),
            ],
        ),
        (
            f::POOL_PAIR,
            "PoolPair",
            "PoolPairKey",
            "PoolPairValue",
            vec![("assetA", b32()), ("assetB", b32()), ("feeBps", u(16))],
            vec![("poolId", b32())],
        ),
        (
            f::SWAP,
            "Swap",
            "SwapKey",
            "SwapValue",
            vec![("poolId", b32()), ("trader", b32())],
            vec![
                ("height", u(64)),
                ("side", u(8)),
                ("amountIn", u(128)),
                ("minOut", u(128)),
                ("out", u(128)),
                ("state", u(8)),
            ],
        ),
        (f::SWAP_LIST, "SwapList", "SwapListKey", "SwapListValue", vec![], vec![("height", u(64)), ("count", u(32))]),
        (
            f::SWAP_LIST_AT,
            "SwapListAt",
            "SwapListAtKey",
            "SwapListAtValue",
            vec![("index", u(32))],
            vec![("poolId", b32()), ("trader", b32())],
        ),
        (
            f::AUTH_SOURCE,
            "AuthSource",
            "AuthSourceKey",
            "AuthSourceValue",
            vec![("account", b32())],
            // 8.1 (the draft rules lines 50241-50243 and
            // 50282-50327): 1 GRANT, 2 CHAIN, and the Ethereum block and
            // authVersion the account's last authorization or grant names,
            // the seat's key; written from rule version 2 on by AUTH kinds
            // 1 and 2, and at rule version 2's activation for the anchor's
            // accounts.
            vec![("source", u(8)), ("refBlockNumber", u(64)), ("authVersion", u(64))],
        ),
        // Rule version 12: the fence's cursor, the candidate
        // list's entries below `next` not yet given their wallets' fence.
        (f::FENCE_SCAN, "FenceScan", "FenceScanKey", "FenceScanValue", vec![], vec![("next", u(32))]),
    ]
}

struct Families {
    registry: Registry,
    defs: Vec<FamilyDef>,
    forms: Vec<FamilyDef>,
}

/// A family's second form (P61, "Identity merges: rule version 10", "Two
/// forms of one family"), beside the one §4.3's table gives it: (id, name,
/// key struct, value struct, key fields, value fields). Its key decodes
/// under its own key fields and never under the first form's, so a key's
/// bytes say which form it is (`family_at`).
///
/// - MergeWork (0x0113) keyed by `into` under native membership, with the
///   first form's six fields and `duePlace`, `mergeId`, `unitFee`,
///   `unitsPaid`, `reservePayer` and `reserveAsset`. Rule set L keeps 5.7's singleton of
///   six fields, the first form; no rule version before 10 writes either.
fn second_forms() -> Vec<(u16, &'static str, &'static str, &'static str, Fields, Fields)> {
    // The id by name, not as the family table writes a row: check_registry
    // reads each row's family constant and name as a family.
    let merge_work = f::MERGE_WORK;
    vec![(
        merge_work,
        "MergeWork",
        "MergeWorkKeyedKey",
        "MergeWorkKeyedValue",
        vec![("into", b32())],
        vec![
            ("from", b32()),
            ("into", b32()),
            ("day", u(32)),
            ("stage", u(8)),
            ("matter", u(8)),
            ("next", u(64)),
            ("duePlace", u(64)),
            ("mergeId", b32()),
            ("unitFee", u(128)),
            ("unitsPaid", u(64)),
            ("reservePayer", Ty::Address),
            ("reserveAsset", b32()),
        ],
    )]
}

fn families_static() -> &'static Families {
    static F: OnceLock<Families> = OnceLock::new();
    F.get_or_init(|| {
        let mut structs: Vec<(&'static str, Fields)> = vec![
            (
                "Reservation",
                vec![
                    ("handle", Ty::Str(15)),
                    ("wallets", Ty::List(Box::new(Ty::Address), 3)),
                    ("cid", b32()),
                    ("reservedUntil", u(64)),
                ],
            ),
            ("StandingCondition", vec![("op", u(8)), ("inputs", Ty::List(Box::new(u(8)), 16)), ("arg", Ty::Bytes(74))]),
            ("StandingDayTake", vec![("day", u(32)), ("base", u(16)), ("paid", u(16))]),
            (
                "StoreVersion",
                vec![("cid", Ty::Bytes(64)), ("storeRoot", b32()), ("storeBytes", u(64)), ("sinceDay", u(32))],
            ),
            ("Scope", vec![("objectKind", u(16)), ("objectId", b32())]),
            ("GrantBudget", vec![("kind", u(8)), ("assetId", b32()), ("limit", u(128)), ("spent", u(128))]),
            ("PayoutRecipient", vec![("kind", u(8)), ("id", b32()), ("bps", u(16))]),
            // CHAIN-SPEC 7.2: one of the four splits the settle keeps.
            ("AwardSplit", vec![("amount", u(128)), ("total", u(128)), ("cutRemainder", u(128)), ("cutKey", b32())]),
            // 7.4 under vestRule 2 (D181): an amount that entered on `day`,
            // its equal part a day and what it has left to release.
            ("Dep", vec![("grade", u(8)), ("ref", b32())]),
            ("State", vec![("manifestHash", b32()), ("contentRoot", b32()), ("flags", u(8))]),
            ("Transition", vec![("from", u(8)), ("to", u(8)), ("trigger", u(8)), ("arg", u(64)), ("ref", b32())]),
            ("Slot", vec![("attId", b32()), ("issuer", b32()), ("schema", u(16))]),
            ("Gap", vec![("toMs", u(64)), ("lenMs", u(64))]),
            ("VestEntry", vec![("day", u(32)), ("part", u(128)), ("left", u(128))]),
            // Delayed large payments (rule version 17): one hold.
            ("HeldPayment", vec![("holdId", b32()), ("amount", u(128)), ("dueMs", u(64)), ("endMs", u(64))]),
            // A waiting change's term (rule version 19, proposed): a
            // delegate's contract wallet and its WalletDelegate seq.
            ("PendingTerm", vec![("wallet", Ty::Address), ("seq", u(64))]),
            // CHAIN-SPEC 1.9: the flat policy, as chain-tx's registry has it.
            ("PolicyMember", tx_fields("PolicyMember")),
            ("PolicyNode", tx_fields("PolicyNode")),
            ("Policy", tx_fields("Policy")),
            ("PendingPolicy", vec![("kind", u(8)), ("policy", st("Policy")), ("appliesAtMs", u(64))]),
            // Rule version 9 (proposed, DESIGN B4): an address account's
            // AccountPolicy at schemaVersion 2 (`LATER_SCHEMAS`), its Policy
            // version 2, the lock and `lockCooldown`.
            ("Policy2", tx_fields("Policy2")),
            ("PendingPolicy2", vec![("kind", u(8)), ("policy", st("Policy2")), ("appliesAtMs", u(64))]),
            (
                "WalletLockState",
                vec![("locker", Ty::Address), ("confirmed", u(8)), ("sinceMs", u(64)), ("lapseAtMs", u(64))],
            ),
            ("LockCooldown", vec![("member", Ty::Address), ("untilMs", u(64))]),
            (
                "AccountPolicyValue2",
                vec![
                    ("policy", st("Policy2")),
                    ("pending", Ty::Opt(Box::new(st("PendingPolicy2")))),
                    ("seq", u(64)),
                    ("lock", Ty::Opt(Box::new(st("WalletLockState")))),
                    ("lockCooldown", Ty::List(Box::new(st("LockCooldown")), MAX_LOCK_COOLDOWN)),
                    // Safety row E13: when the soloStop member last stopped
                    // a recovery alone, 0 for never.
                    ("lastSoloStopMs", u(64)),
                ],
            ),
            // Rule version 12 (the fence): CandidateAt with the
            // time from which its account's fence is the other way, written
            // only when that time isn't 0 (`LATER_SCHEMAS`).
            (
                "CandidateAtValue2",
                vec![
                    ("account", b32()),
                    ("weight", u(64)),
                    ("keys", u(8)),
                    ("flags", u(8)),
                    ("authorizedMs", u(64)),
                    ("lastVoteMs", u(64)),
                    ("excludedUntilDay", u(32)),
                    ("fenceFlipMs", u(64)),
                ],
            ),
            // Rule version 17 (founder-run champions, proposed): a
            // champion's Principal, version 1's fields and `flags` (bit 0, a
            // champion), written only when `flags` isn't 0
            // (`LATER_SCHEMAS`).
            ("PrincipalValue2", principal_fields().into_iter().chain([("flags", u(8))]).collect()),
            // And a champion's wallet's Receivable: the presence record with
            // `flags` (bit 0, a champion's wallet), written only when `flags`
            // isn't 0 (`LATER_SCHEMAS`).
            ("ReceivableValue2", vec![("flags", u(8))]),
            ("WeightSum", vec![("sum", u(128)), ("count", u(32))]),
            // Rule version 15 (proposed): the catalogue's N3.9 Proposal at
            // schemaVersion 2 (`LATER_SCHEMAS`), with `marks` last, a mark
            // each approving member with wallet rules.
            ("MemberMark", vec![("member", u(8)), ("mark", u(64))]),
            (
                "ProposalValue2",
                vec![
                    ("account", b32()),
                    ("creator", b32()),
                    ("ruleVersion", u(32)),
                    ("opType", u(16)),
                    ("opVersion", u(16)),
                    ("actionHash", b32()),
                    ("action", Ty::Bytes(MAX_PROPOSAL_RECORD_ACTION)),
                    ("class", u(8)),
                    ("policyHash", b32()),
                    ("snapshotDay", u(32)),
                    ("snapshotRoot", b32()),
                    ("snapshotTotal", u(64)),
                    ("snapshotKeys", u(32)),
                    ("createdMs", u(64)),
                    ("expiresMs", u(64)),
                    ("queuedMs", u(64)),
                    ("status", u(8)),
                    ("memberBits", u(16)),
                    ("sums", Ty::List(Box::new(st("WeightSum")), 8)),
                    ("approvals", u(32)),
                    ("snapshotActive", u(64)),
                    ("marks", Ty::List(Box::new(st("MemberMark")), MAX_APPROVAL_KEYS)),
                ],
            ),
            // Rule version 19 (proposed): a control change that a contract
            // wallet signed, version 1's fields, then `flags` and a term
            // number for each signer, written only when `flags` isn't 0
            // (`LATER_SCHEMAS`).
            (
                "ControlChangeValue2",
                control_change_fields()
                    .into_iter()
                    .chain([("flags", u(8)), ("delegateSeqs", Ty::List(Box::new(u(64)), MAX_CONTROL_SIGNERS))])
                    .collect(),
            ),
            // A proposal's action (CHAIN-SPEC 1.12), BALANCE_TRANSFER's body
            // as chain-tx's registry has it.
            ("BalanceTransferBody", tx_fields("BalanceTransferBody")),
            // CHAIN-SPEC 8.4: a checkpoint, an epoch and its block root.
            ("ChainCheckpoint", vec![("epoch", u(64)), ("root", b32())]),
            // Rule version 13: a committed Ethereum head, EthInput's, and a
            // (number, round) pair of head attestations, EthClean's.
            (
                "EthHead",
                vec![
                    ("number", u(64)),
                    ("hash", b32()),
                    ("stateRoot", b32()),
                    ("receiptsRoot", b32()),
                    ("timestamp", u(64)),
                ],
            ),
            ("EthPair", vec![("number", u(64)), ("round", u(32))]),
            // 8.1: a NAMED key as the roster fix reads it from AccountKeys;
            // its keyId is H("6529.KeyId.v1", uint8 4, keccak256(pubkey)).
            ("NamedKey", vec![("pubkey", Ty::BytesN(48)), ("share", u(16))]),
            // P61 1.15 and 1.16 (rule version 7): P40 5.1's structs as
            // chain-tx's registry has them, DecisionConfig with its 25
            // fields, and a result's winner.
            ("GroupRef", tx_fields("GroupRef")),
            ("Clause", tx_fields("Clause")),
            ("Member", tx_fields("Member")),
            ("DecisionConfig", tx_fields("DecisionConfig")),
            // P65 (the pTDH row): a grant's scope, as PTDH_GRANT carries it.
            ("GrantScope", tx_fields("GrantScope")),
            // The catalogue's NF1.2 (rule version 12): a collection's ban, a
            // covenant's power, a split's share and a work's rights as
            // WORK_CREATE carries them, a class's resale terms with their
            // flags, and a holding's lot.
            ("Ban", vec![("power", u(8)), ("endsMs", u(64)), ("actBy", b32()), ("actWallet", b32())]),
            (
                "Power",
                vec![
                    ("power", u(8)),
                    ("holder", u(8)),
                    ("rule", u(8)),
                    ("threshold", u(8)),
                    ("ref", b32()),
                    ("endsMs", u(64)),
                    ("actBy", b32()),
                    ("actWallet", b32()),
                    ("standingEndsMs", u(64)),
                ],
            ),
            ("Share", tx_fields("Share")),
            ("Rights", tx_fields("Rights")),
            (
                "Resale",
                vec![
                    ("base", u(8)),
                    ("rateBps", u(16)),
                    ("priceRateBps", u(16)),
                    ("minPerSale", u(128)),
                    ("maxPerSale", u(128)),
                    ("termEndMs", u(64)),
                    ("flags", u(8)),
                ],
            ),
            ("Lot", vec![("quantity", u(64)), ("high", u(128))]),
            // Rule version 14 (catalogue NF2): a marketplace fee, as an
            // order carries it.
            ("Fee", tx_fields("Fee")),
            // 6529 AI's part A: a model list entry's AuditRef, as
            // MODEL_REGISTER carries it.
            ("AuditRef", tx_fields("AuditRef")),
            // P61 "Escrow: rule version 11": a payout, as ESCROW_CREATE
            // carries it.
            ("EscrowPayout", tx_fields("EscrowPayout")),
            (
                "Winner",
                vec![
                    ("entryId", b32()),
                    ("rank", u(8)),
                    ("score", i(128)),
                    ("lastIncreaseTime", u(64)),
                    ("lastIncreaseHeight", u(64)),
                    ("lastIncreaseIndex", u(32)),
                ],
            ),
        ];
        structs
            .push(("Step", vec![("trigger", u(8)), ("at", u(64)), ("binding", u(8)), ("arg", u(64)), ("ref", b32())]));
        for name in ["NftClassRef", "NftSlot", "NftRecipeIn", "NftRecipeOut", "NftCite"] {
            structs.push(chain_tx::nft_rights::nested().into_iter().find(|a| a.0 == name).unwrap());
        }
        structs.push(chain_tx::nft_rights::nested().into_iter().find(|a| a.0 == "NftGrant").unwrap());
        let mut defs = Vec::new();
        for (id, name, key_name, value_name, key, value) in table() {
            if matches!(id, f::DECISION | f::ENTRY) {
                let mut next = value.clone();
                if id == f::DECISION {
                    next.push(("everMainStage", Ty::Bool));
                    structs.push(("DecisionValue2", next));
                } else {
                    next.push(("actHash", b32()));
                    structs.push(("EntryValue2", next));
                }
            }
            if id == f::CLASS_TERMS {
                let mut next = value.clone();
                next.push(("releaseTxId", b32()));
                structs.push(("ClassTermsValue2", next));
            }
            let class = if id >> 8 == 0x0C { RootClass::Registration } else { RootClass::App };
            structs.push((key_name, key));
            structs.push((value_name, value));
            defs.push(FamilyDef { id, name, class, key_name, value_name });
        }
        defs.sort_by_key(|d| d.id);
        let mut forms = Vec::new();
        for (id, name, key_name, value_name, key, value) in second_forms() {
            let class = if id >> 8 == 0x0C { RootClass::Registration } else { RootClass::App };
            structs.push((key_name, key));
            structs.push((value_name, value));
            forms.push(FamilyDef { id, name, class, key_name, value_name });
        }
        Families { registry: Registry::with_structs(structs), defs, forms }
    })
}

/// The registry of the record structs.
pub fn registry() -> &'static Registry {
    &families_static().registry
}

/// Every family of rule version 1, ascending by ID.
pub fn families() -> &'static [FamilyDef] {
    &families_static().defs
}

/// A family by ID: its first form, §4.3's.
pub fn family(id: u16) -> Result<&'static FamilyDef, RecordError> {
    let defs = families();
    defs.binary_search_by_key(&id, |d| d.id).map(|i| &defs[i]).map_err(|_| RecordError::UnknownFamily(id))
}

/// The families' second forms (`second_forms`): keyed MergeWork.
pub fn second_forms_of() -> &'static [FamilyDef] {
    &families_static().forms
}

/// Whether `key`'s bytes after its family decode exactly under `d`'s key
/// fields.
fn key_fits(d: &FamilyDef, key: &[u8]) -> bool {
    let mut r = Reader::new(&key[2..]);
    registry().decode(&Ty::Struct(d.key_name), &mut r).is_ok() && r.finish().is_ok()
}

/// The form of the family `key` names: the first, unless the family has a
/// second form whose key fields `key` fits and the first's it does not.
/// A key that fits neither gets the first, whose decoding refuses it.
pub fn family_at(key: &[u8]) -> Result<&'static FamilyDef, RecordError> {
    if key.len() > MAX_KEY {
        return Err(RecordError::TooLong);
    }
    let id = family_of(key).ok_or(RecordError::Decode(0))?;
    let first = family(id)?;
    if key_fits(first, key) {
        return Ok(first);
    }
    Ok(second_forms_of().iter().find(|d| d.id == id && key_fits(d, key)).unwrap_or(first))
}

/// A field type as P61 writes it: `uint8`, `bytes32`, `string<=15`,
/// `list<Scope><=8`, `optional<bytes32>`.
pub fn type_name(t: &Ty) -> String {
    match t {
        Ty::Uint(n) => format!("uint{n}"),
        Ty::Int(n) => format!("int{n}"),
        Ty::Bool => "bool".into(),
        Ty::Address => "address".into(),
        Ty::BytesN(n) => format!("bytes{n}"),
        Ty::Bytes(m) => format!("bytes<={m}"),
        Ty::Str(m) => format!("string<={m}"),
        Ty::List(t, m) => format!("list<{}><={m}", type_name(t)),
        Ty::Set(t, m) => format!("set<{}><={m}", type_name(t)),
        Ty::Opt(t) => format!("optional<{}>", type_name(t)),
        Ty::Struct(n) => (*n).to_string(),
    }
}

/// A key's bytes from its fields, in schema order.
pub fn encode_key(id: u16, fields: Vec<Value>) -> Result<Vec<u8>, RecordError> {
    let d = family(id)?;
    let mut out = id.to_be_bytes().to_vec();
    registry()
        .encode(&Ty::Struct(d.key_name), &Value::Struct(fields), &mut out)
        .map_err(|e| RecordError::Schema(e.0))?;
    if out.len() > MAX_KEY {
        return Err(RecordError::TooLong);
    }
    Ok(out)
}

/// A key's family and fields, under the form its bytes fit (`family_at`);
/// refused unless it decodes exactly.
pub fn decode_key(key: &[u8]) -> Result<(u16, Vec<Value>), RecordError> {
    let d = family_at(key)?;
    let id = d.id;
    let mut r = Reader::new(&key[2..]);
    let v = registry().decode(&Ty::Struct(d.key_name), &mut r).map_err(RecordError::Decode)?;
    r.finish().map_err(RecordError::Decode)?;
    match v {
        Value::Struct(fields) => Ok((id, fields)),
        _ => unreachable!("a struct decodes to a struct"),
    }
}

/// The handover starts at version 2 so a key list without the accounts
/// can never pass as the ordered list of keys and accounts.
fn initial_schema(id: u16) -> u16 {
    if id == f::ROSTER_HANDOVER {
        2
    } else {
        SCHEMA_VERSION
    }
}

/// A value's bytes: family, its initial schema version, then the fields.
pub fn encode_value(id: u16, fields: Vec<Value>) -> Result<Vec<u8>, RecordError> {
    encode_value_under(family(id)?, fields)
}

/// `encode_value` under form `d`.
fn encode_value_under(d: &FamilyDef, fields: Vec<Value>) -> Result<Vec<u8>, RecordError> {
    let id = d.id;
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&initial_schema(id).to_be_bytes());
    registry()
        .encode(&Ty::Struct(d.value_name), &Value::Struct(fields), &mut out)
        .map_err(|e| RecordError::Schema(e.0))?;
    if out.len() > MAX_VALUE {
        return Err(RecordError::TooLong);
    }
    Ok(out)
}

/// The fields of a value of family `id`; refused unless its header is
/// `id` with its initial version and the rest decodes exactly.
pub fn decode_value(id: u16, value: &[u8]) -> Result<Vec<Value>, RecordError> {
    decode_value_under(family(id)?, value)
}

/// The fields of the value stored at `key`, under the form `key` fits
/// (`family_at`): `decode_value` for a family of one form.
pub fn decode_value_at(key: &[u8], value: &[u8]) -> Result<Vec<Value>, RecordError> {
    decode_value_under(family_at(key)?, value)
}

/// `decode_value` under form `d`.
fn decode_value_under(d: &FamilyDef, value: &[u8]) -> Result<Vec<Value>, RecordError> {
    let id = d.id;
    if value.len() > MAX_VALUE {
        return Err(RecordError::TooLong);
    }
    if value.len() < 4 || family_of(value) != Some(id) || value[2..4] != initial_schema(id).to_be_bytes() {
        return Err(RecordError::Header);
    }
    let mut r = Reader::new(&value[4..]);
    let v = registry().decode(&Ty::Struct(d.value_name), &mut r).map_err(RecordError::Decode)?;
    r.finish().map_err(RecordError::Decode)?;
    match v {
        Value::Struct(fields) => Ok(fields),
        _ => unreachable!("a struct decodes to a struct"),
    }
}

/// A value's schemaVersion, its bytes 2 and 3.
pub fn schema_version_of(value: &[u8]) -> Option<u16> {
    value.get(2..4).map(|b| u16::from_be_bytes([b[0], b[1]]))
}

/// The value struct of family `id` at `version` (`LATER_SCHEMAS`), or
/// `None` for one no record has.
fn later_schema(id: u16, version: u16) -> Option<&'static str> {
    LATER_SCHEMAS.iter().find(|(f, v, _)| (*f, *v) == (id, version)).map(|(_, _, n)| *n)
}

/// A value's bytes at a schema version other than 1 (`LATER_SCHEMAS`):
/// family, `version`, then the fields of that version's struct.
pub fn encode_value_in(id: u16, version: u16, fields: Vec<Value>) -> Result<Vec<u8>, RecordError> {
    family(id)?;
    let name = later_schema(id, version).ok_or(RecordError::Header)?;
    flagged(id, version, &fields)?;
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&version.to_be_bytes());
    registry().encode(&Ty::Struct(name), &Value::Struct(fields), &mut out).map_err(|e| RecordError::Schema(e.0))?;
    if out.len() > MAX_VALUE {
        return Err(RecordError::TooLong);
    }
    Ok(out)
}

/// The fields of a value of family `id` at a schema version other than 1,
/// and the version; refused unless its header names `id` and a version of
/// `LATER_SCHEMAS` and the rest decodes exactly.
pub fn decode_value_in(id: u16, value: &[u8]) -> Result<(u16, Vec<Value>), RecordError> {
    if value.len() > MAX_VALUE {
        return Err(RecordError::TooLong);
    }
    family(id)?;
    let version = schema_version_of(value).ok_or(RecordError::Header)?;
    let name = later_schema(id, version).filter(|_| family_of(value) == Some(id)).ok_or(RecordError::Header)?;
    let mut r = Reader::new(&value[4..]);
    let v = registry().decode(&Ty::Struct(name), &mut r).map_err(RecordError::Decode)?;
    r.finish().map_err(RecordError::Decode)?;
    match v {
        Value::Struct(fields) => {
            flagged(id, version, &fields)?;
            Ok((version, fields))
        }
        _ => unreachable!("a struct decodes to a struct"),
    }
}

// Only a static release can have a version 2 ClassTerms record. A
// mask alone always retains the first encoding, absent for mask zero.
fn release_formed(fields: &[Value]) -> Result<(), RecordError> {
    let malformed = RecordError::Decode(chain_tx::codes::MALFORMED);
    if fields.len() != 17 {
        return Err(malformed);
    }
    let zero = [0; 32];
    let valid = [0, 3, 4, 5, 9, 14, 15].iter().all(|&i: &usize| fields[i].as_uint() == Some(0))
        && fields[1].as_uint().is_some_and(|n| n & !0x3eu128 == 0)
        && fields[2].as_list() == Some(&[][..])
        && fields[6].as_b32() == Some(zero)
        && matches!(fields[7].as_uint(), Some(0 | 255))
        && fields[8].as_uint() == Some(1)
        && fields[10].as_uint().is_some_and(|n| n != 0)
        && fields[11].as_b32().is_some_and(|v| v != zero)
        && fields[12].as_b32().is_some_and(|v| v != zero && v[..12] == [0; 12])
        && fields[13].as_list() == Some(&[][..])
        && fields[16].as_b32().is_some_and(|v| v != zero);
    valid.then_some(()).ok_or(malformed)
}

/// Founder-run champions' rule for the two flagged families (rule version
/// 17): a Principal or Receivable at schemaVersion 2 ends in `flags`, which
/// is not 0 and sets only bits a rule defines
/// (`chain_tx::champions::PRINCIPAL_FLAGS`, `RECEIVABLE_FLAGS`, which takes
/// rule version 18's APPROVAL_SIGNER, bit 1, at every rule version). Any other
/// is malformed, 0x0101, refused as 4.1 refuses a value it cannot decode;
/// no writer writes one. A ControlChange at schemaVersion 2 is held to its
/// own form (`control_change_formed`). Every other family and version
/// passes.
fn flagged(id: u16, version: u16, fields: &[Value]) -> Result<(), RecordError> {
    let defined = match (id, version) {
        (f::PRINCIPAL, 2) => chain_tx::champions::PRINCIPAL_FLAGS,
        (f::RECEIVABLE, 2) => chain_tx::champions::RECEIVABLE_FLAGS,
        (f::CONTROL_CHANGE, 2) => return control_change_formed(fields),
        (f::CLASS_TERMS, 2) => return release_formed(fields),
        _ => return Ok(()),
    };
    match fields.last().and_then(Value::as_uint) {
        Some(x) if x != 0 && x & !u128::from(defined) == 0 => Ok(()),
        _ => Err(RecordError::Decode(chain_tx::codes::MALFORMED)),
    }
}

/// Rule version 19's form of a ControlChange at schemaVersion 2: version
/// 1's 12 fields, then `flags` and `delegateSeqs`. Those two are well
/// formed for the change's signers, `control_signers` of its `kind` and
/// `cosigners` (`chain_tx::wallet_delegates::control_value_formed`). Any
/// other is malformed, 0x0101, as `flagged` refuses one.
fn control_change_formed(fields: &[Value]) -> Result<(), RecordError> {
    use chain_tx::wallet_delegates::{control_signers, control_value_formed};
    let small = |v: &Value| v.as_uint().and_then(|x| u64::try_from(x).ok());
    let kind = fields.get(1).and_then(small).and_then(|x| u8::try_from(x).ok());
    let cosigners = fields.get(6).and_then(Value::as_list).map(<[Value]>::len);
    let flags = fields.get(12).and_then(small).and_then(|x| u8::try_from(x).ok());
    let seqs: Option<Vec<u64>> = fields.get(13).and_then(Value::as_list).and_then(|l| l.iter().map(small).collect());
    let formed = match (kind, cosigners, flags, seqs) {
        (Some(k), Some(n), Some(f), Some(s)) => control_value_formed(f, &s, control_signers(k, n)),
        _ => false,
    };
    (formed && fields.len() == 14).then_some(()).ok_or(RecordError::Decode(chain_tx::codes::MALFORMED))
}

/// The all-zero value of a family: what reading an absent record gives.
pub fn zero_value(id: u16) -> Result<Vec<Value>, RecordError> {
    zero_value_in(family(id)?)
}

/// `zero_value` under form `d`.
fn zero_value_in(d: &FamilyDef) -> Result<Vec<Value>, RecordError> {
    match registry().zero(&Ty::Struct(d.value_name)) {
        Value::Struct(fields) => Ok(fields),
        _ => unreachable!("a struct's zero is a struct"),
    }
}

/// Whether a record with these value fields is stored: a presence family's
/// always, any other's only when some field is not zero (§4.1).
pub fn is_stored(id: u16, fields: &[Value]) -> Result<bool, RecordError> {
    is_stored_in(family(id)?, fields)
}

/// `is_stored` under form `d`.
fn is_stored_in(d: &FamilyDef, fields: &[Value]) -> Result<bool, RecordError> {
    Ok(d.is_presence() || !registry().is_zero(&Ty::Struct(d.value_name), &Value::Struct(fields.to_vec())))
}

/// Why a typed read or write failed: the state's error, or the record's.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccessError {
    State(StateError),
    Record(RecordError),
    /// A record that breaks a rule its module keeps: an item taken out of
    /// turn, a count past 2^64, an epoch before the last.
    Invariant(&'static str),
}

impl From<StateError> for AccessError {
    fn from(e: StateError) -> AccessError {
        AccessError::State(e)
    }
}

impl From<RecordError> for AccessError {
    fn from(e: RecordError) -> AccessError {
        AccessError::Record(e)
    }
}

impl core::fmt::Display for AccessError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            AccessError::State(e) => e.fmt(f),
            AccessError::Record(e) => e.fmt(f),
            AccessError::Invariant(why) => f.write_str(why),
        }
    }
}

impl std::error::Error for AccessError {}

/// A record's value fields, or the all-zero value when it is absent
/// (§4.1). The key's family names the schema. A family's own rule for an
/// absent record (an absent Nonce reads as the principal's `nonceFloor`)
/// is the executor's.
pub fn read<V: StateView + ?Sized>(view: &V, key: &[u8]) -> Result<Vec<Value>, AccessError> {
    let d = family_at(key)?;
    Ok(match view.get(key)? {
        Some(v) => decode_value_under(d, &v)?,
        None => zero_value_in(d)?,
    })
}

/// Whether a record exists: for a presence family, the fact itself.
pub fn exists<V: StateView + ?Sized>(view: &V, key: &[u8]) -> Result<bool, AccessError> {
    Ok(view.get(key)?.is_some())
}

/// Writes a record; a record whose fields are all zero is deleted instead,
/// unless its family is a presence family (§4.1). The key must decode under
/// its family's schema and the fields must fit the value's, or nothing is
/// written.
pub fn write<S: StateWrite + ?Sized>(s: &mut S, key: &[u8], fields: Vec<Value>) -> Result<(), AccessError> {
    decode_key(key)?;
    let d = family_at(key)?;
    let stored = is_stored_in(d, &fields)?;
    let value = encode_value_under(d, fields)?;
    if stored {
        s.set(key, value)?;
    } else {
        s.delete(key)?;
    }
    Ok(())
}

/// Writes a record's value at a later schema version (`LATER_SCHEMAS`,
/// `encode_value_in`): never deleted, since such a value is never all
/// zero. The key must decode under its family's schema.
pub fn write_in<S: StateWrite + ?Sized>(
    s: &mut S,
    key: &[u8],
    version: u16,
    fields: Vec<Value>,
) -> Result<(), AccessError> {
    let (id, _) = decode_key(key)?;
    s.set(key, encode_value_in(id, version, fields)?)?;
    Ok(())
}

/// Deletes a record: how a presence family's fact ends.
pub fn remove<S: StateWrite + ?Sized>(s: &mut S, key: &[u8]) -> Result<(), AccessError> {
    decode_key(key)?;
    Ok(s.delete(key)?)
}

/// The field of `fields` named `name` in family `id`'s value schema.
pub fn field<'a>(id: u16, fields: &'a [Value], name: &str) -> Result<&'a Value, RecordError> {
    let i = family(id)?
        .value_fields()
        .iter()
        .position(|(n, _)| *n == name)
        .ok_or_else(|| RecordError::Schema(format!("no field {name}")))?;
    fields.get(i).ok_or_else(|| RecordError::Schema(format!("no value for {name}")))
}

/// A uint field's value.
pub fn uint(id: u16, fields: &[Value], name: &str) -> Result<u128, RecordError> {
    field(id, fields, name)?.as_uint().ok_or_else(|| RecordError::Schema(format!("{name} is not a uint")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys;

    #[test]
    fn twin_record_shapes() {
        use Value::{Bytes, Uint as n};
        let b = |v: u8| Bytes(vec![v; 32]);
        let id = [9; 32];
        for (family, key, bytes, fields) in [
            (
                0x1768,
                keys::class_world(&id, 3),
                289,
                vec![n(1), b(2), n(86400000), n(1), b(0), n(2), b(0), b(3), n(0), b(0)],
            ),
            (0x1769, keys::custody(&id, 3, u64::MAX), 199, vec![n(1), n(2), b(4), n(5), b(6)]),
        ] {
            let mut value = encode_value(family, fields.clone()).unwrap();
            assert_eq!(&value[..4], &[0x17, family as u8, 0, 1]);
            assert_eq!(key.len() + value.len() + 64, bytes);
            assert_eq!(decode_value_at(&key, &value).unwrap(), fields);
            assert!(decode_value(family ^ 1, &value).is_err());
            assert!(decode_value_at(&key, &value[..value.len() - 1]).is_err());
            value.push(0);
            assert!(decode_value_at(&key, &value).is_err());
        }
    }

    /// 7.4's linear entries' families: their keys as
    /// `keys` builds them, and their values' codec at the list's bounds. A
    /// full list of 90 entries at the largest amounts is 3,248 bytes
    /// (vector `valueSizes`), a 91st is refused, and the empty list is the
    /// zero value, so no record holds none.
    #[test]
    fn the_linear_entries_families() {
        let (a, k) = ([1; 32], [2; 32]);
        assert_eq!(
            keys::vest_entries(&a, &k),
            encode_key(keys::family::VEST_ENTRIES, vec![Value::Bytes(a.to_vec()), Value::Bytes(k.to_vec())]).unwrap()
        );
        assert_eq!(keys::vest_entries(&a, &k).len(), 66);
        assert_eq!(keys::forfeit_entries(), encode_key(keys::family::FORFEIT_ENTRIES, vec![]).unwrap());
        assert_eq!(keys::forfeit_entries(), 0x0921u16.to_be_bytes());
        let entry =
            |day: u32| Value::Struct(vec![Value::Uint(day.into()), Value::Uint(u128::MAX), Value::Uint(u128::MAX)]);
        let list = |n: u32| vec![Value::List((0..n).map(entry).collect())];
        for id in [keys::family::VEST_ENTRIES, keys::family::FORFEIT_ENTRIES] {
            let full = encode_value(id, list(MAX_VEST_ENTRIES)).unwrap();
            assert_eq!(full.len(), 3_248, "0x{id:04X}");
            assert_eq!(decode_value(id, &full).unwrap(), list(MAX_VEST_ENTRIES), "0x{id:04X}");
            assert!(matches!(encode_value(id, list(MAX_VEST_ENTRIES + 1)), Err(RecordError::Schema(_))), "0x{id:04X}");
            let one = encode_value(id, list(1)).unwrap();
            assert_eq!(one.len(), 4 + 4 + 36, "0x{id:04X}: the header, the list's count, one entry");
            assert_eq!(zero_value(id).unwrap(), list(0), "0x{id:04X}");
            assert_eq!((is_stored(id, &list(0)), is_stored(id, &list(1))), (Ok(false), Ok(true)), "0x{id:04X}");
        }
    }

    #[test]
    fn the_table() {
        // 61, section 8's eight,
        // ValidatorAuth, FaultDay and FaultRaise, AccountKeys
        // and LapseSweep, LapseBits, the switch's
        // CurrencySwitch, (move 2) 8.5's four of staged evidence,
        // out of the range RESERVED held, (move 4) 7.5's five,
        // 0x091B-0x091F, AuthSource, 0x0C24, and 7.4's
        // linear VestEntries and ForfeitEntries, 0x0920 and 0x0921; rule
        // version 5's award marks (OWNER-4), 0x0922-0x0924, and its eight
        // TDH attestation families (one chain), 0x0D05-0x0D0C; P61 1.14's
        // eight for rule version 6, 0x0114-0x0118 and 0x0120-0x0122, and
        // its IdentitySwitch, 0x0119 (ruling of 22 Nov); P61 1.15's nine and
        // 1.16's eighteen for rule version 7; P65's fifteen for the pTDH
        // row, 0x0810-0x081E; rule version 8's HandleClaimAt, 0x0132; rule
        // version 9's EverydaySpend (proposed), 0x0131; the identity extras'
        // HandleTakeBack, 0x0133; P31's Statement, 0x0106, for the profile
        // statements (D192); the identity merges' queue, MergeDueAt and
        // MergeDueQueue, 0x011B-0x011C (P61, rule version 10); P61
        // 1.17's three for the AI row, 0x1202, 0x1203 and 0x1211; escrow's
        // one, P31's 0x0B01 (P61 "Escrow: rule version 11"); the fee
        // sponsors' two, P31's 0x0A01 and 0x0A02 (P61 "Fee sponsors: rule
        // version 11"); the identity control rule's ControlChange and
        // ControlPending, 0x011D and 0x011E; 6529 AI's part A's ModelEntry,
        // 0x1201; rule version 12's AssetMeta, 0x1701, and the 6529 NFT's
        // eleven (catalogue NF1.2), its held sends' Receipt and ReceiptCount
        // among them; rule version 12's ValidatorSeat, 0x0134, and its
        // FenceScan, 0x0C27; rule version 13's MarkClean (P61 7.5,
        // proposed), 0x0928, HandleFixImport (proposed), 0x013C, and the
        // Ethereum input's eleven, 0x0E01, 0x0E05, 0x0E07-0x0E0A and
        // 0x0E0C-0x0E10; rule version 14's market, five (catalogue NF2.2
        // and the held fill); shared account rule changes by proposal's
        // ProposalAction and ApprovalKeys, 0x013A and 0x013B (rule version
        // 15, proposed); 6529 AI's paid channels' Channel, 0x1204 (rule
        // version 15, proposed); delayed large payments' three,
        // 0x0135-0x0137 (P61, rule version 17); founder-run
        // champions' Champion and ChampionStore, 0x1401 and 0x1423, and the
        // champion list's ChampionAt and ChampionScan, 0x1425 and 0x1426 (rule
        // version 17); rule version 17's CoSpend,
        // 0x0139; champion key creation's ChampionRelease, 0x1427, and
        // ChampionTermKey and ChampionListLast, 0x1428 and 0x1429 (rule
        // version 18, proposed); submission edits' EntryEditedTo, 0x0617
        // (rule version 17); messaging devices' MlsDevice, P31's 0x0205
        // (rule version 18, proposed); private groups' five, 0x0503,
        // 0x0509, 0x050A, 0x050C and 0x050D (rule version 18); the decision
        // export's DecisionExport and DecisionExportHead, 0x0615 and 0x0616
        // (rule version 18, proposed); and eleven more that open at rule
        // version 18: the listed contracts' 0x0E06, 0x0E0B and 0x0E11 (P61
        // 1.24), the outbox's 0x0F01, 0x0F03 and 0x0F05 (1.25), and the
        // bridge's 0x1601-0x1603, 0x1605 and 0x1606 (1.26); and the decision
        // export's and the delivery jobs' three (1.31, rule version 18,
        // proposed), ResultExport and EntryJobs, 0x0F08 and 0x0F09, and P31's
        // DeliveryJob, 0x0B02, with P61's layout; the switch's SwitchJobs,
        // 0x0925 (1.31 and 3.6, rule version 18, proposed); contract
        // wallets' EthApprovalProven, 0x0129 (rule version 18, proposed),
        // curation and its entries (0x0504 and 0x0505), and Standing,
        // ContentVersion, HoldingVersion and Care, plus five pool and two delegate records, NetworkVotes MainStage and CurationPost.
        // HashLock and the ticket replay record are additional families.
        // Anchor and Mandate each add one family to the 305 earlier families.
        let additions = [
            f::ROSTER_HANDOVER,
            f::OUTBOUND_AUTHORIZATION,
            f::STORE_CREATE_RECEIPT,
            f::LOAN_CLOCK,
            f::PENDING_TRANSFER_QUANTITY,
            f::LOAN_PRIOR_OWNER,
        ];
        let legacy = || families().iter().filter(|d| !additions.contains(&d.id));
        assert_eq!(legacy().filter(|d| d.id != 0x1205 && d.id != 0x140f).count(), 305);
        assert_eq!(legacy().filter(|d| d.id != 0x140f).count(), 306);
        assert_eq!(legacy().count(), 307);
        assert_eq!(families().len(), 313);
        assert_eq!(family(0x0c29).unwrap().class, RootClass::Registration);
        assert_eq!(family(0x1608).unwrap().class, RootClass::App);
        for (id, key, name) in [(0x1205, keys::family::ANCHOR, "Anchor"), (0x140f, keys::family::MANDATE, "Mandate")] {
            assert_eq!(id, key);
            assert_eq!(family(id).map(|d| (d.name, d.class)), Ok((name, RootClass::App)));
        }
        for id in [
            keys::family::MLS_DEVICE,
            keys::family::CHAMPION,
            keys::family::CHAMPION_STORE,
            keys::family::MANDATE,
            keys::family::CHAMPION_AT,
            keys::family::CHAMPION_SCAN,
            keys::family::CHAMPION_RELEASE,
            keys::family::CHAMPION_TERM_KEY,
            keys::family::CHAMPION_LIST_LAST,
            keys::family::DECISION_EXPORT,
            keys::family::DECISION_EXPORT_HEAD,
        ] {
            assert_eq!(family(id).map(|d| d.class), Ok(RootClass::App), "0x{id:04X}");
        }
        assert_eq!(family(keys::family::FENCE_SCAN).map(|d| d.class), Ok(RootClass::Registration));
        assert_eq!(
            family(keys::family::VALIDATOR_SEAT).map(|d| (d.name, d.class)),
            Ok(("ValidatorSeat", RootClass::App))
        );
        assert_eq!(family(keys::HANDLE_FIX_IMPORT_FAMILY).map(|d| d.class), Ok(RootClass::App));
        assert_eq!(family(keys::family::HANDLE_CLAIM_AT).map(|d| d.class), Ok(RootClass::App));
        assert_eq!(family(keys::family::HANDLE_TAKE_BACK).map(|d| d.class), Ok(RootClass::App));
        assert_eq!(family(keys::family::ENTRY_EDITED_TO).map(|d| d.class), Ok(RootClass::App));
        for id in 0x011B..=0x011C {
            assert_eq!(family(id).map(|d| d.class), Ok(RootClass::App), "0x{id:04X}");
        }
        assert_eq!(family(keys::family::STATEMENT).map(|d| (d.name, d.class)), Ok(("Statement", RootClass::App)));
        for id in [0x1201, 0x1202, 0x1203, 0x1204, 0x1211, 0x0503, 0x0509, 0x050A, 0x050C, 0x050D] {
            assert_eq!(family(id).map(|d| d.class), Ok(RootClass::App), "0x{id:04X}");
        }
        assert_eq!(family(keys::family::ESCROW).map(|d| (d.name, d.class)), Ok(("Escrow", RootClass::App)));
        assert_eq!(
            family(keys::family::SPONSOR_ALLOWANCE).map(|d| (d.name, d.class)),
            Ok(("SponsorAllowance", RootClass::App))
        );
        assert_eq!(family(keys::family::SPONSOR_USE).map(|d| (d.name, d.class)), Ok(("SponsorUse", RootClass::App)));
        assert_eq!(family(keys::family::ASSET_META).map(|d| d.class), Ok(RootClass::App));
        for id in [
            0x1702, 0x1703, 0x1704, 0x1710, 0x1711, 0x1712, 0x1713, 0x1714, 0x1715, 0x1716, 0x1717, 0x1705, 0x1706,
            0x1730, 0x1731, 0x1738, 0x1770, 0x1768, 0x1769, 0x1732, 0x1735, 0x173A, 0x173B, 0x173C, 0x173D, 0x173E,
            0x173F, 0x1740, 0x1741, 0x1742, 0x1745, 0x1746, 0x1747, 0x1749, 0x174A, 0x1722, 0x1724, 0x1729, 0x172A,
            0x172B, 0x171A, 0x1736, 0x1737, 0x1739,
        ] {
            assert_eq!(family(id).map(|d| d.class), Ok(RootClass::App), "0x{id:04X}");
        }
        for (id, name) in [(0x1801, "Pool"), (0x1802, "PoolPair"), (0x1803, "Swap"), (0x1804, "SwapList")] {
            assert_eq!(family(id).map(|d| (d.name, d.class)), Ok((name, RootClass::App)), "0x{id:04X}");
        }
        assert_eq!(family(0x1805).map(|d| (d.name, d.class)), Ok(("SwapListAt", RootClass::App)));
        for id in [0x0E01, 0x0E05].into_iter().chain(0x0E07..=0x0E0A).chain(0x0E0C..=0x0E10) {
            assert_eq!(family(id).map(|d| d.class), Ok(RootClass::App), "0x{id:04X}");
        }
        for id in [0x0E06, 0x0E0B, 0x0E11, 0x0F01, 0x0F03, 0x0F05, 0x1601, 0x1602, 0x1603, 0x1605, 0x1606] {
            assert_eq!(family(id).map(|d| d.class), Ok(RootClass::App), "0x{id:04X}");
        }
        for (id, name) in [(0x0F08, "ResultExport"), (0x0F09, "EntryJobs"), (0x0B02, "DeliveryJob")] {
            assert_eq!(family(id).map(|d| (d.name, d.class)), Ok((name, RootClass::App)), "0x{id:04X}");
        }
        for id in 0x0810..=0x081E {
            assert_eq!(family(id).map(|d| d.class), Ok(RootClass::App), "0x{id:04X}");
        }
        assert!(family(keys::family::PTDH_BY_GRANTEE).unwrap().is_presence());
        for id in (0x0114..=0x0119).chain(0x0120..=0x0122) {
            assert_eq!(family(id).map(|d| d.class), Ok(RootClass::App), "0x{id:04X}");
        }
        for id in (0x091A..=0x0925).chain([0x0928]).chain(0x0D05..=0x0D0C) {
            assert_eq!(family(id).map(|d| d.class), Ok(RootClass::App), "0x{id:04X}");
        }
        for id in [0x0C12, 0x0C1B, 0x0C1C, 0x0C1D, 0x0C1E, 0x0C1F, 0x0C20, 0x0C21, 0x0C22, 0x0C23, 0x0C24] {
            assert_eq!(family(id).map(|d| d.class), Ok(RootClass::Registration), "0x{id:04X}");
        }
        // Five reserved ranges after splitting out HaltClock: 6529 AI's
        // around the AI row's three families, the model list's one and the
        // paid channels' one.
        assert_eq!(RESERVED.len(), 5);
        for (name, lo, hi) in RESERVED {
            for id in [lo, hi] {
                assert_eq!(family(id).err(), Some(RecordError::UnknownFamily(id)), "{name}: 0x{id:04X}");
            }
        }
        // Staged evidence's shapes (8.5): ForeignKey (bytes48 pubkey,
        // uint64 slot), EvidencePart (uint64 slot, bytes<=4080 data),
        // StagedAt (uint8 what, bytes32 id, uint64 slot), StagedScan
        // (uint32 next, uint32 oldest); keyed by keyId, partHash, a uint32
        // seq, and nothing.
        let shape = |id: u16| {
            let d = family(id).unwrap();
            let names = |f: &Fields| f.iter().map(|(n, t)| format!("{n}:{}", type_name(t))).collect::<Vec<_>>();
            (d.name, names(d.key_fields()), names(d.value_fields()))
        };
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(shape(0x0C1D), ("ForeignKey", v(&["keyId:bytes32"]), v(&["pubkey:bytes48", "slot:uint64"])));
        assert_eq!(shape(0x0C1E), ("EvidencePart", v(&["partHash:bytes32"]), v(&["slot:uint64", "data:bytes<=4080"])));
        assert_eq!(shape(0x0C1F), ("StagedAt", v(&["seq:uint32"]), v(&["what:uint8", "id:bytes32", "slot:uint64"])));
        assert_eq!(shape(0x0C20), ("StagedScan", v(&[]), v(&["next:uint32", "oldest:uint32"])));
        // Move 4's (7.5): SettleRange (uint32 lastDay), DaySplits[uint32
        // day] (four AwardSplits, uint32 keys), OffRosterAt[uint32 i]
        // (bytes32 account), OffRosterAccount[bytes32 account] (uint32
        // place), OffRosterWalk (uint32 count, next, left); and
        // SettleCursor's three ends after `accounts`.
        let splits = ["proposerIssue:AwardSplit", "voterIssue:AwardSplit", "proposerReturn:AwardSplit"];
        assert_eq!(shape(0x091B), ("SettleRange", v(&[]), v(&["lastDay:uint32"])));
        assert_eq!(
            shape(0x091C),
            ("DaySplits", v(&["day:uint32"]), v(&[&splits[..], &["voterReturn:AwardSplit", "keys:uint32"]].concat()))
        );
        assert_eq!(shape(0x091D), ("OffRosterAt", v(&["i:uint32"]), v(&["account:bytes32"])));
        assert_eq!(shape(0x091E), ("OffRosterAccount", v(&["account:bytes32"]), v(&["place:uint32"])));
        assert_eq!(shape(0x091F), ("OffRosterWalk", v(&[]), v(&["count:uint32", "next:uint32", "left:uint32"])));
        // 7.4's linear entries: VestEntries[bytes32 account,
        // bytes32 keyId] and ForfeitEntries, each a list of at most 90
        // VestEntry (uint32 day, uint128 part, uint128 left).
        let entries = v(&["entries:list<VestEntry><=90"]);
        assert_eq!(shape(0x0920), ("VestEntries", v(&["account:bytes32", "keyId:bytes32"]), entries.clone()));
        assert_eq!(shape(0x0921), ("ForfeitEntries", v(&[]), entries));
        let entry = registry().fields("VestEntry").unwrap();
        assert_eq!(
            entry.iter().map(|(n, t)| format!("{n}:{}", type_name(t))).collect::<Vec<_>>(),
            ["day:uint32", "part:uint128", "left:uint128"]
        );
        let cursor = shape(keys::family::SETTLE_CURSOR).2;
        assert_eq!(
            cursor[..7],
            v(&[
                "finishedDay:uint32",
                "day:uint32",
                "accounts:uint32",
                "walkEnd:uint32",
                "prevDayEnd:uint32",
                "dayEnd:uint32",
                "next:uint32"
            ])
        );
        assert_eq!(cursor.len(), 15);
        // The AI row's three (P61 1.17, 4.3).
        let provider = v(&[
            "version:uint32",
            "status:uint8",
            "offers:uint8",
            "classes:uint8",
            "docCid:bytes<=64",
            "docHash:bytes32",
            "contact:list<bytes<=64><=3",
            "grantVersion:uint64",
            "registeredAt:uint64",
            "nextKeyIndex:uint16",
            "keys:set<uint16><=60",
        ]);
        assert_eq!(shape(0x1202), ("Provider", v(&["provider:bytes32"]), provider));
        assert_eq!(
            shape(0x1203),
            (
                "ServingKey",
                v(&["provider:bytes32", "keyIndex:uint16"]),
                v(&["publicKey:bytes32", "activeFrom:uint64", "retiredAt:uint64"])
            )
        );
        assert_eq!(
            shape(0x1211),
            ("ServingKeyOwner", v(&["publicKey:bytes32"]), v(&["provider:bytes32", "keyIndex:uint16"]))
        );
        // The model list's (6529 AI's part A), as its vectors' families give
        // it.
        let entry = v(&[
            "registrant:bytes32",
            "status:uint8",
            "kind:uint8",
            "inputs:uint8",
            "outputs:uint16",
            "filesCid:bytes<=64",
            "cidProfile:uint8",
            "filesRoot:bytes32",
            "totalBytes:uint64",
            "licenseId:uint16",
            "licenseClass:uint8",
            "conditions:uint32",
            "engines:uint16",
            "manifestCid:bytes<=64",
            "manifestSha256:bytes32",
            "baseModelId:bytes32",
            "relation:uint8",
            "auditRef:list<AuditRef><=1",
            "registeredAt:uint64",
            "withdrawnAt:uint64",
        ]);
        assert_eq!(shape(0x1201), ("ModelEntry", v(&["modelId:bytes32"]), entry));
        let channel = v(&[
            "payer:bytes32",
            "provider:bytes32",
            "assetId:bytes32",
            "deposited:uint128",
            "paid:uint128",
            "keyType:uint8",
            "key:bytes32",
            "openedAt:uint64",
            "expiresAt:uint64",
            "settleAt:uint64",
        ]);
        assert_eq!(shape(0x1204), ("Channel", v(&["channelId:bytes32"]), channel));
        // Founder-run champions (rule version 17).
        let champion = v(&[
            "founder:bytes32",
            "charterHash:bytes32",
            "dailyOutCap:uint128",
            "outDay:uint32",
            "outToday:uint128",
            "paused:uint8",
            "frozenSinceMs:uint64",
            "clearAtMs:uint64",
        ]);
        assert_eq!(shape(0x1401), ("Champion", v(&["champion:bytes32"]), champion));
        let store = v(&["flags:uint8", "version:uint32", "cid:bytes<=64", "sizeBytes:uint64", "updatedMs:uint64"]);
        assert_eq!(shape(0x1423), ("ChampionStore", v(&["champion:bytes32", "store:uint8"]), store));
        assert_eq!(shape(0x1425), ("ChampionAt", v(&["i:uint32"]), v(&["champion:bytes32"])));
        let scan = v(&["count:uint32", "scanDay:uint32", "next:uint32", "finishedDay:uint32"]);
        assert_eq!(shape(0x1426), ("ChampionScan", v(&[]), scan));
        // Champion key creation (rule version 18, proposed).
        let term_key = v(&["keyId:bytes32", "grantId:bytes32", "timeMs:uint64"]);
        assert_eq!(shape(0x1428), ("ChampionTermKey", v(&["champion:bytes32", "term:uint32"]), term_key));
        let list_last = v(&["window:uint64", "day:uint32", "sent:bytes<=4000"]);
        assert_eq!(shape(0x1429), ("ChampionListLast", v(&["champion:bytes32"]), list_last));
        // The pinned ranges predate both assignments in the consensus group.
        for d in families() {
            let reserved = RESERVED.iter().any(|(_, lo, hi)| (*lo..=*hi).contains(&d.id));
            let assigned = matches!(d.id, keys::family::FENCE_SCAN | keys::family::ROSTER_HANDOVER);
            assert_eq!(reserved, assigned, "{}", d.name);
            assert_eq!(d.class, keys::class_of(&d.id.to_be_bytes()), "{}", d.name);
        }
        assert_eq!(family(0x0203).err(), Some(RecordError::UnknownFamily(0x0203)), "ReservedKey is closed");
        assert!(family(keys::family::PRINCIPAL_ADDRESS).unwrap().is_presence());
        assert!(family(keys::family::KEY_ATTEST).unwrap().is_presence());
        assert!(!family(keys::family::META).unwrap().is_presence());
    }

    /// Private groups' five families (4.3): their key fields, and each
    /// record's size by 5.4 (key, value and 64), the sizes chain-tx's
    /// `private_groups` prices: PrivateGroup 460 (its value 362, the
    /// largest), KeyEpoch 221, ProposalEntry 148, WaveGroup 134 and
    /// GroupMark 150.
    #[test]
    fn rule_version_17s_families() {
        use chain_tx::private_groups as pg;
        let names = |f: &Fields| f.iter().map(|(n, t)| format!("{n}:{}", type_name(t))).collect::<Vec<_>>();
        let zero = |id: u16| -> Vec<u8> {
            let fields: Vec<Value> = family(id)
                .unwrap()
                .value_fields()
                .iter()
                .map(|(_, t)| match t {
                    Ty::BytesN(n) => Value::Bytes(vec![0; usize::from(*n)]),
                    Ty::Address => Value::Bytes(vec![0; 20]),
                    _ => Value::Uint(0),
                })
                .collect();
            encode_value(id, fields).unwrap()
        };
        let size = |key: Vec<u8>, id: u16| (key.len() + zero(id).len() + 64) as u64;
        let a = [1u8; 32];
        let f = keys::family::PRIVATE_GROUP;
        assert_eq!(family(f).unwrap().name, "PrivateGroup");
        assert_eq!(names(family(f).unwrap().key_fields()), ["g:bytes32"]);
        assert_eq!(family(f).unwrap().value_fields().len(), 23);
        assert_eq!(zero(f).len(), 362);
        assert_eq!(size(keys::private_group(&a), f), pg::PRIVATE_GROUP_BYTES);
        let f = keys::family::KEY_EPOCH;
        assert_eq!(names(family(f).unwrap().key_fields()), ["g:bytes32", "n:uint32"]);
        assert_eq!(size(keys::key_epoch(&a, 1), f), pg::KEY_EPOCH_BYTES);
        let f = keys::family::PROPOSAL_ENTRY;
        assert_eq!(names(family(f).unwrap().key_fields()), ["g:bytes32", "n:uint32", "i:uint16"]);
        assert_eq!(size(keys::proposal_entry(&a, 1, 2), f), pg::PROPOSAL_ENTRY_BYTES);
        let f = keys::family::WAVE_GROUP;
        assert_eq!(names(family(f).unwrap().key_fields()), ["waveId:bytes32"]);
        assert_eq!(size(keys::wave_group(&a), f), pg::WAVE_GROUP_BYTES);
        let f = keys::family::GROUP_MARK;
        assert_eq!(names(family(f).unwrap().key_fields()), ["g:bytes32", "principalId:bytes32"]);
        assert_eq!(size(keys::group_mark(&a, &a), f), pg::GROUP_MARK_BYTES);
    }

    #[test]
    fn dormant_sale_sizes_and_count() {
        let (sale, open) = (keys::family::SALE, keys::family::OPEN_SALES);
        let build = |len: usize| {
            let mut fields = vec![Value::Uint(0); 16];
            fields[0] = Value::Bytes(vec![1; 32]);
            fields[8] = Value::List(vec![Value::Uint(1); len]);
            fields
        };
        let body = encode_value(sale, build(128)).unwrap();
        assert_eq!(decode_value(sale, &body).unwrap(), build(128));
        assert_eq!(keys::sale(&[3; 32], 2).len() + body.len() + 64, 1259);
        assert!(encode_value(sale, build(129)).is_err());
        assert!(decode_value(sale, &body[..body.len() - 1]).is_err());
        let count = encode_value(open, vec![Value::Uint(3)]).unwrap();
        assert_eq!(keys::open_sales(&[3; 32]).len() + count.len() + 64, 106);
        assert_eq!(decode_value(open, &count).unwrap(), vec![Value::Uint(3)]);
        assert!(decode_value(open, &body).is_err());
        assert!(encode_value(open, vec![Value::Uint(1 << 32)]).is_err());
    }

    #[test]
    fn keys_agree_with_the_builders() {
        let a = [7u8; 32];
        let addr = [9u8; 20];
        let b = |x: &[u8]| Value::Bytes(x.to_vec());
        let n = |x: u128| Value::Uint(x);
        let cases: Vec<(Vec<u8>, u16, Vec<Value>)> = vec![
            (keys::meta(), keys::family::META, vec![]),
            (keys::number_to_id(2, &a, 5), keys::family::NUMBER_TO_ID, vec![n(2), b(&a), n(5)]),
            (keys::address_binding(&addr), keys::family::ADDRESS_BINDING, vec![b(&addr)]),
            (keys::handle("ab_1"), keys::family::HANDLE, vec![Value::Str("ab_1".into())]),
            (keys::legacy_id(1, &[3; 16]), keys::family::LEGACY_ID, vec![n(1), b(&[3; 16])]),
            (keys::nonce(&a, &a, 4), keys::family::NONCE, vec![b(&a), b(&a), n(4)]),
            (keys::fee_market(2), keys::family::FEE_MARKET, vec![n(2)]),
            (keys::fee_share(99), keys::family::FEE_SHARE, vec![n(99)]),
            (keys::fee_shares(), keys::family::FEE_SHARES, vec![]),
            (keys::queue_item(1, 20_770, 3), keys::family::QUEUE_ITEM, vec![n(1), n(20_770), n(3)]),
            (keys::queue_bucket(1, 20_770), keys::family::QUEUE_BUCKET, vec![n(1), n(20_770)]),
            (keys::work_cursor(7, &a), keys::family::WORK_CURSOR, vec![n(7), b(&a)]),
            (keys::randao_state(), keys::family::RANDAO_STATE, vec![]),
            (keys::randao_mix(4), keys::family::RANDAO_MIX, vec![n(4)]),
            (keys::auth_grant_seen(&a), keys::family::AUTH_GRANT_SEEN, vec![b(&a)]),
            (keys::tdh_day(3), keys::family::TDH_DAY, vec![n(3)]),
            (keys::receivable(&addr), keys::family::RECEIVABLE, vec![b(&addr)]),
            (keys::fee_spend(&a), keys::family::FEE_SPEND, vec![b(&a)]),
            (keys::everyday_spend(&a), keys::EVERYDAY_SPEND_FAMILY, vec![b(&a)]),
            (keys::co_spend(&a), keys::CO_SPEND_FAMILY, vec![b(&a)]),
            (keys::eth_approval_proven(&addr, &a), keys::ETH_APPROVAL_PROVEN_FAMILY, vec![b(&addr), b(&a)]),
            (keys::wallet_delegate(&addr), keys::WALLET_DELEGATE_FAMILY, vec![b(&addr)]),
            (keys::handle_fix_import(), keys::HANDLE_FIX_IMPORT_FAMILY, vec![]),
            (keys::held_payments(&a), keys::HELD_PAYMENTS_FAMILY, vec![b(&a)]),
            (keys::money_spend(&a), keys::MONEY_SPEND_FAMILY, vec![b(&a)]),
            (keys::pending_starters(&a), keys::PENDING_STARTERS_FAMILY, vec![b(&a)]),
            (keys::pending_terms(&a), keys::PENDING_TERMS_FAMILY, vec![b(&a)]),
            (keys::handle_claim_at(&a), keys::family::HANDLE_CLAIM_AT, vec![b(&a)]),
            (keys::handle_take_back(&a), keys::family::HANDLE_TAKE_BACK, vec![b(&a)]),
            (keys::proposal_action(&a), keys::family::PROPOSAL_ACTION, vec![b(&a)]),
            (keys::approval_keys(&a, 3), keys::family::APPROVAL_KEYS, vec![b(&a), n(3)]),
            (keys::account_keys(&a), keys::family::ACCOUNT_KEYS, vec![b(&a)]),
            (keys::lapse_sweep(), keys::family::LAPSE_SWEEP, vec![]),
            (keys::lapse_bits(2), keys::family::LAPSE_BITS, vec![n(2)]),
            (keys::auth_source(&a), keys::family::AUTH_SOURCE, vec![b(&a)]),
            (keys::foreign_key(&a), keys::family::FOREIGN_KEY, vec![b(&a)]),
            (keys::evidence_part(&a), keys::family::EVIDENCE_PART, vec![b(&a)]),
            (keys::staged_at(5), keys::family::STAGED_AT, vec![n(5)]),
            (keys::staged_scan(), keys::family::STAGED_SCAN, vec![]),
            (keys::settle_range(), keys::family::SETTLE_RANGE, vec![]),
            (keys::day_splits(20_771), keys::family::DAY_SPLITS, vec![n(20_771)]),
            (keys::off_roster_at(9), keys::family::OFF_ROSTER_AT, vec![n(9)]),
            (keys::off_roster_account(&a), keys::family::OFF_ROSTER_ACCOUNT, vec![b(&a)]),
            (keys::off_roster_walk(), keys::family::OFF_ROSTER_WALK, vec![]),
            (keys::vest_entries(&a, &a), keys::family::VEST_ENTRIES, vec![b(&a), b(&a)]),
            (keys::forfeit_entries(), keys::family::FORFEIT_ENTRIES, vec![]),
            (keys::attest_day(20_771), keys::family::ATTEST_DAY, vec![n(20_771)]),
            (keys::key_attest_at(20_771, 4), keys::family::KEY_ATTEST_AT, vec![n(20_771), n(4)]),
            (keys::key_attest(20_771, &a), keys::family::KEY_ATTEST, vec![n(20_771), b(&a)]),
            (keys::mark_clean(), keys::family::MARK_CLEAN, vec![]),
            (keys::tdh_tally(3, 4, &a), keys::family::TDH_TALLY, vec![n(3), n(4), b(&a)]),
            (keys::tdh_hist_tally(3, 4, &a), keys::family::TDH_HIST_TALLY, vec![n(3), n(4), b(&a)]),
            (keys::tdh_key_root(3, 4, &a), keys::family::TDH_KEY_ROOT, vec![n(3), n(4), b(&a)]),
            (keys::tdh_passed(3, 4), keys::family::TDH_PASSED, vec![n(3), n(4)]),
            (keys::tdh_history(3), keys::family::TDH_HISTORY, vec![n(3)]),
            (keys::tdh_round(3, 4), keys::family::TDH_ROUND, vec![n(3), n(4)]),
            (keys::tdh_key_at(3, 4, 5), keys::family::TDH_KEY_AT, vec![n(3), n(4), n(5)]),
            (keys::tdh_clean(), keys::family::TDH_CLEAN, vec![]),
            // Champion key creation (rule version 18, proposed): a term's
            // key, its term a uint32, and the last list.
            (keys::champion_term_key(&a, 5), keys::family::CHAMPION_TERM_KEY, vec![b(&a), n(5)]),
            (keys::champion_list_last(&a), keys::family::CHAMPION_LIST_LAST, vec![b(&a)]),
            // The network account and the Main Stage (rule version 19).
            (keys::network_votes(&a), keys::family::NETWORK_VOTES, vec![b(&a)]),
            (keys::main_stage(), keys::family::MAIN_STAGE, vec![]),
        ];
        for (built, id, fields) in cases {
            assert_eq!(encode_key(id, fields.clone()), Ok(built.clone()), "0x{id:04X}");
            assert_eq!(decode_key(&built), Ok((id, fields)), "0x{id:04X}");
        }
    }

    #[test]
    fn refusals() {
        // A key with a byte left over, or one too few.
        let mut k = keys::nonce(&[1; 32], &[2; 32], 3);
        k.push(0);
        assert!(matches!(decode_key(&k), Err(RecordError::Decode(_))));
        assert!(matches!(decode_key(&k[..k.len() - 2]), Err(RecordError::Decode(_))));
        // A handle longer than 15 bytes.
        assert!(matches!(
            encode_key(keys::family::HANDLE, vec![Value::Str("a".repeat(16))]),
            Err(RecordError::Schema(_))
        ));
        // A value of another family or version.
        let v = encode_value(keys::family::NONCE, vec![Value::Uint(4)]).unwrap();
        assert_eq!(decode_value(keys::family::NONCE, &v), Ok(vec![Value::Uint(4)]));
        assert_eq!(decode_value(keys::family::META, &v), Err(RecordError::Header));
        let mut v2 = v.clone();
        v2[3] = 2;
        assert_eq!(decode_value(keys::family::NONCE, &v2), Err(RecordError::Header));
        // The all-zero rule.
        assert_eq!(is_stored(keys::family::NONCE, &[Value::Uint(0)]), Ok(false));
        assert_eq!(is_stored(keys::family::NONCE, &[Value::Uint(1)]), Ok(true));
        assert_eq!(is_stored(keys::family::AUTH_GRANT_SEEN, &[]), Ok(true));
        assert_eq!(zero_value(keys::family::NONCE), Ok(vec![Value::Uint(0)]));
    }

    #[test]
    fn writes_check_their_shape() {
        use crate::state::State;
        let mut s = State::new();
        let k = keys::nonce(&[1; 32], &[2; 32], 3);
        write(&mut s, &k, vec![Value::Uint(5)]).unwrap();
        assert_eq!(read(&s, &k), Ok(vec![Value::Uint(5)]));
        // A short or wrong field list is refused, never read as all zero.
        assert!(matches!(write(&mut s, &k, vec![]), Err(AccessError::Record(RecordError::Schema(_)))));
        assert!(matches!(write(&mut s, &k, vec![Value::Str("x".into())]), Err(AccessError::Record(_))));
        assert_eq!(read(&s, &k), Ok(vec![Value::Uint(5)]), "nothing changed");
        // A key that doesn't decode under its family.
        let mut bad = k.clone();
        bad.pop();
        assert!(write(&mut s, &bad, vec![Value::Uint(1)]).is_err());
        // All zero deletes; a presence record is written and removed.
        write(&mut s, &k, vec![Value::Uint(0)]).unwrap();
        assert_eq!(exists(&s, &k), Ok(false));
        let p = keys::auth_grant_seen(&[3; 32]);
        write(&mut s, &p, vec![]).unwrap();
        assert_eq!(exists(&s, &p), Ok(true));
        remove(&mut s, &p).unwrap();
        assert_eq!(exists(&s, &p), Ok(false));
    }

    /// Every family's builder in `keys` spells the key its schema does.
    #[test]
    fn every_builder_agrees_with_its_schema() {
        let (a, b, c) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let addr = [9u8; 20];
        let v = |x: &[u8]| Value::Bytes(x.to_vec());
        let n = |x: u128| Value::Uint(x);
        let cases: Vec<(Vec<u8>, Vec<Value>)> = vec![
            (keys::meta(), vec![]),
            (keys::number_counter(4, &a), vec![n(4), v(&a)]),
            (keys::number_to_id(2, &a, 5), vec![n(2), v(&a), n(5)]),
            (keys::id_to_number(3, &a, &b), vec![n(3), v(&a), v(&b)]),
            (keys::principal(&a), vec![v(&a)]),
            (keys::address_binding(&addr), vec![v(&addr)]),
            (keys::principal_address(&a, &addr), vec![v(&a), v(&addr)]),
            (keys::profile(&a), vec![v(&a)]),
            (keys::handle("ab_1"), vec![Value::Str("ab_1".into())]),
            (keys::legacy_id(1, &[3; 16]), vec![n(1), v(&[3; 16])]),
            (keys::session_key(&a, &b), vec![v(&a), v(&b)]),
            (keys::nonce(&a, &b, 4), vec![v(&a), v(&b), n(4)]),
            (keys::mls_device(&a, &b), vec![v(&a), v(&b)]),
            (keys::capability(&a), vec![v(&a)]),
            (keys::auth_grant_seen(&a), vec![v(&a)]),
            (keys::rating(&a, 1, 2, &b, &c), vec![v(&a), n(1), n(2), v(&b), v(&c)]),
            (keys::rating_by_target(2, &b, 1, &c, &a), vec![n(2), v(&b), n(1), v(&c), v(&a)]),
            (keys::rater_budget(&a, 2), vec![v(&a), n(2)]),
            (keys::rating_total(2, &b, 1, &c), vec![n(2), v(&b), n(1), v(&c)]),
            (keys::category(&a), vec![v(&a)]),
            (keys::balance(keys::HolderKind::Unvested, &a, &b), vec![n(3), v(&a), v(&b)]),
            (keys::spend_allowance(&a, &b, &a), vec![v(&a), v(&b), v(&a)]),
            (keys::asset(&a), vec![v(&a)]),
            (keys::sponsor_allowance(&a), vec![v(&a)]),
            (keys::sponsor_use(&a, 7), vec![v(&a), n(7)]),
            (keys::fee_market(2), vec![n(2)]),
            (keys::fee_share(99), vec![n(99)]),
            (keys::fee_shares(), vec![]),
            (keys::tdh_day(7), vec![n(7)]),
            (keys::account_policy(&a), vec![v(&a)]),
            (keys::proposal(&a), vec![v(&a)]),
            (keys::approval(&a, keys::APPROVER_CLUSTER, &b), vec![v(&a), n(2), v(&b)]),
            (keys::proposal_count(&a, &b, &c), vec![v(&a), v(&b), v(&c)]),
            (keys::approval_at(&a, 3), vec![v(&a), n(3)]),
            (keys::binding_scan(), vec![]),
            (keys::bound_at(&a, 3), vec![v(&a), n(3)]),
            (keys::hold(&a), vec![v(&a)]),
            (keys::keep(&a, &addr), vec![v(&a), v(&addr)]),
            (keys::left(&a, &addr), vec![v(&a), v(&addr)]),
            (keys::merge_work(), vec![]),
            (keys::fee_spend(&a), vec![v(&a)]),
            // Rule version 9's EverydaySpend (proposed).
            (keys::everyday_spend(&a), vec![v(&a)]),
            // Rule version 17's CoSpend (proposed).
            (keys::co_spend(&a), vec![v(&a)]),
            // Rule version 18's EthApprovalProven (proposed).
            (keys::eth_approval_proven(&addr, &a), vec![v(&addr), v(&a)]),
            // Rule version 19's WalletDelegate (proposed).
            (keys::wallet_delegate(&addr), vec![v(&addr)]),
            // Rule version 13's HandleFixImport (proposed).
            (keys::handle_fix_import(), vec![]),
            (keys::held_payments(&a), vec![v(&a)]),
            (keys::money_spend(&a), vec![v(&a)]),
            (keys::pending_starters(&a), vec![v(&a)]),
            // Rule version 19's PendingTerms (proposed).
            (keys::pending_terms(&a), vec![v(&a)]),
            (keys::handle_claim_at(&a), vec![v(&a)]),
            (keys::handle_take_back(&a), vec![v(&a)]),
            // Rule version 15's (proposed).
            (keys::proposal_action(&a), vec![v(&a)]),
            (keys::approval_keys(&a, 3), vec![v(&a), n(3)]),
            // Rule version 19's (the network account and the Main Stage).
            (keys::network_votes(&a), vec![v(&a)]),
            (keys::main_stage(), vec![]),
            (keys::rating_at(&a, 1, 6), vec![v(&a), n(1), n(6)]),
            (keys::rater_at(2, 6), vec![n(2), n(6)]),
            (keys::rating_scan(), vec![]),
            (keys::rating_reduce(), vec![]),
            (keys::receivable(&addr), vec![v(&addr)]),
            (keys::pending(&a), vec![v(&a)]),
            (keys::pending_count(2, &b), vec![n(2), v(&b)]),
            (keys::payout_route(&a, &c), vec![v(&a), v(&c)]),
            (keys::escrow(&a), vec![v(&a)]),
            (keys::settle_cursor(), vec![]),
            (keys::award_day(20_770), vec![n(20_770)]),
            (keys::key_day(20_770, &b), vec![n(20_770), v(&b)]),
            (keys::key_day_at(20_770, 4), vec![n(20_770), n(4)]),
            (keys::settle_account(&a), vec![v(&a)]),
            (keys::settle_account_at(6), vec![n(6)]),
            (keys::bucket(&a, &b), vec![v(&a), v(&b)]),
            (keys::bucket_at(&a, 2), vec![v(&a), n(2)]),
            (keys::incident(&a), vec![v(&a)]),
            (keys::award_delivery(&a), vec![v(&a)]),
            (keys::settle_range(), vec![]),
            (keys::day_splits(20_771), vec![n(20_771)]),
            (keys::off_roster_at(4), vec![n(4)]),
            (keys::off_roster_account(&b), vec![v(&b)]),
            (keys::off_roster_walk(), vec![]),
            (keys::vest_entries(&a, &b), vec![v(&a), v(&b)]),
            (keys::forfeit_entries(), vec![]),
            (keys::attest_day(20_771), vec![n(20_771)]),
            (keys::key_attest_at(20_771, 2), vec![n(20_771), n(2)]),
            (keys::key_attest(20_771, &b), vec![n(20_771), v(&b)]),
            (keys::mark_clean(), vec![]),
            (keys::queue(1), vec![n(1)]),
            (keys::queue_item(1, 20_770, 3), vec![n(1), n(20_770), n(3)]),
            (keys::work_cursor(7, &a), vec![n(7), v(&a)]),
            (keys::queue_bucket(1, 20_770), vec![n(1), n(20_770)]),
            (keys::randao_state(), vec![]),
            (keys::randao_mix(4), vec![n(4)]),
            (keys::validator_auth(&a), vec![v(&a)]),
            (keys::key_auth(&b), vec![v(&b)]),
            (keys::key_auth_at(&a, 3), vec![v(&a), n(3)]),
            (keys::candidate_at(9), vec![n(9)]),
            (keys::roster_scan(), vec![]),
            (keys::roster(20_770), vec![n(20_770)]),
            (keys::roster_handover(20_770), vec![n(20_770)]),
            (keys::checkpoint(4), vec![n(4)]),
            (keys::participation(4), vec![n(4)]),
            (keys::finality(), vec![]),
            (keys::fault_day(20_770), vec![n(20_770)]),
            (keys::fault_raise(), vec![]),
            (keys::foreign_key(&b), vec![v(&b)]),
            (keys::evidence_part(&c), vec![v(&c)]),
            (keys::staged_at(7), vec![n(7)]),
            (keys::staged_scan(), vec![]),
            (keys::currency_switch(), vec![]),
            (keys::account_keys(&a), vec![v(&a)]),
            (keys::lapse_sweep(), vec![]),
            (keys::lapse_bits(3), vec![n(3)]),
            (keys::auth_source(&a), vec![v(&a)]),
            (keys::tdh_tally(7, 8, &a), vec![n(7), n(8), v(&a)]),
            (keys::tdh_hist_tally(7, 8, &b), vec![n(7), n(8), v(&b)]),
            (keys::tdh_key_root(7, 8, &c), vec![n(7), n(8), v(&c)]),
            (keys::tdh_passed(7, 8), vec![n(7), n(8)]),
            (keys::tdh_history(7), vec![n(7)]),
            (keys::tdh_round(7, 8), vec![n(7), n(8)]),
            (keys::tdh_key_at(7, 8, 9), vec![n(7), n(8), n(9)]),
            (keys::tdh_clean(), vec![]),
            (keys::left_at(&addr), vec![v(&addr)]),
            (keys::control_change(&a), vec![v(&a)]),
            (keys::control_pending(&a), vec![v(&a)]),
            (keys::validator_seat(&a), vec![v(&a)]),
            (keys::fence_scan(), vec![]),
            (keys::identity_import(), vec![]),
            (keys::xtdh_standing(&a), vec![v(&a)]),
            (keys::membership_log(), vec![]),
            (keys::membership_day(20_770), vec![n(20_770)]),
            (keys::identity_switch(), vec![]),
            // Rule version 7 (P61 1.15, 1.16).
            (keys::group(&a), vec![v(&a)]),
            (keys::group_def(&a, 2), vec![v(&a), n(2)]),
            (keys::role_grant(&a, 1, &b), vec![v(&a), n(1), v(&b)]),
            (keys::group_member(&a, 2, 1, 2, &c), vec![v(&a), n(2), n(1), n(2), v(&c)]),
            (keys::wave(&a), vec![v(&a)]),
            (keys::wave_policy(&a, 3), vec![v(&a), n(3)]),
            (keys::curation(&a), vec![v(&a)]),
            (keys::curation_entry(&a, &b), vec![v(&a), v(&b)]),
            (keys::curation_post(&a, &b), vec![v(&a), v(&b)]),
            (keys::moderation(&a, &b), vec![v(&a), v(&b)]),
            (keys::waves_import(), vec![]),
            (keys::rater_count(3), vec![n(3)]),
            (keys::decision(&a), vec![v(&a)]),
            (keys::pause(&a, 4), vec![v(&a), n(4)]),
            (keys::entry(&b), vec![v(&b)]),
            (keys::entry_history(&b, 5), vec![v(&b), n(5)]),
            (keys::author_entries(&a, &b), vec![v(&a), v(&b)]),
            (keys::vote(&a, &b, &c), vec![v(&a), v(&b), v(&c)]),
            (keys::voter_budget(&a, &b), vec![v(&a), v(&b)]),
            (keys::result(&a, 1_743_436_800_000), vec![v(&a), n(1_743_436_800_000)]),
            (keys::poll(&c), vec![v(&c)]),
            (keys::poll_ballot(&c, &a), vec![v(&c), v(&a)]),
            (keys::decision_policy(&a, 2), vec![v(&a), n(2)]),
            (keys::vote_at(&a, &b, 6), vec![v(&a), v(&b), n(6)]),
            (keys::voter_at(7), vec![n(7)]),
            (keys::decision_entry_at(&a, 8), vec![v(&a), n(8)]),
            (keys::vote_reduce(), vec![]),
            (keys::vote_scan(), vec![]),
            (keys::poll_count(&a), vec![v(&a)]),
            (keys::pause_at(&a, 9), vec![v(&a), n(9)]),
            // The decision export (P61 "Decision export", rule version 18).
            (keys::decision_export(&a, 4), vec![v(&a), n(4)]),
            (keys::decision_export_head(&b), vec![v(&b)]),
            // Rule version 17's submission edits.
            (keys::entry_edited_to(&b), vec![v(&b)]),
            // The pTDH row (P65 section 3).
            (keys::ptdh_scope(&a), vec![v(&a)]),
            (keys::ptdh_grant(&b), vec![v(&b)]),
            (keys::ptdh_grant_at(&a, 3), vec![v(&a), n(3)]),
            (keys::ptdh_by_grantee(2, &b, &c), vec![n(2), v(&b), v(&c)]),
            (keys::ptdh_out(&a, 6, &b), vec![v(&a), n(6), v(&b)]),
            (keys::ptdh_in(1, &a, 7, &c), vec![n(1), v(&a), n(7), v(&c)]),
            (keys::ptdh_holder(2, &b), vec![n(2), v(&b)]),
            (keys::ptdh_narrow_at(&a, 5), vec![v(&a), n(5)]),
            (keys::ptdh_list(2, 20_770, 4), vec![n(2), n(20_770), n(4)]),
            (keys::ptdh_list_count(1, 20_771), vec![n(1), n(20_771)]),
            (keys::ptdh_grantor_at(8), vec![n(8)]),
            (keys::ptdh_scan(), vec![]),
            (keys::ptdh_reduce(), vec![]),
            (keys::lent_cut(), vec![]),
            (keys::lent_cut_at(9), vec![n(9)]),
            // The profile statements (D192).
            (keys::statement(&a, &c), vec![v(&a), v(&c)]),
            // The identity merges' queue (P61, rule version 10).
            (keys::merge_due_at(9), vec![n(9)]),
            (keys::merge_due_queue(), vec![]),
            // The AI row (P61 1.17).
            (keys::provider(&a), vec![v(&a)]),
            (keys::serving_key(&a, 65_534), vec![v(&a), n(65_534)]),
            (keys::champion_anchor(12_345, &a), vec![n(3), n(12_345), v(&a), n(65_535)]),
            (keys::serving_key_owner(&c), vec![v(&c)]),
            // Rule version 12 (catalogue F.1).
            (keys::asset_meta(&a), vec![v(&a)]),
            // Rule version 12 (catalogue NF1.2).
            (keys::collection(&a), vec![v(&a)]),
            (keys::work(&a), vec![v(&a)]),
            (keys::holding(&a, 3, &c), vec![v(&a), n(3), v(&c)]),
            (keys::nft_class(&a, 3), vec![v(&a), n(3)]),
            (keys::unit(&a, 3, 9), vec![v(&a), n(3), n(9)]),
            (keys::blob(&a), vec![v(&a)]),
            (keys::blob_chunk(&a, 7), vec![v(&a), n(7)]),
            (keys::nft_count(4, &a, 0), vec![n(4), v(&a), n(0)]),
            (keys::blob_at(&a, 1), vec![v(&a), n(1)]),
            (keys::nft_script_set(&a), vec![v(&a)]),
            (keys::nft_machine(&a), vec![v(&a)]),
            (keys::nft_cons_event(&a, 1), vec![v(&a), n(1)]),
            (keys::nft_attestation(&a), vec![v(&a)]),
            (keys::nft_attest_list(1, &a, 1), vec![n(1), v(&a), n(1)]),
            (keys::nft_attest_by(&a, &a, 1), vec![v(&a), v(&a), n(1)]),
            (keys::nft_catalogue(&a, &a), vec![v(&a), v(&a)]),
            (keys::nft_catalogue_at(&a, 1), vec![v(&a), n(1)]),
            (keys::unit_hold(&a), vec![v(&a)]),
            (keys::loan_clock(&a), vec![v(&a)]),
            (keys::pending_transfer_quantity(&a, 3, &b), vec![v(&a), n(3), v(&b)]),
            (keys::loan_prior_owner(&a, 2), vec![v(&a), n(2)]),
            (keys::class_terms(&a, 3), vec![v(&a), n(3)]),
            (keys::compose(&a), vec![v(&a)]),
            (keys::recipe(&a, 2), vec![v(&a), n(2)]),
            (keys::citations(&a), vec![v(&a)]),
            (keys::wallet_pool_collection(&a), vec![v(&a)]),
            (keys::wallet_holding_book(&a, 3, &a), vec![v(&a), n(3), v(&a)]),
            (keys::attestor_set(&a), vec![v(&a)]),
            (keys::class_world(&a, 3), vec![v(&a), n(3)]),
            (keys::custody(&a, 3, 9), vec![v(&a), n(3), n(9)]),
            (keys::unit_rights(&a, 3, 9), vec![v(&a), n(3), n(9)]),
            (keys::covenant(&a), vec![v(&a)]),
            (keys::receipt(&a), vec![v(&a)]),
            (keys::receipt_count(2, &c), vec![n(2), v(&c)]),
            (keys::split(&a, 2), vec![v(&a), n(2)]),
            (keys::owned(2, &a, &c), vec![n(2), v(&a), v(&c)]),
            (keys::original_seal(&a, &c), vec![v(&a), v(&c)]),
            (keys::order(&a), vec![v(&a)]),
            (keys::maker_orders(&c), vec![v(&c)]),
            (keys::sale(&a, 3), vec![v(&a), n(3)]),
            (keys::open_sales(&a), vec![v(&a)]),
            (keys::fill(&a, &c), vec![v(&a), v(&c)]),
            (keys::fill_list(), vec![]),
            (keys::fill_list_at(7), vec![n(7)]),
            // Rule version 18's content changes.
            (keys::standing(&a, 4, 2), vec![v(&a), n(4), n(2)]),
            (keys::content_version(&a, 9), vec![v(&a), n(9)]),
            (keys::holding_version(&a, 3, &c), vec![v(&a), n(3), v(&c)]),
            (keys::care(&a), vec![v(&a)]),
            // Rule version 19's pools (P61 "Pools").
            (keys::pool(&a), vec![v(&a)]),
            (keys::pool_pair(&a, &b, 30), vec![v(&a), v(&b), n(30)]),
            (keys::swap(&a, &b), vec![v(&a), v(&b)]),
            (keys::swap_list(), vec![]),
            (keys::swap_list_at(4), vec![n(4)]),
            // The model list (6529 AI's part A).
            (keys::model_entry(&a), vec![v(&a)]),
            // 6529 AI's paid channels (rule version 15).
            (keys::channel(&a), vec![v(&a)]),
            (keys::channel_commitment(&a, &b), vec![v(&a), v(&b)]),
            (keys::wallet_commitment(&a, &b), vec![v(&a), v(&b)]),
            (keys::payer_conversion(), vec![]),
            (keys::halt_clock(), vec![]),
            (keys::provider_bond(&a, &b), vec![v(&a), v(&b)]),
            (keys::channel_pay_keys(&a, &b), vec![v(&a), v(&b)]),
            (keys::payment_retire_head(), vec![]),
            (keys::payment_retire_link(0x1215, &b), vec![n(0x1215), v(&b)]),
            (keys::redeemed_ticket(&a, &b), vec![v(&a), v(&b)]),
            (keys::deposit_escrow(&a, &b), vec![v(&a), v(&b)]),
            // Founder-run champions (rule version 17).
            (keys::runner_opt_in(&a, &b), vec![v(&a), v(&b)]),
            (keys::watcher(&a, &b), vec![v(&a), v(&b)]),
            (keys::executor(&a, &b), vec![v(&a), v(&b)]),
            (keys::mandate(&a), vec![v(&a)]),
            (keys::founder_resignation(&a), vec![v(&a)]),
            (keys::champion(&a), vec![v(&a)]),
            (keys::champion_store(&a, 3), vec![v(&a), n(3)]),
            (keys::champion_at(7), vec![n(7)]),
            (keys::champion_scan(), vec![]),
            (keys::champion_release(&a), vec![v(&a)]),
            (keys::champion_term_key(&a, 5), vec![v(&a), n(5)]),
            (keys::champion_list_last(&a), vec![v(&a)]),
            // Rule version 13's eleven (group 0x0E).
            (keys::eth_header(7), vec![n(0), n(7)]),
            (keys::eth_input(), vec![n(0)]),
            (keys::eth_step(&a), vec![v(&a)]),
            (keys::eth_account(7, &addr), vec![n(7), v(&addr)]),
            (keys::eth_slot(7, &addr, &b), vec![n(7), v(&addr), v(&b)]),
            (keys::eth_log(7, 3, 4), vec![n(7), n(3), n(4)]),
            (keys::eth_leaf(&addr, 7, 3, 4), vec![v(&addr), n(7), n(3), n(4)]),
            (keys::eth_tally(7, 5, &c), vec![n(7), n(5), v(&c)]),
            (keys::eth_round(7, 5), vec![n(7), n(5)]),
            (keys::eth_root_at(7, 5, 1), vec![n(7), n(5), n(1)]),
            (keys::eth_clean(), vec![]),
            // Private groups.
            (keys::private_group(&a), vec![v(&a)]),
            (keys::key_epoch(&a, 3), vec![v(&a), n(3)]),
            (keys::proposal_entry(&a, 3, 7), vec![v(&a), n(3), n(7)]),
            (keys::wave_group(&b), vec![v(&b)]),
            (keys::group_mark(&a, &b), vec![v(&a), v(&b)]),
            // Rule version 18's eleven (groups 0x0E, 0x0F and 0x16).
            (keys::eth_line(7), vec![n(7)]),
            (keys::eth_line_of(&addr), vec![v(&addr)]),
            (keys::eth_deliver(), vec![]),
            (keys::outbox_entry(9), vec![n(9)]),
            (keys::outbox_state(), vec![]),
            (keys::outbox_register(2), vec![n(2)]),
            (keys::bridge_line(&a), vec![v(&a)]),
            (keys::bridge_transfer(4), vec![n(4)]),
            (keys::bridge_contract(&b), vec![v(&b)]),
            (keys::bridge_state(), vec![]),
            (keys::bridge_skip(&c, 0, 6), vec![v(&c), n(0), n(6)]),
            (keys::outbound_authorization(&c), vec![v(&c)]),
            // Rule version 18's decision export and delivery jobs (P61 1.31).
            (keys::result_export(&a), vec![v(&a)]),
            (keys::entry_jobs(9), vec![n(9)]),
            (keys::delivery_job(&b), vec![v(&b)]),
            (keys::hash_lock(&b), vec![v(&b)]),
            (keys::st_retirement(), vec![]),
            (keys::st_standing_pay(&b), vec![v(&b)]),
            (keys::st_seat(&b, 3), vec![v(&b), n(3)]),
            (keys::st_seat_of(&b, &b), vec![v(&b), v(&b)]),
            (keys::st_store(&b), vec![v(&b)]),
            (keys::st_store_holding(&b, &b), vec![v(&b), v(&b)]),
            (keys::st_day_seeds(3), vec![n(3)]),
            (keys::st_seed_cursor(), vec![]),
            (keys::st_proven_day(&b, 3), vec![v(&b), n(3)]),
            (keys::st_participant(&b, 3), vec![v(&b), n(3)]),
            (keys::st_participant_of(&b, &b), vec![v(&b), v(&b)]),
            (keys::st_store_create_receipt(&a), vec![v(&a)]),
            (keys::personal_lock(&b), vec![v(&b)]),
            (keys::switch_jobs(), vec![]),
        ];
        let d = keys::DelegationKey {
            scope: 2,
            holder: a,
            collection: [5; 20],
            delegate: addr,
            use_case: 17,
            all_tokens: 0,
            token_id: c,
        };
        let cases = cases.into_iter().chain([
            (d.record(), vec![n(2), v(&a), v(&[5; 20]), v(&addr), n(17), n(0), v(&c)]),
            (d.by_delegate(), vec![v(&addr), n(2), v(&a), v(&[5; 20]), n(17), n(0), v(&c)]),
            (d.by_collection(), vec![v(&[5; 20]), n(2), v(&a), v(&addr), n(17), n(0), v(&c)]),
        ]);
        let mut seen = std::collections::BTreeSet::new();
        for (built, fields) in cases {
            let id = family_of(&built).unwrap();
            assert!(seen.insert(id), "0x{id:04X} twice");
            assert_eq!(encode_key(id, fields.clone()), Ok(built.clone()), "0x{id:04X}");
            assert_eq!(decode_key(&built), Ok((id, fields)), "0x{id:04X}");
        }
        assert_eq!(seen.len(), families().len(), "a builder for every family");
    }

    /// Founder-run champions (rule version 17): a champion's
    /// Principal at schemaVersion 2, version 1's fields and `flags`, decodes
    /// only through `decode_value_in`, and a version 1 Principal decodes
    /// and re-encodes byte for byte as before, refused at version 2.
    #[test]
    fn a_champions_principal_is_version_2_and_every_other_stays_version_1() {
        let one = vec![
            Value::Uint(1),
            Value::Uint(1),
            Value::Uint(9),
            Value::Bytes(vec![7; 20]),
            Value::Str("abc".into()),
            Value::Uint(4),
            Value::Uint(2),
            Value::Uint(3),
            Value::Uint(1),
            Value::Uint(20_769),
            // An absent `mergedInto` reads as its zero.
            Value::Bytes(vec![0; 32]),
            Value::List(vec![]),
        ];
        let v1 = encode_value(f::PRINCIPAL, one.clone()).unwrap();
        assert_eq!(&v1[..4], &[0x01, 0x01, 0x00, 0x01], "family 0x0101, schemaVersion 1");
        assert_eq!(decode_value(f::PRINCIPAL, &v1), Ok(one.clone()));
        assert_eq!(encode_value(f::PRINCIPAL, decode_value(f::PRINCIPAL, &v1).unwrap()), Ok(v1.clone()));
        assert_eq!(decode_value_in(f::PRINCIPAL, &v1), Err(RecordError::Header), "no later form at version 1");
        let two: Vec<Value> = one.iter().cloned().chain([Value::Uint(1)]).collect();
        let v2 = encode_value_in(f::PRINCIPAL, 2, two.clone()).unwrap();
        assert_eq!(&v2[..4], &[0x01, 0x01, 0x00, 0x02], "schemaVersion 2");
        assert_eq!(&v2[4..v2.len() - 1], &v1[4..], "version 1's fields, then one byte");
        assert_eq!(v2.last(), Some(&1));
        assert_eq!(decode_value_in(f::PRINCIPAL, &v2), Ok((2, two)));
        assert_eq!(decode_value(f::PRINCIPAL, &v2), Err(RecordError::Header), "version 1's reader refuses it");
        assert_eq!(encode_value_in(f::PRINCIPAL, 3, one.clone()), Err(RecordError::Header), "no version 3");
        assert!(encode_value_in(f::PRINCIPAL, 2, one).is_err(), "version 2 needs its flags");
    }

    /// Founder-run champions (rule version 17): a champion's
    /// wallet's Receivable at schemaVersion 2 carries one `flags` byte;
    /// every other Receivable is the version 1 presence record, which still
    /// decodes and re-encodes byte for byte.
    #[test]
    fn a_champions_wallets_receivable_is_version_2_and_every_other_stays_version_1() {
        let v1 = encode_value(f::RECEIVABLE, vec![]).unwrap();
        assert_eq!(v1, [0x09, 0x04, 0x00, 0x01], "family 0x0904, schemaVersion 1, no fields");
        assert_eq!(decode_value(f::RECEIVABLE, &v1), Ok(vec![]));
        assert_eq!(encode_value(f::RECEIVABLE, decode_value(f::RECEIVABLE, &v1).unwrap()), Ok(v1.clone()));
        assert!(is_stored(f::RECEIVABLE, &[]).unwrap(), "a presence record");
        let flags = Value::Uint(1);
        let v2 = encode_value_in(f::RECEIVABLE, 2, vec![flags.clone()]).unwrap();
        assert_eq!(v2, [0x09, 0x04, 0x00, 0x02, 0x01], "schemaVersion 2, then the flags byte");
        assert_eq!(decode_value_in(f::RECEIVABLE, &v2), Ok((2, vec![flags])));
        assert!(encode_value_in(f::RECEIVABLE, 2, vec![]).is_err(), "version 2 needs its flags");
        assert_eq!(decode_value(f::RECEIVABLE, &v2), Err(RecordError::Header), "version 1's reader refuses it");
        assert_eq!(decode_value_in(f::RECEIVABLE, &v1), Err(RecordError::Header));
    }

    /// A version 2 Principal or Receivable whose `flags` are 0 or set a bit
    /// no rule defines is malformed (0x0101), refused as a value that
    /// doesn't decode, both ways: the reader refuses its bytes and no
    /// writer can write it. Principal's bits 0 and 1 and Receivable's bits 0
    /// and 1 pass, bit 1 rule version 18's APPROVAL_SIGNER, a contract
    /// wallet's `09 04 00 02 02`.
    #[test]
    fn a_flagged_value_with_flags_0_or_an_undefined_bit_is_malformed() {
        let malformed = RecordError::Decode(chain_tx::codes::MALFORMED);
        for flags in [0u8, 4, 5, 0x80] {
            let raw = vec![0x09, 0x04, 0x00, 0x02, flags];
            assert_eq!(decode_value_in(f::RECEIVABLE, &raw), Err(malformed.clone()), "Receivable flags {flags}");
            let fields = vec![Value::Uint(u128::from(flags))];
            assert_eq!(encode_value_in(f::RECEIVABLE, 2, fields), Err(malformed.clone()), "Receivable flags {flags}");
        }
        for flags in [1u8, 2, 3] {
            let ok = [0x09, 0x04, 0x00, 0x02, flags];
            assert_eq!(decode_value_in(f::RECEIVABLE, &ok), Ok((2, vec![Value::Uint(u128::from(flags))])));
            assert_eq!(encode_value_in(f::RECEIVABLE, 2, vec![Value::Uint(u128::from(flags))]), Ok(ok.to_vec()));
        }
        let fields = zero_value(f::PRINCIPAL).unwrap();
        let with = |flags: u8| fields.iter().cloned().chain([Value::Uint(u128::from(flags))]).collect::<Vec<_>>();
        for flags in [1u8, 2, 3] {
            let raw = encode_value_in(f::PRINCIPAL, 2, with(flags)).unwrap();
            assert_eq!(decode_value_in(f::PRINCIPAL, &raw), Ok((2, with(flags))), "Principal flags {flags}");
        }
        let good = encode_value_in(f::PRINCIPAL, 2, with(1)).unwrap();
        for flags in [0u8, 4, 7, 0x80] {
            assert_eq!(
                encode_value_in(f::PRINCIPAL, 2, with(flags)),
                Err(malformed.clone()),
                "Principal flags {flags}"
            );
            let mut raw = good.clone();
            *raw.last_mut().unwrap() = flags;
            assert_eq!(decode_value_in(f::PRINCIPAL, &raw), Err(malformed.clone()), "Principal flags {flags}");
        }
    }

    /// P61, identity merges (rule version 10): MergeWork's two forms in one
    /// family. The singleton's key, two bytes, takes 5.7's six fields; the
    /// keyed one's, `into` after the family, the eleven of the section, and
    /// a key that fits neither is refused under the first.
    #[test]
    fn merge_work_has_two_forms_by_its_key() {
        use crate::state::State;
        let (single, keyed) = (keys::merge_work(), keys::merge_work_of(&[0xa1; 32]));
        assert_eq!((single.len(), keyed.len()), (2, 34));
        assert_eq!(family_at(&single).map(|d| d.value_fields().len()), Ok(6));
        let d = family_at(&keyed).unwrap();
        assert_eq!((d.name, d.id, d.key_fields().len(), d.value_fields().len()), ("MergeWork", f::MERGE_WORK, 1, 12));
        let names: Vec<&str> = d.value_fields().iter().map(|(n, _)| *n).collect();
        assert_eq!(
            names,
            [
                "from",
                "into",
                "day",
                "stage",
                "matter",
                "next",
                "duePlace",
                "mergeId",
                "unitFee",
                "unitsPaid",
                "reservePayer",
                "reserveAsset"
            ]
        );
        assert_eq!(second_forms_of().len(), 1);
        assert_eq!(decode_key(&keyed), Ok((f::MERGE_WORK, vec![Value::Bytes(vec![0xa1; 32])])));
        assert_eq!(decode_key(&single), Ok((f::MERGE_WORK, vec![])));
        let mut bad = keyed.clone();
        bad.push(0);
        assert!(decode_key(&bad).is_err(), "35 bytes fit neither form");
        // A record of each form round-trips; an all-zero one is absent.
        let mut s = State::new();
        let fields = vec![
            Value::Bytes(vec![0xb2; 32]),
            Value::Bytes(vec![0xa1; 32]),
            Value::Uint(9),
            Value::Uint(2),
            Value::Uint(0),
            Value::Uint(0),
            Value::Uint(0),
            Value::Bytes(vec![0x5f; 32]),
            Value::Uint(400_000_000_000_000),
            Value::Uint(102),
            Value::Bytes(vec![0xea; 20]),
            Value::Bytes(vec![0x6a; 32]),
        ];
        write(&mut s, &keyed, fields.clone()).unwrap();
        assert_eq!(read(&s, &keyed), Ok(fields.clone()));
        let stored = s.get(&keyed).unwrap().unwrap();
        // 5.4's size: a key of 34, a value of 4 + 194, and 64: 296 bytes.
        assert_eq!(keyed.len() + stored.len() + 64, 296);
        assert_eq!(decode_value_at(&keyed, &stored), Ok(fields.clone()));
        assert!(decode_value(f::MERGE_WORK, &stored).is_err(), "the first form does not read the keyed value");
        assert_eq!(read(&s, &single).map(|v| v.len()), Ok(6), "an absent singleton reads as six zeros");
        assert_eq!(read(&s, &keys::merge_work_of(&[3; 32])).map(|v| v.len()), Ok(12));
        let zero = read(&State::new(), &keyed).unwrap();
        write(&mut s, &keyed, zero).unwrap();
        assert_eq!(s.get(&keyed).unwrap(), None, "all zero deletes it");
    }

    /// The AI row's record sizes (P61 1.17): a Provider value is 85 bytes
    /// with no document and one 8-byte contact, 239 at PROVIDER_REGISTER's
    /// most (a 37-byte Cid, three 39-byte onion contacts, `keys` empty) and
    /// 359 with 60 keys; its key 34, so 337 and 457 bytes of state. A
    /// ServingKey is 152 bytes of state and a ServingKeyOwner 136.
    #[test]
    fn the_ai_rows_record_sizes() {
        let n = |x: u128| Value::Uint(x);
        let b = |x: &[u8]| Value::Bytes(x.to_vec());
        let provider = |cid: usize, contacts: Vec<Vec<u8>>, keys: u16| {
            vec![
                n(1),
                n(1),
                n(3),
                n(1),
                b(&vec![1; cid]),
                b(&[if cid == 0 { 0 } else { 2 }; 32]),
                Value::List(contacts.into_iter().map(Value::Bytes).collect()),
                n(0),
                n(1_797_330_930_000),
                n(u128::from(keys)),
                Value::List((0..keys).map(|k| n(u128::from(k))).collect()),
            ]
        };
        let f = keys::family::PROVIDER;
        let size = |id: u16, k: Vec<u8>, v: Vec<Value>| k.len() + encode_value(id, v).unwrap().len() + 64;
        let key = keys::provider(&[7; 32]);
        assert_eq!(encode_value(f, provider(0, vec![vec![4; 8]], 0)).unwrap().len(), 85);
        assert_eq!(encode_value(f, provider(37, vec![vec![0xbd; 39]; 3], 0)).unwrap().len(), 239);
        assert_eq!(size(f, key.clone(), provider(37, vec![vec![0xbd; 39]; 3], 0)), 337);
        assert_eq!(size(f, key, provider(37, vec![vec![0xbd; 39]; 3], 60)), 457);
        assert!(encode_value(f, provider(0, vec![vec![4; 8]], 61)).is_err(), "61 keys");
        assert!(encode_value(f, provider(65, vec![vec![4; 8]], 0)).is_err(), "a 65-byte docCid");
        assert!(encode_value(f, provider(0, vec![vec![4; 8]; 4], 0)).is_err(), "four contacts");
        let sk = keys::family::SERVING_KEY;
        assert_eq!(size(sk, keys::serving_key(&[7; 32], 3), vec![b(&[1; 32]), n(1), n(0)]), 152);
        let o = keys::family::SERVING_KEY_OWNER;
        assert_eq!(size(o, keys::serving_key_owner(&[1; 32]), vec![b(&[7; 32]), n(3)]), 136);
    }

    /// The decision export's and the delivery jobs' record sizes with 4.1's
    /// 64 bytes (P61 1.31, "The records", the draft rules, lines 15455-15456 at
    /// the reference): ResultExport 111, DeliveryJob 243, EntryJobs
    /// 114 with one job and 210 with four. A fifth job doesn't fit. And the
    /// switch's SwitchJobs, 78.
    #[test]
    fn the_delivery_jobs_record_sizes() {
        let n = |x: u128| Value::Uint(x);
        let b = |x: &[u8]| Value::Bytes(x.to_vec());
        let size = |id: u16, k: Vec<u8>, v: Vec<Value>| k.len() + encode_value(id, v).unwrap().len() + 64;
        let f = keys::family::RESULT_EXPORT;
        assert_eq!(size(f, keys::result_export(&[7; 32]), vec![n(u128::from(u64::MAX)), n(1)]), 111);
        let job = vec![
            n(9),
            b(&[0xA1; 20]),
            b(&[3; 32]),
            n(1),
            n(21 * 10u128.pow(27)),
            n(7_776_000),
            n(2),
            b(&[0xB2; 20]),
            n(21 * 10u128.pow(27)),
            n(1_800_000_000_000),
        ];
        assert_eq!(size(keys::family::DELIVERY_JOB, keys::delivery_job(&[8; 32]), job), 243);
        let jobs = |k: usize| vec![Value::List((0..k).map(|i| b(&[i as u8; 32])).collect())];
        let e = keys::family::ENTRY_JOBS;
        assert_eq!(size(e, keys::entry_jobs(9), jobs(1)), 114);
        assert_eq!(size(e, keys::entry_jobs(9), jobs(4)), 210);
        assert!(encode_value(e, jobs(5)).is_err(), "five jobs");
        // The switch's SwitchJobs, 78 bytes (the draft rules).
        assert_eq!(size(keys::family::SWITCH_JOBS, keys::switch_jobs(), vec![n(u128::from(u64::MAX))]), 78);
    }

    /// The network account and the Main Stage (rule version 19, "The
    /// records" and the prices' new state, the draft rules, lines 30241-30284 and
    /// :30500-30503): NetworkVotes and MainStage are
    /// App families. NetworkVotes holds ceil(keys / 8) bytes: 1,831 bytes of
    /// new state at 13,796 keys and 4,106 at 32,000, whose value of 4,008
    /// fits 4.1's 4,096, and a 4,001st byte is refused. Bits all clear are
    /// stored, not taken for the zero value. MainStage is 102 bytes, and its
    /// zero value deletes it. A NETWORK Proposal at schemaVersion 2, its
    /// action 32 bytes, one WeightSum and no marks, is 292 bytes, 390 of new
    /// state.
    #[test]
    fn the_network_accounts_families() {
        let n = |x: u128| Value::Uint(x);
        let b = |x: &[u8]| Value::Bytes(x.to_vec());
        let size = |id: u16, k: Vec<u8>, v: Vec<Value>| k.len() + encode_value(id, v).unwrap().len() + 64;
        let (votes, stage) = (keys::family::NETWORK_VOTES, keys::family::MAIN_STAGE);
        assert_eq!(family(votes).map(|d| (d.name, d.class)), Ok(("NetworkVotes", RootClass::App)));
        assert_eq!(family(stage).map(|d| (d.name, d.class)), Ok(("MainStage", RootClass::App)));
        let bits = |keys: usize| vec![b(&vec![0; keys.div_ceil(8)])];
        let k = keys::network_votes(&[4; 32]);
        assert_eq!(size(votes, k.clone(), bits(13_796)), 1_831);
        assert_eq!(size(votes, k.clone(), bits(32_000)), 4_106);
        assert_eq!(encode_value(votes, bits(32_000)).unwrap().len(), 4_008);
        assert!(encode_value(votes, vec![b(&[0; 4_001])]).is_err(), "a 4,001st byte");
        assert_eq!(is_stored(votes, &bits(1)), Ok(true), "a byte of clear bits is stored");
        assert_eq!(is_stored(votes, &[b(&[])]), Ok(false));
        assert_eq!(size(stage, keys::main_stage(), vec![b(&[9; 32])]), 102);
        assert_eq!(is_stored(stage, &[b(&[0; 32])]), Ok(false), "no Main Stage is no record");
        let w = |x: u8| b(&[x; 32]);
        let proposal = vec![
            w(1),
            w(2),
            n(19),
            n(0x0D08),
            n(1),
            w(3),
            b(&[4; 32]),
            n(0),
            w(5),
            n(20_480),
            w(6),
            n(1_000),
            n(8),
            n(1),
            n(2),
            n(0),
            n(1),
            n(0),
            Value::List(vec![Value::Struct(vec![n(0), n(0)])]),
            n(0),
            n(850),
            Value::List(vec![]),
        ];
        let v = encode_value_in(keys::family::PROPOSAL, 2, proposal).unwrap();
        assert_eq!((v.len(), keys::proposal(&[7; 32]).len() + v.len() + 64), (292, 390));
    }

    /// Messaging devices' MlsDevice (P61 "Messaging devices and records",
    /// its records and "Value sizes"): key and value fields as the section
    /// lays them out, its value at the CE maxima 3,269 bytes and its state
    /// record 3,399 by 5.4's size, `chain_tx::mls_devices`' bound. A fifth
    /// suite, a KeyPackage of 3,073 bytes or an inbox of 129 doesn't fit.
    #[test]
    fn the_messaging_devices_family() {
        let names = |f: &Fields| f.iter().map(|(n, t)| format!("{n}:{}", type_name(t))).collect::<Vec<_>>();
        let d = family(keys::family::MLS_DEVICE).unwrap();
        assert_eq!((d.id, d.name, d.class), (0x0205, "MlsDevice", RootClass::App));
        assert_eq!(names(d.key_fields()), ["principalId:bytes32", "keyId:bytes32"]);
        assert_eq!(
            names(d.value_fields()),
            [
                "version:uint32",
                "mlsSigKey:bytes32",
                "suites:set<uint16><=4",
                "lastResortKP:bytes<=3072",
                "inbox:bytes<=128",
                "expiresAt:uint64",
                "status:uint8"
            ]
        );
        let b = |n: usize, x: u8| Value::Bytes(vec![x; n]);
        let value = |suites: u128, kp: usize, inbox: usize| {
            vec![
                Value::Uint(u128::from(u32::MAX)),
                b(32, 1),
                Value::List((1..=suites).map(Value::Uint).collect()),
                b(kp, 2),
                b(inbox, 3),
                Value::Uint(u128::from(u64::MAX)),
                Value::Uint(1),
            ]
        };
        let f = keys::family::MLS_DEVICE;
        let key = keys::mls_device(&[0xa; 32], &[0xb; 32]);
        let most = encode_value(f, value(4, 3_072, 128)).unwrap();
        assert_eq!((key.len(), most.len()), (66, 3_269));
        assert_eq!(most.len() as u64, chain_tx::mls_devices::VALUE_MAX_BYTES);
        assert_eq!((key.len() + most.len() + 64) as u64, chain_tx::mls_devices::RECORD_MAX_BYTES);
        assert!(encode_value(f, value(5, 3_072, 128)).is_err(), "five suites");
        assert!(encode_value(f, value(4, 3_073, 128)).is_err(), "a 3,073-byte KeyPackage");
        assert!(encode_value(f, value(4, 3_072, 129)).is_err(), "a 129-byte inbox");
    }

    /// The model list's record sizes (6529 AI's part A): a ModelEntry value
    /// is 220 bytes with no files, 257 with a 37-byte `filesCid` and the
    /// 36-byte raw `manifestCid`; its key 34, so at most 355 bytes of
    /// state, and 502 with an AuditRef of four proof kinds. Two AuditRefs
    /// or five proof kinds don't fit.
    #[test]
    fn the_model_lists_record_sizes() {
        let n = |x: u128| Value::Uint(x);
        let b = |x: &[u8]| Value::Bytes(x.to_vec());
        let audit_ref = |kinds: usize| {
            Value::Struct(vec![
                b(&[1; 32]),
                b(&[2; 32]),
                b(&[3; 32]),
                n(1),
                b(&[4; 32]),
                n(1_024),
                n(1),
                Value::List(vec![n(1); kinds]),
            ])
        };
        let entry = |files: usize, refs: Vec<Value>| {
            vec![
                b(&[7; 32]),
                n(1),
                n(1),
                n(1),
                n(1),
                b(&vec![1; files]),
                n(u128::from(files != 0) * 2),
                b(&[if files == 0 { 0 } else { 2 }; 32]),
                n(u128::from(files != 0) * 2_497_281_344),
                n(1),
                n(1),
                n(1),
                n(1),
                b(&[3; 36]),
                b(&[4; 32]),
                b(&[0; 32]),
                n(0),
                Value::List(refs),
                n(1_799_415_540_000),
                n(0),
            ]
        };
        let f = keys::family::MODEL_ENTRY;
        let key = keys::model_entry(&[9; 32]);
        let size = |v: Vec<Value>| key.len() + encode_value(f, v).unwrap().len() + 64;
        assert_eq!(encode_value(f, entry(0, vec![])).unwrap().len(), 220);
        assert_eq!(encode_value(f, entry(37, vec![])).unwrap().len(), 257);
        assert_eq!(size(entry(37, vec![])), 355);
        assert_eq!(size(entry(37, vec![audit_ref(4)])), 502);
        assert!(encode_value(f, entry(37, vec![audit_ref(1), audit_ref(1)])).is_err(), "two AuditRefs");
        assert!(encode_value(f, entry(37, vec![audit_ref(5)])).is_err(), "five proof kinds");
        assert!(encode_value(f, entry(65, vec![])).is_err(), "a 65-byte filesCid");
    }

    /// Rule version 18's content changes' four (P61 "6529 NFT content
    /// changes: rule version 18", its records): each record's size by 5.4's
    /// rule, its key, its value and 64 bytes, is the figure chain-tx prices
    /// (`work::nft`), a ContentVersion's Cid adding its length (its
    /// four-byte length prefix is in the fixed figure); a Cid past 64 bytes
    /// is refused. An all-zero record is absent, so a version 1
    /// HoldingVersion is never stored.
    #[test]
    fn the_content_changes_record_sizes() {
        use chain_tx::work::nft as price;
        let (a, c) = ([1u8; 32], [3u8; 32]);
        let (b, n) = (|x: &[u8]| Value::Bytes(x.to_vec()), Value::Uint);
        let size = |key: Vec<u8>, fields: Vec<Value>| {
            let id = keys::family_of(&key).unwrap();
            (key.len() + encode_value(id, fields).unwrap().len() + 64) as u64
        };
        assert_eq!(size(keys::standing(&a, 4, 0), vec![n(9), b(&c)]), price::STANDING_BYTES);
        let version = |cid: usize| vec![b(&a), b(&a), b(&vec![7; cid]), b(&c), b(&c), n(9)];
        assert_eq!(size(keys::content_version(&a, 2), version(0)), price::CONTENT_VERSION_BYTES);
        assert_eq!(size(keys::content_version(&a, 2), version(37)), price::CONTENT_VERSION_BYTES + 37);
        assert_eq!(size(keys::content_version(&a, 64), version(64)), price::CONTENT_VERSION_BYTES + 64);
        assert!(encode_value(f::CONTENT_VERSION, version(65)).is_err(), "a 65-byte Cid");
        assert_eq!(size(keys::holding_version(&a, 1, &c), vec![n(2)]), price::HOLDING_VERSION_BYTES);
        let care = |offers| vec![n(0), n(0), n(0), n(0), n(0), n(0), n(0), n(0), n(offers), n(0)];
        assert_eq!(size(keys::care(&a), care(1)), price::CARE_BYTES);
        assert_eq!(is_stored(f::HOLDING_VERSION, &[n(0)]), Ok(false));
        assert_eq!(is_stored(f::CARE, &care(0)), Ok(false));
        assert_eq!(is_stored(f::CARE, &care(1)), Ok(true));
        let names = |id: u16| family(id).unwrap().value_fields().iter().map(|(x, _)| *x).collect::<Vec<_>>();
        assert_eq!(names(f::CARE)[8], "offers");
        assert_eq!(names(f::STANDING), ["endsMs", "actWallet"]);
    }

    #[test]
    fn decision_and_entry_extensions_keep_their_version_one_prefix() {
        for (id, field, suffix) in [
            (f::DECISION, Value::Bool(false), vec![0]),
            (f::DECISION, Value::Bool(true), vec![1]),
            (f::ENTRY, Value::Bytes(vec![0x51; 32]), vec![0x51; 32]),
        ] {
            let mut fields = zero_value(id).unwrap();
            let old = encode_value(id, fields.clone()).unwrap();
            assert_eq!(decode_value(id, &old).unwrap(), fields);
            assert!(decode_value_in(id, &old).is_err());
            assert!(encode_value_in(id, 2, fields.clone()).is_err());
            fields.push(field);
            let current = encode_value_in(id, 2, fields.clone()).unwrap();
            let mut expected = old;
            expected[2..4].copy_from_slice(&2u16.to_be_bytes());
            expected.extend(suffix);
            assert_eq!(current, expected);
            assert_eq!(decode_value_in(id, &current), Ok((2, fields)));
            assert!(decode_value(id, &current).is_err());
            assert!(decode_value_in(id, &current[..current.len() - 1]).is_err());
            expected.push(0);
            assert!(decode_value_in(id, &expected).is_err());
        }
    }
}
