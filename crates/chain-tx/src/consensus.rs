//! CHAIN-SPEC section 8's pure parts that chain-tx holds (the network
//! draft A): the bounds 3.2 checks section 8's values against, a
//! validator key's possession-proof digest for the one authorization
//! (8.1), the Participation bits a block's votes set (8.3), the
//! authorization's `authVersion` rule (8.1's check 7), and the block
//! items' CE codecs and digests: the AUTH item's Authorization and its
//! EIP-712 digest, the signed ChainVote and `voteDigest`, the VOTES item
//! and the network's CommitteeAggregate, the FAULTS item's evidence, and
//! the genesis RosterFile with its own rules (8.1, 8.3, 8.5). The checks of a
//! block's VOTES, AUTH and FAULTS sections, the roster and finality, which
//! read state, are chain-exec's; their result codes are in `codes`.
//!
//! Verifying a proof is not here: the node's `keys` crate verifies a BLS
//! signature over any digest (`verify_pop(digest, pop)`), and signing is
//! the node's. What a fault writes (8.5: the accounts it names, their
//! incidents, class S's FaultDay and raise) reads state and is
//! chain-exec's; an account's incident period and its writes are
//! chain-econ's `daily::Incident` (7.2).

use crate::codes::{self, Reject};
use crate::hash::{Abi, B32, ZERO32};
use crate::ids;
use crate::ops::{code, CapabilityGrant, Op};
use crate::schema::{self, Reader, Registry, Ty, Value};

/// The most keys one authorization lists: its CE key list's maximum, so
/// `maxValidatorKeysPerAccount` is at most this (3.2, 8.1).
pub const MAX_AUTH_KEYS: u16 = 64;
/// The committees one slot may have: the bits of a VOTES item's
/// `committees` field (3.2, 8.3).
pub const MAX_COMMITTEES_PER_SLOT: u16 = 16;
/// The members one VOTES item counts at most: its `counts` list's CE
/// maximum, so `committeeCap x maxCommitteesPerSlot` is at most this (3.2,
/// 8.3).
pub const MAX_VOTE_COUNTS: u32 = 4_096;
/// The entries a day's roster holds at most: the bits one Participation
/// record holds, 4,000 bytes (3.2, 4.1, 8.3).
pub const MAX_ROSTER_KEYS: u32 = 32_000;
/// A VOTES item's bytes besides its counts, which take 2 bytes a member
/// (2.4, 8.3).
pub const VOTE_ITEM_FIXED: u64 = 254;
/// An AUTH item's bytes at its largest under rule version 1: 456 fixed
/// (its own 204 and the largest limited key's 252) and 146 a key (8.1).
pub const AUTH_ITEM_FIXED: u64 = 456;
pub const AUTH_ITEM_PER_KEY: u64 = 146;

/// A validator key's keyId, P53 §5.1's: `H("6529.KeyId.v1", uint8 4,
/// bytes32 keccak256(pubkey))` over its 48-byte compressed public key.
pub fn validator_key_id(pubkey: &[u8; 48]) -> B32 {
    ids::key_id(4, pubkey)
}

/// The digest a validator key's possession proof signs for the one
/// authorization (8.1): `H("6529.ChainKeyPoP.v1", bytes32 NETWORK_ID,
/// bytes32 keyId, address wallet)`, under 1.2's PoP DST. It binds
/// NETWORK_ID where P53 §5.1's `popDigest` binds `registryDomain`, under
/// its own tag, so a proof counts on this chain alone and a daily grant's
/// proof never verifies here.
pub fn pop_digest(network_id: &B32, key_id: &B32, wallet: &[u8; 20]) -> B32 {
    Abi::tagged("6529.ChainKeyPoP.v1").bytes32(network_id).bytes32(key_id).address(wallet).hash()
}

/// 8.1's check 7: `authVersion` above the account's ValidatorAuth
/// `authVersion`, `applied`, which reads as 0 when the account has none,
/// so an authorization's is at least 1. Otherwise 0x2C14 AUTH_VERSION,
/// field 3. The caller reads `applied` from state.
pub fn check_auth_version(auth_version: u64, applied: u64) -> Result<(), Reject> {
    if auth_version > applied {
        Ok(())
    } else {
        Err(Reject::field(codes::AUTH_VERSION, 3, 0))
    }
}

// 0x2C2A AUTH_VERSION_FAR (P61 "A contract wallet's delegate: rule
// version 19", "A top to an item's step", proposed): from rule version 19
// an AUTH item's `authVersion` more than `AUTH_VERSION_TOP` above its
// account's. The code is `codes`' own, named in its REGISTRY.
pub use crate::codes::AUTH_VERSION_FAR;
/// 2^32, the most an item's `authVersion` steps above its account's from
/// rule version 19. One item at 2^64 - 1 left an account no later item, a
/// revoke included, so the keys it named stayed named; with the top an
/// account that starts at 0 is 2^32 applied items from the last value.
pub const AUTH_VERSION_TOP: u64 = 1 << 32;

/// Check 7's `authVersion` tests, in their order (8.1). First its first
/// part, `check_auth_version` against `applied`, the account's
/// ValidatorAuth `authVersion`, 0 when it has none (`None`): a kind 2 or
/// a kind 6 (`grant`) for an account with none takes any `authVersion`,
/// 0 included. Then, from rule version 19 (`Rules::wallet_delegates`),
/// the top for kinds 1, 2, 5 and 6: at most `AUTH_VERSION_TOP` above
/// `applied`, a first grant's counted from 0, else 0x2C2A at field 3,
/// which a kind 2's or a kind 6's caller moves to field 2. It follows the
/// first part, so the difference never wraps, and it reads nothing new.
/// The caller makes the rest of check 7 after it: a revoke's NAMED key
/// (0x2C11) and rule version 2's bound on the block (0x2C28), so an item
/// over the top that fails one of those too reports 0x2C2A.
pub fn check_auth_version_under(
    auth_version: u64,
    applied: Option<u64>,
    grant: bool,
    rules: &crate::rules::Rules,
) -> Result<(), Reject> {
    let from = applied.unwrap_or(0);
    if !(grant && applied.is_none()) {
        check_auth_version(auth_version, from)?;
    }
    if rules.wallet_delegates() && auth_version.saturating_sub(from) > AUTH_VERSION_TOP {
        return Err(Reject::field(AUTH_VERSION_FAR, 3, 0));
    }
    Ok(())
}

/// 8.1 step 5: an account is active at the fix's time `t` when its
/// `lastVoteMs` is 1 or more and `lastVoteMs + activeWindowMs >= t`, a sum
/// that subtracts nothing (3.2 bounds the window).
pub fn x_active(last_vote_ms: u64, t: u64, active_window_ms: u64) -> bool {
    last_vote_ms >= 1 && u128::from(last_vote_ms) + u128::from(active_window_ms) >= u128::from(t)
}

/// 8.1 step 1: an account's lease has ended at the lease time `t` when
/// `max(authorizedMs, lastVoteMs) + leaseMs <= t`. The lease time is the
/// slot time of the last block before the fix, the parent of the block
/// that runs it, not the fix's own time: so a gap
/// freezes every lease, and after one longer than `leaseMs` the accounts
/// stay listed. A fix outside a block, as a vector runs it, takes its own
/// slot's start.
pub fn lease_ended(authorized_ms: u64, last_vote_ms: u64, t: u64, lease_ms: u64) -> bool {
    u128::from(authorized_ms.max(last_vote_ms)) + u128::from(lease_ms) <= u128::from(t)
}

/// 2.7: a node takes a release's finalized checkpoint as its start only
/// while the slot time of the checkpoint's block, `checkpoint_ms`, is less
/// than `leaseMs - activeWindowMs` before its clock, 6 days at launch;
/// with an older one it needs a newer release first. After a gap the block
/// is before its epoch's first slot. Measure its age from the block.
/// Accept a checkpoint ahead of the clock. The
/// caller passes the `leaseMs` and `activeWindowMs` in force at the node's
/// clock, as 2.7 says and the reference's `checkpoint_takes` reads them at
/// `slot_at_ms(now_ms)`.
///
/// Assumption: 2.7's restart rule, which refuses a restart only when the
/// node was down for the bound and its start is that old, stays the
/// node's, with its fork-choice store (8.8's `restart_age_ok`); it is not
/// here.
pub fn takes_checkpoint(checkpoint_ms: u64, now_ms: u64, lease_ms: u64, active_window_ms: u64) -> bool {
    let bound = lease_ms.saturating_sub(active_window_ms);
    now_ms.saturating_sub(checkpoint_ms) < bound
}

/// Why Participation bits were refused (8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParticipationError {
    /// A roster of more than 32,000 entries, more than the record holds.
    TooManyEntries,
    /// Bits that are not `ceil(n / 8)` bytes.
    Length,
    /// A bit set at index n or above.
    PastTheRoster,
    /// A roster index at n or above.
    Index,
}

/// The bytes of the Participation bits for a roster of `n` entries:
/// `ceil(n / 8)`.
pub fn participation_len(n: u32) -> usize {
    n.div_ceil(8) as usize
}

/// Whether roster index `i` has its bit set: `(bits[i >> 3] >> (i & 7)) &
/// 1`, least significant bit first, the layout of the protocol crate's
/// cycle-certificate signer bitfield (P53 §7.4). An index past the bits
/// reads as clear.
pub fn participates(bits: &[u8], i: u32) -> bool {
    bits.get((i >> 3) as usize).is_some_and(|b| (b >> (i & 7)) & 1 == 1)
}

/// The record's bits for a roster of `n` entries, checked: `ceil(n / 8)`
/// bytes, every bit at n and above 0, and `n` at most 32,000 (8.3, 4.1).
pub fn check_participation(bits: &[u8], n: u32) -> Result<(), ParticipationError> {
    if n > MAX_ROSTER_KEYS {
        return Err(ParticipationError::TooManyEntries);
    }
    if bits.len() != participation_len(n) {
        return Err(ParticipationError::Length);
    }
    let used = n % 8;
    match bits.last() {
        Some(last) if used != 0 && last >> used != 0 => Err(ParticipationError::PastTheRoster),
        _ => Ok(()),
    }
}

/// Sets roster index `i`'s bit in bits checked for `n` entries, the record
/// a block's first write gives `ceil(n / 8)` zero bytes. Returns whether
/// the member is first included: its bit was clear (8.3). Refused for an
/// index at n or above, with the bits unchanged.
pub fn include(bits: &mut [u8], n: u32, i: u32) -> Result<bool, ParticipationError> {
    check_participation(bits, n)?;
    if i >= n {
        return Err(ParticipationError::Index);
    }
    let first = !participates(bits, i);
    bits[(i >> 3) as usize] |= 1 << (i & 7);
    Ok(first)
}

/// The bits of a roster of `n` entries with `members` set, in the order
/// given; a member twice sets its bit once.
pub fn participation_bits(n: u32, members: impl IntoIterator<Item = u32>) -> Result<Vec<u8>, ParticipationError> {
    if n > MAX_ROSTER_KEYS {
        return Err(ParticipationError::TooManyEntries);
    }
    let mut bits = vec![0u8; participation_len(n)];
    for i in members {
        include(&mut bits, n, i)?;
    }
    Ok(bits)
}

// ------------------------------------------------- the items (8.1, 8.3, 8.5)

/// The kind of an AUTH item that rule version 1 defines: the one
/// authorization (8.1).
pub const AUTH_KIND_AUTHORIZATION: u16 = 1;
/// Rule version 2's AUTH kinds, while the join rules run (8.1,
/// `Rules::grant_join_open`; the draft rules lines
/// 50233-50249): a daily grant joining its account (`GrantAuthorization`)
/// and a rejoin by the account's own NAMED key (`Rejoin`).
pub const AUTH_KIND_GRANT: u16 = 2;
pub const AUTH_KIND_REJOIN: u16 = 3;
/// Rule version 19's AUTH kinds (P61 "A contract wallet's delegate: rule
/// version 19", "A delegate's validator authorization", proposed): a kind
/// 1 (5) or a kind 2 (6) that the wallet's delegate signed, each the
/// earlier kind's fields and `uint64 delegateSeq` after
/// `walletSignature`, `DELEGATE_SEQ_BYTES` more: 212 bytes and 147 with no
/// key and no limited key, 146 more a key. Kind 5 runs from rule version
/// 19 (`Rules::wallet_delegates`), and kind 6 there while the join rules
/// run too. Otherwise each fails 0x2C10 AUTH_KIND, as kind 4 does, which
/// no rule assigns.
pub const AUTH_KIND_BY_DELEGATE: u16 = 5;
pub const AUTH_KIND_GRANT_BY_DELEGATE: u16 = 6;
pub const DELEGATE_SEQ_BYTES: u64 = 8;
/// `delegateSeq`'s detail field in a kind 5, after kind 1's nine; a kind
/// 6's caller moves it to 7, after kind 2's six.
pub const DELEGATE_SEQ_FIELD: u32 = 10;
/// A kind 2 item's bytes: 139 fixed and 146 a key, 65 fewer than a kind 1
/// with no limited key; a kind 3 item's, 166 (vector `grantJoin.sizes`).
pub const GRANT_ITEM_FIXED: u64 = 139;
pub const REJOIN_ITEM_BYTES: u64 = 166;
/// The tag of kind 3's digest, apart from votes and possession proofs.
pub const REJOIN_TAG: &str = "6529.ChainRejoin.v1";
/// The kinds of a FAULTS item rule version 1 defines (8.5): two votes or
/// two proposals prove a fault; foreign keys (3) and a description's part
/// (4) stage what a kind-1 item too large for one item needs (the network
/// draft B).
pub const EVIDENCE_VOTES: u16 = 1;
pub const EVIDENCE_PROPOSALS: u16 = 2;
pub const EVIDENCE_KEYS: u16 = 3;
pub const EVIDENCE_PART: u16 = 4;
/// The transaction topic's pool items (6.5's "Pool items", the draft rules
/// lines 45654-45666, and Appendix B, lines 57302-57308, in
/// draft C): `uint16 0x4117 || uint16 1 || AUTH item` and `uint16 0x4118
/// || uint16 1 || FAULTS item`, each item's bytes exactly as this crate
/// encodes them (8.1, 8.5). Network-only: the pool envelope is the node's,
/// and the IDs reach no block or root, since a proposer puts an item's
/// bytes after its first four into its block. Defined here, beside the
/// items they carry, so the node re-exports them.
pub const SCHEMA_AUTH_POOL_ITEM: u16 = 0x4117;
pub const SCHEMA_FAULT_POOL_ITEM: u16 = 0x4118;
/// The network's evidence bundle (6.5, 8.5): the whole proof, both
/// descriptions inline and each foreign key with its proof. Its checks are
/// the node's; this crate holds its codec.
pub const SCHEMA_EVIDENCE_BUNDLE: u16 = 0x4119;
/// The parts a vote's staged description lists at most, and the data one
/// part holds at most, so an EvidencePart value is at most 4,096 (4.1).
pub const MAX_PARTS: u32 = 16;
pub const PART_DATA_MAX: u32 = 4_080;
/// A kind-3 item's keys at most, its CE list maximum; FAULTS' bytes bound
/// it further (`Rules::max_registrations`, 24 at the launch values).
pub const MAX_REGISTRATIONS: u32 = 24;
/// A ForeignKeyReg's bytes, a key, its wallet and its proof, and a kind-4
/// item's bytes less its data, its kind and the data's length.
pub const REGISTRATION_BYTES: u64 = 48 + 20 + 96;
pub const PART_FIXED: u64 = 2 + 4;
/// A staged record's life, from the slot of the block that wrote it, and
/// the expired records a block deletes at most, by their StagedAt entries.
pub const STAGED_LIFE_SLOTS: u64 = 1_024;
pub const STAGED_DELETE: u32 = 48;
/// A StagedAt entry's `what`: a ForeignKey by keyId, an EvidencePart by
/// partHash.
pub const STAGED_FOREIGN_KEY: u8 = 1;
pub const STAGED_PART: u8 = 2;
/// The bundle's chunk and its chunks at most (6.5), against which 3.2's
/// seats rule holds the largest bundle.
pub const CHUNK_BYTES: u64 = 16_384;
pub const MAX_CHUNKS: u64 = 64;
/// The genesis roster file's schema ID (8.1, 4.7).
pub const SCHEMA_ROSTER_FILE: u16 = 0x4116;
/// The accounts one roster file lists at most: P53's roster limit.
pub const MAX_GENESIS_ACCOUNTS: u32 = 13_796;
/// A proposal evidence's header bytes at most, each a SignedBlockHeader v1.
pub const MAX_HEADER_BYTES: u32 = 1_024;
/// The authorization's constant `purpose`, which a verifier inserts (8.1):
/// 112 bytes, blocks and block votes alone.
pub const PURPOSE: &str =
    "These keys may sign blocks and block votes for this account on the 6529 Network. They cannot move NFTs or funds.";

/// The daily ValidatorGrant's constant `purpose` (P53 §5.2), which a
/// verifier inserts: the grant a daily validator signed, which the
/// genesis roster's grant form carries (8.1).
pub const GRANT_PURPOSE: &str =
    "These keys may sign daily TDH roots for this account and nothing else. They cannot move NFTs or funds.";

/// Section 8's structs, as the reference's `consensus.py` writes them, with
/// the CapabilityGrantBody, Scope and BudgetLimit of P40's registry: their
/// CE codec and the authorization's EIP-712 types.
pub fn registry() -> &'static Registry {
    static R: std::sync::OnceLock<Registry> = std::sync::OnceLock::new();
    R.get_or_init(|| {
        let u = Ty::Uint;
        let bn = Ty::BytesN;
        let st = Ty::Struct;
        let list = |t: Ty, m: u32| Ty::List(Box::new(t), m);
        let p40 = |n: &'static str| (n, schema::registry().fields(n).expect("P40's registry").clone());
        Registry::with_structs(vec![
            p40("CapabilityGrantBody"),
            p40("Scope"),
            p40("BudgetLimit"),
            ("EIP712Domain", vec![("name", Ty::Str(64)), ("version", Ty::Str(16)), ("salt", bn(32))]),
            ("ChainCheckpoint", vec![("epoch", u(64)), ("root", bn(32))]),
            (
                "ChainVote",
                vec![
                    ("slot", u(64)),
                    ("head", bn(32)),
                    ("source", st("ChainCheckpoint")),
                    ("target", st("ChainCheckpoint")),
                    ("rosterRoot", bn(32)),
                ],
            ),
            (
                "VoteItem",
                vec![
                    ("vote", st("ChainVote")),
                    ("committees", u(16)),
                    ("counts", list(u(16), MAX_VOTE_COUNTS)),
                    ("signature", bn(96)),
                ],
            ),
            (
                "CommitteeAggregate",
                vec![
                    ("vote", st("ChainVote")),
                    ("committee", u(16)),
                    ("counts", Ty::Bytes(MAX_VOTE_COUNTS)),
                    ("signature", bn(96)),
                ],
            ),
            ("ValidatorKey", vec![("pubkey", Ty::Bytes(48)), ("share", u(16))]),
            (
                "ValidatorAuthorization",
                vec![
                    ("purpose", Ty::Str(256)),
                    ("wallet", Ty::Address),
                    ("authVersion", u(64)),
                    ("refBlockNumber", u(64)),
                    ("refBlockHash", bn(32)),
                    ("keys", list(st("ValidatorKey"), u32::from(MAX_AUTH_KEYS))),
                    ("networkId", bn(32)),
                    ("principal", bn(32)),
                    ("machineGroup", bn(32)),
                    ("limitedKey", list(st("CapabilityGrantBody"), 1)),
                ],
            ),
            (
                "ValidatorGrant",
                vec![
                    ("purpose", Ty::Str(256)),
                    ("account", Ty::Address),
                    ("authVersion", u(64)),
                    ("refBlockNumber", u(64)),
                    ("refBlockHash", bn(32)),
                    ("keys", list(st("ValidatorKey"), u32::from(MAX_AUTH_KEYS))),
                ],
            ),
            // Rule version 19's forms that a wallet's delegate signs (P61
            // "A contract wallet's delegate: rule version 19", proposed):
            // each the wallet's own with `delegateSeq` at its end.
            (
                "ValidatorAuthorizationByDelegate",
                vec![
                    ("purpose", Ty::Str(256)),
                    ("wallet", Ty::Address),
                    ("authVersion", u(64)),
                    ("refBlockNumber", u(64)),
                    ("refBlockHash", bn(32)),
                    ("keys", list(st("ValidatorKey"), u32::from(MAX_AUTH_KEYS))),
                    ("networkId", bn(32)),
                    ("principal", bn(32)),
                    ("machineGroup", bn(32)),
                    ("limitedKey", list(st("CapabilityGrantBody"), 1)),
                    ("delegateSeq", u(64)),
                ],
            ),
            (
                "ValidatorGrantByDelegate",
                vec![
                    ("purpose", Ty::Str(256)),
                    ("account", Ty::Address),
                    ("authVersion", u(64)),
                    ("refBlockNumber", u(64)),
                    ("refBlockHash", bn(32)),
                    ("keys", list(st("ValidatorKey"), u32::from(MAX_AUTH_KEYS))),
                    ("delegateSeq", u(64)),
                ],
            ),
            ("AuthKey", vec![("pubkey", bn(48)), ("share", u(16)), ("pop", bn(96))]),
            (
                "Authorization",
                vec![
                    ("wallet", Ty::Address),
                    ("principal", bn(32)),
                    ("authVersion", u(64)),
                    ("refBlockNumber", u(64)),
                    ("refBlockHash", bn(32)),
                    ("machineGroup", bn(32)),
                    ("keys", list(st("AuthKey"), u32::from(MAX_AUTH_KEYS))),
                    ("limitedKey", Ty::Opt(Box::new(st("CapabilityGrantBody")))),
                    ("walletSignature", bn(65)),
                ],
            ),
            // Rule version 2's kinds (8.1): a kind 2's body, fields 1 to 6,
            // and a kind 3's, fields 1 to 4.
            (
                "GrantAuthorization",
                vec![
                    ("wallet", Ty::Address),
                    ("authVersion", u(64)),
                    ("refBlockNumber", u(64)),
                    ("refBlockHash", bn(32)),
                    ("keys", list(st("AuthKey"), u32::from(MAX_AUTH_KEYS))),
                    ("walletSignature", bn(65)),
                ],
            ),
            // Rule version 19's kinds: a kind 5's body, fields 1 to 10, and
            // a kind 6's, fields 1 to 7, `delegateSeq` the last of each.
            (
                "AuthorizationByDelegate",
                vec![
                    ("wallet", Ty::Address),
                    ("principal", bn(32)),
                    ("authVersion", u(64)),
                    ("refBlockNumber", u(64)),
                    ("refBlockHash", bn(32)),
                    ("machineGroup", bn(32)),
                    ("keys", list(st("AuthKey"), u32::from(MAX_AUTH_KEYS))),
                    ("limitedKey", Ty::Opt(Box::new(st("CapabilityGrantBody")))),
                    ("walletSignature", bn(65)),
                    ("delegateSeq", u(64)),
                ],
            ),
            (
                "GrantAuthorizationByDelegate",
                vec![
                    ("wallet", Ty::Address),
                    ("authVersion", u(64)),
                    ("refBlockNumber", u(64)),
                    ("refBlockHash", bn(32)),
                    ("keys", list(st("AuthKey"), u32::from(MAX_AUTH_KEYS))),
                    ("walletSignature", bn(65)),
                    ("delegateSeq", u(64)),
                ],
            ),
            ("Rejoin", vec![("account", bn(32)), ("keyId", bn(32)), ("day", u(32)), ("signature", bn(96))]),
            ("RosterCount", vec![("index", u(32)), ("count", u(16))]),
            ("ForeignCount", vec![("keyId", bn(32)), ("count", u(16))]),
            (
                "Description",
                vec![
                    ("bits", Ty::Bytes(4_000)),
                    ("above", list(st("RosterCount"), MAX_VOTE_COUNTS)),
                    ("foreign", list(st("ForeignCount"), MAX_VOTE_COUNTS)),
                ],
            ),
            (
                "EvidenceVote",
                vec![
                    ("vote", st("ChainVote")),
                    ("signature", bn(96)),
                    ("parts", list(bn(32), MAX_PARTS)),
                    ("desc", st("Description")),
                ],
            ),
            ("VoteEvidence", vec![("keyId", bn(32)), ("a", st("EvidenceVote")), ("b", st("EvidenceVote"))]),
            ("ForeignKeyReg", vec![("pubkey", bn(48)), ("wallet", Ty::Address), ("pop", bn(96))]),
            ("KeyRegistration", vec![("keys", list(st("ForeignKeyReg"), MAX_REGISTRATIONS))]),
            ("EvidencePartItem", vec![("data", Ty::Bytes(PART_DATA_MAX))]),
            (
                "EvidenceBundle",
                vec![
                    ("keyId", bn(32)),
                    ("a", st("EvidenceVote")),
                    ("b", st("EvidenceVote")),
                    ("foreign", list(st("ForeignKeyReg"), MAX_VOTE_COUNTS)),
                ],
            ),
            ("ProposalEvidence", vec![("a", Ty::Bytes(MAX_HEADER_BYTES)), ("b", Ty::Bytes(MAX_HEADER_BYTES))]),
            ("GenesisAccount", vec![("auth", st("Authorization")), ("weight", u(64))]),
            ("RosterFileBody", vec![("tdhDay", u(32)), ("accounts", list(st("GenesisAccount"), MAX_GENESIS_ACCOUNTS))]),
        ])
    })
}

/// A checkpoint: an epoch and its block root (8.3, 8.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChainCheckpoint {
    pub epoch: u64,
    pub root: B32,
}

/// The signed vote (8.3), 152 bytes in CE.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChainVote {
    pub slot: u64,
    pub head: B32,
    pub source: ChainCheckpoint,
    pub target: ChainCheckpoint,
    pub roster_root: B32,
}

/// A VOTES item (8.3): the vote once, the covered committees' bits, one
/// 16-bit count a member of each covered committee in committee order, and
/// one signature. 254 bytes and 2 a member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VoteItem {
    pub vote: ChainVote,
    pub committees: u16,
    pub counts: Vec<u16>,
    pub signature: [u8; 96],
}

/// The network's piece of one committee (8.3): 8-bit counts, one a member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommitteeAggregate {
    pub vote: ChainVote,
    pub committee: u16,
    pub counts: Vec<u8>,
    pub signature: [u8; 96],
}

/// One key of an AUTH item (8.1): its public key, share and possession
/// proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthKey {
    pub pubkey: [u8; 48],
    pub share: u16,
    pub pop: [u8; 96],
}

/// The one authorization, an AUTH item's body after its kind (8.1): the
/// signed message less `purpose` and `networkId`, each key's proof and the
/// wallet's signature. Fields 1 to 9 for the checks' details.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Authorization {
    pub wallet: [u8; 20],
    pub principal: B32,
    pub auth_version: u64,
    pub ref_block_number: u64,
    pub ref_block_hash: B32,
    pub machine_group: B32,
    pub keys: Vec<AuthKey>,
    /// The limited key it enrolls, for an identity only (1.3). Read it
    /// through `limited()`, never directly: a grant that is its struct's
    /// zero value is no limited key, so `Some(zero)` encodes as absent and
    /// decodes back as `None`, and does not survive a round trip. Public, as
    /// chain-block's frame tests and chain-exec's tests build the struct by
    /// literal.
    pub limited_key: Option<CapabilityGrant>,
    pub wallet_signature: [u8; 65],
}

/// A FAULTS item's evidence (8.5): two votes of one
/// key, or two signed block headers, each whole; or, staged for a kind-1
/// item too large for one item, foreign keys (kind 3) and a description's
/// part (kind 4). The votes are boxed, as each holds its vote and
/// signature inline.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Evidence {
    Votes { key_id: B32, a: Box<EvidenceVote>, b: Box<EvidenceVote> },
    Proposals { a: Vec<u8>, b: Vec<u8> },
    Keys(Vec<ForeignKeyReg>),
    Part(Vec<u8>),
}

/// A signer of a vote on this chain's roster: its index in the roster list
/// of the vote's day, and its count of 2 or more (a description's `above`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RosterCount {
    pub index: u32,
    pub count: u16,
}

/// A signer this chain's roster does not carry, by its keyId, and its
/// count (8.5): a live ForeignKey record holds its key.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ForeignCount {
    pub key_id: B32,
    pub count: u16,
}

/// A vote's signers (8.5): a bitmap over this chain's roster list of the
/// vote's day, least significant bit first as Participation's (8.3), each
/// set bit a signer of count 1 unless `above` gives it 2 or more, and the
/// foreign keys by keyId with their counts. It reads no committee.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Description {
    pub bits: Vec<u8>,
    pub above: Vec<RosterCount>,
    pub foreign: Vec<ForeignCount>,
}

impl Description {
    /// The dense description of `signers`, (roster index, count), over a
    /// roster list of `n` entries, with `foreign` keys (keyId, count): the
    /// reference's `description_of`, whose signers are a map. Refused with
    /// 0x2C08 VOTE_COUNTS, which 8.5's check 2 gives such a description,
    /// for a signer no description can carry: an index at `n` or above, an
    /// index or a keyId given twice, or a count of 0. The detail names no
    /// field, since the description is a vote's, and the signer's place
    /// from 1: the signers first, then the foreign keys.
    pub fn of(n: u32, signers: &[(u32, u16)], foreign: &[(B32, u16)]) -> Result<Description, Reject> {
        let refused = |j: usize| Reject::field(codes::VOTE_COUNTS, 0, j as u32 + 1);
        let mut bits = vec![0u8; n.div_ceil(8) as usize];
        let mut above: Vec<RosterCount> = Vec::new();
        for (j, &(index, count)) in signers.iter().enumerate() {
            if index >= n || count == 0 || participates(&bits, index) {
                return Err(refused(j));
            }
            bits[(index / 8) as usize] |= 1 << (index % 8);
            if count > 1 {
                above.push(RosterCount { index, count });
            }
        }
        above.sort_by_key(|r| r.index);
        let mut seen = std::collections::BTreeSet::new();
        for (j, &(key_id, count)) in foreign.iter().enumerate() {
            if count == 0 || !seen.insert(key_id) {
                return Err(refused(signers.len() + j));
            }
        }
        let mut foreign: Vec<ForeignCount> =
            foreign.iter().map(|&(key_id, count)| ForeignCount { key_id, count }).collect();
        foreign.sort_by_key(|f| f.key_id);
        Ok(Description { bits, above, foreign })
    }

    /// Its CE bytes: the data a staged description's parts join into.
    pub fn encode(&self) -> Vec<u8> {
        encode("Description", &self.to_value())
    }

    /// The Description `data` holds and nothing more: a staged
    /// description's parts' data, joined.
    pub fn decode(data: &[u8]) -> Result<Description, Reject> {
        decode_all("Description", data).map(|v| Description::from_value(&v))
    }

    /// No signer: what a staged vote carries inline.
    pub fn is_empty(&self) -> bool {
        self.bits.is_empty() && self.above.is_empty() && self.foreign.is_empty()
    }

    /// Its CE length: 12, the bitmap, 6 an `above` entry and 34 a foreign
    /// key.
    pub fn encoded_len(&self) -> u64 {
        12 + self.bits.len() as u64
            + EVIDENCE_PER_SIGNER * self.above.len() as u64
            + EVIDENCE_PER_FOREIGN * self.foreign.len() as u64
    }

    fn from_value(v: &Value) -> Description {
        let f = fields(v, 3);
        let above = f[1]
            .as_list()
            .expect("a list")
            .iter()
            .map(|s| {
                let g = fields(s, 2);
                RosterCount { index: uint(&g[0]) as u32, count: uint(&g[1]) as u16 }
            })
            .collect();
        let foreign = f[2]
            .as_list()
            .expect("a list")
            .iter()
            .map(|s| {
                let g = fields(s, 2);
                ForeignCount { key_id: word(&g[0]), count: uint(&g[1]) as u16 }
            })
            .collect();
        Description { bits: f[0].as_bytes().expect("bytes").to_vec(), above, foreign }
    }

    fn to_value(&self) -> Value {
        let pair = |a: Value, b: u16| Value::Struct(vec![a, Value::Uint(b.into())]);
        Value::Struct(vec![
            Value::Bytes(self.bits.clone()),
            Value::List(self.above.iter().map(|s| pair(Value::Uint(s.index.into()), s.count)).collect()),
            Value::List(self.foreign.iter().map(|s| pair(Value::b32(&s.key_id), s.count)).collect()),
        ])
    }

    /// Whether it passes the CE bounds of its fields.
    fn in_bounds(&self) -> bool {
        self.bits.len() <= 4_000
            && self.above.len() <= MAX_VOTE_COUNTS as usize
            && self.foreign.len() <= MAX_VOTE_COUNTS as usize
    }
}

/// A vote in evidence (8.5): the vote, its aggregate signature, and its
/// signers, a description inline when `parts` is empty, else the data of
/// the staged parts it lists by `partHash`, joined in that order, with
/// `desc` empty. No committee is read, so a vote from another fork, whose
/// committees differ, can be proven.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceVote {
    pub vote: ChainVote,
    pub signature: [u8; 96],
    pub parts: Vec<B32>,
    pub desc: Description,
}

/// An EvidenceVote's bytes less its lists (the vote, the signature and four
/// lengths), and each `above` entry's, foreign key's and cited part's
/// (8.5's sizes).
pub const EVIDENCE_VOTE_FIXED: u64 = 152 + 96 + 4 + 4 + 4 + 4;
pub const EVIDENCE_PER_SIGNER: u64 = 6;
pub const EVIDENCE_PER_FOREIGN: u64 = 34;
pub const EVIDENCE_PER_PART: u64 = 32;

impl EvidenceVote {
    fn from_value(v: &Value) -> EvidenceVote {
        let f = fields(v, 4);
        EvidenceVote {
            vote: ChainVote::from_value(&f[0]),
            signature: fixed(&f[1]),
            parts: f[2].as_list().expect("a list").iter().map(word).collect(),
            desc: Description::from_value(&f[3]),
        }
    }

    fn to_value(&self) -> Value {
        Value::Struct(vec![
            self.vote.to_value(),
            Value::Bytes(self.signature.to_vec()),
            Value::List(self.parts.iter().map(Value::b32).collect()),
            self.desc.to_value(),
        ])
    }

    /// Its CE length: 264, its bitmap, 6 an `above` entry, 34 a foreign key
    /// and 32 a part it cites.
    pub fn encoded_len(&self) -> u64 {
        EVIDENCE_VOTE_FIXED - 12 + self.desc.encoded_len() + EVIDENCE_PER_PART * self.parts.len() as u64
    }

    /// Whether its description is staged: it lists parts.
    pub fn is_staged(&self) -> bool {
        !self.parts.is_empty()
    }

    /// 8.5's check 2, its first form rule: a vote that lists parts carries
    /// no inline description, else 0x2C23 STAGED_FORM, `field` 2 for `a`
    /// and 3 for `b`. Whether the parts are held and live (0x2C25), and
    /// join into one Description (0x2C23 again), reads state.
    pub fn check_staged_form(&self, field: u32) -> Result<(), Reject> {
        if self.is_staged() && !self.desc.is_empty() {
            return Err(Reject::field(codes::STAGED_FORM, field, 0));
        }
        Ok(())
    }

    fn in_bounds(&self) -> bool {
        self.parts.len() <= MAX_PARTS as usize && self.desc.in_bounds()
    }
}

/// A key a kind-3 item registers (8.5): its public key, the wallet and the
/// possession proof the AUTH item that listed it on the other fork
/// carried, which verifies over this chain's `pop_digest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignKeyReg {
    pub pubkey: [u8; 48],
    pub wallet: [u8; 20],
    pub pop: [u8; 96],
}

impl ForeignKeyReg {
    fn from_value(v: &Value) -> ForeignKeyReg {
        let f = fields(v, 3);
        ForeignKeyReg { pubkey: fixed(&f[0]), wallet: fixed(&f[1]), pop: fixed(&f[2]) }
    }

    fn to_value(&self) -> Value {
        Value::Struct(vec![
            Value::Bytes(self.pubkey.to_vec()),
            Value::Bytes(self.wallet.to_vec()),
            Value::Bytes(self.pop.to_vec()),
        ])
    }

    /// Its key's keyId (P53 5.1), the ForeignKey record's key.
    pub fn key_id(&self) -> B32 {
        validator_key_id(&self.pubkey)
    }
}

/// A part's id (8.5): `H("6529.EvidencePart.v1", bytes32 keccak256(data))`,
/// its EvidencePart record's key and what a staged vote lists.
pub fn part_hash(data: &[u8]) -> B32 {
    Abi::tagged("6529.EvidencePart.v1").bytes32(&crate::hash::keccak256(data)).hash()
}

/// Kind 3's first check (8.5): 1 to `Rules::max_registrations` keys, 24
/// at the launch values, else 0x2C23 STAGED_FORM, field 1. A key already
/// live or twice in the item (0x2C24) and each proof (0x2C12) follow it, in
/// the item's order, and read state.
pub fn check_keys_form(keys: &[ForeignKeyReg], rules: &crate::rules::Rules) -> Result<(), Reject> {
    if keys.is_empty() || keys.len() as u64 > rules.max_registrations() {
        return Err(Reject::field(codes::STAGED_FORM, 1, 0));
    }
    Ok(())
}

/// Kind 4's first check (8.5): data of 1 to `Rules::part_bytes` bytes,
/// 4,080 at the launch values, else 0x2C23 STAGED_FORM, field 1. The same
/// bytes held and live (0x2C24) reads state.
pub fn check_part_form(data: &[u8], rules: &crate::rules::Rules) -> Result<(), Reject> {
    if data.is_empty() || data.len() as u64 > rules.part_bytes() {
        return Err(Reject::field(codes::STAGED_FORM, 1, 0));
    }
    Ok(())
}

/// 6.5's evidence bundle, EvidenceBundle v1 (8.5): `uint16 0x4119 ||
/// uint16 1 || (bytes32 keyId, EvidenceVote a, EvidenceVote b,
/// list<ForeignKeyReg> foreign (<= 4,096))`. Its checks, size, form,
/// canonical order and the staging items it gives, are the node's (6.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvidenceBundle {
    pub key_id: B32,
    pub a: EvidenceVote,
    pub b: EvidenceVote,
    pub foreign: Vec<ForeignKeyReg>,
}

impl EvidenceBundle {
    /// The bundle `bytes` hold and nothing more. Another schema or version
    /// fails 0x2C23 STAGED_FORM, as 8.5's bundle check 1 has it for a
    /// bundle that is no EvidenceBundle v1 (the reference's
    /// `bundle_check`).
    pub fn decode(bytes: &[u8]) -> Result<EvidenceBundle, Reject> {
        let head = [&SCHEMA_EVIDENCE_BUNDLE.to_be_bytes()[..], &1u16.to_be_bytes()].concat();
        if bytes.get(..4) != Some(&head[..]) {
            return Err(Reject::new(codes::STAGED_FORM));
        }
        let v = decode_all("EvidenceBundle", &bytes[4..])?;
        let f = fields(&v, 4);
        Ok(EvidenceBundle {
            key_id: word(&f[0]),
            a: EvidenceVote::from_value(&f[1]),
            b: EvidenceVote::from_value(&f[2]),
            foreign: f[3].as_list().expect("a list").iter().map(ForeignKeyReg::from_value).collect(),
        })
    }

    /// Its bytes. Refused past a field's CE bound, field 2 or 3 for a vote
    /// and 4 for `foreign`.
    pub fn encode(&self) -> Result<Vec<u8>, Reject> {
        for (field, x) in [(2, &self.a), (3, &self.b)] {
            if !x.in_bounds() {
                return Err(Reject::field(codes::FIELD_BOUND, field, 0));
            }
        }
        if self.foreign.len() > MAX_VOTE_COUNTS as usize {
            return Err(Reject::field(codes::FIELD_BOUND, 4, 0));
        }
        let body = Value::Struct(vec![
            Value::b32(&self.key_id),
            self.a.to_value(),
            self.b.to_value(),
            Value::List(self.foreign.iter().map(ForeignKeyReg::to_value).collect()),
        ]);
        let head = [&SCHEMA_EVIDENCE_BUNDLE.to_be_bytes()[..], &1u16.to_be_bytes()].concat();
        Ok([head, encode("EvidenceBundle", &body)].concat())
    }
}

/// A bundle's chunks (6.5): its bytes split every `CHUNK_BYTES`, the last
/// shorter; each chunk's hash (`chunk_hash`); part 0, `uint16 count ||
/// the hashes`; and the bundle's id, its chunkRoot, `chunk_list_root(part
/// 0)`.
/// So every fetch answer checks the same way, `H(its tag, keccak256(the
/// answer))` the digest expected. The reference's `bundle_chunks`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleChunks<'a> {
    pub chunks: Vec<&'a [u8]>,
    pub hashes: Vec<B32>,
    pub part0: Vec<u8>,
    pub root: B32,
}

/// `raw`'s chunks, or None past 65,535 of them, which part 0's uint16
/// count can't hold. A bundle is at most `MAX_CHUNKS`, 64; that check, the
/// first of the node's (6.5), comes before this.
pub fn bundle_chunks(raw: &[u8]) -> Option<BundleChunks<'_>> {
    let chunks: Vec<&[u8]> = raw.chunks(CHUNK_BYTES as usize).collect();
    let count = u16::try_from(chunks.len()).ok()?;
    let hashes: Vec<B32> = chunks.iter().map(|c| chunk_hash(c)).collect();
    let part0 = [count.to_be_bytes().to_vec(), hashes.concat()].concat();
    let root = chunk_list_root(&part0);
    Some(BundleChunks { chunks, hashes, part0, root })
}

/// A chunk's hash, `H("6529.EvidenceFetchChunk.v1", bytes32
/// keccak256(chunk))` (6.5).
pub fn chunk_hash(chunk: &[u8]) -> B32 {
    Abi::tagged("6529.EvidenceFetchChunk.v1").bytes32(&crate::hash::keccak256(chunk)).hash()
}

/// A chunk list's root, `H("6529.EvidenceFetchList.v1", bytes32
/// keccak256(part0))` (6.5): the chunkRoot a fetch asks by. Not
/// `hash::list_root`, a list's LT root.
pub fn chunk_list_root(part0: &[u8]) -> B32 {
    Abi::tagged("6529.EvidenceFetchList.v1").bytes32(&crate::hash::keccak256(part0)).hash()
}

/// A bundle's one id, inline or fetched: its chunkRoot (6.5). None as
/// `bundle_chunks`.
pub fn bundle_id(raw: &[u8]) -> Option<B32> {
    bundle_chunks(raw).map(|c| c.root)
}

/// The largest valid EvidenceBundle under `rules` (8.5), 355,726 bytes at
/// the launch values: `Rules::largest_bundle_bytes`, the figure 3.2's seats
/// rule holds within 64 chunks, as the node's bundle check reads it at its
/// votes' slots. The reference's `bundle_max_bytes`.
pub fn bundle_max_bytes(rules: &crate::rules::Rules) -> u64 {
    // Never negative: at 0 keys, which 3.2 refuses, seats - 1 is -1 and
    // the figure 376.
    u64::try_from(rules.largest_bundle_bytes()).unwrap_or(0)
}

/// One account of the genesis roster file (8.1): its authorization and its
/// TDH on the file's day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisAccount {
    pub auth: Authorization,
    pub weight: u64,
}

/// The genesis file `roster` (8.1, 4.7): RosterFile v1, each account
/// seated by a chain authorization, or v2, the first chain's, each seated
/// by its daily grant (`ROSTER_GRANTS`): the same bytes, its checks 4 and
/// 5 under the daily domains.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RosterFile {
    /// 1 or 2, the schema's version.
    pub version: u16,
    pub tdh_day: u32,
    pub accounts: Vec<GenesisAccount>,
}

/// RosterFile v1: every account seated by a chain authorization (8.1).
pub const ROSTER_AUTHORIZATIONS: u16 = 1;
/// RosterFile v2: every account seated by its daily grant, P53 §5.2's
/// signature and §5.1's proofs (8.1, the first chain's genesis).
pub const ROSTER_GRANTS: u16 = 2;

fn fields(v: &Value, n: usize) -> &[Value] {
    let f = v.as_struct().expect("a struct the registry decoded");
    assert_eq!(f.len(), n, "the registry's fields");
    f
}

fn uint(v: &Value) -> u128 {
    v.as_uint().expect("a uint the registry decoded")
}

fn fixed<const N: usize>(v: &Value) -> [u8; N] {
    v.as_bytes().and_then(|b| b.try_into().ok()).expect("bytesN the registry decoded")
}

fn word(v: &Value) -> B32 {
    fixed::<32>(v)
}

/// A struct of the registry from bytes that hold it and nothing more: each
/// failure with P40 §2.6's detail, the field and the item.
fn decode_all(name: &str, bytes: &[u8]) -> Result<Value, Reject> {
    let mut r = Reader::new(bytes);
    let v = registry().decode_body(name, &mut r)?;
    r.finish().map_err(Reject::new)?;
    Ok(v)
}

fn encode(name: &'static str, v: &Value) -> Vec<u8> {
    registry().encode_vec(&Ty::Struct(name), v).expect("a value of the registry's shape")
}

impl ChainCheckpoint {
    fn from_value(v: &Value) -> ChainCheckpoint {
        let f = fields(v, 2);
        ChainCheckpoint { epoch: uint(&f[0]) as u64, root: word(&f[1]) }
    }

    fn to_value(self) -> Value {
        Value::Struct(vec![Value::Uint(self.epoch.into()), Value::b32(&self.root)])
    }
}

impl ChainVote {
    fn from_value(v: &Value) -> ChainVote {
        let f = fields(v, 5);
        ChainVote {
            slot: uint(&f[0]) as u64,
            head: word(&f[1]),
            source: ChainCheckpoint::from_value(&f[2]),
            target: ChainCheckpoint::from_value(&f[3]),
            roster_root: word(&f[4]),
        }
    }

    fn to_value(self) -> Value {
        Value::Struct(vec![
            Value::Uint(self.slot.into()),
            Value::b32(&self.head),
            self.source.to_value(),
            self.target.to_value(),
            Value::b32(&self.roster_root),
        ])
    }

    /// Its 152 CE bytes.
    pub fn encode(&self) -> Vec<u8> {
        encode("ChainVote", &self.to_value())
    }

    /// `voteDigest` (8.3): `H("6529.ChainVote.v1", bytes32 NETWORK_ID,
    /// uint64 slot, bytes32 head, uint64 source.epoch, bytes32
    /// source.root, uint64 target.epoch, bytes32 target.root, bytes32
    /// rosterRoot)`, what each key's vote signs under the signature DST.
    pub fn digest(&self, network_id: &B32) -> B32 {
        Abi::tagged("6529.ChainVote.v1")
            .bytes32(network_id)
            .uint(self.slot.into())
            .bytes32(&self.head)
            .uint(self.source.epoch.into())
            .bytes32(&self.source.root)
            .uint(self.target.epoch.into())
            .bytes32(&self.target.root)
            .bytes32(&self.roster_root)
            .hash()
    }
}

impl VoteItem {
    fn from_value(v: &Value) -> VoteItem {
        let f = fields(v, 4);
        VoteItem {
            vote: ChainVote::from_value(&f[0]),
            committees: uint(&f[1]) as u16,
            counts: f[2].as_list().expect("a list").iter().map(|c| uint(c) as u16).collect(),
            signature: fixed(&f[3]),
        }
    }

    fn to_value(&self) -> Value {
        Value::Struct(vec![
            self.vote.to_value(),
            Value::Uint(self.committees.into()),
            Value::List(self.counts.iter().map(|c| Value::Uint((*c).into())).collect()),
            Value::Bytes(self.signature.to_vec()),
        ])
    }

    /// A VOTES item from its bytes, which hold it and nothing more (2.4):
    /// a failure is the CE code with its field and item.
    pub fn decode(bytes: &[u8]) -> Result<VoteItem, Reject> {
        decode_all("VoteItem", bytes).map(|v| VoteItem::from_value(&v))
    }

    /// Its CE bytes. Refused past 4,096 counts, its list's maximum.
    pub fn encode(&self) -> Result<Vec<u8>, Reject> {
        if self.counts.len() > MAX_VOTE_COUNTS as usize {
            return Err(Reject::field(codes::FIELD_BOUND, 3, 0));
        }
        Ok(encode("VoteItem", &self.to_value()))
    }
}

impl CommitteeAggregate {
    /// A piece from its bytes, which hold it and nothing more.
    pub fn decode(bytes: &[u8]) -> Result<CommitteeAggregate, Reject> {
        let v = decode_all("CommitteeAggregate", bytes)?;
        let f = fields(&v, 4);
        Ok(CommitteeAggregate {
            vote: ChainVote::from_value(&f[0]),
            committee: uint(&f[1]) as u16,
            counts: f[2].as_bytes().expect("bytes").to_vec(),
            signature: fixed(&f[3]),
        })
    }

    /// Its CE bytes. Refused past 4,096 counts.
    pub fn encode(&self) -> Result<Vec<u8>, Reject> {
        if self.counts.len() > MAX_VOTE_COUNTS as usize {
            return Err(Reject::field(codes::FIELD_BOUND, 3, 0));
        }
        let v = Value::Struct(vec![
            self.vote.to_value(),
            Value::Uint(self.committee.into()),
            Value::Bytes(self.counts.clone()),
            Value::Bytes(self.signature.to_vec()),
        ]);
        Ok(encode("CommitteeAggregate", &v))
    }
}

impl Authorization {
    fn from_value(v: &Value) -> Authorization {
        let f = fields(v, 9);
        let keys = f[6]
            .as_list()
            .expect("a list")
            .iter()
            .map(|k| {
                let kf = fields(k, 3);
                AuthKey { pubkey: fixed(&kf[0]), share: uint(&kf[1]) as u16, pop: fixed(&kf[2]) }
            })
            .collect();
        // An absent limited key is its struct's zero value (P28's optional).
        let grant = !registry().is_zero(&Ty::Struct("CapabilityGrantBody"), &f[7]);
        Authorization {
            wallet: fixed(&f[0]),
            principal: word(&f[1]),
            auth_version: uint(&f[2]) as u64,
            ref_block_number: uint(&f[3]) as u64,
            ref_block_hash: word(&f[4]),
            machine_group: word(&f[5]),
            keys,
            limited_key: grant.then(|| match Op::from_value(code::CAPABILITY_GRANT, &f[7]) {
                Some(Op::CapabilityGrant(g)) => g,
                _ => unreachable!("CapabilityGrantBody's shape"),
            }),
            wallet_signature: fixed(&f[8]),
        }
    }

    /// The limited key as the reference reads it (8.1, P28's optional): a
    /// grant that is its struct's zero value is no limited key. So
    /// `Some(zero)` encodes as absent, decodes back to `None` and lists
    /// none in the digest, as the reference's `has_limited` reads the zero
    /// struct as absent; a present option holding zero is 0x0101 in CE.
    pub fn limited(&self) -> Option<&CapabilityGrant> {
        let zero = |g: &CapabilityGrant| {
            registry().is_zero(&Ty::Struct("CapabilityGrantBody"), &Op::CapabilityGrant(g.clone()).to_value())
        };
        self.limited_key.as_ref().filter(|g| !zero(g))
    }

    fn grant_value(&self) -> Value {
        match self.limited() {
            Some(g) => Op::CapabilityGrant(g.clone()).to_value(),
            None => registry().zero(&Ty::Struct("CapabilityGrantBody")),
        }
    }

    fn to_value(&self) -> Value {
        Value::Struct(vec![
            Value::Bytes(self.wallet.to_vec()),
            Value::b32(&self.principal),
            Value::Uint(self.auth_version.into()),
            Value::Uint(self.ref_block_number.into()),
            Value::b32(&self.ref_block_hash),
            Value::b32(&self.machine_group),
            Value::List(
                self.keys
                    .iter()
                    .map(|k| {
                        Value::Struct(vec![
                            Value::Bytes(k.pubkey.to_vec()),
                            Value::Uint(k.share.into()),
                            Value::Bytes(k.pop.to_vec()),
                        ])
                    })
                    .collect(),
            ),
            self.grant_value(),
            Value::Bytes(self.wallet_signature.to_vec()),
        ])
    }

    /// The authorization's CE bytes, an AUTH item's after its kind. Refused
    /// past 64 keys, its list's maximum, or a limited key P40's schema
    /// does not hold.
    pub fn encode(&self) -> Result<Vec<u8>, Reject> {
        if self.keys.len() > usize::from(MAX_AUTH_KEYS) {
            return Err(Reject::field(codes::FIELD_BOUND, 7, 0));
        }
        registry()
            .encode_vec(&Ty::Struct("Authorization"), &self.to_value())
            .map_err(|_| Reject::field(codes::MALFORMED, 8, 0))
    }

    /// The EIP-712 digest the wallet signs (8.1, P28 §7.6): the message
    /// with `purpose` and `networkId` inserted, the keys without their
    /// proofs, and `limitedKey` a list of none or one (`limited`), in the
    /// "6529 Validator" domain salted with `registry_domain`, the network
    /// family's the node's release configures (8.1):
    /// the main `registry_domain()` on the main network, a devnet family's
    /// there. rc.16 salted it with the main one on every network, which
    /// differs on devnets only. Every decoded authorization has one; for
    /// one built with more than 64 keys or a limited key P40's schema does
    /// not hold, which `encode` refuses, this panics, and `try_digest`
    /// refuses.
    pub fn digest(&self, network_id: &B32, registry_domain: &B32) -> B32 {
        self.try_digest(network_id, registry_domain)
            .expect("an authorization `encode` accepts; `try_digest` refuses the others")
    }

    /// `digest`, or the refusal `encode` gives first: more than 64 keys
    /// (0x0109, field 7), or a limited key P40's schema does not hold.
    pub fn try_digest(&self, network_id: &B32, registry_domain: &B32) -> Result<B32, Reject> {
        self.encode()?;
        // The chain's own authorization: the configured family's salt
        // (rc.17's item 11), its network bound by `networkId` in the
        // message.
        typed_digest("ValidatorAuthorization", self.chain_message(network_id), registry_domain)
    }

    /// The digest a wallet's delegate signs for a kind 5 (P61 "A contract
    /// wallet's delegate: rule version 19", "A delegate's validator
    /// authorization", proposed): `ValidatorAuthorizationByDelegate`, the
    /// wallet's own message (`try_digest`) with `delegate_seq` at its end,
    /// in the same domain. Its primary type differs, so neither signature
    /// counts as the other, and it names the record's `seq` the delegate
    /// signs under. Refused as `try_digest` refuses.
    pub fn delegate_digest(&self, network_id: &B32, registry_domain: &B32, delegate_seq: u64) -> Result<B32, Reject> {
        self.encode()?;
        let mut message = self.chain_message(network_id);
        message.push(Value::Uint(delegate_seq.into()));
        typed_digest("ValidatorAuthorizationByDelegate", message, registry_domain)
    }

    /// The keys as the wallet signs them, without their proofs.
    fn signed_keys(&self) -> Value {
        Value::List(
            self.keys
                .iter()
                .map(|k| Value::Struct(vec![Value::Bytes(k.pubkey.to_vec()), Value::Uint(k.share.into())]))
                .collect(),
        )
    }

    /// `ValidatorAuthorization`'s fields: `purpose` and `networkId`
    /// inserted, the keys without their proofs (`signed_keys`), and
    /// `limitedKey` a list of none or one (`limited`).
    fn chain_message(&self, network_id: &B32) -> Vec<Value> {
        let limited = self.limited().map(|_| self.grant_value()).into_iter().collect();
        vec![
            Value::Str(PURPOSE.into()),
            Value::Bytes(self.wallet.to_vec()),
            Value::Uint(self.auth_version.into()),
            Value::Uint(self.ref_block_number.into()),
            Value::b32(&self.ref_block_hash),
            self.signed_keys(),
            Value::b32(network_id),
            Value::b32(&self.principal),
            Value::b32(&self.machine_group),
            Value::List(limited),
        ]
    }

    /// `ValidatorGrant`'s fields: `purpose` inserted, the account, its
    /// version, reference block and keys (`signed_keys`).
    fn grant_message(&self) -> Vec<Value> {
        vec![
            Value::Str(GRANT_PURPOSE.into()),
            Value::Bytes(self.wallet.to_vec()),
            Value::Uint(self.auth_version.into()),
            Value::Uint(self.ref_block_number.into()),
            Value::b32(&self.ref_block_hash),
            self.signed_keys(),
        ]
    }

    /// The daily ValidatorGrant's EIP-712 digest over this authorization's
    /// account, version, reference block and keys (P53 §5.2): the
    /// `grantHash` a daily validator's wallet signed, with `purpose`
    /// inserted, in the "6529 Validator" domain salted with
    /// `registry_domain`, the daily family's the grant was signed in: the
    /// main `registry_domain()` on the main network, a devnet family's
    /// there. It carries no NETWORK_ID, principal, machine group or
    /// limited key: only a grant-form genesis account (8.1), of principal
    /// zero, is checked by it. More than 64 keys fail 0x0109, field 7, as
    /// `encode`.
    pub fn grant_digest(&self, registry_domain: &B32) -> Result<B32, Reject> {
        if self.keys.len() > usize::from(MAX_AUTH_KEYS) {
            return Err(Reject::field(codes::FIELD_BOUND, 7, 0));
        }
        typed_digest("ValidatorGrant", self.grant_message(), registry_domain)
    }

    /// The digest a wallet's delegate signs for a kind 6 (P61 "A contract
    /// wallet's delegate: rule version 19", proposed):
    /// `ValidatorGrantByDelegate`, the daily grant's message
    /// (`grant_digest`) with `delegate_seq` at its end, in the same domain:
    /// P53 §5.2's `grantHash` of a Grant of schemaVersion 2. Refused as
    /// `grant_digest` refuses.
    pub fn delegate_grant_digest(&self, registry_domain: &B32, delegate_seq: u64) -> Result<B32, Reject> {
        if self.keys.len() > usize::from(MAX_AUTH_KEYS) {
            return Err(Reject::field(codes::FIELD_BOUND, 7, 0));
        }
        let mut message = self.grant_message();
        message.push(Value::Uint(delegate_seq.into()));
        typed_digest("ValidatorGrantByDelegate", message, registry_domain)
    }
}

/// EIP-712's digest of the registry's struct `name` over `fields`, in the
/// "6529 Validator" domain salted with `registry_domain`
/// (`auth_domain_separator`): `keccak256(0x19 0x01 || domainSeparator ||
/// hashStruct)`. Fields that the struct does not hold are 0x0101,
/// field 8, as the authorization's digest has always refused them.
fn typed_digest(name: &str, fields: Vec<Value>, registry_domain: &B32) -> Result<B32, Reject> {
    let h = registry().hash_struct(name, &Value::Struct(fields)).map_err(|_| Reject::field(codes::MALFORMED, 8, 0))?;
    Ok(crate::hash::keccak256_parts(&[&[0x19, 0x01], &auth_domain_separator(registry_domain), &h]))
}

/// P53 §5.1's `popDigest`, the daily network's possession proof: `H("6529.
/// ValidatorKeyPoP.v1", bytes32 registryDomain, bytes32 keyId, address
/// account)`, under 1.2's PoP DST. It binds `registryDomain` where the
/// chain's `pop_digest` binds NETWORK_ID, under its own tag, so a daily
/// proof verifies here only where the genesis roster's grant form asks
/// for one (8.1).
pub fn daily_pop_digest(registry_domain: &B32, key_id: &B32, account: &[u8; 20]) -> B32 {
    Abi::tagged("6529.ValidatorKeyPoP.v1").bytes32(registry_domain).bytes32(key_id).address(account).hash()
}

/// P53 §3.1's registry domain on the main network, the "6529 Validator"
/// domain's main salt: `H("6529.RegistryDomain.v1",
/// keccak256("6529-validator"))`. A devnet's daily family has its own,
/// `H("6529.RegistryDomain.v1", keccak256(family))`.
pub fn registry_domain() -> B32 {
    Abi::tagged("6529.RegistryDomain.v1").bytes32(&crate::hash::keccak256(b"6529-validator")).hash()
}

/// The "6529 Validator" EIP-712 domain separator (P53 §5.2): name "6529
/// Validator", version "1", salt `registry_domain`. One salt reaches it,
/// the network family's the node's release configures (8.1 in
/// draft D), the main one on the main network:
/// - the chain's own authorization (8.1, `Authorization::digest`, an AUTH
///   kind 1 and a RosterFile v1 account), its network bound by the
///   NETWORK_ID in its message;
/// - a daily grant (P53 §5.2, `Authorization::grant_digest`, an AUTH kind
///   2 and a RosterFile v2 account), which binds no network.
///
/// The domain is not committed: no genesis file or root holds it, so
/// every node of a network must be given the same value. A node's start
/// check verifies it against its genesis roster before it executes a
/// block (chain-exec's `verify_genesis_grants`), so a node given another
/// stops there.
pub fn auth_domain_separator(registry_domain: &B32) -> B32 {
    let d =
        Value::Struct(vec![Value::Str("6529 Validator".into()), Value::Str("1".into()), Value::b32(registry_domain)]);
    registry().hash_struct("EIP712Domain", &d).expect("the domain's shape")
}

/// An AUTH item: `uint16 kind || Authorization` (8.1). Another kind fails
/// 0x2C10 AUTH_KIND; bytes that do not hold one Authorization exactly
/// fail with the CE code, its field and item.
pub fn decode_auth_item(bytes: &[u8]) -> Result<Authorization, Reject> {
    let kind = bytes.get(..2).map(|k| u16::from_be_bytes([k[0], k[1]]));
    if kind != Some(AUTH_KIND_AUTHORIZATION) {
        return Err(Reject::new(codes::AUTH_KIND));
    }
    decode_all("Authorization", &bytes[2..]).map(|v| Authorization::from_value(&v))
}

/// An AUTH item's bytes.
pub fn encode_auth_item(a: &Authorization) -> Result<Vec<u8>, Reject> {
    Ok([&AUTH_KIND_AUTHORIZATION.to_be_bytes()[..], &a.encode()?].concat())
}

fn key_values(keys: &[AuthKey]) -> Value {
    Value::List(
        keys.iter()
            .map(|k| {
                Value::Struct(vec![
                    Value::Bytes(k.pubkey.to_vec()),
                    Value::Uint(k.share.into()),
                    Value::Bytes(k.pop.to_vec()),
                ])
            })
            .collect(),
    )
}

fn keys_of(v: &Value) -> Vec<AuthKey> {
    v.as_list()
        .expect("a list")
        .iter()
        .map(|k| {
            let kf = fields(k, 3);
            AuthKey { pubkey: fixed(&kf[0]), share: uint(&kf[1]) as u16, pop: fixed(&kf[2]) }
        })
        .collect()
}

/// An AUTH kind 2's body (8.1, rule version 2): a daily grant as a
/// RosterFile v2 account carries it, less that account's zero `principal`
/// and `machineGroup` and its empty limited key. Its checks are a v2
/// anchor's: its signature over P53 §5.2's ValidatorGrant digest and its
/// proofs over P53 §5.1's daily popDigest (`Authorization::grant_digest`,
/// `daily_pop_digest`). Its own detail fields: `wallet` 1, `authVersion`
/// 2, `refBlockNumber` 3, `refBlockHash` 4, `keys` 5, `walletSignature` 6.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantAuthorization {
    pub wallet: [u8; 20],
    pub auth_version: u64,
    pub ref_block_number: u64,
    pub ref_block_hash: B32,
    pub keys: Vec<AuthKey>,
    pub wallet_signature: [u8; 65],
}

impl GrantAuthorization {
    fn from_value(v: &Value) -> GrantAuthorization {
        let f = fields(v, 6);
        GrantAuthorization {
            wallet: fixed(&f[0]),
            auth_version: uint(&f[1]) as u64,
            ref_block_number: uint(&f[2]) as u64,
            ref_block_hash: word(&f[3]),
            keys: keys_of(&f[4]),
            wallet_signature: fixed(&f[5]),
        }
    }

    fn to_value(&self) -> Value {
        Value::Struct(vec![
            Value::Bytes(self.wallet.to_vec()),
            Value::Uint(self.auth_version.into()),
            Value::Uint(self.ref_block_number.into()),
            Value::b32(&self.ref_block_hash),
            key_values(&self.keys),
            Value::Bytes(self.wallet_signature.to_vec()),
        ])
    }

    /// Its CE bytes, a kind 2 item's after its kind. Refused past 64 keys,
    /// its list's maximum: 0x0109, field 5.
    pub fn encode(&self) -> Result<Vec<u8>, Reject> {
        if self.keys.len() > usize::from(MAX_AUTH_KEYS) {
            return Err(Reject::field(codes::FIELD_BOUND, 5, 0));
        }
        Ok(encode("GrantAuthorization", &self.to_value()))
    }

    /// The authorization it is, as the reference reads a kind 2: principal
    /// and machine group zero, no limited key.
    pub fn authorization(&self) -> Authorization {
        Authorization {
            wallet: self.wallet,
            principal: ZERO32,
            auth_version: self.auth_version,
            ref_block_number: self.ref_block_number,
            ref_block_hash: self.ref_block_hash,
            machine_group: ZERO32,
            keys: self.keys.clone(),
            limited_key: None,
            wallet_signature: self.wallet_signature,
        }
    }

    /// An authorization as a kind 2, when it is one: principal and machine
    /// group zero and no limited key.
    pub fn of(a: &Authorization) -> Option<GrantAuthorization> {
        (a.principal == ZERO32 && a.machine_group == ZERO32 && a.limited().is_none()).then(|| GrantAuthorization {
            wallet: a.wallet,
            auth_version: a.auth_version,
            ref_block_number: a.ref_block_number,
            ref_block_hash: a.ref_block_hash,
            keys: a.keys.clone(),
            wallet_signature: a.wallet_signature,
        })
    }
}

/// An AUTH kind 3's body (8.1, rule version 2): a rejoin by the account's
/// own NAMED key `keyId`, for the block's `day`, its `signature` over
/// `rejoin_digest` by that key's pubkey under the vote's DST. Its detail
/// fields: `account` 1, `keyId` 2, `day` 3, `signature` 4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rejoin {
    pub account: B32,
    pub key_id: B32,
    pub day: u32,
    pub signature: [u8; 96],
}

impl Rejoin {
    fn from_value(v: &Value) -> Rejoin {
        let f = fields(v, 4);
        Rejoin { account: word(&f[0]), key_id: word(&f[1]), day: uint(&f[2]) as u32, signature: fixed(&f[3]) }
    }

    fn to_value(self) -> Value {
        Value::Struct(vec![
            Value::b32(&self.account),
            Value::b32(&self.key_id),
            Value::Uint(self.day.into()),
            Value::Bytes(self.signature.to_vec()),
        ])
    }

    /// Its CE bytes, 164, a kind 3 item's after its kind.
    pub fn encode(&self) -> Vec<u8> {
        encode("Rejoin", &self.to_value())
    }

    /// The digest its key signs on `network_id` (`rejoin_digest`).
    pub fn digest(&self, network_id: &B32) -> B32 {
        rejoin_digest(network_id, &self.account, self.day)
    }
}

/// Kind 3's `rejoinDigest` (8.1): `H("6529.ChainRejoin.v1", bytes32
/// NETWORK_ID, bytes32 account, uint32 day)`, signed by the account's
/// NAMED key under the vote's DST; its tag keeps it apart from votes and
/// possession proofs.
pub fn rejoin_digest(network_id: &B32, account: &B32, day: u32) -> B32 {
    Abi::tagged(REJOIN_TAG).bytes32(network_id).bytes32(account).uint(day.into()).hash()
}

/// An AUTH item's body by its kind; a kind 1 and a kind 5, the largest by
/// far, boxed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthItem {
    Authorization(Box<Authorization>),
    Grant(GrantAuthorization),
    Rejoin(Rejoin),
    /// Kind 5 (rule version 19): a kind 1 that the wallet's delegate
    /// signed, and the `delegateSeq` it signed under.
    ByDelegate(Box<Authorization>, u64),
    /// Kind 6 (rule version 19): a kind 2 that the account's delegate
    /// signed, and the `delegateSeq` it signed under.
    GrantByDelegate(GrantAuthorization, u64),
}

/// An AUTH item under the rule set in force (8.1): kind 1 under every rule
/// version; kinds 2 and 3 while the join rules run
/// (`Rules::grant_join_open`); kind 5 from rule version 19
/// (`Rules::wallet_delegates`), and kind 6 there while the join rules run
/// too. Any other kind, or one of these where its rules do not run, fails
/// 0x2C10 AUTH_KIND. Bytes that do not hold the kind's body exactly fail
/// with the CE code, its own field and item: `delegateSeq` is field 10 of
/// a kind 5 and field 7 of a kind 6.
pub fn decode_auth_item_under(bytes: &[u8], rules: &crate::rules::Rules) -> Result<AuthItem, Reject> {
    let kind = bytes.get(..2).map(|k| u16::from_be_bytes([k[0], k[1]]));
    match kind {
        Some(AUTH_KIND_AUTHORIZATION) => decode_auth_item(bytes).map(|a| AuthItem::Authorization(Box::new(a))),
        Some(AUTH_KIND_GRANT) if rules.grant_join_open() => {
            decode_all("GrantAuthorization", &bytes[2..]).map(|v| AuthItem::Grant(GrantAuthorization::from_value(&v)))
        }
        Some(AUTH_KIND_REJOIN) if rules.grant_join_open() => {
            decode_all("Rejoin", &bytes[2..]).map(|v| AuthItem::Rejoin(Rejoin::from_value(&v)))
        }
        Some(AUTH_KIND_BY_DELEGATE) if rules.wallet_delegates() => decode_all("AuthorizationByDelegate", &bytes[2..])
            .map(|v| {
                let (it, seq) = and_seq(&v, 9);
                AuthItem::ByDelegate(Box::new(Authorization::from_value(&it)), seq)
            }),
        Some(AUTH_KIND_GRANT_BY_DELEGATE) if rules.wallet_delegates() && rules.grant_join_open() => {
            decode_all("GrantAuthorizationByDelegate", &bytes[2..]).map(|v| {
                let (g, seq) = and_seq(&v, 6);
                AuthItem::GrantByDelegate(GrantAuthorization::from_value(&g), seq)
            })
        }
        _ => Err(Reject::new(codes::AUTH_KIND)),
    }
}

/// A kind 5's or a kind 6's decoded body: its earlier kind's `n` fields,
/// as that kind's struct, and `delegateSeq`, the field after them.
fn and_seq(v: &Value, n: usize) -> (Value, u64) {
    let f = fields(v, n + 1);
    (Value::Struct(f[..n].to_vec()), uint(&f[n]) as u64)
}

/// `body`, a struct's value, with `delegate_seq` as one more field.
fn with_seq(body: Value, delegate_seq: u64) -> Value {
    let Value::Struct(mut f) = body else { unreachable!("an item's body is a struct") };
    f.push(Value::Uint(delegate_seq.into()));
    Value::Struct(f)
}

/// A kind 5 item's bytes: `uint16 5 || Authorization || uint64
/// delegateSeq`, 8 more than the kind 1's. Refused as `Authorization::
/// encode` refuses.
pub fn encode_by_delegate_item(a: &Authorization, delegate_seq: u64) -> Result<Vec<u8>, Reject> {
    a.encode()?;
    let body = encode("AuthorizationByDelegate", &with_seq(a.to_value(), delegate_seq));
    Ok([&AUTH_KIND_BY_DELEGATE.to_be_bytes()[..], &body].concat())
}

/// A kind 6 item's bytes: `uint16 6 || GrantAuthorization || uint64
/// delegateSeq`, 147 and 146 a key. Refused as `GrantAuthorization::
/// encode` refuses.
pub fn encode_grant_by_delegate_item(g: &GrantAuthorization, delegate_seq: u64) -> Result<Vec<u8>, Reject> {
    g.encode()?;
    let body = encode("GrantAuthorizationByDelegate", &with_seq(g.to_value(), delegate_seq));
    Ok([&AUTH_KIND_GRANT_BY_DELEGATE.to_be_bytes()[..], &body].concat())
}

/// A kind 2 item's bytes: `uint16 2 || GrantAuthorization`, 139 and 146 a
/// key.
pub fn encode_grant_item(g: &GrantAuthorization) -> Result<Vec<u8>, Reject> {
    Ok([&AUTH_KIND_GRANT.to_be_bytes()[..], &g.encode()?].concat())
}

/// A kind 3 item's bytes: `uint16 3 || Rejoin`, 166.
pub fn encode_rejoin_item(r: &Rejoin) -> Vec<u8> {
    [&AUTH_KIND_REJOIN.to_be_bytes()[..], &r.encode()].concat()
}

/// A FAULTS item: `uint16 evidenceKind || body` (8.5), kinds 1 to 4.
/// Another kind fails 0x2C20 FAULT_KIND. A proposal's two headers are bytes
/// here; whether each is a SignedBlockHeader v1 of this network (0x2C21) is
/// the executor's, as are the checks that read state or the rules.
pub fn decode_fault_item(bytes: &[u8]) -> Result<Evidence, Reject> {
    // The kind is the item's first two bytes, as many as it has, read as a
    // big-endian number, and the body what follows: as the reference reads
    // it, so one byte 0x01 is kind 1 with no body.
    let head = &bytes[..bytes.len().min(2)];
    let kind = head.iter().fold(0u16, |k, b| k << 8 | u16::from(*b));
    let body = bytes.get(2..).unwrap_or(&[]);
    match kind {
        EVIDENCE_VOTES => {
            let v = decode_all("VoteEvidence", body)?;
            let f = fields(&v, 3);
            let (a, b) = (EvidenceVote::from_value(&f[1]), EvidenceVote::from_value(&f[2]));
            Ok(Evidence::Votes { key_id: word(&f[0]), a: Box::new(a), b: Box::new(b) })
        }
        EVIDENCE_PROPOSALS => {
            let v = decode_all("ProposalEvidence", body)?;
            let f = fields(&v, 2);
            let raw = |x: &Value| x.as_bytes().expect("bytes").to_vec();
            Ok(Evidence::Proposals { a: raw(&f[0]), b: raw(&f[1]) })
        }
        EVIDENCE_KEYS => {
            let v = decode_all("KeyRegistration", body)?;
            let keys = fields(&v, 1)[0].as_list().expect("a list").iter().map(ForeignKeyReg::from_value).collect();
            Ok(Evidence::Keys(keys))
        }
        EVIDENCE_PART => {
            let v = decode_all("EvidencePartItem", body)?;
            Ok(Evidence::Part(fields(&v, 1)[0].as_bytes().expect("bytes").to_vec()))
        }
        _ => Err(Reject::new(codes::FAULT_KIND)),
    }
}

/// A FAULTS item's bytes. Refused past an item list's or a header's
/// maximum.
pub fn encode_fault_item(e: &Evidence) -> Result<Vec<u8>, Reject> {
    let (kind, body) = match e {
        Evidence::Votes { key_id, a, b } => {
            // Each vote's fields within their CE bounds (16 parts, a bitmap
            // of 4,000 bytes, 4,096 `above` entries and foreign keys), named
            // by the vote's field: the first when both pass.
            for (field, x) in [(2, a), (3, b)] {
                if !x.in_bounds() {
                    return Err(Reject::field(codes::FIELD_BOUND, field, 0));
                }
            }
            (
                EVIDENCE_VOTES,
                encode("VoteEvidence", &Value::Struct(vec![Value::b32(key_id), a.to_value(), b.to_value()])),
            )
        }
        Evidence::Proposals { a, b } => {
            if a.len().max(b.len()) > MAX_HEADER_BYTES as usize {
                return Err(Reject::field(
                    codes::FIELD_BOUND,
                    if a.len() > MAX_HEADER_BYTES as usize { 1 } else { 2 },
                    0,
                ));
            }
            (
                EVIDENCE_PROPOSALS,
                encode("ProposalEvidence", &Value::Struct(vec![Value::Bytes(a.clone()), Value::Bytes(b.clone())])),
            )
        }
        Evidence::Keys(keys) => {
            if keys.len() > MAX_REGISTRATIONS as usize {
                return Err(Reject::field(codes::FIELD_BOUND, 1, 0));
            }
            let list = Value::List(keys.iter().map(ForeignKeyReg::to_value).collect());
            (EVIDENCE_KEYS, encode("KeyRegistration", &Value::Struct(vec![list])))
        }
        Evidence::Part(data) => {
            if data.len() > PART_DATA_MAX as usize {
                return Err(Reject::field(codes::FIELD_BOUND, 1, 0));
            }
            (EVIDENCE_PART, encode("EvidencePartItem", &Value::Struct(vec![Value::Bytes(data.clone())])))
        }
    };
    Ok([&kind.to_be_bytes()[..], &body].concat())
}

impl RosterFile {
    /// RosterFile v1 or v2: `uint16 0x4116 || uint16 version || (uint32
    /// tdhDay, list<GenesisAccount> accounts)`, v2's body v1's. Another
    /// schema or version fails 0x0105 UNKNOWN_SCHEMA.
    pub fn decode(bytes: &[u8]) -> Result<RosterFile, Reject> {
        let schema = bytes.get(..2).map(|b| u16::from_be_bytes([b[0], b[1]]));
        let version = bytes.get(2..4).map(|b| u16::from_be_bytes([b[0], b[1]]));
        let version = match (schema, version) {
            (Some(SCHEMA_ROSTER_FILE), Some(v @ (ROSTER_AUTHORIZATIONS | ROSTER_GRANTS))) => v,
            _ => return Err(Reject::new(codes::UNKNOWN_SCHEMA)),
        };
        let v = decode_all("RosterFileBody", &bytes[4..])?;
        let f = fields(&v, 2);
        let accounts = f[1]
            .as_list()
            .expect("a list")
            .iter()
            .map(|a| {
                let af = fields(a, 2);
                GenesisAccount { auth: Authorization::from_value(&af[0]), weight: uint(&af[1]) as u64 }
            })
            .collect();
        Ok(RosterFile { version, tdh_day: uint(&f[0]) as u32, accounts })
    }

    /// Its bytes, under its version. Refused past 13,796 accounts or an
    /// authorization's maxima, and at a version other than 1 or 2 (0x0105).
    pub fn encode(&self) -> Result<Vec<u8>, Reject> {
        if !matches!(self.version, ROSTER_AUTHORIZATIONS | ROSTER_GRANTS) {
            return Err(Reject::new(codes::UNKNOWN_SCHEMA));
        }
        if self.accounts.len() > MAX_GENESIS_ACCOUNTS as usize {
            return Err(Reject::field(codes::FIELD_BOUND, 2, 0));
        }
        let mut accounts = Vec::with_capacity(self.accounts.len());
        for a in &self.accounts {
            a.auth.encode()?;
            accounts.push(Value::Struct(vec![a.auth.to_value(), Value::Uint(a.weight.into())]));
        }
        let body =
            encode("RosterFileBody", &Value::Struct(vec![Value::Uint(self.tdh_day.into()), Value::List(accounts)]));
        Ok([&SCHEMA_ROSTER_FILE.to_be_bytes()[..], &self.version.to_be_bytes(), &body].concat())
    }

    /// Whether its accounts are seated by their daily grants (v2).
    pub fn by_grants(&self) -> bool {
        self.version == ROSTER_GRANTS
    }

    /// The file's own rules (8.1), which the release tooling checks before
    /// it ships one: every authorization of principal zero, with at least
    /// one key and no limited key; the accounts, each the wallet's address
    /// word, strictly ascending; each weight positive. Returns the index of
    /// the first account that breaks one. Checks 1 to 5 and 10 of each
    /// authorization are the executor's and the tooling's.
    pub fn check(&self) -> Result<(), usize> {
        let mut prev: Option<[u8; 20]> = None;
        for (i, a) in self.accounts.iter().enumerate() {
            let ok = a.auth.principal == [0; 32]
                && !a.auth.keys.is_empty()
                && a.auth.limited().is_none()
                && a.weight > 0
                && prev.is_none_or(|p| p < a.auth.wallet);
            if !ok {
                return Err(i);
            }
            prev = Some(a.auth.wallet);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_participation_bits() {
        // Twelve entries take two bytes, the second 0 when only indices
        // below 8 are set (8.3, `lowBits`).
        assert_eq!(participation_bits(12, [1, 5, 6]), Ok(vec![0x62, 0x00]));
        assert_eq!((participation_len(0), participation_len(8), participation_len(9)), (0, 1, 2));
        let mut bits = vec![0u8; 2];
        assert_eq!(include(&mut bits, 12, 11), Ok(true));
        assert_eq!(include(&mut bits, 12, 11), Ok(false), "a member counts once");
        assert_eq!(bits, [0x00, 0x08]);
        assert!(participates(&bits, 11) && !participates(&bits, 10) && !participates(&bits, 40));
        // Refusals: an index past the roster, bits past it, the wrong
        // length, a roster past the record.
        assert_eq!(include(&mut bits, 12, 12), Err(ParticipationError::Index));
        assert_eq!(bits, [0x00, 0x08]);
        assert_eq!(check_participation(&[0x00, 0x10], 12), Err(ParticipationError::PastTheRoster));
        assert_eq!(check_participation(&[0xff, 0x0f], 12), Ok(()));
        assert_eq!(check_participation(&[0xff, 0xff], 16), Ok(()));
        assert_eq!(check_participation(&[0x00], 12), Err(ParticipationError::Length));
        assert_eq!(check_participation(&[0, 0, 0], 12), Err(ParticipationError::Length));
        assert_eq!(participation_bits(32_001, []), Err(ParticipationError::TooManyEntries));
        assert_eq!(participation_bits(32_000, [31_999]).map(|b| (b.len(), b[3_999])), Ok((4_000, 0x80)));
    }

    #[test]
    fn the_auth_version() {
        // Above the last applied, which is 0 when the account has none: so
        // at least 1 (8.1's check 7).
        assert_eq!(check_auth_version(1, 0), Ok(()));
        assert_eq!(check_auth_version(0, 0), Err(Reject::field(codes::AUTH_VERSION, 3, 0)));
        assert_eq!(check_auth_version(7, 7), Err(Reject::field(codes::AUTH_VERSION, 3, 0)));
        assert_eq!(check_auth_version(8, 7), Ok(()));
        assert_eq!(Reject::field(codes::AUTH_VERSION, 3, 0).detail, 0x0003_0000);
    }

    #[test]
    fn a_description_refuses_a_signer_it_cannot_carry() {
        // An index at n or above, an index or a keyId given twice, a count
        // of 0: 0x2C08 at the signer's place, the signers first.
        let at = |j| Err(Reject::field(codes::VOTE_COUNTS, 0, j));
        assert_eq!(Description::of(12, &[(3, 1), (12, 1)], &[]), at(2), "index n");
        assert_eq!(Description::of(12, &[(3, 1), (40, 1)], &[]), at(2), "an index past the bitmap");
        assert_eq!(Description::of(12, &[(3, 1), (3, 2)], &[]), at(2), "an index twice");
        assert_eq!(Description::of(12, &[(3, 0)], &[]), at(1), "a count of 0");
        let k = |b: u8| [b; 32];
        assert_eq!(Description::of(12, &[(3, 1)], &[(k(9), 1), (k(9), 2)]), at(3), "a keyId twice");
        assert_eq!(Description::of(12, &[], &[(k(9), 0)]), at(1), "a foreign count of 0");
        // What it carries: bits, `above` and the foreign keys ascending.
        let d = Description::of(13, &[(11, 1), (3, 2), (12, 1)], &[(k(9), 1), (k(8), 3)]).unwrap();
        assert_eq!(d.bits, vec![0x08, 0x18]);
        assert_eq!(d.above, vec![RosterCount { index: 3, count: 2 }]);
        assert_eq!(d.foreign.iter().map(|f| (f.key_id, f.count)).collect::<Vec<_>>(), vec![(k(8), 3), (k(9), 1)]);
    }
}
