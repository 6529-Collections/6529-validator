//! Contract wallets' approvals read from Ethereum, version 2 of the
//! approvals contract (P61 "6529 Approvals v2 on Ethereum: rule version
//! 18", proposed): the parts that need no state. chain-exec reads state for
//! it: APPROVAL_PROVE's handler, APPROVAL_PROVEN_END, step 8's second pass
//! and the records a transaction uses (its own `approvals`). Row 18 of the
//! table opens it: its define calls `open` over row 17's definition, which
//! sets the definition's flag (`Definition::eth_approvals`, read through
//! `Rules::eth_approvals` from `RULE_VERSION` on), with
//! `params::KEYS_APPROVALS` among its `keys_added` and `entry_params` in its
//! entry, approvalsContract zero (`opened` composes it for a test). Rule
//! versions 1 to 17 and rule set L run none of it.
//!
//! - **The gate**: approvalsContract (0x063A). While it is zero
//!   APPROVAL_PROVE fails 0x0107 at step 1 (`prove_open`), a keyType-3
//!   entry 0 0x0204 at step 5, header field 3, and a keyType-3 co-signer
//!   0x010F, its item (`contract_wallets`).
//! - **The keys** (`entry_params`, `key_faults`): ethApprovalLifetimeMs,
//!   approvalsContract and approvalFactsUntil, all three where the
//!   definition runs APPROVAL_PROVE and none elsewhere. The entry also
//!   raises maxTxWork to 6,150,000 (`MAX_TX_WORK_ENTRY`), so the worst
//!   PROPOSAL_APPROVE fits with its approvers' marks.
//! - **The prices** (5.4): APPROVAL_PROVE's opWork 66,600, its bound's
//!   600 bytes, a keyType-3 entry's sigWork 10,700 and APPROVAL_PROVEN_END's
//!   8,700; each compute figure is marked for cost_bench. The opWork and
//!   the bound each carry the one way to sign's part: the wallet's
//!   Receivable read, 3,700, and its mark, 91 bytes.
//!
//! - **The contract** (`APPROVALS_CONTRACT`, its runtime code hash, the
//!   `Approved` event's topic0 and the three approve functions' selectors)
//!   stores one word per approval in one of two mappings: `withCode` at
//!   slot 0 (root 0), written by a caller that has code, and `withoutCode`
//!   at slot 1 (root 1), written by one that has none. Only root 0 ever
//!   counts on the chain. A word is never changed once set.
//! - **Identifiers**: `signers_hash` over a signature list, the kind 1
//!   approval's id (`approval_id`), `change_id`, the stored word's `slot`
//!   and the `word` itself, exactly the vectors file's formulas.
//! - **The word** (`decode_word`): its Ethereum block B in bits 0-63, the
//!   caller's code facts in bits 64-119, nothing above. The facts are the
//!   code's length shifted left 24 bits with its first three bytes, and
//!   `classify_facts` reads them as no code, an EIP-7702 delegation, a
//!   contract, or a shape the contract cannot write.
//! - **APPROVAL_PROVE** (opType 0x0128): its body, `(address wallet, uint8
//!   kind, bytes32 id, uint64 number, uint64 codeAt)`, its CE codec and
//!   step 6's rules (`check_prove`).
//! - **keyType 3 at step 5** (catalogue N2.1): entry 0 of keyType 3 has an
//!   empty `sig` and an empty `proof`, its wallet the header's `keyId`; a
//!   co-signer of keyType 3 is role 2 with an empty `sig` and its wallet's
//!   20-byte address, not zero, as `proof` (`entry_form`). Only where the
//!   rule set is at rule version 18 or later and lists the key type
//!   (`contract_wallets`); below that keyType 3 fails 0x0204, header field
//!   3, whatever the definition lists. It stands only where the list names
//!   it: entry 0 with principal zero on `OWN_OPS` and with a principal on
//!   `MEMBER_OPS`, in header row 3 (`check_key_type`, before rows 2, 4
//!   and 5); a co-signer with a principal on `MEMBER_OPS` and with
//!   principal zero on `COSIGNER_ZERO_OPS`, in the signature list's rule
//!   (`cosigner_signs`). No other role takes it.
//! - **APPROVAL_PROVE's signers** are each of keyType 1, the section's own
//!   rule (`key_type_1_only`); rule version 18 does not open it to 1.29's
//!   key types 5 and 6, though 0x0D01 and 0x0D02 take them (1.20): entry 0
//!   of keyType 5 or 6 fails 0x0204, header field 3, in header row 3
//!   (`check_key_type`); a co-signer or a role-8 entry of another key type
//!   0x010F, its item.
//! - **A contract wallet's Receivable**: the envelope writes a keyType-3
//!   signer's, where none is, at schemaVersion 2 with flags bit 1,
//!   APPROVAL_SIGNER (`RECEIVABLE_APPROVAL_SIGNER`), `09 04 00 02 02`, 91
//!   bytes, so the envelope's worst state is 237 bytes when entry 0 is
//!   keyType 3 (`work::envelope_state_bytes`). An identity's POLICY_SET and
//!   RECOVERY_START refuse a new member whose Receivable has the bit,
//!   0x2206 (chain-exec's `handlers::policy`).
//! - **One way to sign** (rule version 18): an address signs by key or by
//!   approval, never both, and its Receivable says which. Version 1, or
//!   version 2 without APPROVAL_SIGNER, is a key signer; version 2 with it
//!   an approval signer; none, an address that has not signed yet, whose
//!   first signature sets the mark. Step 8 refuses a key signature for an
//!   approval signer, KEY_ON_APPROVAL_WALLET (0x021A), and a keyType-3
//!   entry for a key signer, APPROVAL_ON_KEY_WALLET (0x021B), each naming
//!   its entry; the key side runs from rule version 18 whatever the gate.
//!   APPROVAL_PROVE refuses a key signer's wallet, APPROVER_SIGNS_BY_KEY
//!   (0x2128), and marks the wallet it proves. chain-exec's `approvals`
//!   holds the reads; the key signatures outside the list refuse an
//!   approval signer each with its own code.
//!
//! ```text
//! signersHash = keccak256(for each entry, in order:
//!                         uint8 role || uint8 keyType || bytes32 address word
//!                         [|| bytes32 wallet word, for a role-8 entry alone])
//! id          = keccak256(bytes32 txId || bytes32 signersHash)        kind 1
//! changeId    = keccak256(uint8 kind || bytes32 id)
//! slot        = keccak256(changeId || keccak256(networkId ||
//!                         keccak256(addressWord(wallet) || bytes32(root))))
//! word        = (facts << 64) | B
//! facts       = (code length << 24) | the code's first three bytes
//! ```

use std::sync::OnceLock;

use crate::codes::{self, Reject};
use crate::hash::{address_word, keccak256, keccak256_parts, uint_word, B32, ZERO32};
use crate::header::{SigEntry, TxHeader, ROLE_COSIGNER, ROLE_SIGNER};
use crate::ops::code;
use crate::params::Param;
use crate::passkeys::{KEY_TYPE_P256, KEY_TYPE_WEBAUTHN};
use crate::rules::Rules;
use crate::schema::{Fields, Reader, Registry, Ty, Value};
use crate::versions::Definition;
use crate::wave_ops::{body, BodyField};

/// The rule version that brings the approvals' reader onto the chain, the
/// one place it is named: the row of that rule version calls `open`, and
/// `Rules::eth_approvals` reads the definition's flag only from it. The
/// tests hold the row and the gates to it.
pub const RULE_VERSION: u32 = 18;

/// keyType 3, CONTRACT_WALLET (P28 7.8): a wallet with no key on this
/// chain, which signs by an approval it made on Ethereum.
pub const KEY_TYPE_CONTRACT: u8 = 3;

/// APPROVAL_PROVE's opType (0x0128, proposed): it records, from proven
/// Ethereum facts, that a wallet approved one id.
pub const APPROVAL_PROVE: u16 = code::APPROVAL_PROVE;

/// The operations a contract wallet's entry 0 signs with principal zero, for
/// its own address account: BALANCE_TRANSFER, PENDING_CLAIM, IDENTITY_EXIT,
/// DELEGATION_REVOKE and DELEGATION_RENOUNCE. Any other fails 0x0204 at step
/// 5, header field 3 (`check_key_type`).
pub const OWN_OPS: [u16; 5] = [
    code::BALANCE_TRANSFER,
    code::PENDING_CLAIM,
    code::IDENTITY_EXIT,
    code::DELEGATION_REVOKE,
    code::DELEGATION_RENOUNCE,
];

/// The operations a contract wallet signs as a member of a shared account
/// in 1.9's direct mode, the five a shared account signs: as entry 0 with
/// a principal that is not zero, and as a co-signer (role 2) there:
/// BALANCE_TRANSFER, NONCE_SKIP, POLICY_SET, RECOVERY_START and
/// POLICY_CANCEL. Any other fails 0x0204, header field 3, for entry 0
/// (`check_key_type`) and 0x010F, its item, for a co-signer
/// (`cosigner_signs`). Each operation's own rules still apply.
pub const MEMBER_OPS: [u16; 5] =
    [code::BALANCE_TRANSFER, code::NONCE_SKIP, code::POLICY_SET, code::RECOVERY_START, code::POLICY_CANCEL];

/// The operations a contract wallet co-signs (role 2) with principal zero,
/// where a key wallet's own rules (1.29) name its address:
/// BALANCE_TRANSFER, PENDING_CLAIM, whose principal is always zero, and
/// POLICY_SET, RECOVERY_START and POLICY_CANCEL in their principal-zero
/// forms. NONCE_SKIP has no principal-zero form (1.29). Any other fails
/// 0x010F, its item (`cosigner_signs`).
pub const COSIGNER_ZERO_OPS: [u16; 5] =
    [code::BALANCE_TRANSFER, code::PENDING_CLAIM, code::POLICY_SET, code::RECOVERY_START, code::POLICY_CANCEL];

/// The nonce lane a contract wallet's own address account keeps (1.3,
/// header row 6): a keyType-3 entry 0 with principal zero signs in lanes 0
/// to 14, and lane 15 fails 0x010E, header field 6, after row 5
/// (`envelope::check_header`). The lane is kept for the appointment of the
/// wallet's delegate, which a later rule version opens, so nothing the
/// wallet approves executes there before then. A shared account's lanes
/// are its own, and the row reads entry 0 alone: it holds no co-signer to
/// a lane.
pub const KEPT_LANE: u32 = 15;

/// The contract's approval kinds, fixed in its code. Rule version 18 is
/// to execute kind 1 alone; the ids of all three are computed here.
pub mod kind {
    /// `approveTransaction(networkId, txId, signersHash)`.
    pub const TRANSACTION: u8 = 1;
    /// `approveValidatorKeys(networkId, digest)`.
    pub const VALIDATOR_KEYS: u8 = 2;
    /// `approveProposal(networkId, digest)`.
    pub const PROPOSAL: u8 = 3;
}

/// The mapping a word sits in: `withCode`, slot 0, written by a caller
/// with code; the only one that counts.
pub const ROOT_WITH_CODE: u8 = 0;
/// `withoutCode`, slot 1, written by a caller with no code; it never
/// counts.
pub const ROOT_WITHOUT_CODE: u8 = 1;

/// The contract's address on every Ethereum chain: CREATE2 through the
/// deterministic deployment proxy with salt
/// keccak256("6529chain.approvals.v2").
pub const APPROVALS_CONTRACT: [u8; 20] = [
    0x96, 0x36, 0xa7, 0xbd, 0x8f, 0xa6, 0x53, 0xd9, 0xcb, 0x1a, 0x71, 0x8b, 0x7c, 0xcc, 0xee, 0xb9, 0x72, 0x15, 0x60,
    0x3e,
];

/// keccak256 of the contract's runtime code, as an account read at any
/// block after its deployment shows it.
pub const RUNTIME_CODE_HASH: B32 = [
    0xe0, 0xbc, 0x0d, 0x94, 0xe4, 0xca, 0x9c, 0x57, 0x59, 0xbd, 0xe2, 0x07, 0x69, 0xe2, 0xf0, 0x10, 0xfd, 0xf3, 0x57,
    0x72, 0x58, 0xb7, 0x78, 0xdd, 0x1d, 0x5c, 0x69, 0xd8, 0x96, 0x57, 0xdc, 0xff,
];

/// The event each approval emits; the stored word is what the chain reads.
pub const APPROVED_SIGNATURE: &str = "Approved(address,bytes32,bytes32,uint56)";

/// keccak256 of `APPROVED_SIGNATURE`, the event's topic0.
pub const APPROVED_TOPIC0: B32 = [
    0x7a, 0xc9, 0x2b, 0x0f, 0x55, 0x9e, 0xa0, 0xdb, 0xfd, 0x17, 0x74, 0x8c, 0x95, 0xdf, 0x7a, 0xee, 0xc2, 0x6a, 0xd0,
    0x77, 0x2a, 0x53, 0x4a, 0x01, 0xed, 0x73, 0xfb, 0x32, 0x66, 0xd7, 0x67, 0x68,
];

/// The three approve functions' selectors, by kind.
pub const SELECTOR_APPROVE_TRANSACTION: [u8; 4] = [0x76, 0x61, 0x98, 0xc1];
pub const SELECTOR_APPROVE_VALIDATOR_KEYS: [u8; 4] = [0xcd, 0xe4, 0x0b, 0xc4];
pub const SELECTOR_APPROVE_PROPOSAL: [u8; 4] = [0xde, 0x5d, 0x6b, 0xbc];

/// The facts of an EIP-7702 account: 23 bytes of code beginning 0xef0100.
pub const DELEGATION_FACTS: u64 = 0x17ef_0100;

/// The bits the facts take in the word, bits 64-119: a uint56.
pub const FACTS_BITS: u32 = 56;

/// Whether `rules` admits keyType 3 at step 5: a rule set that runs the
/// approvals (`Rules::eth_approvals`, from rule version 18), with the key
/// type in its definition, and the gate open, a non-zero
/// approvalsContract. Below rule version 18 keyType 3 fails 0x0204 even
/// where a definition lists it, and so it does while the gate is closed.
pub fn contract_wallets(rules: &Rules) -> bool {
    rules.eth_approvals() && rules.key_types.contains(&KEY_TYPE_CONTRACT) && gate_open(rules)
}

/// Whether approvalsContract is set: zero closes the gate.
pub fn gate_open(rules: &Rules) -> bool {
    // Keep the inherited gate unchanged outside the delegate definition.
    // An invalid parameter must never become delegate authority.
    if rules.wallet_delegates() {
        return rules.approvals_contract == APPROVALS_CONTRACT;
    }
    rules.approvals_contract != [0; 20]
}

/// Step 1's test for an operation at an opVersion: the rule set runs it,
/// for APPROVAL_PROVE the gate is open (`prove_open`), and for a contract
/// wallet's delegate's two operations the rule set runs the delegates
/// (rule version 19, `wallet_delegates::ops_open`). Else 0x0107.
pub fn runs(rules: &Rules, op_type: u16, op_version: u16) -> bool {
    let delegates = crate::wallet_delegates::OPS.contains(&op_type);
    rules.runs(op_type, op_version)
        && (op_type != APPROVAL_PROVE || prove_open(rules))
        && (!delegates || crate::wallet_delegates::ops_open(rules, op_type, op_version))
}

/// Whether step 1 takes APPROVAL_PROVE: a rule set that runs the
/// approvals (`Rules::eth_approvals`, from rule version 18), the
/// definition running it at opVersion 1, and the gate open. Else 0x0107.
pub fn prove_open(rules: &Rules) -> bool {
    rules.eth_approvals() && rules.ops.contains(&(APPROVAL_PROVE, 1)) && gate_open(rules)
}

/// The selector of the function that makes an approval of `kind`; `None`
/// for another kind.
pub fn selector(kind: u8) -> Option<[u8; 4]> {
    match kind {
        kind::TRANSACTION => Some(SELECTOR_APPROVE_TRANSACTION),
        kind::VALIDATOR_KEYS => Some(SELECTOR_APPROVE_VALIDATOR_KEYS),
        kind::PROPOSAL => Some(SELECTOR_APPROVE_PROPOSAL),
        _ => None,
    }
}

// ------------------------------------------------------------ identifiers

/// One entry of a signature list as signersHash covers it, from step 8's
/// first pass (`envelope::list_addresses`): its role, its key type, its
/// address, and for a role-8 entry alone the wallet its proof names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListEntry {
    pub role: u8,
    pub key_type: u8,
    /// Recovered over the txId for keyType 1, the key address for keyTypes
    /// 5 and 6, keyId's for a keyType-3 entry 0, carried for a keyType-3
    /// co-signer; a sponsor's recovered over its approval, and a role-8
    /// entry's key address over its wallet's message.
    pub address: [u8; 20],
    /// A role-8 entry's wallet; `None` for every other role.
    pub wallet: Option<[u8; 20]>,
    /// From rule version 19 (`wallet_delegates`), a keyType-24 entry's key
    /// address d, recovered beside its `address`, the wallet w it signs
    /// for; `None` for every other entry. signersHash covers no key
    /// address.
    pub key: Option<[u8; 20]>,
}

impl ListEntry {
    /// An entry of any role but 8, with no key address.
    pub const fn new(role: u8, key_type: u8, address: [u8; 20]) -> ListEntry {
        ListEntry { role, key_type, address, wallet: None, key: None }
    }
}

/// signersHash over every entry of a signature list, in list order: each
/// entry's role, key type and address word, 34 bytes, and after them a
/// role-8 entry's wallet word, 66 bytes in all. It covers no `sig` and no
/// `proof` bytes.
pub fn signers_hash(entries: &[ListEntry]) -> B32 {
    let mut b = Vec::with_capacity(entries.len() * 66);
    for e in entries {
        b.push(e.role);
        b.push(e.key_type);
        b.extend_from_slice(&address_word(&e.address));
        if let Some(w) = &e.wallet {
            b.extend_from_slice(&address_word(w));
        }
    }
    keccak256(&b)
}

/// Kind 1's id: `keccak256(txId || signersHash)`.
pub fn approval_id(tx_id: &B32, signers_hash: &B32) -> B32 {
    keccak256_parts(&[tx_id, signers_hash])
}

/// `changeId = keccak256(uint8 kind || bytes32 id)`, 33 bytes hashed.
pub fn change_id(kind: u8, id: &B32) -> B32 {
    keccak256_parts(&[&[kind], id])
}

/// The slot of `wallet`'s word for `change_id` on the network
/// `network_id`, in the mapping at `root` (`ROOT_WITH_CODE` or
/// `ROOT_WITHOUT_CODE`).
pub fn slot(wallet: &[u8; 20], network_id: &B32, change_id: &B32, root: u8) -> B32 {
    let inner = keccak256_parts(&[&address_word(wallet), &uint_word(u128::from(root))]);
    let mid = keccak256_parts(&[network_id, &inner]);
    keccak256_parts(&[change_id, &mid])
}

/// The mapping a call with code facts `facts` writes: root 1 for a caller
/// with no code (facts 0), root 0 otherwise.
pub fn root_of(facts: u64) -> u8 {
    if facts == 0 {
        ROOT_WITHOUT_CODE
    } else {
        ROOT_WITH_CODE
    }
}

/// The facts the contract records for a caller whose code is `code`: its
/// length shifted left 24 bits, with its first three bytes, zeros where the
/// code is shorter. Zero for no code.
pub fn code_facts(code: &[u8]) -> u64 {
    let mut first = [0u8; 4];
    for (i, b) in code.iter().take(3).enumerate() {
        first[i + 1] = *b;
    }
    let len = u64::try_from(code.len()).unwrap_or(u64::MAX);
    (len << 24) | u64::from(u32::from_be_bytes(first))
}

/// The word an approval made in Ethereum block `block` by a caller with
/// code facts `facts` stores: `(facts << 64) | block`, a big-endian
/// uint256.
pub fn word(block: u64, facts: u64) -> B32 {
    let mut w = ZERO32;
    w[16..24].copy_from_slice(&facts.to_be_bytes());
    w[24..].copy_from_slice(&block.to_be_bytes());
    w
}

/// A stored word read as an approval: its Ethereum block B and its
/// caller's code facts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approval {
    /// B, bits 0-63: the block the approval was made in, at least 1.
    pub block: u64,
    /// Bits 64-119: the caller's code facts (`code_facts`).
    pub facts: u64,
}

/// Why a stored word is no approval the contract can have written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WordFault {
    /// A bit at 120 or above is set.
    HighBits,
    /// Bits 0-63, the block, are zero in a word that is not.
    ZeroBlock,
}

/// A stored word: `Ok(None)` for the zero word, no approval; the block and
/// facts of one the contract can have written; or why it can't have, any
/// of bits 120-255 set, or a zero block.
pub fn decode_word(w: &B32) -> Result<Option<Approval>, WordFault> {
    if *w == ZERO32 {
        return Ok(None);
    }
    if w[..17].iter().any(|b| *b != 0) {
        return Err(WordFault::HighBits);
    }
    let mut facts = [0u8; 8];
    facts[1..].copy_from_slice(&w[17..24]);
    let mut block = [0u8; 8];
    block.copy_from_slice(&w[24..]);
    let block = u64::from_be_bytes(block);
    if block == 0 {
        return Err(WordFault::ZeroBlock);
    }
    Ok(Some(Approval { block, facts: u64::from_be_bytes(facts) }))
}

/// What a word's code facts say of its caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Facts {
    /// Facts 0: a caller with no code, a key wallet or a contract inside its
    /// constructor.
    NoCode,
    /// Exactly `DELEGATION_FACTS`: an EIP-7702 account.
    Delegation,
    /// A length of at least 1, the bytes past the length zero, and a first
    /// byte other than 0xEF.
    Contract,
    /// Anything else, which the contract cannot write: facts above bit 55,
    /// a length of 0 with a non-zero prefix, a length of 1 with a non-zero
    /// second or third byte, a length of 2 with a non-zero third byte, and
    /// every 0xEF-first value but the delegation's.
    Impossible,
}

/// Classifies code facts (`Facts`).
pub fn classify_facts(facts: u64) -> Facts {
    if facts == 0 {
        return Facts::NoCode;
    }
    if facts == DELEGATION_FACTS {
        return Facts::Delegation;
    }
    if facts >> FACTS_BITS != 0 {
        return Facts::Impossible;
    }
    let len = facts >> 24;
    let prefix = facts & 0x00ff_ffff;
    let past_len_zero = match len {
        0 => false,
        1 => prefix & 0xffff == 0,
        2 => prefix & 0xff == 0,
        _ => true,
    };
    if !past_len_zero || prefix >> 16 == 0xef {
        return Facts::Impossible;
    }
    Facts::Contract
}

/// The co-signers' order (the catalogue's step 8 rule, whatever their key
/// types): their addresses, recovered or carried, strictly ascending, and
/// none of them entry 0's. A list out of order has another signersHash
/// and is refused all the same.
pub fn cosigners_ascend(entry0: &[u8; 20], cosigners: &[[u8; 20]]) -> bool {
    cosigners.iter().all(|a| a != entry0) && cosigners.windows(2).all(|p| p[0] < p[1])
}

// ------------------------------------------------------------ the body

body! {
    /// APPROVAL_PROVE (0x0128): records, from proven Ethereum facts, that
    /// `wallet` approved `id` under `kind`.
    ApprovalProve {
        /// The approving address; not zero.
        wallet: [u8; 20] = "wallet",
        /// The approval's kind: 1, the one kind rule version 18 reads
        /// (`kind`).
        kind: u8 = "kind",
        /// For kind 1, `keccak256(txId || signersHash)`; not zero.
        id: B32 = "id",
        /// H: a held header's block, where the word is proven.
        number: u64 = "number",
        /// G: a held header's block, where the wallet's code is proven,
        /// below the approval's block; not zero.
        code_at: u64 = "codeAt",
    }
}

/// The body's CE struct.
pub const BODY_STRUCT: &str = "ApprovalProveBody";

/// The body's fields as its CE struct has them: 20 + 1 + 32 + 8 + 8 = 69
/// bytes on the wire.
pub fn body_fields() -> Fields {
    vec![
        ("wallet", Ty::Address),
        ("kind", Ty::Uint(8)),
        ("id", Ty::BytesN(32)),
        ("number", Ty::Uint(64)),
        ("codeAt", Ty::Uint(64)),
    ]
}

/// A registry of the body alone, its CE codec and EIP-712 type, until the
/// schema row joins the operations' registry.
pub fn body_registry() -> &'static Registry {
    static R: OnceLock<Registry> = OnceLock::new();
    R.get_or_init(|| Registry::with_structs(vec![(BODY_STRUCT, body_fields())]))
}

/// The body's CE bytes.
pub fn encode_body(o: &ApprovalProve) -> Vec<u8> {
    body_registry().encode_vec(&Ty::Struct(BODY_STRUCT), &o.to_value()).expect("every field fits its type")
}

/// The body from exactly its CE bytes: a fault names its field, as step 1
/// names one; bytes left over are 0x0102 TRAILING_BYTES with no detail.
pub fn decode_body(bytes: &[u8]) -> Result<ApprovalProve, Reject> {
    let mut r = Reader::new(bytes);
    let v = body_registry().decode_body(BODY_STRUCT, &mut r)?;
    r.finish().map_err(Reject::new)?;
    ApprovalProve::from_value(&v).ok_or(Reject::new(codes::MALFORMED))
}

/// APPROVAL_PROVE's step 6, in field order: `wallet` not zero (0x010D,
/// field 1); `kind` 1, the one kind rule version 18 reads (0x010A, field
/// 2); `id` not zero (0x010D, field 3); `number` not zero (0x010D, field
/// 4); `codeAt` not zero (0x010D, field 5). The handler holds `codeAt`
/// below the approval's block.
pub fn check_prove(o: &ApprovalProve) -> Result<(), Reject> {
    if o.wallet == [0; 20] {
        return Err(Reject::field(codes::FIELD_RULE, 1, 0));
    }
    if o.kind != kind::TRANSACTION {
        return Err(Reject::field(codes::BAD_ENUM, 2, 0));
    }
    if o.id == ZERO32 {
        return Err(Reject::field(codes::FIELD_RULE, 3, 0));
    }
    if o.number == 0 {
        return Err(Reject::field(codes::FIELD_RULE, 4, 0));
    }
    if o.code_at == 0 {
        return Err(Reject::field(codes::FIELD_RULE, 5, 0));
    }
    Ok(())
}

// ------------------------------------------------------------ step 5

/// Header row 3's rule version 18 rules, after the definition's key types
/// and with the row's other rules, so before row 2 and rows 4 to 6 (1.3's
/// order): keyType 3 only where `contract_wallets` holds and the list
/// names `op_type` for entry 0 with the header's principal
/// (`entry0_signs`); and keyType 5 or 6 never on an operation whose
/// signers are each of keyType 1 (`key_type_1_only`). Else 0x0204, header
/// field 3 (`0x01030000`). Rows 4 to 6 (`keyId` an address word, no
/// `authRef`, and at principal zero no lane `KEPT_LANE`) are the
/// envelope's, as rows 4 and 5 are for keyTypes 5 and 6, and so are the
/// entries' forms. Nothing for another key type. From rule version 19 the
/// list is gone (`wallet_delegates::signs`): keyType 3 stands as entry 0
/// on every operation, but for that rule version's exceptions
/// (`wallet_delegates::check_exceptions`).
pub fn check_key_type(h: &TxHeader, op_type: u16, rules: &Rules) -> Result<(), Reject> {
    let listed = entry0_signs(&h.principal, op_type) || crate::wallet_delegates::signs(rules);
    let contract = h.key_type == KEY_TYPE_CONTRACT && !(contract_wallets(rules) && listed);
    let passkey = matches!(h.key_type, KEY_TYPE_P256 | KEY_TYPE_WEBAUTHN) && key_type_1_only(op_type);
    if contract || passkey {
        return Err(Reject::header(codes::KEY_TYPE_NOT_ALLOWED, 3));
    }
    Ok(())
}

/// Whether every signer of an `op_type` transaction is of keyType 1:
/// APPROVAL_PROVE's, by the section's own rule, which does not open it to
/// 1.29's key types 5 and 6 as 1.20 opens 0x0D01 and 0x0D02: entry 0 (header
/// row 3, `check_key_type`, else 0x0204), and each co-signer and role-8
/// entry (the signature list's rule, `envelope::cosigner_key_type` and
/// `envelope::role8_entries`, else 0x010F, its item). Step 1 has refused
/// APPROVAL_PROVE under a rule set that does not run it.
pub fn key_type_1_only(op_type: u16) -> bool {
    op_type == APPROVAL_PROVE
}

/// Whether the list names `op_type` for a keyType-3 entry 0 with
/// `principal`: for its own address account, principal zero, `OWN_OPS`;
/// with any other principal `MEMBER_OPS`, a shared account's (step 9
/// refuses every other principal, 0x0205).
pub fn entry0_signs(principal: &B32, op_type: u16) -> bool {
    let ops: &[u16] = if *principal == ZERO32 { &OWN_OPS } else { &MEMBER_OPS };
    ops.contains(&op_type)
}

/// Whether the list names `op_type` for a keyType-3 co-signer (role 2,
/// the one later role keyType 3 takes) with `principal`: a shared
/// account's member, a principal that is not zero, `MEMBER_OPS`; under a
/// key wallet's own rules, principal zero, `COSIGNER_ZERO_OPS`. The
/// signature list's rule checks it with the entry's role and key type
/// (`envelope::cosigner_key_type`), else 0x010F, its item.
pub fn cosigner_signs(principal: &B32, op_type: u16) -> bool {
    let ops: &[u16] = if *principal == ZERO32 { &COSIGNER_ZERO_OPS } else { &MEMBER_OPS };
    ops.contains(&op_type)
}

/// The detail item of list entry `i`, counted from 0: i + 1.
fn item(i: usize) -> u32 {
    u32::try_from(i).unwrap_or(u32::MAX).saturating_add(1)
}

/// Whether a list holds a keyType-3 entry: what step 8's second pass,
/// step 9's principal rule and the envelope's use of the records read.
pub fn holds_contract(sigs: &[SigEntry]) -> bool {
    sigs.iter().any(|s| s.key_type == KEY_TYPE_CONTRACT)
}

/// Whether `s` is a keyType-3 entry in its one form for its role: entry 0
/// (role 0) with an empty `sig` and an empty `proof`; a co-signer (role 2)
/// with an empty `sig` and as `proof` exactly 20 bytes, a non-zero address.
/// No other role takes keyType 3.
pub fn entry_form(s: &SigEntry) -> bool {
    if s.key_type != KEY_TYPE_CONTRACT || !s.sig.is_empty() {
        return false;
    }
    match s.role {
        ROLE_SIGNER => s.proof.is_empty(),
        ROLE_COSIGNER => s.proof.len() == 20 && s.proof.iter().any(|b| *b != 0),
        _ => false,
    }
}

/// The wallet a keyType-3 entry in its form signs for: entry 0's is the
/// header's `keyId`, a co-signer's its `proof`. `None` for an entry not in
/// its form, or an entry 0 whose `keyId` is no address word.
pub fn entry_wallet(s: &SigEntry, h: &TxHeader) -> Option<[u8; 20]> {
    if !entry_form(s) {
        return None;
    }
    match s.role {
        ROLE_SIGNER => crate::hash::word_address(&h.key_id),
        _ => s.proof.as_slice().try_into().ok(),
    }
}

/// Whether `w` is the wallet of a keyType-3 co-signer of `sigs`, one in its
/// form: the envelope writes its Receivable with APPROVAL_SIGNER
/// (`RECEIVABLE_APPROVAL_SIGNER`), as it does a keyType-3 entry 0's. From
/// rule version 19 a merge's entry too, in the same later form
/// (`wallet_delegates::entry_form`), which step 5 admits from that rule
/// version alone.
pub fn contract_cosigner(sigs: &[SigEntry], w: &[u8; 20]) -> bool {
    let later = |s: &SigEntry| s.role != ROLE_SIGNER && crate::wallet_delegates::entry_form(s);
    sigs.iter().any(|s| s.key_type == KEY_TYPE_CONTRACT && later(s) && s.proof.as_slice() == w.as_slice())
}

// ------------------------------------------------------------ the row

/// The record's family, EthApprovalProven: chain-state's
/// `keys::ETH_APPROVAL_PROVEN_FAMILY`.
pub const FAMILY: u16 = 0x0129;

/// APPROVAL_PROVEN_END (queue item 0x0F44, queue 1): ends a record at its
/// `expiresMs`. `objectRef` the wallet's address word, `data` the 32-byte
/// changeId.
pub const APPROVAL_PROVEN_END: u16 = 0x0F44;

/// The bytes of an APPROVAL_PROVEN_END's `data`: the changeId.
pub const PROVEN_END_DATA_BYTES: usize = 32;

/// APPROVER_NOT_COUNTED (0x2125, codes.rs's): the word or the wallet's code
/// shows an approval the caller rule does not count. Its detail names the
/// field alone, `field << 16`, as P40 2.6 has every detail.
pub const APPROVER_NOT_COUNTED: u16 = codes::APPROVER_NOT_COUNTED;

/// `Receivable.flags` at schemaVersion 2, bit 1, APPROVAL_SIGNER (rule
/// version 18, proposed): the address is a contract wallet's, proven by
/// the approval its keyType-3 entry used. The envelope sets it, where no
/// Receivable is, for entry 0 and each co-signer of keyType 3, and nothing
/// clears it. No rule writes it before rule version 18, so a decoder takes
/// it at every rule version (`champions::RECEIVABLE_FLAGS`). Champion
/// checks read bit 0 alone.
pub const RECEIVABLE_APPROVAL_SIGNER: u8 = 2;

/// keccak256 of empty code: an account's `codeHash` when it has none.
pub const EMPTY_CODE_HASH: B32 = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0, 0xe5, 0x00, 0xb6,
    0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

/// Rule version 18's entry value of ethApprovalLifetimeMs: 7 days.
pub const ETH_APPROVAL_LIFETIME_MS: u64 = 604_800_000;
/// The least ethApprovalLifetimeMs a rule set may hold: a week.
pub const LIFETIME_LEAST: u64 = 604_800_000;
/// The most: 30 days, so a record outlives a window opened up to six days
/// ahead.
pub const LIFETIME_MOST: u64 = 2_592_000_000;
/// Rule version 18's entry value of approvalFactsUntil, in seconds: 00:00
/// UTC on 15 January 2027, the earliest time of mainnet's next fork.
pub const APPROVAL_FACTS_UNTIL: u64 = 1_799_971_200;
/// maxTxWork's key (0x0603, uint64), which rule version 1 registers.
const MAX_TX_WORK_KEY: u16 = 0x0603;
/// Rule version 18's entry value of maxTxWork, raised from the chain's
/// 6,000,000: from rule version 18 the worst PROPOSAL_APPROVE writes its
/// approvers' marks (the one way to sign), so 3.2's floor is 4,968,728 +
/// 23,026 x stateRuPerByte, 6,120,028 at 50 and 6,143,054 at 51, the most
/// stateRuPerByte 3.2 allows from rule version 11. A block's TXS work, at
/// most 20,000,000, still holds three of the worst transactions. A rule
/// set's limit, not a 5.4 price, so its name ends in `_ENTRY`, as the
/// price scan (no_bare_prices) takes a `_WORK` constant for a price.
pub const MAX_TX_WORK_ENTRY: u64 = 6_150_000;

/// The fault for a rule set that registers the approvals row's keys
/// without its definition running APPROVAL_PROVE, or runs it without them,
/// or registers some of the three.
pub const ONE_GATE_FAULT: &str = "ethApprovalLifetimeMs, approvalsContract and approvalFactsUntil registered exactly \
                                  where the definition runs APPROVAL_PROVE (approvals, [18])";
/// The fault for a lifetime out of its range.
pub const LIFETIME_FAULT: &str = "ethApprovalLifetimeMs from 604,800,000 to 2,592,000,000 (approvals, [18])";
/// The fault for an approvalsContract other than zero and the contract's.
pub const CONTRACT_FAULT: &str =
    "approvalsContract zero or 0x9636A7BD8Fa653d9CB1A718B7CccEeb97215603e (approvals, [18])";

/// Puts contract wallets' approvals into `d`, over the definition before
/// it: APPROVAL_PROVE at opVersion 1, signed by keyType 1 alone
/// (`key_type_1_only`), by a wallet for its own address account (principal
/// zero) or a bound wallet for its identity, never by a session key (a
/// wallet-only operation, 0x020D); keyType 3 in the key types; and the
/// definition's flag (`Definition::eth_approvals`), which turns on the one
/// way to sign and 3.2's floor with its marks. It only adds, and opening
/// it twice changes nothing. The gate, approvalsContract, is a key, so
/// nothing is signed by approval until an entry sets it.
pub fn open(d: &mut Definition) {
    d.eth_approvals = true;
    if !d.ops.contains(&(APPROVAL_PROVE, 1)) {
        d.ops.push((APPROVAL_PROVE, 1));
    }
    if !d.key_types.contains(&KEY_TYPE_CONTRACT) {
        d.key_types.push(KEY_TYPE_CONTRACT);
    }
    for list in [&mut d.wallet_only_ops, &mut d.principal_zero_ops] {
        if !list.contains(&APPROVAL_PROVE) {
            list.push(APPROVAL_PROVE);
        }
    }
}

/// The keys the row that opens it registers (`params::KEYS_APPROVALS`).
pub const KEYS: [u16; 3] = crate::params::KEYS_APPROVALS;

/// The row's entry params (3.3): maxTxWork 6,150,000
/// (`MAX_TX_WORK_ENTRY`), ethApprovalLifetimeMs 604,800,000,
/// approvalsContract `contract` and approvalFactsUntil 1,799,971,200, in
/// key order, each at its key's CE width. The first chain's entry gives
/// `contract` zero, the gate closed; a devnet's may give the contract's
/// address (`APPROVALS_CONTRACT`), and no other is valid.
pub fn entry_params(contract: &[u8; 20]) -> Vec<Param> {
    vec![
        (MAX_TX_WORK_KEY, MAX_TX_WORK_ENTRY.to_be_bytes().to_vec()),
        (crate::params::ETH_APPROVAL_LIFETIME_MS, ETH_APPROVAL_LIFETIME_MS.to_be_bytes().to_vec()),
        (crate::params::APPROVALS_CONTRACT, contract.to_vec()),
        (crate::params::APPROVAL_FACTS_UNTIL, APPROVAL_FACTS_UNTIL.to_be_bytes().to_vec()),
    ]
}

/// 3.2's rules for the row, where the rule set registers any of its keys
/// (`has`) or its definition runs APPROVAL_PROVE: all three keys and the
/// operation together, never one without the others, so an entry that
/// raises the rule version to 18 without the keys is refused, as for rule
/// versions 3 to 7; ethApprovalLifetimeMs from 604,800,000 to
/// 2,592,000,000; and approvalsContract zero, the closed gate, or the
/// contract's one address (`APPROVALS_CONTRACT`). Any approvalFactsUntil
/// is valid.
pub fn key_faults(r: &Rules, has: &dyn Fn(u16) -> bool) -> Vec<&'static str> {
    let mut bad = Vec::new();
    let held = KEYS.iter().filter(|k| has(**k)).count();
    let open = r.ops.contains(&(APPROVAL_PROVE, 1));
    if held == 0 && !open {
        return bad;
    }
    if held != KEYS.len() || !open {
        bad.push(ONE_GATE_FAULT);
    }
    if !(LIFETIME_LEAST..=LIFETIME_MOST).contains(&r.eth_approval_lifetime_ms) {
        bad.push(LIFETIME_FAULT);
    }
    if r.approvals_contract != [0; 20] && r.approvals_contract != APPROVALS_CONTRACT {
        bad.push(CONTRACT_FAULT);
    }
    bad
}

/// `r` with `open` put in force over its definition, whose price table it
/// keeps, and the row's entry values set directly, approvalsContract
/// `contract` and maxTxWork `MAX_TX_WORK_ENTRY`, for a rule set whose
/// registry lacks the keys. Its rule version stays as it was. Test-only, as
/// `cosign::opened` is.
#[cfg(any(test, feature = "test-clock"))]
pub fn opened(mut r: Rules, contract: [u8; 20]) -> Rules {
    let mut d = Definition::of(&r);
    open(&mut d);
    r.define(&d);
    r.max_tx_work = MAX_TX_WORK_ENTRY;
    r.eth_approval_lifetime_ms = ETH_APPROVAL_LIFETIME_MS;
    r.approvals_contract = contract;
    r.approval_facts_until = APPROVAL_FACTS_UNTIL;
    r
}

// ------------------------------------------------------------ the prices

/// keyType-3 entry `sigWork` (5.4): EthApprovalProven present, 3,700, and
/// the catalogue's compute, 7,000 [cost_bench], in place of a recovery's
/// 90,000.
pub const SIG_WORK: u64 = 10_700;
/// The compute in `SIG_WORK` [cost_bench].
pub const SIG_COMPUTE: u64 = 7_000;
/// APPROVAL_PROVE's opWork (5.4), all of it added when the handler starts
/// and the same at admission, whoever signs: a wallet of p's envelope,
/// kept for principal zero as BRIDGE_REFUND keeps it, 25,700; seven reads
/// present at 3,700 (EthHeader at H, EthSlot, EthAccount at G,
/// EthApprovalProven, Queue, QueueBucket, and the wallet's Receivable,
/// which check 8 reads); and 0x0D02's compute, 15,000 [cost_bench]. The
/// seventh read is the one way to sign's, ordinary metering of a real read
/// at the existing price: 3,700 over the 62,900 of six.
pub const PROVE_OP_WORK: u64 = 66_600;
/// The envelope's part of `PROVE_OP_WORK`.
pub const PROVE_ENVELOPE: u64 = 25_700;
/// The compute in `PROVE_OP_WORK` [cost_bench].
pub const PROVE_COMPUTE: u64 = 15_000;
/// A record's bytes: a key of 54, a value of 44, and 64.
pub const RECORD_BYTES: u64 = 162;
/// Its item's QueueItem (its `data` 32 bytes).
pub const ITEM_BYTES: u64 = 165;
/// Its item's QueueBucket.
pub const BUCKET_BYTES: u64 = 87;
/// Its item's Queue.
pub const QUEUE_BYTES: u64 = 95;
/// The wallet's Receivable with APPROVAL_SIGNER, which a proof writes
/// where none is (the one way to sign's mark): 91 bytes, `09 04 00 02 02`
/// under its 22-byte key and 64.
pub const RECEIVABLE_BYTES: u64 = 91;
/// The bound's handler state (step 9): the handler's worst new state, the
/// record, its item's three records and the wallet's mark, so
/// APPROVAL_PROVE never fails 0x1009 on its own writes. 600 bytes, 509
/// without the mark.
pub const PROVE_STATE_BYTES: u64 = RECORD_BYTES + ITEM_BYTES + BUCKET_BYTES + QUEUE_BYTES + RECEIVABLE_BYTES;
/// The envelope's worst new state, a first Nonce and a Receivable.
pub const ENVELOPE_STATE_BYTES: u64 = 236;
/// APPROVAL_PROVEN_END's price, from the system budget, in every case: its
/// record read present and 5,000 of compute [cost_bench], as
/// ETH_PROOF_END's.
pub const PROVEN_END_RU: u64 = 8_700;
/// The compute in `PROVEN_END_RU` [cost_bench].
pub const PROVEN_END_COMPUTE: u64 = 5_000;

/// APPROVAL_PROVE's least `maxWork` with a key wallet's signature at
/// `stateRuPerByte` `s`: opWork, a recovery's sigWork, and the envelope's
/// and the handler's worst state. 198,400 RU at 50: 190,150 before the one
/// way to sign, which adds its read, 3,700, and its mark, 91 bytes.
pub fn least_max_work(s: u32) -> u64 {
    let state = (ENVELOPE_STATE_BYTES + PROVE_STATE_BYTES).saturating_mul(u64::from(s));
    PROVE_OP_WORK.saturating_add(crate::work::SECP256K1_SIG_WORK).saturating_add(state)
}

// ------------------------------------------------------------ the handler

/// The `withCode` slot APPROVAL_PROVE reads for `wallet` and `change_id` on
/// the network `network_id`: root 0.
pub fn prove_slot(wallet: &[u8; 20], network_id: &B32, change_id: &B32) -> B32 {
    slot(wallet, network_id, change_id, ROOT_WITH_CODE)
}

/// Check 2's second half: H's `timestamp`, in seconds, below
/// approvalFactsUntil, else 0x2125, field 4 (`0x00040000`).
pub fn check_facts_until(timestamp: u64, facts_until: u64) -> Result<(), Reject> {
    if timestamp >= facts_until {
        return Err(Reject::field(APPROVER_NOT_COUNTED, 4, 0));
    }
    Ok(())
}

/// Checks 4 to 6 on the word proven at H, block `number`: not zero (0x1002
/// NOT_FOUND, field 3); bits 120 to 255 zero and B from 1 to `number`
/// (0x1102 INVALID_PROOF, field 4); its facts a contract's, else 0x2125,
/// field 1 (`0x00010000`), one word for a delegation designator's facts
/// and for any shape a contract's call cannot record, no code among them.
/// Else the approval it holds.
pub fn check_word(word: &B32, number: u64) -> Result<Approval, Reject> {
    let a = match decode_word(word) {
        Ok(Some(a)) => a,
        Ok(None) => return Err(Reject::field(codes::NOT_FOUND, 3, 0)),
        Err(_) => return Err(Reject::field(codes::INVALID_PROOF, 4, 0)),
    };
    if a.block > number {
        return Err(Reject::field(codes::INVALID_PROOF, 4, 0));
    }
    match classify_facts(a.facts) {
        Facts::Contract => Ok(a),
        Facts::Delegation | Facts::NoCode | Facts::Impossible => Err(Reject::field(APPROVER_NOT_COUNTED, 1, 0)),
    }
}

/// Check 7's first part: G below B, else 0x2125, field 5 (`0x00050000`).
pub fn check_code_at(code_at: u64, block: u64) -> Result<(), Reject> {
    if code_at >= block {
        return Err(Reject::field(APPROVER_NOT_COUNTED, 5, 0));
    }
    Ok(())
}

/// Check 7's last part, on the wallet's account proven at G: it exists and
/// has code, its `codeHash` not keccak256 of empty code, else 0x2125, field
/// 5 (`0x00050000`), the same word as `check_code_at`'s.
pub fn check_code(exists: u8, code_hash: &B32) -> Result<(), Reject> {
    if exists != 1 || *code_hash == EMPTY_CODE_HASH {
        return Err(Reject::field(APPROVER_NOT_COUNTED, 5, 0));
    }
    Ok(())
}

/// Whether a record whose `expiresMs` is `expires_ms` (`None` for none) is
/// live at block time `now`: its end above the block's time. A live record
/// makes APPROVAL_PROVE a repeat, which writes nothing.
pub fn live(expires_ms: Option<u64>, now: u64) -> bool {
    expires_ms.is_some_and(|e| e > now)
}

/// A new record's end: the block's time plus ethApprovalLifetimeMs; `None`
/// past 2^64 - 1, which no block's time reaches.
pub fn record_end(now: u64, lifetime_ms: u64) -> Option<u64> {
    now.checked_add(lifetime_ms)
}

/// `eth_approved(w, 1, id)`'s answer from what state holds: true only when
/// `ethInputFrozen` is 0 and the record of (w, changeId) is live at block
/// time `now` (`live`).
pub fn eth_approved(frozen: u8, expires_ms: Option<u64>, now: u64) -> bool {
    frozen == 0 && live(expires_ms, now)
}

// ------------------------------------------------------------ step 8

/// The (entry, wallet, changeId) of each keyType-3 entry of a list, in
/// list order, its entry counted from 1: what step 8's second pass checks
/// with `eth_approved` and what execution deletes. `entries` are the
/// list's entries as step 8's first pass found them, and signersHash is
/// over them all; `tx_id` is the transaction's. Empty for a list with no
/// keyType-3 entry.
pub fn used(tx_id: &B32, entries: &[ListEntry]) -> Vec<(u32, [u8; 20], B32)> {
    if !entries.iter().any(|e| e.key_type == KEY_TYPE_CONTRACT) {
        return Vec::new();
    }
    let change = change_id(kind::TRANSACTION, &approval_id(tx_id, &signers_hash(entries)));
    entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.key_type == KEY_TYPE_CONTRACT)
        .map(|(i, e)| (item(i), e.address, change))
        .collect()
}

#[cfg(test)]
mod tests;
