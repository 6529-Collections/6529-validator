//! A contract wallet's approval of a 6529 chain transaction, put on the
//! chain from Ethereum (P61 "6529 Approvals v2 on Ethereum: rule version
//! 18", proposed, "How an approval is proven"): what an app computes from
//! the wallet, the transaction's txId and its signature list; the two
//! [`EthProveRequest`]s, for `POST /api/v1/chain/eth/prove` or API mode's
//! `POST /v1/eth/prove`, whose steps record the facts APPROVAL_PROVE
//! reads; and APPROVAL_PROVE's body. Nothing here reads anything: the
//! requests go to the node's own prove route, the network's ID is the
//! chain's, the approvals contract is `GET /v1/approvals`'s
//! `approvalsContract` (null while the gate is closed), and every fact is
//! the node's answer.
//!
//! ```text
//! signersHash = keccak256(for each entry, in order:
//!                         uint8 role || uint8 keyType || bytes32 address word
//!                         [|| bytes32 wallet word, for a role-8 entry alone])
//! id          = keccak256(bytes32 txId || bytes32 signersHash)        kind 1
//! changeId    = keccak256(uint8 kind || bytes32 id)
//! slot        = keccak256(changeId || keccak256(networkId ||
//!                         keccak256(addressWord(wallet) || bytes32(0))))
//! word        = (facts << 64) | B
//! ```
//!
//! The order, for each wallet of the list's keyType-3 entries alike (each
//! approves the same id; each has its own slot):
//! 1. **Getting ready,** before the owners sign: the wallet's account,
//!    [`ApprovalPlan::ready`] at `"head"`, the chain's newest committed
//!    Ethereum head, which the chain holds, so no reach steps. The
//!    answer's block is G and its `account` the wallet's there. Its two
//!    STATE steps record it; the fact is kept 7 days and serves every
//!    approval the wallet makes in them, and a fact the chain holds is
//!    listed in the answer's `held`, with no steps.
//! 2. **The approval** on Ethereum, in block B: the wallet calls the
//!    approvals contract's `approveTransaction(networkId, txId,
//!    signersHash)`.
//! 3. **After B:** the approvals contract's account and the approval's
//!    slot at a block H at or above B, [`ApprovalPlan::after`]: two STATE
//!    steps for the account, then one STORAGE step for the slot, two when
//!    its path is ground. The answer's `slots[0].value` is the word.
//! 4. **APPROVAL_PROVE**, [`ApprovalPlan::body`] with `number` H and
//!    `codeAt` G, in the same block as the steps or a later one, signed by
//!    keyType 1 alone, entry 0 and every co-signer and role-8 entry: any
//!    wallet with principal zero, paying from its own address, or a wallet
//!    bound to the identity p; never the contract wallet, never a session
//!    key, and not 1.29's key types 5 and 6, though 0x0D01 and 0x0D02 take
//!    them (1.20). Then the transaction itself.
//!
//! A wallet's first approval, right after its creation: G is any block
//! after the one that created it and below B, so step 1 runs once the
//! creation is below the chain's committed head, and before the owners
//! approve. A wallet created in block B never counts for that approval.
//! [`counts`] says from the two answers whether APPROVAL_PROVE would
//! record the approval, and if not, why, in the handler's order.

use serde_json::{json, Value as J};

use super::eth_prove::{EthBlockRef, EthProveAccount, EthProveRequest, EthProveWhat};
use crate::hex::{h, h32, parse32};
use crate::B32;

/// APPROVAL_PROVE's opType (0x0128, rule version 18, proposed).
pub const APPROVAL_PROVE: u16 = 0x0128;

/// keyType 3, a contract wallet: a wallet with no key on the 6529 chain,
/// which signs by an approval it made on Ethereum.
pub const KEY_TYPE_CONTRACT: u8 = 3;

/// The approval kind of a 6529 chain transaction,
/// `approveTransaction(networkId, txId, signersHash)`: the one kind rule
/// version 18 reads.
pub const KIND_TRANSACTION: u8 = 1;

/// The role of a WALLET_COSIGNER entry, whose wallet signersHash covers.
pub const ROLE_WALLET_COSIGNER: u8 = 8;

/// keccak256 of empty code: an account's `codeHash` when it has none.
pub const EMPTY_CODE_HASH: B32 = [
    0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03, 0xc0, 0xe5, 0x00, 0xb6,
    0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85, 0xa4, 0x70,
];

/// The code facts of an EIP-7702 account (`0xef0100` and 23 bytes), which
/// never count.
pub const DELEGATION_FACTS: u64 = 0x17ef_0100;

/// One entry of the transaction's signature list as signersHash covers it:
/// its role, its key type, its address (the wallet's for a keyType-1 or
/// keyType-3 entry, the key's for keyTypes 5 and 6 and for a role-8
/// entry), and for a role-8 entry alone the wallet its proof names.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListEntry {
    pub role: u8,
    pub key_type: u8,
    pub address: [u8; 20],
    /// A role-8 entry's wallet; `None` for every other role.
    pub wallet: Option<[u8; 20]>,
}

/// A 20-byte address as a 32-byte word, right-aligned.
fn address_word(a: &[u8; 20]) -> B32 {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

fn keccak(parts: &[&[u8]]) -> B32 {
    tdh_core::keccak::keccak256(&parts.concat())
}

/// signersHash over every entry of the list, in list order: role, key type
/// and address word, and after them a role-8 entry's wallet word. The
/// list is the one the transaction carries, co-signers in ascending order.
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
    keccak(&[&b])
}

/// Kind 1's id: `keccak256(txId || signersHash)`.
pub fn approval_id(tx_id: &B32, signers_hash: &B32) -> B32 {
    keccak(&[tx_id, signers_hash])
}

/// `changeId = keccak256(uint8 kind || bytes32 id)`.
pub fn change_id(kind: u8, id: &B32) -> B32 {
    keccak(&[&[kind], id])
}

/// The slot APPROVAL_PROVE reads: `wallet`'s word for `change_id` on the
/// network `network_id` in the `withCode` mapping, root 0, the only one
/// that counts.
pub fn slot(wallet: &[u8; 20], network_id: &B32, change_id: &B32) -> B32 {
    let inner = keccak(&[&address_word(wallet), &[0u8; 32]]);
    let mid = keccak(&[network_id, &inner]);
    keccak(&[change_id, &mid])
}

/// One wallet's approval of one transaction: the inputs, and what the app
/// computes from them before anyone signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApprovalPlan {
    /// The approving wallet, a keyType-3 entry's.
    pub wallet: [u8; 20],
    /// The 6529 chain's network ID.
    pub network_id: B32,
    /// The approvals contract (`approvalsContract`).
    pub contract: [u8; 20],
    pub tx_id: B32,
    pub signers_hash: B32,
    pub id: B32,
    pub change_id: B32,
    pub slot: B32,
}

impl ApprovalPlan {
    /// The plan for `wallet`'s approval of the transaction `tx_id` with the
    /// signature list `list`, on the network `network_id`, through the
    /// approvals contract `contract`. `None` when the list holds no
    /// keyType-3 entry of `wallet` (entry 0's or a co-signer's): its
    /// approval would sign nothing.
    pub fn new(
        network_id: &B32,
        contract: &[u8; 20],
        wallet: &[u8; 20],
        tx_id: &B32,
        list: &[ListEntry],
    ) -> Option<ApprovalPlan> {
        if !list.iter().any(|e| e.key_type == KEY_TYPE_CONTRACT && e.address == *wallet) {
            return None;
        }
        let signers_hash = signers_hash(list);
        let id = approval_id(tx_id, &signers_hash);
        let change_id = change_id(KIND_TRANSACTION, &id);
        Some(ApprovalPlan {
            wallet: *wallet,
            network_id: *network_id,
            contract: *contract,
            tx_id: *tx_id,
            signers_hash,
            id,
            change_id,
            slot: slot(wallet, network_id, &change_id),
        })
    }

    /// Step 1: the wallet's account at `g`, `"head"` normally, its steps
    /// signed and paid by `signer` (a key wallet, `0x` and 40 hex digits)
    /// for `principal` (null for the signer's own).
    pub fn ready(&self, signer: &str, principal: Option<&B32>, g: EthBlockRef) -> EthProveRequest {
        request(signer, principal, g, EthProveWhat::Account { account: h(&self.wallet), slots: None })
    }

    /// Step 3: the approvals contract's account and the approval's slot at
    /// `at`, a block at or above B, `"head"` normally.
    pub fn after(&self, signer: &str, principal: Option<&B32>, at: EthBlockRef) -> EthProveRequest {
        let what = EthProveWhat::Account { account: h(&self.contract), slots: Some(vec![h32(&self.slot)]) };
        request(signer, principal, at, what)
    }

    /// Step 4: APPROVAL_PROVE's body by field name, as `/v1/draft` takes
    /// it: the wallet, kind 1, the id, `number` H and `codeAt` G.
    pub fn body(&self, number: u64, code_at: u64) -> J {
        json!({
            "wallet": h(&self.wallet),
            "kind": KIND_TRANSACTION,
            "id": h32(&self.id),
            "number": number,
            "codeAt": code_at,
        })
    }
}

fn request(signer: &str, principal: Option<&B32>, block: EthBlockRef, prove: EthProveWhat) -> EthProveRequest {
    EthProveRequest {
        signer: signer.to_ascii_lowercase(),
        principal: principal.map(h32),
        nonce: None,
        nonce_lane: 0,
        block,
        prove,
    }
}

/// An approval as its word holds it: B, the block it was made in, and the
/// caller's code facts, `(code length << 24) | its first three bytes`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Approval {
    pub block: u64,
    pub facts: u64,
}

/// Why APPROVAL_PROVE would not record an approval, in the handler's
/// order, each with its detail word.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotCounted {
    /// H's timestamp is not below `approvalFactsUntilS`: 0x2125, field 4.
    PastTheBound,
    /// The slot holds no word: this wallet made no approval of this
    /// transaction with this list on this network by H, or its caller had
    /// no code and it went to the other mapping. 0x1002, field 3.
    NoApproval,
    /// The word is none the contract can write, or B is above H: 0x1102,
    /// field 4.
    BadWord,
    /// The caller was an EIP-7702 account, or its facts are none a
    /// contract's call records: 0x2125, field 1.
    NotAContract,
    /// G is not below B: 0x2125, field 5.
    CodeTooLate,
    /// The wallet's account at G doesn't exist or has no code: 0x2125,
    /// field 5.
    NoCodeAtG,
}

impl NotCounted {
    /// What the app tells the people approving, in plain words.
    pub fn words(self) -> &'static str {
        match self {
            NotCounted::PastTheBound => {
                "The 6529 chain no longer accepts approvals proven at Ethereum blocks this late"
            }
            NotCounted::NoApproval => "The approval is not on Ethereum yet at that block",
            NotCounted::BadWord => "The approvals contract never writes a record like this one",
            NotCounted::NotAContract => "Only a contract wallet's approval counts; this one was not made by one",
            NotCounted::CodeTooLate => "The wallet's code must be read at an Ethereum block before the approval",
            NotCounted::NoCodeAtG => "The wallet has no code at the block it was read at",
        }
    }
}

/// A stored word read as an approval: `Ok(None)` for the zero word; the
/// block and facts of one the contract can have written; else
/// [`NotCounted::BadWord`] (a bit at 120 or above set, or a zero block).
pub fn read_word(w: &B32) -> Result<Option<Approval>, NotCounted> {
    if w.iter().all(|b| *b == 0) {
        return Ok(None);
    }
    if w[..17].iter().any(|b| *b != 0) {
        return Err(NotCounted::BadWord);
    }
    let mut facts = [0u8; 8];
    facts[1..].copy_from_slice(&w[17..24]);
    let mut block = [0u8; 8];
    block.copy_from_slice(&w[24..]);
    let block = u64::from_be_bytes(block);
    if block == 0 {
        return Err(NotCounted::BadWord);
    }
    Ok(Some(Approval { block, facts: u64::from_be_bytes(facts) }))
}

/// Whether code facts are a contract's: a length of at least 1, the bytes
/// past the length zero, and a first byte other than 0xEF. No code (0), an
/// EIP-7702 account ([`DELEGATION_FACTS`]) and every shape a call cannot
/// record are not.
pub fn contract_facts(facts: u64) -> bool {
    if facts == 0 || facts == DELEGATION_FACTS || facts >> 56 != 0 {
        return false;
    }
    let prefix = facts & 0x00ff_ffff;
    let past_len_zero = match facts >> 24 {
        0 => false,
        1 => prefix & 0xffff == 0,
        2 => prefix & 0xff == 0,
        _ => true,
    };
    past_len_zero && prefix >> 16 != 0xef
}

/// Whether APPROVAL_PROVE with `number` H and `codeAt` G would record the
/// approval, from the two answers: `word`, the slot's value in step 3's
/// answer (`slots[0].value`), at H, whose header's timestamp is
/// `h_timestamp_s` (`block.timestamp`); `facts_until_s`, `GET
/// /v1/approvals`'s `approvalFactsUntilS`; and `wallet_at_g`, step 1's
/// `account` at G. The handler's checks 2 and 4 to 7 in its order; the
/// headers being held and the input not frozen are the chain's to say.
pub fn counts(
    word: &B32,
    h: u64,
    h_timestamp_s: u64,
    facts_until_s: u64,
    g: u64,
    wallet_at_g: &EthProveAccount,
) -> Result<Approval, NotCounted> {
    if h_timestamp_s >= facts_until_s {
        return Err(NotCounted::PastTheBound);
    }
    let a = read_word(word)?.ok_or(NotCounted::NoApproval)?;
    if a.block > h {
        return Err(NotCounted::BadWord);
    }
    if !contract_facts(a.facts) {
        return Err(NotCounted::NotAContract);
    }
    if g >= a.block {
        return Err(NotCounted::CodeTooLate);
    }
    let code_hash = parse32(&wallet_at_g.code_hash).map_err(|_| NotCounted::NoCodeAtG)?;
    if !wallet_at_g.exists || code_hash == EMPTY_CODE_HASH {
        return Err(NotCounted::NoCodeAtG);
    }
    Ok(a)
}

#[cfg(test)]
mod tests;
