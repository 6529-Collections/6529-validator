//! Rule version 13's records (P61 "Ethereum input: rule version 13" and
//! "Reading Ethereum by proof: rule version 13"), family group 0x0E: the
//! committed heads and the headers 0x0D01 recorded (`EthHeader`), the
//! input's head (`EthInput`), the facts and steps of reading by proof, and
//! the head attestations' tallies, rounds, roots and clean-up list; rule
//! version 18's proven approvals of contract wallets (P61 "6529 Approvals
//! v2 on Ethereum", family 0x0129); and rule version 19's delegates of
//! contract wallets (P61 "A contract wallet's delegate: rule version 19",
//! family 0x012A).

use chain_state::keys::family as fam;
use chain_tx::eth_input::EthHead;
use chain_tx::hash::B32;
use chain_tx::schema::Value;

use super::{record, FieldValue, Fields};

/// `EthHeader.source`: a committed head, or a header 0x0D01 recorded.
pub const SOURCE_HEAD: u8 = 1;
pub const SOURCE_PROVEN: u8 = 2;

record! {
    /// `EthHeader[(0, number)]`: a committed head (`source` 1), linked to
    /// the next by `next`, or a header 0x0D01 recorded (`source` 2, `next`
    /// 0). `timestamp` is Ethereum's, in seconds; `addedMs` the block's
    /// time when it was written.
    EthHeader = fam::ETH_HEADER;
    hash: B32 = "hash",
    state_root: B32 = "stateRoot",
    receipts_root: B32 = "receiptsRoot",
    timestamp: u64 = "timestamp",
    source: u8 = "source",
    added_ms: u64 = "addedMs",
    next: u64 = "next",
}

impl FieldValue for EthHead {
    fn from_value(v: &Value) -> Option<EthHead> {
        let mut r = Fields::new(v.as_struct()?);
        let h = EthHead {
            number: r.next()?,
            hash: r.next()?,
            state_root: r.next()?,
            receipts_root: r.next()?,
            timestamp: r.next()?,
        };
        r.done().map(|_| h)
    }
    fn to_value(&self) -> Value {
        Value::Struct(vec![
            self.number.to_value(),
            self.hash.to_value(),
            self.state_root.to_value(),
            self.receipts_root.to_value(),
            self.timestamp.to_value(),
        ])
    }
}

record! {
    /// `EthInput[0]`: the committed head (the opening's start before the
    /// first), its sequence, the events delivered (0 in rule version 13)
    /// and the oldest committed head kept (0 before the first).
    EthInput = fam::ETH_INPUT;
    seq: u64 = "seq",
    head: EthHead = "head",
    event_total: u64 = "eventTotal",
    oldest_head: u64 = "oldestHead",
}

record! {
    /// `EthStep[stepKey]`: in the trie `root`, the node `depth` nibbles in
    /// along a path is the node whose hash is `node_hash`.
    EthStep = fam::ETH_STEP;
    node_hash: B32 = "nodeHash",
    expires_ms: u64 = "expiresMs",
}

record! {
    /// `EthAccount[(number, account)]`: an account at block `number`, or
    /// one proven absent (`exists` 0 and zeros). `balance` is a uint256,
    /// big-endian.
    EthAccount = fam::ETH_ACCOUNT;
    exists: u8 = "exists",
    nonce: u64 = "nonce",
    balance: B32 = "balance",
    storage_root: B32 = "storageRoot",
    code_hash: B32 = "codeHash",
    expires_ms: u64 = "expiresMs",
}

record! {
    /// `EthSlot[(number, account, slot)]`: a storage word, zero for a slot
    /// proven empty; `proven` is 1.
    EthSlot = fam::ETH_SLOT;
    proven: u8 = "proven",
    word: B32 = "word",
    expires_ms: u64 = "expiresMs",
}

record! {
    /// `EthLog[(number, txIndex, logPos)]`: one log of one receipt, with the
    /// receipt's status (1 success, 0 failure).
    EthLog = fam::ETH_LOG;
    status: u8 = "status",
    log_hash: B32 = "logHash",
    expires_ms: u64 = "expiresMs",
}

record! {
    /// `EthLeaf[(prover, number, txIndex, logPos)]`: a receipt's leaf being
    /// hashed across parts (`chain_tx::eth_proof::LeafState`).
    EthLeaf = fam::ETH_LEAF;
    leaf_hash: B32 = "leafHash",
    sponge: Vec<u8> = "sponge",
    absorbed: u32 = "absorbed",
    item: u16 = "item",
    pass: u32 = "pass",
    left: u32 = "left",
    found: u8 = "found",
    status: u8 = "status",
    log_hash: B32 = "logHash",
    expires_ms: u64 = "expiresMs",
}

impl EthLeaf {
    /// The parser's state of the record.
    pub fn state(&self) -> chain_tx::eth_proof::LeafState {
        chain_tx::eth_proof::LeafState {
            leaf_hash: self.leaf_hash,
            sponge: self.sponge.clone(),
            absorbed: self.absorbed,
            item: self.item,
            pass: self.pass,
            left: self.left,
            found: self.found,
            status: self.status,
            log_hash: self.log_hash,
        }
    }

    /// The record of a parser's state, with its `expiresMs`.
    pub fn of(s: &chain_tx::eth_proof::LeafState, expires_ms: u64) -> EthLeaf {
        EthLeaf {
            leaf_hash: s.leaf_hash,
            sponge: s.sponge.clone(),
            absorbed: s.absorbed,
            item: s.item,
            pass: s.pass,
            left: s.left,
            found: s.found,
            status: s.status,
            log_hash: s.log_hash,
            expires_ms,
        }
    }
}

record! {
    /// `EthTally[(number, round, attestRoot)]`: how many keys signed this
    /// root of the head at `number` in `round`, active or not, so the
    /// record is never all zero; their active weight, and by source class.
    EthTally = fam::ETH_TALLY;
    keys: u32 = "keys",
    weight: u64 = "weight",
    weight_class1: u64 = "weightClass1",
    weight_class2: u64 = "weightClass2",
}

record! {
    /// `EthRound[(number, round)]`: the pair's roots, and every key that
    /// signed in it whatever its root, a bitlist over Roster(round).
    EthRound = fam::ETH_ROUND;
    roots: u32 = "roots",
    signed: Vec<u8> = "signed",
}

record! {
    /// `EthRootAt[(number, round, i)]`: the pair's i-th root.
    EthRootAt = fam::ETH_ROOT_AT;
    attest_root: B32 = "attestRoot",
}

/// A (number, round) pair of head attestations.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub struct EthPair {
    pub number: u64,
    pub round: u32,
}

impl FieldValue for Vec<EthPair> {
    fn from_value(v: &Value) -> Option<Vec<EthPair>> {
        v.as_list()?
            .iter()
            .map(|p| {
                let mut r = Fields::new(p.as_struct()?);
                let x = EthPair { number: r.next()?, round: r.next()? };
                r.done().map(|_| x)
            })
            .collect()
    }
    fn to_value(&self) -> Value {
        Value::List(self.iter().map(|p| Value::Struct(vec![p.number.to_value(), p.round.to_value()])).collect())
    }
}

record! {
    /// `EthClean`, the singleton: every (number, round) pair that holds
    /// records, in the order they opened.
    EthClean = fam::ETH_CLEAN;
    pairs: Vec<EthPair> = "pairs",
}

record! {
    /// `EthApprovalProven[(address wallet, bytes32 changeId)]` (0x0129,
    /// rule version 18, proposed, P61 "6529 Approvals v2 on Ethereum"): a
    /// contract wallet's approval, proven from the word the approvals
    /// contract stored, that a transaction may use once until `expires_ms`.
    /// `number` is H, the header the slot was proven at; `eth_block` is B,
    /// the approval's block; `code_at` is G, the header the wallet's code
    /// was proven at; `facts` is the word's code facts.
    EthApprovalProven = chain_state::keys::ETH_APPROVAL_PROVEN_FAMILY;
    expires_ms: u64 = "expiresMs",
    number: u64 = "number",
    eth_block: u64 = "ethBlock",
    code_at: u64 = "codeAt",
    facts: u64 = "facts",
}

record! {
    /// `WalletDelegate[address wallet]` (0x012A, rule version 19, proposed,
    /// P61 "A contract wallet's delegate: rule version 19"): the key
    /// address that signs for the contract wallet, set by the wallet's
    /// WALLET_DELEGATE_SET and ended by the delegate's
    /// WALLET_DELEGATE_RENOUNCE or a set to the zero address. `set_at_ms`
    /// is the block time of the last write; `seq` is 1 at the first write
    /// and one more at each. Never deleted: the zero address is no
    /// delegate, and `seq` goes on from where it was.
    WalletDelegate = chain_state::keys::WALLET_DELEGATE_FAMILY;
    delegate: [u8; 20] = "delegate",
    set_at_ms: u64 = "setAtMs",
    seq: u64 = "seq",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn every_struct_matches_its_family() {
        check(EthHeader {
            hash: [1; 32],
            state_root: [2; 32],
            receipts_root: [3; 32],
            timestamp: 4,
            source: 1,
            added_ms: 5,
            next: 6,
        });
        check(EthInput {
            seq: 1,
            head: EthHead { number: 2, hash: [3; 32], state_root: [4; 32], receipts_root: [5; 32], timestamp: 6 },
            event_total: 0,
            oldest_head: 7,
        });
        check(EthStep { node_hash: [1; 32], expires_ms: 2 });
        check(EthAccount {
            exists: 1,
            nonce: 2,
            balance: [0xff; 32],
            storage_root: [3; 32],
            code_hash: [4; 32],
            expires_ms: 5,
        });
        check(EthSlot { proven: 1, word: [6; 32], expires_ms: 7 });
        check(EthLog { status: 1, log_hash: [8; 32], expires_ms: 9 });
        check(EthLeaf {
            leaf_hash: [1; 32],
            sponge: vec![7; 335],
            absorbed: 2,
            item: 3,
            pass: 4,
            left: 5,
            found: 1,
            status: 1,
            log_hash: [2; 32],
            expires_ms: 6,
        });
        check(EthTally { keys: 4, weight: 1, weight_class1: 2, weight_class2: 3 });
        check(EthRound { roots: 1, signed: vec![5] });
        check(EthRootAt { attest_root: [9; 32] });
        check(EthClean { pairs: vec![EthPair { number: 1, round: 2 }, EthPair { number: 3, round: 4 }] });
        check(EthApprovalProven { expires_ms: 1, number: 2, eth_block: 3, code_at: 4, facts: 0x0060_8060 });
        check(WalletDelegate { delegate: [7; 20], set_at_ms: 8, seq: 9 });
    }
}
