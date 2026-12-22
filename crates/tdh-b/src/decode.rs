//! P26 §3.2 and §6.1: canonical transfers and delegation events from raw logs.

use core::fmt;

use crate::primitives::{b256_const, Address, B256};
use crate::registry::Registry;
use crate::u256::U256;

/// `TransferSingle(address,address,address,uint256,uint256)`.
pub const TOPIC_TRANSFER_SINGLE: B256 =
    b256_const("0xc3d58168c5ae7397731d063d5bbf3d657854427343f4c083240f7aacaa2d0f62");
/// `TransferBatch(address,address,address,uint256[],uint256[])`.
pub const TOPIC_TRANSFER_BATCH: B256 = b256_const("0x4a39dc06d4c0dbc64b70af90fd698a233a518aa5d07e595d983b8c0526c8f7fb");
/// `Transfer(address,address,uint256)`.
pub const TOPIC_TRANSFER: B256 = b256_const("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef");
/// `RegisterDelegation(address,address,address,uint256,bool,uint256)`.
pub const TOPIC_REGISTER: B256 = b256_const("0xcf23f2b40be0e08bb0a6b6d6bef575e6441f3137f93730338475a86920fd2217");
/// `RevokeDelegation(address,address,address,uint256)`.
pub const TOPIC_REVOKE: B256 = b256_const("0xeb2716ae908a1e27125f13f2a948ee7b067d22f92b1fc0152355e0085d80177e");
/// `RegisterDelegationUsingSubDelegation(address,address,address,address,uint256,bool,uint256)`.
pub const TOPIC_REGISTER_SUB: B256 = b256_const("0xbd5af040fa27449f00e35a368bb558ba6b619f0da43b8f35722fe7f8de754b5f");
/// `RevokeDelegationUsingSubDelegation(address,address,address,address,uint256)`.
pub const TOPIC_REVOKE_SUB: B256 = b256_const("0x3fc9853b549d505712a2e247960ed1ec823b23c592b38d4b438cc603c2c55d70");

/// A log as `eth_getLogs` reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RawLog {
    pub address: Address,
    pub topics: Vec<B256>,
    pub data: Vec<u8>,
    pub block: u64,
    pub tx_index: u64,
    pub log_index: u64,
    pub tx_hash: B256,
    /// `eth_getLogs`'s `removed` flag: the log's block left the canonical
    /// chain in a reorg. Such a log is not an input (P26 §3.1), so
    /// [`crate::tdh::CycleInput::add_logs`] neither decodes nor checks it.
    pub removed: bool,
}

/// A P26 §3.2 transfer. `amount < 2^64`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Transfer {
    pub block: u64,
    pub tx_index: u64,
    pub log_index: u64,
    pub batch_pos: u64,
    pub timestamp: u64,
    pub tx_hash: B256,
    pub contract: Address,
    pub token_id: U256,
    pub from: Address,
    pub to: Address,
    pub amount: u64,
}

impl Transfer {
    /// The canonical key `(block, txIndex, logIndex, batchPos)` (P26 §3.3).
    pub fn key(&self) -> (u64, u64, u64, u64) {
        (self.block, self.tx_index, self.log_index, self.batch_pos)
    }
}

/// REGISTER or REVOKE (P26 §6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DelegationKind {
    Register,
    Revoke,
}

/// A decoded delegation event: `w1` is topic 1, the collection topic 2, `w2` topic 3.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DelegationEvent {
    pub block: u64,
    pub tx_index: u64,
    pub log_index: u64,
    pub kind: DelegationKind,
    pub w1: Address,
    pub w2: Address,
    pub collection: Address,
    pub use_case: U256,
    /// The event's time, the header timestamp of its block (P26 §3.1, §6.1,
    /// §6.2): a raw log's always; a decoded event's when the input gives it.
    /// `None` is a registration without a time, which counts as before
    /// activation (§6.2, §6.3, vector 99).
    pub timestamp: Option<u64>,
}

impl DelegationEvent {
    /// `position = (block, txIndex, logIndex)`.
    pub fn position(&self) -> (u64, u64, u64) {
        (self.block, self.tx_index, self.log_index)
    }

    /// P26 §6.1's filter: the consolidation use case, an accepted collection
    /// value, and two different wallets, neither of them a sink (a sink is
    /// never consolidated). §3.1 checks the positions of all events, kept
    /// or not, before this filter.
    pub fn is_kept(&self, reg: &Registry) -> bool {
        self.use_case == reg.consolidation_use_case
            && reg.consolidation_collections.contains(&self.collection)
            && self.w1 != self.w2
            && !reg.is_sink(&self.w1)
            && !reg.is_sink(&self.w2)
    }
}

/// What one log contributes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Decoded {
    /// Not an input event: another contract, topic0 or topic count.
    Ignored,
    /// Zero or more transfers (an empty `TransferBatch` yields none).
    Transfers(Vec<Transfer>),
    /// A well-formed delegation event, kept or not.
    Delegation(DelegationEvent),
}

/// Why a log is malformed (the input is then invalid, P26 §3.2 and §6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Malformed {
    AddressWord { topic_or_word: &'static str },
    DataLength { expected: &'static str, got: usize },
    BatchLayout(&'static str),
    AmountTooLarge,
    Erc721Data,
    AllTokens,
}

impl fmt::Display for Malformed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Malformed::AddressWord { topic_or_word } => {
                write!(f, "{topic_or_word} is not an address word (non-zero high bytes)")
            }
            Malformed::DataLength { expected, got } => write!(f, "data is {got} bytes, expected {expected}"),
            Malformed::BatchLayout(s) => write!(f, "TransferBatch data is not canonical: {s}"),
            Malformed::AmountTooLarge => write!(f, "amount of 2^64 or more"),
            Malformed::Erc721Data => write!(f, "ERC-721 Transfer with data"),
            Malformed::AllTokens => write!(f, "allTokens is neither 0 nor 1"),
        }
    }
}

fn word(data: &[u8], i: usize) -> B256 {
    let mut w = [0u8; 32];
    w.copy_from_slice(&data[32 * i..32 * i + 32]);
    w
}

fn addr(w: &B256, what: &'static str) -> Result<Address, Malformed> {
    Address::from_word(w).ok_or(Malformed::AddressWord { topic_or_word: what })
}

fn amount(w: &B256) -> Result<u64, Malformed> {
    U256::from_be_bytes(w).to_u64().ok_or(Malformed::AmountTooLarge)
}

/// Decodes one log under P26 §3.2 and §6.1. `timestamp` is the header
/// timestamp of the log's block. The caller selects the logs that are
/// inputs (§3.1: by contract and block, and not marked `removed`).
pub fn decode_log(log: &RawLog, timestamp: u64, reg: &Registry) -> Result<Decoded, Malformed> {
    let Some(topic0) = log.topics.first() else {
        return Ok(Decoded::Ignored); // anonymous
    };
    let four = log.topics.len() == 4;
    let transfer = |batch_pos: u64, token_id: U256, from: Address, to: Address, amount: u64| Transfer {
        block: log.block,
        tx_index: log.tx_index,
        log_index: log.log_index,
        batch_pos,
        timestamp,
        tx_hash: log.tx_hash,
        contract: log.address,
        token_id,
        from,
        to,
        amount,
    };

    if log.address == reg.memes && four && *topic0 == TOPIC_TRANSFER_SINGLE {
        addr(&log.topics[1], "operator topic")?;
        let from = addr(&log.topics[2], "from topic")?;
        let to = addr(&log.topics[3], "to topic")?;
        if log.data.len() != 64 {
            return Err(Malformed::DataLength { expected: "64", got: log.data.len() });
        }
        let id = U256::from_be_bytes(&word(&log.data, 0));
        let value = amount(&word(&log.data, 1))?;
        return Ok(Decoded::Transfers(vec![transfer(0, id, from, to, value)]));
    }

    if log.address == reg.memes && four && *topic0 == TOPIC_TRANSFER_BATCH {
        addr(&log.topics[1], "operator topic")?;
        let from = addr(&log.topics[2], "from topic")?;
        let to = addr(&log.topics[3], "to topic")?;
        let len = log.data.len();
        // exactly 0x40 || 0x60 + 32n || n || ids || n || values: 128 + 64n bytes
        if len < 128 || (len - 128) % 64 != 0 {
            return Err(Malformed::DataLength { expected: "128 + 64n", got: len });
        }
        let n = (len - 128) / 64;
        let w = |i: usize| U256::from_be_bytes(&word(&log.data, i));
        if w(0) != U256::from_u64(0x40) {
            return Err(Malformed::BatchLayout("ids offset is not 0x40"));
        }
        if w(1) != U256::from_u64(0x60 + 32 * n as u64) {
            return Err(Malformed::BatchLayout("values offset is not 0x60 + 32n"));
        }
        if w(2) != U256::from_u64(n as u64) {
            return Err(Malformed::BatchLayout("ids length word is not n"));
        }
        if w(3 + n) != U256::from_u64(n as u64) {
            return Err(Malformed::BatchLayout("values length word is not n"));
        }
        let mut out = Vec::with_capacity(n);
        for k in 0..n {
            let id = w(3 + k);
            let value = amount(&word(&log.data, 4 + n + k))?;
            out.push(transfer(k as u64, id, from, to, value));
        }
        return Ok(Decoded::Transfers(out));
    }

    if (log.address == reg.gradients || log.address == reg.nextgen) && four && *topic0 == TOPIC_TRANSFER {
        let from = addr(&log.topics[1], "from topic")?;
        let to = addr(&log.topics[2], "to topic")?;
        if !log.data.is_empty() {
            return Err(Malformed::Erc721Data);
        }
        let id = U256::from_be_bytes(&log.topics[3]);
        return Ok(Decoded::Transfers(vec![transfer(0, id, from, to, 1)]));
    }

    if log.address == reg.delegation && four {
        // (kind, data words, index of the `from` address word, index of useCase, index of allTokens)
        let layout = if *topic0 == TOPIC_REGISTER {
            Some((DelegationKind::Register, 3usize, None, 0usize, Some(1usize)))
        } else if *topic0 == TOPIC_REGISTER_SUB {
            Some((DelegationKind::Register, 4, Some(0usize), 1, Some(2)))
        } else if *topic0 == TOPIC_REVOKE {
            Some((DelegationKind::Revoke, 1, None, 0, None))
        } else if *topic0 == TOPIC_REVOKE_SUB {
            Some((DelegationKind::Revoke, 2, Some(0), 1, None))
        } else {
            None
        };
        if let Some((kind, words, from_word, use_case_word, all_tokens_word)) = layout {
            let w1 = addr(&log.topics[1], "wallet topic")?;
            let collection = addr(&log.topics[2], "collection topic")?;
            let w2 = addr(&log.topics[3], "delegate topic")?;
            let expected = match words {
                1 => "32",
                2 => "64",
                3 => "96",
                _ => "128",
            };
            if log.data.len() != 32 * words {
                return Err(Malformed::DataLength { expected, got: log.data.len() });
            }
            if let Some(i) = from_word {
                addr(&word(&log.data, i), "data word `from`")?;
            }
            if let Some(i) = all_tokens_word {
                let v = U256::from_be_bytes(&word(&log.data, i));
                if v > U256::ONE {
                    return Err(Malformed::AllTokens);
                }
            }
            let use_case = U256::from_be_bytes(&word(&log.data, use_case_word));
            return Ok(Decoded::Delegation(DelegationEvent {
                block: log.block,
                tx_index: log.tx_index,
                log_index: log.log_index,
                kind,
                w1,
                w2,
                collection,
                use_case,
                timestamp: Some(timestamp),
            }));
        }
    }

    Ok(Decoded::Ignored)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::primitives::keccak256;

    #[test]
    fn topics_are_the_signature_hashes() {
        let cases = [
            (TOPIC_TRANSFER_SINGLE, "TransferSingle(address,address,address,uint256,uint256)"),
            (TOPIC_TRANSFER_BATCH, "TransferBatch(address,address,address,uint256[],uint256[])"),
            (TOPIC_TRANSFER, "Transfer(address,address,uint256)"),
            (TOPIC_REGISTER, "RegisterDelegation(address,address,address,uint256,bool,uint256)"),
            (TOPIC_REVOKE, "RevokeDelegation(address,address,address,uint256)"),
            (
                TOPIC_REGISTER_SUB,
                "RegisterDelegationUsingSubDelegation(address,address,address,address,uint256,bool,uint256)",
            ),
            (TOPIC_REVOKE_SUB, "RevokeDelegationUsingSubDelegation(address,address,address,address,uint256)"),
        ];
        for (topic, sig) in cases {
            assert_eq!(topic, keccak256(sig.as_bytes()), "{sig}");
        }
    }

    fn uword(v: u64) -> B256 {
        U256::from_u64(v).to_be_bytes()
    }

    fn topic(a: u8) -> B256 {
        Address([a; 20]).to_word()
    }

    /// A Memes `TransferBatch` log with operator, from and to topics and
    /// the given data words.
    fn batch(operator: B256, from: B256, to: B256, words: &[B256]) -> RawLog {
        RawLog {
            address: Registry::tdh_v1_4().memes,
            topics: vec![TOPIC_TRANSFER_BATCH, operator, from, to],
            data: words.concat(),
            block: 7,
            tx_index: 1,
            log_index: 2,
            tx_hash: [0x77; 32],
            removed: false,
        }
    }

    /// The canonical words of `TransferBatch(ids, values)`.
    fn batch_words(ids: &[u64], values: &[u64]) -> Vec<B256> {
        let n = ids.len() as u64;
        let mut w = vec![uword(0x40), uword(0x60 + 32 * n), uword(n)];
        w.extend(ids.iter().map(|&i| uword(i)));
        w.push(uword(values.len() as u64));
        w.extend(values.iter().map(|&v| uword(v)));
        w
    }

    fn decode(log: &RawLog) -> Result<Decoded, Malformed> {
        decode_log(log, 1_000, &Registry::tdh_v1_4())
    }

    #[test]
    fn transfer_batch_decodes_each_element() {
        let log = batch(topic(0xc3), topic(0xa1), topic(0xb2), &batch_words(&[9, 4, 9], &[3, 0, 2]));
        let Ok(Decoded::Transfers(t)) = decode(&log) else { panic!("not decoded") };
        let got: Vec<_> = t.iter().map(|x| (x.batch_pos, x.token_id, x.amount, x.from, x.to)).collect();
        let (a1, b2) = (Address([0xa1; 20]), Address([0xb2; 20]));
        let id = U256::from_u64;
        assert_eq!(got, vec![(0, id(9), 3, a1, b2), (1, id(4), 0, a1, b2), (2, id(9), 2, a1, b2)]);
        assert!(t.iter().all(|x| x.key() == (7, 1, 2, x.batch_pos) && x.timestamp == 1_000));
        let empty = batch(topic(0xc3), topic(0xa1), topic(0xb2), &batch_words(&[], &[]));
        assert_eq!(decode(&empty), Ok(Decoded::Transfers(vec![])));
    }

    /// P26 §3.2: every address topic of a transfer log, `operator` included,
    /// has 12 zero high bytes; `TransferBatch` as well as `TransferSingle`.
    #[test]
    fn transfer_batch_address_topics_are_checked() {
        let words = batch_words(&[1], &[1]);
        let mut high = topic(0xc3);
        high[0] = 1;
        let cases = [
            (batch(high, topic(0xa1), topic(0xb2), &words), "operator topic"),
            (batch(topic(0xc3), high, topic(0xb2), &words), "from topic"),
            (batch(topic(0xc3), topic(0xa1), high, &words), "to topic"),
        ];
        for (log, what) in cases {
            assert_eq!(decode(&log), Err(Malformed::AddressWord { topic_or_word: what }), "{what}");
        }
        let mut low_bytes_only = topic(0xc3);
        low_bytes_only[12] = 0xff;
        assert!(decode(&batch(low_bytes_only, topic(0xa1), topic(0xb2), &words)).is_ok());
    }

    /// P26 §3.2: `TransferBatch` data is exactly `0x40 || 0x60 + 32n || n ||
    /// ids || n || values`. Each word of the layout is checked on its own.
    #[test]
    fn transfer_batch_layout_words_are_checked() {
        let good = batch_words(&[5, 6], &[1, 2]);
        let with = |i: usize, v: u64| {
            let mut w = good.clone();
            w[i] = uword(v);
            batch(topic(0xc3), topic(0xa1), topic(0xb2), &w)
        };
        assert!(decode(&with(0, 0x40)).is_ok());
        assert_eq!(decode(&with(0, 0x20)), Err(Malformed::BatchLayout("ids offset is not 0x40")));
        assert_eq!(decode(&with(1, 0x60)), Err(Malformed::BatchLayout("values offset is not 0x60 + 32n")));
        assert_eq!(decode(&with(2, 1)), Err(Malformed::BatchLayout("ids length word is not n")));
        // the values length word, index 3 + n = 5: ids length and data length agree
        assert_eq!(decode(&with(5, 1)), Err(Malformed::BatchLayout("values length word is not n")));
        assert_eq!(decode(&with(5, 3)), Err(Malformed::BatchLayout("values length word is not n")));
        let mut huge = good.clone();
        huge[5] = [0xff; 32];
        let log = batch(topic(0xc3), topic(0xa1), topic(0xb2), &huge);
        assert_eq!(decode(&log), Err(Malformed::BatchLayout("values length word is not n")));
        // a value of 2^64 is malformed; 2^64 - 1 decodes
        let mut big = good.clone();
        big[7] = U256::from_u128(1 << 64).to_be_bytes();
        assert_eq!(decode(&batch(topic(0xc3), topic(0xa1), topic(0xb2), &big)), Err(Malformed::AmountTooLarge));
        big[7] = uword(u64::MAX);
        assert!(decode(&batch(topic(0xc3), topic(0xa1), topic(0xb2), &big)).is_ok());
        // data that is not 128 + 64n bytes
        let mut short = good.concat();
        short.pop();
        let mut log = batch(topic(0xc3), topic(0xa1), topic(0xb2), &[]);
        log.data = short;
        assert_eq!(decode(&log), Err(Malformed::DataLength { expected: "128 + 64n", got: 255 }));
    }

    /// `w` with a non-zero high byte, the first (byte 0) and the last (byte
    /// 11): the same low 20 bytes, so a decoder that skipped the check would
    /// read the same address.
    fn high_bytes(w: B256) -> [B256; 2] {
        let (mut first, mut last) = (w, w);
        first[0] = 1;
        last[11] = 0x80;
        [first, last]
    }

    fn malformed_word(what: &'static str) -> Result<Decoded, Malformed> {
        Err(Malformed::AddressWord { topic_or_word: what })
    }

    /// A Memes `TransferSingle` of 2 copies of id 9.
    fn single(operator: B256, from: B256, to: B256) -> RawLog {
        RawLog {
            address: Registry::tdh_v1_4().memes,
            topics: vec![TOPIC_TRANSFER_SINGLE, operator, from, to],
            data: [uword(9), uword(2)].concat(),
            block: 7,
            tx_index: 1,
            log_index: 2,
            tx_hash: [0x77; 32],
            removed: false,
        }
    }

    /// P26 §3.2: `TransferSingle`'s operator, from and to topics each have
    /// 12 zero high bytes, each checked on its own.
    #[test]
    fn transfer_single_address_topics_are_checked() {
        let (op, from, to) = (topic(0xc3), topic(0xa1), topic(0xb2));
        let Ok(Decoded::Transfers(t)) = decode(&single(op, from, to)) else { panic!("not decoded") };
        let got: Vec<_> = t.iter().map(|x| (x.from, x.to, x.token_id, x.amount)).collect();
        assert_eq!(got, vec![(Address([0xa1; 20]), Address([0xb2; 20]), U256::from_u64(9), 2)]);
        for (i, what) in [(1, "operator topic"), (2, "from topic"), (3, "to topic")] {
            for high in high_bytes(single(op, from, to).topics[i]) {
                let mut log = single(op, from, to);
                log.topics[i] = high;
                assert_eq!(decode(&log), malformed_word(what), "{what}");
            }
        }
    }

    /// An ERC-721 `Transfer` from `contract`; topic 3 is the token id.
    fn erc721(contract: Address, from: B256, to: B256, id: B256) -> RawLog {
        RawLog {
            address: contract,
            topics: vec![TOPIC_TRANSFER, from, to, id],
            data: vec![],
            block: 7,
            tx_index: 1,
            log_index: 2,
            tx_hash: [0x77; 32],
            removed: false,
        }
    }

    /// P26 §3.2: an ERC-721 `Transfer`'s from and to topics, from Gradients
    /// and from NextGen, each have 12 zero high bytes. Topic 3 is a token id,
    /// not an address: any `uint256` decodes.
    #[test]
    fn erc721_transfer_address_topics_are_checked() {
        let reg = Registry::tdh_v1_4();
        let (from, to) = (topic(0xa1), topic(0xb2));
        for contract in [reg.gradients, reg.nextgen] {
            let Ok(Decoded::Transfers(t)) = decode(&erc721(contract, from, to, [0xff; 32])) else {
                panic!("{contract}: not decoded")
            };
            let got: Vec<_> = t.iter().map(|x| (x.contract, x.from, x.to, x.token_id, x.amount)).collect();
            let id = U256::from_be_bytes(&[0xff; 32]);
            assert_eq!(got, vec![(contract, Address([0xa1; 20]), Address([0xb2; 20]), id, 1)]);
            for high in high_bytes(from) {
                assert_eq!(decode(&erc721(contract, high, to, uword(5))), malformed_word("from topic"), "{contract}");
            }
            for high in high_bytes(to) {
                assert_eq!(decode(&erc721(contract, from, high, uword(5))), malformed_word("to topic"), "{contract}");
            }
        }
    }

    /// A delegation-contract log: `[topic0, wallet, collection, delegate]`
    /// and the given data words.
    fn delegation(topics: [B256; 4], words: &[B256]) -> RawLog {
        RawLog {
            address: Registry::tdh_v1_4().delegation,
            topics: topics.to_vec(),
            data: words.concat(),
            block: 7,
            tx_index: 1,
            log_index: 2,
            tx_hash: [0x77; 32],
            removed: false,
        }
    }

    /// P26 §6.1: in each of the four delegation events, topics 1-3 and, in
    /// the sub-delegation variants, the data word `from` have 12 zero high
    /// bytes, each checked on its own. `useCase` and `_tokenId` are not
    /// address words.
    #[test]
    fn delegation_address_words_are_checked() {
        let reg = Registry::tdh_v1_4();
        let all_collections = Address([0x88; 20]);
        let (wallet, delegate, sub) = (topic(0xa1), topic(0xb2), topic(0xe5));
        let (use_case, all_tokens, token_id) = (uword(999), uword(1), uword(0));
        // (topic0, data words, index of the data word `from`, index of useCase)
        let events = [
            (TOPIC_REGISTER, vec![use_case, all_tokens, token_id], None, 0),
            (TOPIC_REGISTER_SUB, vec![sub, use_case, all_tokens, token_id], Some(0), 1),
            (TOPIC_REVOKE, vec![use_case], None, 0),
            (TOPIC_REVOKE_SUB, vec![sub, use_case], Some(0), 1),
        ];
        for (topic0, words, from_word, use_case_word) in events {
            let topics = [topic0, wallet, all_collections.to_word(), delegate];
            let Ok(Decoded::Delegation(e)) = decode(&delegation(topics, &words)) else {
                panic!("{topic0:?}: not decoded")
            };
            assert_eq!((e.w1, e.collection, e.w2), (Address([0xa1; 20]), all_collections, Address([0xb2; 20])));
            // a raw log's event takes its block's header timestamp (P26 §6.1)
            assert_eq!(e.timestamp, Some(1_000), "{topic0:?}");
            assert!(e.is_kept(&reg), "{topic0:?}");
            for (i, what) in [(1, "wallet topic"), (2, "collection topic"), (3, "delegate topic")] {
                for high in high_bytes(topics[i]) {
                    let mut t = topics;
                    t[i] = high;
                    assert_eq!(decode(&delegation(t, &words)), malformed_word(what), "{topic0:?} {what}");
                }
            }
            if let Some(i) = from_word {
                for high in high_bytes(sub) {
                    let mut w = words.clone();
                    w[i] = high;
                    let got = decode(&delegation(topics, &w));
                    assert_eq!(got, malformed_word("data word `from`"), "{topic0:?}");
                }
            }
            // high bytes in useCase or _tokenId: well formed, and a useCase
            // other than 999 is not kept
            let mut w = words.clone();
            w[use_case_word] = high_bytes(use_case)[0];
            let Ok(Decoded::Delegation(e)) = decode(&delegation(topics, &w)) else {
                panic!("{topic0:?}: useCase with high bytes not decoded")
            };
            assert!(!e.is_kept(&reg), "{topic0:?}");
            if words.len() > use_case_word + 2 {
                let mut w = words.clone();
                w[use_case_word + 2] = [0xff; 32];
                let Ok(Decoded::Delegation(e)) = decode(&delegation(topics, &w)) else {
                    panic!("{topic0:?}: _tokenId with high bytes not decoded")
                };
                assert!(e.is_kept(&reg), "{topic0:?}");
            }
        }
    }
}
