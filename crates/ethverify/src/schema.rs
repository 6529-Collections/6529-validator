//! The schema registry of P27 §2.5: one explicit entry per Ethereum fork,
//! selected by activation and never guessed from a header's shape.
//!
//! A [`Schema`] fixes the ordered header fields, the receipt types the
//! receipt trie may hold, and whether the header bloom is defined. A
//! [`Schedule`] maps activations to schemas. [`Schedule::mainnet`] lists the
//! forks active on Ethereum mainnet on 2026-10-14, Osaka (Fusaka) being the
//! latest. Amsterdam (Glamsterdam) has no mainnet date, so no built-in
//! schedule selects it: a caller adds it with [`Schedule::with_entry`] once a
//! rule version carries it (P27 §2.5 rule 6, no auto-detection).

use crate::Error;
use core::fmt;

/// One entry of the schema registry: the formats of one Ethereum fork.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Schema {
    /// London (EIP-1559): the 15 original header fields plus `baseFeePerGas`, 16 in all.
    London,
    /// Paris, the merge: London's 16 fields, with difficulty and nonce zero.
    Paris,
    /// Shanghai (EIP-4895): adds `withdrawalsRoot`, 17 fields.
    Shanghai,
    /// Cancun (EIP-4844, EIP-4788): adds `blobGasUsed`, `excessBlobGas` and
    /// `parentBeaconBlockRoot`, 20 fields; type-3 receipts.
    Cancun,
    /// Prague/Electra (EIP-7685, EIP-7702): adds `requestsHash`, 21 fields;
    /// type-4 receipts.
    Prague,
    /// Osaka/Fulu (Fusaka): Prague's 21 fields and receipt types, unchanged.
    /// It is its own entry because P26 and P52 key every rule to the fork in
    /// force, even where the formats did not change.
    Osaka,
    /// Amsterdam/Gloas (Glamsterdam): adds `blockAccessListHash` (EIP-7928)
    /// and `slotNumber` (EIP-7843) as the 22nd and 23rd fields, after
    /// `requestsHash`, as the execution-specs Amsterdam header lists them
    /// (P27 §2.5). Selected only by an explicit schedule entry.
    Amsterdam,
}

/// Whether a fork gives the header's `logsBloom` its meaning (P27 §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BloomRule {
    /// A 256-byte bloom of every log's address and topics; it can prove absence.
    Defined,
    /// The fork removes or redefines the bloom (EIP-7668): it proves nothing.
    Removed,
}

/// Every header field any schema has, in RLP order; a schema takes a prefix.
///
/// Types: the hashes and roots are 32-byte strings, `beneficiary` 20 bytes,
/// `logsBloom` 256 bytes, `nonce` 8 bytes, `difficulty` a canonical integer
/// of at most 256 bits, `extraData` at most 32 bytes, and every other field
/// a canonical integer of at most 64 bits.
pub const HEADER_FIELDS: [&str; 23] = [
    "parentHash",
    "ommersHash",
    "beneficiary",
    "stateRoot",
    "transactionsRoot",
    "receiptsRoot",
    "logsBloom",
    "difficulty",
    "number",
    "gasLimit",
    "gasUsed",
    "timestamp",
    "extraData",
    "mixHash",
    "nonce",
    "baseFeePerGas",
    "withdrawalsRoot",
    "blobGasUsed",
    "excessBlobGas",
    "parentBeaconBlockRoot",
    "requestsHash",
    "blockAccessListHash",
    "slotNumber",
];

/// Index of `number` in every header (P27 §2.5 rule 1).
pub(crate) const NUMBER_INDEX: usize = 8;
/// Index of `timestamp` in every post-merge header (P27 §2.5 rule 1).
pub(crate) const TIMESTAMP_INDEX: usize = 11;

/// The EIP-2718 type bytes of transactions and their receipts.
pub mod receipt_type {
    /// Legacy, untyped.
    pub const LEGACY: u8 = 0;
    /// EIP-2930 access lists.
    pub const EIP2930: u8 = 1;
    /// EIP-1559 fee market.
    pub const EIP1559: u8 = 2;
    /// EIP-4844 blobs.
    pub const EIP4844: u8 = 3;
    /// EIP-7702 set-code.
    pub const EIP7702: u8 = 4;
}

impl Schema {
    /// Every schema, oldest first.
    pub const ALL: [Schema; 7] = [
        Schema::London,
        Schema::Paris,
        Schema::Shanghai,
        Schema::Cancun,
        Schema::Prague,
        Schema::Osaka,
        Schema::Amsterdam,
    ];

    /// The number of RLP fields in this fork's header.
    #[must_use]
    pub const fn header_field_count(self) -> usize {
        match self {
            Schema::London | Schema::Paris => 16,
            Schema::Shanghai => 17,
            Schema::Cancun => 20,
            Schema::Prague | Schema::Osaka => 21,
            Schema::Amsterdam => 23,
        }
    }

    /// The names of the header fields in RLP order.
    #[must_use]
    pub fn header_fields(self) -> &'static [&'static str] {
        &HEADER_FIELDS[..self.header_field_count()]
    }

    /// The fork's bloom rule. Every schema here defines the bloom: EIP-7668,
    /// which would remove it, is only considered for Hegotá (P27 §2.5).
    #[must_use]
    pub const fn bloom(self) -> BloomRule {
        BloomRule::Defined
    }

    /// Whether the fork's receipt trie can hold a receipt of this EIP-2718 type.
    #[must_use]
    pub const fn allows_receipt_type(self, ty: u8) -> bool {
        match ty {
            receipt_type::LEGACY | receipt_type::EIP2930 | receipt_type::EIP1559 => true,
            receipt_type::EIP4844 => {
                matches!(self, Schema::Cancun | Schema::Prague | Schema::Osaka | Schema::Amsterdam)
            }
            receipt_type::EIP7702 => matches!(self, Schema::Prague | Schema::Osaka | Schema::Amsterdam),
            _ => false,
        }
    }

    /// Whether the fork's transaction trie can hold a transaction of this
    /// EIP-2718 type. Every transaction has one receipt of its own type, so
    /// the types are those of [`Schema::allows_receipt_type`].
    #[must_use]
    pub const fn allows_transaction_type(self, ty: u8) -> bool {
        self.allows_receipt_type(ty)
    }

    /// The fork's execution-layer name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Schema::London => "London",
            Schema::Paris => "Paris",
            Schema::Shanghai => "Shanghai",
            Schema::Cancun => "Cancun",
            Schema::Prague => "Prague",
            Schema::Osaka => "Osaka",
            Schema::Amsterdam => "Amsterdam",
        }
    }
}

impl fmt::Display for Schema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// When a schema takes effect: pre-merge forks by block number, post-merge
/// forks by execution-header timestamp (P27 §2.5, entry field "Activation").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Activation {
    /// From this block number on.
    Block(u64),
    /// From the first block whose timestamp is at least this.
    Timestamp(u64),
}

impl Activation {
    fn reached(self, number: u64, timestamp: u64) -> bool {
        match self {
            Activation::Block(n) => number >= n,
            Activation::Timestamp(t) => timestamp >= t,
        }
    }
}

/// Mainnet activations, from the forks' meta EIPs and client releases.
pub mod mainnet {
    /// London: block 12,965,000.
    pub const LONDON_BLOCK: u64 = 12_965_000;
    /// Paris: the first proof-of-stake block, 15,537,394 (2022-09-15).
    pub const PARIS_BLOCK: u64 = 15_537_394;
    /// Shanghai: 2023-04-12 22:27:35 UTC, epoch 194,048.
    pub const SHANGHAI_TIME: u64 = 1_681_338_455;
    /// Cancun: 2024-03-13 13:55:35 UTC, epoch 269,568.
    pub const CANCUN_TIME: u64 = 1_710_338_135;
    /// Prague: 2025-05-07 10:05:11 UTC, epoch 364,032.
    pub const PRAGUE_TIME: u64 = 1_746_612_311;
    /// Osaka: 2025-12-03 21:49:11 UTC, epoch 411,392.
    pub const OSAKA_TIME: u64 = 1_764_798_551;
}

/// An ordered list of (activation, schema) entries, and an optional horizon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Schedule {
    entries: Vec<(Activation, Schema)>,
    horizon: Option<u64>,
}

impl Schedule {
    /// Ethereum mainnet from London to Osaka, the latest fork active on
    /// 2026-10-14. Blocks before London have no schema: once authenticated
    /// they are UNKNOWN_FORMAT.
    #[must_use]
    pub fn mainnet() -> Self {
        Schedule {
            entries: vec![
                (Activation::Block(mainnet::LONDON_BLOCK), Schema::London),
                (Activation::Block(mainnet::PARIS_BLOCK), Schema::Paris),
                (Activation::Timestamp(mainnet::SHANGHAI_TIME), Schema::Shanghai),
                (Activation::Timestamp(mainnet::CANCUN_TIME), Schema::Cancun),
                (Activation::Timestamp(mainnet::PRAGUE_TIME), Schema::Prague),
                (Activation::Timestamp(mainnet::OSAKA_TIME), Schema::Osaka),
            ],
            horizon: None,
        }
    }

    /// A schedule from explicit entries, oldest first.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if the schemas do not strictly increase, a
    /// block activation follows a timestamp one, or activations of one kind
    /// do not strictly increase.
    pub fn new(entries: Vec<(Activation, Schema)>) -> Result<Self, Error> {
        let mut schedule = Schedule { entries: Vec::with_capacity(entries.len()), horizon: None };
        for (activation, schema) in entries {
            schedule = schedule.with_entry(activation, schema)?;
        }
        Ok(schedule)
    }

    /// Appends one entry: the way a rule version adds a fork (P27 §2.5,
    /// "Activate"), and the only way Amsterdam enters a schedule.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidInput`] if the entry is not later than the last one,
    /// in both schema and activation.
    pub fn with_entry(mut self, activation: Activation, schema: Schema) -> Result<Self, Error> {
        if let Some(&(last_activation, last_schema)) = self.entries.last() {
            if schema <= last_schema {
                return Err(Error::InvalidInput(format!("schema {schema} does not follow {last_schema}")));
            }
            let later = match (last_activation, activation) {
                (Activation::Block(a), Activation::Block(b)) | (Activation::Timestamp(a), Activation::Timestamp(b)) => {
                    b > a
                }
                (Activation::Block(_), Activation::Timestamp(_)) => true,
                (Activation::Timestamp(_), Activation::Block(_)) => false,
            };
            if !later {
                return Err(Error::InvalidInput(format!("activation of {schema} is not after that of {last_schema}")));
            }
        }
        self.entries.push((activation, schema));
        Ok(self)
    }

    /// Sets the horizon of P52 TP11: no block stamped at or after it has a
    /// schema, whatever its shape, because a fork may have changed a
    /// format's meaning without changing its shape. Once authenticated,
    /// such a block is UNKNOWN_FORMAT.
    #[must_use]
    pub fn with_horizon(mut self, timestamp: u64) -> Self {
        self.horizon = Some(timestamp);
        self
    }

    /// The entries, oldest first.
    #[must_use]
    pub fn entries(&self) -> &[(Activation, Schema)] {
        &self.entries
    }

    /// The horizon, if one is set.
    #[must_use]
    pub fn horizon(&self) -> Option<u64> {
        self.horizon
    }

    /// S(b) of P27 §2.5 rule 1: the latest entry whose activation the block
    /// has reached, or `None` for a block before the first entry or at or
    /// after the horizon.
    ///
    /// The answer is not an error by itself: whether a block without a
    /// schema is UNKNOWN_FORMAT (a schema pause) or only a bad answer
    /// depends on whether its number and timestamp are authenticated, which
    /// the callers know ([`crate::Header::decode_linked`] and
    /// [`crate::verify_chain`] against [`crate::Header::decode_scheduled`]).
    #[must_use]
    pub fn select(&self, number: u64, timestamp: u64) -> Option<Schema> {
        self.lookup(number, timestamp).ok()
    }

    /// [`Schedule::select`], with the reason when there is no schema.
    pub(crate) fn lookup(&self, number: u64, timestamp: u64) -> Result<Schema, String> {
        if let Some(h) = self.horizon {
            if timestamp >= h {
                return Err(format!("block {number} at {timestamp} is past the horizon {h}"));
            }
        }
        self.entries
            .iter()
            .rev()
            .find(|(a, _)| a.reached(number, timestamp))
            .map(|&(_, s)| s)
            .ok_or_else(|| format!("block {number} at {timestamp} precedes every schema of the schedule"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_counts_match_the_table() {
        for s in Schema::ALL {
            assert_eq!(s.header_fields().len(), s.header_field_count());
        }
        assert_eq!(Schema::Prague.header_fields().last(), Some(&"requestsHash"));
        assert_eq!(Schema::Amsterdam.header_fields()[21], "blockAccessListHash");
        assert_eq!(Schema::Amsterdam.header_fields()[22], "slotNumber");
        assert_eq!(HEADER_FIELDS[NUMBER_INDEX], "number");
        assert_eq!(HEADER_FIELDS[TIMESTAMP_INDEX], "timestamp");
    }

    #[test]
    fn mainnet_selection() {
        let m = Schedule::mainnet();
        assert_eq!(m.select(mainnet::LONDON_BLOCK - 1, 0), None);
        assert_eq!(m.select(mainnet::LONDON_BLOCK, 0).unwrap(), Schema::London);
        assert_eq!(m.select(mainnet::PARIS_BLOCK - 1, 1_663_224_150).unwrap(), Schema::London);
        assert_eq!(m.select(mainnet::PARIS_BLOCK, 1_663_224_179).unwrap(), Schema::Paris);
        assert_eq!(m.select(17_034_869, mainnet::SHANGHAI_TIME - 12).unwrap(), Schema::Paris);
        assert_eq!(m.select(17_034_870, mainnet::SHANGHAI_TIME).unwrap(), Schema::Shanghai);
        assert_eq!(m.select(19_426_587, mainnet::CANCUN_TIME).unwrap(), Schema::Cancun);
        assert_eq!(m.select(22_431_084, mainnet::PRAGUE_TIME).unwrap(), Schema::Prague);
        assert_eq!(m.select(23_935_694, mainnet::OSAKA_TIME - 1).unwrap(), Schema::Prague);
        assert_eq!(m.select(23_935_694, mainnet::OSAKA_TIME).unwrap(), Schema::Osaka);
        // The built-in schedule never guesses Amsterdam, however late the block.
        assert_eq!(m.select(u64::MAX, u64::MAX).unwrap(), Schema::Osaka);
    }

    #[test]
    fn amsterdam_only_by_explicit_entry() {
        let t = 1_796_000_000;
        let s = Schedule::mainnet().with_entry(Activation::Timestamp(t), Schema::Amsterdam).unwrap();
        assert_eq!(s.select(27_000_000, t - 1).unwrap(), Schema::Osaka);
        assert_eq!(s.select(27_000_000, t).unwrap(), Schema::Amsterdam);
    }

    #[test]
    fn horizon_fails_closed() {
        let s = Schedule::mainnet().with_horizon(1_800_000_000);
        assert_eq!(s.select(26_000_000, 1_799_999_999).unwrap(), Schema::Osaka);
        assert_eq!(s.select(26_000_000, 1_800_000_000), None);
    }

    #[test]
    fn schedules_must_move_forward() {
        let base = Schedule::mainnet();
        assert!(base.clone().with_entry(Activation::Timestamp(1), Schema::Amsterdam).is_err());
        assert!(base.clone().with_entry(Activation::Timestamp(u64::MAX), Schema::Osaka).is_err());
        assert!(base.with_entry(Activation::Block(u64::MAX), Schema::Amsterdam).is_err());
        assert!(Schedule::new(vec![
            (Activation::Timestamp(5), Schema::Cancun),
            (Activation::Timestamp(5), Schema::Prague)
        ])
        .is_err());
        assert!(Schedule::new(vec![
            (Activation::Timestamp(5), Schema::Cancun),
            (Activation::Timestamp(6), Schema::Prague)
        ])
        .is_ok());
    }

    #[test]
    fn receipt_types_by_fork() {
        assert!(!Schema::Shanghai.allows_receipt_type(3));
        assert!(Schema::Cancun.allows_receipt_type(3));
        assert!(!Schema::Cancun.allows_receipt_type(4));
        assert!(Schema::Osaka.allows_receipt_type(4));
        assert!(!Schema::Amsterdam.allows_receipt_type(5));
    }
}
