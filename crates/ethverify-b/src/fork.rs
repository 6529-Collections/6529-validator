//! The schema registry of P27 §2.5: one explicit entry per Ethereum fork.
//!
//! Each entry fixes, for blocks from its activation on, the header field list,
//! the transaction and receipt encodings (EIP-2718 types and the receipt's
//! outcome field), the bloom rule and the state-proof format. The mainnet
//! registry lists every fork active on Ethereum mainnet as of 2026-10-14,
//! Frontier through BPO2, with the activations of the execution
//! specifications (`ethereum/execution-specs`, `src/ethereum/forks/*/__init__.py`).
//!
//! Glamsterdam's execution side, Amsterdam, is not scheduled on mainnet
//! (the execution specifications list it as unscheduled). Its entry is
//! added only when a caller selects it explicitly, with an activation time,
//! through [`Registry::with_amsterdam`]. Without it, a 23-field header fails
//! as an unknown format; nothing is decoded on a guess.
//!
//! Every registry carries a fork horizon (P52 TP11, RG3): the earliest time
//! the next Ethereum fork could activate. Blocks stamped at or after it are
//! refused whatever their shape, because a fork may change a format's meaning
//! without changing its layout, and a proof program has no Ethereum client to
//! say so. [`Registry::mainnet`] sets [`MAINNET_HORIZON`]; no registry is
//! without a horizon.

/// Ethereum mainnet forks, in activation order, named as in the execution
/// specifications. `Constantinople` is the specifications' name for the rule
/// set mainnet ran from block 7,280,000 (Constantinople with Petersburg's
/// removal of EIP-1283).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Fork {
    /// Genesis rules.
    Frontier,
    /// Block 1,150,000.
    Homestead,
    /// Block 1,920,000.
    DaoFork,
    /// Block 2,463,000.
    TangerineWhistle,
    /// Block 2,675,000.
    SpuriousDragon,
    /// Block 4,370,000: receipts carry a status instead of a state root (EIP-658).
    Byzantium,
    /// Block 7,280,000 (Constantinople and Petersburg together).
    Constantinople,
    /// Block 9,069,000.
    Istanbul,
    /// Block 9,200,000.
    MuirGlacier,
    /// Block 12,244,000: typed transactions and receipts (EIP-2718), type 1 (EIP-2930).
    Berlin,
    /// Block 12,965,000: `baseFeePerGas` (EIP-1559) and type 2.
    London,
    /// Block 13,773,000.
    ArrowGlacier,
    /// Block 15,050,000.
    GrayGlacier,
    /// Block 15,537,394: proof of stake (EIP-3675).
    Paris,
    /// Timestamp 1,681,338,455: `withdrawalsRoot` (EIP-4895).
    Shanghai,
    /// Timestamp 1,710,338,135: blob fields (EIP-4844), `parentBeaconBlockRoot` (EIP-4788), type 3.
    Cancun,
    /// Timestamp 1,746,612,311: `requestsHash` (EIP-7685), type 4 (EIP-7702).
    Prague,
    /// Timestamp 1,764,798,551 (Fusaka): no header or receipt change.
    Osaka,
    /// Timestamp 1,765,290,071: blob parameters only (EIP-7892).
    Bpo1,
    /// Timestamp 1,767,747,671: blob parameters only (EIP-7892).
    Bpo2,
    /// Glamsterdam's execution fork: `blockAccessListHash` (EIP-7928) and
    /// `slotNumber` (EIP-7843). Unscheduled on mainnet; explicit only.
    Amsterdam,
}

/// When an entry takes effect. Pre-merge forks activate by block number,
/// post-merge forks by header timestamp (P27 §2.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Activation {
    /// From this block number on.
    Block(u64),
    /// From the first block whose header timestamp is at least this.
    Timestamp(u64),
}

impl Activation {
    /// Whether a block with this number and timestamp is at or past it.
    pub fn is_active(self, number: u64, timestamp: u64) -> bool {
        match self {
            Activation::Block(n) => number >= n,
            Activation::Timestamp(t) => timestamp >= t,
        }
    }
}

/// The ordered header field lists. Every layout extends the one before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HeaderLayout {
    /// The 15 original fields, `parentHash` through `nonce`.
    Frontier15,
    /// Adds `baseFeePerGas` (London).
    London16,
    /// Adds `withdrawalsRoot` (Shanghai).
    Shanghai17,
    /// Adds `blobGasUsed`, `excessBlobGas`, `parentBeaconBlockRoot` (Cancun).
    Cancun20,
    /// Adds `requestsHash` (Prague).
    Prague21,
    /// Adds `blockAccessListHash` and `slotNumber` (Amsterdam), in that order,
    /// as the Amsterdam header of the execution specifications lists them.
    Amsterdam23,
}

impl HeaderLayout {
    /// The number of RLP items in the header list.
    pub fn field_count(self) -> usize {
        match self {
            HeaderLayout::Frontier15 => 15,
            HeaderLayout::London16 => 16,
            HeaderLayout::Shanghai17 => 17,
            HeaderLayout::Cancun20 => 20,
            HeaderLayout::Prague21 => 21,
            HeaderLayout::Amsterdam23 => 23,
        }
    }
}

/// The first field of a receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptOutcome {
    /// The 32-byte state root after the transaction (before Byzantium).
    PostState,
    /// Success as a canonical boolean: empty for failure, 0x01 for success.
    Status,
}

/// What a header's and a receipt's `logsBloom` mean (P27 §4.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BloomRule {
    /// A 256-byte bloom of all logs: a usable bloom proves absence.
    Defined,
    /// The fork removes the bloom (as EIP-7668 proposes): never evidence;
    /// receipts encode it empty. No mainnet fork has this rule yet.
    Removed,
}

/// The state-proof format a fork's state root commits with (P27 §5 rule 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateProofFormat {
    /// EIP-1186 proofs over the hexary Merkle-Patricia trie under keccak256.
    MerklePatriciaKeccak,
    /// The binary state tree of EIP-7864 and its successors (planned for I*,
    /// about 2028), whose hash is not yet chosen. This crate verifies no
    /// proof in it: a proof against such a state root is UNKNOWN_FORMAT.
    BinaryTree,
}

/// One registry entry: the formats in force from `activation` on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Schema {
    /// The fork.
    pub fork: Fork,
    /// When it takes effect.
    pub activation: Activation,
    /// The header field list.
    pub header: HeaderLayout,
    /// Proof-of-stake header constants (Paris on): difficulty 0, nonce zero,
    /// empty ommers hash.
    pub proof_of_stake: bool,
    /// The receipt's first field.
    pub receipt_outcome: ReceiptOutcome,
    /// EIP-2718 transaction types that may appear, as a bit set (bit k for
    /// type k; type 0 is the legacy, untyped form). A receipt carries its
    /// transaction's type, so the set governs both.
    pub tx_types: u32,
    /// The bloom rule.
    pub bloom: BloomRule,
    /// The state-proof format.
    pub state_proof: StateProofFormat,
}

impl Schema {
    /// Whether transactions and receipts of type `ty` exist under this schema.
    pub fn allows_tx_type(&self, ty: u8) -> bool {
        ty < 32 && self.tx_types & (1 << ty) != 0
    }
}

const fn types_up_to(max: u8) -> u32 {
    (1u32 << (max + 1)) - 1
}

const fn entry(
    fork: Fork,
    activation: Activation,
    header: HeaderLayout,
    proof_of_stake: bool,
    receipt_outcome: ReceiptOutcome,
    max_type: u8,
) -> Schema {
    Schema {
        fork,
        activation,
        header,
        proof_of_stake,
        receipt_outcome,
        tx_types: types_up_to(max_type),
        bloom: BloomRule::Defined,
        state_proof: StateProofFormat::MerklePatriciaKeccak,
    }
}

use Activation::{Block, Timestamp};
use HeaderLayout::*;
use ReceiptOutcome::{PostState, Status};

/// Every fork active on Ethereum mainnet as of 2026-10-14.
pub const MAINNET: [Schema; 20] = [
    entry(Fork::Frontier, Block(0), Frontier15, false, PostState, 0),
    entry(Fork::Homestead, Block(1_150_000), Frontier15, false, PostState, 0),
    entry(Fork::DaoFork, Block(1_920_000), Frontier15, false, PostState, 0),
    entry(Fork::TangerineWhistle, Block(2_463_000), Frontier15, false, PostState, 0),
    entry(Fork::SpuriousDragon, Block(2_675_000), Frontier15, false, PostState, 0),
    entry(Fork::Byzantium, Block(4_370_000), Frontier15, false, Status, 0),
    entry(Fork::Constantinople, Block(7_280_000), Frontier15, false, Status, 0),
    entry(Fork::Istanbul, Block(9_069_000), Frontier15, false, Status, 0),
    entry(Fork::MuirGlacier, Block(9_200_000), Frontier15, false, Status, 0),
    entry(Fork::Berlin, Block(12_244_000), Frontier15, false, Status, 1),
    entry(Fork::London, Block(12_965_000), London16, false, Status, 2),
    entry(Fork::ArrowGlacier, Block(13_773_000), London16, false, Status, 2),
    entry(Fork::GrayGlacier, Block(15_050_000), London16, false, Status, 2),
    entry(Fork::Paris, Block(15_537_394), London16, true, Status, 2),
    entry(Fork::Shanghai, Timestamp(1_681_338_455), Shanghai17, true, Status, 2),
    entry(Fork::Cancun, Timestamp(1_710_338_135), Cancun20, true, Status, 3),
    entry(Fork::Prague, Timestamp(1_746_612_311), Prague21, true, Status, 4),
    entry(Fork::Osaka, Timestamp(1_764_798_551), Prague21, true, Status, 4),
    entry(Fork::Bpo1, Timestamp(1_765_290_071), Prague21, true, Status, 4),
    entry(Fork::Bpo2, Timestamp(1_767_747_671), Prague21, true, Status, 4),
];

/// The default fork horizon of [`Registry::mainnet`]: 2027-01-15T00:00:00Z,
/// day 20,833. Glamsterdam, the next fork, has no mainnet date set: its
/// Hoodi upgrade was postponed on 22 Oct 2026 with no new date, and
/// mid-January 2027 is the earliest date reported. (P27 §2.5 still gives
/// the December candidates until the spec is updated.) P52 RG3, as amended
/// for rc.25, fixes the horizon at the earliest reported date. It is
/// program A's fallback too (the eth crate's `scan::MAINNET_HORIZON`; a
/// page test reads both). The horizon in force is the 6529 chain's rule
/// (ethKnownUntil), earlier or later: a caller passes it with
/// [`Registry::with_horizon`].
pub const MAINNET_HORIZON: u64 = 1_799_971_200;

/// The Amsterdam entry for a caller-chosen activation timestamp.
pub fn amsterdam(activation_timestamp: u64) -> Schema {
    entry(Fork::Amsterdam, Timestamp(activation_timestamp), Amsterdam23, true, Status, 4)
}

/// Why a block's number and timestamp select no schema. For an
/// authenticated header this is UNKNOWN_FORMAT ([`crate::Error::Schema`]);
/// for anything else it says nothing about Ethereum's formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchemaError {
    /// No registry entry covers the block.
    NoSchema {
        /// Block number.
        number: u64,
        /// Header timestamp.
        timestamp: u64,
    },
    /// The block is stamped at or after the fork horizon (P52 TP11): refused
    /// whatever its shape.
    BeyondHorizon {
        /// Header timestamp.
        timestamp: u64,
        /// The horizon.
        horizon: u64,
    },
}

impl std::fmt::Display for SchemaError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for SchemaError {}

/// Why a registry was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryError {
    /// No entries.
    Empty,
    /// Entry `index` activates before the entry ahead of it, or by block
    /// number after a timestamp-activated entry.
    OutOfOrder {
        /// Position of the offending entry.
        index: usize,
    },
}

impl std::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for RegistryError {}

/// An ordered set of schema entries and its fork horizon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registry {
    entries: Vec<Schema>,
    horizon: u64,
}

impl Registry {
    /// Ethereum mainnet as of 2026-10-14, Frontier through BPO2, with the
    /// horizon [`MAINNET_HORIZON`].
    pub fn mainnet() -> Registry {
        Registry { entries: MAINNET.to_vec(), horizon: MAINNET_HORIZON }
    }

    /// A registry from explicit entries, oldest first, and its fork horizon
    /// (P52 TP11). Block-number entries come before timestamp entries, each
    /// group in non-decreasing order.
    pub fn new(entries: Vec<Schema>, horizon_timestamp: u64) -> Result<Registry, RegistryError> {
        if entries.is_empty() {
            return Err(RegistryError::Empty);
        }
        for i in 1..entries.len() {
            let ok = match (entries[i - 1].activation, entries[i].activation) {
                (Block(a), Block(b)) | (Timestamp(a), Timestamp(b)) => a <= b,
                (Block(_), Timestamp(_)) => true,
                (Timestamp(_), Block(_)) => false,
            };
            if !ok {
                return Err(RegistryError::OutOfOrder { index: i });
            }
        }
        Ok(Registry { entries, horizon: horizon_timestamp })
    }

    /// Adds the Amsterdam (Glamsterdam) entry, activating at the given header
    /// timestamp. This is the only way the 23-field header is accepted. The
    /// horizon is kept: an activation at or after it stays inert until the
    /// horizon moves.
    pub fn with_amsterdam(self, activation_timestamp: u64) -> Result<Registry, RegistryError> {
        let mut entries = self.entries;
        entries.push(amsterdam(activation_timestamp));
        Registry::new(entries, self.horizon)
    }

    /// Replaces the fork horizon of P52 TP11: every block stamped at or after
    /// it is refused whatever its shape, because a fork may have changed its
    /// meaning without changing its layout. A registry that adds the next
    /// fork's entry moves the horizon to the fork after it (P52 RG3).
    pub fn with_horizon(mut self, horizon_timestamp: u64) -> Registry {
        self.horizon = horizon_timestamp;
        self
    }

    /// The horizon.
    pub fn horizon(&self) -> u64 {
        self.horizon
    }

    /// The entries, oldest first.
    pub fn entries(&self) -> &[Schema] {
        &self.entries
    }

    /// S(b): the latest entry active for a block with this number and
    /// timestamp. Every earlier entry must be active too; a block that
    /// satisfies a later activation but not an earlier one fits no schema.
    ///
    /// The error is UNKNOWN_FORMAT only when the number and timestamp come
    /// from an authenticated header; the crate's verifying functions map it
    /// so, and only then.
    pub fn select(&self, number: u64, timestamp: u64) -> Result<&Schema, SchemaError> {
        if timestamp >= self.horizon {
            return Err(SchemaError::BeyondHorizon { timestamp, horizon: self.horizon });
        }
        let active = self.entries.iter().take_while(|e| e.activation.is_active(number, timestamp)).count();
        if active == 0 || self.entries[active..].iter().any(|e| e.activation.is_active(number, timestamp)) {
            return Err(SchemaError::NoSchema { number, timestamp });
        }
        Ok(&self.entries[active - 1])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_selection() {
        let r = Registry::mainnet();
        assert_eq!(r.select(0, 0).unwrap().fork, Fork::Frontier);
        assert_eq!(r.select(4_369_999, 0).unwrap().fork, Fork::SpuriousDragon);
        assert_eq!(r.select(4_370_000, 0).unwrap().fork, Fork::Byzantium);
        assert_eq!(r.select(15_537_393, 1_663_224_162).unwrap().fork, Fork::GrayGlacier);
        assert_eq!(r.select(15_537_394, 1_663_224_179).unwrap().fork, Fork::Paris);
        assert_eq!(r.select(17_034_870, 1_681_338_455).unwrap().fork, Fork::Shanghai);
        assert_eq!(r.select(17_034_869, 1_681_338_443).unwrap().fork, Fork::Paris);
        assert_eq!(r.select(22_431_084, 1_746_612_311).unwrap().fork, Fork::Prague);
        assert_eq!(r.select(26_165_481, 1_791_676_799).unwrap().fork, Fork::Bpo2);
        // A timestamp past Shanghai on a pre-merge block number fits nothing.
        assert!(matches!(r.select(100, 1_700_000_000), Err(SchemaError::NoSchema { .. })));
    }

    #[test]
    fn layouts_and_types() {
        let r = Registry::mainnet();
        let s = r.select(26_165_481, 1_791_676_799).unwrap();
        assert_eq!(s.header.field_count(), 21);
        assert!(s.proof_of_stake);
        for ty in 0..=4 {
            assert!(s.allows_tx_type(ty));
        }
        assert!(!s.allows_tx_type(5));
        assert!(!s.allows_tx_type(200));
        let berlin = r.select(12_244_000, 0).unwrap();
        assert!(berlin.allows_tx_type(1) && !berlin.allows_tx_type(2));
        assert!(!r.select(12_243_999, 0).unwrap().allows_tx_type(1));
        assert_eq!(r.select(1, 0).unwrap().receipt_outcome, ReceiptOutcome::PostState);
    }

    #[test]
    fn amsterdam_is_explicit_and_ordered() {
        let r = Registry::mainnet().with_horizon(1_900_000_000);
        assert_ne!(r.select(30_000_000, 1_800_000_000).unwrap().fork, Fork::Amsterdam);
        let r = r.with_amsterdam(1_795_000_000).unwrap();
        assert_eq!(r.select(30_000_000, 1_800_000_000).unwrap().fork, Fork::Amsterdam);
        assert_eq!(r.select(30_000_000, 1_794_999_999).unwrap().fork, Fork::Bpo2);
        assert_eq!(Registry::mainnet().with_amsterdam(1_700_000_000), Err(RegistryError::OutOfOrder { index: 20 }));
        assert_eq!(Registry::new(vec![], MAINNET_HORIZON), Err(RegistryError::Empty));
    }

    #[test]
    fn mainnet_has_a_horizon_by_default() {
        // P52 TP11: without a horizon, a block of a fork that keeps the
        // layout but changes its meaning would be read under BPO2. The
        // default is the earliest reported Glamsterdam date, 2027-01-15.
        let r = Registry::mainnet();
        assert_eq!(r.horizon(), MAINNET_HORIZON);
        assert_eq!(MAINNET_HORIZON, 20_833 * 86_400, "day 20,833 is 2027-01-15");
        assert_eq!(r.select(30_000_000, MAINNET_HORIZON - 1).unwrap().fork, Fork::Bpo2);
        assert_eq!(
            r.select(30_000_000, MAINNET_HORIZON),
            Err(SchemaError::BeyondHorizon { timestamp: MAINNET_HORIZON, horizon: MAINNET_HORIZON })
        );
        // A same-shape block a year later is refused, not read as BPO2.
        assert!(r.select(33_000_000, MAINNET_HORIZON + 365 * 86_400).is_err());
        // Adding Amsterdam keeps the horizon; an activation past it stays
        // inert until the horizon moves.
        let r = r.with_amsterdam(MAINNET_HORIZON + 86_400).unwrap();
        assert_eq!(r.horizon(), MAINNET_HORIZON);
        assert!(r.select(30_000_000, MAINNET_HORIZON + 86_400).is_err());
    }

    #[test]
    fn horizon_refuses_whatever_the_shape() {
        let r = Registry::mainnet().with_horizon(1_796_000_000);
        assert!(r.select(30_000_000, 1_795_999_999).is_ok());
        assert_eq!(
            r.select(30_000_000, 1_796_000_000),
            Err(SchemaError::BeyondHorizon { timestamp: 1_796_000_000, horizon: 1_796_000_000 })
        );
        // Explicitly adding Amsterdam keeps the horizon.
        let r = r.with_amsterdam(1_795_000_000).unwrap();
        assert_eq!(r.horizon(), 1_796_000_000);
        assert!(r.select(30_000_000, 1_796_000_000).is_err());
    }
}
