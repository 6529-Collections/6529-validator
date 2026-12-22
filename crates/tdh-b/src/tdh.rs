//! P26 §3-§9: one cycle of TDH v1.4 from canonical inputs.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet};

use crate::arith::{additional_sets_u, base as base_tdh, final_tdh, rate as rate_cents};
use crate::consolidation::{clusters, identity_key, pair_state, ClusterMap, ClusterRules, PairRow, Position};
use crate::decode::{decode_log, Decoded, DelegationEvent, Malformed, RawLog, Transfer};
use crate::primitives::{Address, B256};
use crate::registry::{Registry, RegistryError};
use crate::u256::U256;

/// A token: `(contract, tokenId)`.
pub type TokenKey = (Address, U256);

/// `2^53`, the bound of P26 §8.7.
pub const RANGE_LIMIT: u128 = 1 << 53;

/// P26 §6.0 (tdh-v1.5): what a cycle's identities are built from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Grouping {
    /// §6.2-§6.3 on the kept consolidation events of blocks up to `B`: a
    /// tdh-v1.4 cycle.
    #[default]
    ToCutoff,
    /// §6.2-§6.3 on the kept consolidation events of blocks up to this one
    /// only (the identity freeze's block); §3.1 and §4.2 still check every
    /// event up to `B`.
    ToBlock(u64),
    /// Membership lists in ascending order by first wallet. The wallets in
    /// each list must also be strictly increasing. Skip pair construction.
    Chain(Vec<Vec<Address>>),
}

impl Grouping {
    /// The rule version a cycle so grouped is computed under (P26 §10).
    pub fn rule_version(&self) -> &'static str {
        if *self == Grouping::ToCutoff {
            crate::registry::RULE_VERSION
        } else {
            crate::registry::RULE_VERSION_1_5
        }
    }
}

/// §6.6: a chain membership's clusters. Every identity is checked; sinks
/// are left out of their identity (a sink is never consolidated, §6.1), and
/// what is left of an identity is a cluster when it holds two wallets or
/// more. No singleton is listed: a wallet outside every cluster is its own
/// identity.
fn chain_clusters(ids: &[Vec<Address>], reg: &Registry) -> Result<Vec<Vec<Address>>, InputInvalid> {
    let mut all: BTreeSet<Address> = BTreeSet::new();
    let mut out = Vec::new();
    let mut prev_lowest: Option<Address> = None;
    for id in ids {
        let lowest = *id.first().ok_or(InputInvalid::BadMembership { wallet: Address::ZERO })?;
        if matches!(prev_lowest, Some(p) if lowest <= p) {
            return Err(InputInvalid::BadMembership { wallet: lowest });
        }
        prev_lowest = Some(lowest);
        let mut last: Option<Address> = None;
        for &w in id {
            if matches!(last, Some(l) if w <= l) || !all.insert(w) {
                return Err(InputInvalid::BadMembership { wallet: w });
            }
            last = Some(w);
        }
        let kept: Vec<Address> = id.iter().copied().filter(|w| !reg.is_sink(w)).collect();
        if kept.len() >= 2 {
            out.push(kept);
        }
    }
    Ok(out)
}

/// A cycle's canonical inputs (P26 §2): every transfer and delegation event
/// decoded from the logs of the four log-source contracts, the cutoff block
/// `B` and its timestamp `T`, and `totalMax` of the Manifold claim at `B` for
/// the Memes that have one (§5.2 reads it only for eligible Memes with
/// `minted + adj` below `edition_floor_threshold`; other entries are unused).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CycleInput {
    pub cutoff_block: u64,
    pub cutoff_timestamp: u64,
    pub transfers: Vec<Transfer>,
    /// Decoded delegation events; P26 §6.1's filter is applied here.
    pub delegation_events: Vec<DelegationEvent>,
    /// What the cycle's identities are built from (P26 §6.0).
    pub grouping: Grouping,
    /// Meme id to `totalMax` at `B`; an absent id has no claim. `totalMax`
    /// is a `uint32`, its type in Manifold's `Claim` struct (P26 §5.2, P53
    /// §11.3), so no wider value can be given.
    pub claim_max: BTreeMap<U256, u32>,
    /// `(block, logIndex)` to `txIndex` of every log [`CycleInput::add_logs`]
    /// selected, ignored logs included, for P26 §3.1's position checks.
    pub log_positions: BTreeMap<(u64, u64), u64>,
    /// `(block, logIndex)` to `txIndex` of the selected logs that yield no
    /// transfer or delegation event (ignored logs, an empty `TransferBatch`).
    /// They are inputs all the same: [`check_positions`] counts them.
    pub ignored_logs: BTreeMap<(u64, u64), u64>,
    /// `(block, logIndex)` to the number of transfers and delegation events
    /// that the selected raw log there yielded, `0` for an ignored log. A
    /// decoded item at a raw log's position is one more than that, which
    /// [`check_raw_or_decoded`] refuses (P26 §3.1: a log is given raw or
    /// decoded, never both).
    pub log_items: BTreeMap<(u64, u64), usize>,
    /// The header timestamp of every block whose logs
    /// [`CycleInput::add_logs`] decoded: part of P26 §4.2's header set,
    /// which [`check_header_order`] checks with the cutoff block's.
    pub headers: BTreeMap<u64, u64>,
}

impl CycleInput {
    /// Selects the logs of the four log-source contracts in blocks `<= B`
    /// that `eth_getLogs` does not mark `removed` (P26 §2, §3.1), decodes
    /// them (§3.2, §6.1) and adds the results. `timestamps` maps a block
    /// number to its header timestamp. Other logs are not inputs: they are
    /// neither decoded nor checked, and their blocks need no timestamp. A
    /// removed log left the canonical chain in a reorg; it is skipped even
    /// where it shares a position with the canonical log that replaced it.
    ///
    /// Raw logs carry `eth_getLogs` positions: `logIndex` is block-wide, so
    /// one `(block, logIndex)` is one log, and `txIndex` never decreases as
    /// `logIndex` increases within a block (P26 §3.1, P27 §2.4). A position
    /// seen twice, in this call or an earlier one, is a duplicate log; one
    /// whose `txIndex` disagrees with another log of its block is
    /// inconsistent. Either makes the input invalid. The header timestamps
    /// used are kept in [`CycleInput::headers`]; a block given another
    /// timestamp than in an earlier call is invalid (§4.2). The number of
    /// items each log yielded is kept in [`CycleInput::log_items`], so that a
    /// decoded item at a raw log's position is refused ([`check_raw_or_decoded`]).
    pub fn add_logs(
        &mut self,
        logs: &[RawLog],
        timestamps: &BTreeMap<u64, u64>,
        reg: &Registry,
    ) -> Result<(), InputInvalid> {
        let cutoff_block = self.cutoff_block;
        let is_input = |l: &&RawLog| !l.removed && l.block <= cutoff_block && reg.is_log_source(&l.address);
        for log in logs.iter().filter(is_input) {
            self.record_log_position(log)?;
            let ts = *timestamps.get(&log.block).ok_or(InputInvalid::MissingTimestamp { block: log.block })?;
            if *self.headers.entry(log.block).or_insert(ts) != ts {
                return Err(InputInvalid::HeaderOrder { block: log.block });
            }
            let position = (log.block, log.log_index);
            let items = match decode_log(log, ts, reg) {
                Ok(Decoded::Ignored) => 0,
                Ok(Decoded::Transfers(t)) => {
                    let n = t.len();
                    self.transfers.extend(t);
                    n
                }
                Ok(Decoded::Delegation(e)) => {
                    self.delegation_events.push(e);
                    1
                }
                Err(reason) => {
                    return Err(InputInvalid::Malformed { block: log.block, log_index: log.log_index, reason });
                }
            };
            if items == 0 {
                self.ignored_logs.insert(position, log.tx_index);
            }
            self.log_items.insert(position, items);
        }
        Ok(())
    }

    /// Records a selected log's position after checking it against the logs
    /// already recorded: the same `(block, logIndex)` is refused, and the
    /// nearest earlier and later logs of the block must not have a later,
    /// respectively earlier, `txIndex`. The recorded positions stay ordered,
    /// so the two neighbours suffice.
    fn record_log_position(&mut self, log: &RawLog) -> Result<(), InputInvalid> {
        use core::ops::Bound::{Excluded, Included};
        let (block, log_index, tx_index) = (log.block, log.log_index, log.tx_index);
        let inconsistent = InputInvalid::InconsistentLogPosition { block, log_index, tx_index };
        if let Some(&tx) = self.log_positions.get(&(block, log_index)) {
            return Err(if tx == tx_index { InputInvalid::DuplicateLog { block, log_index } } else { inconsistent });
        }
        let before = self.log_positions.range((Included((block, 0)), Excluded((block, log_index)))).next_back();
        if before.is_some_and(|(_, &tx)| tx > tx_index) {
            return Err(inconsistent);
        }
        let after = self.log_positions.range((Excluded((block, log_index)), Included((block, u64::MAX)))).next();
        if after.is_some_and(|(_, &tx)| tx < tx_index) {
            return Err(inconsistent);
        }
        self.log_positions.insert((block, log_index), tx_index);
        Ok(())
    }
}

/// Which P26 §8.7 bound a cycle exceeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RangeLimit {
    /// `H >= 2^53`.
    H,
    /// `G >= 2^53`.
    G,
    /// `Nc >= 2^53` for NextGen collection `c`.
    Nc(U256),
    /// A record's `base * beta >= 2^53`.
    BaseBeta,
    /// `total_final >= 2^53`.
    TotalFinal,
    /// A net movement `|net(w)| >= 2^64` in P26 §7.1's netting of one
    /// transaction's transfers of one token.
    NetMovement { block: u64, tx_index: u64, contract: Address, token_id: U256 },
    /// A wallet or identity record's `balance`, of one token or in total,
    /// `>= 2^64`.
    Balance,
    /// A wallet or identity record's `raw`, of one token or in total,
    /// `>= 2^64`.
    Raw,
    /// An intermediate sum overflowed; only possible far outside the range.
    Overflow,
}

/// The field on which two transfers of one transaction differ (P26 §3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransactionField {
    Timestamp,
    TxHash,
}

impl fmt::Display for TransactionField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            TransactionField::Timestamp => "timestamp",
            TransactionField::TxHash => "txHash",
        })
    }
}

/// The field on which two transfers at one `(block, logIndex)` differ: the
/// elements of one log share its contract, `from` and `to` (P26 §3.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LogField {
    Contract,
    /// `from`.
    Sender,
    /// `to`.
    Recipient,
}

impl fmt::Display for LogField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            LogField::Contract => "contract",
            LogField::Sender => "sender",
            LogField::Recipient => "recipient",
        })
    }
}

/// An input with no `tdh-v1.4` result.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InputInvalid {
    Registry(RegistryError),
    /// A malformed log (P26 §3.2 for transfers, §6.1 for delegation events).
    Malformed {
        block: u64,
        log_index: u64,
        reason: Malformed,
    },
    /// A selected log whose block has no header timestamp.
    MissingTimestamp {
        block: u64,
    },
    /// Two transfers with one canonical key (P26 §3.1).
    DuplicateTransfer {
        key: (u64, u64, u64, u64),
    },
    /// Two delegation events with one position, kept or not (P26 §3.1,
    /// §6.1).
    DuplicateDelegationEvent {
        position: Position,
    },
    /// Two logs at one `(block, logIndex)` with one `txIndex`: a raw log
    /// given twice, or, on decoded inputs, a transfer and a delegation event,
    /// or an item and an ignored raw log, claiming one position (P26 §3.1,
    /// every log exactly once).
    DuplicateLog {
        block: u64,
        log_index: u64,
    },
    /// A decoded transfer or delegation shares a position with a raw log,
    /// even if the raw log yields no events. See vectors 63 and 72.
    RawAndDecoded {
        block: u64,
        log_index: u64,
    },
    /// A log whose `txIndex` contradicts another log of its block: the same
    /// `logIndex` with a different `txIndex`, or a `txIndex` that falls as
    /// `logIndex` rises. No `eth_getLogs` result has it (P26 §3.1). On
    /// decoded inputs it is read from the transfers and delegation events.
    InconsistentLogPosition {
        block: u64,
        log_index: u64,
        tx_index: u64,
    },
    /// Two transfers at one `(block, logIndex)` differ in contract, `from`
    /// or `to`. A single log cannot yield both. See vectors 85 through 87.
    OneLogDiffers {
        block: u64,
        log_index: u64,
        field: LogField,
    },
    /// Header timestamps that do not strictly increase with the block number
    /// (P26 §4.2): among the blocks whose logs were decoded and the cutoff
    /// block `B` with `T`, at `block`, or a block given two timestamps.
    HeaderOrder {
        block: u64,
    },
    /// Two transfers of one transaction `(block, txIndex)` with different
    /// timestamps or transaction hashes (P26 §3.2).
    InconsistentTransaction {
        block: u64,
        tx_index: u64,
        field: TransactionField,
    },
    /// A transfer in a block `<= B` stamped after `T`: no valid chain has it (P26 §4.2).
    TimestampAfterCutoff {
        block: u64,
    },
    /// A decoded delegation event in a block `<= B` stamped after `T`, kept
    /// or not: the transfers' rule (P26 §4.2 since D136, vector 100).
    EventAfterCutoff {
        block: u64,
    },
    /// A debit larger than the sender's stack (P26 §7.1).
    Underflow {
        contract: Address,
        token_id: U256,
        wallet: Address,
    },
    /// A copy of an eligible Meme with `E = 0` (P26 §5.2).
    ZeroEditionHeld {
        meme_id: U256,
    },
    /// Outside the `tdh-v1.4` range (P26 §8.7).
    OutOfRange(RangeLimit),
    /// A chain membership that is not a list of disjoint identities, each
    /// of one or more wallets strictly ascending, the identities ascending
    /// by their lowest wallet (P26 §6.6, tdh-v1.5): at `wallet`.
    BadMembership {
        wallet: Address,
    },
}

impl InputInvalid {
    /// The P26 section that makes the input invalid.
    pub fn section(&self) -> &'static str {
        match self {
            InputInvalid::Registry(e) => e.section(),
            InputInvalid::Malformed { reason, .. } => match reason {
                Malformed::AllTokens => "6.1",
                _ => "3.2/6.1",
            },
            InputInvalid::MissingTimestamp { .. } | InputInvalid::InconsistentTransaction { .. } => "3.2",
            InputInvalid::DuplicateTransfer { .. }
            | InputInvalid::DuplicateDelegationEvent { .. }
            | InputInvalid::DuplicateLog { .. }
            | InputInvalid::RawAndDecoded { .. }
            | InputInvalid::InconsistentLogPosition { .. }
            | InputInvalid::OneLogDiffers { .. } => "3.1",
            InputInvalid::TimestampAfterCutoff { .. }
            | InputInvalid::EventAfterCutoff { .. }
            | InputInvalid::HeaderOrder { .. } => "4.2",
            InputInvalid::Underflow { .. } => "7.1",
            InputInvalid::ZeroEditionHeld { .. } => "5.2",
            InputInvalid::OutOfRange(RangeLimit::NetMovement { .. }) => "7.1/8.7",
            InputInvalid::OutOfRange(_) => "8.7",
            InputInvalid::BadMembership { .. } => "6.6",
        }
    }
}

impl fmt::Display for InputInvalid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            InputInvalid::Registry(e) => write!(f, "{e}"),
            InputInvalid::Malformed { block, log_index, reason } => {
                write!(f, "malformed log at block {block}, log index {log_index}: {reason}")
            }
            InputInvalid::MissingTimestamp { block } => write!(f, "no header timestamp for block {block}"),
            InputInvalid::DuplicateTransfer { key } => write!(f, "duplicate canonical key {key:?} (P26 §3.1)"),
            InputInvalid::DuplicateDelegationEvent { position } => {
                write!(f, "duplicate delegation event position {position:?} (P26 §3.1)")
            }
            InputInvalid::DuplicateLog { block, log_index } => {
                write!(f, "two logs at block {block}, log index {log_index} (P26 §3.1)")
            }
            InputInvalid::RawAndDecoded { block, log_index } => write!(
                f,
                "a decoded item at the raw log at block {block}, log index {log_index}: a log is given raw or \
                 decoded, never both (P26 §3.1)"
            ),
            InputInvalid::InconsistentLogPosition { block, log_index, tx_index } => write!(
                f,
                "log at block {block}, log index {log_index} with tx index {tx_index} contradicts another log \
                 of the block (P26 §3.1)"
            ),
            InputInvalid::OneLogDiffers { block, log_index, field } => write!(
                f,
                "transfers at block {block}, log index {log_index} differ in {field}: no one log yields them \
                 (P26 §3.1)"
            ),
            InputInvalid::HeaderOrder { block } => {
                write!(f, "header timestamps do not strictly increase at block {block} (P26 §4.2)")
            }
            InputInvalid::InconsistentTransaction { block, tx_index, field } => write!(
                f,
                "transfers of the transaction at block {block}, tx index {tx_index} differ in {field} (P26 §3.2)"
            ),
            InputInvalid::TimestampAfterCutoff { block } => write!(f, "block {block} <= B is stamped after T"),
            InputInvalid::EventAfterCutoff { block } => {
                write!(f, "a delegation event in block {block} <= B is stamped after T (P26 §4.2)")
            }
            InputInvalid::Underflow { contract, token_id, wallet } => {
                write!(f, "underflow: {wallet} sends more of {contract}#{token_id} than it holds (P26 §7.1)")
            }
            InputInvalid::ZeroEditionHeld { meme_id } => {
                write!(f, "a holder of Meme {meme_id} with E = 0 (P26 §5.2)")
            }
            InputInvalid::OutOfRange(r) => write!(f, "outside the tdh-v1.4 range: {r:?} (P26 §8.7)"),
            InputInvalid::BadMembership { wallet } => {
                write!(f, "the chain membership is not a list of disjoint ascending identities at {wallet} (P26 §6.6)")
            }
        }
    }
}

impl std::error::Error for InputInvalid {}

const OVERFLOW: InputInvalid = InputInvalid::OutOfRange(RangeLimit::Overflow);

/// One token of a record (P26 §7.2, §8.4).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenValues {
    pub balance: u128,
    /// Whole days summed over copies with `days(a) > 0`.
    pub raw: u128,
    pub base: u128,
    /// Copies with `days(a) > 0` (for the daily rate, P26 §8.6).
    pub aged: u128,
    /// The token's rate in cents.
    pub rate: u64,
    /// `FINAL(base, beta)` with the record's beta.
    pub final_tdh: u64,
}

/// A wallet or identity record (P26 §7.3, §8).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Record {
    /// The record's wallets, ascending: one for a wallet record.
    pub wallets: Vec<Address>,
    pub balance: u128,
    pub raw: u128,
    pub base: u128,
    /// The boost `beta`, in cents.
    pub beta: u64,
    pub final_tdh: u64,
    /// `beta * sum(r over copies with days(a) > 0)`, in `10^-4` TDH per day.
    pub rate_e4: u128,
    /// Eligible tokens with a positive balance.
    pub tokens: BTreeMap<TokenKey, TokenValues>,
}

/// A season listed for the cycle (P26 §5.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Season {
    pub id: u32,
    pub start: U256,
    /// Inclusive last id, the registry's next start minus 1; `None` for the
    /// registry's last season (P26 §5.4).
    pub end: Option<U256>,
    pub boostable: bool,
}

/// P26 §8.5 totals over identity records.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Totals {
    pub final_tdh: u64,
    pub final_excluding_sinks: u64,
    pub base: u128,
    pub raw: u128,
}

/// The result of one cycle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CycleResult {
    pub cutoff_block: u64,
    pub cutoff_timestamp: u64,
    pub registry_hash: B256,
    /// `H`, the largest effective edition of an eligible Meme.
    pub h: u64,
    /// `n_memes`, the number of eligible Memes.
    pub n_memes: u64,
    /// `G`, Gradient token ids minted at or before `B`.
    pub gradient_count: u64,
    /// `Nc` per NextGen collection `c`.
    pub nextgen_counts: BTreeMap<U256, u64>,
    /// `E[i]` per eligible Meme.
    pub editions: BTreeMap<U256, u64>,
    /// Every eligible token's rate in cents; `None` for a Meme with `E = 0`.
    pub rates: BTreeMap<TokenKey, Option<u64>>,
    /// First-mint time of every token minted at or before `B`.
    pub first_mints: BTreeMap<TokenKey, u64>,
    pub seasons: Vec<Season>,
    /// The pair state after every kept event in blocks `<= B`.
    pub pairs: BTreeMap<(Address, Address), PairRow>,
    /// Every P26 §6.3 cluster, singletons of confirmed-pair wallets included,
    /// each with its wallets ascending.
    pub clusters: Vec<Vec<Address>>,
    pub wallets: BTreeMap<Address, Record>,
    /// Identity records, keyed by their wallets ascending.
    pub identities: BTreeMap<Vec<Address>, Record>,
    pub totals: Totals,
    /// The registry's sinks, for [`CycleResult::is_sink_identity`].
    pub sinks: Vec<Address>,
    /// The rule version the cycle was computed under (P26 §6.0, §10).
    pub rule_version: &'static str,
}

impl CycleResult {
    /// The identity record with P26 §6.5 key `key` (addresses joined with `-`).
    pub fn identity_by_key(&self, key: &str) -> Option<&Record> {
        let wallets: Option<Vec<Address>> = key.split('-').map(Address::from_hex).collect();
        let mut wallets = wallets?;
        wallets.sort();
        self.identities.get(&wallets)
    }

    /// Whether an identity is a sink identity: exactly one wallet, a sink
    /// (P26 §8.5's identities `ZERO` and `DEAD`).
    pub fn is_sink_identity(&self, wallets: &[Address]) -> bool {
        wallets.len() == 1 && self.sinks.contains(&wallets[0])
    }

    /// P26 §6.5 key of an identity.
    pub fn key_of(wallets: &[Address]) -> String {
        identity_key(wallets)
    }
}

/// One movement of the P26 §7.1 replay: a transfer as it was logged, or a
/// pair that transaction netting emits in place of a token's transfers.
///
/// A pair's amount is below `2^64`, like a transfer's: §7.1 bounds every
/// `|net(w)|` by `2^64`, and a pair moves at most one address's net amount.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Movement {
    /// The canonical position `(block, txIndex, logIndex, batchPos)`: the
    /// transfer's own, or for a netted pair that of the first transfer of
    /// its group.
    pub position: (u64, u64, u64, u64),
    pub timestamp: u64,
    pub tx_hash: B256,
    pub contract: Address,
    pub token_id: U256,
    pub from: Address,
    pub to: Address,
    pub amount: u64,
}

impl From<&Transfer> for Movement {
    fn from(x: &Transfer) -> Movement {
        Movement {
            position: x.key(),
            timestamp: x.timestamp,
            tx_hash: x.tx_hash,
            contract: x.contract,
            token_id: x.token_id,
            from: x.from,
            to: x.to,
            amount: x.amount,
        }
    }
}

/// Whether a transfer moves copies: `amount > 0` and `from != to`. The
/// others are kept but move nothing (P26 §3.3, §7.1).
fn moves(x: &Transfer) -> bool {
    x.amount > 0 && x.from != x.to
}

/// P26 §7.1's underflow test, on the transfers before netting: one count
/// per `(contract, tokenId)` and wallet, from 0, over `transfers` in
/// canonical order. A sink is never debited. The first transfer that sends
/// more than its sender's count makes the input invalid.
pub fn check_underflow(transfers: &[&Transfer], reg: &Registry) -> Result<(), InputInvalid> {
    let mut count: BTreeMap<(TokenKey, Address), u128> = BTreeMap::new();
    for x in transfers.iter().filter(|x| moves(x)) {
        let token = (x.contract, x.token_id);
        let amount = u128::from(x.amount);
        if !reg.is_sink(&x.from) {
            let c = count.get_mut(&(token, x.from)).filter(|c| **c >= amount).ok_or(InputInvalid::Underflow {
                contract: x.contract,
                token_id: x.token_id,
                wallet: x.from,
            })?;
            *c -= amount;
        }
        let c = count.entry((token, x.to)).or_insert(0);
        *c = c.checked_add(amount).ok_or(OVERFLOW)?;
    }
    Ok(())
}

/// The transactions of `transfers`, which are in canonical order: each run
/// of transfers with one `(block, txIndex)`.
fn transactions<'a, 'b>(transfers: &'a [&'b Transfer]) -> impl Iterator<Item = &'a [&'b Transfer]> {
    transfers.chunk_by(|x, y| (x.block, x.tx_index) == (y.block, y.tx_index))
}

/// The timestamp and txHash that all transfers of one non-empty transaction
/// share (P26 §3.2). The first transfer that differs from the transaction's
/// first makes the input invalid; when it differs in both, the timestamp is
/// named.
fn transaction_fields(tx: &[&Transfer]) -> Result<(u64, B256), InputInvalid> {
    let first = tx[0];
    for x in tx {
        let field = if x.timestamp != first.timestamp {
            TransactionField::Timestamp
        } else if x.tx_hash != first.tx_hash {
            TransactionField::TxHash
        } else {
            continue;
        };
        return Err(InputInvalid::InconsistentTransaction { block: first.block, tx_index: first.tx_index, field });
    }
    Ok((first.timestamp, first.tx_hash))
}

/// P26 §3.2: all transfers of one transaction `(block, txIndex)` share one
/// timestamp and one txHash. `transfers` are in canonical order; zero-amount
/// and self-transfers count like any other.
pub fn check_transactions(transfers: &[&Transfer]) -> Result<(), InputInvalid> {
    transactions(transfers).try_for_each(|tx| transaction_fields(tx).map(|_| ()))
}

/// What holds a log position in [`check_positions`]: a transfer with the
/// contract, `from` and `to` that every element of its log shares, a
/// delegation event, or an ignored raw log.
#[derive(Clone, Copy, PartialEq, Eq)]
enum LogItem {
    Transfer { contract: Address, from: Address, to: Address },
    Event,
    Ignored,
}

/// P26 §3.1's log positions on the inputs, before §6.1's filter and before
/// §7.1's netting. On chain a log is `(block, logIndex)`, and within a block
/// `txIndex` never decreases as `logIndex` increases.
///
/// Each transfer and delegation event has a `(block, txIndex, logIndex)`.
/// `ignored` holds the positions of logs that yield neither. All elements
/// of one batch share that position, the contract, `from` and `to`, with
/// distinct `batchPos` values. Compare each element with the first in
/// canonical order. A different contract, sender or recipient gives
/// [`InputInvalid::OneLogDiffers`] (vectors 85 through 87).
///
/// There are no further checks on the number of elements or the values
/// of `batchPos`. Outside a batch, no two items may share
/// a `(block, logIndex)`: a delegation event with anything, or an ignored
/// log with anything, is [`InputInvalid::DuplicateLog`], and items at one
/// `(block, logIndex)` with different `txIndex` are
/// [`InputInvalid::InconsistentLogPosition`]. So is a `txIndex` that falls
/// as `logIndex` rises, read over all items of the block. All delegation
/// events count, kept or not (vector 51). [`compute_cycle`] runs
/// [`check_raw_or_decoded`] first, so a decoded item at an ignored raw log's
/// position is [`InputInvalid::RawAndDecoded`] there.
pub fn check_positions(
    transfers: &[&Transfer],
    events: &[&DelegationEvent],
    ignored: &BTreeMap<(u64, u64), u64>,
) -> Result<(), InputInvalid> {
    use std::collections::btree_map::Entry;
    let items = transfers
        .iter()
        .map(|x| (x.block, x.log_index, x.tx_index, LogItem::Transfer { contract: x.contract, from: x.from, to: x.to }))
        .chain(events.iter().map(|e| (e.block, e.log_index, e.tx_index, LogItem::Event)))
        .chain(ignored.iter().map(|(&(block, log_index), &tx_index)| (block, log_index, tx_index, LogItem::Ignored)));
    let mut logs: BTreeMap<(u64, u64), (u64, LogItem)> = BTreeMap::new();
    for (block, log_index, tx_index, item) in items {
        match logs.entry((block, log_index)) {
            Entry::Vacant(v) => {
                v.insert((tx_index, item));
            }
            Entry::Occupied(o) => {
                let (tx, other) = *o.get();
                if tx != tx_index {
                    return Err(InputInvalid::InconsistentLogPosition { block, log_index, tx_index });
                }
                let (LogItem::Transfer { contract, from, to }, LogItem::Transfer { contract: c, from: f, to: t }) =
                    (item, other)
                else {
                    return Err(InputInvalid::DuplicateLog { block, log_index });
                };
                let field = if contract != c {
                    LogField::Contract
                } else if from != f {
                    LogField::Sender
                } else if to != t {
                    LogField::Recipient
                } else {
                    continue;
                };
                return Err(InputInvalid::OneLogDiffers { block, log_index, field });
            }
        }
    }
    let mut prev: Option<(u64, u64)> = None; // (block, txIndex) of the previous log
    for (&(block, log_index), &(tx_index, _)) in &logs {
        if prev.is_some_and(|(b, tx)| b == block && tx_index < tx) {
            return Err(InputInvalid::InconsistentLogPosition { block, log_index, tx_index });
        }
        prev = Some((block, tx_index));
    }
    Ok(())
}

/// Supply each log once, either raw or decoded. A decoded transfer or
/// delegation through `B` cannot reuse a raw log's `(block, logIndex)`.
/// This applies even when the raw log yields no event (vector 63) or the
/// decoded transfer would fit at another batch position (vector 72).
///
/// After [`CycleInput::add_logs`] a raw log's items and decoded ones are one
/// list, so the rule is read from counts: `raw` maps each raw log's position
/// to the number of items it yielded ([`CycleInput::log_items`]), and any
/// more items there are decoded ones. A decoded copy of a raw log's own
/// transfer or event has its canonical key or position, which
/// [`compute_cycle`] refuses first.
pub fn check_raw_or_decoded(
    transfers: &[&Transfer],
    events: &[&DelegationEvent],
    raw: &BTreeMap<(u64, u64), usize>,
) -> Result<(), InputInvalid> {
    let mut found: BTreeMap<(u64, u64), usize> = BTreeMap::new();
    let positions =
        transfers.iter().map(|x| (x.block, x.log_index)).chain(events.iter().map(|e| (e.block, e.log_index)));
    for position in positions.filter(|p| raw.contains_key(p)) {
        *found.entry(position).or_insert(0) += 1;
    }
    match found.into_iter().find(|(p, n)| *n > raw[p]) {
        Some(((block, log_index), _)) => Err(InputInvalid::RawAndDecoded { block, log_index }),
        None => Ok(()),
    }
}

/// P26 §4.2's header order: ordered by block number, header timestamps
/// strictly increase between every two headers of the set, adjacent or not
/// (adjacent pairs suffice). The set is `headers`, the blocks whose logs
/// were decoded, with the cutoff block `B` stamped `T`: a decoded block
/// below `B` is stamped before `T`, and block `B` itself at `T`.
///
/// Transfers given decoded, not as raw logs, carry their own timestamps;
/// their blocks are not headers read by the node and do not join the set,
/// even beside raw logs. Only §4.2's "stamped after `T`"
/// ([`InputInvalid::TimestampAfterCutoff`]) and §3.2's one timestamp per
/// transaction apply to them. A log marked `removed` is not an input, so its
/// block's header is not in the set either.
pub fn check_header_order(headers: &BTreeMap<u64, u64>, cutoff: (u64, u64)) -> Result<(), InputInvalid> {
    let (b, t) = cutoff;
    let mut set: Vec<(u64, u64)> = headers.iter().map(|(&k, &v)| (k, v)).filter(|&(k, _)| k <= b).collect();
    match set.last() {
        Some(&(k, v)) if k == b && v != t => return Err(InputInvalid::HeaderOrder { block: b }),
        Some(&(k, _)) if k == b => {}
        _ => set.push((b, t)),
    }
    match set.windows(2).find(|w| w[1].1 <= w[0].1) {
        Some(w) => Err(InputInvalid::HeaderOrder { block: w[1].0 }),
        None => Ok(()),
    }
}

/// P26 §7.1's transaction netting over `transfers`, which are in canonical
/// order with distinct keys. Returns the movements to replay, in order.
///
/// A transaction is the transfers with one `(block, txIndex)`, which share
/// one timestamp and txHash (§3.2; [`check_transactions`]). For each
/// transaction and token, `M` is its transfers with `amount > 0` and
/// `from != to`. Every non-empty `M` is replaced by the pairs of
/// [`net_pairs`], each with the transaction's block, timestamp and txHash at
/// the position of `M`'s first transfer. There is no trigger condition, and
/// a sink is netted like any other address. Transfers with `amount = 0` or
/// `from = to` are kept as they are; they move nothing.
///
/// The pairs are a function of each address's net movement alone, so the
/// movements of a token in one transaction do not depend on the order,
/// number or kind of its steps, only on their sum per address.
pub fn net_transactions(transfers: &[&Transfer]) -> Result<Vec<Movement>, InputInvalid> {
    debug_assert!(transfers.windows(2).all(|w| w[0].key() < w[1].key()), "canonical order, distinct keys");
    let mut out = Vec::with_capacity(transfers.len());
    for tx in transactions(transfers) {
        net_transaction(tx, &mut out)?;
    }
    Ok(out)
}

/// Nets one transaction's transfers into `out`.
fn net_transaction(tx: &[&Transfer], out: &mut Vec<Movement>) -> Result<(), InputInvalid> {
    let (timestamp, tx_hash) = transaction_fields(tx)?;
    let mut groups: BTreeMap<TokenKey, Vec<&Transfer>> = BTreeMap::new();
    for x in tx.iter().filter(|x| moves(x)) {
        groups.entry((x.contract, x.token_id)).or_default().push(x);
    }
    // (pair index, movement), ordered by position, then pair index; every
    // key in `tx` is distinct, and a group's pairs share its first position
    let mut placed: Vec<(usize, Movement)> = Vec::with_capacity(tx.len());
    placed.extend(tx.iter().filter(|x| !moves(x)).map(|x| (0, Movement::from(*x))));
    for ((contract, token_id), m) in groups {
        let position = m[0].key();
        for (i, (from, to, amount)) in net_pairs(&m)?.into_iter().enumerate() {
            placed.push((i, Movement { position, timestamp, tx_hash, contract, token_id, from, to, amount }));
        }
    }
    placed.sort_by_key(|(i, m)| (m.position, *i));
    out.extend(placed.into_iter().map(|(_, m)| m));
    Ok(())
}

/// `2^64`, P26 §7.1's bound on `|net(w)|` (and §8.7's).
const NET_LIMIT: u128 = 1 << 64;

/// `2^64`, P26 §8.7's bound on a record's `balance` and `raw`.
const VALUE_LIMIT: u128 = 1 << 64;

/// The pairs `(source, destination, k)` that replace the transfers `m` of
/// one transaction and one token (P26 §7.1). Zero-amount and self-transfers
/// in `m` change no address's net movement and so no pair.
///
/// `net(w)` is what `w` receives in `m` minus what it sends, for every
/// address, a sink included. Sources are the `w` with `net(w) < 0`, each for
/// `-net(w)`; destinations are the `w` with `net(w) > 0`, each for `net(w)`;
/// both in ascending address order. The pairing repeatedly takes the head
/// source and head destination for the smaller of their remaining amounts
/// and drops a head that reaches 0. The two sides have equal totals, so both
/// end empty, and no address is on both, so no pair has `from = to`.
///
/// A `|net(w)|` of `2^64` or more puts the cycle outside the `tdh-v1.4`
/// range (§7.1, §8.7); below it every `k` fits in 64 bits.
pub fn net_pairs(m: &[&Transfer]) -> Result<Vec<(Address, Address, u64)>, InputInvalid> {
    let mut net: BTreeMap<Address, i128> = BTreeMap::new();
    for x in m {
        let a = i128::from(x.amount);
        let from = net.entry(x.from).or_insert(0);
        *from = from.checked_sub(a).ok_or(OVERFLOW)?;
        let to = net.entry(x.to).or_insert(0);
        *to = to.checked_add(a).ok_or(OVERFLOW)?;
    }
    if net.values().any(|n| n.unsigned_abs() >= NET_LIMIT) {
        let x = m[0];
        let (block, tx_index, contract, token_id) = (x.block, x.tx_index, x.contract, x.token_id);
        return Err(InputInvalid::OutOfRange(RangeLimit::NetMovement { block, tx_index, contract, token_id }));
    }
    // below 2^64 in absolute value: the casts are exact
    let side = |positive: bool| -> Vec<(Address, u64)> {
        net.iter()
            .filter(|(_, n)| if positive { **n > 0 } else { **n < 0 })
            .map(|(a, n)| (*a, n.unsigned_abs() as u64))
            .collect()
    };
    let (mut sources, mut destinations) = (side(false), side(true));
    let mut pairs = Vec::new();
    let (mut i, mut j) = (0, 0);
    while i < sources.len() && j < destinations.len() {
        let k = sources[i].1.min(destinations[j].1);
        pairs.push((sources[i].0, destinations[j].0, k));
        sources[i].1 -= k;
        destinations[j].1 -= k;
        if sources[i].1 == 0 {
            i += 1;
        }
        if destinations[j].1 == 0 {
            j += 1;
        }
    }
    // every transfer adds its amount to one net and takes it from another
    debug_assert!(i == sources.len() && j == destinations.len(), "sources and destinations balance");
    Ok(pairs)
}

/// The acquisition stacks after a replay: `(token, wallet)` to its stack.
pub type Stacks = BTreeMap<(TokenKey, Address), Stack>;

/// P26 §7.1's replay of `movements`, in order, into acquisition stacks.
/// Removal is from the end of the sender's stack; a sink is never debited;
/// a move inside one identity carries the removed timestamps; every other
/// credit is `amount` copies of the movement's timestamp, except that `ZERO`
/// is not credited in the FirstGM burn transaction.
///
/// The underflow test is [`check_underflow`], on the transfers before
/// netting; after it passes this replay never underflows, and the check here
/// only keeps the replay total.
pub fn replay(movements: &[Movement], cluster_map: &ClusterMap, reg: &Registry) -> Result<Stacks, InputInvalid> {
    let mut stacks = Stacks::new();
    for x in movements {
        if x.from == x.to || x.amount == 0 {
            continue;
        }
        let (token, amount) = ((x.contract, x.token_id), u128::from(x.amount));
        let mut moved = None;
        if !reg.is_sink(&x.from) {
            let stack = stacks
                .get_mut(&(token, x.from))
                .filter(|s| s.len >= amount)
                .ok_or(InputInvalid::Underflow { contract: x.contract, token_id: x.token_id, wallet: x.from })?;
            moved = Some(stack.take_last(amount));
        }
        if reg.is_sink(&x.to) {
            // the FirstGM burn transaction is not credited to ZERO
            if !(x.to == Address::ZERO && x.tx_hash == reg.firstgm_burn_tx) {
                stacks.entry((token, x.to)).or_default().push(x.timestamp, amount)?;
            }
        } else if let Some(runs) = moved.filter(|_| cluster_map.same(&x.from, &x.to)) {
            // age carries inside an identity
            let s = stacks.entry((token, x.to)).or_default();
            for (ts, c) in runs {
                s.push(ts, c)?;
            }
        } else {
            stacks.entry((token, x.to)).or_default().push(x.timestamp, amount)?;
        }
    }
    Ok(stacks)
}

/// A run-length acquisition stack: `(timestamp, copies)` in stack order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Stack {
    runs: Vec<(u64, u128)>,
    len: u128,
}

impl Stack {
    /// The number of copies.
    pub fn len(&self) -> u128 {
        self.len
    }

    /// Whether the stack holds no copy.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `(timestamp, copies)` runs from the bottom of the stack to the top.
    pub fn runs(&self) -> &[(u64, u128)] {
        &self.runs
    }

    fn push(&mut self, ts: u64, count: u128) -> Result<(), InputInvalid> {
        if count == 0 {
            return Ok(());
        }
        self.len = self.len.checked_add(count).ok_or(OVERFLOW)?;
        match self.runs.last_mut() {
            Some(last) if last.0 == ts => last.1 += count,
            _ => self.runs.push((ts, count)),
        }
        Ok(())
    }

    /// Removes the last `amount` copies and returns them in stack order.
    fn take_last(&mut self, amount: u128) -> Vec<(u64, u128)> {
        debug_assert!(amount <= self.len);
        let mut out = Vec::new();
        let mut need = amount;
        while need > 0 {
            let last = self.runs.last_mut().expect("amount <= len");
            if last.1 <= need {
                need -= last.1;
                out.push(self.runs.pop().expect("non-empty"));
            } else {
                last.1 -= need;
                out.push((last.0, need));
                need = 0;
            }
        }
        out.reverse();
        self.len -= amount;
        out
    }
}

struct BoostContext<'a> {
    reg: &'a Registry,
    n_memes: u64,
    seasons: &'a [Season],
    add_cache: BTreeMap<u128, u64>,
}

impl BoostContext<'_> {
    /// P26 §8.3: `beta` in cents for a record's eligible holdings.
    fn beta(&mut self, tokens: &BTreeMap<TokenKey, TokenValues>) -> u64 {
        let reg = self.reg;
        let held: BTreeMap<U256, u128> = tokens
            .iter()
            .filter(|((c, _), v)| *c == reg.memes && v.balance > 0)
            .map(|((_, id), v)| (*id, v.balance))
            .collect();
        let g = tokens.iter().filter(|((c, _), v)| *c == reg.gradients && v.balance > 0).count() as u64;
        let sets = if self.n_memes > 0 && held.len() as u64 == self.n_memes {
            held.values().copied().min().unwrap_or(0)
        } else {
            0
        };
        let boostable = || self.seasons.iter().filter(|s| s.boostable);
        let mut meme_u: u128 = 0;
        if sets >= 1 {
            let add = *self.add_cache.entry(sets).or_insert_with(|| {
                additional_sets_u(sets, u64::from(reg.additional_set_first), u64::from(reg.additional_set_ratio))
            });
            meme_u = u128::from(reg.season_bonus) * boostable().count() as u128 + u128::from(add);
        } else {
            for s in boostable() {
                let end = s.end.expect("a boostable season is not the current one");
                let len = end.checked_sub(&s.start).and_then(|d| d.checked_add(&U256::ONE)).expect("start <= end");
                let complete = U256::from_u64(held.range(s.start..=end).count() as u64) == len;
                if s.id == 1 && !complete {
                    if reg.genesis_ids.iter().all(|id| held.contains_key(id)) {
                        meme_u += u128::from(reg.genesis_bonus);
                    }
                    if reg.nakamoto_ids.iter().all(|id| held.contains_key(id)) {
                        meme_u += u128::from(reg.nakamoto_bonus);
                    }
                } else if complete {
                    meme_u += u128::from(reg.season_bonus);
                }
            }
        }
        let grad_u = u128::from(reg.gradient_bonus) * u128::from(g.min(u64::from(reg.gradient_max_count)));
        ((1_000_000 + meme_u + grad_u + 5_000) / 10_000) as u64
    }
}

/// Applies `beta` to a record's tokens (P26 §8.4) and fills its sums.
fn finish_record(
    wallets: Vec<Address>,
    mut tokens: BTreeMap<TokenKey, TokenValues>,
    beta: u64,
) -> Result<Record, InputInvalid> {
    let mut r = Record { wallets, beta, ..Record::default() };
    let mut final_sum: u128 = 0;
    let mut copies_rate: u128 = 0;
    for v in tokens.values_mut() {
        check_value_range(v.balance, v.raw)?;
        let product = v.base.checked_mul(u128::from(beta)).ok_or(OVERFLOW)?;
        if product >= RANGE_LIMIT {
            return Err(InputInvalid::OutOfRange(RangeLimit::BaseBeta));
        }
        v.final_tdh = final_tdh(v.base as u64, beta) as u64;
        r.balance = r.balance.checked_add(v.balance).ok_or(OVERFLOW)?;
        r.raw = r.raw.checked_add(v.raw).ok_or(OVERFLOW)?;
        r.base = r.base.checked_add(v.base).ok_or(OVERFLOW)?;
        final_sum += u128::from(v.final_tdh);
        copies_rate =
            v.aged.checked_mul(u128::from(v.rate)).and_then(|x| x.checked_add(copies_rate)).ok_or(OVERFLOW)?;
    }
    check_value_range(r.balance, r.raw)?;
    r.final_tdh = u64::try_from(final_sum).map_err(|_| OVERFLOW)?;
    r.rate_e4 = copies_rate.checked_mul(u128::from(beta)).ok_or(OVERFLOW)?;
    r.tokens = tokens;
    Ok(r)
}

/// P26 §8.7: every `balance` and `raw` of a wallet or identity record, per
/// token and in total, is below `2^64`. Copies credited from `DEAD` or held
/// for less than a day add to a balance but not to `raw` or `base`, and `raw`
/// is unbounded where a rate is 0, so no other bound limits them (vector 58).
fn check_value_range(balance: u128, raw: u128) -> Result<(), InputInvalid> {
    if balance >= VALUE_LIMIT {
        return Err(InputInvalid::OutOfRange(RangeLimit::Balance));
    }
    if raw >= VALUE_LIMIT {
        return Err(InputInvalid::OutOfRange(RangeLimit::Raw));
    }
    Ok(())
}

/// Computes one cycle under `reg` (P26 §3-§9).
pub fn compute_cycle(input: &CycleInput, reg: &Registry) -> Result<CycleResult, InputInvalid> {
    reg.validate().map_err(InputInvalid::Registry)?;
    let (b, t) = (input.cutoff_block, input.cutoff_timestamp);
    let day_s = u64::from(reg.day_s);

    // §3.1 selection (blocks <= B; later ones are neither read nor checked),
    // §3.3 canonical order, duplicate keys
    let mut transfers: Vec<&Transfer> = input.transfers.iter().filter(|x| x.block <= b).collect();
    transfers.sort_by_key(|x| x.key());
    if let Some(w) = transfers.windows(2).find(|w| w[0].key() == w[1].key()) {
        return Err(InputInvalid::DuplicateTransfer { key: w[0].key() });
    }
    // every delegation event, kept or not: §3.1 checks positions before §6.1
    let mut events: Vec<&DelegationEvent> = input.delegation_events.iter().filter(|e| e.block <= b).collect();
    events.sort_by_key(|e| e.position());
    if let Some(w) = events.windows(2).find(|w| w[0].position() == w[1].position()) {
        return Err(InputInvalid::DuplicateDelegationEvent { position: w[0].position() });
    }
    // §3.1: a log given raw or decoded, never both
    let raw: BTreeMap<(u64, u64), usize> = input.log_items.range(..=(b, u64::MAX)).map(|(&k, &v)| (k, v)).collect();
    check_raw_or_decoded(&transfers, &events, &raw)?;
    // §3.1: one log per (block, logIndex), txIndex in logIndex order
    let ignored: BTreeMap<(u64, u64), u64> =
        input.ignored_logs.range(..=(b, u64::MAX)).map(|(&k, &v)| (k, v)).collect();
    check_positions(&transfers, &events, &ignored)?;
    // §4.2: header order over the decoded blocks and B; no transfer and no
    // delegation event, kept or not, stamped after T (a raw log's event has
    // its block's header timestamp, which the header order bounds; a
    // decoded event without a time has none to check)
    check_header_order(&input.headers, (b, t))?;
    if let Some(x) = transfers.iter().find(|x| x.timestamp > t) {
        return Err(InputInvalid::TimestampAfterCutoff { block: x.block });
    }
    if let Some(e) = events.iter().find(|e| e.timestamp.is_some_and(|ts| ts > t)) {
        return Err(InputInvalid::EventAfterCutoff { block: e.block });
    }
    // §3.2: the transfers of one transaction share its timestamp and txHash
    check_transactions(&transfers)?;

    // §6: pair state at B, with each direction's registration time, and
    // clusters of up to four wallets under the gate (D136); events naming a
    // sink are not kept
    // §6.0 (tdh-v1.5): the events up to an earlier block only, or the
    // chain's identities with no pair state
    let (pairs, cluster_map) = match &input.grouping {
        Grouping::ToCutoff => {
            let pairs = pair_state(events.iter().copied().filter(|e| e.is_kept(reg)));
            let map = ClusterMap::new(clusters(&pairs, ClusterRules::of(reg)));
            (pairs, map)
        }
        Grouping::ToBlock(f) => {
            let pairs = pair_state(events.iter().copied().filter(|e| e.block <= *f && e.is_kept(reg)));
            let map = ClusterMap::new(clusters(&pairs, ClusterRules::of(reg)));
            (pairs, map)
        }
        Grouping::Chain(ids) => (BTreeMap::new(), ClusterMap::new(chain_clusters(ids, reg)?)),
    };

    // §5.1 first mints and minted amounts (any amount, any recipient but
    // ZERO: a transfer from ZERO to ZERO is not a mint, §3.4)
    let mut first_mints: BTreeMap<TokenKey, u64> = BTreeMap::new();
    let mut minted: BTreeMap<TokenKey, u128> = BTreeMap::new();
    for x in transfers.iter().filter(|x| x.from == Address::ZERO && x.to != Address::ZERO) {
        let key = (x.contract, x.token_id);
        first_mints.entry(key).or_insert(x.timestamp);
        let m = minted.entry(key).or_insert(0);
        *m = m.checked_add(u128::from(x.amount)).ok_or(OVERFLOW)?;
    }
    let age_limit = i128::from(t) - i128::from(reg.eligibility_min_age_s);
    let eligible: BTreeSet<TokenKey> =
        first_mints
            .iter()
            .filter(|((c, _), &fm)| {
                if *c == reg.memes || *c == reg.gradients {
                    i128::from(fm) <= age_limit
                } else {
                    *c == reg.nextgen
                }
            })
            .map(|(k, _)| *k)
            .collect();

    // §5.2 editions and H
    let mut editions_wide: BTreeMap<U256, u128> = BTreeMap::new();
    for key in eligible.iter().filter(|(c, _)| *c == reg.memes) {
        let adj = if key.1 == reg.firstgm_id { i128::from(reg.firstgm_edition_adjustment) } else { 0 };
        let count = minted[key] as i128 + adj;
        // a floor only below the threshold; totalMax is read only there
        let floor = if count < i128::from(reg.edition_floor_threshold) {
            let total_max = u64::from(input.claim_max.get(&key.1).copied().unwrap_or(0));
            if total_max > 0 {
                total_max.min(reg.edition_floor_cap)
            } else {
                0
            }
        } else {
            0
        };
        let e = count.max(i128::from(floor));
        editions_wide.insert(key.1, e as u128);
    }
    let n_memes = editions_wide.len() as u64;
    let h_wide = editions_wide.values().copied().max().unwrap_or(0);
    if h_wide >= RANGE_LIMIT {
        return Err(InputInvalid::OutOfRange(RangeLimit::H));
    }
    let h = h_wide as u64;
    let editions: BTreeMap<U256, u64> = editions_wide.into_iter().map(|(k, e)| (k, e as u64)).collect();

    // §5.3 counts and rates
    let gradient_count = first_mints.keys().filter(|(c, _)| *c == reg.gradients).count() as u64;
    if u128::from(gradient_count) >= RANGE_LIMIT {
        return Err(InputInvalid::OutOfRange(RangeLimit::G));
    }
    let collection_of = |id: &U256| id.div_rem_u64(reg.nextgen_collection_divisor).0;
    let mut nextgen_counts: BTreeMap<U256, u64> = BTreeMap::new();
    for (_, id) in first_mints.keys().filter(|(c, _)| *c == reg.nextgen) {
        *nextgen_counts.entry(collection_of(id)).or_insert(0) += 1;
    }
    if let Some((c, _)) = nextgen_counts.iter().find(|(_, &n)| u128::from(n) >= RANGE_LIMIT) {
        return Err(InputInvalid::OutOfRange(RangeLimit::Nc(*c)));
    }
    let to_u64 = |r: Option<u128>| r.and_then(|v| u64::try_from(v).ok()).ok_or(OVERFLOW);
    let mut rates: BTreeMap<TokenKey, Option<u64>> = BTreeMap::new();
    for key in &eligible {
        let r = if key.0 == reg.memes {
            let e = editions[&key.1];
            if e == 0 {
                None
            } else {
                Some(to_u64(rate_cents(h, e, None))?)
            }
        } else if key.0 == reg.gradients {
            Some(to_u64(rate_cents(h, gradient_count, Some(u64::from(reg.gradient_rate_minimum))))?)
        } else {
            Some(to_u64(rate_cents(h, nextgen_counts[&collection_of(&key.1)], None))?)
        };
        rates.insert(*key, r);
    }

    // §7.1: the underflow test before netting, then the acquisition stacks
    // from the netted movements (§5 above used the transfers before netting)
    check_underflow(&transfers, reg)?;
    let stacks = replay(&net_transactions(&transfers)?, &cluster_map, reg)?;

    // §5.2: a copy of an eligible Meme with E = 0 makes the input invalid
    for ((token, _), s) in &stacks {
        if s.len > 0 && rates.get(token) == Some(&None) {
            return Err(InputInvalid::ZeroEditionHeld { meme_id: token.1 });
        }
    }

    // §7.2 per-wallet token values
    let mut wallet_tokens: BTreeMap<Address, BTreeMap<TokenKey, TokenValues>> = BTreeMap::new();
    for ((token, wallet), s) in &stacks {
        if s.len == 0 || !eligible.contains(token) {
            continue;
        }
        let rate = rates[token].expect("checked above");
        let (mut raw, mut aged) = (0u128, 0u128);
        for &(ts, count) in &s.runs {
            let d = (t - ts) / day_s;
            if d > 0 {
                raw = u128::from(d).checked_mul(count).and_then(|x| x.checked_add(raw)).ok_or(OVERFLOW)?;
                aged += count;
            }
        }
        let base = if rate == 0 { 0 } else { base_tdh(u128::from(rate), raw).ok_or(OVERFLOW)? };
        wallet_tokens
            .entry(*wallet)
            .or_default()
            .insert(*token, TokenValues { balance: s.len, raw, base, aged, rate, final_tdh: 0 });
    }

    // §5.4 seasons listed for the cycle
    let n_memes_u = U256::from_u64(n_memes);
    let listed: Vec<U256> = reg.season_starts.iter().copied().take_while(|s| *s <= n_memes_u).collect();
    let current = listed.len();
    let seasons: Vec<Season> = listed
        .iter()
        .enumerate()
        .map(|(i, start)| {
            let id = (i + 1) as u32;
            // the registry's next start; a boostable season is never the
            // current one, so its next start is listed too
            let end = reg.season_starts.get(i + 1).map(|next| next.checked_sub(&U256::ONE).expect("starts increase"));
            let bonus = if id <= reg.last_boosted_season { reg.season_bonus } else { 0 };
            Season { id, start: *start, end, boostable: (i + 1) < current && bonus > 0 }
        })
        .collect();

    // §7.3 wallet records
    let mut record_wallets: BTreeSet<Address> = wallet_tokens.keys().copied().collect();
    for c in cluster_map.clusters.iter().filter(|c| c.len() > 1) {
        record_wallets.extend(c.iter().copied());
    }
    let mut boost = BoostContext { reg, n_memes, seasons: &seasons, add_cache: BTreeMap::new() };
    let mut wallets: BTreeMap<Address, Record> = BTreeMap::new();
    for w in &record_wallets {
        let tokens = wallet_tokens.remove(w).unwrap_or_default();
        let beta = boost.beta(&tokens);
        wallets.insert(*w, finish_record(vec![*w], tokens, beta)?);
    }

    // identity records: sums of wallet balance, raw and base per token; the
    // identity's beta and final are its own, not sums of its wallets' (§7.3)
    let mut members: BTreeMap<Vec<Address>, Vec<Address>> = BTreeMap::new();
    for w in &record_wallets {
        members.entry(cluster_map.identity_of(w)).or_default().push(*w);
    }
    let mut identities: BTreeMap<Vec<Address>, Record> = BTreeMap::new();
    for (ident, ws) in members {
        let mut tokens: BTreeMap<TokenKey, TokenValues> = BTreeMap::new();
        for w in &ws {
            for (k, v) in &wallets[w].tokens {
                let e = tokens.entry(*k).or_insert_with(|| TokenValues { rate: v.rate, ..TokenValues::default() });
                e.balance = e.balance.checked_add(v.balance).ok_or(OVERFLOW)?;
                e.raw = e.raw.checked_add(v.raw).ok_or(OVERFLOW)?;
                e.base = e.base.checked_add(v.base).ok_or(OVERFLOW)?;
                e.aged = e.aged.checked_add(v.aged).ok_or(OVERFLOW)?;
            }
        }
        let beta = boost.beta(&tokens);
        identities.insert(ident.clone(), finish_record(ident, tokens, beta)?);
    }

    // §8.5 totals over identity records, not wallet records; a sink is never
    // consolidated, so the sink identities are the registry's sinks alone
    let mut totals = Totals::default();
    let (mut total_final, mut total_excl) = (0u128, 0u128);
    for (ident, r) in &identities {
        total_final += u128::from(r.final_tdh);
        if !(ident.len() == 1 && reg.is_sink(&ident[0])) {
            total_excl += u128::from(r.final_tdh);
        }
        totals.base = totals.base.checked_add(r.base).ok_or(OVERFLOW)?;
        totals.raw = totals.raw.checked_add(r.raw).ok_or(OVERFLOW)?;
    }
    if total_final >= RANGE_LIMIT {
        return Err(InputInvalid::OutOfRange(RangeLimit::TotalFinal));
    }
    totals.final_tdh = total_final as u64;
    totals.final_excluding_sinks = total_excl as u64;

    Ok(CycleResult {
        cutoff_block: b,
        cutoff_timestamp: t,
        registry_hash: reg.hash(),
        h,
        n_memes,
        gradient_count,
        nextgen_counts,
        editions,
        rates,
        first_mints,
        seasons,
        pairs,
        clusters: cluster_map.clusters.clone(),
        wallets,
        identities,
        totals,
        sinks: reg.sinks.clone(),
        rule_version: input.grouping.rule_version(),
    })
}
