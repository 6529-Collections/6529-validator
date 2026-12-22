//! P28 commitments over a cycle result, and P53 §4.2's cycle root.

use core::fmt;

use crate::abi::{address, address_array, bytes32, h, uint, uint256};
use crate::primitives::{keccak256, Address, B256};
use crate::tdh::CycleResult;
use crate::tree::{lt_root, lt_sum_root, SumEntry, SumError};
use crate::u256::U256;

/// `NETWORK_ID = H("6529.Network.v1", bytes32 keccak256(chainId), bytes32 genesisCommitment)` (P28 §3.1).
pub fn network_id(chain_id: &str, genesis_commitment: &B256) -> B256 {
    h("6529.Network.v1", &[bytes32(&keccak256(chain_id.as_bytes())), bytes32(genesis_commitment)])
}

/// `registryDomain = H("6529.RegistryDomain.v1", bytes32 keccak256(networkFamily))` (P28 §3.1).
pub fn registry_domain(network_family: &str) -> B256 {
    h("6529.RegistryDomain.v1", &[bytes32(&keccak256(network_family.as_bytes()))])
}

/// The v1 network's values (P53 §3.1).
pub mod validator_v1 {
    use super::*;

    /// `chainId`.
    pub const CHAIN_ID: &str = "6529-validator-1";
    /// `networkFamily`.
    pub const NETWORK_FAMILY: &str = "6529-validator";

    /// `genesisCommitment = keccak256("6529-validator-1 no genesis")`.
    pub fn genesis_commitment() -> B256 {
        keccak256(b"6529-validator-1 no genesis")
    }

    /// The v1 `NETWORK_ID`.
    pub fn network_id() -> B256 {
        super::network_id(CHAIN_ID, &genesis_commitment())
    }

    /// The v1 `registryDomain`.
    pub fn registry_domain() -> B256 {
        super::registry_domain(NETWORK_FAMILY)
    }
}

/// `tdhRuleId = H("6529.TdhRule.v1", bytes32 keccak256(rule version), bytes32 registryHash)` (P28 §4.5).
pub fn tdh_rule_id(rule_version: &str, registry_hash: &B256) -> B256 {
    h("6529.TdhRule.v1", &[bytes32(&keccak256(rule_version.as_bytes())), bytes32(registry_hash)])
}

/// `cid = H("6529.TdhIdentity.v1", address[] wallets)`, wallets strictly
/// ascending (P28 §2.4). `None` if they are not.
pub fn cid(wallets: &[Address]) -> Option<B256> {
    if wallets.is_empty() || !wallets.windows(2).all(|w| w[0] < w[1]) {
        return None;
    }
    Some(h("6529.TdhIdentity.v1", &[address_array(wallets)]))
}

/// A TDH export leaf (P28 §4.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalletLeaf {
    pub wallet: Address,
    pub cid: B256,
    pub identity_tdh: u64,
    pub wallet_tdh: u64,
    pub wallet_count: u8,
}

impl WalletLeaf {
    /// `H("6529.TdhWalletLeaf.v1", address, bytes32, uint64, uint64, uint8)`.
    pub fn hash(&self) -> B256 {
        h(
            "6529.TdhWalletLeaf.v1",
            &[
                address(&self.wallet),
                bytes32(&self.cid),
                uint(self.identity_tdh),
                uint(self.wallet_tdh),
                uint(u64::from(self.wallet_count)),
            ],
        )
    }
}

/// A per-token TDH leaf (P28 §4.12).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct TokenLeaf {
    pub cid: B256,
    pub contract: Address,
    pub token_id: U256,
    pub token_tdh: u64,
}

impl TokenLeaf {
    /// `H("6529.TdhTokenLeaf.v1", bytes32 cid, address contract, uint256 tokenId, uint64 tokenTDH)`.
    pub fn hash(&self) -> B256 {
        h(
            "6529.TdhTokenLeaf.v1",
            &[bytes32(&self.cid), address(&self.contract), uint256(&self.token_id), uint(self.token_tdh)],
        )
    }
}

/// Why a result cannot be committed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitError {
    /// An identity has more than 255 wallets (P28 §4.3's uint8).
    WalletCount,
    /// A count above uint32.
    Count,
    /// The cutoff given for the header is not the one the result was
    /// computed at: a different `B` or `T`.
    CutoffMismatch { result: (u64, u64), cutoff: (u64, u64) },
    /// `T = ts(B)` is not before the cycle's boundary `t_N`, so `B` is not
    /// cycle `N`'s cutoff block (P26 §4.2: `ts(B) < t_N`).
    CutoffNotBeforeBoundary { cutoff_timestamp: u64, boundary: u64 },
}

impl fmt::Display for CommitError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CommitError::WalletCount => write!(f, "an identity has more than 255 wallets"),
            CommitError::Count => write!(f, "a count of 2^32 or more"),
            CommitError::CutoffMismatch { result, cutoff } => {
                write!(f, "the result is for (B, T) = {result:?}, the header's cutoff is {cutoff:?}")
            }
            CommitError::CutoffNotBeforeBoundary { cutoff_timestamp, boundary } => {
                write!(f, "T = {cutoff_timestamp} is not before the boundary {boundary} (P26 §4.2)")
            }
        }
    }
}

impl std::error::Error for CommitError {}

/// Whether the export includes the two burn addresses, zero and dead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sinks {
    /// P28 §4.3, §4.5 and §4.12 as written on 2026-10-11: no sink leaves,
    /// and the total without them (chain `6529-validator-1`).
    Left,
    /// TDH v1.4 as written: the sinks' records are leaves like any other,
    /// and the total is `total_final` (chain `6529-validator-2`).
    Kept,
}

impl Sinks {
    fn skips(self, result: &CycleResult, ident: &[Address]) -> bool {
        self == Sinks::Left && result.is_sink_identity(ident)
    }
}

/// P28 §4.3: one leaf per wallet record (under [`Sinks::Left`], only those
/// whose identity is not a sink), strictly ascending by address.
pub fn wallet_leaves(result: &CycleResult, sinks: Sinks) -> Result<Vec<WalletLeaf>, CommitError> {
    let mut leaves = Vec::new();
    for (ident, rec) in &result.identities {
        if sinks.skips(result, ident) {
            continue;
        }
        let cid = cid(ident).expect("identity wallets are ascending");
        let wallet_count = u8::try_from(ident.len()).map_err(|_| CommitError::WalletCount)?;
        for w in ident {
            let Some(wrec) = result.wallets.get(w) else { continue };
            leaves.push(WalletLeaf {
                wallet: *w,
                cid,
                identity_tdh: rec.final_tdh,
                wallet_tdh: wrec.final_tdh,
                wallet_count,
            });
        }
    }
    leaves.sort_by_key(|l| l.wallet);
    Ok(leaves)
}

/// P28 §4.12: one leaf per identity (under [`Sinks::Left`], per non-sink
/// identity) and eligible token with positive `tokenTDH`, strictly
/// ascending by `(cid, contract, tokenId)`.
pub fn token_leaves(result: &CycleResult, sinks: Sinks) -> Vec<TokenLeaf> {
    let mut leaves = Vec::new();
    for (ident, rec) in &result.identities {
        if sinks.skips(result, ident) {
            continue;
        }
        let cid = cid(ident).expect("identity wallets are ascending");
        for ((contract, token_id), v) in &rec.tokens {
            if v.final_tdh > 0 {
                leaves.push(TokenLeaf { cid, contract: *contract, token_id: *token_id, token_tdh: v.final_tdh });
            }
        }
    }
    leaves.sort();
    leaves
}

/// `walletRoot = ROOT("6529.TdhWalletRoot.v1", leaves)` (P28 §4.4).
pub fn wallet_root(leaves: &[WalletLeaf]) -> B256 {
    let hashes: Vec<B256> = leaves.iter().map(WalletLeaf::hash).collect();
    lt_root("6529.TdhWalletRoot.v1", &hashes)
}

/// `tokenRoot = ROOT("6529.TdhTokenRoot.v1", leaves)` (P28 §4.12).
pub fn token_root(leaves: &[TokenLeaf]) -> B256 {
    let hashes: Vec<B256> = leaves.iter().map(TokenLeaf::hash).collect();
    lt_root("6529.TdhTokenRoot.v1", &hashes)
}

/// The values a cycle result contributes to the cycle header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportSummary {
    pub wallet_leaves: Vec<WalletLeaf>,
    pub token_leaves: Vec<TokenLeaf>,
    pub wallet_root: B256,
    pub wallet_count: u32,
    /// Identities with a wallet record (non-sink ones under [`Sinks::Left`]).
    pub identity_count: u32,
    /// Sum of identityTDH (over non-sink identities under [`Sinks::Left`]).
    pub total_tdh: u64,
    pub token_root: B256,
    pub token_count: u32,
}

/// Builds the export and token trees of P53 §4.1 steps 3 and 4.
pub fn export_summary(result: &CycleResult, sinks: Sinks) -> Result<ExportSummary, CommitError> {
    let wl = wallet_leaves(result, sinks)?;
    let tl = token_leaves(result, sinks);
    let identity_count = result.identities.keys().filter(|i| !sinks.skips(result, i)).count();
    Ok(ExportSummary {
        wallet_root: wallet_root(&wl),
        wallet_count: u32::try_from(wl.len()).map_err(|_| CommitError::Count)?,
        identity_count: u32::try_from(identity_count).map_err(|_| CommitError::Count)?,
        total_tdh: match sinks {
            Sinks::Left => result.totals.final_excluding_sinks,
            Sinks::Kept => result.totals.final_tdh,
        },
        token_root: token_root(&tl),
        token_count: u32::try_from(tl.len()).map_err(|_| CommitError::Count)?,
        wallet_leaves: wl,
        token_leaves: tl,
    })
}

/// P53 §4.2's cycle header (`TdhCycleHeader`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CycleHeader {
    pub cycle_day: u32,
    pub boundary: u64,
    pub tdh_rule_id: B256,
    pub cutoff_number: u64,
    pub cutoff_hash: B256,
    pub cutoff_timestamp: u64,
    pub wallet_root: B256,
    pub wallet_count: u32,
    pub identity_count: u32,
    pub total_tdh: u64,
    pub token_root: B256,
    pub token_count: u32,
}

/// The cutoff block `B_N` of P26 §4.2 as the cycle header binds it: number,
/// hash and timestamp `T`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cutoff {
    pub number: u64,
    pub hash: B256,
    pub timestamp: u64,
}

impl CycleHeader {
    /// P53 §4.1 steps 3-4 and §4.2: the export and token trees of `result`
    /// and the header of cycle `cycle_day`.
    ///
    /// `tdhRuleId` is derived from the result's rule version ([`RULE_VERSION`](crate::registry::RULE_VERSION)
    /// unless P26 §6.0 grouped it otherwise) and `result.registry_hash`,
    /// the registry the result was computed under, so a header cannot bind
    /// another registry. `cutoff` must be the `(B, T)` the result was computed
    /// at, and `T` must be before the boundary `t_N` (P26 §4.2), or `B` is not
    /// cycle `N`'s cutoff block.
    ///
    /// Callers must take `cutoff` from [`find_cutoff`](crate::cutoff::find_cutoff):
    /// a result cannot prove `hash(B)` or `t_N <= ts(B + 1)`, so neither is checked here.
    pub fn new(
        cycle_day: u32,
        cutoff: &Cutoff,
        result: &CycleResult,
        sinks: Sinks,
    ) -> Result<(CycleHeader, ExportSummary), CommitError> {
        let boundary = crate::cutoff::boundary(cycle_day);
        let at = (result.cutoff_block, result.cutoff_timestamp);
        if (cutoff.number, cutoff.timestamp) != at {
            return Err(CommitError::CutoffMismatch { result: at, cutoff: (cutoff.number, cutoff.timestamp) });
        }
        if result.cutoff_timestamp >= boundary {
            return Err(CommitError::CutoffNotBeforeBoundary { cutoff_timestamp: result.cutoff_timestamp, boundary });
        }
        let export = export_summary(result, sinks)?;
        let header = CycleHeader {
            cycle_day,
            boundary,
            tdh_rule_id: tdh_rule_id(result.rule_version, &result.registry_hash),
            cutoff_number: result.cutoff_block,
            cutoff_hash: cutoff.hash,
            cutoff_timestamp: result.cutoff_timestamp,
            wallet_root: export.wallet_root,
            wallet_count: export.wallet_count,
            identity_count: export.identity_count,
            total_tdh: export.total_tdh,
            token_root: export.token_root,
            token_count: export.token_count,
        };
        Ok((header, export))
    }

    /// `cycleRoot_N = H("6529.TdhCycleRoot.v1", bytes32 NETWORK_ID, header fields...)`.
    pub fn cycle_root(&self, network_id: &B256) -> B256 {
        h(
            "6529.TdhCycleRoot.v1",
            &[
                bytes32(network_id),
                uint(u64::from(self.cycle_day)),
                uint(self.boundary),
                bytes32(&self.tdh_rule_id),
                uint(self.cutoff_number),
                bytes32(&self.cutoff_hash),
                uint(self.cutoff_timestamp),
                bytes32(&self.wallet_root),
                uint(u64::from(self.wallet_count)),
                uint(u64::from(self.identity_count)),
                uint(self.total_tdh),
                bytes32(&self.token_root),
                uint(u64::from(self.token_count)),
            ],
        )
    }
}

/// P28 §4.5's cycle export header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExportHeader {
    pub network_id: B256,
    pub cycle_day: u32,
    pub boundary: u64,
    pub tdh_rule_id: B256,
    pub eth_cycle_commitment: B256,
    pub cutoff_number: u64,
    pub cutoff_hash: B256,
    pub cutoff_timestamp: u64,
    pub accounting_root: B256,
    pub wallet_root: B256,
    pub wallet_count: u32,
    pub identity_count: u32,
    pub total_tdh: u64,
    pub prev_export_hash: B256,
}

impl ExportHeader {
    /// `exportHash_N = H("6529.TdhExport.v1", ...)`.
    pub fn hash(&self) -> B256 {
        h(
            "6529.TdhExport.v1",
            &[
                bytes32(&self.network_id),
                uint(u64::from(self.cycle_day)),
                uint(self.boundary),
                bytes32(&self.tdh_rule_id),
                bytes32(&self.eth_cycle_commitment),
                uint(self.cutoff_number),
                bytes32(&self.cutoff_hash),
                uint(self.cutoff_timestamp),
                bytes32(&self.accounting_root),
                bytes32(&self.wallet_root),
                uint(u64::from(self.wallet_count)),
                uint(u64::from(self.identity_count)),
                uint(self.total_tdh),
                bytes32(&self.prev_export_hash),
            ],
        )
    }
}

/// A P28 §6.1 roster leaf. Its LT-sum weight is its `weight`, which must be
/// positive (engine voting power, `> 0`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RosterLeaf {
    pub key_type: u8,
    pub key_id: B256,
    pub weight: u64,
    pub attest_key_id: B256,
}

impl RosterLeaf {
    /// `H("6529.RosterLeaf.v1", uint8 keyType, bytes32 keyId, uint64 weight, bytes32 attestKeyId)`.
    pub fn hash(&self) -> B256 {
        h(
            "6529.RosterLeaf.v1",
            &[uint(u64::from(self.key_type)), bytes32(&self.key_id), uint(self.weight), bytes32(&self.attest_key_id)],
        )
    }

    /// The LT-sum entry `(leaf_i, weight_i = weight)`.
    pub fn entry(&self) -> SumEntry {
        (self.hash(), self.weight)
    }
}

/// P28 §6.3 `rosterRoot = H("6529.RosterRoot.v1", uint64 n, bytes32 topHash,
/// uint64 W)`, with `W`. A leaf of weight 0 is refused (P28 §6.1, §3.4), as
/// is a `W` of 2^64 or more.
pub fn roster_root(leaves: &[RosterLeaf]) -> Result<(B256, u64), SumError> {
    let entries: Vec<SumEntry> = leaves.iter().map(RosterLeaf::entry).collect();
    lt_sum_root("6529.RosterRoot.v1", &entries)
}
