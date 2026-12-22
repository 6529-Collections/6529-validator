//! P26 §10: the parameter registry of a rule version and its hash.

use crate::abi::{address, address_array, bytes32, h, int, uint, uint256, uint256_array, Field};
use crate::primitives::{b256_const, Address, B256, DEAD};
use crate::u256::U256;

/// Rule version for delegation events through the cutoff block.
pub const RULE_VERSION: &str = "tdh-v1.4";

/// Rule version for links through a fixed block or supplied membership.
pub const RULE_VERSION_1_5: &str = "tdh-v1.5";

/// The P26 §10 registry record, fields in the order of its hash.
///
/// Boosts are in micro-units, `additional_set_ratio` in `10^-4` and
/// `gradient_rate_minimum` in cents. List fields are ascending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registry {
    pub memes: Address,
    pub gradients: Address,
    pub nextgen: Address,
    pub nextgen_collection_divisor: u64,
    pub sinks: Vec<Address>,
    pub eligibility_min_age_s: u32,
    pub day_s: u32,
    pub firstgm_id: U256,
    pub firstgm_edition_adjustment: i64,
    pub firstgm_burn_tx: B256,
    pub edition_floor_cap: u64,
    /// A Meme has a floor only while `minted + adj` is below this (P26 §5.2).
    pub edition_floor_threshold: u64,
    pub manifold_lazy_claim: Address,
    pub gradient_rate_minimum: u32,
    pub delegation: Address,
    pub consolidation_use_case: U256,
    pub consolidation_collections: Vec<Address>,
    /// The largest group of wallets (P26 §6.3).
    pub consolidation_max_wallets: u32,
    /// A group grows past this many wallets only through §6.3's gate (D136).
    pub consolidation_ungated_max_wallets: u32,
    /// Registrations at or after this block time are fresh (§6.3, D136).
    pub consolidation_gate_activation_s: u64,
    pub season_bonus: u32,
    pub last_boosted_season: u32,
    pub additional_set_first: u32,
    pub additional_set_ratio: u32,
    pub genesis_ids: Vec<U256>,
    pub genesis_bonus: u32,
    pub nakamoto_ids: Vec<U256>,
    pub nakamoto_bonus: u32,
    pub gradient_bonus: u32,
    pub gradient_max_count: u32,
    pub season_starts: Vec<U256>,
}

/// A registry that no cycle can be computed under: the constraint of P26
/// §10 it breaks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegistryError {
    /// `season_starts` does not start at 1 or does not strictly increase (§5.4).
    SeasonStarts,
    /// A list field is not strictly ascending.
    ListOrder,
    /// `sinks` does not contain `ZERO` (§3.4).
    SinksWithoutZero,
    /// `day_s` or `nextgen_collection_divisor` is 0.
    NotPositive,
    /// `additional_set_ratio` is `10^4` or more (§8.3).
    AdditionalSetRatio,
    /// `consolidation_max_wallets` is below 2.
    ConsolidationMaxWallets,
    /// `consolidation_ungated_max_wallets` is below 2 (vector 101).
    ConsolidationUngatedMaxWallets,
}

impl RegistryError {
    /// The P26 sections that state the constraint.
    pub fn section(&self) -> &'static str {
        match self {
            RegistryError::SeasonStarts => "5.4/10",
            RegistryError::SinksWithoutZero => "3.4/10",
            RegistryError::AdditionalSetRatio => "8.3/10",
            RegistryError::ListOrder
            | RegistryError::NotPositive
            | RegistryError::ConsolidationMaxWallets
            | RegistryError::ConsolidationUngatedMaxWallets => "10",
        }
    }
}

impl core::fmt::Display for RegistryError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("invalid registry: ")?;
        f.write_str(match self {
            RegistryError::SeasonStarts => "season_starts must start at 1 and strictly increase",
            RegistryError::ListOrder => "list fields must be strictly ascending",
            RegistryError::SinksWithoutZero => "sinks must contain ZERO",
            RegistryError::NotPositive => "day_s and nextgen_collection_divisor must be positive",
            RegistryError::AdditionalSetRatio => "additional_set_ratio must be below 10^4",
            RegistryError::ConsolidationMaxWallets => "consolidation_max_wallets must be at least 2",
            RegistryError::ConsolidationUngatedMaxWallets => "consolidation_ungated_max_wallets must be at least 2",
        })
    }
}

impl std::error::Error for RegistryError {}

fn strictly_ascending<T: Ord>(v: &[T]) -> bool {
    v.windows(2).all(|w| w[0] < w[1])
}

impl Registry {
    /// The `tdh-v1.4` values of P26 §10.
    pub fn tdh_v1_4() -> Registry {
        let ids = |v: &[u64]| v.iter().map(|&x| U256::from_u64(x)).collect::<Vec<_>>();
        Registry {
            memes: Address::from_const("0x33fd426905f149f8376e227d0c9d3340aad17af1"),
            gradients: Address::from_const("0x0c58ef43ff3032005e472cb5709f8908acb00205"),
            nextgen: Address::from_const("0x45882f9bc325e14fbb298a1df930c43a874b83ae"),
            nextgen_collection_divisor: 10_000_000_000,
            sinks: vec![Address::ZERO, DEAD],
            eligibility_min_age_s: 86_400,
            day_s: 86_400,
            firstgm_id: U256::from_u64(8),
            firstgm_edition_adjustment: -2588,
            firstgm_burn_tx: b256_const("0xa6c27335d3c4f87064a938e987e36525885cc3d136ebb726f4c5d374c0d2d854"),
            edition_floor_cap: 310,
            edition_floor_threshold: 300,
            manifold_lazy_claim: Address::from_const("0x26bbea7803dcac346d5f5f135b57cf2c752a02be"),
            gradient_rate_minimum: 100,
            delegation: Address::from_const("0x2202cb9c00487e7e8ef21e6d8e914b32e709f43d"),
            consolidation_use_case: U256::from_u64(999),
            consolidation_collections: vec![
                Address::from_const("0x33fd426905f149f8376e227d0c9d3340aad17af1"),
                Address::from_const("0x8888888888888888888888888888888888888888"),
            ],
            consolidation_max_wallets: 4,
            consolidation_ungated_max_wallets: 3,
            // 2026-10-15 00:00:00 UTC
            consolidation_gate_activation_s: 1_792_022_400,
            season_bonus: 50_000,
            last_boosted_season: 20,
            additional_set_first: 50_000,
            additional_set_ratio: 6529,
            genesis_ids: ids(&[1, 2, 3]),
            genesis_bonus: 10_000,
            nakamoto_ids: ids(&[4]),
            nakamoto_bonus: 10_000,
            gradient_bonus: 20_000,
            gradient_max_count: 5,
            season_starts: ids(&[1, 48, 87, 119, 152, 181, 213, 246, 279, 311, 343, 375, 407, 439, 477, 516, 556]),
        }
    }

    /// P26 §10's registry constraints: `season_starts` starts at 1 and
    /// strictly increases; every list field is strictly ascending; `sinks`
    /// contains `ZERO`; `day_s` and `nextgen_collection_divisor` are
    /// positive; `additional_set_ratio` is below `10^4`; and
    /// `consolidation_max_wallets` and `consolidation_ungated_max_wallets`
    /// are at least 2. The ungated maximum may be at or above the maximum;
    /// then no wallet is gated. A cycle under a registry that breaks one has
    /// no result (vectors 60, 66 and 101).
    pub fn validate(&self) -> Result<(), RegistryError> {
        if self.season_starts.first() != Some(&U256::ONE) || !strictly_ascending(&self.season_starts) {
            return Err(RegistryError::SeasonStarts);
        }
        if !strictly_ascending(&self.sinks)
            || !strictly_ascending(&self.consolidation_collections)
            || !strictly_ascending(&self.genesis_ids)
            || !strictly_ascending(&self.nakamoto_ids)
        {
            return Err(RegistryError::ListOrder);
        }
        if !self.sinks.contains(&Address::ZERO) {
            return Err(RegistryError::SinksWithoutZero);
        }
        if self.day_s == 0 || self.nextgen_collection_divisor == 0 {
            return Err(RegistryError::NotPositive);
        }
        if self.additional_set_ratio >= 10_000 {
            return Err(RegistryError::AdditionalSetRatio);
        }
        if self.consolidation_max_wallets < 2 {
            return Err(RegistryError::ConsolidationMaxWallets);
        }
        if self.consolidation_ungated_max_wallets < 2 {
            return Err(RegistryError::ConsolidationUngatedMaxWallets);
        }
        Ok(())
    }

    /// The record's fields as typed ABI arguments, in P26 §10 order.
    pub fn fields(&self) -> Vec<Field> {
        vec![
            address(&self.memes),
            address(&self.gradients),
            address(&self.nextgen),
            uint(self.nextgen_collection_divisor),
            address_array(&self.sinks),
            uint(u64::from(self.eligibility_min_age_s)),
            uint(u64::from(self.day_s)),
            uint256(&self.firstgm_id),
            int(self.firstgm_edition_adjustment),
            bytes32(&self.firstgm_burn_tx),
            uint(self.edition_floor_cap),
            uint(self.edition_floor_threshold),
            address(&self.manifold_lazy_claim),
            uint(u64::from(self.gradient_rate_minimum)),
            address(&self.delegation),
            uint256(&self.consolidation_use_case),
            address_array(&self.consolidation_collections),
            uint(u64::from(self.consolidation_max_wallets)),
            uint(u64::from(self.consolidation_ungated_max_wallets)),
            uint(self.consolidation_gate_activation_s),
            uint(u64::from(self.season_bonus)),
            uint(u64::from(self.last_boosted_season)),
            uint(u64::from(self.additional_set_first)),
            uint(u64::from(self.additional_set_ratio)),
            uint256_array(&self.genesis_ids),
            uint(u64::from(self.genesis_bonus)),
            uint256_array(&self.nakamoto_ids),
            uint(u64::from(self.nakamoto_bonus)),
            uint(u64::from(self.gradient_bonus)),
            uint(u64::from(self.gradient_max_count)),
            uint256_array(&self.season_starts),
        ]
    }

    /// `registryHash = H("6529.TdhRegistry.v1", the fields above in order)`.
    pub fn hash(&self) -> B256 {
        h("6529.TdhRegistry.v1", &self.fields())
    }

    /// Whether `a` is a sink (credit-only account, never consolidated).
    pub fn is_sink(&self, a: &Address) -> bool {
        self.sinks.contains(a)
    }

    /// Whether `a` is one of the four log-source contracts (P26 §2, §3.1):
    /// only their logs are inputs. The Manifold claim contract is read for
    /// state, not logs.
    pub fn is_log_source(&self, a: &Address) -> bool {
        *a == self.memes || *a == self.gradients || *a == self.nextgen || *a == self.delegation
    }
}
