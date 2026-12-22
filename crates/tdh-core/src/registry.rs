//! Contract table (P26 §2) and parameter registry `tdh-v1.4` (P26 §10).
//!
//! Boost constants are kept in micro-units (`10^-6` of a multiplier), the
//! unit of P26 §8.3.

use crate::bignum::U256;
use crate::json::Value;
use crate::keccak::keccak256;
use crate::types::{parse_word, Address, Collection, DEAD, ZERO};

/// The delegation contract's all-collections address: one of
/// `consolidation_collections` in `tdh-v1.4`, and the vectors' `all`.
pub const ALL_COLLECTIONS: Address = Address([0x88; 20]);

#[derive(Clone, Debug)]
pub struct Registry {
    // §2 contracts.
    pub memes: Address,
    pub gradients: Address,
    pub nextgen: Address,
    /// Source of the §6.1 events.
    pub delegation: Address,
    /// Source of `totalMax` (§5.2); the vectors supply the values.
    pub manifold_lazy_claim: Address,
    /// `consolidation_collections` (§6.1, §10): the collection values a kept
    /// event may name, ascending; The Memes and [`ALL_COLLECTIONS`] in
    /// `tdh-v1.4`.
    pub consolidation_collections: Vec<Address>,
    // §10 parameters, each held at its type in the §10 record, so that no
    // value outside the type can be held, and none is cut to fit.
    /// `sinks` (§3.4): credit-only accounts, ascending; `ZERO` is one.
    pub sinks: Vec<Address>,
    pub nextgen_collection_divisor: u64,
    pub eligibility_min_age_s: u32,
    pub day_s: u32,
    pub firstgm_id: U256,
    pub firstgm_edition_adjustment: i64,
    pub firstgm_burn_tx: [u8; 32],
    pub edition_floor_cap: u64,
    /// A floor applies only while `minted + adj` is below this (§5.2).
    pub edition_floor_threshold: u64,
    pub consolidation_use_case: U256,
    /// A cluster's largest size (§6.3): 4 in `tdh-v1.4` (D136).
    pub consolidation_max_wallets: u32,
    /// Clusters grow past this size only through the gate (§6.3): 3.
    pub consolidation_ungated_max_wallets: u32,
    /// The gate's activation, a block timestamp: 1,792,022,400
    /// (2026-10-15 00:00:00 UTC) in `tdh-v1.4`.
    pub consolidation_gate_activation_s: u64,
    pub season_bonus_u: u32,
    pub last_boosted_season: u32,
    pub genesis_ids: Vec<U256>,
    pub genesis_bonus_u: u32,
    pub nakamoto_ids: Vec<U256>,
    pub nakamoto_bonus_u: u32,
    pub gradient_bonus_u: u32,
    pub gradient_max_count: u32,
    pub season_starts: Vec<U256>,
    /// The Gradient rate minimum in cents (§5.3, §8.1).
    pub gradient_rate_minimum_c: u32,
    /// `ADD`'s first term (micro-units) and ratio (`10^-4`) (§8.3).
    pub additional_set_first_u: u32,
    pub additional_set_ratio_e4: u32,
}

/// Why a vector's `params` could not be applied (P26 §10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ParamError {
    /// A name that is no field of the §10 record, or `params` that is not
    /// an object: an error of the vector.
    Unknown(String),
    /// A value outside its field's §10 type (a `uint32` of `2^32`, a
    /// negative or fractional number, a `uint256` of `2^256`, an address of
    /// another length): no registry, so no hash and no cycle result.
    Malformed(String),
}

fn ids(v: &[u128]) -> Vec<U256> {
    v.iter().map(|&x| U256::from_u128(x)).collect()
}

fn addr(s: &str) -> Address {
    Address::parse(s).expect("registry address")
}

impl Registry {
    /// The registry parameters for TDH. The function keeps its original
    /// name for compatibility. The source of wallet groups sets the version.
    pub fn v1_0() -> Self {
        Registry {
            memes: addr("0x33fd426905f149f8376e227d0c9d3340aad17af1"),
            gradients: addr("0x0c58ef43ff3032005e472cb5709f8908acb00205"),
            nextgen: addr("0x45882f9bc325e14fbb298a1df930c43a874b83ae"),
            delegation: addr("0x2202cb9c00487e7e8ef21e6d8e914b32e709f43d"),
            manifold_lazy_claim: addr("0x26bbea7803dcac346d5f5f135b57cf2c752a02be"),
            consolidation_collections: vec![addr("0x33fd426905f149f8376e227d0c9d3340aad17af1"), ALL_COLLECTIONS],
            sinks: vec![ZERO, DEAD],
            nextgen_collection_divisor: 10_000_000_000,
            eligibility_min_age_s: 86_400,
            day_s: 86_400,
            firstgm_id: U256::from_u128(8),
            firstgm_edition_adjustment: -2_588,
            firstgm_burn_tx: parse_word("0xa6c27335d3c4f87064a938e987e36525885cc3d136ebb726f4c5d374c0d2d854")
                .expect("registry hash"),
            edition_floor_cap: 310,
            edition_floor_threshold: 300,
            consolidation_use_case: U256::from_u128(999),
            consolidation_max_wallets: 4,
            consolidation_ungated_max_wallets: 3,
            consolidation_gate_activation_s: 1_792_022_400,
            season_bonus_u: 50_000,
            last_boosted_season: 20,
            genesis_ids: ids(&[1, 2, 3]),
            genesis_bonus_u: 10_000,
            nakamoto_ids: ids(&[4]),
            nakamoto_bonus_u: 10_000,
            gradient_bonus_u: 20_000,
            gradient_max_count: 5,
            season_starts: ids(&[1, 48, 87, 119, 152, 181, 213, 246, 279, 311, 343, 375, 407, 439, 477, 516, 556]),
            gradient_rate_minimum_c: 100,
            additional_set_first_u: 50_000,
            additional_set_ratio_e4: 6_529,
        }
    }

    /// P26 §10's constraints on a registry: `season_starts` starts at 1 and
    /// strictly increases (§5.4); every list field is strictly ascending;
    /// `sinks` contains `ZERO` (§3.4); `day_s` and the NextGen divisor are
    /// positive; `additional_set_ratio` is below `10^4` (§8.3); and
    /// `consolidation_max_wallets` and `consolidation_ungated_max_wallets`
    /// are at least 2. A cycle under a registry that breaks one has no
    /// result.
    pub fn validate(&self) -> Result<(), String> {
        fn ascending<T: Ord>(v: &[T]) -> bool {
            v.windows(2).all(|w| w[0] < w[1])
        }
        if self.season_starts.first() != Some(&U256::from_u128(1)) || !ascending(&self.season_starts) {
            return Err("invalid registry: season_starts must start at 1 and strictly increase (P26 §5.4)".into());
        }
        if !ascending(&self.sinks)
            || !ascending(&self.consolidation_collections)
            || !ascending(&self.genesis_ids)
            || !ascending(&self.nakamoto_ids)
        {
            return Err("invalid registry: list fields must be strictly ascending (P26 §10)".into());
        }
        if !self.sinks.contains(&ZERO) {
            return Err("invalid registry: sinks must contain ZERO (P26 §3.4)".into());
        }
        if self.day_s == 0 || self.nextgen_collection_divisor == 0 {
            return Err("invalid registry: day_s and nextgen_collection_divisor must be positive".into());
        }
        if self.additional_set_ratio_e4 >= 10_000 {
            return Err("invalid registry: additional_set_ratio must be below 10^4 (P26 §8.3)".into());
        }
        if self.consolidation_max_wallets < 2 {
            return Err("invalid registry: consolidation_max_wallets must be at least 2".into());
        }
        if self.consolidation_ungated_max_wallets < 2 {
            return Err("invalid registry: consolidation_ungated_max_wallets must be at least 2".into());
        }
        Ok(())
    }

    /// Whether `a` is one of the registry's sinks (§3.4).
    pub fn is_sink(&self, a: &Address) -> bool {
        self.sinks.contains(a)
    }

    /// The §10 registry record as `abi.encode` words, in field order:
    /// static fields in place, each `T[]` as an offset to its length and
    /// items. Lists are ascending.
    fn record_abi(&self) -> Vec<u8> {
        enum F {
            W([u8; 32]),
            L(Vec<[u8; 32]>),
        }
        let addr = |a: &Address| {
            let mut w = [0u8; 32];
            w[12..].copy_from_slice(&a.0);
            w
        };
        let uint = |v: u128| U256::from_u128(v).0;
        let int = |v: i64| {
            let mut w = if v < 0 { [0xffu8; 32] } else { [0u8; 32] };
            w[24..].copy_from_slice(&v.to_be_bytes());
            w
        };
        let sorted = |mut v: Vec<U256>| {
            v.sort();
            F::L(v.into_iter().map(|x| x.0).collect())
        };
        let mut collections = self.consolidation_collections.clone();
        collections.sort();
        let fields = vec![
            F::W(addr(&self.memes)),
            F::W(addr(&self.gradients)),
            F::W(addr(&self.nextgen)),
            F::W(uint(self.nextgen_collection_divisor.into())),
            F::L(self.sinks.iter().map(addr).collect()),
            F::W(uint(self.eligibility_min_age_s.into())),
            F::W(uint(self.day_s.into())),
            F::W(self.firstgm_id.0),
            F::W(int(self.firstgm_edition_adjustment)),
            F::W(self.firstgm_burn_tx),
            F::W(uint(self.edition_floor_cap.into())),
            F::W(uint(self.edition_floor_threshold.into())),
            F::W(addr(&self.manifold_lazy_claim)),
            F::W(uint(self.gradient_rate_minimum_c.into())),
            F::W(addr(&self.delegation)),
            F::W(self.consolidation_use_case.0),
            F::L(collections.iter().map(addr).collect()),
            F::W(uint(self.consolidation_max_wallets.into())),
            F::W(uint(self.consolidation_ungated_max_wallets.into())),
            F::W(uint(self.consolidation_gate_activation_s.into())),
            F::W(uint(self.season_bonus_u.into())),
            F::W(uint(self.last_boosted_season.into())),
            F::W(uint(self.additional_set_first_u.into())),
            F::W(uint(self.additional_set_ratio_e4.into())),
            sorted(self.genesis_ids.clone()),
            F::W(uint(self.genesis_bonus_u.into())),
            sorted(self.nakamoto_ids.clone()),
            F::W(uint(self.nakamoto_bonus_u.into())),
            F::W(uint(self.gradient_bonus_u.into())),
            F::W(uint(self.gradient_max_count.into())),
            sorted(self.season_starts.clone()),
        ];
        // The P28 tag word precedes the fields.
        let mut head = vec![keccak256(b"6529.TdhRegistry.v1")];
        let mut tail: Vec<[u8; 32]> = Vec::new();
        let head_words = 1 + fields.len();
        for f in fields {
            match f {
                F::W(w) => head.push(w),
                F::L(items) => {
                    head.push(uint((32 * (head_words + tail.len())) as u128));
                    tail.push(uint(items.len() as u128));
                    tail.extend(items);
                }
            }
        }
        head.extend(tail);
        head.concat()
    }

    /// `registryHash = H("6529.TdhRegistry.v1", record fields)`, where P28's
    /// `H(name, f...) = keccak256(abi.encode(TAG(name), f...))` (P26 §10).
    pub fn registry_hash(&self) -> [u8; 32] {
        keccak256(&self.record_abi())
    }

    /// The registry address of a collection.
    pub fn address_of(&self, c: Collection) -> Address {
        match c {
            Collection::Memes => self.memes,
            Collection::Gradients => self.gradients,
            Collection::NextGen => self.nextgen,
        }
    }

    pub fn collection_at(&self, a: &Address) -> Option<Collection> {
        if *a == self.memes {
            Some(Collection::Memes)
        } else if *a == self.gradients {
            Some(Collection::Gradients)
        } else if *a == self.nextgen {
            Some(Collection::NextGen)
        } else {
            None
        }
    }

    /// Apply a vector's `params` object. Names are the §10 registry names,
    /// and every field of the §10 record can be given (P26 §10: the code
    /// hard-codes none of them). An unknown name is an error of the vector,
    /// so no override is silently ignored. Each value is read at its field's
    /// type in the §10 record: `uint32`, `uint64` and `uint256` as
    /// non-negative integer literals that fit, `int64` as an integer literal
    /// that fits, addresses as 20 bytes and `bytes32` as 32, lists as JSON
    /// arrays of their element type. Anything else is malformed: it is no
    /// registry value, and nothing is cut to fit (P26 §10, vectors 68 and
    /// 70). List fields are taken in the order given; an unordered list is
    /// refused later, by [`Registry::validate`].
    pub fn apply_params(&mut self, params: &Value) -> Result<(), ParamError> {
        let members = params.as_object().ok_or_else(|| ParamError::Unknown("params is not an object".into()))?;
        for (name, v) in members {
            let bad = |what: &str| ParamError::Malformed(format!("registry {} is not {}", name, what));
            let u32_ = || v.as_u32().ok_or_else(|| bad("a uint32"));
            let u64_ = || v.as_u64().ok_or_else(|| bad("a uint64"));
            let i64_ = || v.as_i64().ok_or_else(|| bad("an int64"));
            let u256 = || v.as_u256().ok_or_else(|| bad("a uint256"));
            let address = || {
                v.as_str().and_then(|s| Address::parse(s).ok()).ok_or_else(|| bad("an address (20 bytes)"))
            };
            let addresses = || -> Result<Vec<Address>, ParamError> {
                v.as_array()
                    .ok_or_else(|| bad("a list of addresses"))?
                    .iter()
                    .map(|x| x.as_str().and_then(|s| Address::parse(s).ok()).ok_or_else(|| bad("a list of addresses")))
                    .collect()
            };
            let ids = || -> Result<Vec<U256>, ParamError> {
                v.as_array()
                    .ok_or_else(|| bad("a list of uint256"))?
                    .iter()
                    .map(|x| x.as_u256().ok_or_else(|| bad("a list of uint256")))
                    .collect()
            };
            match name.as_str() {
                "memes" => self.memes = address()?,
                "gradients" => self.gradients = address()?,
                "nextgen" => self.nextgen = address()?,
                "delegation" => self.delegation = address()?,
                "manifold_lazy_claim" => self.manifold_lazy_claim = address()?,
                "consolidation_collections" => self.consolidation_collections = addresses()?,
                "sinks" => self.sinks = addresses()?,
                "genesis_ids" => self.genesis_ids = ids()?,
                "nakamoto_ids" => self.nakamoto_ids = ids()?,
                "season_starts" => self.season_starts = ids()?,
                "firstgm_id" => self.firstgm_id = u256()?,
                "consolidation_use_case" => self.consolidation_use_case = u256()?,
                "firstgm_edition_adjustment" => self.firstgm_edition_adjustment = i64_()?,
                "firstgm_burn_tx" => {
                    self.firstgm_burn_tx =
                        v.as_str().and_then(|s| parse_word(s).ok()).ok_or_else(|| bad("a bytes32"))?
                }
                "nextgen_collection_divisor" => self.nextgen_collection_divisor = u64_()?,
                "edition_floor_cap" => self.edition_floor_cap = u64_()?,
                "edition_floor_threshold" => self.edition_floor_threshold = u64_()?,
                "eligibility_min_age_s" => self.eligibility_min_age_s = u32_()?,
                "day_s" => self.day_s = u32_()?,
                "gradient_rate_minimum" => self.gradient_rate_minimum_c = u32_()?,
                "consolidation_max_wallets" => self.consolidation_max_wallets = u32_()?,
                "consolidation_ungated_max_wallets" => self.consolidation_ungated_max_wallets = u32_()?,
                "consolidation_gate_activation_s" => self.consolidation_gate_activation_s = u64_()?,
                "season_bonus" => self.season_bonus_u = u32_()?,
                "last_boosted_season" => self.last_boosted_season = u32_()?,
                "additional_set_first" => self.additional_set_first_u = u32_()?,
                "additional_set_ratio" => self.additional_set_ratio_e4 = u32_()?,
                "genesis_bonus" => self.genesis_bonus_u = u32_()?,
                "nakamoto_bonus" => self.nakamoto_bonus_u = u32_()?,
                "gradient_bonus" => self.gradient_bonus_u = u32_()?,
                "gradient_max_count" => self.gradient_max_count = u32_()?,
                other => return Err(ParamError::Unknown(format!("unknown registry parameter {:?}", other))),
            }
        }
        Ok(())
    }
}
