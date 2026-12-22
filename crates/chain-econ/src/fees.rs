//! Fees by resource: P61 section 6 (CHAIN-SPEC 6.1-6.5), with the rule
//! schedule's `FeeResource` (3.2, hook 14) and header field 13 (2.2).
//!
//! **6.1 Resources.** A rule set prices each fee resource `id` under key
//! `0x0710 + id` as a `FeeResource`: what it meters (1 stored bytes, 2
//! RU), in which body section, its per-slot target, its block maximum, its
//! floor and its change denominator. A block's use of a bytes resource is
//! its section's item lengths, of an RU resource its section's
//! transactions' `ruUsed` (`FeeRules::block_use`). Header field 13 carries
//! one `ResourceUse` per resource: the block's use and its base fee
//! (`FeeRules::resource_uses`, `encode_resource_uses`).
//!
//! **6.2 The base fee.** FeeMarket (4.3, 0x0A05) holds each resource's base
//! fee for the next block; the anchor writes each floor
//! (`FeeRules::first_base_fees`). A block pays `FeeMarket[r]` raised to
//! r's floor, or the floor for a resource with no record
//! (`FeeRules::base_fees`). At its end, under its own rule set and with
//! its own gap since its parent, it writes the next
//! (`FeeRules::fee_market_after`), and the records of resources its rule
//! set lacks go:
//!
//! ```text
//! T = min(targetPerSlot x gap, maxPerBlock)
//! U > T:  b' = min(b + max(1, floor(b (U - T) / (T den))), 21e27)
//! else:   b' = max(minBaseFee, b - floor(b (T - U) / (T den)))
//! ```
//!
//! An empty slot makes no block and changes no record; the next block's
//! gap covers it, so empty slots don't cut the sustained rate.
//!
//! **6.3 What a transaction pays** (`Fee`, `Charge`):
//!
//! ```text
//! worst   = len x b1 + maxWork x b2
//! reserve = min(maxFee, worst + maxWork x tipPerRU)
//! base    = len x b1 + ruUsed x b2
//! tipRoom = floor((maxFee - base) / ruUsed)
//! tip     = ruUsed x min(tipPerRU, tipRoom)
//! charge  = base + tip,  refund = reserve - charge
//! ```
//!
//! **6.4 Where fees go.** A charge's `base` joins FEE_POOL and
//! `FeeShares.unassigned`, its `tip` the FEE_ACCRUAL bucket of the
//! proposer's key, and the refund the holder 6.3's table names
//! (`Payer::refund_to`). At the end of the block the unassigned part opens
//! the block's FeeShare (`awards::block_end`). Nothing is burned.
//!
//! **What chain-exec calls,** all pure:
//! - step 9, part 6: `FeeRules::fee` for the terms (`worst`, `reserve`,
//!   whether a fee is due), then `Fee::cover` (0x0305 and its detail);
//!   part 7: `FeeRules::check_block_budget` (0x030B, after the work bound);
//! - before the handler: `Fee::reserve` leaves the payer (`Fee::payer`);
//! - after it: `Fee::charge(ruUsed, code)`, the charge's parts and the
//!   refund, and `Payer::refund_to` for where the refund goes;
//! - at the block's end: `awards::block_end` for the FeeShares, and
//!   `FeeRules::block_use`, `resource_uses` and `fee_market_after` for
//!   field 13 and FeeMarket.

use crate::arith::mul_div;
use crate::{Error, SUPPLY_CAP};

/// What a resource meters (FeeResource's `kind`).
pub const KIND_BYTES: u8 = 1;
pub const KIND_RU: u8 = 2;

/// Body section 6, TXS: the user transactions.
pub const SECTION_TXS: u16 = 6;

/// Rule version 1's resource ids.
pub const RESOURCE_BYTES: u8 = 1;
pub const RESOURCE_RU: u8 = 2;

/// Header field 13 holds at most 8 entries, so a rule set has at most 8
/// fee resources (CHAIN-SPEC 3.2).
pub const MAX_RESOURCES: usize = 8;

/// The largest fee resource id: ids run from 1 to 239, keys 0x0711 to
/// 0x07FF; section 9 never assigns 240 to 255 (CHAIN-SPEC 3.2).
pub const MAX_RESOURCE_ID: u8 = 239;

/// The rule-schedule key of resource `id` (hook 14).
pub fn param_key(id: u8) -> u16 {
    0x0710 + u16::from(id)
}

/// A fee resource, as the rule schedule holds it (P61 §3.2): `FeeResource(
/// uint8 kind, uint16 sectionId, uint64 targetPerSlot, uint64 maxPerBlock,
/// uint128 minBaseFee, uint16 changeDenominator)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FeeResource {
    pub kind: u8,
    pub section_id: u16,
    pub target_per_slot: u64,
    pub max_per_block: u64,
    /// The floor, in base units per unit of the resource.
    pub min_base_fee: u128,
    /// The base fee moves by at most `1 / changeDenominator` a block.
    pub change_denominator: u16,
}

impl FeeResource {
    /// The CE length: 1 + 2 + 8 + 8 + 16 + 2 bytes.
    pub const ENCODED_LEN: usize = 37;

    /// The CE bytes, the rule parameter's value.
    pub fn encode(&self) -> [u8; Self::ENCODED_LEN] {
        let mut out = [0u8; Self::ENCODED_LEN];
        out[0] = self.kind;
        out[1..3].copy_from_slice(&self.section_id.to_be_bytes());
        out[3..11].copy_from_slice(&self.target_per_slot.to_be_bytes());
        out[11..19].copy_from_slice(&self.max_per_block.to_be_bytes());
        out[19..35].copy_from_slice(&self.min_base_fee.to_be_bytes());
        out[35..37].copy_from_slice(&self.change_denominator.to_be_bytes());
        out
    }

    /// Decodes exactly `ENCODED_LEN` bytes. Values are checked by `check`,
    /// as P61 §3.2 checks a rule set after its values decode.
    pub fn decode(bytes: &[u8]) -> Result<FeeResource, Error> {
        let b: &[u8; Self::ENCODED_LEN] = bytes.try_into().map_err(|_| Error::BadEncoding)?;
        let be8 = |r: core::ops::Range<usize>| u64::from_be_bytes(b[r].try_into().expect("8 bytes"));
        Ok(FeeResource {
            kind: b[0],
            section_id: u16::from_be_bytes([b[1], b[2]]),
            target_per_slot: be8(3..11),
            max_per_block: be8(11..19),
            min_base_fee: u128::from_be_bytes(b[19..35].try_into().expect("16 bytes")),
            change_denominator: u16::from_be_bytes([b[35], b[36]]),
        })
    }

    /// P61 §3.2's rules for one resource: a kind rule version 1 defines,
    /// `0 < targetPerSlot <= maxPerBlock <= 2 * targetPerSlot`, a positive
    /// floor and a positive denominator. The bound of twice the target
    /// keeps a block's use at most twice its target, so one step is at most
    /// `max(1, b / den)`. The floor is at most the supply cap, where the
    /// base fee stops (the spec lane's answer for P61 §3.2 and section 6).
    pub fn check(&self) -> Result<(), Error> {
        if !matches!(self.kind, KIND_BYTES | KIND_RU) {
            return Err(Error::InvalidRules("a kind rule version 1 does not define"));
        }
        if self.target_per_slot == 0 || self.target_per_slot > self.max_per_block {
            return Err(Error::InvalidRules("targetPerSlot not in 1..=maxPerBlock"));
        }
        if u128::from(self.max_per_block) > 2 * u128::from(self.target_per_slot) {
            return Err(Error::InvalidRules("maxPerBlock above twice targetPerSlot"));
        }
        if self.min_base_fee == 0 || self.min_base_fee > SUPPLY_CAP {
            return Err(Error::InvalidRules("minBaseFee not in 1..=the supply cap"));
        }
        if self.change_denominator == 0 {
            return Err(Error::InvalidRules("changeDenominator zero"));
        }
        Ok(())
    }

    /// The target of a block `slots` after its parent, `min(targetPerSlot
    /// x slots, maxPerBlock)`. The cap is intended: the spec lane's ruling
    /// for P61 section 6.
    pub fn target(&self, slots: u64) -> Result<u64, Error> {
        if slots == 0 {
            return Err(Error::ZeroSlots);
        }
        Ok(self.target_per_slot.saturating_mul(slots).min(self.max_per_block))
    }

    /// 6.2's update for one resource: the FeeMarket value after a block
    /// that paid `base_fee`, used `used`, and came `slots` after its own
    /// parent. It moves by at most `b / den`, or by 1. Exact integers;
    /// the products need up to 192 bits (`mul_div`). Refused for a
    /// resource that fails `check`, a use above `maxPerBlock`, and a base
    /// fee above the supply cap, at which every base fee stops (6.2), so
    /// none can be above it.
    pub fn next_base_fee(&self, id: u8, base_fee: u128, used: u64, slots: u64) -> Result<u128, Error> {
        self.check()?;
        if used > self.max_per_block {
            return Err(Error::OverMaximum(id));
        }
        if base_fee > SUPPLY_CAP {
            return Err(Error::BaseFeeAboveCap(id));
        }
        let t = u128::from(self.target(slots)?);
        let u = u128::from(used);
        let den = u128::from(self.change_denominator);
        Ok(if u > t {
            let d = mul_div(base_fee, u - t, t * den).ok_or(Error::Overflow)?.max(1);
            (base_fee + d).min(SUPPLY_CAP)
        } else {
            (base_fee - mul_div(base_fee, t - u, t * den).ok_or(Error::Overflow)?).max(self.min_base_fee)
        })
    }
}

/// One entry of header field 13: `(uint8 resource, uint64 used, uint128
/// baseFee)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResourceUse {
    pub resource: u8,
    pub used: u64,
    pub base_fee: u128,
}

impl ResourceUse {
    pub const ENCODED_LEN: usize = 25;
}

/// Header field 13's CE bytes: `uint32 count` then the entries.
pub fn encode_resource_uses(uses: &[ResourceUse]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + ResourceUse::ENCODED_LEN * uses.len());
    out.extend_from_slice(&(uses.len() as u32).to_be_bytes());
    for u in uses {
        out.push(u.resource);
        out.extend_from_slice(&u.used.to_be_bytes());
        out.extend_from_slice(&u.base_fee.to_be_bytes());
    }
    out
}

/// Decodes header field 13 exactly: at most 8 entries, strictly ascending
/// by resource, no bytes left over.
pub fn decode_resource_uses(bytes: &[u8]) -> Result<Vec<ResourceUse>, Error> {
    let n = u32::from_be_bytes(bytes.get(..4).ok_or(Error::BadEncoding)?.try_into().expect("4 bytes")) as usize;
    if n > MAX_RESOURCES || bytes.len() != 4 + ResourceUse::ENCODED_LEN * n {
        return Err(Error::BadEncoding);
    }
    let uses: Vec<ResourceUse> = bytes[4..]
        .chunks_exact(ResourceUse::ENCODED_LEN)
        .map(|e| ResourceUse {
            resource: e[0],
            used: u64::from_be_bytes(e[1..9].try_into().expect("8 bytes")),
            base_fee: u128::from_be_bytes(e[9..25].try_into().expect("16 bytes")),
        })
        .collect();
    if !ascending(&uses, |u| u.resource) {
        return Err(Error::BadEncoding);
    }
    Ok(uses)
}

fn ascending<T>(items: &[T], id: impl Fn(&T) -> u8) -> bool {
    items.windows(2).all(|w| id(&w[0]) < id(&w[1]))
}

/// A rule set's fee resources, `(id, resource)` strictly ascending by id;
/// only `new` makes one, after `check`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FeeRules {
    resources: Vec<(u8, FeeResource)>,
}

impl FeeRules {
    /// The resources, if they pass `check`.
    pub fn new(resources: Vec<(u8, FeeResource)>) -> Result<FeeRules, Error> {
        let rules = FeeRules { resources };
        rules.check()?;
        Ok(rules)
    }

    pub fn resources(&self) -> &[(u8, FeeResource)] {
        &self.resources
    }

    /// Rule version 1 (P61 §3.2's table): stored bytes and RU, both in
    /// section 6.
    pub fn v1() -> FeeRules {
        FeeRules::new(vec![
            (
                RESOURCE_BYTES,
                FeeResource {
                    kind: KIND_BYTES,
                    section_id: SECTION_TXS,
                    target_per_slot: 8_192,
                    max_per_block: 15_760,
                    min_base_fee: 160_000_000_000_000,
                    change_denominator: 8,
                },
            ),
            (
                RESOURCE_RU,
                FeeResource {
                    kind: KIND_RU,
                    section_id: SECTION_TXS,
                    target_per_slot: 10_000_000,
                    max_per_block: 20_000_000,
                    min_base_fee: 1_600_000_000_000,
                    change_denominator: 8,
                },
            ),
        ])
        .expect("rule version 1's fee resources are valid")
    }

    /// The rules P61 §3.2 states for the fee resources together, and each
    /// resource's own (`FeeResource::check`): ids strictly ascending, at
    /// most one resource of a kind for a section, and a bytes and an RU
    /// resource for section 6; ids 1 to 239 and at most 8 resources, the
    /// most header field 13 lists. The rules that tie a resource to its
    /// section, one the rule version defines and whose caps its
    /// `maxPerBlock` equals, belong to the rule-set check that holds the
    /// section caps.
    fn check(&self) -> Result<(), Error> {
        if self.resources.len() > MAX_RESOURCES {
            return Err(Error::InvalidRules("more than 8 resources"));
        }
        if !ascending(&self.resources, |r| r.0) {
            return Err(Error::NotAscending);
        }
        for (i, (id, r)) in self.resources.iter().enumerate() {
            if !(1..=MAX_RESOURCE_ID).contains(id) {
                return Err(Error::InvalidRules("an id outside 1..=239"));
            }
            r.check()?;
            if self.resources[..i].iter().any(|(_, p)| (p.kind, p.section_id) == (r.kind, r.section_id)) {
                return Err(Error::InvalidRules("two resources of one kind for one section"));
            }
        }
        for kind in [KIND_BYTES, KIND_RU] {
            if !self.resources.iter().any(|(_, r)| (r.kind, r.section_id) == (kind, SECTION_TXS)) {
                return Err(Error::InvalidRules("section 6 needs a bytes and an RU resource"));
            }
        }
        Ok(())
    }

    fn get(&self, id: u8) -> Result<&FeeResource, Error> {
        self.resources.iter().find(|r| r.0 == id).map(|r| &r.1).ok_or(Error::UnknownResource(id))
    }

    /// The FeeMarket record the anchor writes (P61 4.3), and so the first
    /// block's base fees: each resource's floor.
    pub fn first_base_fees(&self) -> Vec<(u8, u128)> {
        self.resources.iter().map(|(id, r)| (*id, r.min_base_fee)).collect()
    }

    /// The fee market's end-of-block step (P61 section 6): the FeeMarket
    /// record block B writes, `(resource, baseFee)` ascending, under the
    /// rule set B ran under (`self`). `block` is B's header field 13, one
    /// entry per resource of that rule set, ascending: its use `U_B` and
    /// the base fee `b_B` it paid. `slots` is B's own gap since its parent.
    /// For each resource, `FeeMarket[r] = update(b_B, U_B, T_B)`
    /// (`FeeResource::next_base_fee`).
    pub fn fee_market_after(&self, block: &[ResourceUse], slots: u64) -> Result<Vec<(u8, u128)>, Error> {
        if !ascending(block, |u| u.resource) {
            return Err(Error::NotAscending);
        }
        if slots == 0 {
            return Err(Error::ZeroSlots);
        }
        for u in block {
            self.get(u.resource)?;
        }
        self.resources
            .iter()
            .map(|(id, r)| {
                let u = block.iter().find(|u| u.resource == *id).ok_or(Error::MissingResource(*id))?;
                Ok((*id, r.next_base_fee(*id, u.base_fee, u.used, slots)?))
            })
            .collect()
    }

    /// The base fees of a block under its rule set (`self`), from the
    /// FeeMarket record its parent wrote (`(resource, baseFee)` ascending).
    /// Its header field 13 must carry them. A rule change between the two
    /// blocks, as the spec lane ruled for P61 section 6: a resource the
    /// record lacks starts at its floor, a record for a resource no longer
    /// priced goes, and a raised floor applies at once.
    pub fn base_fees(&self, fee_market: &[(u8, u128)]) -> Result<Vec<(u8, u128)>, Error> {
        if !ascending(fee_market, |f| f.0) {
            return Err(Error::NotAscending);
        }
        Ok(self
            .resources
            .iter()
            .map(|(id, r)| {
                let fee = fee_market.iter().find(|f| f.0 == *id).map_or(r.min_base_fee, |f| f.1.max(r.min_base_fee));
                (*id, fee)
            })
            .collect())
    }

    /// Header field 13 for a block that paid `base_fees` and used `used`
    /// (`(resource, amount)` ascending; a resource not listed used none):
    /// one entry per resource, each within its maximum. A usage of a
    /// resource the rule set doesn't price is `UnknownResource`; a resource
    /// of the rule set with no base fee in `base_fees`, `MissingResource`.
    pub fn resource_uses(&self, base_fees: &[(u8, u128)], used: &[(u8, u64)]) -> Result<Vec<ResourceUse>, Error> {
        if !ascending(used, |u| u.0) || !ascending(base_fees, |b| b.0) {
            return Err(Error::NotAscending);
        }
        for (id, _) in used {
            self.get(*id)?;
        }
        self.resources
            .iter()
            .map(|(id, r)| {
                let base_fee = base_fees.iter().find(|b| b.0 == *id).ok_or(Error::MissingResource(*id))?.1;
                let amount = used.iter().find(|u| u.0 == *id).map_or(0, |u| u.1);
                if amount > r.max_per_block {
                    return Err(Error::OverMaximum(*id));
                }
                Ok(ResourceUse { resource: *id, used: amount, base_fee })
            })
            .collect()
    }

    /// 6.1: a block's use of each fee resource of this rule set,
    /// ascending by id. `section_bytes` gives each body section's item
    /// lengths summed, length prefixes not counted, `(sectionId, bytes)`;
    /// a section not listed carries nothing. `txs_ru` is the sum of the
    /// `ruUsed` of TXS's transactions, failed ones and those that pay no
    /// fee included. A bytes resource uses its section's bytes; an RU
    /// resource uses `txs_ru` if its section is TXS, the only one that
    /// carries user transactions in rule version 1, and 0 otherwise.
    pub fn block_use(&self, section_bytes: &[(u16, u64)], txs_ru: u64) -> Vec<(u8, u64)> {
        self.resources
            .iter()
            .map(|(id, r)| {
                let used = match r.kind {
                    KIND_BYTES => section_bytes.iter().filter(|s| s.0 == r.section_id).map(|s| s.1).sum(),
                    _ if r.section_id == SECTION_TXS => txs_ru,
                    _ => 0,
                };
                (*id, used)
            })
            .collect()
    }

    /// `(b1, b2)`: the base fees of TXS's bytes and RU resources, which
    /// 3.2 gives every rule set one each of (1 and 2 in rule version 1),
    /// from a block's base fees; `MissingResource` when either has none.
    pub fn txs_base_fees(&self, base_fees: &[(u8, u128)]) -> Result<(u128, u128), Error> {
        let fee_of = |kind: u8| -> Result<u128, Error> {
            let (id, _) = self
                .resources
                .iter()
                .find(|(_, r)| (r.kind, r.section_id) == (kind, SECTION_TXS))
                .ok_or(Error::InvalidRules("section 6 needs a bytes and an RU resource"))?;
            Ok(base_fees.iter().find(|b| b.0 == *id).ok_or(Error::MissingResource(*id))?.1)
        };
        Ok((fee_of(KIND_BYTES)?, fee_of(KIND_RU)?))
    }

    /// 6.3's terms for one transaction at its place in a block whose base
    /// fees are `base_fees`: `worst`, `reserve`, and whether a fee is due.
    /// `payer` is who pays (6.3's table) and `payer_balance` what it holds
    /// there now: the balance (an address's own for `AddressAccount`), a
    /// PENDING_CLAIM's claimed total, or an AWARD_CLAIM's claimed amount.
    ///
    /// `keep_or_leave_bound` is `Some(bound)` for an IDENTITY_KEEP or
    /// IDENTITY_LEAVE, `bound` step 9's work bound for it (5.4: its
    /// admission opWork, `sigWork` and the worst state admission counts,
    /// chain-exec's `tx::admission_bound`). Its fee is due only when the
    /// payer holds `dueAt = len x b1 + bound x b2`; otherwise nothing is
    /// reserved and its charge is 0 (6.3, 5.7). The bound, unlike
    /// `maxWork`, is not the sender's to raise, so a payer who can pay
    /// cannot make one free.
    ///
    /// `worst` needs up to 159 bits with `maxWork` a uint64 and `worst +
    /// maxWork x tipPerRU` up to 193 (6.3): past u128 no `maxFee` covers
    /// `worst` (`cover`'s check 2), and `reserve` is then `maxFee`.
    pub fn fee(
        &self,
        base_fees: &[(u8, u128)],
        terms: TxTerms,
        payer: Payer,
        payer_balance: u128,
        keep_or_leave_bound: Option<u64>,
    ) -> Result<Fee, Error> {
        let (b1, b2) = self.txs_base_fees(base_fees)?;
        let sum = |work: u64| {
            u128::from(terms.len)
                .checked_mul(b1)
                .zip(u128::from(work).checked_mul(b2))
                .and_then(|(x, y)| x.checked_add(y))
        };
        let exact = sum(terms.max_work);
        let worst = exact.unwrap_or(u128::MAX);
        // A dueAt past u128 is past any balance.
        let due_at = keep_or_leave_bound.map(|bound| sum(bound).unwrap_or(u128::MAX));
        let due = match keep_or_leave_bound {
            None => true,
            Some(bound) => sum(bound).is_some_and(|at| payer_balance >= at),
        };
        let most =
            exact.and_then(|w| u128::from(terms.max_work).checked_mul(terms.tip_per_ru).and_then(|t| t.checked_add(w)));
        let reserve = if due { most.map_or(terms.max_fee, |m| m.min(terms.max_fee)) } else { 0 };
        Ok(Fee { terms, b1, b2, worst, worst_past_u128: exact.is_none(), due_at, reserve, due, payer, payer_balance })
    }

    /// Step 9's block budget, after the work bound (6.3): the `ruUsed` of
    /// the block's transactions before this one, `ru_so_far`, plus this
    /// one's `maxWork` is at most TXS's RU `maxPerBlock`, else 0x030B
    /// BLOCK_WORK_FULL naming header field 14, `maxWork`. A block's bytes
    /// are bounded by a container rule, not here.
    pub fn check_block_budget(&self, ru_so_far: u64, max_work: u64) -> Result<(), Refusal> {
        let cap = self
            .resources
            .iter()
            .find(|(_, r)| (r.kind, r.section_id) == (KIND_RU, SECTION_TXS))
            .map_or(0, |(_, r)| r.max_per_block);
        if u128::from(ru_so_far) + u128::from(max_work) > u128::from(cap) {
            return Err(Refusal { code: BLOCK_WORK_FULL, detail: header_field(14) });
        }
        Ok(())
    }
}

// ------------------------------------------------- 6.3 what a tx pays

/// 0x0305 FEE_UNCOVERED, 0x030B BLOCK_WORK_FULL (P61 section 9) and
/// 0x1009 WORK_EXHAUSTED (5.4), as plain numbers: this crate has no
/// dependencies, and chain-tx names them.
pub const FEE_UNCOVERED: u16 = 0x0305;
pub const BLOCK_WORK_FULL: u16 = 0x030B;
pub const WORK_EXHAUSTED: u16 = 0x1009;

/// P40 §2.6's detail naming header field `n`: field `0x100 + n`.
pub const fn header_field(n: u32) -> u32 {
    (0x100 + n) << 16
}

/// A step-9 refusal of section 6, its code and P40 §2.6 detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub code: u16,
    pub detail: u32,
}

/// What 6.3 reads of a transaction: `len`, the length of its TXS item
/// (its SignedTx bytes), and its header's `maxWork`, `maxFee` and
/// `tipPerRU`. Its fields are read through getters, so a `Fee` made from
/// it keeps the terms it was priced on:
///
/// ```compile_fail,E0451
/// let t = chain_econ::fees::TxTerms { len: 1, max_work: 1, max_fee: 1, tip_per_ru: 0 };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TxTerms {
    len: u64,
    max_work: u64,
    max_fee: u128,
    tip_per_ru: u128,
}

impl TxTerms {
    pub const fn new(len: u64, max_work: u64, max_fee: u128, tip_per_ru: u128) -> TxTerms {
        TxTerms { len, max_work, max_fee, tip_per_ru }
    }

    /// `len`, the length of its TXS item (the vectors' `txBytes`).
    pub const fn tx_bytes(&self) -> u64 {
        self.len
    }

    pub const fn max_work(&self) -> u64 {
        self.max_work
    }

    pub const fn max_fee(&self) -> u128 {
        self.max_fee
    }

    pub const fn tip_per_ru(&self) -> u128 {
        self.tip_per_ru
    }
}

/// Who pays a transaction's fee (6.3's table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payer {
    /// PENDING_CLAIM: the claimed total, the held balances of its items.
    /// Its handler takes the reservation from it (1.10).
    ClaimedTotal,
    /// IDENTITY_CREATE at principal zero: the signing wallet's
    /// `Balance[ADDRESS a]`.
    Address,
    /// AWARD_DELIVERY_SET at principal zero: the signing wallet's
    /// `Balance[ADDRESS a]`, the address account's own (1.13). Also rule
    /// version 1's BALANCE_TRANSFER at principal zero, chain-exec's payer
    /// for it: the refund goes back to that balance, whatever the outcome.
    AddressAccount,
    /// AWARD_CLAIM: the claimed amount, from the account's claimable, never
    /// the holder's balance (1.13). `reserve` leaves the claimable before
    /// the handler.
    ClaimedAmount,
    /// Any other transaction of principal p: `Balance[PRINCIPAL p]`.
    Principal,
}

/// Where a transaction's refund goes (6.3's table).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefundTo {
    /// A claim's: the address's holder, its principal if bound, else
    /// `Balance[ADDRESS a]`. For an unbound address the claim's handler
    /// has assigned its ADDRESS number, even with nothing left to credit,
    /// so the refund assigns none (1.10).
    ClaimHolder,
    /// IDENTITY_CREATE's when the handler succeeds: the new principal.
    NewPrincipal,
    /// IDENTITY_CREATE's when the handler fails, and AWARD_DELIVERY_SET's
    /// at principal zero: the signing wallet's address. A refund to an
    /// address assigns no ADDRESS number: the address has one already, from
    /// the credit that funded it (1.6, 6.3).
    Address,
    /// AWARD_CLAIM's: back to the account's claimable, so a claim moves no
    /// money past its route (1.13).
    Claimable,
    /// Any other: the principal p.
    Principal,
}

impl Payer {
    /// Where the refund goes, the handler having succeeded or failed.
    pub fn refund_to(self, handler_ok: bool) -> RefundTo {
        match self {
            Payer::ClaimedTotal => RefundTo::ClaimHolder,
            Payer::Address if handler_ok => RefundTo::NewPrincipal,
            Payer::Address | Payer::AddressAccount => RefundTo::Address,
            Payer::ClaimedAmount => RefundTo::Claimable,
            Payer::Principal => RefundTo::Principal,
        }
    }
}

/// One transaction's fee terms at its place in a block (6.3); only
/// `FeeRules::fee` makes one, and its fields are read through getters, so
/// `cover` and `charge` see what `fee` computed:
///
/// ```compile_fail,E0616
/// fn free(f: &mut chain_econ::fees::Fee) {
///     f.reserve = 0;
/// }
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fee {
    terms: TxTerms,
    b1: u128,
    b2: u128,
    worst: u128,
    worst_past_u128: bool,
    due_at: Option<u128>,
    reserve: u128,
    due: bool,
    payer: Payer,
    payer_balance: u128,
}

impl Fee {
    /// The transaction's terms.
    pub const fn terms(&self) -> TxTerms {
        self.terms
    }

    /// The block's base fee for TXS's bytes.
    pub const fn b1(&self) -> u128 {
        self.b1
    }

    /// The block's base fee for TXS's RU.
    pub const fn b2(&self) -> u128 {
        self.b2
    }

    /// The most its base fees can come to: `maxFee` must cover it.
    /// `u128::MAX` when the exact value needs more bits.
    pub const fn worst(&self) -> u128 {
        self.worst
    }

    /// A KEEP or LEAVE's `dueAt`, `len x b1 + bound x b2`: its fee is due
    /// only when the payer holds this much. `None` for any other
    /// transaction.
    pub const fn due_at(&self) -> Option<u128> {
        self.due_at
    }

    /// What leaves the payer before the handler, the most it can be
    /// charged, tip included; 0 when no fee is due. With no tip it is
    /// `worst`.
    pub const fn reserve(&self) -> u128 {
        self.reserve
    }

    /// False only for a KEEP or LEAVE whose payer holds less than
    /// `due_at`.
    pub const fn due(&self) -> bool {
        self.due
    }

    /// Who pays (6.3's table).
    pub const fn payer(&self) -> Payer {
        self.payer
    }

    /// What the payer held when the fee was priced: the balance, a
    /// PENDING_CLAIM's claimed total, or an AWARD_CLAIM's claimed amount.
    pub const fn payer_balance(&self) -> u128 {
        self.payer_balance
    }

    /// Step 9's fee coverage, 5.7's part 6 before the daily allowance, in
    /// 6.3's order:
    /// 1. a KEEP or LEAVE due no fee skips the rest;
    /// 2. `maxFee >= worst`, else 0x0305 naming header field 13, `maxFee`;
    /// 3. the payer holds at least `reserve`, else 0x0305 with detail 0;
    /// 4. for a session key's transaction (keyType 2, or keyType 1 with an
    ///    `authRef`), `fee_budget_left`, its grant's FEE budget `limit -
    ///    spent`, is at least `reserve`, else 0x0305 naming header field 5,
    ///    the `authRef`. A grant with no FEE budget has none left. `None`
    ///    for a wallet's transaction.
    pub fn cover(&self, fee_budget_left: Option<u128>) -> Result<(), Refusal> {
        match self.coverage_faults(fee_budget_left).first() {
            Some(&(_, r)) => Err(r),
            None => Ok(()),
        }
    }

    /// Each of `cover`'s checks 2 to 4 that fails when run on its own, as
    /// `(check, refusal)` in order (vector `coverageOrder`); `cover`
    /// returns the first. None for a KEEP or LEAVE due no fee.
    pub fn coverage_faults(&self, fee_budget_left: Option<u128>) -> Vec<(u8, Refusal)> {
        let mut out = Vec::new();
        if !self.due {
            return out;
        }
        if self.worst_past_u128 || self.terms.max_fee < self.worst {
            out.push((2, Refusal { code: FEE_UNCOVERED, detail: header_field(13) }));
        }
        if self.payer_balance < self.reserve {
            out.push((3, Refusal { code: FEE_UNCOVERED, detail: 0 }));
        }
        if fee_budget_left.is_some_and(|left| left < self.reserve) {
            out.push((4, Refusal { code: FEE_UNCOVERED, detail: header_field(5) }));
        }
        out
    }

    /// The charge after the handler, whether it succeeded or failed (6.3,
    /// 5.1 step 4), from its outcome: `ru_used`, the work 5.4 metered, at
    /// least 1 and at most `maxWork`, and the handler's `code`. After
    /// 0x1009 the work is `maxWork` whatever `ru_used` says (5.4). Nothing
    /// is charged when no fee is due. The charge never passes `reserve`,
    /// so `refund` is what is left of it.
    pub fn charge(&self, ru_used: u64, code: u16) -> Result<Charge, Error> {
        let ru_used = if code == WORK_EXHAUSTED { self.terms.max_work } else { ru_used };
        if ru_used == 0 || ru_used > self.terms.max_work {
            return Err(Error::RuUsed);
        }
        if !self.due {
            return Ok(Charge { ru_used, base: 0, tip_room: 0, tip: 0, charge: 0, refund: 0 });
        }
        let ru = u128::from(ru_used);
        let base = u128::from(self.terms.len)
            .checked_mul(self.b1)
            .zip(ru.checked_mul(self.b2))
            .and_then(|(x, y)| x.checked_add(y))
            .ok_or(Error::Overflow)?;
        let tip_room = (self.terms.max_fee.checked_sub(base).ok_or(Error::OverMaxFee)?) / ru;
        let tip = ru * self.terms.tip_per_ru.min(tip_room);
        let charge = base + tip;
        let refund = self.reserve.checked_sub(charge).ok_or(Error::OverMaxFee)?;
        Ok(Charge { ru_used, base, tip_room, tip, charge, refund })
    }
}

/// A transaction's charge (6.3) and where its parts go (6.4).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Charge {
    /// The work charged: the metered `ruUsed`, `maxWork` after 0x1009.
    /// The result's `ruUsed`.
    pub ru_used: u64,
    /// `len x b1 + ruUsed x b2`: to FEE_POOL and `FeeShares.unassigned`.
    pub base: u128,
    pub tip_room: u128,
    /// To the FEE_ACCRUAL bucket of the proposer's key.
    pub tip: u128,
    /// `base + tip`, the result's `feePaid`.
    pub charge: u128,
    /// `reserve - charge`, to the holder `Payer::refund_to` names.
    pub refund: u128,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Rule version 1's RU floor; the bytes floor is 100 B.
    const B: u128 = 1_600_000_000_000;

    fn ru() -> FeeResource {
        FeeRules::v1().resources()[1].1
    }

    #[test]
    fn v1_is_valid_and_its_keys() {
        assert_eq!(FeeRules::v1().check(), Ok(()));
        assert_eq!((param_key(1), param_key(2)), (0x0711, 0x0712));
    }

    #[test]
    fn the_step() {
        let r = ru();
        // A full block one slot after its parent: +1/8.
        assert_eq!(r.next_base_fee(2, 8 * B, 20_000_000, 1), Ok(9 * B));
        // At target: unchanged. Empty: down 1/8, not below the floor.
        assert_eq!(r.next_base_fee(2, 8 * B, 10_000_000, 1), Ok(8 * B));
        assert_eq!(r.next_base_fee(2, 8 * B, 0, 1), Ok(7 * B));
        assert_eq!(r.next_base_fee(2, B, 0, 1), Ok(B));
        // Two slots: the target doubles to the maximum, so a full block
        // holds the fee; an empty one lowers it by the full 1/8.
        assert_eq!(r.next_base_fee(2, 8 * B, 20_000_000, 2), Ok(8 * B));
        assert_eq!(r.next_base_fee(2, 8 * B, 0, 2), Ok(7 * B));
        // Just over target moves by at least one unit.
        let tiny = FeeResource { min_base_fee: 1, ..r };
        assert_eq!(tiny.next_base_fee(2, 1, 10_000_001, 1), Ok(2));
        // Refusals.
        assert_eq!(r.next_base_fee(2, B, 20_000_001, 1), Err(Error::OverMaximum(2)));
        assert_eq!(r.next_base_fee(2, B, 0, 0), Err(Error::ZeroSlots));
        // The stop at the supply cap.
        assert_eq!(r.next_base_fee(2, SUPPLY_CAP, 20_000_000, 1), Ok(SUPPLY_CAP));
        assert_eq!(r.next_base_fee(2, SUPPLY_CAP - 1, 20_000_000, 1), Ok(SUPPLY_CAP));
        assert_eq!(r.next_base_fee(2, SUPPLY_CAP, 0, 1), Ok(SUPPLY_CAP - SUPPLY_CAP / 8));
        // No base fee is above the cap.
        assert_eq!(r.next_base_fee(2, SUPPLY_CAP + 1, 0, 1), Err(Error::BaseFeeAboveCap(2)));
    }

    #[test]
    fn checks() {
        let r = ru();
        let bad = |f: fn(&mut FeeResource)| {
            let mut x = r;
            f(&mut x);
            x.check()
        };
        assert!(bad(|x| x.kind = 3).is_err());
        assert!(bad(|x| x.target_per_slot = 0).is_err());
        assert!(bad(|x| x.target_per_slot = x.max_per_block + 1).is_err());
        assert!(bad(|x| x.max_per_block = 2 * x.target_per_slot + 1).is_err());
        assert!(bad(|x| x.min_base_fee = 0).is_err());
        assert!(bad(|x| x.change_denominator = 0).is_err());
        let mut rules = FeeRules::v1();
        rules.resources.swap(0, 1);
        assert_eq!(rules.check(), Err(Error::NotAscending));
        let mut rules = FeeRules::v1();
        rules.resources[1].1.kind = KIND_BYTES;
        assert!(rules.check().is_err(), "two bytes resources for section 6");
        let mut rules = FeeRules::v1();
        rules.resources[1].1.section_id = 8;
        assert!(rules.check().is_err(), "no RU resource for section 6");
        // Ids 1 to 239 only, with every other rule met.
        for id in [0u8, 240] {
            let mut rules = FeeRules::v1();
            rules.resources.push((id, FeeResource { section_id: 8, ..ru() }));
            rules.resources.sort_by_key(|r| r.0);
            assert_eq!(rules.check(), Err(Error::InvalidRules("an id outside 1..=239")), "id {id}");
        }
        let mut rules = FeeRules::v1();
        rules.resources.push((239, FeeResource { section_id: 8, ..ru() }));
        assert_eq!(rules.check(), Ok(()), "id 239");
        // At most 8 resources.
        let mut rules = FeeRules::v1();
        rules.resources.extend((3..=9).map(|id| (id, FeeResource { section_id: u16::from(id), ..ru() })));
        assert_eq!(rules.check(), Err(Error::InvalidRules("more than 8 resources")));
        // The floor at most the supply cap.
        assert!(FeeResource { min_base_fee: SUPPLY_CAP, ..ru() }.check().is_ok());
        assert!(FeeResource { min_base_fee: SUPPLY_CAP + 1, ..ru() }.check().is_err());
    }

    fn terms(len: u64, max_work: u64, max_fee: u128, tip_per_ru: u128) -> TxTerms {
        TxTerms { len, max_work, max_fee, tip_per_ru }
    }

    #[test]
    fn charges() {
        let rules = FeeRules::v1();
        let fees = rules.first_base_fees();
        // 300 bytes at 1.6e14 and 60,000 RU at 1.6e12: worst 1.44e17. A
        // tip of 1e12 a RU adds 6e16 to reserve. ruUsed 45,000: base
        // 1.2e17, tipRoom floor(1.88e18 / 45,000), so the whole tip, 4.5e16.
        let f = rules
            .fee(&fees, terms(300, 60_000, 2 * 10u128.pow(18), 10u128.pow(12)), Payer::Principal, u128::MAX, None)
            .unwrap();
        assert_eq!((f.worst, f.reserve, f.due), (144 * 10u128.pow(15), 204 * 10u128.pow(15), true));
        assert_eq!(f.cover(None), Ok(()));
        let c = f.charge(45_000, 0).unwrap();
        assert_eq!(
            (c.base, c.tip_room, c.tip, c.charge, c.refund),
            (120 * 10u128.pow(15), 41_777_777_777_777, 45 * 10u128.pow(15), 165 * 10u128.pow(15), 39 * 10u128.pow(15))
        );
        // With no tip, reserve is worst, and a charge on all of maxWork is
        // all of it.
        let f =
            rules.fee(&fees, terms(300, 60_000, 144 * 10u128.pow(15), 0), Payer::Principal, u128::MAX, None).unwrap();
        assert_eq!(f.reserve, f.worst);
        let c = f.charge(60_000, 0).unwrap();
        assert_eq!((c.charge, c.refund), (f.worst, 0));
        // After 0x1009 the work is maxWork.
        let f = rules.fee(&fees, terms(300, 60_000, u128::MAX, 0), Payer::Principal, u128::MAX, None).unwrap();
        assert_eq!(f.charge(1, WORK_EXHAUSTED).unwrap().ru_used, 60_000);
        assert_eq!(f.charge(0, 0), Err(Error::RuUsed));
        assert_eq!(f.charge(60_001, 0), Err(Error::RuUsed));
        // maxFee past u128 with the tip: reserve is maxFee.
        let f =
            rules.fee(&fees, terms(300, 60_000, 10u128.pow(30), u128::MAX), Payer::Principal, u128::MAX, None).unwrap();
        assert_eq!(f.reserve, 10u128.pow(30));
        let c = f.charge(1, 0).unwrap();
        assert!(c.charge <= f.reserve && c.charge + c.refund == f.reserve);
    }

    #[test]
    fn coverage_in_order() {
        let rules = FeeRules::v1();
        let fees = rules.first_base_fees();
        let worst = 300 * 100 * B + 60_000 * B;
        let fee = |max_fee: u128, tip: u128, balance: u128| {
            rules.fee(&fees, terms(300, 60_000, max_fee, tip), Payer::Principal, balance, None).unwrap()
        };
        let uncovered = |detail| Err(Refusal { code: FEE_UNCOVERED, detail });
        // maxFee below worst names header field 13, before the payer.
        assert_eq!(fee(worst - 1, 0, 0).cover(Some(0)), uncovered(header_field(13)));
        // The payer covers worst, not reserve: detail 0.
        assert_eq!(fee(u128::MAX, 1, worst).cover(None), uncovered(0));
        // A session key's FEE budget: header field 5.
        assert_eq!(fee(u128::MAX, 0, worst).cover(Some(worst - 1)), uncovered(header_field(5)));
        assert_eq!(fee(u128::MAX, 0, worst).cover(Some(worst)), Ok(()));
        // A KEEP or LEAVE its payer can't cover is due nothing.
        // dueAt with a bound of 60,000 is worst at maxWork 60,000.
        let free = rules.fee(&fees, terms(300, 60_000, 0, 1), Payer::Principal, worst - 1, Some(60_000)).unwrap();
        assert_eq!((free.due, free.reserve), (false, 0));
        assert_eq!(free.cover(Some(0)), Ok(()));
        assert_eq!(free.charge(60_000, 0), Ok(Charge { ru_used: 60_000, ..Charge::default() }));
        let paid = rules.fee(&fees, terms(300, 60_000, worst, 0), Payer::Principal, worst, Some(60_000)).unwrap();
        assert!(paid.due && paid.due_at == Some(worst));
        // A KEEP whose maxWork is above its bound: due at dueAt, the bound's
        // price, so its reserve on maxWork must be covered (keepLeaveDue).
        let at = 300 * 100 * B + 20_000 * B;
        let above = rules.fee(&fees, terms(300, 60_000, u128::MAX, 0), Payer::Principal, at, Some(20_000)).unwrap();
        assert!(above.due && above.due_at == Some(at) && above.reserve == worst);
        assert_eq!(above.cover(None), uncovered(0));
        let below = rules.fee(&fees, terms(300, 60_000, u128::MAX, 0), Payer::Principal, at - 1, Some(20_000)).unwrap();
        assert!(!below.due && below.reserve == 0 && below.coverage_faults(Some(0)).is_empty());
        // Each check on its own, in order: maxFee, the payer, the budget.
        let all = fee(worst - 1, 1, 0).coverage_faults(Some(0));
        assert_eq!(all.iter().map(|x| x.0).collect::<Vec<_>>(), vec![2, 3, 4]);
        // worst past u128, maxWork near 2^64 at an RU base fee at the cap:
        // no maxFee covers it.
        let capped = [(1, 100 * B), (2, SUPPLY_CAP)];
        let huge = rules.fee(&capped, terms(300, u64::MAX, u128::MAX, 0), Payer::Principal, u128::MAX, None).unwrap();
        assert_eq!((huge.worst, huge.reserve), (u128::MAX, u128::MAX));
        assert_eq!(huge.cover(None), uncovered(header_field(13)));
        // The block budget: within TXS's 20,000,000 RU, then 0x030B on
        // header field 14.
        assert_eq!(rules.check_block_budget(19_960_000, 40_000), Ok(()));
        assert_eq!(
            rules.check_block_budget(19_960_001, 40_000),
            Err(Refusal { code: BLOCK_WORK_FULL, detail: header_field(14) })
        );
        assert_eq!(header_field(13), 0x010D_0000);
    }

    #[test]
    fn payers_and_refunds() {
        assert_eq!(Payer::ClaimedTotal.refund_to(false), RefundTo::ClaimHolder);
        assert_eq!(Payer::Address.refund_to(true), RefundTo::NewPrincipal);
        assert_eq!(Payer::Address.refund_to(false), RefundTo::Address);
        assert_eq!(Payer::Principal.refund_to(false), RefundTo::Principal);
        // 1.13: AWARD_DELIVERY_SET at principal zero pays from and refunds
        // to the address, its handler's outcome aside; AWARD_CLAIM to the
        // claimable.
        for ok in [true, false] {
            assert_eq!(Payer::AddressAccount.refund_to(ok), RefundTo::Address);
            assert_eq!(Payer::ClaimedAmount.refund_to(ok), RefundTo::Claimable);
        }
    }

    #[test]
    fn block_use_by_section() {
        let mut rs = FeeRules::v1().resources().to_vec();
        rs.push((3, FeeResource { kind: KIND_BYTES, section_id: 8, ..rs[0].1 }));
        let rules = FeeRules::new(rs).unwrap();
        assert_eq!(rules.block_use(&[(6, 2_055), (3, 900)], 155_960), vec![(1, 2_055), (2, 155_960), (3, 0)]);
        assert_eq!(rules.block_use(&[(8, 10)], 0), vec![(1, 0), (2, 0), (3, 10)]);
        assert_eq!(rules.txs_base_fees(&[(1, 5), (2, 7), (3, 9)]), Ok((5, 7)));
        assert_eq!(rules.txs_base_fees(&[(1, 5)]), Err(Error::MissingResource(2)));
        // Field 13 for a block whose base fees miss a resource of the rule
        // set: the base fees are missing it; the usage names none unknown.
        assert_eq!(rules.resource_uses(&[(1, 5)], &[(1, 3)]), Err(Error::MissingResource(2)));
        assert_eq!(rules.resource_uses(&[(1, 5), (2, 6)], &[(9, 3)]), Err(Error::UnknownResource(9)));
    }

    #[test]
    fn field_13_round_trips() {
        let rules = FeeRules::v1();
        let uses = rules.resource_uses(&rules.first_base_fees(), &[(1, 1_560), (2, 120_006)]).unwrap();
        let bytes = encode_resource_uses(&uses);
        assert_eq!(bytes.len(), 4 + 2 * 25);
        assert_eq!(decode_resource_uses(&bytes), Ok(uses.clone()));
        assert_eq!(decode_resource_uses(&bytes[..bytes.len() - 1]), Err(Error::BadEncoding));
        let mut swapped = uses.clone();
        swapped.swap(0, 1);
        assert_eq!(decode_resource_uses(&encode_resource_uses(&swapped)), Err(Error::BadEncoding));
        // At most 8 entries.
        let nine: Vec<ResourceUse> = (1..=9).map(|resource| ResourceUse { resource, used: 0, base_fee: 1 }).collect();
        assert_eq!(decode_resource_uses(&encode_resource_uses(&nine)), Err(Error::BadEncoding));
        assert!(decode_resource_uses(&encode_resource_uses(&nine[..8])).is_ok());
        assert_eq!(rules.resource_uses(&rules.first_base_fees(), &[(2, 20_000_001)]), Err(Error::OverMaximum(2)));
        let r = FeeRules::v1().resources()[0].1;
        assert_eq!(FeeResource::decode(&r.encode()), Ok(r));
        assert_eq!(FeeResource::decode(&r.encode()[1..]), Err(Error::BadEncoding));
    }

    #[test]
    fn the_end_of_block_step() {
        let rules = FeeRules::v1();
        let block = |bytes: u64, ru: u64, fee: u128| {
            [
                ResourceUse { resource: 1, used: bytes, base_fee: 100 * B },
                ResourceUse { resource: 2, used: ru, base_fee: fee },
            ]
        };
        // B's own gap sets B's target: an RU-full block one slot after its
        // parent raises RU 1/8; two slots after, the target is the maximum
        // and the fee holds.
        assert_eq!(rules.fee_market_after(&block(0, 20_000_000, 8 * B), 1), Ok(vec![(1, 100 * B), (2, 9 * B)]));
        assert_eq!(rules.fee_market_after(&block(15_760, 20_000_000, 8 * B), 2), Ok(vec![(1, 100 * B), (2, 8 * B)]));
        // Field 13 has one entry per resource of B's rule set, each within
        // its maximum.
        assert_eq!(rules.fee_market_after(&block(0, 0, B)[1..], 1), Err(Error::MissingResource(1)));
        let five = [block(0, 0, B)[0], block(0, 0, B)[1], ResourceUse { resource: 5, used: 0, base_fee: 1 }];
        assert_eq!(rules.fee_market_after(&five, 1), Err(Error::UnknownResource(5)));
        let mut swapped = block(0, 0, B);
        swapped.swap(0, 1);
        assert_eq!(rules.fee_market_after(&swapped, 1), Err(Error::NotAscending));
        assert_eq!(rules.fee_market_after(&block(0, 20_000_001, B), 1), Err(Error::OverMaximum(2)));
        assert_eq!(rules.fee_market_after(&block(0, 0, B), 0), Err(Error::ZeroSlots));
        // No block pays above the supply cap.
        let mut over = block(0, 0, B);
        over[1].base_fee = SUPPLY_CAP + 1;
        assert_eq!(rules.fee_market_after(&over, 1), Err(Error::BaseFeeAboveCap(2)));
    }

    #[test]
    fn rule_changes() {
        let rules = FeeRules::v1();
        // A resource the record lacks starts at its floor; a record for a
        // resource no longer priced goes.
        assert_eq!(rules.base_fees(&[(2, 9 * B), (5, 1)]), Ok(vec![(1, 100 * B), (2, 9 * B)]));
        // A raised floor applies at once; a record above the floor stays.
        let mut raised = rules.resources().to_vec();
        raised[1].1.min_base_fee = 2 * B;
        let raised = FeeRules::new(raised).unwrap();
        assert_eq!(raised.base_fees(&rules.first_base_fees()), Ok(vec![(1, 100 * B), (2, 2 * B)]));
        assert_eq!(raised.base_fees(&[(1, 120 * B), (2, 3 * B)]), Ok(vec![(1, 120 * B), (2, 3 * B)]));
        // A lowered maximum needs nothing: B's step ran under B's rules,
        // where its use was within the maximum.
        let mut lowered = rules.resources().to_vec();
        lowered[1].1.max_per_block = 18_000_000;
        let lowered = FeeRules::new(lowered).unwrap();
        let record = rules
            .fee_market_after(
                &[
                    ResourceUse { resource: 1, used: 0, base_fee: 100 * B },
                    ResourceUse { resource: 2, used: 20_000_000, base_fee: 8 * B },
                ],
                1,
            )
            .unwrap();
        assert_eq!(lowered.base_fees(&record), Ok(vec![(1, 100 * B), (2, 9 * B)]));
        assert_eq!(rules.base_fees(&[(2, B), (1, B)]), Err(Error::NotAscending));
    }
}
