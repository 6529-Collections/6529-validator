//! The selected execution frame authenticates the writer inventory at the
//! exact opening. The payer cannot choose a manifest or a lower bound.
use super::*;
use chain_tx::{
    rules::{Rules, SECTION_TXS},
    schedule::{schedule_root, Schedule},
};

#[derive(Clone, Copy)]
pub(in super::super) enum Import {
    // An authenticated declaration covering every possible position.
    Inactive,
    // Records can be scheduled, but no independent continuity proof exists.
    #[cfg(test)]
    Blind,
}

#[derive(Clone, Copy)]
pub(in super::super) struct Inventory {
    // Commitment to all executable entry points, including unselected writers.
    pub manifest: B32,
    pub route: Route,
    // Maximum new, densely numbered principals in addition to IDENTITY_CREATE
    // for each admitted transaction, and outside TXS per produced slot.
    pub extra_per_tx: u64,
    pub outside_txs: u64,
    pub imports: Import,
    pub first_slot: u64,
    pub exclusive_end: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) struct Quote {
    pub per_slot: u64,
    pub prefix: u64,
    pub maximum: u64,
}

// chain-tx/src/header.rs and envelope.rs. Presence bytes are mandatory
// even when every optional value is absent. No item prefix, payload or
// authorization bytes contribute to the floor. No fee/work estimate.
#[cfg(test)]
const HEADER_MIN: u64 = 4 + 32 + 1 + 32 + 1 + 4 + 8 + 8 + 8 + 1 + 1 + 1 + 16 + 8 + 16;
#[cfg(test)]
const ITEM_MIN: u64 = 2 + 2 + 32 + HEADER_MIN + 2 + 2;
#[derive(Clone, Copy)]
pub(in super::super) enum Route {
    // Complete writer inventory, without a proof of minimum encoded size.
    CountOnly,
    // Independent executor attests full envelope decode before every item
    // on the entire scheduled interval, including failed attempts.
    #[cfg(test)]
    Full,
    #[cfg(test)]
    Unknown,
}
impl Route {
    fn attempts(self, version: u32, items: u64, bytes: u64) -> Result<u64, Fail> {
        require(items != 0, codes::FIELD_RULE)?;
        #[cfg(not(test))]
        let _ = (version, bytes);
        match self {
            Self::CountOnly => Ok(items),
            #[cfg(test)]
            Self::Full if matches!(chain_tx::rules::joint_version(version), 19 | 20) => Ok(items.min(bytes / ITEM_MIN)),
            #[cfg(test)]
            _ => Err(invariant()),
        }
    }
}

impl Inventory {
    fn per_block(&self, r: &Rules) -> Result<u64, Fail> {
        require(self.manifest != ZERO32 && matches!(self.imports, Import::Inactive), codes::FIELD_RULE)?;
        // handlers/identity.rs calls numbers::assign once for IDENTITY_CREATE
        // in each of the legacy and native branches. Account for every item.
        // Every transaction could be IDENTITY_CREATE. Neither fees, gas nor
        // average throughput is used to discount the item ceiling.
        let cap = r.section_cap(SECTION_TXS);
        let items = self.route.attempts(r.version, u64::from(cap.max_items), u64::from(cap.max_bytes))?;
        self.extra_per_tx
            .checked_add(1)
            .and_then(|n| items.checked_mul(n))
            .and_then(|n| n.checked_add(self.outside_txs))
            .ok_or_else(invariant)
    }
    fn quote(&self, r: &Rules, issued: u64, at: u64, first: u64, before_transactions: bool) -> Result<Quote, Fail> {
        require(self.first_slot <= at && at < first && first <= self.exclusive_end, codes::FIELD_RULE)?;
        let per_slot = self.per_block(r)?;
        let prefix = if before_transactions { self.outside_txs } else { 0 };
        // Include the full opening block even when the operation is last.
        // Count complete slots up to the latest crossing, then just the
        // selected prefix. A skipped slot cannot create another block.
        let complete = first.checked_sub(1).and_then(|last| last.checked_sub(at)).ok_or_else(invariant)?;
        let maximum = complete
            .checked_mul(per_slot)
            .and_then(|n| n.checked_add(prefix))
            .and_then(|n| n.checked_add(issued))
            .filter(|n| *n < u64::MAX)
            .ok_or_else(invariant)?;
        Ok(Quote { per_slot, prefix, maximum })
    }
    pub(in super::super) fn commitment(&self, a: &Approved, network: B32, profile: B32, issued: u64) -> B32 {
        let mut b = b"6529/champion/principal-inventory/v2".to_vec();
        for v in [self.manifest, network, profile, a.receipt, a.position.branch, a.position.tx, a.position.principal] {
            b.extend(v)
        }
        for v in [
            self.first_slot,
            self.exclusive_end,
            self.extra_per_tx,
            self.outside_txs,
            a.position.height,
            a.position.at,
            issued,
        ] {
            b.extend(v.to_be_bytes())
        }
        b.push(match self.route {
            Route::CountOnly => 1,
            #[cfg(test)]
            Route::Full => 2,
            #[cfg(test)]
            Route::Unknown => 3,
        });
        b.push(match self.imports {
            Import::Inactive => 1,
            #[cfg(test)]
            Import::Blind => 2,
        });
        keccak256(&b)
    }
}

// An ordinary count can span a supported activation only after proving
// the original issuance and clock limits across the entire interval.
fn profile(schedule: &Schedule, r: &Rules, at: u64, end: u64) -> Result<B32, Fail> {
    require(
        at < end && r.joint_19() && matches!(r.joint_version(), 19 | 20) && schedule.check().is_empty(),
        codes::FIELD_RULE,
    )?;
    require(
        super::super::super::membership::snapshot::retained::covers(schedule, r, at, end - 1)
            && schedule.activated(at).last().map(|e| e.rule_version) == Some(r.version),
        codes::FIELD_RULE,
    )?;
    Ok(schedule_root(schedule.activated(at)))
}

pub(in super::super) fn verify(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    opening: OpeningInputs<'_>,
    inventory: Option<&Inventory>,
    authorized: Option<&B32>,
) -> Result<Quote, Fail> {
    let OpeningInputs { approved: a, domain: d, plan: p, rate, schedule } = opening;
    let i = inventory.ok_or_else(invariant)?;
    let (_, at) = a.position.check(cx)?;
    let c = a.reservation.capacity;
    let root = profile(schedule, &cx.params.rules, at, c.until)?;
    let issued = counter_end(s)?.checked_sub(1).ok_or_else(invariant)?;
    require(
        d.network == cx.params.rules.network_id
            && c.profile == root
            && schedule.slot_start_ms(at) == Some(a.position.at)
            && schedule
                .slot_at_ms(d.binding.closes.checked_sub(1).ok_or_else(invariant)?)
                .and_then(|n| n.checked_add(1))
                == Some(crossing(cx, d.binding.closes)?)
            && a.receipt == a.reservation.commitment(d, p, rate)?
            && authorized.is_some_and(|v| *v != ZERO32 && *v == i.commitment(a, d.network, root, issued)),
        codes::FIELD_RULE,
    )?;
    let q = i.quote(&cx.params.rules, issued, at, c.service(cx, d)?, a.reservation.before_transactions)?;
    require(c.per_slot >= q.per_slot && c.crossing_extra >= q.prefix && p.bound >= q.maximum, codes::LIMIT)?;
    let checked = a.authorize(s, cx, d, p, rate)?;
    require(checked.issuance_limit >= q.maximum, codes::LIMIT)?;
    Ok(q)
}

// For the private ordered admission path only. A caller cannot supply a
// lower capacity price by closing earlier than the recorded deadline.
#[cfg(test)]
pub(in super::super) fn reserve(
    s: &mut dyn StateWrite,
    cx: &Cx<'_>,
    opening: OpeningInputs<'_>,
    i: Option<&Inventory>,
    inventory_pin: Option<&B32>,
    certificate: Option<&calendar::limits::Certificate>,
    demand_pin: Option<&B32>,
) -> Result<B32, Fail> {
    let _bound = verify(s, cx, opening, i, inventory_pin)?;
    let OpeningInputs { approved: a, domain: d, plan: p, rate: r, schedule: _ } = opening;
    let allocation = calendar::limits::issue(cx, a, d, p, r, certificate, demand_pin)?;
    calendar::reserve(s, cx, a, d, p, r, Some(&allocation))
}

#[cfg(test)]
mod tests {
    use super::super::super::super::membership::snapshot::tests::clock;
    use super::*;
    fn sample(first: u64) -> Inventory {
        Inventory {
            route: Route::CountOnly,
            manifest: [1; 32],
            extra_per_tx: 0,
            outside_txs: 0,
            imports: Import::Inactive,
            first_slot: first,
            exclusive_end: first + 30,
        }
    }
    #[test]
    fn section_limit_bounds_every_remaining_block_including_the_opener() {
        let (schedule, at) = clock();
        let rules = schedule.rules_at(at).unwrap();
        let q = sample(at).quote(rules, 2, at, at + 8, false).unwrap();
        let tx = u64::from(rules.section_cap(SECTION_TXS).max_items);
        assert_eq!(q, Quote { per_slot: tx, prefix: 0, maximum: 2 + 7 * tx });
        assert!(q.maximum > 10);
    }
    #[test]
    fn prefix_depends_on_exact_cut_and_charges_no_crossing_transactions() {
        let (schedule, at) = clock();
        let r = schedule.rules_at(at).unwrap();
        let i = Inventory { extra_per_tx: 1, outside_txs: 5, ..sample(at) };
        let before = i.quote(r, 2, at, at + 8, false).unwrap();
        let during = i.quote(r, 2, at, at + 8, true).unwrap();
        assert_eq!(during.per_slot, 2 * u64::from(r.section_cap(SECTION_TXS).max_items) + 5);
        assert_eq!(before.maximum, 2 + 7 * during.per_slot);
        assert_eq!(during.maximum, before.maximum + 5);
        assert_eq!(i.quote(r, 2, at, at + 10, true).unwrap().maximum, during.maximum + 2 * during.per_slot);
    }
    #[test]
    fn missing_manifest_or_unproven_blind_writes_have_no_bound() {
        let (schedule, at) = clock();
        let r = schedule.rules_at(at).unwrap();
        let i = sample(at);
        assert!(Inventory { manifest: ZERO32, ..i }.per_block(r).is_err());
        assert!(Inventory { imports: Import::Blind, ..i }.per_block(r).is_err());
        assert!(i.quote(r, 0, at - 1, at + 8, true).is_err());
        assert!(i.quote(r, 0, at, at + 31, true).is_err());
    }
    #[test]
    fn rule_transition_and_mismatched_tables_cannot_inherit_the_inventory() {
        let (schedule, at) = clock();
        let r = schedule.rules_at(at).unwrap();
        assert_eq!(profile(&schedule, r, at, at + 20).unwrap(), schedule_root(schedule.activated(at)));
        assert!(profile(&schedule, r, at, at).is_err());
        assert!(profile(&schedule, r, at - 2, at + 1).is_err());
        let mut other = r.clone();
        other.network_id = [47; 32];
        assert!(profile(&schedule, &other, at, at + 20).is_err());
    }
    #[test]
    fn serial_exhaustion_and_product_overflow_refuse_the_plan() {
        let (schedule, at) = clock();
        let r = schedule.rules_at(at).unwrap();
        let i = sample(at);
        assert!(i.quote(r, u64::MAX - 1, at, at + 2, false).is_err());
        assert!(Inventory { extra_per_tx: u64::MAX, ..i }.per_block(r).is_err());
        assert!(Inventory { outside_txs: u64::MAX / 2, ..i }.quote(r, 0, at, at + 8, true).is_err());
    }

    #[test]
    fn fixed_envelope_floor_counts_presence_bytes_but_no_body_or_item_prefix() {
        let mut bytes = Vec::new();
        chain_tx::header::TxHeader::default().encode(&mut bytes);
        assert_eq!(bytes.len(), usize::try_from(HEADER_MIN).unwrap());
        assert_eq!((HEADER_MIN, ITEM_MIN), (141, 181));
        for (bytes, n) in [(0, 0), (180, 0), (181, 1), (361, 1), (362, 2), (15760, 87), (15927, 87), (15928, 88)] {
            assert_eq!(Route::Full.attempts(19, 1024, bytes).unwrap(), n);
            assert_eq!(Route::Full.attempts(20, 1024, bytes).unwrap(), n);
        }
        assert_eq!(Route::Full.attempts(19, 3, 15760).unwrap(), 3);
        assert_eq!(Route::Full.attempts(19, 1, u64::MAX).unwrap(), 1);
        assert_eq!(Route::CountOnly.attempts(19, 1024, 15760).unwrap(), 1024);
    }
    #[test]
    fn unknown_route_and_unrecognized_revision_never_earn_a_discount() {
        assert!(Route::Full.attempts(18, 1024, 15760).is_err());
        assert!(Route::Full.attempts(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION + 1, 1024, 15760).is_err());
        assert!(Route::Unknown.attempts(19, 1024, 15760).is_err());
        assert!(Route::Full.attempts(19, 0, 15760).is_err());
    }
    #[test]
    fn scheduled_item_bound_retains_every_internal_writer_and_external_prefix() {
        let (schedule, at) = clock();
        let r = schedule.rules_at(at).unwrap();
        let i = Inventory { route: Route::Full, extra_per_tx: 2, outside_txs: 3, ..sample(at) };
        let cap = r.section_cap(SECTION_TXS);
        let n = u64::from(cap.max_items).min(u64::from(cap.max_bytes) / 181);
        let full = i.quote(r, 2, at, at + 8, true).unwrap();
        assert_eq!(full.per_slot, 3 * n + 3);
        assert_eq!(full.maximum, 2 + 7 * (3 * n + 3) + 3);
        assert_eq!(i.quote(r, 2, at, at + 2, false).unwrap().maximum, 2 + 3 * n + 3);
        assert!(Inventory { imports: Import::Blind, ..i }.per_block(r).is_err());
        assert!(Inventory { extra_per_tx: u64::MAX, ..i }.per_block(r).is_err());
        assert!(Inventory { outside_txs: u64::MAX, ..i }.quote(r, 1, at, at + 2, true).is_err());
        assert!(Inventory { route: Route::Unknown, ..i }.per_block(r).is_err());
    }

    #[test]
    fn the_exact_active_caps_are_rechecked_against_the_schedule() {
        let (schedule, at) = clock();
        let r = schedule.rules_at(at).unwrap();
        let cap = r.section_cap(SECTION_TXS);
        let full = Inventory { route: Route::Full, ..sample(at) };
        let items = u64::from(cap.max_items);
        let bytes = u64::from(cap.max_bytes);
        assert_eq!(full.per_block(r).unwrap(), items.min(bytes / 181));
        let ix = usize::from(SECTION_TXS) - 1;
        let mut altered = r.clone();
        altered.section_caps[ix].max_bytes ^= 1;
        assert!(profile(&schedule, &altered, at, at + 1).is_err());
        let mut altered = r.clone();
        altered.section_caps[ix].max_items ^= 1;
        assert!(profile(&schedule, &altered, at, at + 1).is_err());
        assert!(profile(&schedule, r, at - 2, at + 1).is_err());
    }
}

pub(in super::super) mod live;
pub(in super::super) mod registry;
