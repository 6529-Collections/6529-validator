//! Continue a fully checked numbered parent to the opening's actual
//! post-charge state. Only changed keys in the three registry families
//! are visited. An unchanged family inherits its parent's complete proof.
use super::*;
use crate::meter::Meter;
use chain_state::{Diff, StateView};

struct Charge<'a> {
    meter: &'a Meter,
    read: u64,
}

impl Charge<'_> {
    fn add(&self, units: u64) -> Result<(), Fail> {
        if self.read == 0 {
            return Err(invariant());
        }
        self.meter.add(self.read.checked_mul(units).ok_or_else(invariant)?)
    }
}

fn changed<'a>(diff: &'a Diff, prefix: &'a [u8]) -> impl Iterator<Item = (&'a Vec<u8>, &'a Option<Vec<u8>>)> {
    diff.range(prefix.to_vec()..).take_while(move |(k, _)| k.starts_with(prefix))
}

// Entry is cumulative over the accepted parent. The reservation is
// applied on top. Each changed key is checked against its final value once.
struct Delta<'a> {
    base: &'a State,
    now: &'a State,
    entry: &'a Diff,
    reserved: &'a Diff,
}

impl Delta<'_> {
    fn check_table(&self, key: Vec<u8>, width: usize, principal: bool, charge: &Charge<'_>) -> Result<u64, Fail> {
        let prefix = Table::of(key, width)?.prefix;
        let mut fresh = 0u64;
        for (k, value) in changed(self.entry, &prefix)
            .filter(|(k, _)| !self.reserved.contains_key(*k))
            .chain(changed(self.reserved, &prefix))
        {
            charge.add(2)?;
            if k.len() != prefix.len() + width
                || value.is_none()
                || self.now.get(k).map_err(AccessError::State)?.as_ref() != value.as_ref()
            {
                return Err(invariant());
            }
            match self.base.get(k).map_err(AccessError::State)? {
                None => fresh = fresh.checked_add(1).ok_or_else(invariant)?,
                Some(old) if value.as_ref() == Some(&old) => {}
                Some(_) if principal => {
                    charge.add(2)?;
                    let before: Principal = typed::get_present(self.base, k, "missing original principal")?;
                    let now: Principal = typed::get_present(self.now, k, "missing principal")?;
                    if before.created_height != now.created_height {
                        return Err(invariant());
                    }
                }
                Some(_) => return Err(invariant()),
            }
        }
        Ok(fresh)
    }

    fn extend(
        &self,
        parent: &Numbered,
        height: u64,
        prior: u64,
        rules: &Rules,
        meter: &Meter,
    ) -> Result<NumberPin, Fail> {
        let charge = Charge { meter, read: rules.prices().read() };
        charge.add(4)?;
        parent.pin.matches(self.base, height.checked_sub(1).ok_or_else(invariant)?)?;
        let issued = count(self.now)?;
        growth(parent.pin.issued, issued, prior, rules)?;
        let added = issued.checked_sub(parent.pin.issued).ok_or_else(invariant)?;
        for (key, width, principal) in [
            (keys::number_to_id(KIND, &ZERO32, 0), 8, false),
            (keys::id_to_number(KIND, &ZERO32, &ZERO32), 32, false),
            (keys::principal(&ZERO32), 32, true),
        ] {
            if self.check_table(key, width, principal, &charge)? != added {
                return Err(invariant());
            }
        }
        let mut series = parent.pin.series;
        for i in 0..added {
            charge.add(5)?;
            let number = parent.pin.issued.checked_add(i + 1).ok_or_else(invariant)?;
            let id = nonzero(numbers::id_of(self.now, KIND, &ZERO32, number)?)?;
            let p: Principal = typed::get_present(self.now, &keys::principal(&id), "new principal missing")?;
            if numbers::number_of(self.now, KIND, &ZERO32, &id)? != Some(number)
                || p.created_height != height
                || assigned(self.now, keys::family::NUMBER_TO_ID, &keys::number_to_id(KIND, &ZERO32, number))? != height
                || assigned(self.now, keys::family::ID_TO_NUMBER, &keys::id_to_number(KIND, &ZERO32, &id))? != height
            {
                return Err(invariant());
            }
            let mut b = b"6529/champion/numbered-row/v1".to_vec();
            b.extend(series);
            b.extend(number.to_be_bytes());
            b.extend(id);
            b.extend(height.to_be_bytes());
            series = nonzero(keccak256(&b))?;
        }
        Ok(NumberPin { roots: self.now.roots(), height, issued, series })
    }
}

// An accepted parent scan is reusable outside TXS. The only live extension
// consumes the ordered frame and the original post-fee state. It never
// accepts a caller-supplied catalogue, lower per-slot cap or inventory pin.
pub(in super::super) fn certify(
    current: &State,
    cx: &Cx<'_>,
    evidence: &crate::ordered::Evidence<'_>,
    reserved: &Diff,
    a: &Approved,
    d: &Domain,
    parent: &Numbered,
) -> Result<Verified, Fail> {
    let e = evidence;
    let (_, at) = a.position.check(cx)?;
    let ordinal = u64::from(e.item);
    if e.generation == 0
        || e.parent == ZERO32
        || e.branch != a.position.branch
        || e.parent_height.checked_add(1) != Some(a.position.height)
        || e.from >= e.to
        || e.to != at
        || usize::from(e.item) != e.prior.len()
        || e.schedule.slot_start_ms(at) != Some(a.position.at)
        || e.schedule.rules_at(at) != Some(&cx.params.rules)
        || cx.fee.is_none_or(|fee| fee.block.ru_so_far != e.prior_ru)
        || current.is_witness()
        || e.base.is_witness()
    {
        return Err(invariant());
    }
    let window = Window::check(e.schedule, e.from, a, d.network)?;
    let rules = &cx.params.rules;
    let numbers = Delta { base: e.base, now: current, entry: e.entry, reserved }.extend(
        parent,
        a.position.height,
        ordinal,
        rules,
        cx.meter,
    )?;
    let price = Charge { meter: cx.meter, read: rules.prices().read() };
    // The two import cursors (all three families, cardinality and value)
    // and the actor's two number directions.
    price.add(14)?;
    let imports = cursors(e.base, e.parent_height, &window.files)?;
    let actor = numbers::number_of(current, KIND, &ZERO32, &a.position.principal)?.ok_or_else(invariant)?;
    if actor == 0
        || actor > numbers.issued
        || numbers::id_of(current, KIND, &ZERO32, actor)? != a.position.principal
        || imports != cursors(current, a.position.height, &window.files)?
        || ordinal >= u64::from(rules.section_cap(SECTION_TXS).max_items)
    {
        return Err(invariant());
    }
    // WRITERS fixes the conservative counts, including the alternate
    // envelope even on paths where the two are mutually exclusive.
    let vote = nonzero(digest(d)?)?;
    let mut manifest = b"6529/champion/ordered-registry/v1".to_vec();
    for id in [
        d.network,
        vote,
        a.receipt,
        a.position.tx,
        a.position.principal,
        e.branch,
        e.parent,
        e.step,
        e.body,
        e.txs,
        e.context,
        window.full,
        window.profile,
        imports,
    ] {
        manifest.extend(nonzero(id)?);
    }
    // Generation is a process-local liveness check. Replay may use a
    // different lease and must derive the same issuance inventory.
    for n in [e.from, e.to, ordinal, e.prior_ru, window.end] {
        manifest.extend(n.to_be_bytes());
    }
    for (class, maximum) in WRITERS {
        manifest.push(class);
        manifest.extend(maximum.to_be_bytes());
    }
    parent.pin.append(&mut manifest);
    numbers.append(&mut manifest);
    let inventory = Inventory {
        manifest: nonzero(keccak256(&manifest))?,
        route: Route::CountOnly,
        extra_per_tx: WRITERS[1].1,
        outside_txs: WRITERS[2].1,
        imports: Import::Inactive,
        first_slot: at,
        exclusive_end: window.end,
    };
    let pin = nonzero(inventory.commitment(a, d.network, window.profile, numbers.issued))?;
    Ok(Verified {
        inventory,
        pin,
        numbers,
        start: e.from,
        position: a.position,
        ordinal,
        parent: e.parent,
        vote,
        schedule: window.full,
        imports,
    })
}

#[cfg(test)]
mod tests {
    use super::super::tests::{add, clock, scan};
    use super::*;

    fn changes(base: &State, now: &State) -> Diff {
        now.entries()
            .unwrap()
            .into_iter()
            .filter(|(k, v)| base.get(k).unwrap().as_ref() != Some(v))
            .map(|(k, v)| (k, Some(v)))
            .collect()
    }

    #[test]
    fn an_opening_checks_only_the_exact_new_prefix_and_never_reassigns_numbers() {
        let (clock, slot) = clock();
        let rules = clock.rules_at(slot).unwrap();
        let mut base = State::new();
        for i in 1..=66 {
            add(&mut base, i, 1);
        }
        let floor = scan(&base, 1, None).unwrap();
        let mut now = base.copy_full();
        add(&mut now, 67, 2);
        let mut p: Principal = typed::get(&now, &keys::principal(&[3; 32])).unwrap();
        p.status = Principal::HELD;
        typed::put(&mut now, &keys::principal(&[3; 32]), &p).unwrap();
        let entry = changes(&base, &now);
        let reserved = Diff::new();
        let delta = Delta { base: &base, now: &now, entry: &entry, reserved: &reserved };
        let meter = Meter::unlimited();
        let pin = delta.extend(&floor, 2, 1, rules, &meter).unwrap();
        assert!(pin == scan(&now, 2, Some(&floor)).unwrap().pin);
        assert!(delta.extend(&floor, 2, 0, rules, &meter).is_err());
        assert!(delta.extend(&floor, 3, 1, rules, &meter).is_err());
        assert!(delta.extend(&floor, 2, 1, rules, &Meter::new(1, 0, 0)).is_err());
        for key in [
            keys::principal(&[67; 32]),
            keys::number_to_id(KIND, &ZERO32, 67),
            keys::id_to_number(KIND, &ZERO32, &[67; 32]),
        ] {
            let mut missing = entry.clone();
            missing.remove(&key);
            let gap = Delta { entry: &missing, ..delta };
            assert!(gap.extend(&floor, 2, 1, rules, &meter).is_err());
            let erase = Diff::from([(key, None)]);
            let bad = Delta { reserved: &erase, ..delta };
            assert!(bad.extend(&floor, 2, 1, rules, &meter).is_err());
        }
        let mut wrong = now.copy_full();
        p.created_height = 2;
        typed::put(&mut wrong, &keys::principal(&[3; 32]), &p).unwrap();
        let tampered = changes(&base, &wrong);
        let bad = Delta { entry: &tampered, now: &wrong, ..delta };
        assert!(bad.extend(&floor, 2, 1, rules, &meter).is_err());
        assert_eq!(count(&base).unwrap(), 66);
    }
}
