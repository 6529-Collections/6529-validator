//! The active joint profile reads the exact retained Roster using its
//! authenticated weight index. The old complete-list replay remains
//! independent. Only selected rows can become part of an appointment.
use super::*;
use crate::{
    consensus::RosterStore,
    error::{ExecError, Fail},
    handlers::champion_governance::{p61_flex::Statement as Approval, timeline::Timeline},
};
use chain_tx::consensus::validator_key_id;

fn invalid() -> Fail {
    Fail::field(chain_tx::codes::NOT_RELEASED, 0)
}
fn unavailable() -> Fail {
    ExecError::Input("Champion historic draw evidence").into()
}

pub(crate) fn start(t: &Timeline<'_>, champion: &B32, term: u32) -> Option<(u64, u64)> {
    use chain_tx::champion_keys::{switch_opens, term_of};
    let s = t.schedule();
    let p = t.parent();
    let (height, root) = t.finalized();
    let anchor = t.view().checkpoint(&p.root, height)?;
    if anchor.root != root || anchor.network != p.network {
        return None;
    }
    let key = keys::champion_release(champion);
    let r = t.view().proof(&anchor, &key)?;
    present(&root, &r, &key)?;
    let birth = typed::get::<ChampionRelease, _>(&Rows(vec![&r]), &key).ok()?;
    if s.slot_start_ms(birth.slot)? != birth.time_ms
        || birth.time_ms > anchor.time_ms
        || registered(s, birth.slot).is_none()
    {
        return None;
    }
    if term == 0 {
        return Some((birth.time_ms, birth.slot));
    }
    let boundary = switch_opens(birth.time_ms, term - 1)?;
    let earlier = t.view().height_at_or_before(&p.root, boundary.checked_sub(1)?)?;
    let before = t.view().checkpoint(&p.root, earlier)?;
    let after = t.view().checkpoint(&p.root, earlier.checked_add(1)?)?;
    if before.time_ms < birth.time_ms
        || before.time_ms >= boundary
        || after.time_ms < boundary
        || after.height > height
        || term_of(birth.time_ms, before.time_ms)? != term - 1
    {
        return None;
    }
    for point in [before, after] {
        let row = t.view().proof(&point, &key)?;
        present(&point.root, &row, &key)?;
        if row.proof.value != r.proof.value {
            return None;
        }
    }
    Some((birth.time_ms, s.slot_at_ms(after.time_ms)?))
}

type Selection = (Vec<RosterEntry>, Vec<B32>, Vec<Holder>);

fn weighted(store: &dyn RosterStore, record: &Roster, seed: SeatInput<'_>) -> Result<Selection, Fail> {
    let SeatInput { network, champion, term, day, mix } = seed;
    if store.len(day, &record.roster_root)? != Some(record.keys) {
        return Err(unavailable());
    }
    let mut entries = BTreeMap::new();
    let mut order = Vec::with_capacity(JOINT_SEATS);
    let mut holders = BTreeMap::new();
    for j in 0..PROFILE.0 {
        let hash = Abi::tagged("6529.ChampionSeats.v1")
            .bytes32(network)
            .bytes32(champion)
            .uint(term.into())
            .uint(day.into())
            .bytes32(mix)
            .uint(j.into())
            .hash();
        let point = hash.iter().fold(0u128, |n, b| (n * 256 + u128::from(*b)) % u128::from(record.x));
        let row = store.select_weighted(day, &record.roster_root, point as u64)?;
        if row.first
            || !row.active
            || row.weight == 0
            || row.weight > record.x
            || row.account == ZERO32
            || row.key_id == ZERO32
            || validator_key_id(&row.pubkey) != row.key_id
            || entries.insert(row.key_id, row).is_some_and(|old| old != row)
        {
            return Err(unavailable());
        }
        credit(&mut holders, &row).ok_or_else(unavailable)?;
        order.push(row.key_id);
    }
    Ok((entries.into_values().collect(), order, holders.into_values().collect()))
}

// Position is either the latest certified finality for an ordinary list,
// or the exact earlier proved anchor named by an appointment. The caller
// has already resolved this attempt's trigger from the accepted history.
pub(crate) fn draw(
    t: &Timeline<'_>,
    rosters: &dyn RosterStore,
    champion: &B32,
    term: u32,
    trigger: u64,
    requested: Option<&Approval>,
) -> Result<IssuedPolicy, Fail> {
    let parent = t.parent();
    let network = parent.network;
    let rule = parent.rule_version;
    let view = t.view();
    let schedule = t.schedule();
    let trigger_epoch = schedule.epoch(trigger).ok_or_else(invalid)?;
    let draw_epoch = trigger_epoch.checked_add(2).ok_or_else(invalid)?;
    let draw_slot = schedule.epoch_first_slot(draw_epoch).ok_or_else(invalid)?;
    let draw_day = u32::try_from(schedule.cycle_day(draw_slot).ok_or_else(invalid)?).map_err(|_| invalid())?;
    let first = schedule.epoch_first_slot(draw_epoch.checked_add(3).ok_or_else(invalid)?).ok_or_else(invalid)?;
    let (latest, latest_root) = t.finalized();
    let (height, root, witness, source) = if let Some(s) = requested {
        if s.network != network
            || s.rule != rule
            || s.term != term
            || s.champion != *champion
            || s.trigger_slot != trigger
            || s.trigger_epoch != trigger_epoch
            || s.draw_epoch != draw_epoch
            || s.draw_day != draw_day
            || s.anchor_height > latest
            || (s.seats, s.threshold) != PROFILE
        {
            return Err(invalid());
        }
        let h = captured::witness(
            view,
            parent,
            s.anchor_height,
            &s.anchor_root,
            draw_epoch,
            parent.height.checked_add(1).ok_or_else(invalid)?,
        )
        .ok_or_else(invalid)?;
        (s.anchor_height, s.anchor_root, h, s.source().map_err(|_| invalid())?)
    } else {
        (latest, latest_root, parent.height, ZERO32)
    };
    let issued = view.checkpoint(&parent.root, witness).ok_or_else(invalid)?;
    let at = view.checkpoint(&parent.root, height).ok_or_else(invalid)?;
    if at.root != root
        || at.network != network
        || at.height >= issued.height
        || issued.rule_version != rule
        || issued.network != network
    {
        return Err(invalid());
    }
    let policy = trusted_certificate(schedule, issued, trigger, draw_epoch).ok_or_else(invalid)?;
    let k = keys::champion_release(champion);
    let key = keys::roster(draw_day);
    let get = |key: &[u8]| {
        let p = view.proof(&at, key)?;
        present(&root, &p, key)?;
        if p.fields.height != height || p.fields.native_time != at.time_ms || p.fields.rule_version != at.rule_version {
            return None;
        }
        Some(p)
    };
    let release = get(&k).ok_or_else(invalid)?;
    let clock = get(&keys::randao_state()).ok_or_else(invalid)?;
    let entropy = get(&keys::randao_mix(draw_epoch)).ok_or_else(invalid)?;
    let day = get(&key).ok_or_else(invalid)?;
    let point = slot(schedule, &network, &release).ok_or_else(invalid)?;
    if point < schedule.epoch_first_slot(draw_epoch.checked_add(1).ok_or_else(invalid)?).ok_or_else(invalid)?
        || point < trigger
        || [&clock, &entropy, &day].iter().any(|q| q.fields != release.fields)
    {
        return Err(invalid());
    }
    let rows = Rows(vec![&release, &clock, &entropy, &day]);
    let birth = typed::get::<ChampionRelease, _>(&rows, &k)?;
    let record = typed::get::<Roster, _>(&rows, &key)?;
    let random = randao::state(&rows).map_err(|_| unavailable())?;
    if schedule.slot_start_ms(birth.slot) != Some(birth.time_ms)
        || birth.slot > trigger
        || random.last_epoch != release.fields.epoch
        || random.oldest_epoch > draw_epoch
        || random.last_epoch <= draw_epoch
        || record.keys == 0
        || record.keys > u32::from(schedule.rules_at(draw_slot).ok_or_else(invalid)?.max_roster_keys)
        || record.x == 0
        || record.roster_root == ZERO32
        || record.top == ZERO32
    {
        return Err(invalid());
    }
    let mix = seed_mix(&rows, draw_epoch.checked_add(2).ok_or_else(invalid)?).map_err(|_| unavailable())?;
    let (entries, seat_keys, holders) =
        weighted(rosters, &record, SeatInput { network: &network, champion, term, day: draw_day, mix: &mix })?;
    let table = Abi::tagged("6529.ChampionSeatTable.v1")
        .bytes32(&network)
        .bytes32(champion)
        .uint(term.into())
        .uint(draw_day.into())
        .bytes32(&mix)
        .hash_with_words(&seat_keys);
    let draw = First {
        network,
        rule,
        champion: *champion,
        term,
        trigger_slot: trigger,
        trigger_epoch,
        release_slot: birth.slot,
        release_ms: birth.time_ms,
        anchor_height: height,
        anchor_root: root,
        policy,
        draw_epoch,
        draw_day,
        draw_root: record.roster_root,
        mix,
        table,
        first_attempt_slot: first,
        seat_keys,
        holders,
    };
    if !is_certificate_policy(schedule, issued, &draw) {
        return Err(invalid());
    }
    if requested.is_some_and(|s| {
        s.authority != draw.authority()
            || s.draw_root != draw.draw_root
            || s.mix != draw.mix
            || s.table != draw.table
            || s.release_ms != draw.release_ms
            || s.release_slot != draw.release_slot
            || s.policy != draw.policy.binding
    }) {
        return Err(invalid());
    }
    Ok(IssuedPolicy {
        parent,
        source,
        #[cfg(test)]
        policy,
        witness,
        entries,
        draw,
    })
}
