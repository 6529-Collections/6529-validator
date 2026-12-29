//! First-attempt evidence at release and later switches. The executor
//! supplies the accepted parent root and the applicable policy separately.
//! This reader cannot decide which attempt produced a stored signing key.

use std::collections::BTreeMap;

#[cfg(test)]
use crate::consensus::roster::verify_list;
use crate::{
    consensus::{committees::seed_mix, ffg::Finality, RosterEntry},
    typed::{self, ChampionRelease, Roster},
};
use chain_state::{keys, randao, state::check_entry, Entries, StateError, StateProof, StateView};
use chain_tx::{
    block::HEADER_VERSION,
    hash::{keccak256_parts, Abi, B32, ZERO32},
    rules::joint_version,
    schedule::{schedule_root, Schedule},
};

use chain_tx::champion_keys::{JOINT_QUORUM, JOINT_SEATS};

const MAX_HOLDERS: usize = 128;
const PROFILE: (u16, u16) = (JOINT_SEATS as u16, JOINT_QUORUM as u16);

// The key service scales the generation schedule independently of
// approval quorum. The cap is measured from the term's effective start.
const STEPS: [(u16, u16); 6] = [(0, 124), (24, 116), (48, 108), (72, 100), (120, 94), (168, 90)];
fn scaled(value: u16) -> u16 {
    ((value as usize * JOINT_SEATS).div_ceil(128)).clamp(JOINT_QUORUM + 1, JOINT_SEATS) as u16
}

#[cfg(test)]
pub(crate) fn generation_floor(elapsed_ms: u64) -> u16 {
    let h = elapsed_ms / 3_600_000;
    let value = STEPS.into_iter().rev().find(|&(start, _)| u64::from(start) <= h).unwrap().1;
    scaled(value)
}

// The existing signing service admits 4 through 130 seats. Larger
// assignments and policies without a dealer floor stay unavailable.
#[cfg(test)]
const MAX_DRAW_SEATS: u16 = 130;

/// The rule owner supplies this binding. A digest and a seat count read
/// from an unverified proposal cannot determine the policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Policy {
    pub binding: B32,
    pub seats: u16,
    pub threshold: u16,
}

/// Finality is proved at the selected parent. All other records are
/// proved at its finalized checkpoint, even if the key has since changed.
#[cfg(test)]
#[derive(Clone, Copy)]
pub(crate) struct Evidence<'a> {
    pub finality: &'a StateProof,
    pub release: &'a StateProof,
    pub random_state: &'a StateProof,
    pub epoch_mix: &'a StateProof,
    pub roster: &'a StateProof,
    pub entries: &'a [RosterEntry],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct Holder {
    pub key_id: B32,
    pub pubkey: [u8; 48],
    pub count: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct First {
    pub network: B32,
    pub rule: u32,
    pub champion: B32,
    pub term: u32,
    pub trigger_slot: u64,
    pub trigger_epoch: u64,
    pub release_slot: u64,
    pub release_ms: u64,
    pub anchor_height: u64,
    pub anchor_root: B32,
    pub policy: Policy,
    pub draw_epoch: u64,
    pub draw_day: u32,
    pub draw_root: B32,
    pub mix: B32,
    pub table: B32,
    pub first_attempt_slot: u64,
    /// Exact sequence already committed by table. Repeated seats matter.
    pub seat_keys: Vec<B32>,
    pub holders: Vec<Holder>,
}

impl First {
    /// Attempts stay at zero. The table commits each key in
    /// seat order. A signature bitmap addresses each distinct key once.
    pub(crate) fn authority(&self) -> B32 {
        let mut rows = Vec::with_capacity(self.holders.len() * 82);
        for h in &self.holders {
            rows.extend(h.key_id);
            rows.extend(h.pubkey);
            rows.extend(h.count.to_be_bytes());
        }
        keccak256_parts(&[
            b"6529/champion/draw-authority/v1",
            &self.network,
            &self.rule.to_be_bytes(),
            &self.champion,
            &self.term.to_be_bytes(),
            &self.release_slot.to_be_bytes(),
            &self.release_ms.to_be_bytes(),
            &self.anchor_height.to_be_bytes(),
            &self.anchor_root,
            &self.policy.binding,
            &self.draw_epoch.to_be_bytes(),
            &self.draw_day.to_be_bytes(),
            &self.draw_root,
            &self.mix,
            &self.table,
            &0u32.to_be_bytes(),
            &self.policy.seats.to_be_bytes(),
            &self.policy.threshold.to_be_bytes(),
            &(self.holders.len() as u16).to_be_bytes(),
            &rows,
        ])
    }
}

/// A verified key may be read repeatedly. There is no fallback to the
/// current state for a missing historical value.
struct Rows<'a>(Vec<&'a StateProof>);
impl StateView for Rows<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.0
            .iter()
            .find(|p| p.proof.state_key.as_slice() == key)
            .map(|p| p.proof.value.clone())
            .ok_or(StateError::TooLarge)
    }
    fn range_counted(&self, _: &[u8], _: u64) -> Result<Entries, StateError> {
        Err(StateError::TooLarge)
    }
}

fn present(root: &B32, proof: &StateProof, key: &[u8]) -> Option<()> {
    if *root == ZERO32 || proof.header_version != HEADER_VERSION || proof.proof.state_key.as_slice() != key {
        return None;
    }
    let value = proof.proof.value.as_deref()?;
    check_entry(key, Some(value)).ok()?;
    proof.verify(root).ok()?;
    Some(())
}

fn slot(schedule: &Schedule, network: &B32, proof: &StateProof) -> Option<u64> {
    let f = &proof.fields;
    let slot = schedule.slot_at_ms(f.native_time)?;
    let rules = schedule.rules_at(slot)?;
    let entries = schedule.activated(slot);
    if f.network_id != *network
        || rules.network_id != *network
        || !rules.champion_keys()
        || rules.version != f.rule_version
        || entries.last()?.rule_version != f.rule_version
        || schedule_root(entries) != f.rule_schedule_root
        || schedule.slot_start_ms(slot)? != f.native_time
        || schedule.epoch(slot)? != f.epoch
    {
        return None;
    }
    Some(slot)
}

/// Calendar boundaries for the existing thirty-day term. Preparing a
/// replacement key does not start a new term. Neither position proves
/// that a key, an installation, or an action has been approved.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TermPhase {
    SwitchWindow,
    Current,
}

#[cfg(test)]
fn phase(released: u64, at: u64, term: u32) -> Option<TermPhase> {
    use chain_tx::champion_keys::{in_reach, term_of};
    if !in_reach(released, at, term) {
        return None;
    }
    let active = term_of(released, at)?;
    if active == term {
        Some(TermPhase::Current)
    } else if active.checked_add(1) == Some(term) {
        Some(TermPhase::SwitchWindow)
    } else {
        None
    }
}

#[cfg(test)]
impl First {
    /// Use the execution slot, never the timestamp of the last holder
    /// proof. An old signature cannot make a future key current.
    pub(crate) fn phase_at(&self, schedule: &Schedule, slot: u64) -> Option<TermPhase> {
        let rules = schedule.rules_at(slot)?;
        if slot < self.first_attempt_slot
            || !schedule.check().is_empty()
            || rules.network_id != self.network
            || rules.version != self.rule
        {
            return None;
        }
        phase(self.release_ms, schedule.slot_start_ms(slot)?, self.term)
    }
}

struct SeatInput<'a> {
    network: &'a B32,
    champion: &'a B32,
    term: u32,
    day: u32,
    mix: &'a B32,
}

#[cfg(test)]
fn table(
    network: &B32,
    champion: &B32,
    day: u32,
    mix: &B32,
    entries: &[RosterEntry],
    seats: u16,
    active: u64,
) -> Option<(B32, Vec<Holder>)> {
    let (digest, holders, _) = draw_table(SeatInput { network, champion, term: 0, day, mix }, entries, seats, active)?;
    Some((digest, holders))
}

// The historical draw counts seats. Two keys can belong to the same
// identity, and one key can hold several seats. Each key gets just one
// proof position. No current committee limit enters this calculation.
fn credit(holders: &mut BTreeMap<B32, Holder>, key: &RosterEntry) -> Option<()> {
    if holders.len() >= MAX_HOLDERS && !holders.contains_key(&key.key_id) {
        return None;
    }
    let holder = holders.entry(key.key_id).or_insert(Holder { key_id: key.key_id, pubkey: key.pubkey, count: 0 });
    if holder.pubkey != key.pubkey {
        return None;
    }
    holder.count = holder.count.checked_add(1)?;
    Some(())
}

#[cfg(test)]
fn draw_table(
    input: SeatInput<'_>,
    entries: &[RosterEntry],
    seats: u16,
    active: u64,
) -> Option<(B32, Vec<Holder>, Vec<B32>)> {
    let SeatInput { network, champion, term, day, mix } = input;
    if active == 0 || !(4..=MAX_DRAW_SEATS).contains(&seats) {
        return None;
    }
    let mut ends = Vec::new();
    let mut sum = 0u64;
    for e in entries.iter().filter(|e| e.active) {
        if e.weight == 0 || e.first || e.key_id == ZERO32 {
            return None;
        }
        sum = sum.checked_add(e.weight)?;
        ends.push((sum, e));
    }
    if sum != active {
        return None;
    }
    let mut keys = Vec::with_capacity(usize::from(seats));
    let mut holders = BTreeMap::<B32, Holder>::new();
    for j in 0..seats {
        let hash = Abi::tagged("6529.ChampionSeats.v1")
            .bytes32(network)
            .bytes32(champion)
            .uint(term.into())
            .uint(day.into())
            .bytes32(mix)
            .uint(j.into())
            .hash();
        // The remainder is below the roster's u64 active sum. Appending
        // one byte stays within u128, including for the maximum sum.
        let point = hash.iter().fold(0u128, |n, b| (n * 256 + u128::from(*b)) % u128::from(sum));
        let i = ends.partition_point(|(end, _)| u128::from(*end) <= point);
        let key = ends.get(i)?.1;
        keys.push(key.key_id);
        credit(&mut holders, key)?;
    }
    let digest = Abi::tagged("6529.ChampionSeatTable.v1")
        .bytes32(network)
        .bytes32(champion)
        .uint(term.into())
        .uint(day.into())
        .bytes32(mix)
        .hash_with_words(&keys);
    Some((digest, holders.into_values().collect(), keys))
}

/// The accepted parent comes from execution, never the proposal. The
/// proof of its Finality record names the only checkpoint used here.
/// An unrelated state at the same height cannot supply any of its keys.
#[cfg(test)]
pub(crate) fn first(
    schedule: &Schedule,
    parent: &B32,
    network: &B32,
    champion: &B32,
    policy: Policy,
    evidence: Evidence<'_>,
) -> Option<First> {
    first_at(schedule, parent, network, champion, policy, evidence, (None, None))
}

#[cfg(test)]
fn first_at(
    schedule: &Schedule,
    parent: &B32,
    network: &B32,
    champion: &B32,
    policy: Policy,
    evidence: Evidence<'_>,
    (renewal, checked): (Option<captured::Trigger>, Option<&issuance::Historical>),
) -> Option<First> {
    if *network == ZERO32
        || *champion == ZERO32
        || policy.binding == ZERO32
        || !(4..=MAX_DRAW_SEATS).contains(&policy.seats)
        || policy.threshold != policy.seats * 2 / 3 + 1
        || policy.threshold >= policy.seats
        || !schedule.check().is_empty()
    {
        return None;
    }
    let p = evidence.finality;
    present(parent, p, &keys::finality())?;
    let current_slot = slot(schedule, network, p)?;
    let rule = p.fields.rule_version;
    if !matches!(chain_tx::rules::joint_version(rule), 19 | 20) {
        return None;
    }
    let finality = typed::get::<Finality, _>(&Rows(vec![p]), &keys::finality()).ok()?.finalized;
    let anchor_root = finality.root;
    let historical = evidence.release;
    let release_key = keys::champion_release(champion);
    present(&anchor_root, historical, &release_key)?;
    let anchor_slot = slot(schedule, network, historical)?;
    let anchor_height = historical.fields.height;
    if finality.epoch >= p.fields.epoch
        || anchor_height >= p.fields.height
        || anchor_slot > schedule.epoch_first_slot(finality.epoch)?
        || anchor_slot >= current_slot
    {
        return None;
    }
    let release = typed::get::<ChampionRelease, _>(&Rows(vec![historical]), &release_key).ok()?;
    let release_slot = release.slot;
    let release_ms = release.time_ms;
    if schedule.slot_start_ms(release_slot)? != release_ms
        || release_slot > anchor_slot
        || !schedule.rules_at(release_slot)?.champion_keys()
    {
        return None;
    }

    // Term 0 starts at release. For later terms, only a transition
    // witnessed by the retained branch can supply the triggering block.
    let (term, trigger_slot) = renewal.map(captured::Trigger::parts).unwrap_or((0, release_slot));
    if trigger_slot > anchor_slot || (term > 0 && trigger_slot <= release_slot) {
        return None;
    }
    let trigger_epoch = schedule.epoch(trigger_slot)?;
    let draw_epoch = trigger_epoch.checked_add(2)?;
    let draw_slot = schedule.epoch_first_slot(draw_epoch)?;
    let draw_day = u32::try_from(schedule.cycle_day(draw_slot)?).ok()?;
    let first_attempt_slot = schedule.epoch_first_slot(draw_epoch.checked_add(3)?)?;
    if anchor_slot < schedule.epoch_first_slot(draw_epoch.checked_add(1)?)? || current_slot < first_attempt_slot {
        return None;
    }

    let state = evidence.random_state;
    let mix_proof = evidence.epoch_mix;
    let record = evidence.roster;
    for (proof, key) in [
        (state, &keys::randao_state()[..]),
        (mix_proof, &keys::randao_mix(draw_epoch)[..]),
        (record, &keys::roster(draw_day)[..]),
    ] {
        if proof.header_fields_hash != historical.header_fields_hash || proof.fields != historical.fields {
            return None;
        }
        present(&anchor_root, proof, key)?;
    }
    let view = Rows(vec![state, mix_proof, record]);
    let random = randao::state(&view).ok()?;
    // seed_mix can return the most recent mix for an unfinished epoch.
    // Here the exact epoch's recorded mix must still be available.
    if random.last_epoch != historical.fields.epoch
        || random.oldest_epoch > draw_epoch
        || random.last_epoch <= draw_epoch
    {
        return None;
    }
    let mix = seed_mix(&view, draw_epoch.checked_add(2)?).ok()?;
    let roster = typed::get::<Roster, _>(&view, &keys::roster(draw_day)).ok()?;
    let entries = evidence.entries;
    if roster.keys == 0
        || roster.x == 0
        || roster.roster_root == ZERO32
        || roster.keys > u32::from(schedule.rules_at(draw_slot)?.max_roster_keys)
        || usize::try_from(roster.keys).ok()? != entries.len()
    {
        return None;
    }
    if let Some(checked) = checked {
        if !checked.matches(draw_day, &roster, entries) {
            return None;
        }
    } else {
        verify_list(draw_day, &roster, entries).ok()?;
    }
    let seed = SeatInput { network, champion, term, day: draw_day, mix: &mix };
    let (table, holders, seat_keys) = draw_table(seed, entries, policy.seats, roster.x)?;
    Some(First {
        network: *network,
        rule,
        champion: *champion,
        term,
        trigger_slot,
        trigger_epoch,
        release_slot,
        release_ms,
        anchor_height,
        anchor_root,
        policy,
        draw_epoch,
        draw_day,
        draw_root: roster.roster_root,
        mix,
        table,
        first_attempt_slot,
        seat_keys,
        holders,
    })
}

/// Reopen an already selected first draw as finality advances. The
/// caller supplies a retained view of the accepted branch independently
/// of the certificate. Neither this reader nor the certificate chooses
/// the live parent. Missing rows require retention or replay.
pub(crate) mod captured {
    use super::*;
    use crate::handlers::standing::follow::{retained::View, Checkpoint, History};

    #[cfg(test)]
    #[derive(Clone, Copy)]
    pub(crate) struct Anchor {
        pub height: u64,
        pub root: B32,
        pub authority: B32,
        /// A hint for locating the original proof. It confers no authority.
        pub witness_height: u64,
    }

    // The FFG checkpoint names the accepted block at, or immediately
    // before, the epoch boundary. Empty slots do not change that block.
    // The caller authenticates the state proof before this lookup.
    fn point(schedule: &Schedule, view: &View<'_>, parent: &B32, witness: &StateProof) -> Option<(u64, Checkpoint)> {
        let fin = typed::get::<Finality, _>(&Rows(vec![witness]), &keys::finality()).ok()?.finalized;
        if fin.epoch >= witness.fields.epoch || fin.root == ZERO32 {
            return None;
        }
        let time = schedule.slot_start_ms(schedule.epoch_first_slot(fin.epoch)?)?;
        let height = view.height_at_or_before(parent, time)?;
        let at = view.checkpoint(parent, height)?;
        (height < witness.fields.height && at.root == fin.root).then_some((fin.epoch, at))
    }

    /// Locate the first accepted state proving this exact draw checkpoint,
    /// at or after the first attempt and strictly before inclusion. Search
    /// accepted heights, not slots, so skipped periods never become records.
    pub(crate) fn witness(
        view: &View<'_>,
        parent: Checkpoint,
        anchor_height: u64,
        anchor_root: &B32,
        draw_epoch: u64,
        inclusion: u64,
    ) -> Option<u64> {
        let s = view.accepted_schedule();
        let root = &parent.root;
        let anchor = view.checkpoint(root, anchor_height)?;
        if anchor.root != *anchor_root
            || anchor.network != parent.network
            || view.checkpoint(root, parent.height)? != parent
            || anchor_height >= inclusion
        {
            return None;
        }
        let tip = s.slot_at_ms(parent.time_ms)?;
        let floor = s.epoch_first_slot(draw_epoch.checked_add(3)?)?;
        let first = s.slot_start_ms(floor.max(s.activated(tip).last()?.activation_slot))?;
        let mut lo = view.height_at_or_before(root, first.checked_sub(1)?)?.max(anchor_height).checked_add(1)?;
        let mut hi = parent.height.min(inclusion.checked_sub(1)?);
        if lo > hi {
            return None;
        }
        let read = |height| {
            let at = view.checkpoint(root, height)?;
            let row = view.proof(&at, &keys::finality())?;
            present(&at.root, &row, &keys::finality())?;
            slot(s, &parent.network, &row)?;
            if row.fields.height != height
                || row.fields.native_time != at.time_ms
                || row.fields.rule_version != at.rule_version
            {
                return None;
            }
            Some(point(s, view, root, &row)?.1)
        };
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            if read(mid)?.height < anchor_height {
                lo = mid.checked_add(1)?;
            } else {
                hi = mid;
            }
        }
        (read(lo)? == anchor).then_some(lo)
    }

    // A caller cannot choose a slot or a fallback current roster.
    // Only the two consecutive accepted heights spanning a switch
    // produce this value. Empty slots can legitimately lie between them.
    #[cfg(test)]
    pub(super) struct Trigger {
        term: u32,
        slot: u64,
    }

    #[cfg(test)]
    impl Trigger {
        pub(super) fn parts(self) -> (u32, u64) {
            (self.term, self.slot)
        }
    }

    #[cfg(test)]
    fn crossing(
        schedule: &Schedule,
        view: &View<'_>,
        parent: &B32,
        anchor: Checkpoint,
        release: &StateProof,
        released: u64,
        term: u32,
    ) -> Option<Trigger> {
        use chain_tx::{
            champion_keys::{switch_opens, term_start},
            champions::DAY_MS,
        };
        let previous = term.checked_sub(1)?;
        term.checked_add(1)?; // The following revision must fit.
        let opens = switch_opens(released, previous)?;
        let until = term_start(released, term)?.checked_add(7 * DAY_MS)?;
        let h = view.height_at_or_before(parent, opens.checked_sub(1)?)?;
        let before = view.checkpoint(parent, h)?;
        let after = view.checkpoint(parent, h.checked_add(1)?)?;
        if before.height.checked_add(1)? != after.height
            || after.height > anchor.height
            || before.time_ms < released
            || before.time_ms >= opens
            || after.time_ms < opens
            || phase(released, before.time_ms, term).is_some()
            || phase(released, after.time_ms, term).is_none()
        {
            return None;
        }
        // If the first observed block is already due for a redraw,
        // attempt zero is ambiguous. This does not shorten the term of
        // a key approved on an earlier draw.
        if after.time_ms >= until {
            return None;
        }
        let key = &release.proof.state_key;
        let at = |p: Checkpoint| {
            if p.network != anchor.network {
                return None;
            }
            let proof = view.proof(&p, key)?;
            present(&p.root, &proof, key)?;
            if proof.proof.value != release.proof.value
                || proof.fields.height != p.height
                || proof.fields.native_time != p.time_ms
                || proof.fields.rule_version != p.rule_version
            {
                return None;
            }
            slot(schedule, &p.network, &proof)
        };
        let prior_slot = at(before)?;
        let trigger = at(after)?;
        if trigger <= prior_slot {
            return None;
        }
        Some(Trigger { term, slot: trigger })
    }

    /// An accepted state naming the finalized draw point. These slots
    /// identify evidence only. The verifier compares the actual statement
    /// and checks authorization of the term key and action independently.
    #[cfg(test)]
    #[derive(Clone, Copy)]
    pub(crate) struct Request {
        pub term: u32,
        pub witness_height: u64,
    }

    #[cfg(test)]
    #[derive(Clone, Copy)]
    pub(crate) struct Renewal {
        pub term: u32,
        pub trigger_slot: u64,
        pub trigger_epoch: u64,
        pub anchor: Anchor,
    }

    /// Observe the first draw of a later term before endorsements exist.
    /// This returns facts only, never a certified key.
    #[cfg(test)]
    pub(crate) fn renewal(
        schedule: &Schedule,
        view: &View<'_>,
        parent: Checkpoint,
        champion: &B32,
        policy: Policy,
        request: Request,
        entries: &[RosterEntry],
    ) -> Option<First> {
        if request.term == 0 {
            return None;
        }
        selected(schedule, view, parent, champion, policy, request, (entries, None))
    }

    #[cfg(test)]
    fn verify_bound(draw: First, bound: Anchor) -> Option<First> {
        if bound.root == ZERO32
            || bound.authority == ZERO32
            || draw.anchor_height != bound.height
            || draw.anchor_root != bound.root
            || draw.authority() != bound.authority
        {
            return None;
        }
        Some(draw)
    }

    /// Recheck the immutable term, original trigger, roster and anchor.
    /// The statement signs both trigger fields, including when two
    /// possible slots would share a single epoch.
    #[cfg(test)]
    pub(crate) fn reopen_renewal(
        schedule: &Schedule,
        view: &View<'_>,
        parent: Checkpoint,
        champion: &B32,
        policy: Policy,
        claim: Renewal,
        entries: &[RosterEntry],
    ) -> Option<First> {
        let request = Request { term: claim.term, witness_height: claim.anchor.witness_height };
        let draw = renewal(schedule, view, parent, champion, policy, request, entries)?;
        if draw.term != claim.term
            || draw.trigger_slot != claim.trigger_slot
            || draw.trigger_epoch != claim.trigger_epoch
        {
            return None;
        }
        verify_bound(draw, claim.anchor)
    }

    /// The original first draw remains a term-zero-only API.
    #[cfg(test)]
    pub(crate) fn reopen(
        schedule: &Schedule,
        view: &View<'_>,
        parent: Checkpoint,
        champion: &B32,
        policy: Policy,
        bound: Anchor,
        entries: &[RosterEntry],
    ) -> Option<First> {
        let request = Request { term: 0, witness_height: bound.witness_height };
        let draw = selected(schedule, view, parent, champion, policy, request, (entries, None))?;
        verify_bound(draw, bound)
    }

    #[cfg(test)]
    pub(super) fn selected_verified(
        schedule: &Schedule,
        view: &View<'_>,
        parent: Checkpoint,
        champion: &B32,
        policy: Policy,
        claim: Renewal,
        checked: &issuance::Historical,
    ) -> Option<First> {
        let request = Request { term: claim.term, witness_height: claim.anchor.witness_height };
        let draw = selected(schedule, view, parent, champion, policy, request, (checked.entries(), Some(checked)))?;
        if draw.trigger_slot != claim.trigger_slot || draw.trigger_epoch != claim.trigger_epoch {
            return None;
        }
        verify_bound(draw, claim.anchor)
    }

    #[cfg(test)]
    fn selected(
        schedule: &Schedule,
        view: &View<'_>,
        parent: Checkpoint,
        champion: &B32,
        policy: Policy,
        request: Request,
        (entries, checked): (&[RosterEntry], Option<&issuance::Historical>),
    ) -> Option<First> {
        let head = &parent.root;
        if view.checkpoint(head, parent.height)? != parent || request.witness_height > parent.height {
            return None;
        }
        let source = view.checkpoint(head, request.witness_height)?;
        if source.network != parent.network || source.rule_version != parent.rule_version {
            return None;
        }
        let now = view.proof(&parent, &keys::finality())?;
        present(head, &now, &keys::finality())?;
        slot(schedule, &parent.network, &now)?;
        let (latest_epoch, latest) = point(schedule, view, head, &now)?;
        let finality = view.proof(&source, &keys::finality())?;
        present(&source.root, &finality, &keys::finality())?;
        slot(schedule, &source.network, &finality)?;
        let (original_epoch, anchor) = point(schedule, view, head, &finality)?;
        if latest_epoch < original_epoch || latest.height < anchor.height || anchor.height >= source.height {
            return None;
        }
        let release_key = keys::champion_release(champion);
        let release = view.proof(&anchor, &release_key)?;
        present(&anchor.root, &release, &release_key)?;
        let original = typed::get::<ChampionRelease, _>(&Rows(vec![&release]), &release_key).ok()?;
        let origin = if request.term == 0 {
            None
        } else {
            Some(crossing(schedule, view, head, anchor, &release, original.time_ms, request.term)?)
        };
        let trigger = origin.as_ref().map_or(original.slot, |start| start.slot);
        let epoch = schedule.epoch(trigger)?.checked_add(2)?;
        let day = u32::try_from(schedule.cycle_day(schedule.epoch_first_slot(epoch)?)?).ok()?;
        let random_state = view.proof(&anchor, &keys::randao_state())?;
        let epoch_mix = view.proof(&anchor, &keys::randao_mix(epoch))?;
        let roster = view.proof(&anchor, &keys::roster(day))?;
        let input = Evidence {
            finality: &finality,
            release: &release,
            random_state: &random_state,
            epoch_mix: &epoch_mix,
            roster: &roster,
            entries,
        };
        let draw = first_at(schedule, &source.root, &parent.network, champion, policy, input, (origin, checked))?;
        if draw.term != request.term || draw.anchor_height != anchor.height || draw.anchor_root != anchor.root {
            return None;
        }
        Some(draw)
    }
}

// The key certificate cannot select its own approving committee.
// Retain the original verified entries with the exact statement and
// executor parent. A view from a sibling or a subsequent parent must
// reacquire the evidence before trying to admit an action.
pub(crate) use issuance::IssuedPolicy;

pub(crate) mod issuance {
    pub(crate) mod joint;
    use super::*;
    #[cfg(test)]
    use crate::consensus::RosterStore;
    #[cfg(test)]
    use crate::handlers::standing::follow::retained::View;
    use crate::handlers::standing::follow::{Checkpoint, History};

    pub(crate) struct IssuedPolicy {
        parent: Checkpoint,
        source: B32,
        #[cfg(test)]
        policy: Policy,
        witness: u64,
        entries: Vec<RosterEntry>,
        draw: First,
    }

    impl IssuedPolicy {
        pub(crate) fn draw(&self) -> &First {
            &self.draw
        }
        pub(crate) fn matches(&self, parent: Checkpoint, source: &B32) -> bool {
            self.parent == parent && self.source == *source && *source != ZERO32
        }
        #[cfg(test)]
        pub(crate) fn policy(&self) -> Policy {
            self.policy
        }
        pub(crate) fn witness_height(&self) -> u64 {
            self.witness
        }
        pub(crate) fn entries(&self) -> &[RosterEntry] {
            &self.entries
        }
    }

    // A local archive failure must stop execution, even when a candidate
    // also contains an invalid claim. Only ask for a list after proving the
    // requested root and day against the selected branch's Roster record.
    #[cfg(test)]
    pub(super) struct Historical {
        day: u32,
        record: Roster,
        entries: Vec<RosterEntry>,
    }
    #[cfg(test)]
    impl Historical {
        pub(super) fn entries(&self) -> &[RosterEntry] {
            &self.entries
        }
        pub(super) fn matches(&self, day: u32, record: &Roster, entries: &[RosterEntry]) -> bool {
            self.day == day && self.record == *record && std::ptr::eq(self.entries(), entries)
        }
    }
    #[cfg(test)]
    pub(crate) struct Acquisition<'a> {
        pub store: &'a dyn RosterStore,
        pub error: Option<crate::error::ExecError>,
    }
    #[cfg(test)]
    impl Acquisition<'_> {
        fn checked(&self, day: u32, record: Roster) -> Result<Historical, crate::error::ExecError> {
            let root = &record.roster_root;
            if self.store.len(day, root)? != Some(record.keys) {
                return Err(crate::error::ExecError::Invariant("missing or incomplete retained Champion roster"));
            }
            let mut entries = Vec::with_capacity(record.keys as usize);
            for i in 0..record.keys {
                entries.push(self.store.entry(day, root, i)?);
            }
            verify_list(day, &record, &entries)?;
            Ok(Historical { day, record, entries })
        }
    }

    // The retained producer supplies a full list. A claimed key count or
    // a current committee is never an allocation bound or an authority.
    #[cfg(test)]
    fn historical(
        schedule: &Schedule,
        view: &View<'_>,
        parent: Checkpoint,
        rosters: &mut Acquisition<'_>,
        point: captured::Anchor,
        (epoch, day): (u64, u32),
        expected: &B32,
    ) -> Option<Historical> {
        if view.checkpoint(&parent.root, parent.height)? != parent
            || *expected == ZERO32
            || point.height >= point.witness_height
            || point.witness_height > parent.height
        {
            return None;
        }
        let anchor = view.checkpoint(&parent.root, point.height)?;
        if anchor.root != point.root || anchor.network != parent.network {
            return None;
        }
        let draw_slot = schedule.epoch_first_slot(epoch)?;
        if schedule.cycle_day(draw_slot)? != u64::from(day) {
            return None;
        }
        let key = keys::roster(day);
        let proof = view.proof(&anchor, &key)?;
        present(&anchor.root, &proof, &key)?;
        if slot(schedule, &parent.network, &proof)? < draw_slot {
            return None;
        }
        let record = typed::get::<Roster, _>(&Rows(vec![&proof]), &key).ok()?;
        let limit = u32::from(schedule.rules_at(draw_slot)?.max_roster_keys);
        if record.keys == 0 || record.keys > limit || record.x == 0 || record.roster_root != *expected {
            return None;
        }
        match rosters.checked(day, record) {
            Ok(rows) => Some(rows),
            Err(e) => {
                rosters.error = Some(e);
                None
            }
        }
    }

    // Compare a policy proposed for 1136 only. The domain fixes the seat
    // assignment and holder order. Each floor uses a big-endian
    // u16 hour and seat count. The last two words give hours after
    // term start to the first redraw, then hours between new draws. Neither 1112 membership nor 1113 is derived.
    pub(crate) fn proposed(schedule: &Schedule, parent: Checkpoint, trigger: u64, epoch: u64) -> Option<Policy> {
        use chain_tx::champion_keys::{CHAMPION_SWITCH_MS, CHAMPION_TERM_MS, LIST_WINDOW_SLOTS};
        if !schedule.check().is_empty()
            || parent.root == ZERO32
            || !matches!(joint_version(parent.rule_version), 19 | 20)
            || schedule.epoch(trigger)?.checked_add(2)? != epoch
        {
            return None;
        }
        let draw = schedule.epoch_first_slot(epoch)?;
        let first = schedule.epoch_first_slot(epoch.checked_add(3)?)?;
        let tip = schedule.slot_at_ms(parent.time_ms)?;
        if first > tip
            || schedule.slot_start_ms(tip)? != parent.time_ms
            || schedule.rules_at(tip)?.version != parent.rule_version
        {
            return None;
        }
        for at in [trigger, draw, first, tip] {
            let r = schedule.rules_at(at)?;
            if r.network_id != parent.network || !r.champion_keys() {
                return None;
            }
        }
        let (seats, threshold) = PROFILE;
        let mut floors = Vec::new();
        for (h, v) in STEPS {
            floors.extend(h.to_be_bytes());
            floors.extend(scaled(v).to_be_bytes());
        }
        floors.extend(168u16.to_be_bytes());
        floors.extend(24u16.to_be_bytes());
        let binding=keccak256_parts(&[
            b"6529/champion/draw-policy/v1",&0x1136u16.to_be_bytes(),&parent.network,&parent.rule_version.to_be_bytes(),
            &schedule_root(schedule.activated(trigger)),&schedule_root(schedule.activated(draw)),
            &schedule_root(schedule.activated(first)),&schedule_root(schedule.activated(tip)),
            &CHAMPION_TERM_MS.to_be_bytes(),&CHAMPION_SWITCH_MS.to_be_bytes(),&LIST_WINDOW_SLOTS.to_be_bytes(),
            &seats.to_be_bytes(),&threshold.to_be_bytes(),&floors,
            b"6529.ChampionSeats.v1/active-tdh/with-replacement/key-id-asc/count-seats/attempt-0/floors-from-release-or-switch/cap-from-term",
        ]);
        Some(Policy { binding, seats, threshold })
    }

    // A counted ballot also checks that the principal number space agrees
    // with the completed import. Use a fixed synthetic cut on that clock.
    #[cfg(feature = "test-clock")]
    pub(crate) fn counted_schedule() -> &'static Schedule {
        static COUNTED: std::sync::OnceLock<Schedule> = std::sync::OnceLock::new();
        COUNTED.get_or_init(|| {
            let cut = chain_tx::hash::keccak256(b"6529 synthetic numbered Champion identities");
            let waves = chain_tx::hash::keccak256(b"6529 synthetic Champion waves");
            with_files(cut, waves)
        })
    }

    #[cfg(feature = "test-clock")]
    pub(crate) fn with_files(cut: B32, waves: B32) -> Schedule {
        use chain_tx::{
            actions,
            schedule::{rule_entry_with_import, Entry},
        };
        let first = actions::clock_genesis();
        let ordinary = actions::calendar(&first);
        let mut rows = ordinary.entries().to_vec();
        let before = Schedule::action_clock(rows[..5].to_vec());
        rows[5] = rule_entry_with_import(&before, 6, Some(first.issuance_start_day + 5), cut).unwrap();
        for (i, row) in rows.iter_mut().enumerate().skip(6) {
            if let Some((_, value)) =
                row.params.iter_mut().find(|(k, _)| *k == chain_tx::params::WAVES_IMPORT_FILE_HASH)
            {
                *value = waves.to_vec();
            }
            if let Some((_, value)) = row.params.iter_mut().find(|(k, _)| *k == chain_tx::params::IMPORT_FILE_HASH) {
                *value = cut.to_vec();
            }
            *row = Entry::new(i as u32 + 1, row.params.clone(), row.activation_slot, row.activation_time_ms);
        }
        let counted = Schedule::action_clock(rows);
        assert!(counted.check().is_empty(), "{:?}", counted.check());
        counted
    }

    // Admit only complete, independently reconstructed trial calendars.
    #[cfg(feature = "test-clock")]
    fn rehearsal(schedule: &Schedule, slot: u64) -> bool {
        use chain_tx::actions;
        static EXPECTED: std::sync::OnceLock<Schedule> = std::sync::OnceLock::new();
        let exact = EXPECTED.get_or_init(|| actions::calendar(&actions::clock_genesis()));
        static STORE: std::sync::OnceLock<Schedule> = std::sync::OnceLock::new();
        (schedule.entries() == exact.entries()
            || schedule.entries() == counted_schedule().entries()
            || schedule.entries()
                == crate::handlers::champion_governance::clock_drafts::imports::files().clock.entries()
            || (schedule.rules_at(slot).is_some_and(actions::store_profile)
                && schedule.entries() == STORE.get_or_init(actions::store_calendar).entries()))
            && schedule.rules_at(slot).is_some_and(actions::active)
            && schedule.check().is_empty()
    }

    // The selected Network schedule authenticates activation. A grant has
    // no say in when a rule starts. Pin the carried prefix, parameter
    // commitment and profile independently of every statement version.
    fn registered(schedule: &Schedule, slot: u64) -> Option<()> {
        use chain_tx::{
            champion_keys::{CHAMPION_SWITCH_MS, CHAMPION_TERM_MS, LIST_WINDOW_SLOTS},
            ids::NETWORK_ID_CHAIN_1,
            schedule::{decode_schedule_file, Entry},
            versions,
        };
        let active = schedule.activated(slot);
        let last = active.last()?;
        let rules = schedule.rules_at(slot)?;
        #[cfg(feature = "test-clock")]
        if rehearsal(schedule, slot) {
            return Some(());
        }
        if rules.network_id != NETWORK_ID_CHAIN_1
            || !matches!(rules.joint_version(), 19 | 20)
            || !rules.champion_keys()
            || last.rule_version != rules.version
            || slot < last.activation_slot
            || (CHAMPION_TERM_MS, CHAMPION_SWITCH_MS, LIST_WINDOW_SLOTS) != (2_592_000_000, 259_200_000, 30)
        {
            return None;
        }
        let original = decode_schedule_file(include_bytes!("../../../../chain-node/release/schedule.bin")).ok()?;
        let prefix = original.get(..18)?;
        if active.get(..18)? != prefix
            || active.len() != rules.version as usize
            || !prefix.iter().zip(1u32..=18).all(|(e, v)| e.rule_version == v)
        {
            return None;
        }
        for (row, version) in active[18..].iter().zip(19u32..=rules.version) {
            if let Some(params) = versions::entry_params(version) {
                let pinned = Entry::new(version, params, row.activation_slot, row.activation_time_ms);
                if *row != pinned {
                    return None;
                }
            } else {
                // A switch has no static Version row. Its dated values
                // must be the exact shipped switch for this network.
                if version != chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION
                    || !versions::SWITCH_SCHEDULABLE
                    || original.get((version - 1) as usize) != Some(row)
                    || rules.currency_asset != chain_tx::ids::asset_6529()
                    || rules.min_tx_rule_version != version
                    || u64::from(rules.issuance_start_day) != row.activation_time_ms / 86_400_000
                    || !schedule.check().is_empty()
                {
                    return None;
                }
            }
        }
        Some(())
    }

    // Match the schedule at issuance, even after finality has advanced.
    // Only the original 1136 first-attempt policy is registered here.
    // This does not authorize a grant, a re-share or an action.
    fn trusted_policy(s: &Schedule, p: Checkpoint, trigger: u64, epoch: u64) -> Option<Policy> {
        let tip = s.slot_at_ms(p.time_ms)?;
        let network = chain_tx::ids::NETWORK_ID_CHAIN_1;
        #[cfg(feature = "test-clock")]
        let network = if rehearsal(s, tip) { chain_tx::actions::NET } else { network };
        if !matches!(joint_version(p.rule_version), 19 | 20) || p.network != network || p.height == 0 || trigger > tip {
            return None;
        }
        registered(s, tip)?;
        registered(s, trigger)?;
        let value = proposed(s, p, trigger, epoch)?;
        ((value.seats, value.threshold) == PROFILE && value.binding != ZERO32).then_some(value)
    }

    // A compact V3 approval attests to setup. The previous independent
    // profile still fixes the draw, term clock and generation floors.
    // A generation floor is never the vote threshold. This policy is
    // distinct from accepting the same fields under the earlier V3 rule.
    fn certificate_profile(s: &Schedule, p: Checkpoint, trigger: u64, epoch: u64) -> Option<Policy> {
        let base = trusted_policy(s, p, trigger, epoch)?;
        let binding = keccak256_parts(&[
            b"6529/champion/setup-certificate-policy/v1",
            &base.binding,
            &0x1112u16.to_be_bytes(),
            &0x1103u16.to_be_bytes(),
            &[3],
            &0u32.to_be_bytes(),
            &base.seats.to_be_bytes(),
            &base.threshold.to_be_bytes(),
            b"checked-setup/draw-and-previous-on-renewal/separate-action",
        ]);
        (binding != ZERO32 && binding != base.binding).then_some(Policy { binding, ..base })
    }

    // A plausible future row in a caller's schedule is insufficient.
    // Only the shipped, non-dormant activation can authorize this profile.
    fn certificate_carried(s: &Schedule, p: Checkpoint) -> Option<()> {
        use chain_tx::{schedule::decode_schedule_file, versions};
        #[cfg(feature = "test-clock")]
        {
            let slot = s.slot_at_ms(p.time_ms)?;
            if rehearsal(s, slot) {
                let rules = s.rules_at(slot)?;
                return (p.network == rules.network_id && p.rule_version == rules.version).then_some(());
            }
        }
        if !matches!(joint_version(p.rule_version), 19 | 20)
            || (19..=p.rule_version).any(versions::dormant)
            || !s.check().is_empty()
        {
            return None;
        }
        let carried = decode_schedule_file(include_bytes!("../../../../chain-node/release/schedule.bin")).ok()?;
        let tip = s.slot_at_ms(p.time_ms)?;
        registered(s, tip)?;
        (carried.get(..p.rule_version as usize)? == s.activated(tip)).then_some(())
    }

    fn trusted_certificate(s: &Schedule, p: Checkpoint, trigger: u64, epoch: u64) -> Option<Policy> {
        certificate_carried(s, p)?;
        certificate_profile(s, p, trigger, epoch)
    }

    // Apply only to a separately reopened draw at this executor parent.
    // This comparison does not establish ancestry, assign a key, certify
    // committee approval, or decide whether a term may sign an action.
    fn matches_profile(s: &Schedule, p: Checkpoint, d: &First, expected: Policy) -> Option<()> {
        if d.policy!=expected || d.network!=p.network || d.rule!=p.rule_version
            || d.champion==ZERO32 || d.anchor_root==ZERO32 || d.anchor_height==0
            || d.anchor_height>=p.height || d.draw_root==ZERO32
            || (d.policy.seats,d.policy.threshold)!=PROFILE
            || d.seat_keys.len()!=JOINT_SEATS || !(1..=JOINT_SEATS).contains(&d.holders.len())
            // The same trigger may be a redraw. Bind the term to the exact
            // ordered table, rather than inferring it from the trigger.
            || d.table!=Abi::tagged("6529.ChampionSeatTable.v1").bytes32(&d.network)
                .bytes32(&d.champion).uint(d.term.into()).uint(d.draw_day.into())
                .bytes32(&d.mix).hash_with_words(&d.seat_keys)
            || d.trigger_epoch!=s.epoch(d.trigger_slot)?
            || d.draw_epoch!=d.trigger_epoch.checked_add(2)?
            || s.cycle_day(s.epoch_first_slot(d.draw_epoch)?)?!=u64::from(d.draw_day)
            || d.first_attempt_slot!=s.epoch_first_slot(d.draw_epoch.checked_add(3)?)?
            || s.slot_start_ms(d.release_slot)?!=d.release_ms
            || registered(s,d.release_slot).is_none() || registered(s,d.first_attempt_slot).is_none()
            || d.trigger_slot<d.release_slot || (d.term>0 && d.trigger_slot==d.release_slot)
            || !chain_tx::champion_keys::in_reach(d.release_ms,s.slot_start_ms(d.trigger_slot)?,d.term)
        {
            return None;
        }
        Some(())
    }

    pub(crate) fn is_certificate_policy(s: &Schedule, p: Checkpoint, d: &First) -> bool {
        trusted_certificate(s, p, d.trigger_slot, d.draw_epoch)
            .and_then(|expected| matches_profile(s, p, d, expected))
            .is_some()
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::error::ExecError;

        struct List(u32, B32, Vec<RosterEntry>);
        impl RosterStore for List {
            fn len(&self, day: u32, root: &B32) -> Result<Option<u32>, ExecError> {
                if day != self.0 {
                    return Err(ExecError::Invariant("wrong historical day"));
                }
                Ok((*root == self.1).then_some(self.2.len() as u32))
            }
            fn entry(&self, day: u32, root: &B32, i: u32) -> Result<RosterEntry, ExecError> {
                if day != self.0 {
                    return Err(ExecError::Invariant("wrong historical day"));
                }
                assert_eq!(root, &self.1);
                self.2.get(i as usize).copied().ok_or(ExecError::Invariant("missing historical row"))
            }
        }

        fn with_clock(f: impl FnOnce(&Schedule, Checkpoint)) {
            // Reuse only the selected synthetic clock and parent.
            let a = [[1; 48], [2; 48], [3; 48], [4; 48], [5; 48]];
            let b = [[6; 48], [7; 48], [8; 48], [9; 48], [10; 48]];
            with_renewal(&a, &b, |fixture| f(fixture.schedule, fixture.parent));
        }

        // These cases check policy and source separation only. Holder
        // credits here are synthetic inputs to First::authority, never
        // used as a roster source or to authorize a key or a payment.
        fn draw(s: &Schedule, p: Checkpoint, term: u32, count: u8) -> First {
            use chain_tx::champion_keys::switch_opens;
            let release_slot = s.activated(s.slot_at_ms(p.time_ms).unwrap()).last().unwrap().activation_slot;
            let release_ms = s.slot_start_ms(release_slot).unwrap();
            let trigger_slot = if term == 0 {
                release_slot
            } else {
                let ms = switch_opens(release_ms, term - 1).unwrap();
                let slot = s.slot_at_ms(ms).unwrap();
                slot + u64::from(s.slot_start_ms(slot).unwrap() != ms)
            };
            let trigger_epoch = s.epoch(trigger_slot).unwrap();
            let draw_epoch = trigger_epoch + 2;
            let draw_day = u32::try_from(s.cycle_day(s.epoch_first_slot(draw_epoch).unwrap()).unwrap()).unwrap();
            let first_attempt_slot = s.epoch_first_slot(draw_epoch + 3).unwrap();
            let policy = certificate_profile(s, p, trigger_slot, draw_epoch).unwrap();
            let holders: Vec<_> = (1..=count)
                .map(|i| Holder {
                    key_id: [i; 32],
                    pubkey: [i; 48],
                    count: if i == 1 { PROFILE.0 + 1 - u16::from(count) } else { 1 },
                })
                .collect();
            let seat_keys: Vec<_> = holders.iter().flat_map(|h| (0..h.count).map(move |_| h.key_id)).collect();
            let champion = [61; 32];
            let mix = [70; 32];
            let table = Abi::tagged("6529.ChampionSeatTable.v1")
                .bytes32(&p.network)
                .bytes32(&champion)
                .uint(term.into())
                .uint(draw_day.into())
                .bytes32(&mix)
                .hash_with_words(&seat_keys);
            First {
                network: p.network,
                rule: p.rule_version,
                champion,
                term,
                trigger_slot,
                trigger_epoch,
                release_slot,
                release_ms,
                anchor_height: p.height - 1,
                anchor_root: [73; 32],
                policy,
                draw_epoch,
                draw_day,
                draw_root: [74; 32],
                mix,
                table,
                first_attempt_slot,
                seat_keys,
                holders,
            }
        }

        #[test]
        fn certificate_changes_only_policy_and_authority_on_the_same_draw() {
            with_clock(|s, p| {
                for term in [0, 1] {
                    let d = draw(s, p, term, 32);
                    let base = trusted_policy(s, p, d.trigger_slot, d.draw_epoch).unwrap();
                    let legacy = First { policy: base, ..d.clone() };
                    assert_ne!(base.binding, d.policy.binding);
                    assert_ne!(legacy.authority(), d.authority());
                    assert_eq!(legacy.table, d.table);
                    assert_eq!(legacy.seat_keys, d.seat_keys);
                    assert!(matches_profile(s, p, &legacy, d.policy).is_none());
                    assert!(matches_profile(s, p, &d, base).is_none());
                    assert!(matches_profile(s, p, &d, d.policy).is_some());
                    assert!(!is_certificate_policy(s, p, &legacy));
                }
            });
        }

        #[test]
        fn certificate_domain_is_exact_and_distinguishes_both_operation_codes() {
            with_clock(|s, p| {
                let d = draw(s, p, 0, 1);
                let base = trusted_policy(s, p, d.trigger_slot, d.draw_epoch).unwrap();
                let mut bytes = b"6529/champion/setup-certificate-policy/v1".to_vec();
                bytes.extend(base.binding);
                let codes = bytes.len();
                bytes.extend([0x11, 0x12, 0x11, 0x03, 3, 0, 0, 0, 0, 0, 32, 0, 22]);
                bytes.extend(b"checked-setup/draw-and-previous-on-renewal/separate-action");
                assert_eq!(keccak256_parts(&[&bytes]), d.policy.binding);
                for i in
                    [0, codes - 1, codes + 1, codes + 3, codes + 4, codes + 8, codes + 10, codes + 12, bytes.len() - 1]
                {
                    let mut other = bytes.clone();
                    other[i] ^= 1;
                    assert_ne!(keccak256_parts(&[&other]), d.policy.binding);
                }
            });
        }

        #[test]
        fn certificate_keeps_a_32_seat_profile_across_holder_counts() {
            with_clock(|s, p| {
                for n in [1, 15, 16, 17, 31, 32] {
                    let d = draw(s, p, 0, n);
                    assert_eq!((d.seat_keys.len(), d.holders.len()), (32, usize::from(n)));
                    assert_eq!(d.holders.iter().map(|h| h.count).sum::<u16>(), 32);
                    assert_eq!((d.policy.seats, d.policy.threshold), (32, 22));
                    assert!(matches_profile(s, p, &d, d.policy).is_some());
                    let mut bad = d.clone();
                    bad.seat_keys.pop();
                    assert!(matches_profile(s, p, &bad, d.policy).is_none());
                    for (seats, threshold) in [(16, 11), (32, 21), (32, 23), (33, 23), (64, 43), (128, 86), (130, 87)] {
                        let wrong = Policy { seats, threshold, ..d.policy };
                        let bad = First { policy: wrong, ..d.clone() };
                        assert!(matches_profile(s, p, &bad, wrong).is_none());
                    }
                }
            });
        }

        #[test]
        fn certificate_preserves_the_original_release_across_a_term_change() {
            with_clock(|s, p| {
                let a = draw(s, p, 0, 31);
                let b = draw(s, p, 1, 31);
                assert_eq!((a.release_ms, a.release_slot), (b.release_ms, b.release_slot));
                assert_eq!(a.policy, b.policy);
                assert_ne!(a.table, b.table);
                assert_ne!(a.authority(), b.authority());
                for bad in [
                    First { term: 1, ..a.clone() },
                    First { term: 0, ..b.clone() },
                    First { term: 2, ..b.clone() },
                    First { trigger_epoch: b.trigger_epoch + 1, ..b.clone() },
                    First { release_ms: a.release_ms + 1, ..b.clone() },
                    First { draw_day: b.draw_day + 1, ..b.clone() },
                    First { first_attempt_slot: b.first_attempt_slot - 1, ..b.clone() },
                    First { anchor_height: p.height, ..b.clone() },
                    First { draw_root: ZERO32, ..b.clone() },
                    First { network: ZERO32, ..b.clone() },
                    First { rule: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, ..b.clone() },
                ] {
                    assert!(matches_profile(s, p, &bad, b.policy).is_none());
                }
            });
        }

        #[test]
        fn certificate_requires_a_ready_draw_and_exact_parent_clock() {
            with_clock(|s, p| {
                let d = draw(s, p, 0, 32);
                let at = |slot| Checkpoint { time_ms: s.slot_start_ms(slot).unwrap(), ..p };
                let profile = |tip| certificate_profile(s, tip, d.trigger_slot, d.draw_epoch);
                assert_eq!(profile(at(d.first_attempt_slot - 1)), None);
                assert_eq!(profile(at(d.first_attempt_slot)), Some(d.policy));
                assert_eq!(profile(at(d.first_attempt_slot + 1)), Some(d.policy));
                for bad in [
                    Checkpoint { rule_version: 18, ..p },
                    Checkpoint { rule_version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, ..p },
                    Checkpoint { network: ZERO32, ..p },
                    Checkpoint { root: ZERO32, ..p },
                    Checkpoint { height: 0, ..p },
                    Checkpoint { time_ms: p.time_ms + 1, ..p },
                ] {
                    assert_eq!(profile(bad), None);
                }
                assert_eq!(certificate_profile(s, p, d.trigger_slot, d.draw_epoch + 1), None);
            });
        }

        #[test]
        fn certificate_cannot_promote_an_unshipped_activation() {
            with_clock(|s, p| {
                let d = draw(s, p, 0, 32);
                let original = chain_tx::schedule::decode_schedule_file(include_bytes!(
                    "../../../../chain-node/release/schedule.bin"
                ))
                .unwrap();
                assert!(original.len() >= 18);
                let published =
                    original.get(..19).is_some_and(|rows| rows == s.activated(s.slot_at_ms(p.time_ms).unwrap()))
                        && !chain_tx::versions::dormant(19);
                assert_eq!(certificate_carried(s, p), published.then_some(()));
                assert_eq!(trusted_certificate(s, p, d.trigger_slot, d.draw_epoch), published.then_some(d.policy));
                assert_eq!(is_certificate_policy(s, p, &d), published);
                assert_eq!(trusted_policy(s, p, d.trigger_slot, d.draw_epoch).unwrap().threshold, 22);
            });
        }

        #[test]
        fn dated_profile_tracks_its_exact_shipped_prefix_and_keeps_the_switch_guard() {
            use chain_tx::{
                ids::NETWORK_ID_CHAIN_1 as NET,
                schedule::{decode_schedule_file, Entry},
                versions,
            };
            let original = decode_schedule_file(include_bytes!("../../../../chain-node/release/schedule.bin")).unwrap();
            let Some(row) = original.get(18) else {
                assert_eq!(original.len(), 18);
                return;
            };
            let at = row.activation_slot;
            let shipped = Schedule::new(original.clone(), NET);
            let p = Checkpoint {
                network: NET,
                root: [99; 32],
                height: 100,
                time_ms: row.activation_time_ms,
                slot_ms: shipped.rules_at(at).unwrap().slot_ms,
                rule_version: 19,
            };
            let authorized = !versions::dormant(19)
                && shipped.check().is_empty()
                && versions::entry_params(19).as_ref() == Some(&row.params);
            assert_eq!(certificate_carried(&shipped, p), authorized.then_some(()));
            let mut rows = original[..19].to_vec();
            let day = 86_400_000;
            // Even an otherwise valid action row, with all its exact
            // parameter commitments, cannot choose its own activation.
            let later = original.last().unwrap().activation_time_ms + day;
            let slot = shipped.slot_at_ms(later).unwrap();
            let mut local = rows.clone();
            local.push(Entry::new(20, versions::entry_params(20).unwrap(), slot, later));
            let candidate = Schedule::new(local, NET);
            assert!(candidate.check().is_empty());
            assert!(chain_tx::actions::active(candidate.rules_at(slot).unwrap()));
            assert_eq!(registered(&candidate, slot), Some(()));
            let unshipped = Checkpoint { rule_version: 20, time_ms: later, ..p };
            assert_eq!(certificate_carried(&candidate, unshipped), None);
            if let Some(next) = original.get(19) {
                let tip = Checkpoint { rule_version: 20, time_ms: next.activation_time_ms, ..p };
                let released = versions::entry_params(20).is_some() || versions::SWITCH_SCHEDULABLE;
                assert_eq!(
                    certificate_carried(&shipped, tip),
                    (authorized && released && !versions::dormant(20)).then_some(())
                );
            } else {
                let slots = day / u64::from(shipped.rules_at(at).unwrap().slot_ms);
                let (next_slot, next_time) = chain_tx::schedule::rows_to_switch(&mut rows, slots);
                let mut r = shipped.rules_at(at).unwrap().clone();
                r.min_tx_rule_version = chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION;
                r.issuance_start_day = (next_time / day) as u32;
                r.currency_asset = chain_tx::ids::asset_6529();
                let params = [0x0601, 0x0902, chain_tx::params::CURRENCY_ASSET]
                    .into_iter()
                    .map(|k| (k, r.param(k).unwrap()))
                    .collect();
                rows.push(Entry::new(chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, params, next_slot, next_time));
                let proposed = Schedule::new(rows, NET);
                let tip = Checkpoint {
                    rule_version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION,
                    time_ms: next_time,
                    ..p
                };
                assert_eq!(certificate_carried(&proposed, tip), None);
            }
            let mut changed = original[..19].to_vec();
            changed[17].program_ids_root[0] ^= 1;
            let changed = Schedule::new(changed, NET);
            assert_eq!(certificate_carried(&changed, p), None);
        }

        #[test]
        fn an_internally_consistent_later_start_cannot_replace_the_recorded_profile() {
            use chain_tx::{ids::NETWORK_ID_CHAIN_1, schedule::Entry, versions};
            with_clock(|s, p| {
                let d = draw(s, p, 0, 17);
                let mut rows = s.activated(d.release_slot).to_vec();
                let last = rows.pop().unwrap();
                let step = u64::from(s.rules_at(last.activation_slot - 1).unwrap().slot_ms);
                let day = 86_400_000u64;
                assert_eq!(day % step, 0);
                let start = last.activation_slot + day / step;
                rows.push(Entry::new(19, versions::entry_params(19).unwrap(), start, last.activation_time_ms + day));
                // This is a second clock proposal, never an accepted checkpoint.
                let later = Schedule::new(rows, NETWORK_ID_CHAIN_1);
                assert!(later.check().is_empty());
                assert_eq!(registered(&later, start), Some(()));
                let moved = draw(&later, p, 0, 17);
                assert_eq!(moved.release_ms, d.release_ms + day);
                assert_ne!(moved.policy, d.policy);
                assert!(certificate_profile(&later, p, d.trigger_slot, d.draw_epoch).is_none());
                assert!(matches_profile(&later, p, &moved, d.policy).is_none());
                assert!(matches_profile(s, p, &d, moved.policy).is_none());
                assert!(!is_certificate_policy(&later, p, &moved));
            });
        }

        #[test]
        fn phase_alone_cannot_supply_the_missing_grant_policy() {
            with_clock(|s, p| {
                let a = draw(s, p, 0, 32);
                let b = draw(s, p, 1, 32);
                let start = chain_tx::champion_keys::term_start(a.release_ms, 1).unwrap();
                let at = s.slot_at_ms(start).unwrap();
                assert_eq!(s.slot_start_ms(at), Some(start));
                assert_eq!(a.phase_at(s, at - 1), Some(TermPhase::Current));
                assert_eq!(b.phase_at(s, at - 1), Some(TermPhase::SwitchWindow));
                assert_eq!(a.phase_at(s, at), None);
                assert_eq!(b.phase_at(s, at), Some(TermPhase::Current));
                // These synthetic times exercise policy prerequisites only.
                for (slot, d) in [(at - 1, &a), (at - 1, &b), (at, &b)] {
                    let tip = Checkpoint { time_ms: s.slot_start_ms(slot).unwrap(), ..p };
                    let proposed = certificate_profile(s, tip, d.trigger_slot, d.draw_epoch).unwrap();
                    assert!(matches_profile(s, tip, d, proposed).is_some());
                    let expected = certificate_carried(s, tip).map(|()| proposed);
                    assert_eq!(trusted_certificate(s, tip, d.trigger_slot, d.draw_epoch), expected);
                    assert_eq!(is_certificate_policy(s, tip, d), expected.is_some());
                }
            });
        }

        #[test]
        fn registered_policy_uses_the_recorded_activation_and_rejects_an_unregistered_prefix() {
            use chain_tx::{ids::NETWORK_ID_CHAIN_1, schedule::Entry, versions};
            let orig = [[1; 48], [2; 48], [3; 48], [4; 48], [5; 48]];
            let keys = [[6; 48], [7; 48], [8; 48], [9; 48], [10; 48]];
            with_renewal(&orig, &keys, |b| {
                let old =
                    captured::reopen(b.schedule, &b.view, b.parent, &b.id, b.policy, b.prior, b.prior_entries).unwrap();
                let at = b.view.checkpoint(&b.parent.root, b.prior.witness_height).unwrap();
                let earlier = trusted_policy(b.schedule, at, old.trigger_slot, old.draw_epoch).unwrap();
                assert_eq!((earlier.seats, earlier.threshold), (32, 22));
                assert_ne!(earlier, b.policy);
                assert_eq!(Some(earlier), trusted_policy(b.schedule, b.parent, old.trigger_slot, old.draw_epoch));
                let tip = b.schedule.slot_at_ms(at.time_ms).unwrap();
                let active = b.schedule.activated(tip);
                let start = active.last().unwrap().activation_slot;
                assert_eq!(active.len(), 19);
                assert!(registered(b.schedule, start - 1).is_none());
                assert_eq!(registered(b.schedule, start), Some(()));
                assert!(trusted_policy(b.schedule, at, start - 1, b.schedule.epoch(start - 1).unwrap() + 2).is_none());
                for p in [
                    Checkpoint { network: ZERO32, ..at },
                    Checkpoint { root: ZERO32, ..at },
                    Checkpoint { rule_version: 18, ..at },
                    Checkpoint { rule_version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, ..at },
                    Checkpoint { time_ms: at.time_ms + 1, ..at },
                ] {
                    assert!(trusted_policy(b.schedule, p, old.trigger_slot, old.draw_epoch).is_none());
                }
                for i in [0usize, 17, 18] {
                    let mut rows = active.to_vec();
                    rows[i].program_ids_root[3] ^= 1;
                    let other = Schedule::new(rows, NETWORK_ID_CHAIN_1);
                    assert!(registered(&other, tip).is_none());
                }
                let mut rows = active.to_vec();
                rows[18] = Entry::new(19, versions::entry_params(18).unwrap(), start, rows[18].activation_time_ms);
                assert!(registered(&Schedule::new(rows, NETWORK_ID_CHAIN_1), tip).is_none());
            });
        }

        #[test]
        fn only_the_exact_archived_roster_can_supply_the_draw() {
            let keys = [[1; 48], [2; 48], [3; 48], [4; 48], [5; 48]];
            let new = [[6; 48], [7; 48], [8; 48], [9; 48], [10; 48]];
            with_renewal(&keys, &new, |b| {
                let old =
                    captured::reopen(b.schedule, &b.view, b.parent, &b.id, b.policy, b.prior, b.prior_entries).unwrap();
                let plan = proposed(b.schedule, b.parent, old.trigger_slot, old.draw_epoch).unwrap();
                assert_eq!((plan.seats, plan.threshold), (32, 22));
                assert_ne!(plan.binding, ZERO32);
                assert_eq!(trusted_policy(b.schedule, b.parent, old.trigger_slot, old.draw_epoch), Some(plan));
                let unregistered =
                    Checkpoint { rule_version: chain_tx::rules::FIRST_CHAIN_SWITCH_RULE_VERSION, ..b.parent };
                assert!(trusted_policy(b.schedule, unregistered, old.trigger_slot, old.draw_epoch).is_none());
                let list = List(old.draw_day, old.draw_root, b.prior_entries.to_vec());
                let read = |l: &List, p, at| {
                    let mut acquisition = Acquisition { store: l, error: None };
                    let rows = historical(
                        b.schedule,
                        &b.view,
                        p,
                        &mut acquisition,
                        at,
                        (old.draw_epoch, old.draw_day),
                        &old.draw_root,
                    )?
                    .entries;
                    captured::reopen(b.schedule, &b.view, p, &b.id, b.policy, at, &rows)?;
                    Some(rows)
                };
                let rows = read(&list, b.parent, b.prior).unwrap();
                assert_eq!(rows.as_slice(), b.prior_entries);
                // The complete-list adapter must bind the same draw and
                // trigger as an independently reopened historical roster.
                let mut acquisition = Acquisition { store: &list, error: None };
                let archived = historical(
                    b.schedule,
                    &b.view,
                    b.parent,
                    &mut acquisition,
                    b.prior,
                    (old.draw_epoch, old.draw_day),
                    &old.draw_root,
                )
                .unwrap();
                let claim = captured::Renewal {
                    term: old.term,
                    trigger_slot: old.trigger_slot,
                    trigger_epoch: old.trigger_epoch,
                    anchor: b.prior,
                };
                let checked = |claim| {
                    captured::selected_verified(b.schedule, &b.view, b.parent, &b.id, b.policy, claim, &archived)
                };
                assert_eq!(checked(claim).as_ref(), Some(&old));
                assert!(checked(captured::Renewal { trigger_epoch: claim.trigger_epoch + 1, ..claim }).is_none());
                assert!(read(&List(old.draw_day, old.draw_root, b.entries.to_vec()), b.parent, b.prior).is_none());
                for i in 0..6 {
                    let mut c = List(old.draw_day, old.draw_root, rows.clone());
                    match i {
                        0 => c.0 += 1,
                        1 => {
                            c.2.pop();
                        }
                        2 => c.2.swap(0, 1),
                        3 => c.2[0].weight += 1,
                        4 => c.1[0] ^= 1,
                        _ => c.2[0].pubkey[1] ^= 1,
                    }
                    assert!(read(&c, b.parent, b.prior).is_none());
                }
                assert!(read(&list, Checkpoint { root: [7; 32], ..b.parent }, b.prior).is_none());
                assert!(read(&list, b.parent, captured::Anchor { height: b.parent.height, ..b.prior }).is_none());
            });
        }
    }
}

// Conflict and liveness checks are additional to the independently
// verified assignment, grant, bitmap and committee proof. Only that
// verifier supplies First and its corresponding verified historical rows.
pub(crate) use conflicts::{eligible, serving, Duties};

mod conflicts {
    use super::*;
    use crate::{
        error::{ExecError, Fail},
        handlers::{network, Cx},
        typed::Principal,
    };
    use chain_state::{records, state::StateWrite};
    use chain_tx::hash::word_address;
    use std::{cell::RefCell, collections::BTreeSet};

    // Owned by one call only. A later ordinal, even in this same
    // transaction, may have a different binding or a different duty.
    struct Reads<'a> {
        source: &'a dyn StateWrite,
        values: RefCell<BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
    }

    impl StateView for Reads<'_> {
        fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
            if let Some(v) = self.values.borrow().get(key) {
                return Ok(v.clone());
            }
            let v = self.source.get(key)?;
            self.values.borrow_mut().insert(key.to_vec(), v.clone());
            Ok(v)
        }

        fn range_counted(&self, key: &[u8], count: u64) -> Result<Entries, StateError> {
            self.source.range_counted(key, count)
        }
    }

    // The release opens an explicit duty record. An opt-in or a missing
    // record cannot establish a conflict-free cohort.
    pub(crate) struct Duties {
        network: B32,
        champion: B32,
        now_ms: u64,
        owners: Vec<B32>,
    }

    pub(crate) fn serving(s: &dyn StateWrite, network: &B32, id: &B32, now_ms: u64) -> Result<Option<Duties>, Fail> {
        let Some(d) = super::super::authority_history::duties_at(s, network, id, now_ms)? else { return Ok(None) };
        let mut active = d.current;
        active.extend(d.owed);
        active.sort_unstable();
        active.dedup();
        let state = Reads { source: s, values: RefCell::new(BTreeMap::new()) };
        let mut owners = Vec::with_capacity(active.len());
        for who in active {
            let owner = network::owner(&state, &who)?;
            if who == ZERO32 || owner == ZERO32 {
                return Ok(None);
            }
            owners.push(owner);
        }
        owners.sort_unstable();
        owners.dedup();
        Ok(Some(Duties { network: *network, champion: *id, now_ms, owners }))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn eligible(
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        draw: &First,
        entries: &[RosterEntry],
        bits: &[u8],
        day: u32,
        actors: &[(B32, B32)],
        duties: &Duties,
    ) -> Result<bool, Fail> {
        if cx.block.cycle_day() != Some(day)
            || !matches!((joint_version(draw.rule), cx.params.rules.joint_version()), (19, 19 | 20) | (20, 20))
            || cx.header.rule_version != cx.params.rules.version
            || cx.params.rules.network_id != draw.network
            || !matches!(joint_version(draw.rule), 19 | 20)
            || !cx.params.rules.champion_keys()
            || !cx.params.network()
        {
            return Ok(false);
        }
        if actors.len() > 8 {
            return Ok(false);
        }
        if (draw.policy.seats, draw.policy.threshold) != PROFILE
            || !(1..=JOINT_SEATS).contains(&draw.holders.len())
            || draw.network != duties.network
            || draw.champion != duties.champion
            || cx.block.time_ms != duties.now_ms
        {
            return Ok(false);
        }
        let key = keys::roster(day);
        if !records::exists(s, &key)? {
            return Ok(false);
        }
        let record = typed::get::<Roster, _>(s, &key)?;
        if record.keys == 0
            || record.keys > u32::from(cx.params.rules.max_roster_keys)
            || record.x == 0
            || record.roster_root == ZERO32
        {
            return Ok(false);
        }
        if cx.rosters.len(day)? != record.keys {
            return Err(ExecError::Invariant("inconsistent current roster count").into());
        }
        // The block's Committed roster view resolves this exact day's root.
        // Each occupied key needs one lookup. No uncharged full-list rehash.
        let mut rows = Vec::with_capacity(draw.holders.len());
        for holder in &draw.holders {
            if let Some(row) = cx.rosters.find(day, &holder.key_id)? {
                if row.key_id != holder.key_id {
                    return Err(invariant_roster());
                }
                rows.push(row);
            }
        }
        check_pairs(s, draw, entries, bits, &rows, actors, &duties.owners)
    }

    fn invariant_roster() -> Fail {
        ExecError::Invariant("unexpected Champion roster lookup key").into()
    }

    fn active(s: &Reads<'_>, id: &B32) -> Result<bool, Fail> {
        let k = keys::principal(id);
        Ok(*id != ZERO32
            && word_address(id).is_none()
            && records::exists(s, &k)?
            && typed::get::<Principal, _>(s, &k)?.status == Principal::ACTIVE)
    }

    #[cfg(test)]
    pub(super) fn projection_verdict(
        s: &dyn StateWrite,
        draw: &First,
        rows: &[RosterEntry],
        actors: &[B32],
    ) -> Result<bool, Fail> {
        check(s, draw, rows, &[15], rows, None, actors)
    }

    #[cfg(test)]
    fn check(
        source: &dyn StateWrite,
        draw: &First,
        entries: &[RosterEntry],
        bits: &[u8],
        rows: &[RosterEntry],
        actors: Option<(B32, B32)>,
        duties: &[B32],
    ) -> Result<bool, Fail> {
        let view = Reads { source, values: RefCell::new(BTreeMap::new()) };
        let owners = duties.iter().map(|id| network::owner(&view, id)).collect::<Result<Vec<_>, _>>()?;
        check_pairs(source, draw, entries, bits, rows, actors.as_slice(), &owners)
    }

    // Entries and rows are authenticated ordered lists at historical
    // draw and current day respectively. Do not reweight old seats.
    #[allow(clippy::too_many_arguments)]
    fn check_pairs(
        source: &dyn StateWrite,
        draw: &First,
        entries: &[RosterEntry],
        bits: &[u8],
        rows: &[RosterEntry],
        actors: &[(B32, B32)],
        duties: &[B32],
    ) -> Result<bool, Fail> {
        let n = draw.holders.len();
        if draw.champion == ZERO32
            || draw.policy.binding == ZERO32
            || !matches!((draw.policy.seats, draw.policy.threshold), PROFILE | (128, 86))
            || !(1..=MAX_HOLDERS).contains(&n)
            || bits.len() != n.div_ceil(8)
            || (!n.is_multiple_of(8) && bits[n / 8] >> (n % 8) != 0)
        {
            return Ok(false);
        }
        let s = Reads { source, values: RefCell::new(BTreeMap::new()) };
        let mut excluded = BTreeSet::from([draw.champion]);
        for &owner in duties {
            if owner == ZERO32 {
                return Ok(false);
            }
            excluded.insert(owner);
        }
        for &(r, a) in actors {
            let ro = network::owner(&s, &r)?;
            if r == ZERO32 || ro == draw.champion || !active(&s, &ro)? {
                return Ok(false);
            }
            excluded.insert(ro);
            // The admitted trusted-provider profile omits the optional
            // auditor. It cannot omit the provider or opt out of recusal.
            if a != ZERO32 {
                let ao = network::owner(&s, &a)?;
                if ro == ao || ao == draw.champion || !active(&s, &ao)? {
                    return Ok(false);
                }
                excluded.insert(ao);
            }
        }
        let (mut total, mut signed) = (0u32, 0u32);
        let mut previous = ZERO32;
        for (i, h) in draw.holders.iter().enumerate() {
            if h.key_id <= previous || h.count == 0 {
                return Ok(false);
            }
            previous = h.key_id;
            let Ok(pos) = entries.binary_search_by_key(&h.key_id, |e| e.key_id) else { return Ok(false) };
            let old = &entries[pos];
            if old.pubkey != h.pubkey || !old.active || old.first || old.weight == 0 || old.account == ZERO32 {
                return Ok(false);
            }
            let signs = bits[i / 8] & (1 << (i % 8)) != 0;
            let now = rows.binary_search_by_key(&h.key_id, |e| e.key_id).ok().map(|j| &rows[j]);
            if now.is_some_and(|e| e.pubkey != h.pubkey || e.account == ZERO32)
                || signs && now.is_none_or(|e| !e.active || e.first || e.weight == 0)
            {
                return Ok(false);
            }
            let account = now.map_or(ZERO32, |e| e.account);
            let historical = network::owner(&s, &old.account)?;
            let current = if now.is_some() { network::owner(&s, &account)? } else { ZERO32 };
            // Every holder is screened, including seats that withheld their
            // signature and keys no longer found in today's roster.
            if historical == ZERO32
                || excluded.contains(&historical)
                || now.is_some() && (current == ZERO32 || excluded.contains(&current))
            {
                return Ok(false);
            }
            total += u32::from(h.count);
            if signs {
                if current != historical || !active(&s, &historical)? {
                    return Ok(false);
                }
                signed += u32::from(h.count);
            }
        }
        Ok(total == u32::from(draw.policy.seats) && signed >= u32::from(draw.policy.threshold))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::typed::AddressBinding;
        use chain_state::State;
        use chain_tx::hash::address_word;

        fn identity(s: &mut State, who: B32, merge: B32) {
            let status = if merge == ZERO32 { Principal::ACTIVE } else { Principal::MERGED };
            typed::put(
                s,
                &keys::principal(&who),
                &Principal { status, kind: 1, merged_into: merge, ..Default::default() },
            )
            .unwrap();
        }

        fn sample(f: impl FnOnce(&mut State, First, Vec<RosterEntry>)) {
            let keys = [[1; 48], [2; 48], [3; 48], [4; 48], [5; 48]];
            with_first(&keys, |sched, parent, net, id, p, e| {
                let policy = Policy { seats: 128, threshold: 86, ..p };
                let draw = first(sched, &parent, &net, &id, policy, e).unwrap();
                assert_eq!(draw.holders.len(), 4);
                let mut s = State::new();
                for item in e.entries {
                    identity(&mut s, item.account, ZERO32);
                }
                for actor in [[31; 32], [32; 32]] {
                    identity(&mut s, actor, ZERO32);
                }
                f(&mut s, draw, e.entries.to_vec());
            });
        }

        fn pos(rows: &[RosterEntry], draw: &First, i: usize) -> usize {
            rows.binary_search_by_key(&draw.holders[i].key_id, |e| e.key_id).unwrap()
        }

        #[test]
        fn an_opt_in_cannot_prove_assignment_or_clear_outstanding_duties() {
            use chain_tx::schema::Value;
            sample(|s, d, rows| {
                let actor = rows[pos(&rows, &d, 0)].account;
                let key = keys::runner_opt_in(&d.champion, &actor);
                let day = 20_800u32;
                assert!(serving(s, &d.network, &d.champion, d.release_ms).unwrap().is_none());
                records::write(s, &key, vec![Value::Uint(1), Value::Uint(day.into()), Value::Uint(0), Value::Uint(1)])
                    .unwrap();
                let before = s.roots();
                assert!(records::exists(s, &key).unwrap());
                assert!(serving(s, &d.network, &d.champion, d.release_ms).unwrap().is_none());
                assert_eq!(s.roots(), before);
            });
        }

        #[test]
        fn service_by_a_non_signer_remains_a_conflict_after_account_change() {
            sample(|s, d, rows| {
                let i = d.holders.iter().position(|h| h.count <= 42).unwrap();
                let j = pos(&rows, &d, i);
                let original = rows[j].account;
                let changed = [31; 32];
                assert_ne!(original, changed);
                let bits = [15u8 ^ (1u8 << i)];
                let before = s.roots();
                assert!(check(s, &d, &rows, &bits, &rows, None, &[]).unwrap());
                let mut now = rows.clone();
                now[j].account = changed;
                for actor in [original, changed] {
                    assert!(!check(s, &d, &rows, &bits, &now, None, &[actor]).unwrap());
                }
                now.remove(j);
                assert!(!check(s, &d, &rows, &bits, &now, None, &[original]).unwrap());
                assert_eq!(s.roots(), before);
            });
        }

        #[test]
        fn assigned_non_signer_recuses_the_entire_cohort_and_missing_coverage_never_clears_it() {
            sample(|s, d, rows| {
                let i = d.holders.iter().position(|h| h.count <= 42).unwrap();
                let actor = rows[pos(&rows, &d, i)].account;
                let bits = [15 ^ (1 << i)];
                let original = s.roots();
                assert!(check(s, &d, &rows, &bits, &rows, None, &[]).unwrap());
                assert!(!check(s, &d, &rows, &bits, &rows, None, &[actor]).unwrap());
                assert!(!check(s, &d, &rows, &bits, &rows, Some((actor, [31; 32])), &[]).unwrap());
                assert!(!check(s, &d, &rows, &bits, &rows, Some(([31; 32], actor)), &[]).unwrap());
                assert!(serving(s, &d.network, &d.champion, d.release_ms).unwrap().is_none());
                assert_eq!(s.roots(), original);
            });
        }

        #[test]
        fn current_active_key_is_required_but_its_new_weight_never_changes_its_historical_seats() {
            sample(|s, d, rows| {
                let p = pos(&rows, &d, 0);
                for k in 0..5 {
                    let mut latest = rows.clone();
                    match k {
                        0 => latest[p].active = false,
                        1 => latest[p].pubkey[0] ^= 1,
                        2 => latest[p].first = true,
                        3 => {
                            latest.remove(p);
                        }
                        _ => latest[p].account = [31; 32],
                    }
                    assert!(!check(s, &d, &rows, &[15], &latest, None, &[]).unwrap());
                }
                let mut current = rows.clone();
                current[p].weight = 1_000_000;
                for mask in 0u8..16 {
                    let seats: u16 =
                        d.holders.iter().enumerate().filter(|(i, _)| mask & (1 << *i) != 0).map(|(_, h)| h.count).sum();
                    assert_eq!(check(s, &d, &rows, &[mask], &current, None, &[]).unwrap(), seats >= 86);
                }
                for mask in [&[][..], &[31], &[15, 0]] {
                    assert!(!check(s, &d, &rows, mask, &current, None, &[]).unwrap());
                }
            });
        }

        #[test]
        fn wallet_and_merged_identity_conflicts_use_the_current_ordered_state() {
            sample(|s, d, rows| {
                let actor = rows[pos(&rows, &d, 0)].account;
                let wallet = [55; 20];
                let owner = [31; 32];
                let other = [32; 32];
                let k = keys::address_binding(&wallet);
                typed::put(s, &k, &AddressBinding { principal_id: owner, via: 1, ..Default::default() }).unwrap();
                let pair = Some((address_word(&wallet), other));
                assert!(check(s, &d, &rows, &[15], &rows, pair, &[]).unwrap());
                identity(s, owner, actor);
                assert!(!check(s, &d, &rows, &[15], &rows, pair, &[]).unwrap());
                assert!(!check(s, &d, &rows, &[15], &rows, None, &[owner]).unwrap());
                identity(s, owner, other);
                assert!(!check(s, &d, &rows, &[15], &rows, pair, &[]).unwrap());
                assert!(check(s, &d, &rows, &[15], &rows, None, &[owner]).unwrap());
            });
        }

        #[test]
        fn all_128_distinct_holders_remain_accountable_at_exact_threshold() {
            use chain_tx::consensus::validator_key_id;
            sample(|_, mut d, _| {
                d.champion = [211; 32];
                let mut s = State::new();
                let mut rows: Vec<_> = (1..=128u8)
                    .map(|i| {
                        let pubkey = [i; 48];
                        let account = [i; 32];
                        identity(&mut s, account, ZERO32);
                        RosterEntry {
                            key_id: validator_key_id(&pubkey),
                            pubkey,
                            account,
                            weight: 1,
                            active: true,
                            first: false,
                        }
                    })
                    .collect();
                rows.sort_unstable_by_key(|e| e.key_id);
                // A synthetic boundary for the post-proof checker. A
                // service must still verify the table and the signatures.
                d.holders = rows.iter().map(|e| Holder { key_id: e.key_id, pubkey: e.pubkey, count: 1 }).collect();
                d.seat_keys = d.holders.iter().map(|e| e.key_id).collect();
                let mut bits = [0u8; 16];
                bits[..10].fill(255);
                bits[10] = 31;
                assert!(!check(&s, &d, &rows, &bits, &rows, None, &[]).unwrap());
                bits[10] = 63;
                assert!(check(&s, &d, &rows, &bits, &rows, None, &[]).unwrap());
                assert!(!check(&s, &d, &rows, &bits, &rows, None, &[rows[127].account]).unwrap());
                let mut now = rows.clone();
                now[127].active = false;
                assert!(check(&s, &d, &rows, &bits, &now, None, &[]).unwrap());
                bits[15] = 128;
                assert!(!check(&s, &d, &rows, &bits, &now, None, &[]).unwrap());
            });
        }
    }
}

#[cfg(test)]
pub(crate) use tests::{with_first, with_renewal};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::consensus::{
        ffg::ChainCheckpoint,
        roster::{root, top_of},
    };
    use chain_state::{records, State, StateCommitment};
    use chain_tx::{
        block::SignedBlockHeader,
        consensus::validator_key_id,
        ids::NETWORK_ID_CHAIN_1 as NET,
        schedule::{decode_schedule_file, Entry},
        schema::Value,
        versions,
    };
    const ID: B32 = [61; 32];
    const MIX: B32 = [70; 32];
    const POLICY: Policy = Policy { binding: [53; 32], seats: 16, threshold: 11 };
    const DAY: u64 = 86_400_000;

    // Use the carried clock and the next day's registered parameters in memory.
    fn clock() -> (Schedule, u64) {
        let mut rows = decode_schedule_file(include_bytes!("../../../../chain-node/release/schedule.bin")).unwrap();
        rows.retain(|e| e.rule_version <= 18);
        let last = rows.last().unwrap();
        assert_eq!(last.rule_version, 18);
        let old = Schedule::new(rows.clone(), NET);
        let step = u64::from(old.rules_at(last.activation_slot).unwrap().slot_ms);
        let first = last.activation_slot + DAY / step;
        rows.push(Entry::new(19, versions::entry_params(19).unwrap(), first, last.activation_time_ms + DAY));
        let schedule = Schedule::new(rows, NET);
        assert!(schedule.check().is_empty(), "{:?}", schedule.check());
        let start = schedule.slot_start_ms(first).unwrap();
        let midnight = (start / DAY + 1) * DAY;
        let release = schedule.slot_at_ms(midnight - 1).unwrap();
        (schedule, release)
    }

    // These synthetic headers bind state roots only. They are never passed
    // to admission and supply no assertion that a signature was made.
    fn checkpoint(
        s: &State,
        schedule: &Schedule,
        slot: u64,
        height: u64,
        tag: u8,
    ) -> (SignedBlockHeader, StateCommitment) {
        let (app_state_root, registration_root) = s.roots();
        let rule = schedule.rules_at(slot).unwrap();
        let fields = StateCommitment {
            network_id: NET,
            rule_version: rule.version,
            native_time: schedule.slot_start_ms(slot).unwrap(),
            height,
            epoch: schedule.epoch(slot).unwrap(),
            app_state_root,
            registration_root,
            rule_schedule_root: schedule_root(schedule.activated(slot)),
            ..StateCommitment::default()
        };
        let h = SignedBlockHeader {
            network_id: NET,
            rule_version: rule.version,
            slot,
            height,
            parent_root: [90; 32],
            proposer_key_id: [91; 32],
            randao_reveal: [0; 96],
            state_commitment: fields.hash(),
            body_root: [tag; 32],
            results_root: [92; 32],
            body_bytes: 2048,
            body_encoding: 1,
            resources: vec![],
            signature: [0; 96],
        };
        (h, fields)
    }
    fn proof(s: &State, point: &(SignedBlockHeader, StateCommitment), key: &[u8]) -> StateProof {
        StateProof {
            header_version: HEADER_VERSION,
            header_fields_hash: point.0.fields_hash(),
            fields: point.1.clone(),
            proof: s.prove(key).unwrap(),
        }
    }
    fn keys_for(n: u8) -> Vec<RosterEntry> {
        let mut entries = (1..=n)
            .map(|i| {
                let pubkey = [i; 48];
                RosterEntry {
                    key_id: validator_key_id(&pubkey),
                    pubkey,
                    account: [i; 32],
                    weight: u64::from(i),
                    first: false,
                    active: true,
                }
            })
            .collect::<Vec<_>>();
        entries.sort_unstable_by_key(|e| e.key_id);
        entries
    }
    struct Case {
        schedule: Schedule,
        parent: B32,
        finalized: B32,
        release_slot: u64,
        finality: StateProof,
        release: StateProof,
        random_state: StateProof,
        epoch_mix: StateProof,
        roster: StateProof,
        entries: Vec<RosterEntry>,
    }
    #[derive(Clone, Copy, Default)]
    struct Options {
        fork: u8,
        bad_release: bool,
        unfinished: bool,
        forgotten: bool,
        no_mix: bool,
        no_active: bool,
        early: bool,
        absent: bool,
        no_finality: bool,
    }

    impl Case {
        fn new(opts: Options) -> Self {
            Self::from_entries(opts, keys_for(5))
        }
        fn from_entries(opts: Options, mut entries: Vec<RosterEntry>) -> Self {
            let (schedule, release_slot) = clock();
            let m = schedule.epoch(release_slot).unwrap() + 2;
            let slot = |e| schedule.epoch_first_slot(e).unwrap();
            let day = schedule.cycle_day(slot(m)).unwrap() as u32;
            let mut s = State::new();
            let release_key = keys::champion_release(&ID);
            if !opts.absent {
                let time_ms = schedule.slot_start_ms(release_slot).unwrap() + u64::from(opts.bad_release);
                typed::put(&mut s, &release_key, &ChampionRelease { time_ms, slot: release_slot }).unwrap();
            }
            let last = m + u64::from(!opts.unfinished);
            let oldest = m + u64::from(opts.forgotten);
            records::write(
                &mut s,
                &keys::randao_state(),
                vec![
                    Value::Bytes(vec![71; 32]),
                    Value::Uint(last.into()),
                    Value::Uint(oldest.into()),
                    Value::Bytes(vec![72; 32]),
                ],
            )
            .unwrap();
            if !opts.no_mix {
                records::write(&mut s, &keys::randao_mix(m), vec![Value::Bytes(MIX.to_vec())]).unwrap();
            }
            for (i, e) in entries.iter_mut().enumerate() {
                e.active = !opts.no_active && i != 2
            }
            let n = entries.len() as u32;
            let top = top_of(&entries).unwrap();
            let w = entries.iter().map(|e| e.weight).sum();
            let x = entries.iter().filter(|e| e.active).map(|e| e.weight).sum();
            let record =
                Roster { keys: n, accounts: n, w, x, f: 0, top, roster_root: root(day, n, &top, w, x, 0), flags: 0 };
            typed::put(&mut s, &keys::roster(day), &record).unwrap();
            let anchor = checkpoint(&s, &schedule, slot(m + 1), 421, opts.fork + 1);
            let finalized = anchor.0.block_root();
            let mut head = State::new();
            if !opts.no_finality {
                let fin =
                    Finality { finalized: ChainCheckpoint { epoch: m + 1, root: finalized }, ..Default::default() };
                typed::put(&mut head, &keys::finality(), &fin).unwrap();
            }
            let parent = checkpoint(&head, &schedule, slot(m + 3) - u64::from(opts.early), 433, 9);
            Self {
                parent: parent.0.block_root(),
                finalized,
                release_slot,
                finality: proof(&head, &parent, &keys::finality()),
                release: proof(&s, &anchor, &release_key),
                random_state: proof(&s, &anchor, &keys::randao_state()),
                epoch_mix: proof(&s, &anchor, &keys::randao_mix(m)),
                roster: proof(&s, &anchor, &keys::roster(day)),
                schedule,
                entries,
            }
        }
        fn evidence(&self) -> Evidence<'_> {
            Evidence {
                finality: &self.finality,
                release: &self.release,
                random_state: &self.random_state,
                epoch_mix: &self.epoch_mix,
                roster: &self.roster,
                entries: &self.entries,
            }
        }
        fn read(&self) -> Option<First> {
            first(&self.schedule, &self.parent, &NET, &ID, POLICY, self.evidence())
        }
    }

    #[test]
    fn draw_uses_the_first_slot_of_the_mix_epoch_even_across_midnight() {
        let c = Case::new(Options::default());
        let d = c.read().unwrap();
        let e0 = c.schedule.epoch(c.release_slot).unwrap();
        assert_eq!(d.draw_epoch, e0 + 2);
        assert_eq!(d.first_attempt_slot, c.schedule.epoch_first_slot(e0 + 5).unwrap());
        assert_eq!(d.draw_day as u64, c.schedule.cycle_day(c.release_slot).unwrap() + 1);
        assert_eq!((d.rule, d.anchor_height, d.anchor_root, d.mix), (19, 421, c.finalized, MIX));
        assert_eq!(d.holders.iter().map(|h| h.count).sum::<u16>(), POLICY.seats);
        assert!(d.holders.windows(2).all(|w| w[0].key_id < w[1].key_id));
        for h in &d.holders {
            assert!(c.entries.iter().any(|e| e.active && e.key_id == h.key_id && e.pubkey == h.pubkey));
        }
        assert_eq!(d, c.read().unwrap());
        assert_ne!(d.authority(), ZERO32);
    }

    #[test]
    fn an_accepted_root_must_come_from_the_executors_parent() {
        let a = Case::new(Options::default());
        let b = Case::new(Options { fork: 1, ..Default::default() });
        assert_ne!(a.parent, b.parent);
        assert_ne!(a.finalized, b.finalized);
        assert_eq!(a.read().unwrap().table, b.read().unwrap().table);
        assert_ne!(a.read().unwrap().authority(), b.read().unwrap().authority());
        for row in 0..6 {
            let mut packet = a.evidence();
            match row {
                0 => packet.finality = &b.finality,
                1 => packet.release = &b.release,
                2 => packet.random_state = &b.random_state,
                3 => packet.epoch_mix = &b.epoch_mix,
                4 => packet.roster = &b.roster,
                _ => packet = Evidence { finality: &a.finality, ..b.evidence() },
            }
            assert!(first(&a.schedule, &a.parent, &NET, &ID, POLICY, packet).is_none());
        }
        assert!(first(&a.schedule, &a.parent, &NET, &[77; 32], POLICY, a.evidence()).is_none());
        assert!(first(&a.schedule, &a.parent, &[12; 32], &ID, POLICY, a.evidence()).is_none());
    }

    #[test]
    fn absent_release_unfinished_epoch_and_missing_keys_are_never_guessed() {
        for opt in [
            Options { bad_release: true, ..Default::default() },
            Options { unfinished: true, ..Default::default() },
            Options { forgotten: true, ..Default::default() },
            Options { no_mix: true, ..Default::default() },
            Options { no_active: true, ..Default::default() },
            Options { early: true, ..Default::default() },
            Options { absent: true, ..Default::default() },
            Options { no_finality: true, ..Default::default() },
        ] {
            assert!(Case::new(opt).read().is_none());
        }
    }

    #[test]
    fn changed_or_shortened_original_keys_and_weights_are_rejected() {
        let c = Case::new(Options::default());
        for i in 0..6 {
            let mut entries = c.entries.clone();
            match i {
                0 => entries[0].pubkey[47] ^= 1,
                1 => entries[1].weight += 1,
                2 => entries[2].active = true,
                3 => entries.swap(0, 1),
                4 => {
                    entries.pop();
                }
                _ => entries[4].account[31] ^= 1,
            }
            let packet = Evidence { entries: &entries, ..c.evidence() };
            assert!(first(&c.schedule, &c.parent, &NET, &ID, POLICY, packet).is_none());
        }
    }

    #[test]
    fn each_accepted_seat_bound_uses_the_separate_key_threshold() {
        let c = Case::new(Options::default());
        for (n, t) in [(4, 3), (16, 11), (64, 43), (128, 86), (130, 87)] {
            let p = Policy { seats: n, threshold: t, ..POLICY };
            let d = first(&c.schedule, &c.parent, &NET, &ID, p, c.evidence()).unwrap();
            assert_eq!(d.holders.iter().map(|h| h.count).sum::<u16>(), n);
        }
        for p in [
            Policy { binding: ZERO32, ..POLICY },
            Policy { seats: 3, threshold: 3, ..POLICY },
            Policy { seats: 131, threshold: 88, ..POLICY },
            Policy { threshold: 10, ..POLICY },
            Policy { threshold: 12, ..POLICY },
        ] {
            assert!(first(&c.schedule, &c.parent, &NET, &ID, p, c.evidence()).is_none());
        }
    }

    #[test]
    fn policy_and_holder_multiplicity_are_both_in_the_authority_hash() {
        let c = Case::new(Options::default());
        let original = c.read().unwrap();
        let digest = original.authority();
        for i in 0..7 {
            let mut d = original.clone();
            match i {
                0 => d.holders[0].count += 1,
                1 => d.holders[0].key_id[0] ^= 1,
                2 => d.holders[0].pubkey[47] ^= 1,
                3 => d.policy.binding[31] ^= 1,
                4 => d.policy.threshold += 1,
                5 => d.anchor_height += 1,
                _ => d.table[0] ^= 1,
            }
            assert_ne!(d.authority(), digest);
        }
    }

    #[test]
    fn a_full_draw_counts_all_holders_even_past_the_former_bitmap_bound() {
        let mut entries = keys_for(192);
        for e in &mut entries {
            e.weight = 1
        }
        let active = entries.len() as u64;
        for n in [64, 128, 130] {
            let (_, holders) = table(&NET, &ID, 20800, &MIX, &entries, n, active).unwrap();
            assert_eq!(holders.iter().map(|h| h.count).sum::<u16>(), n);
            assert!(holders.len() <= 128);
            if n == 128 {
                assert!(holders.len() > 64);
            }
        }
    }

    #[test]
    fn holder_bound_is_distinct_keys_and_never_the_endorsement_threshold() {
        let keys = keys_for(129);
        for count in [64usize, 65, 127, 128] {
            let mut grouped = BTreeMap::new();
            for row in keys.iter().take(count) {
                credit(&mut grouped, row).unwrap();
            }
            for _ in count..128 {
                credit(&mut grouped, &keys[0]).unwrap();
            }
            assert_eq!(grouped.len(), count);
            assert_eq!(grouped.values().map(|h| h.count).sum::<u16>(), 128);
            assert_eq!(grouped[&keys[0].key_id].count, 129 - count as u16);
            if count == 128 {
                let before = grouped.clone();
                assert!(credit(&mut grouped, &keys[128]).is_none());
                assert_eq!(before, grouped);
                credit(&mut grouped, &keys[127]).unwrap();
                assert_eq!(grouped[&keys[127].key_id].count, 2);
                let mut wrong = keys[127];
                wrong.pubkey[0] ^= 1;
                assert!(credit(&mut grouped, &wrong).is_none());
            }
        }
    }

    fn sample_entries(keys: &[[u8; 48]]) -> Vec<RosterEntry> {
        assert_eq!(keys.len(), 5);
        let mut entries = keys
            .iter()
            .copied()
            .enumerate()
            .map(|(i, pubkey)| {
                let n = u8::try_from(i + 1).unwrap();
                RosterEntry {
                    key_id: validator_key_id(&pubkey),
                    pubkey,
                    account: [n; 32],
                    weight: u64::from(n),
                    first: false,
                    active: true,
                }
            })
            .collect::<Vec<_>>();
        entries.sort_unstable_by_key(|e| e.key_id);
        assert!(entries.windows(2).all(|w| w[0].key_id < w[1].key_id));
        entries
    }

    pub(crate) fn with_first<R>(
        keys: &[[u8; 48]],
        f: impl FnOnce(&Schedule, B32, B32, B32, Policy, Evidence<'_>) -> R,
    ) -> R {
        let c = Case::from_entries(Options::default(), sample_entries(keys));
        f(&c.schedule, c.parent, NET, ID, POLICY, c.evidence())
    }

    #[test]
    fn caller_supplied_public_keys_use_the_same_verified_roster() {
        let keys = [[1; 48], [2; 48], [3; 48], [4; 48], [5; 48]];
        super::with_first(&keys, |schedule, parent, network, id, policy, evidence| {
            let d = first(schedule, &parent, &network, &id, policy, evidence).unwrap();
            assert_eq!(Some(d), Case::new(Options::default()).read());
        });
    }

    use crate::handlers::standing::follow::{retained::Archive, Checkpoint};

    fn bound_to(d: &First) -> captured::Anchor {
        captured::Anchor { height: d.anchor_height, root: d.anchor_root, authority: d.authority(), witness_height: 422 }
    }

    // Construct only synthetic committed states. These helpers model a
    // selected branch; validating real blocks still belongs to the node.
    fn branch(c: &Case, tag: u8, omit: u8, advance: bool, stale: u8) -> (Archive<'_>, Checkpoint) {
        use chain_state::state::StateWrite;
        let mut archive = Archive::new(&c.schedule).unwrap();
        let m = c.schedule.epoch(c.release_slot).unwrap() + 2;
        let slot = |e| c.schedule.epoch_first_slot(e).unwrap();
        let rows = [&c.release, &c.random_state, &c.epoch_mix, &c.roster];
        let mut image = State::new();
        for p in rows {
            StateWrite::set(&mut image, &p.proof.state_key, p.proof.value.clone().unwrap()).unwrap();
        }
        let (h, f) = checkpoint(&image, &c.schedule, slot(m + 1), 421, tag);
        let anchor = archive.append(&h, &f).unwrap();
        assert_eq!(anchor.root, c.finalized);
        for (i, p) in rows.into_iter().enumerate() {
            if omit != i as u8 + 1 {
                archive.retain(p.clone()).unwrap();
            }
        }

        let mut marker = State::new();
        let first = Finality {
            finalized: ChainCheckpoint { epoch: m + 1 + u64::from(stale == 2), root: anchor.root },
            ..Default::default()
        };
        typed::put(&mut marker, &keys::finality(), &first).unwrap();
        let (mut h, f) = checkpoint(&marker, &c.schedule, slot(m + 3), 422, 11);
        h.parent_root = anchor.root;
        let source = archive.append(&h, &f).unwrap();
        if omit != 5 {
            archive.retain(Archive::witness(&h, &f, &marker, &keys::finality()).unwrap()).unwrap();
        }
        if !advance {
            return (archive, source);
        }

        // Empty slots cover the following epoch boundary. The checkpoint
        // is the immediately preceding accepted block, not an invented slot.
        let mut current = State::new();
        let fin = Finality {
            finalized: ChainCheckpoint {
                epoch: if stale == 2 { m + 1 } else { m + 4 },
                root: if stale != 0 { anchor.root } else { source.root },
            },
            ..Default::default()
        };
        typed::put(&mut current, &keys::finality(), &fin).unwrap();
        let (mut h, f) = checkpoint(&current, &c.schedule, slot(m + 6), 423, 12);
        h.parent_root = source.root;
        let head = archive.append(&h, &f).unwrap();
        if omit != 6 {
            archive.retain(Archive::witness(&h, &f, &current, &keys::finality()).unwrap()).unwrap();
        }
        (archive, head)
    }

    #[test]
    fn the_original_anchor_survives_an_advance_in_finality_and_empty_slots() {
        let c = Case::new(Options::default());
        let first = c.read().unwrap();
        let bound = bound_to(&first);
        for advanced in [false, true] {
            let (archive, tip) = branch(&c, 1, 0, advanced, 0);
            let view = archive.view(tip).unwrap();
            let d = captured::reopen(&c.schedule, &view, tip, &ID, POLICY, bound, &c.entries).unwrap();
            assert_eq!(d, first);
            assert_eq!(d.authority(), bound.authority);
        }
    }

    #[test]
    fn an_orphaned_anchor_cannot_be_rebound_even_with_the_same_table() {
        let c = Case::new(Options::default());
        let d = Case::new(Options { fork: 1, ..Default::default() });
        let old = c.read().unwrap();
        let new = d.read().unwrap();
        assert_eq!(old.table, new.table);
        let (a, p) = branch(&c, 1, 0, true, 0);
        let (b, q) = branch(&d, 2, 0, true, 0);
        let v = a.view(p).unwrap();
        let w = b.view(q).unwrap();
        let bound = bound_to(&old);
        assert!(captured::reopen(&c.schedule, &v, q, &ID, POLICY, bound, &c.entries).is_none());
        assert!(captured::reopen(&d.schedule, &w, q, &ID, POLICY, bound, &d.entries).is_none());
        let mixed = captured::Anchor { root: new.anchor_root, ..bound };
        assert!(captured::reopen(&d.schedule, &w, q, &ID, POLICY, mixed, &d.entries).is_none());
        assert_eq!(captured::reopen(&d.schedule, &w, q, &ID, POLICY, bound_to(&new), &d.entries), Some(new));
    }

    #[test]
    fn every_old_and_current_record_is_required_to_reopen_the_draw() {
        let c = Case::new(Options::default());
        let bound = bound_to(&c.read().unwrap());
        for omit in 1..=6 {
            let (archive, tip) = branch(&c, 1, omit, true, 0);
            let view = archive.view(tip).unwrap();
            assert!(captured::reopen(&c.schedule, &view, tip, &ID, POLICY, bound, &c.entries).is_none());
        }
        // Reject an inconsistent checkpoint and a regression that
        // reuses the same accepted block across two empty epochs.
        for stale in [1, 2] {
            let (archive, tip) = branch(&c, 1, 0, true, stale);
            let view = archive.view(tip).unwrap();
            assert!(captured::reopen(&c.schedule, &view, tip, &ID, POLICY, bound, &c.entries).is_none());
        }
    }

    #[test]
    fn original_height_policy_members_and_checkpoint_must_match() {
        let c = Case::new(Options::default());
        let bound = bound_to(&c.read().unwrap());
        let (archive, tip) = branch(&c, 1, 0, true, 0);
        let view = archive.view(tip).unwrap();
        for mut b in [
            captured::Anchor { height: 420, ..bound },
            captured::Anchor { witness_height: 421, ..bound },
            captured::Anchor { witness_height: 423, ..bound },
            captured::Anchor { witness_height: 424, ..bound },
            captured::Anchor { authority: ZERO32, ..bound },
        ] {
            assert!(captured::reopen(&c.schedule, &view, tip, &ID, POLICY, b, &c.entries).is_none());
            b.authority[0] ^= 1;
            assert!(captured::reopen(&c.schedule, &view, tip, &ID, POLICY, b, &c.entries).is_none());
        }
        let swapped = Policy { binding: [41; 32], ..POLICY };
        assert!(captured::reopen(&c.schedule, &view, tip, &ID, swapped, bound, &c.entries).is_none());
        let mut entries = c.entries.clone();
        entries[0].weight += 1;
        assert!(captured::reopen(&c.schedule, &view, tip, &ID, POLICY, bound, &entries).is_none());
        let wrong = Checkpoint { time_ms: tip.time_ms + 1, ..tip };
        assert!(captured::reopen(&c.schedule, &view, wrong, &ID, POLICY, bound, &c.entries).is_none());
    }

    #[derive(Clone, Copy, Default)]
    struct TransitionFault {
        skip: u64,
        omitted: u8,
        changed: u8,
        branch: u8,
    }

    struct Transition<'s> {
        archive: Archive<'s>,
        parent: Checkpoint,
        entries: Vec<RosterEntry>,
        request: captured::Request,
        trigger_slot: u64,
        switch_ms: u64,
        day: u32,
    }

    impl Transition<'_> {
        fn observation(&self, schedule: &Schedule) -> Option<First> {
            let view = self.archive.view(self.parent).ok()?;
            captured::renewal(schedule, &view, self.parent, &ID, POLICY, self.request, &self.entries)
        }
        fn claim(&self, draw: &First) -> captured::Renewal {
            let anchor = captured::Anchor { witness_height: self.request.witness_height, ..bound_to(draw) };
            captured::Renewal {
                term: draw.term,
                trigger_slot: draw.trigger_slot,
                trigger_epoch: draw.trigger_epoch,
                anchor,
            }
        }
        fn verify(&self, schedule: &Schedule, claim: captured::Renewal) -> Option<First> {
            let view = self.archive.view(self.parent).ok()?;
            captured::reopen_renewal(schedule, &view, self.parent, &ID, POLICY, claim, &self.entries)
        }
    }

    // Model an observed boundary with two consecutive accepted blocks.
    // The archive stores only the requested records. The current state
    // deliberately lacks the original roster and mix.
    fn future(schedule: &Schedule, release_slot: u64, term: u32, fault: TransitionFault) -> Transition<'_> {
        extend(schedule, release_slot, term, fault, None, keys_for(5))
    }

    fn extend<'a>(
        schedule: &'a Schedule,
        release_slot: u64,
        term: u32,
        fault: TransitionFault,
        past: Option<&'a Case>,
        mut entries: Vec<RosterEntry>,
    ) -> Transition<'a> {
        let (mut archive, base, mut prior) = if let Some(c) = past {
            let (history, tip) = branch(c, 1, 0, true, 0);
            (history, tip.height, tip.root)
        } else {
            (Archive::new(schedule).unwrap(), 598, [41; 32])
        };
        let release_ms = schedule.slot_start_ms(release_slot).unwrap();
        let switch_ms = chain_tx::champion_keys::switch_opens(release_ms, term - 1).unwrap();
        let previous = schedule.slot_at_ms(switch_ms - 1).unwrap();
        let trigger_slot = previous + 1 + fault.skip;
        let m = schedule.epoch(trigger_slot).unwrap() + 2;
        let first = |e| schedule.epoch_first_slot(e).unwrap();
        let day = u32::try_from(schedule.cycle_day(first(m)).unwrap()).unwrap();
        let release_key = keys::champion_release(&ID);
        let mut append = |state: &State, slot: u64, height: u64, rows: &[Vec<u8>]| {
            let (mut h, f) = checkpoint(state, schedule, slot, height, fault.branch + 1);
            h.parent_root = prior;
            let point = archive.append(&h, &f).unwrap();
            prior = point.root;
            for key in rows {
                archive.retain(Archive::witness(&h, &f, state, key).unwrap()).unwrap();
            }
            point
        };

        let mut records = State::new();
        for (index, slot) in [(1u8, previous), (2, trigger_slot)] {
            if fault.omitted == 1 && index == 1 {
                continue;
            }
            let observed = if fault.changed == index { release_slot - 1 } else { release_slot };
            let release = ChampionRelease { time_ms: schedule.slot_start_ms(observed).unwrap(), slot: observed };
            typed::put(&mut records, &release_key, &release).unwrap();
            let rows = if fault.omitted == index + 1 { vec![] } else { vec![release_key.to_vec()] };
            append(&records, slot, base + u64::from(index), &rows);
        }
        typed::put(&mut records, &release_key, &ChampionRelease { time_ms: release_ms, slot: release_slot }).unwrap();
        records::write(
            &mut records,
            &keys::randao_state(),
            vec![
                Value::Bytes(vec![71; 32]),
                Value::Uint((m + 1).into()),
                Value::Uint(m.into()),
                Value::Bytes(vec![72; 32]),
            ],
        )
        .unwrap();
        records::write(&mut records, &keys::randao_mix(m), vec![Value::Bytes(MIX.to_vec())]).unwrap();
        entries[2].active = false;
        let n = entries.len() as u32;
        let top = top_of(&entries).unwrap();
        let w = entries.iter().map(|e| e.weight).sum();
        let x = entries.iter().filter(|e| e.active).map(|e| e.weight).sum();
        let roster =
            Roster { keys: n, accounts: n, w, x, f: 0, top, roster_root: root(day, n, &top, w, x, 0), flags: 0 };
        typed::put(&mut records, &keys::roster(day), &roster).unwrap();
        let mut rows = vec![
            release_key.to_vec(),
            keys::randao_state().to_vec(),
            keys::randao_mix(m).to_vec(),
            keys::roster(day).to_vec(),
        ];
        if fault.omitted == 4 {
            rows.truncate(3);
        }
        let anchor = append(&records, first(m + 1), base + 3, &rows);
        let mut source = State::new();
        let f = Finality { finalized: ChainCheckpoint { epoch: m + 1, root: anchor.root }, ..Default::default() };
        typed::put(&mut source, &keys::finality(), &f).unwrap();
        let marker = append(&source, first(m + 3), base + 4, &[keys::finality().to_vec()]);
        let mut live = State::new();
        let f = Finality { finalized: ChainCheckpoint { epoch: m + 4, root: marker.root }, ..Default::default() };
        typed::put(&mut live, &keys::finality(), &f).unwrap();
        let parent = append(&live, first(m + 6), base + 5, &[keys::finality().to_vec()]);
        let request = captured::Request { term, witness_height: marker.height };
        Transition { archive, parent, entries, request, trigger_slot, switch_ms, day }
    }

    #[test]
    fn later_terms_use_the_first_accepted_block_even_after_an_empty_epoch() {
        let (schedule, release) = clock();
        for (term, skip) in [(1, 0), (1, 17), (8, 9)] {
            let b = future(&schedule, release, term, TransitionFault { skip, ..Default::default() });
            let d = b.observation(&schedule).unwrap();
            assert_eq!(d.term, term);
            assert_eq!(d.release_slot, release);
            assert_eq!(d.trigger_slot, b.trigger_slot);
            assert!(d.trigger_slot > release);
            assert_eq!(d.trigger_epoch, schedule.epoch(d.trigger_slot).unwrap());
            assert_eq!(d.draw_epoch, d.trigger_epoch + 2);
            assert_eq!(d.draw_day, b.day);
            assert_eq!(d.first_attempt_slot, schedule.epoch_first_slot(d.trigger_epoch + 5).unwrap());
            let claim = b.claim(&d);
            assert_eq!(b.verify(&schedule, claim), Some(d.clone()));
            let view = b.archive.view(b.parent).unwrap();
            let find = |root: &B32, inclusion| {
                captured::witness(&view, b.parent, claim.anchor.height, root, d.draw_epoch, inclusion)
            };
            assert_eq!(find(&claim.anchor.root, b.parent.height + 1), Some(claim.anchor.witness_height));
            assert_eq!(find(&claim.anchor.root, claim.anchor.witness_height), None);
            assert_eq!(find(&[79; 32], b.parent.height + 1), None);
            assert!(captured::reopen(&schedule, &view, b.parent, &ID, POLICY, claim.anchor, &b.entries).is_none());
            let mut zero = d.clone();
            zero.term = 0;
            assert_ne!(zero.authority(), d.authority());
        }
    }

    #[test]
    fn binding_the_epoch_alone_cannot_move_the_trigger_to_a_later_slot() {
        let (schedule, release) = clock();
        let b = future(&schedule, release, 1, TransitionFault::default());
        let d = b.observation(&schedule).unwrap();
        let claim = b.claim(&d);
        for changed in [
            captured::Renewal { trigger_slot: d.trigger_slot + 1, ..claim },
            captured::Renewal { trigger_epoch: d.trigger_epoch + 1, ..claim },
            captured::Renewal { term: 0, ..claim },
            captured::Renewal { term: 2, ..claim },
            captured::Renewal { term: u32::MAX, ..claim },
        ] {
            assert!(b.verify(&schedule, changed).is_none());
        }
    }

    #[test]
    fn both_boundary_states_must_prove_the_same_release_as_the_draw() {
        let (schedule, release) = clock();
        for omitted in 1..=4 {
            let b = future(&schedule, release, 1, TransitionFault { omitted, ..Default::default() });
            assert!(b.observation(&schedule).is_none());
        }
        for changed in [1, 2] {
            let b = future(&schedule, release, 1, TransitionFault { changed, ..Default::default() });
            assert!(b.observation(&schedule).is_none());
        }
    }

    #[test]
    fn a_switch_prepares_the_next_term_and_never_shortens_the_current_one() {
        let (schedule, release) = clock();
        let b = future(&schedule, release, 3, TransitionFault::default());
        let d = b.observation(&schedule).unwrap();
        let start = chain_tx::champion_keys::term_start(d.release_ms, 3).unwrap();
        let end = chain_tx::champion_keys::term_start(d.release_ms, 4).unwrap();
        assert_eq!(end - start, 30 * DAY);
        assert_eq!(phase(d.release_ms, b.switch_ms - 1, 3), None);
        assert_eq!(phase(d.release_ms, b.switch_ms, 2), Some(TermPhase::Current));
        assert_eq!(phase(d.release_ms, b.switch_ms, 3), Some(TermPhase::SwitchWindow));
        assert_eq!(phase(d.release_ms, b.switch_ms, 4), None);
        assert_eq!(phase(d.release_ms, start, 2), None);
        assert_eq!(d.phase_at(&schedule, d.first_attempt_slot - 1), None);
        let when = |t| d.phase_at(&schedule, schedule.slot_at_ms(t).unwrap());
        assert_eq!(when(start - 1), Some(TermPhase::SwitchWindow));
        for t in [start, start + 7 * DAY, end - 1] {
            assert_eq!(when(t), Some(TermPhase::Current));
        }
        assert_eq!(when(end), None);
    }

    #[test]
    fn first_activity_after_the_switch_can_land_after_the_term_has_started() {
        let (schedule, release) = clock();
        let step = u64::from(schedule.rules_at(release).unwrap().slot_ms);
        let delayed = future(&schedule, release, 1, TransitionFault { skip: 4 * DAY / step, ..Default::default() });
        let d = delayed.observation(&schedule).unwrap();
        assert_eq!(d.phase_at(&schedule, d.first_attempt_slot), Some(TermPhase::Current));
        // The first accepted block at the redraw boundary cannot by
        // itself identify which attempt's key the committee approved.
        let ambiguous = future(&schedule, release, 1, TransitionFault { skip: 10 * DAY / step, ..Default::default() });
        assert!(ambiguous.observation(&schedule).is_none());
    }

    #[test]
    fn a_different_branch_or_changed_historical_weight_invalidates_renewal() {
        let (schedule, release) = clock();
        let mut a = future(&schedule, release, 1, TransitionFault::default());
        let b = future(&schedule, release, 1, TransitionFault { branch: 1, ..Default::default() });
        let d = a.observation(&schedule).unwrap();
        let sibling = b.observation(&schedule).unwrap();
        assert_eq!(sibling.table, d.table);
        assert_ne!(sibling.authority(), d.authority());
        let claim = a.claim(&d);
        assert!(b.verify(&schedule, claim).is_none());
        a.entries[0].weight += 1;
        assert!(a.verify(&schedule, claim).is_none());
    }

    pub(crate) struct RenewalFixture<'a> {
        pub schedule: &'a Schedule,
        pub view: crate::handlers::standing::follow::retained::View<'a>,
        pub parent: Checkpoint,
        pub id: B32,
        pub policy: Policy,
        pub request: captured::Request,
        pub entries: &'a [RosterEntry],
        pub prior: captured::Anchor,
        pub prior_entries: &'a [RosterEntry],
    }

    /// This fixture supplies two successive draw histories on a single
    /// synthetic branch. It carries no authorizations or action receipts.
    pub(crate) fn with_renewal<R>(
        old_keys: &[[u8; 48]],
        new_keys: &[[u8; 48]],
        f: impl FnOnce(RenewalFixture<'_>) -> R,
    ) -> R {
        let c = Case::from_entries(Options::default(), sample_entries(old_keys));
        let prior = bound_to(&c.read().unwrap());
        let b = extend(&c.schedule, c.release_slot, 1, TransitionFault::default(), Some(&c), sample_entries(new_keys));
        let view = b.archive.view(b.parent).unwrap();
        f(RenewalFixture {
            schedule: &c.schedule,
            view,
            parent: b.parent,
            id: ID,
            policy: POLICY,
            request: b.request,
            entries: &b.entries,
            prior,
            prior_entries: &c.entries,
        })
    }

    #[test]
    fn both_terms_use_one_accepted_branch_and_the_original_release() {
        let old = [[1; 48], [2; 48], [3; 48], [4; 48], [5; 48]];
        let new = [[11; 48], [12; 48], [13; 48], [14; 48], [15; 48]];
        let expected = super::with_first(&old, |s, p, n, id, policy, e| first(s, &p, &n, &id, policy, e).unwrap());
        super::with_renewal(&old, &new, |b| {
            let prior =
                captured::reopen(b.schedule, &b.view, b.parent, &b.id, b.policy, b.prior, b.prior_entries).unwrap();
            assert_eq!(expected, prior);
            let next = captured::renewal(b.schedule, &b.view, b.parent, &b.id, b.policy, b.request, b.entries).unwrap();
            assert_eq!((prior.term, next.term), (0, 1));
            for d in [&prior, &next] {
                assert_eq!(d.seat_keys.len(), usize::from(d.policy.seats));
                for h in &d.holders {
                    assert_eq!(d.seat_keys.iter().filter(|key| **key == h.key_id).count(), usize::from(h.count));
                }
                let digest = Abi::tagged("6529.ChampionSeatTable.v1")
                    .bytes32(&d.network)
                    .bytes32(&d.champion)
                    .uint(d.term.into())
                    .uint(d.draw_day.into())
                    .bytes32(&d.mix)
                    .hash_with_words(&d.seat_keys);
                assert_eq!(digest, d.table);
            }
            assert_eq!((prior.release_ms, prior.release_slot), (next.release_ms, next.release_slot));
            assert_eq!((prior.anchor_height, next.anchor_height, b.parent.height), (421, 426, 428));
            assert_ne!(prior.authority(), next.authority());
            assert!(next.holders.iter().all(|h| new.contains(&h.pubkey)));
            assert!(
                captured::renewal(b.schedule, &b.view, b.parent, &b.id, b.policy, b.request, b.prior_entries).is_none()
            );
            assert!(captured::reopen(b.schedule, &b.view, b.parent, &b.id, b.policy, b.prior, b.entries).is_none());
        });
    }
}

// An isolated comparison of the smallest complete service snapshot.
// No operation, family or witness issuer is registered by this module.
// Source and point are already authenticated by the executor in this
// model. An event stream without an independently committed post-state
// cannot supply either a negative conflict result or a complete view.
#[cfg(test)]
mod duty_projection {
    use super::*;
    use std::collections::BTreeSet;

    const DOMAIN: &[u8] = b"6529/champion/service-fixture/v1";

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Scope {
        network: B32,
        champion: B32,
        birth: B32,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Point {
        parent: B32,
        prefix: B32,
        cursor: u64,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    enum Role {
        Runner,
        Auditor,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Assignment {
        original: B32,
        actor: B32,
        role: Role,
    }

    #[derive(Clone, Copy)]
    enum Event {
        Assign(Assignment),
        End(Assignment),
        Owe(Assignment, B32),
        Discharge(Assignment, B32),
        Unchanged,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct Row {
        assignment: Assignment,
        active: bool,
        owed: BTreeSet<B32>,
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct Snapshot {
        scope: Scope,
        at: Point,
        rows: BTreeMap<B32, Row>,
        obligations: u32,
    }

    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    struct Seal {
        at: Point,
        scope: Scope,
        assignments: u32,
        obligations: u32,
        digest: B32,
    }

    impl Snapshot {
        // A missing initial record is not evidence of an empty set.
        fn begin(birth: Option<Seal>, scope: Scope) -> Option<Self> {
            let birth = birth?;
            if scope.network == ZERO32
                || scope.champion == ZERO32
                || scope.birth == ZERO32
                || birth.scope != scope
                || birth.at.prefix != scope.birth
                || birth.at.cursor != 0
            {
                return None;
            }
            let empty = Self { scope, at: birth.at, rows: BTreeMap::new(), obligations: 0 };
            (empty.seal(0)?.0 == birth).then_some(empty)
        }

        // The comparison uses a caller's metered bound, not a protocol
        // limit. Check committed counts before walking any collection.
        fn seal(&self, budget: u32) -> Option<(Seal, usize)> {
            let at = self.at;
            if at.parent == ZERO32 || at.prefix == ZERO32 {
                return None;
            }
            let assignments = u32::try_from(self.rows.len()).ok()?;
            if assignments.checked_add(self.obligations)? > budget {
                return None;
            }
            let mut payload = Vec::new();
            let mut total = 0u32;
            for (id, row) in &self.rows {
                let a = row.assignment;
                if a.original != *id
                    || a.original == ZERO32
                    || a.actor == ZERO32
                    || (!row.active && row.owed.is_empty())
                {
                    return None;
                }
                let count = u32::try_from(row.owed.len()).ok()?;
                total = total.checked_add(count)?;
                if total > self.obligations {
                    return None;
                }
                payload.extend(*id);
                payload.extend(a.actor);
                payload.push(match a.role {
                    Role::Runner => 1,
                    Role::Auditor => 2,
                });
                payload.push(u8::from(row.active));
                payload.extend(count.to_be_bytes());
                for debt in &row.owed {
                    if *debt == ZERO32 {
                        return None;
                    }
                    payload.extend(*debt);
                }
            }
            if total != self.obligations {
                return None;
            }
            let scope = self.scope;
            let digest = keccak256_parts(&[
                DOMAIN,
                &scope.network,
                &scope.champion,
                &scope.birth,
                &at.parent,
                &at.prefix,
                &at.cursor.to_be_bytes(),
                &assignments.to_be_bytes(),
                &total.to_be_bytes(),
                &payload,
            ]);
            Some((Seal { scope, at, assignments, obligations: total, digest }, DOMAIN.len() + 176 + payload.len()))
        }

        fn change(&mut self, event: Event) -> Option<()> {
            let a = match event {
                Event::Unchanged => return Some(()),
                Event::Assign(a) => {
                    if self.rows.contains_key(&a.original) {
                        return None;
                    }
                    self.rows.insert(a.original, Row { assignment: a, active: true, owed: BTreeSet::new() });
                    return Some(());
                }
                Event::End(a) | Event::Owe(a, _) | Event::Discharge(a, _) => a,
            };
            let row = self.rows.get_mut(&a.original)?;
            if row.assignment != a {
                return None;
            }
            match event {
                Event::End(_) if row.active => row.active = false,
                Event::Owe(_, debt) if row.active && debt != ZERO32 => {
                    if !row.owed.insert(debt) {
                        return None;
                    }
                    self.obligations = self.obligations.checked_add(1)?;
                }
                Event::Discharge(_, debt) => {
                    if !row.owed.remove(&debt) {
                        return None;
                    }
                    self.obligations = self.obligations.checked_sub(1)?;
                }
                _ => return None,
            }
            if !row.active && row.owed.is_empty() {
                self.rows.remove(&a.original)?;
            }
            Some(())
        }

        // Both seals come from the trusted ordered execution transcript,
        // including scheduled operations. Prefix binds the entire branch
        // and ordinal. The caller supplies its authenticated successor.
        fn step(&self, before: Seal, after: Seal, event: Event, budget: u32) -> Option<Self> {
            if self.seal(budget)?.0 != before
                || self.scope != after.scope
                || after.at.cursor != before.at.cursor.checked_add(1)?
                || after.at.prefix == before.at.prefix
                || after.assignments.checked_add(after.obligations)? > budget
            {
                return None;
            }
            match event {
                Event::Assign(a) if a.original != after.at.prefix => return None,
                Event::Owe(_, id) if id != after.at.prefix => return None,
                _ => {}
            }
            let mut next = self.clone();
            next.at = after.at;
            next.change(event)?;
            (next.seal(budget)?.0 == after).then_some(next)
        }

        fn principals(&self, scope: Scope, current: Option<Seal>, budget: u32) -> Option<Vec<B32>> {
            let expected = current?;
            if expected.scope != scope || self.seal(budget)?.0 != expected {
                return None;
            }
            Some(self.rows.values().map(|r| r.assignment.actor).collect())
        }
    }

    fn birth() -> Snapshot {
        let scope = Scope { network: [1; 32], champion: [2; 32], birth: [3; 32] };
        let at = Point { parent: [4; 32], prefix: scope.birth, cursor: 0 };
        Snapshot { scope, at, rows: BTreeMap::new(), obligations: 0 }
    }

    fn assignment(id: u8) -> Assignment {
        Assignment { original: [id; 32], actor: [9; 32], role: Role::Runner }
    }

    // The fixtures stand in for admitted sources only within these tests.
    fn trusted(snapshot: &Snapshot, event: Event, next: u8) -> Seal {
        let mut accepted = snapshot.clone();
        accepted.at.prefix = [next; 32];
        accepted.at.cursor += 1;
        accepted.change(event).unwrap();
        accepted.seal(512).unwrap().0
    }

    fn accept(snapshot: &Snapshot, event: Event, next: u8) -> Snapshot {
        let after = trusted(snapshot, event, next);
        snapshot.step(snapshot.seal(512).unwrap().0, after, event, 512).unwrap()
    }

    #[test]
    fn outstanding_obligations_survive_end_and_require_exact_discharge() {
        let empty = birth();
        let start = empty.seal(0).unwrap().0;
        let scope = empty.scope;
        assert!(Snapshot::begin(None, scope).is_none());
        assert!(empty.principals(scope, None, 0).is_none());
        let s = Snapshot::begin(Some(start), scope).unwrap();
        assert_eq!(s.principals(scope, Some(start), 0), Some(vec![]));
        let a = assignment(5);
        let assigned = accept(&s, Event::Assign(a), 5);
        let owing = accept(&assigned, Event::Owe(a, [6; 32]), 6);
        let owing = accept(&owing, Event::Owe(a, [7; 32]), 7);
        let ended = accept(&owing, Event::End(a), 8);
        let part = accept(&ended, Event::Discharge(a, [6; 32]), 9);
        let before = part.seal(2).unwrap().0;
        let final_event = Event::Discharge(a, [7; 32]);
        let after = trusted(&part, final_event, 10);
        assert_eq!(part.principals(scope, Some(before), 2), Some(vec![a.actor]));
        assert!(part.step(before, after, Event::Discharge(a, [6; 32]), 2).is_none());
        assert!(part.step(before, after, Event::Unchanged, 2).is_none());
        assert!(part.step(before, after, final_event, 1).is_none());
        assert_eq!(part.seal(2).unwrap().0, before);
        let done = part.step(before, after, final_event, 2).unwrap();
        assert_eq!(done.principals(scope, Some(after), 0), Some(vec![]));
        assert!(part.principals(scope, Some(after), 2).is_none());
    }

    #[test]
    fn the_same_cursor_on_a_sibling_branch_and_an_omitted_change_never_prove_clearance() {
        let s = birth();
        let start = s.seal(0).unwrap().0;
        let a = Assignment { role: Role::Auditor, ..assignment(11) };
        let yes = Event::Assign(a);
        let current = trusted(&s, yes, 11);
        for wrong in
            [Event::Unchanged, Event::Assign(assignment(11)), Event::Assign(Assignment { actor: [44; 32], ..a })]
        {
            assert!(s.step(start, current, wrong, 1).is_none());
        }
        let mut gap = current;
        gap.at.cursor += 1;
        assert!(s.step(start, gap, yes, 1).is_none());
        let now = s.step(start, current, yes, 1).unwrap();
        let mut sibling = now.clone();
        sibling.at.parent = [19; 32];
        assert!(sibling.principals(s.scope, Some(current), 1).is_none());
        let wrong = Scope { champion: [77; 32], ..s.scope };
        assert!(now.principals(wrong, Some(current), 1).is_none());
        assert!(now.step(start, current, yes, 1).is_none());
    }

    #[test]
    fn projected_service_blocks_an_actual_verified_draw_until_last_due_item_finishes() {
        use crate::typed::Principal;
        use chain_state::State;
        let keys = [[1; 48], [2; 48], [3; 48], [4; 48], [5; 48]];
        with_first(&keys, |schedule, parent, network, id, p, evidence| {
            let policy = Policy { seats: 128, threshold: 86, ..p };
            let draw = first(schedule, &parent, &network, &id, policy, evidence).unwrap();
            assert_eq!(draw.holders.len(), 4);
            let mut state = State::new();
            let rows = evidence.entries;
            for item in rows {
                typed::put(
                    &mut state,
                    &keys::principal(&item.account),
                    &Principal { kind: 1, status: Principal::ACTIVE, ..Default::default() },
                )
                .unwrap();
            }
            let mut base = birth();
            base.scope.network = network;
            base.scope.champion = id;
            let actor = rows.iter().find(|e| e.key_id == draw.holders[0].key_id).unwrap().account;
            let a = Assignment { actor, ..assignment(11) };
            let verdict = |s: &Snapshot| {
                let now = s.seal(2).unwrap().0;
                let actors = s.principals(base.scope, Some(now), 2).unwrap();
                conflicts::projection_verdict(&state, &draw, rows, &actors).unwrap()
            };
            assert!(verdict(&base));
            let assigned = accept(&base, Event::Assign(a), 11);
            assert!(!verdict(&assigned));
            let owed = accept(&assigned, Event::Owe(a, [12; 32]), 12);
            let end = accept(&owed, Event::End(a), 13);
            assert!(!verdict(&end));
            let paid = accept(&end, Event::Discharge(a, [12; 32]), 14);
            assert!(verdict(&paid));
        });
    }

    #[test]
    fn full_payload_and_first_unfunded_step_are_measured() {
        let mut s = birth();
        for i in 1..=128u8 {
            let a = assignment(i);
            s.change(Event::Assign(a)).unwrap();
            for k in [1, 2] {
                let mut debt = [i; 32];
                debt[1] = k;
                s.change(Event::Owe(a, debt)).unwrap();
            }
        }
        let (seal, bytes) = s.seal(384).unwrap();
        assert_eq!((seal.assignments, seal.obligations), (128, 256));
        assert_eq!(bytes, DOMAIN.len() + 176 + 70 * 128 + 32 * 256);
        assert!(s.principals(s.scope, Some(seal), 383).is_none());
        assert_eq!(s.principals(s.scope, Some(seal), 384).unwrap().len(), 128);
        let next = Event::End(assignment(1));
        let after = trusted(&s, next, 201);
        assert!(s.step(seal, after, next, 383).is_none());
        assert!(s.step(seal, after, next, 384).is_some());
    }
}
