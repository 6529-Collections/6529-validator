//! Production committee membership, independent of any signing authority.
//! Read a fresh selected branch for each request. An attempt number in a
//! message is a lookup key only. It cannot create a new attempt or grant.
pub mod member;
pub(super) mod relay;
use super::run::DiskChain;
use chain_exec::{
    fees::{First, Timeline},
    typed::{self, ChampionRelease},
    ExecError, Fail,
};
use chain_node::{driver::ports::Cx, engine::history, genesis};
use chain_state::keys;
use chain_tx::{
    champion_keys::{in_reach, term_of, JOINT_QUORUM, JOINT_SEATS},
    hash::{B32, ZERO32},
};
use champion_keys::{
    service::Record,
    wire::{body_cap, Envelope, Kind},
    Session,
};
use std::collections::BTreeMap;

/// A view stays borrowed from the immutable engine, even when the network
/// hands the same message back on a different branch. No serialized cache
/// or caller-provided state can be converted into this type.
pub struct Duty<'a> {
    chain: &'a DiskChain,
    slot: u64,
    view: First,
    attempt: u32,
    preparing: bool,
}

impl Duty<'_> {
    pub fn head(&self) -> B32 {
        self.chain.tree().head()
    }
    pub fn slot(&self) -> u64 {
        self.slot
    }
    pub fn attempt(&self) -> u32 {
        self.attempt
    }
    /// The next term can prepare its key but cannot sign current actions.
    pub fn preparing(&self) -> bool {
        self.preparing
    }
    pub fn draw(&self) -> &First {
        &self.view
    }
    pub fn seats(&self, key: &B32) -> u16 {
        self.view.holders.iter().find(|h| h.key_id == *key).map_or(0, |h| h.count)
    }
}

fn missing() -> ExecError {
    ExecError::Input("selected committee evidence")
}

fn term_phase(release: u64, at: u64, term: u32) -> Option<bool> {
    let current = term_of(release, at)?;
    in_reach(release, at, term).then_some(term != current)
}

fn complete(keys: &[B32], rows: impl Iterator<Item = (B32, u16)>) -> bool {
    if keys.len() != JOINT_SEATS {
        return false;
    }
    let mut previous = ZERO32;
    let mut total = 0usize;
    for (key, n) in rows {
        if key <= previous || n == 0 || keys.iter().filter(|k| **k == key).count() != usize::from(n) {
            return false;
        }
        total += usize::from(n);
        previous = key;
    }
    total == JOINT_SEATS
}

/// A holder cannot replace the message key for the same session. A
/// competing authenticated record disables delivery for that holder.
/// This store never enrolls a key. The current branch must confirm its
/// validator identity and seat every time.
#[derive(Default)]
pub struct Records {
    entries: BTreeMap<B32, Option<Record>>,
}

fn creation(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::Round1 | Kind::Round2 | Kind::Complaint | Kind::Answer | Kind::Result | Kind::List | Kind::Endorse
    )
}

impl Duty<'_> {
    pub fn session(&self) -> Session {
        Session {
            network_id: self.view.network,
            champion_id: self.view.champion,
            term: u64::from(self.view.term),
            attempt: self.attempt,
        }
    }

    /// An accepted announcement does not make its sender a runner.
    pub fn record(&self, records: &mut Records, bytes: &[u8]) -> bool {
        let Ok(row) = Record::decode(bytes) else { return false };
        if row.network_id != self.view.network {
            return false;
        }
        let Some(holder) = self.view.holders.iter().find(|h| h.key_id == row.key_id) else { return false };
        if !row.keys_usable()
            || !matches!(
                self.chain.bls().verify_counted(&row.signed_digest(), &[(&holder.pubkey, 1)], &row.sig),
                chain_exec::consensus::Counted::Verifies
            )
        {
            return false;
        }
        records.keep(row)
    }

    /// Only creation traffic belongs to this attempt. The receiver still
    /// checks the protocol step, transcript and contents. A proposal or
    /// message in a signing round needs its own independent authorizations.
    pub fn delivery(&self, records: &Records, bytes: &[u8]) -> Option<Envelope> {
        let msg = Envelope::decode(bytes).ok()?;
        if !creation(msg.kind)
            || msg.session != self.session()
            || msg.body.len() > body_cap(msg.kind, self.view.policy.seats, self.view.policy.threshold)
        {
            return None;
        }
        let holder = self.view.seat_keys.get(usize::from(msg.seat))?;
        let row = records.entries.get(holder)?.as_ref()?;
        if row.network_id != self.view.network {
            return None;
        }
        msg.verify(&row.message_key).ok()?;
        Some(msg)
    }
}

impl Records {
    fn keep(&mut self, row: Record) -> bool {
        use std::collections::btree_map::Entry;
        match self.entries.entry(row.key_id) {
            Entry::Vacant(slot) => {
                slot.insert(Some(row));
                true
            }
            Entry::Occupied(slot) if slot.get().as_ref().is_some_and(|r| r.is_repeat_of(&row)) => true,
            Entry::Occupied(mut slot) => {
                slot.insert(None);
                false
            }
        }
    }
}

/// The chain NETWORK_ID is distinct from the registry signature domain.
/// Use the actual head and its scheduled execution slot, including when
/// the last accepted parent immediately precedes the joint activation.
pub fn selected<'a>(
    cx: &'a Cx<'_, DiskChain>,
    champion: &B32,
    term: u32,
    requested: Option<u32>,
) -> Result<Option<Duty<'a>>, ExecError> {
    Ok(rounds(cx, champion, term, requested)?.map(|(first, _)| first))
}

type Rounds<'a> = (Duty<'a>, Option<Duty<'a>>);
fn rounds<'a>(
    cx: &'a Cx<'_, DiskChain>,
    champion: &B32,
    term: u32,
    requested: Option<u32>,
) -> Result<Option<Rounds<'a>>, ExecError> {
    let chain = cx.chain;
    let slot = cx.now.slot;
    let at = cx.now.ms;
    if !matches!(cx.following(), chain_node::driver::ports::Follow::Following)
        || cx.choice.head() != Some(chain.tree().head())
        || cx.choice.slot() != slot
        || !cx.now.may_sign
        || chain.sched().slot_at_ms(at) != Some(slot)
    {
        return Ok(None);
    }
    let tree = chain.tree();
    let parent = tree.parent(&tree.head(), tree.head_state()).ok_or_else(missing)?;
    let schedule = chain.sched();
    let rules = schedule.rules_at(slot).ok_or_else(missing)?;
    if !rules.joint_19()
        || genesis::chain_k(&rules.network_id) != Some(1)
        || chain.start().domain.domain() != &chain_tx::consensus::registry_domain()
        || slot < parent.slot
        || *champion == ZERO32
    {
        return Ok(None);
    }
    if schedule.slot_start_ms(parent.slot).is_none_or(|start| start >= at) {
        return Ok(None);
    }
    let release = typed::get::<ChampionRelease, _>(parent.state, &keys::champion_release(champion))?;
    if release.time_ms == 0
        || release.slot > parent.slot
        || schedule.slot_start_ms(release.slot) != Some(release.time_ms)
    {
        return Ok(None);
    }
    let Some(preparing) = term_phase(release.time_ms, at, term) else { return Ok(None) };
    // The same parent-state exclusion as Timeline::active_round. Once a
    // term is installed it cannot have a creation duty, so do not replay
    // the archive merely to rediscover that on each slot.
    if chain_state::records::exists(parent.state, &keys::champion_term_key(champion, term)).map_err(|_| missing())? {
        return Ok(None);
    }
    let store = chain.store();
    let b = history::capture_at(tree, store, &parent, schedule, &[], slot)?.ok_or_else(missing)?;
    b.recover_lists(store, chain.bls())?;
    let accepted = b.items();
    let frames = b.frames(&accepted)?;
    let proof = b.view()?;
    let timeline =
        Timeline::open(&proof, b.checkpoint(), parent.state, at, b.first_slot(), &frames).ok_or_else(missing)?;
    if !timeline.bound(&parent.root, parent.height, at, parent.state, schedule) {
        return Err(missing());
    }
    let rosters = history::Rosters::new(store, &b);
    let attempt = match requested {
        Some(n) if timeline.active_attempt(champion, term, n) => Some(n),
        Some(_) => None,
        None => timeline.current_attempt(champion, term),
    };
    if proof.proof_failure() {
        return Err(missing());
    }
    let Some(attempt) = attempt else { return Ok(None) };
    let resolve = |attempt: u32| -> Result<Option<Duty<'a>>, ExecError> {
        let result = timeline.committee_draw(&rosters, champion, term, attempt);
        if proof.proof_failure() {
            return Err(missing());
        }
        let view = match result {
            Ok(draw) => draw,
            Err(Fail::Rule(_)) => return Ok(None),
            Err(Fail::Stop(e)) => return Err(e),
        };
        if view.network != rules.network_id
            || view.champion != *champion
            || view.term != term
            || view.release_slot != release.slot
            || view.release_ms != release.time_ms
            || slot < view.first_attempt_slot
            || usize::from(view.policy.seats) != JOINT_SEATS
            || usize::from(view.policy.threshold) != JOINT_QUORUM
            || !complete(&view.seat_keys, view.holders.iter().map(|h| (h.key_id, h.count)))
        {
            return Ok(None);
        }
        Ok(Some(Duty { chain, slot, view, attempt, preparing }))
    };
    let Some(primary) = resolve(attempt)? else { return Ok(None) };
    // The preceding draw can be finishing a proved R2 as a new draw
    // begins. Derive this from the same immutable history even on restart.
    let previous = if requested.is_none() {
        match attempt.checked_sub(1) {
            Some(n) if timeline.active_attempt(champion, term, n) => resolve(n)?,
            _ => None,
        }
    } else {
        None
    };
    if proof.proof_failure() {
        return Err(missing());
    }
    Ok(Some((primary, previous)))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn the_next_term_can_prepare_only_in_its_switch_window() {
        use chain_tx::champion_keys::{switch_opens, term_start};
        let release = 500;
        let switch = switch_opens(release, 0).unwrap();
        let next = term_start(release, 1).unwrap();
        assert_eq!(term_phase(release, release - 1, 0), None);
        assert_eq!(term_phase(release, switch - 1, 1), None);
        assert_eq!(term_phase(release, switch, 1), Some(true));
        assert_eq!(term_phase(release, next - 1, 0), Some(false));
        assert_eq!(term_phase(release, next, 0), None);
        assert_eq!(term_phase(release, next, 1), Some(false));
        assert_eq!(term_phase(release, next, 2), None);
    }
    #[test]
    fn creation_never_accepts_a_signing_round() {
        for k in [Kind::Commit, Kind::Package, Kind::Share, Kind::Signature] {
            assert!(!creation(k))
        }
        for k in [Kind::Round1, Kind::Round2, Kind::List, Kind::Endorse, Kind::Complaint, Kind::Answer, Kind::Result] {
            assert!(creation(k))
        }
    }
    #[test]
    fn divergent_record_holds_even_on_repetition() {
        let mut records = Records::default();
        let row = Record { key_id: [1; 32], network_id: [2; 32], message_key: [3; 32], enc_key: [4; 32], sig: [5; 96] };
        assert!(records.keep(row.clone()));
        assert!(records.keep(Record { sig: [6; 96], ..row.clone() }));
        assert!(!records.keep(Record { message_key: [7; 32], ..row.clone() }));
        assert!(!records.keep(row));
    }
    #[test]
    fn holders_count_once_but_keep_each_seat() {
        assert_eq!((JOINT_SEATS, JOINT_QUORUM), (32, 22));
        let a = [1; 32];
        let b = [2; 32];
        let mut keys = [a; 32];
        keys[22..].fill(b);
        let valid = [(a, 22), (b, 10)];
        assert!(complete(&keys, valid.into_iter()));
        assert!(!complete(&keys[..31], valid.into_iter()));
        assert!(!complete(&keys, [(a, 21), (b, 11)].into_iter()));
        assert!(!complete(&keys, [(a, 22), (a, 22)].into_iter()));
        assert!(!complete(&keys, [(b, 10), (a, 22)].into_iter()));
        keys[1] = ZERO32;
        assert!(!complete(&keys, valid.into_iter()));
    }
}
