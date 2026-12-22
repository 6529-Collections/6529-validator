//! Correspondence at a selected finalized parent. A grant is never a proof
//! of how the key was made. No signing, installation or storage here.
use super::{draw_history::First, p61::Statement, timeline::Timeline};
use chain_tx::{
    champion_keys::{check_list, list_digest, term_of},
    hash::{B32, ZERO32},
    ids::{kind, object_id},
};

/// Only a deterministic replay of the canonical accepted records and
/// their authenticated public preimages may give this module these facts.
/// In particular, tx result 0 by itself is not a deciding record.
pub(crate) struct Evidence<'a> {
    timeline: &'a Timeline<'a>,
    source: B32,
    first_id: B32,
    second_id: B32,
    results_slot: u64,
    group_key: B32,
    transcript: B32,
    floor: u16,
    round1s: B32,
}

/// The current accepted-byte schema has no public round-one openings.
/// Do not consult node-local gossip, files, or a caller's claimed outcome.
/// No production constructor until the same openings are reproducible
/// on full and witness execution and their bounded cost is admitted.
pub(crate) fn evidence<'a>(_t: &'a Timeline<'a>, _source: &B32) -> Option<Evidence<'a>> {
    None
}

pub(crate) struct VerifiedOutcome(B32);

impl VerifiedOutcome {
    pub(crate) fn matches(&self, s: &Statement) -> bool {
        s.source() == Ok(self.0)
    }
}

impl VerifiedOutcome {
    pub(crate) fn matches_flex(&self, s: &super::p61_flex::Statement) -> bool {
        s.source() == Ok(self.0)
    }
}
macro_rules! correspondence {
    ($ty:ty,$matches:ident,$verify:ident) => {
        fn $matches(d: &First, s: &$ty) -> bool {
            s.network == d.network
                && s.rule == d.rule
                && s.champion == d.champion
                && s.release_slot == d.release_slot
                && s.release_ms == d.release_ms
                && s.anchor_height == d.anchor_height
                && s.anchor_root == d.anchor_root
                && s.policy == d.policy.binding
                && s.seats == d.policy.seats
                && s.threshold == d.policy.threshold
                && s.term == d.term
                && s.attempt == 0
                && s.trigger_slot == d.trigger_slot
                && s.trigger_epoch == d.trigger_epoch
                && s.draw_epoch == d.draw_epoch
                && s.draw_day == d.draw_day
                && s.draw_root == d.draw_root
                && s.mix == d.mix
                && s.table == d.table
                && s.authority == d.authority()
        }

        pub(crate) fn $verify(t: &Timeline<'_>, d: &First, s: &$ty, proof: &Evidence<'_>) -> Option<VerifiedOutcome> {
            let source = s.source().ok()?;
            if source == ZERO32
                || source != proof.source
                || !std::ptr::eq(t, proof.timeline)
                || t.network() != s.network
                || !$matches(d, s)
                || t.first_slot() > d.first_attempt_slot
                || s.first_id != proof.first_id
                || s.second_id != proof.second_id
                || s.group_key != proof.group_key
                || s.transcript != proof.transcript
                || s.floor != proof.floor
                || s.round1s != proof.round1s
            {
                return None;
            }
            let grant = t.grant(&s.champion, s.term, &s.grant_id, &s.key_id, &s.group_key)?;
            let (height, root) = t.finalized();
            if root == ZERO32
                || height < grant.height
                || grant.relay == ZERO32
                || object_id(&grant.relay, 0, kind::CAPABILITY) != s.grant_id
                || grant.time_ms != s.installed_ms
                || t.schedule().slot_start_ms(grant.slot)? != grant.time_ms
                || term_of(s.release_ms, grant.not_before) != Some(s.term)
                || grant.not_before > s.valid_from_ms
                || grant.expires_at < s.expires_ms
                || proof.results_slot > grant.slot
            {
                return None;
            }
            let mut first = None;
            let mut second = None;
            for (slot, h, tx, id, body) in t.lists() {
                let (step, expected) = if id == s.first_id {
                    (1, s.first_digest)
                } else if id == s.second_id {
                    (2, s.second_digest)
                } else {
                    continue;
                };
                if check_list(body).is_err()
                    || body.champion != d.champion
                    || body.term != d.term
                    || body.seat_table != d.table
                    || body.attempt != 0
                    || body.mark != 0
                    || body.step != step
                    || body.digest == ZERO32
                    || list_digest(&d.network, body) != expected
                    || slot < d.first_attempt_slot
                    || (h, tx) >= (grant.height, grant.transaction)
                {
                    return None;
                }
                let dest = if step == 1 { &mut first } else { &mut second };
                if dest.replace((slot, h, tx, &body.seats)).is_some() {
                    return None;
                }
            }
            let (a, ah, _, dealers) = first?;
            let (b, bh, _, kept) = second?;
            if a >= b
                || ah >= bh
                || b >= proof.results_slot
                || dealers != kept
                || t.schedule().epoch_first_slot(t.schedule().epoch(b)?.checked_add(3)?)? != proof.results_slot
            {
                return None;
            }
            Some(VerifiedOutcome(source))
        }
    };
}
correspondence!(Statement, draw_matches, verify);
correspondence!(super::p61_flex::Statement, draw_matches_flex, verify_flex);

// A proposal that agrees with its own transcript is insufficient. The
// accepted timeline must also contain the grant and both opening lists.
pub(super) fn assert_missing_grant(t: &Timeline<'_>) {
    use super::{draw_history::Policy, p61_flex::vectors};
    let mut s = vectors::sample(false);
    s.network = t.network();
    let d = First {
        network: s.network,
        rule: s.rule,
        champion: s.champion,
        term: s.term,
        trigger_slot: s.trigger_slot,
        trigger_epoch: s.trigger_epoch,
        release_slot: s.release_slot,
        release_ms: s.release_ms,
        anchor_height: s.anchor_height,
        anchor_root: s.anchor_root,
        policy: Policy { binding: s.policy, seats: s.seats, threshold: s.threshold },
        draw_epoch: s.draw_epoch,
        draw_day: s.draw_day,
        draw_root: s.draw_root,
        mix: s.mix,
        table: s.table,
        first_attempt_slot: t.first_slot(),
        seat_keys: Vec::new(),
        holders: Vec::new(),
    };
    s.authority = d.authority();
    let source = s.source().unwrap();
    let proof = Evidence {
        timeline: t,
        source,
        first_id: s.first_id,
        second_id: s.second_id,
        results_slot: t.first_slot(),
        group_key: s.group_key,
        transcript: s.transcript,
        floor: s.floor,
        round1s: s.round1s,
    };
    assert!(draw_matches_flex(&d, &s));
    assert!(VerifiedOutcome(source).matches_flex(&s));
    assert!(t.grant(&s.champion, s.term, &s.grant_id, &s.key_id, &s.group_key).is_none());
    assert!(verify_flex(t, &d, &s, &proof).is_none());
    assert!(evidence(t, &source).is_none());
    s.transcript[0] ^= 1;
    assert!(!VerifiedOutcome(source).matches_flex(&s));
}
