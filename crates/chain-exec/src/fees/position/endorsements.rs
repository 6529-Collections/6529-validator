//! List relay and node endorsement checks have distinct outcomes. A paid
//! submission consumes its ordinary sender bit even if it cannot decide a
//! step. Only the block driver records the result after a successful item.
use super::{AcceptedPosition, B32};
use crate::{
    consensus::{Bls, Counted},
    handlers::{champion_governance::draw_history::First, Cx},
};
use chain_tx::{
    champion_keys::{self as ck, ChampionList, JOINT_QUORUM, JOINT_SEATS},
    ops::Op,
};

impl super::super::FeeStep<'_> {
    /// The block driver pairs this with the exact successful list receipt.
    /// Invalid records do not compete for first place. A valid second
    /// record has an empty set even if the first excluded one or more keys.
    pub fn verified_list(&self) -> Option<Vec<B32>> {
        self.champion_position()?.list_result.get()?.clone()
    }
}

impl AcceptedPosition<'_> {
    pub(crate) fn check_list(&self, cx: &Cx<'_>, list: &ChampionList) {
        self.list_result.get_or_init(|| {
            if !self.matches(cx)
                || (self.op, self.op_version()) != (0x1136, 1)
                || self.ordinal != 0
                || !matches!(self.source, super::Source::Signed(a)
                    if matches!(&a.op, Op::ChampionList(o) if o.as_ref() == list))
            {
                return None;
            }
            // with_champion_history already verified this parent, height,
            // schedule and branch. No other history supplies a draw.
            let history = self.timeline()?;
            history.recheck_list(list, self.bls)
        });
    }
}

impl super::super::Timeline<'_> {
    /// Rebuild the same derived fact from a verified successful receipt.
    /// The caller must supply the accepted candidate's own parent history.
    pub fn recheck_list(&self, list: &ChampionList, bls: &dyn Bls) -> Option<Vec<B32>> {
        let draw = self.list_draw(list)?;
        if draw.network != self.network() {
            return None;
        }
        verify(draw, list, bls, |key| self.excluded(list, key))
    }
}

fn bit(bits: &[u8], i: usize) -> bool {
    bits[i / 8] & (1 << (i % 8)) != 0
}

fn bitmap(bits: &[u8], len: usize) -> bool {
    bits.len() == len.div_ceil(8) && (len..bits.len() * 8).all(|i| !bit(bits, i))
}

fn verify(
    draw: &First,
    list: &ChampionList,
    bls: &dyn Bls,
    mut excluded: impl FnMut(&B32) -> bool,
) -> Option<Vec<B32>> {
    let holders = &draw.holders;
    if ck::check_list(list).is_err()
        || (draw.champion, draw.term, draw.table) != (list.champion, list.term, list.seat_table)
        || usize::from(draw.policy.seats) != JOINT_SEATS
        || usize::from(draw.policy.threshold) != JOINT_QUORUM
        || draw.seat_keys.len() != JOINT_SEATS
        || holders.is_empty()
        || holders.len() > JOINT_SEATS
        || !holders.windows(2).all(|p| p[0].key_id < p[1].key_id)
        || !bitmap(&list.seats, JOINT_SEATS)
        || !bitmap(&list.endorsers, holders.len())
        || (list.step == 1 && !bitmap(&list.out, holders.len()))
    {
        return None;
    }

    let mut out = Vec::new();
    let mut signers = Vec::new();
    let mut occupied = 0usize;
    for (index, holder) in holders.iter().enumerate() {
        let prior = excluded(&holder.key_id);
        if list.step == 1 {
            if bit(&list.out, index) {
                out.push(holder.key_id);
            } else if prior {
                return None;
            }
        }
        if bit(&list.endorsers, index) {
            // Previously excluded seats have zero voting weight. Every
            // claimed signer still participates in the aggregate check.
            if !prior {
                occupied = occupied.checked_add(usize::from(holder.count))?;
            }
            signers.push((&holder.pubkey, 1u16));
        }
    }
    if occupied < JOINT_QUORUM
        || draw.seat_keys.iter().enumerate().any(|(i, key)| bit(&list.seats, i) && out.binary_search(key).is_ok())
    {
        return None;
    }
    let signature = list.signature.as_slice().try_into().ok()?;
    let digest = ck::list_digest(&draw.network, list);
    (bls.verify_counted(&digest, &signers, signature) == Counted::Verifies).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        consensus::fixture::{mark, Marked},
        handlers::champion_governance::draw_history::{Holder, Policy},
    };
    fn draw() -> First {
        let holders: Vec<_> = (1..=32u8).map(|n| Holder { key_id: [n; 32], pubkey: [n; 48], count: 1 }).collect();
        First {
            network: [2; 32],
            rule: 19,
            champion: [3; 32],
            term: 1,
            trigger_slot: 1,
            trigger_epoch: 1,
            release_slot: 1,
            release_ms: 1,
            anchor_height: 1,
            anchor_root: [4; 32],
            policy: Policy { binding: [5; 32], seats: 32, threshold: 22 },
            draw_epoch: 1,
            draw_day: 1,
            draw_root: [6; 32],
            mix: [7; 32],
            table: [8; 32],
            first_attempt_slot: 2,
            seat_keys: holders.iter().map(|h| h.key_id).collect(),
            holders,
        }
    }
    fn sign(d: &First, l: &mut ChampionList, n: u32) {
        l.signature = mark(&ck::list_digest(&d.network, l), n).to_vec();
    }
    fn sample(d: &First) -> ChampionList {
        let mut l = ChampionList {
            champion: d.champion,
            term: d.term,
            seat_table: d.table,
            step: 1,
            digest: [9; 32],
            seats: vec![255; 4],
            out: vec![0; 4],
            endorsers: vec![255; 4],
            ..Default::default()
        };
        sign(d, &mut l, 32);
        l
    }
    #[test]
    fn accepted_coverage_preserves_the_quorum_boundary() {
        let d = draw();
        let mut l = sample(&d);
        assert_eq!(verify(&d, &l, &Marked, |_| false), Some(vec![]));
        l.endorsers = vec![255, 255, 63, 0];
        sign(&d, &mut l, 22);
        assert!(verify(&d, &l, &Marked, |_| false).is_some());
        l.endorsers[2] = 31;
        sign(&d, &mut l, 21);
        assert!(verify(&d, &l, &Marked, |_| false).is_none());
        l.endorsers.push(1);
        assert!(verify(&d, &l, &Marked, |_| false).is_none());
        let mut l = sample(&d);
        l.signature[95] = 255;
        assert!(verify(&d, &l, &Marked, |_| false).is_none());
        sign(&d, &mut l, 32);
        l.seat_table[0] ^= 1;
        assert!(verify(&d, &l, &Marked, |_| false).is_none());
    }
    #[test]
    fn exclusion_order_and_repeated_seats_are_independent_of_signer_count() {
        let mut d = draw();
        let mut l = sample(&d);
        let old = |id: &B32| id == &[2; 32];
        assert!(verify(&d, &l, &Marked, old).is_none());
        l.out[0] = 3;
        sign(&d, &mut l, 32);
        assert!(verify(&d, &l, &Marked, old).is_none());
        l.seats[0] = 252;
        sign(&d, &mut l, 32);
        assert_eq!(verify(&d, &l, &Marked, old), Some(vec![[1; 32], [2; 32]]));
        l.step = 2;
        l.out.clear();
        l.endorsers = vec![255, 255, 63, 0];
        sign(&d, &mut l, 22);
        assert!(verify(&d, &l, &Marked, old).is_none());
        assert_eq!(verify(&d, &l, &Marked, |_| false), Some(vec![]));
        d.holders.truncate(1);
        d.holders[0].count = 32;
        d.seat_keys.fill([1; 32]);
        l.endorsers = vec![1];
        sign(&d, &mut l, 1);
        assert_eq!(verify(&d, &l, &Marked, |_| false), Some(vec![]));
        l.endorsers[0] |= 2;
        assert!(verify(&d, &l, &Marked, |_| false).is_none());
    }
}
