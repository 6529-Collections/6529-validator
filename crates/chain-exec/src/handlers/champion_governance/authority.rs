//! Bind an already authenticated decision to its exact execution position.
//! A transaction ID identifies a relay, not the underlying decision. The
//! grant for the current term key alone cannot supply this authority.
use super::{
    decisions::{self, Action, Committee, Point},
    require, Cx, Fail,
};
#[cfg(test)]
use super::{p61, roster::Selection, Ballot};
use chain_state::state::StateWrite;
use chain_tx::{
    codes,
    hash::{B32, ZERO32},
    TxHeader,
};

// An executor with authenticated inputs must resolve these privately at the
// selected parent. No transaction field, replay receipt, or caller callback
// is a substitute for either the position or the authenticated decision.
struct Frame {
    header: TxHeader,
    relay: B32,
    network: B32,
    time: u64,
    at: Point,
}

impl Frame {
    fn matches(&self, cx: &Cx<'_>, proposed: Point) -> bool {
        self.at == proposed
            && self.at.height == cx.block.height
            && self.time == cx.block.time_ms
            && self.relay == *cx.tx_id
            && self.header == *cx.header
            && self.network == cx.params.rules.network_id
            && self.network != ZERO32
            && matches!(cx.params.rules.joint_version(), 19 | 20)
            && self.header.rule_version == cx.params.rules.version
    }
}

// The resolved snapshot is a complete, ordered value, including exclusions.
// Do not project an unsorted union of current members and prior approvals.
#[cfg(test)]
fn same_ballot(certified: Option<&Ballot>, proposed: Option<&Ballot>) -> bool {
    match (certified, proposed) {
        (None, None) => true,
        (Some(a), Some(b)) => {
            a.champion == b.champion
                && a.digest == b.digest
                && a.opens == b.opens
                && a.closes == b.closes
                && a.expires == b.expires
                && a.mode == b.mode
                && a.quorum_bps == b.quorum_bps
                && a.candidates == b.candidates
                && a.voters == b.voters
                && a.recused == b.recused
        }
        _ => false,
    }
}

#[cfg(test)]
struct CertifiedCommittee {
    frame: Frame,
    decision: Committee,
    roster: Selection,
}

#[cfg(test)]
struct CertifiedAct {
    frame: Frame,
    decision: Action,
    original: Committee,
    snapshot: Option<Ballot>,
}

fn missing() -> Fail {
    Fail::field(codes::NOT_RELEASED, 0)
}

// The application can only obtain these statements through an independent
// reader of the selected branch. A bitmap, grant or list alone is insufficient.
#[cfg(test)]
mod certificate {
    use super::*;
    use crate::consensus::{Bls, Counted};
    use chain_tx::{consensus::validator_key_id, hash::keccak256_parts};

    #[derive(Clone)]
    struct Holder {
        key_id: B32,
        pubkey: [u8; 48],
        count: u16,
    }

    // Exact order of an already authenticated historical draw with verified
    // enrollment. Neither the relay nor today's roster chooses these keys.
    #[derive(Clone)]
    pub(super) struct Draw(Vec<Holder>);

    impl Draw {
        // Called only after the accepted view has authenticated the original
        // checkpoint, trigger, active historical entries and exact seat table.
        pub(super) fn from_reopened(
            schedule: &chain_tx::schedule::Schedule,
            f: &super::super::draw_history::First,
            s: &p61::Statement,
        ) -> Option<Self> {
            if s.term != f.term
                || s.attempt != 0
                || s.network != f.network
                || s.rule != f.rule
                || s.champion != f.champion
                || s.release_slot != f.release_slot
                || s.release_ms != f.release_ms
                || s.trigger_slot != f.trigger_slot
                || s.trigger_epoch != f.trigger_epoch
                || s.anchor_height != f.anchor_height
                || s.anchor_root != f.anchor_root
                || s.policy != f.policy.binding
                || s.draw_epoch != f.draw_epoch
                || s.draw_day != f.draw_day
                || s.draw_root != f.draw_root
                || s.mix != f.mix
                || s.table != f.table
                || s.authority != f.authority()
                || s.seats != f.policy.seats
                || s.threshold != f.policy.threshold
                || s.installed_ms < schedule.slot_start_ms(f.first_attempt_slot)?
            {
                return None;
            }
            Some(Self(
                f.holders.iter().map(|h| Holder { key_id: h.key_id, pubkey: h.pubkey, count: h.count }).collect(),
            ))
        }

        fn binding(&self, s: &p61::Statement, bls: &dyn Bls) -> Option<B32> {
            if !(1..=128).contains(&self.0.len()) || !(4..=130).contains(&s.seats) || s.threshold != s.seats * 2 / 3 + 1
            {
                return None;
            }
            let mut last = ZERO32;
            let mut total = 0u32;
            let mut rows = Vec::with_capacity(82 * self.0.len());
            for h in &self.0 {
                if h.key_id <= last
                    || h.key_id != validator_key_id(&h.pubkey)
                    || h.count == 0
                    || !bls.decodes_pubkey(&h.pubkey)
                {
                    return None;
                }
                last = h.key_id;
                total += u32::from(h.count);
                rows.extend(h.key_id);
                rows.extend(h.pubkey);
                rows.extend(h.count.to_be_bytes());
            }
            if total != u32::from(s.seats) {
                return None;
            }
            Some(keccak256_parts(&[
                b"6529/champion/draw-authority/v1",
                &s.network,
                &s.rule.to_be_bytes(),
                &s.champion,
                &s.term.to_be_bytes(),
                &s.release_slot.to_be_bytes(),
                &s.release_ms.to_be_bytes(),
                &s.anchor_height.to_be_bytes(),
                &s.anchor_root,
                &s.policy,
                &s.draw_epoch.to_be_bytes(),
                &s.draw_day.to_be_bytes(),
                &s.draw_root,
                &s.mix,
                &s.table,
                &s.attempt.to_be_bytes(),
                &s.seats.to_be_bytes(),
                &s.threshold.to_be_bytes(),
                &(self.0.len() as u16).to_be_bytes(),
                &rows,
            ]))
        }

        fn verifies(&self, bls: &dyn Bls, s: &p61::Statement, digest: &B32, proof: &p61::Proof) -> bool {
            let n = self.0.len();
            if self.binding(s, bls) != Some(s.authority)
                || proof.bits.len() != n.div_ceil(8)
                || (!n.is_multiple_of(8) && proof.bits[n / 8] >> (n % 8) != 0)
            {
                return false;
            }
            let mut signers = Vec::new();
            let mut occupied = 0u16;
            for (i, h) in self.0.iter().enumerate() {
                if proof.bits[i / 8] & (1 << (i % 8)) != 0 {
                    occupied += h.count;
                    // Count occupied seats for quorum, once per key for BLS.
                    signers.push((&h.pubkey, 1u16));
                }
            }
            occupied >= s.threshold
                && bls.decodes_signature(&proof.aggregate)
                && bls.verify_counted(digest, &signers, &proof.aggregate) == Counted::Verifies
        }
    }

    pub(super) struct Approved {
        terms: p61::Statement,
        draw: Draw,
        source: B32,
    }

    pub(super) struct Previous {
        approved: Approved,
        at: Point,
    }

    // prior is the verified, unsuperseded predecessor. Its term has already
    // ended. It may endorse the handover but cannot authorize a new ACT.
    pub(super) fn verify_key(
        bls: &dyn Bls,
        raw: &[u8],
        independent: &p61::Statement,
        draw: &Draw,
        prior: Option<&Previous>,
        now: u64,
    ) -> Option<Approved> {
        let (s, fresh, outgoing) = p61::decode(raw, draw.0.len(), prior.map(|p| p.approved.draw.0.len())).ok()?;
        let source = s.compare(independent, now).ok()?;
        if source == ZERO32 || !draw.verifies(bls, &s, &s.digest(p61::DRAW).ok()?, &fresh) {
            return None;
        }
        match (prior, outgoing) {
            (None, None) if s.term == 0 => {}
            (Some(previous), Some(proof)) => {
                let before = &previous.approved;
                let old = &before.terms;
                if old.network != s.network
                    || old.champion != s.champion
                    || old.release_slot != s.release_slot
                    || old.release_ms != s.release_ms
                    || old.term != s.old_term
                    || old.revision != s.old_revision
                    || old.key_id != s.old_key_id
                    || old.grant_id != s.old_grant_id
                    || old.transcript != s.old_transcript
                    || old.authority != s.old_authority
                    || before.source != s.old_source
                    || old.source().ok()? != s.old_source
                    || previous.at.height != s.old_height
                    || previous.at.transaction != s.old_tx
                    || previous.at.ordinal != s.old_ordinal
                    || !before.draw.verifies(bls, old, &s.digest(p61::PREVIOUS).ok()?, &proof)
                {
                    return None;
                }
            }
            _ => return None,
        }
        Some(Approved { terms: s, draw: draw.clone(), source })
    }

    // The only way to reuse an old approval is an accepted, finalized
    // appointment at that exact position with the matching immutable receipt.
    // Its original source binds the terms without binding a later relay.
    pub(super) fn earlier(
        terms: p61::Statement,
        draw: Draw,
        installed: &Committee,
        selection: &Selection,
        bls: &dyn Bls,
    ) -> Option<Previous> {
        let source = terms.source().ok()?;
        if draw.binding(&terms, bls) != Some(terms.authority) {
            return None;
        }
        let approved = Approved { terms, draw, source };
        if !approved.matches(installed, selection) {
            return None;
        }
        Some(Previous { approved, at: installed.at })
    }
    impl Approved {
        pub(super) fn matches(&self, d: &Committee, selection: &Selection) -> bool {
            let s = &self.terms;
            if !(3..=64).contains(&selection.members.len()) {
                return false;
            }
            let members = selection
                .members
                .iter()
                .map(|m| p61::Member {
                    validator: m.validator,
                    account: m.account,
                    operator: m.operator,
                    weight: m.weight,
                })
                .collect::<Vec<_>>();
            d.source == self.source
                && d.champion == s.champion
                && d.network == s.network
                && d.group_key == s.group_key
                && d.key_id == s.key_id
                && d.grant_id == s.grant_id
                && d.authority == s.authority
                && d.transcript == s.transcript
                && d.commitments == s.round1s
                && d.draw_seats == s.seats
                && d.threshold == s.threshold
                && d.floor == s.floor
                && d.day == s.day
                && d.term == s.term
                && d.revision == s.revision
                && d.roster_root == s.root
                && selection.root == s.root
                && selection.day == s.day
                && selection.term == s.term
                && p61::selection(s.day, s.term, s.root, &members) == Ok(s.selected)
                && d.bill.champion == d.champion
                && d.bill.subject == self.source
                && d.bill.budget == s.budget
                && d.bill.quote == s.quote
                && d.bill.amount == s.amount
                && d.bill.term == s.term
                && d.bill.revision == s.revision
                && d.bill.op == chain_tx::champion_governance::RESHARE
        }

        pub(super) fn action(
            &self,
            bls: &dyn Bls,
            rule: u32,
            a: &Action,
            ballot: Option<&Ballot>,
            proof: &p61::Proof,
            now: u64,
        ) -> bool {
            let r = &a.request;
            let s = &self.terms;
            if r.network != s.network
                || r.champion != s.champion
                || r.term != s.term
                || r.revision != s.revision
                || r.committee_source != self.source
                || r.roster_root != s.root
                || now >= r.expires
                || now < s.installed_ms
                || chain_tx::champion_keys::term_of(s.release_ms, now) != Some(s.term)
            {
                return false;
            }
            let Ok(digest) = p61::action_digest(rule, a, ballot) else {
                return false;
            };
            self.draw.verifies(bls, s, &digest, proof)
        }
    }
    #[cfg(test)]
    mod tests {
        use super::super::super::draw_history as history;
        use super::super::interoperability::Verifier;
        use super::*;
        use blst::min_pk::{AggregateSignature, SecretKey};
        use chain_tx::champion_keys::term_start;
        use keys::bls::{POP_DST, SIG_DST};

        // Matching the public chain-exec test-world BLS API. Disposable
        // deterministic keys are confined to this test and never serialized.
        fn endorse(keys: &[SecretKey], draw: &Draw, mask: u8, digest: B32) -> p61::Proof {
            let signed = draw
                .0
                .iter()
                .enumerate()
                .filter(|(i, _)| mask & (1 << *i) != 0)
                .map(|(_, h)| {
                    keys.iter().find(|k| k.sk_to_pk().compress() == h.pubkey).unwrap().sign(&digest, SIG_DST, &[])
                })
                .collect::<Vec<_>>();
            let refs = signed.iter().collect::<Vec<_>>();
            let aggregate = AggregateSignature::aggregate(&refs, true).unwrap().to_signature().compress();
            p61::Proof { bits: vec![mask], aggregate }
        }
        fn frame(s: &p61::Statement, proofs: &[&p61::Proof]) -> Vec<u8> {
            let mut raw = s.encode();
            for p in proofs {
                raw.extend_from_slice(&p.bits);
                raw.extend(p.aggregate);
            }
            raw
        }

        fn cohort(test: impl FnOnce(&[SecretKey], Draw, p61::Statement)) {
            let keys = (1..=5u8).map(|i| SecretKey::key_gen(&[i; 32], &[]).unwrap()).collect::<Vec<_>>();
            let public = keys.iter().map(|k| k.sk_to_pk().compress()).collect::<Vec<_>>();
            history::with_first(&public, |schedule, parent, network, id, policy, evidence| {
                let f = history::first(schedule, &parent, &network, &id, policy, evidence).unwrap();
                let draw = Draw(
                    f.holders.iter().map(|h| Holder { key_id: h.key_id, pubkey: h.pubkey, count: h.count }).collect(),
                );
                for h in &draw.0 {
                    let i = public.iter().position(|k| k == &h.pubkey).unwrap();
                    let wallet = [i as u8 + 1; 20];
                    let pd = chain_tx::consensus::pop_digest(&network, &h.key_id, &wallet);
                    let pop = keys[i].sign(&pd, POP_DST, &[]).compress();
                    assert!(Verifier.verify_pop(&pd, &h.pubkey, &pop));
                    let wrong = chain_tx::consensus::pop_digest(&network, &h.key_id, &[0; 20]);
                    assert!(!Verifier.verify_pop(&wrong, &h.pubkey, &pop));
                }
                // The lists, grant and result are synthetic public examples.
                // No DKG, issuance, actual operation or funds are exercised.
                let mut s = p61::vectors::sample(false);
                s.network = f.network;
                s.rule = f.rule;
                s.champion = f.champion;
                s.release_slot = f.release_slot;
                s.release_ms = f.release_ms;
                s.trigger_slot = f.release_slot;
                s.trigger_epoch = schedule.epoch(f.release_slot).unwrap();
                s.anchor_root = f.anchor_root;
                s.anchor_height = f.anchor_height;
                s.policy = f.policy.binding;
                s.draw_epoch = f.draw_epoch;
                s.draw_day = f.draw_day;
                s.draw_root = f.draw_root;
                s.mix = f.mix;
                s.table = f.table;
                s.authority = f.authority();
                s.seats = policy.seats;
                s.threshold = policy.threshold;
                s.floor = policy.seats;
                s.day = f.draw_day;
                s.installed_ms = schedule.slot_start_ms(f.first_attempt_slot).unwrap() + 1;
                s.valid_from_ms = s.installed_ms;
                s.expires_ms = s.valid_from_ms + 10;
                assert_eq!(draw.binding(&s, &Verifier), Some(f.authority()));
                test(&keys, draw, s);
            });
        }

        #[test]
        fn authenticated_history_quorum_and_exact_appointment() {
            cohort(|keys, draw, s| {
                let n = draw.0.len();
                assert!((1..=4).contains(&n));
                let all = ((1u16 << n) - 1) as u8;
                let digest = s.digest(p61::DRAW).unwrap();
                for mask in 1..=all {
                    let occupied = draw
                        .0
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| mask & (1 << *i) != 0)
                        .map(|(_, h)| h.count)
                        .sum::<u16>();
                    let proof = endorse(keys, &draw, mask, digest);
                    let raw = frame(&s, &[&proof]);
                    let approved = verify_key(&Verifier, &raw, &s, &draw, None, s.valid_from_ms);
                    assert_eq!(approved.is_some(), occupied >= s.threshold);
                }
                let good = endorse(keys, &draw, all, digest);
                let raw = frame(&s, &[&good]);
                assert!(verify_key(&Verifier, &raw, &s, &draw, None, s.expires_ms).is_none());
                assert!(verify_key(&Verifier, &s.encode(), &s, &draw, None, s.valid_from_ms).is_none());
                for i in 0..9 {
                    let mut changed = s.clone();
                    match i {
                        0 => changed.grant_id[0] ^= 1,
                        1 => changed.transcript[0] ^= 1,
                        2 => changed.amount += 1,
                        3 => changed.first_digest[0] ^= 1,
                        4 => changed.second_id[0] ^= 1,
                        5 => changed.anchor_root[0] ^= 1,
                        6 => changed.quote[0] ^= 1,
                        7 => changed.selected[0] ^= 1,
                        _ => changed.policy[0] ^= 1,
                    }
                    let tampered = frame(&changed, &[&good]);
                    assert!(verify_key(&Verifier, &tampered, &s, &draw, None, s.valid_from_ms).is_none());
                    assert!(verify_key(&Verifier, &tampered, &changed, &draw, None, s.valid_from_ms).is_none());
                }
                let mut altered = draw.clone();
                altered.0[0].count += 1;
                assert!(verify_key(&Verifier, &raw, &s, &altered, None, s.valid_from_ms).is_none());
                let mut padded = good.clone();
                padded.bits[0] |= 0x80;
                assert!(verify_key(&Verifier, &frame(&s, &[&padded]), &s, &draw, None, s.valid_from_ms).is_none());
                let outsider =
                    keys.iter().find(|k| !draw.0.iter().any(|h| h.pubkey == k.sk_to_pk().compress())).unwrap();
                let mut bad = good.clone();
                bad.aggregate = outsider.sign(&digest, SIG_DST, &[]).compress();
                assert!(verify_key(&Verifier, &frame(&s, &[&bad]), &s, &draw, None, s.valid_from_ms).is_none());
            });
        }

        #[test]
        fn appointment_binds_the_separate_identity_selection_and_charge() {
            use super::super::super::{budget::Charge, roster::Seat};
            cohort(|keys, draw, mut s| {
                let mut roster = Selection {
                    day: s.day,
                    term: s.term,
                    root: s.root,
                    members: (1..=3u8)
                        .map(|i| Seat {
                            validator: [i; 32],
                            account: [i + 10; 32],
                            operator: [i + 20; 32],
                            weight: u64::from(i),
                        })
                        .collect(),
                };
                let list = roster
                    .members
                    .iter()
                    .map(|m| p61::Member {
                        validator: m.validator,
                        account: m.account,
                        operator: m.operator,
                        weight: m.weight,
                    })
                    .collect::<Vec<_>>();
                s.selected = p61::selection(s.day, s.term, s.root, &list).unwrap();
                let all = ((1u16 << draw.0.len()) - 1) as u8;
                let key = endorse(keys, &draw, all, s.digest(p61::DRAW).unwrap());
                let approved = verify_key(&Verifier, &frame(&s, &[&key]), &s, &draw, None, s.valid_from_ms).unwrap();
                let mut d = Committee {
                    champion: s.champion,
                    network: s.network,
                    day: s.day,
                    term: s.term,
                    revision: s.revision,
                    draw_seats: s.seats,
                    floor: s.floor,
                    threshold: s.threshold,
                    roster_root: s.root,
                    group_key: s.group_key,
                    key_id: s.key_id,
                    grant_id: s.grant_id,
                    authority: s.authority,
                    transcript: s.transcript,
                    commitments: s.round1s,
                    source: approved.source,
                    at: Point { height: s.anchor_height + 1, transaction: 1, ordinal: 0 },
                    bill: Charge {
                        champion: s.champion,
                        budget: s.budget,
                        quote: s.quote,
                        subject: approved.source,
                        amount: s.amount,
                        op: 0x1112,
                        term: s.term,
                        revision: s.revision,
                    },
                };
                assert!(approved.matches(&d, &roster));
                d.bill.amount += 1;
                assert!(!approved.matches(&d, &roster));
                d.bill.amount -= 1;
                roster.members[0].weight += 1;
                roster.members[2].weight -= 1;
                assert!(!approved.matches(&d, &roster));
            });
        }
        #[test]
        fn independent_endorsement_on_each_action() {
            cohort(|keys, draw, s| {
                let all = ((1u16 << draw.0.len()) - 1) as u8;
                let key = endorse(keys, &draw, all, s.digest(p61::DRAW).unwrap());
                let approved = verify_key(&Verifier, &frame(&s, &[&key]), &s, &draw, None, s.valid_from_ms).unwrap();
                let (mut a, mut b) = p61::vectors::sample_action();
                let now = s.expires_ms + 1; // the appointment quote is not the term end
                a.request.network = s.network;
                a.request.champion = s.champion;
                a.request.committee_source = approved.source;
                a.request.roster_root = s.root;
                a.request.expires = now + 400;
                a.request.authority_at.height = s.anchor_height + 1;
                a.request.at.height = s.anchor_height + 2;
                a.charge.champion = s.champion;
                a.hold.champion = s.champion;
                b.champion = s.champion;
                b.opens = now + 100;
                b.closes = now + 200;
                b.expires = now + 300;
                a.request.source = p61::action_source(s.rule, &a, Some(&b)).unwrap();
                let digest = p61::action_digest(s.rule, &a, Some(&b)).unwrap();
                let proof = endorse(keys, &draw, all, digest);
                assert!(approved.action(&Verifier, s.rule, &a, Some(&b), &proof, now));
                assert!(!approved.action(&Verifier, s.rule, &a, Some(&b), &key, now));
                assert!(!approved.action(&Verifier, s.rule, &a, None, &proof, now));
                assert!(!approved.action(&Verifier, s.rule, &a, Some(&b), &proof, a.request.expires));
                assert!(verify_key(&Verifier, &frame(&s, &[&proof]), &s, &draw, None, s.valid_from_ms).is_none());
                for i in 0..12 {
                    let mut x = a.clone();
                    let mut y = b.clone();
                    match i {
                        0 => x.payments.swap(0, 1),
                        1 => x.payments[0].amount += 1,
                        2 => x.charge.amount += 1,
                        3 => x.hold.amount += 1,
                        4 => x.request.authority_at.transaction += 1,
                        5 => y.voters.swap(0, 1),
                        6 => y.candidates.swap(0, 1),
                        7 => y.recused.clear(),
                        8 => {
                            y.voters[0].1 += 1;
                            y.voters[1].1 -= 1;
                        }
                        9 => x.request.runner[0] ^= 1,
                        10 => x.request.auditor[0] ^= 1,
                        _ => x.payments[0].mandate += 1,
                    }
                    x.request.source = p61::action_source(s.rule, &x, Some(&y)).unwrap();
                    assert!(!approved.action(&Verifier, s.rule, &x, Some(&y), &proof, now));
                }
                let end = term_start(s.release_ms, 1).unwrap();
                a.request.expires = end + 1;
                a.request.source = p61::action_source(s.rule, &a, Some(&b)).unwrap();
                let over = endorse(keys, &draw, all, p61::action_digest(s.rule, &a, Some(&b)).unwrap());
                assert!(approved.action(&Verifier, s.rule, &a, Some(&b), &over, end - 1));
                assert!(!approved.action(&Verifier, s.rule, &a, Some(&b), &over, end));
            });
        }

        // The branch, proofs, seat selection and BLS operations use the
        // actual readers. Term grants, outcome and payments remain fixtures.
        #[test]
        fn two_distinct_terms_need_both_endorsements_on_one_retained_branch() {
            use history::captured::{self, Anchor, Renewal};
            cohort(|keys, draw, s| {
                let rotated = (11..=15u8).map(|i| SecretKey::key_gen(&[i; 32], &[]).unwrap()).collect::<Vec<_>>();
                let public = |v: &[SecretKey]| v.iter().map(|k| k.sk_to_pk().compress()).collect::<Vec<_>>();
                history::with_renewal(&public(keys), &public(&rotated), |b| {
                    let prior =
                        captured::reopen(b.schedule, &b.view, b.parent, &b.id, b.policy, b.prior, b.prior_entries)
                            .unwrap();
                    assert_eq!(s.authority, prior.authority());
                    assert_eq!(s.anchor_root, prior.anchor_root);
                    assert_eq!(s.anchor_height, prior.anchor_height);
                    let outgoing = Draw::from_reopened(b.schedule, &prior, &s).unwrap();
                    assert_eq!(outgoing.binding(&s, &Verifier), draw.binding(&s, &Verifier));
                    let request =
                        captured::renewal(b.schedule, &b.view, b.parent, &b.id, b.policy, b.request, b.entries)
                            .unwrap();
                    let claim = Renewal {
                        term: request.term,
                        trigger_slot: request.trigger_slot,
                        trigger_epoch: request.trigger_epoch,
                        anchor: Anchor {
                            height: request.anchor_height,
                            root: request.anchor_root,
                            authority: request.authority(),
                            witness_height: b.request.witness_height,
                        },
                    };
                    let reopen =
                        |c| captured::reopen_renewal(b.schedule, &b.view, b.parent, &b.id, b.policy, c, b.entries);
                    let f = reopen(claim).unwrap();
                    assert_eq!(f.term, 1);
                    assert_eq!(prior.term, 0);
                    assert_ne!(f.authority(), prior.authority());
                    let mut wrong = claim;
                    wrong.trigger_slot += 1;
                    assert!(reopen(wrong).is_none());
                    wrong = claim;
                    wrong.anchor.authority = prior.authority();
                    assert!(reopen(wrong).is_none());
                    let old_mask = ((1u16 << outgoing.0.len()) - 1) as u8;
                    let original = endorse(keys, &outgoing, old_mask, s.digest(p61::DRAW).unwrap());
                    let approved =
                        verify_key(&Verifier, &frame(&s, &[&original]), &s, &outgoing, None, s.valid_from_ms).unwrap();
                    let old = Previous { approved, at: Point { height: 423, transaction: 7, ordinal: 0 } };
                    let mut next = p61::vectors::sample(true);
                    next.network = f.network;
                    next.champion = f.champion;
                    next.rule = f.rule;
                    next.release_slot = f.release_slot;
                    next.release_ms = f.release_ms;
                    next.trigger_slot = f.trigger_slot;
                    next.trigger_epoch = f.trigger_epoch;
                    next.old_source = old.approved.source;
                    next.old_height = old.at.height;
                    next.old_tx = old.at.transaction;
                    next.old_transcript = s.transcript;
                    next.old_key_id = s.key_id;
                    next.old_grant_id = s.grant_id;
                    next.old_authority = s.authority;
                    next.grant_id = [67; 32];
                    next.transcript = [68; 32];
                    next.anchor_height = f.anchor_height;
                    next.anchor_root = f.anchor_root;
                    next.policy = f.policy.binding;
                    next.draw_epoch = f.draw_epoch;
                    next.draw_day = f.draw_day;
                    next.draw_root = f.draw_root;
                    next.day = f.draw_day;
                    next.mix = f.mix;
                    next.table = f.table;
                    next.seats = f.policy.seats;
                    next.threshold = f.policy.threshold;
                    next.floor = f.policy.seats;
                    next.authority = f.authority();
                    let term = term_start(f.release_ms, 1).unwrap();
                    let slot = b.schedule.slot_at_ms(term).unwrap();
                    assert_eq!(f.phase_at(b.schedule, slot), Some(history::TermPhase::Current));
                    next.installed_ms = b.schedule.slot_start_ms(f.first_attempt_slot).unwrap().max(term);
                    next.valid_from_ms = next.installed_ms;
                    next.expires_ms = next.valid_from_ms + 500;
                    let incoming = Draw::from_reopened(b.schedule, &f, &next).unwrap();
                    assert!(Draw::from_reopened(b.schedule, &prior, &next).is_none());
                    assert!(Draw::from_reopened(b.schedule, &f, &s).is_none());
                    for h in &incoming.0 {
                        let i = rotated.iter().position(|k| k.sk_to_pk().compress() == h.pubkey).unwrap();
                        let pd = chain_tx::consensus::pop_digest(&next.network, &h.key_id, &[i as u8 + 1; 20]);
                        let pop = rotated[i].sign(&pd, POP_DST, &[]).compress();
                        assert!(Verifier.verify_pop(&pd, &h.pubkey, &pop));
                        assert!(outgoing.0.iter().all(|o| o.pubkey != h.pubkey));
                    }
                    let new_mask = ((1u16 << incoming.0.len()) - 1) as u8;
                    let fresh = endorse(&rotated, &incoming, new_mask, next.digest(p61::DRAW).unwrap());
                    let handoff = endorse(keys, &outgoing, old_mask, next.digest(p61::PREVIOUS).unwrap());
                    let raw = frame(&next, &[&fresh, &handoff]);
                    let now = next.valid_from_ms;
                    let verified = verify_key(&Verifier, &raw, &next, &incoming, Some(&old), now).unwrap();
                    assert_eq!(verified.source, next.source().unwrap());
                    assert!(verify_key(&Verifier, &raw, &next, &incoming, Some(&old), term - 1).is_none());
                    assert!(verify_key(&Verifier, &raw, &next, &incoming, None, now).is_none());
                    assert!(verify_key(
                        &Verifier,
                        &frame(&next, &[&fresh, &original]),
                        &next,
                        &incoming,
                        Some(&old),
                        now
                    )
                    .is_none());
                    let mut changed = next.clone();
                    changed.trigger_epoch += 1;
                    changed.draw_epoch += 1;
                    assert!(Draw::from_reopened(b.schedule, &f, &changed).is_none());

                    let (mut action, mut ballot) = p61::vectors::sample_action();
                    action.request.network = next.network;
                    action.request.champion = next.champion;
                    action.request.term = next.term;
                    action.request.revision = next.revision;
                    action.request.roster_root = next.root;
                    action.request.authority_at.height = b.parent.height + 1;
                    action.request.at.height = b.parent.height + 2;
                    action.request.committee_source = verified.source;
                    action.request.expires = now + 10_000;
                    for c in [&mut action.charge, &mut action.hold] {
                        c.term = next.term;
                        c.revision = next.revision;
                        c.champion = next.champion;
                    }
                    ballot.champion = next.champion;
                    ballot.opens = now + 100;
                    ballot.closes = now + 200;
                    ballot.expires = now + 300;
                    action.request.source = p61::action_source(next.rule, &action, Some(&ballot)).unwrap();
                    let digest = p61::action_digest(next.rule, &action, Some(&ballot)).unwrap();
                    let new_vote = endorse(&rotated, &incoming, new_mask, digest);
                    let old_vote = endorse(keys, &outgoing, old_mask, digest);
                    assert!(verified.action(&Verifier, next.rule, &action, Some(&ballot), &new_vote, now));
                    assert!(!verified.action(&Verifier, next.rule, &action, Some(&ballot), &old_vote, now));
                    assert!(!old.approved.action(&Verifier, next.rule, &action, Some(&ballot), &old_vote, now));
                });
            });
        }

        #[test]
        fn historical_bitmap_covers_all_128_distinct_keys_and_quorum_is_86() {
            let mut keys = (1..=128u8).map(|i| SecretKey::key_gen(&[i; 32], &[]).unwrap()).collect::<Vec<_>>();
            keys.sort_by_key(|k| validator_key_id(&k.sk_to_pk().compress()));
            let draw = Draw(
                keys.iter()
                    .enumerate()
                    .map(|(i, k)| {
                        let pubkey = k.sk_to_pk().compress();
                        let key_id = validator_key_id(&pubkey);
                        let pd = chain_tx::consensus::pop_digest(&[1; 32], &key_id, &[i as u8 + 1; 20]);
                        assert!(Verifier.verify_pop(&pd, &pubkey, &k.sign(&pd, POP_DST, &[]).compress()));
                        Holder { key_id, pubkey, count: 1 }
                    })
                    .collect(),
            );
            let mut terms = p61::vectors::sample(false);
            terms.authority = draw.binding(&terms, &Verifier).unwrap();
            assert_eq!((terms.seats, terms.threshold, terms.floor), (128, 86, 124));
            let sign = |digest: B32, n: usize| {
                let mut bits = vec![0u8; 16];
                let signatures = keys
                    .iter()
                    .take(n)
                    .enumerate()
                    .map(|(i, k)| {
                        bits[i / 8] |= 1 << (i % 8);
                        k.sign(&digest, SIG_DST, &[])
                    })
                    .collect::<Vec<_>>();
                let refs = signatures.iter().collect::<Vec<_>>();
                let aggregate = AggregateSignature::aggregate(&refs, true).unwrap().to_signature().compress();
                p61::Proof { bits, aggregate }
            };
            let kd = terms.digest(p61::DRAW).unwrap();
            let approve =
                |p: &p61::Proof| verify_key(&Verifier, &frame(&terms, &[p]), &terms, &draw, None, terms.valid_from_ms);
            assert!(approve(&sign(kd, 85)).is_none());
            let accepted = approve(&sign(kd, 86)).unwrap();
            let everyone = sign(kd, 128);
            assert_eq!(everyone.bits, vec![0xff; 16]);
            assert!(approve(&everyone).is_some());
            let mut truncated = everyone.clone();
            truncated.bits.pop();
            assert!(approve(&truncated).is_none());
            let mut extended = everyone.clone();
            extended.bits.push(0);
            assert!(approve(&extended).is_none());
            let (mut a, b) = p61::vectors::sample_action();
            a.request.committee_source = accepted.source;
            a.request.roster_root = terms.root;
            a.request.authority_at.height = terms.anchor_height + 1;
            a.request.at.height = terms.anchor_height + 2;
            a.request.source = p61::action_source(terms.rule, &a, Some(&b)).unwrap();
            let ad = p61::action_digest(terms.rule, &a, Some(&b)).unwrap();
            let check =
                |proof: &p61::Proof| accepted.action(&Verifier, terms.rule, &a, Some(&b), proof, terms.valid_from_ms);
            assert!(!check(&sign(ad, 85)));
            assert!(check(&sign(ad, 86)));
            assert!(check(&sign(ad, 128)));
            assert!(!check(&everyone));
        }

        #[test]
        fn successor_needs_both_original_and_new_draws() {
            cohort(|keys, draw, s| {
                let all = ((1u16 << draw.0.len()) - 1) as u8;
                let key = endorse(keys, &draw, all, s.digest(p61::DRAW).unwrap());
                let approved = verify_key(&Verifier, &frame(&s, &[&key]), &s, &draw, None, s.valid_from_ms).unwrap();
                let mut old =
                    Previous { approved, at: Point { height: s.anchor_height + 1, transaction: 7, ordinal: 0 } };
                // Structural handoff only. A historical reader is still
                // required to reproduce the actual next trigger and draw.
                let mut next = p61::vectors::sample(true);
                next.network = s.network;
                next.champion = s.champion;
                next.rule = s.rule;
                next.release_slot = s.release_slot;
                next.release_ms = s.release_ms;
                next.trigger_slot = s.release_slot + 1;
                next.old_source = old.approved.source;
                next.old_height = old.at.height;
                next.old_transcript = s.transcript;
                next.old_key_id = s.key_id;
                next.old_grant_id = s.grant_id;
                next.old_authority = s.authority;
                next.grant_id = [67; 32];
                next.transcript = [68; 32];
                next.anchor_height = old.at.height + 1;
                next.anchor_root = [70; 32];
                next.seats = 16;
                next.threshold = 11;
                next.floor = 16;
                next.installed_ms = term_start(s.release_ms, 1).unwrap();
                next.valid_from_ms = next.installed_ms;
                next.expires_ms = next.installed_ms + 50;
                let mut renewed = Draw(
                    keys.iter()
                        .enumerate()
                        .map(|(i, k)| {
                            let pubkey = k.sk_to_pk().compress();
                            Holder { pubkey, key_id: validator_key_id(&pubkey), count: if i == 0 { 4 } else { 3 } }
                        })
                        .collect(),
                );
                renewed.0.sort_by_key(|h| h.key_id);
                next.authority = renewed.binding(&next, &Verifier).unwrap();
                let fresh = endorse(keys, &renewed, 31, next.digest(p61::DRAW).unwrap());
                let previous = endorse(keys, &draw, all, next.digest(p61::PREVIOUS).unwrap());
                let raw = frame(&next, &[&fresh, &previous]);
                let now = next.valid_from_ms;
                assert!(verify_key(&Verifier, &raw, &next, &renewed, Some(&old), now).is_some());
                assert!(verify_key(&Verifier, &raw, &next, &renewed, None, now).is_none());
                assert!(verify_key(&Verifier, &frame(&next, &[&fresh]), &next, &renewed, Some(&old), now).is_none());
                assert!(
                    verify_key(&Verifier, &frame(&next, &[&fresh, &key]), &next, &renewed, Some(&old), now).is_none()
                );
                assert!(verify_key(&Verifier, &frame(&next, &[&previous, &fresh]), &next, &renewed, Some(&old), now)
                    .is_none());
                old.at.transaction += 1;
                assert!(verify_key(&Verifier, &raw, &next, &renewed, Some(&old), now).is_none());
            });
        }
    }
}

#[cfg(test)]
// The payload body and its signature are different facts. This primitive
// only checks a combined signature for one authenticated key and message.
// As in standing/storage/follow.rs, no caller-provided key aggregation.
fn valid_signature(bls: &dyn crate::consensus::Bls, key: &[u8; 48], digest: &B32, signature: &[u8; 96]) -> bool {
    use crate::consensus::Counted;
    bls.decodes_pubkey(key)
        && bls.decodes_signature(signature)
        && bls.verify_counted(digest, &[(key, 1)], signature) == Counted::Verifies
}

#[cfg(test)]
mod selected {
    use super::*;
    use crate::fees::AcceptedPosition;

    fn position<'a, 'r>(
        cx: &'a Cx<'r>,
        point: Point,
        network: &B32,
        op: u16,
    ) -> Result<&'a AcceptedPosition<'r>, Fail> {
        let p = cx
            .fee
            .and_then(|fee| fee.champion_position())
            .filter(|p| p.matches(cx) && p.op == op)
            .ok_or_else(missing)?;
        require(
            p.parent_root != ZERO32
                && p.network == *network
                && p.network == cx.params.rules.network_id
                && p.tx_id == *cx.tx_id
                && p.tx_id != ZERO32
                && p.height == cx.block.height
                && p.time_ms == cx.block.time_ms
                && point.height == p.height
                && point.transaction == p.transaction
                && point.ordinal == 0
                && p.ordinal == 0,
            codes::NOT_RELEASED,
        )?;
        Ok(p)
    }

    use super::super::{
        budget,
        draw_history::{self, captured},
        term_trace,
        timeline::Timeline,
    };

    fn frame(cx: &Cx<'_>, point: Point) -> Frame {
        Frame {
            header: cx.header.clone(),
            relay: *cx.tx_id,
            network: cx.params.rules.network_id,
            time: cx.block.time_ms,
            at: point,
        }
    }

    // Reading a shape, an advisory witness height or even an accepted record
    // does not establish the draw. Reopen all proofs against one branch.
    fn draw(
        t: &Timeline<'_>,
        source: &B32,
        terms: &p61::Statement,
        height: u64,
    ) -> Option<(draw_history::First, certificate::Draw)> {
        if terms.source().ok()? != *source || terms.anchor_height >= height {
            return None;
        }
        let (policy, witness_height, entries) = t.draw_inputs(source)?;
        if witness_height >= height {
            return None;
        }
        let anchor = captured::Anchor {
            height: terms.anchor_height,
            root: terms.anchor_root,
            authority: terms.authority,
            witness_height,
        };
        let f = if terms.term == 0 {
            captured::reopen(t.schedule(), t.view(), t.parent(), &terms.champion, policy, anchor, entries)?
        } else {
            let claim = captured::Renewal {
                term: terms.term,
                trigger_slot: terms.trigger_slot,
                trigger_epoch: terms.trigger_epoch,
                anchor,
            };
            captured::reopen_renewal(t.schedule(), t.view(), t.parent(), &terms.champion, policy, claim, entries)?
        };
        let draw = certificate::Draw::from_reopened(t.schedule(), &f, terms)?;
        Some((f, draw))
    }

    fn selected_view<'a, 'r>(p: &'a AcceptedPosition<'r>) -> Result<&'a Timeline<'r>, Fail> {
        let t = p.timeline().ok_or_else(missing)?;
        require(
            p.op_version() == 2
                && t.network() == p.network
                && t.parent().root == p.parent_root
                && t.parent().height.checked_add(1) == Some(p.height),
            codes::NOT_RELEASED,
        )?;
        Ok(t)
    }

    struct Stored {
        wire: Vec<u8>,
        terms: p61::Statement,
        selection: Selection,
        draw: certificate::Draw,
        installed_at: u64,
    }

    fn receipt(t: &Timeline<'_>, d: &Committee, selection: Selection) -> Result<Stored, Fail> {
        let a = t.appointment(d.at.height, d.at.transaction).ok_or_else(missing)?;
        require(
            a.height == d.at.height
                && a.transaction == d.at.transaction
                && d.at.ordinal == 0
                && a.height <= t.finalized().0
                && a.relay != ZERO32
                && a.parent != ZERO32,
            codes::NOT_RELEASED,
        )?;
        let wire = decisions::appointment_wire(&a.body, &d.source)?;
        let terms = p61::prefix(&wire).map_err(|_| missing())?;
        let installed_at = t.schedule().slot_start_ms(a.slot).ok_or_else(missing)?;
        require(
            terms.network == d.network
                && terms.champion == d.champion
                && terms.rule == a.header.rule_version
                && terms.term == d.term
                && terms.revision == d.revision
                && terms.valid_from_ms <= installed_at
                && installed_at < terms.expires_ms,
            codes::NOT_RELEASED,
        )?;
        let (_, draw) = draw(t, &d.source, &terms, d.at.height).ok_or_else(missing)?;
        Ok(Stored { wire, terms, selection, draw, installed_at })
    }

    // Bound the lookup to one approved predecessor. A former key is never
    // reused for a new term. Its original draw endorses the handoff only.
    fn previous(
        p: &AcceptedPosition<'_>,
        t: &Timeline<'_>,
        s: &p61::Statement,
    ) -> Result<Option<certificate::Previous>, Fail> {
        if s.term == 0 {
            return Ok(None);
        }
        let (old, members) = decisions::immutable(p, &s.champion, s.old_term, s.old_revision)?.ok_or_else(missing)?;
        require(
            old.at.height == s.old_height
                && old.at.transaction == s.old_tx
                && old.at.ordinal == s.old_ordinal
                && old.source == s.old_source,
            codes::NOT_RELEASED,
        )?;
        let stored = receipt(t, &old, Selection { day: old.day, term: old.term, root: old.roster_root, members })?;
        // Only the preceding certified source and historical cohort are used
        // here. Its accepted canonical envelope was verified at the original
        // installation. This prefix is never applied as a new transaction.
        let approved =
            certificate::earlier(stored.terms, stored.draw, &old, &stored.selection, p.bls).ok_or_else(missing)?;
        Ok(Some(approved))
    }

    pub(super) fn committee(
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        d: &Committee,
        roster: &Selection,
    ) -> Result<CertifiedCommittee, Fail> {
        let p = position(cx, d.at, &d.network, chain_tx::champion_governance::RESHARE)?;
        let t = selected_view(p)?;
        decisions::immutable_key(p, d)?;
        decisions::current_key(s, cx, d)?;
        let wire = decisions::key_wire(p, &d.source)?;
        let terms = p61::prefix(&wire).map_err(|_| missing())?;
        require(
            terms.rule == cx.params.rules.version
                && terms.network == p.network
                && terms.champion == d.champion
                && terms.term == d.term
                && terms.revision == d.revision,
            codes::NOT_RELEASED,
        )?;
        let (first, draw) = draw(t, &d.source, &terms, p.height).ok_or_else(missing)?;
        let evidence = term_trace::evidence(t, &d.source).ok_or_else(missing)?;
        let outcome = term_trace::verify(t, &first, &terms, &evidence).ok_or_else(missing)?;
        require(outcome.matches(&terms), codes::NOT_RELEASED)?;
        let predecessor = previous(p, t, &terms)?;
        let approved = certificate::verify_key(p.bls, &wire, &terms, &draw, predecessor.as_ref(), p.time_ms)
            .ok_or_else(missing)?;
        require(approved.matches(d, roster), codes::NOT_RELEASED)?;
        budget::check_charge(s, cx, &d.bill)?;
        Ok(CertifiedCommittee { frame: frame(cx, d.at), decision: *d, roster: roster.clone() })
    }

    pub(super) fn act(
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        action: &Action,
        accepted: &Committee,
    ) -> Result<CertifiedAct, Fail> {
        let r = &action.request;
        let p = position(cx, r.at, &r.network, chain_tx::champion_lifecycle::ACT)?;
        let t = selected_view(p)?;
        require(
            r.authority_at == accepted.at
                && accepted.at.height < p.height
                && r.committee_source == accepted.source
                && r.roster_root == accepted.roster_root,
            codes::NOT_RELEASED,
        )?;
        let (original, members) = decisions::immutable(p, &r.champion, r.term, r.revision)?.ok_or_else(missing)?;
        require(original == *accepted, codes::NOT_RELEASED)?;
        decisions::immutable_key(p, &original)?;
        decisions::current_key(s, cx, &original)?;
        let stored = receipt(
            t,
            &original,
            Selection { day: original.day, term: original.term, root: original.roster_root, members },
        )?;
        let prior = previous(p, t, &stored.terms)?;
        let installed = certificate::verify_key(
            p.bls,
            &stored.wire,
            &stored.terms,
            &stored.draw,
            prior.as_ref(),
            stored.installed_at,
        )
        .ok_or_else(missing)?;
        require(installed.matches(&original, &stored.selection), codes::NOT_RELEASED)?;
        let (decision, proposal) = decisions::actions::resolve(s, cx, &r.source)?;
        let snapshot = proposal.map(|v| v.ballot);
        let proof = decisions::act_proof(p, &r.source)?;
        require(
            decision == *action
                && installed.action(p.bls, cx.params.rules.version, &decision, snapshot.as_ref(), &proof, p.time_ms),
            codes::NOT_RELEASED,
        )?;
        Ok(CertifiedAct { frame: frame(cx, r.at), decision, original, snapshot })
    }
}
#[cfg(test)]
pub(crate) fn verify_committee(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    request: &Committee,
    roster: &Selection,
) -> Result<(), Fail> {
    let proof = source::committee(s, cx, request, roster)?;
    require(
        proof.frame.matches(cx, request.at)
            && request.source != ZERO32
            && request.network == proof.frame.network
            && request.champion != ZERO32
            && request.revision != 0
            && request.group_key != ZERO32
            && request.authority != ZERO32
            && request.transcript != ZERO32
            && request.commitments != ZERO32
            && request.roster_root != ZERO32
            && request.roster_root == roster.root
            && request.term == roster.term
            && request.day == roster.day
            && proof.decision == *request
            && proof.roster == *roster,
        codes::NOT_RELEASED,
    )
}

// The caller independently reads the original committee history, checks the
// active roster and runner/auditor conflicts, and opens any ballot through
// voting::open_vote. Comparing the action also binds every payment, mandate,
// fee and hold. Verifying a snapshot does not imply the vote has passed.
#[cfg(test)]
pub(crate) fn verify_act(
    s: &dyn StateWrite,
    cx: &Cx<'_>,
    action: &Action,
    accepted: &Committee,
    ballot: Option<&Ballot>,
) -> Result<(), Fail> {
    let r = &action.request;
    let proof = source::act(s, cx, action, accepted)?;
    require(
        proof.frame.matches(cx, r.at)
            && r.network == proof.frame.network
            && r.network == accepted.network
            && r.champion != ZERO32
            && r.champion == accepted.champion
            && r.source != ZERO32
            && r.committee_source != ZERO32
            && r.committee_source == accepted.source
            && r.authority_at == accepted.at
            && r.authority_at < r.at
            && r.term == accepted.term
            && r.revision == accepted.revision
            && r.roster_root == accepted.roster_root
            && action.asset == cx.params.rules.currency_asset
            && r.digest != ZERO32
            && r.version != 0
            && r.leaf != ZERO32
            && cx.block.time_ms < r.expires
            && proof.decision == *action
            && proof.original == *accepted,
        codes::NOT_RELEASED,
    )?;
    require(
        r.runner != ZERO32 && (r.auditor != ZERO32 || cx.header.rule_version >= 19) && r.runner != r.auditor,
        0x310a,
    )?;
    require(
        same_ballot(proof.snapshot.as_ref(), ballot)
            && ballot.is_none_or(|b| b.champion == r.champion && b.digest == r.digest && b.expires <= r.expires),
        codes::NOT_RELEASED,
    )
}

#[cfg(test)]
use fixture as source;

#[cfg(test)]
pub(crate) mod fixture {
    use super::*;
    use std::cell::RefCell;

    enum Sample {
        Committee(Box<CertifiedCommittee>),
        Act(Box<CertifiedAct>),
    }
    thread_local! {
        static EXPECTED: RefCell<Option<Sample>> = const { RefCell::new(None) };
    }

    // The oracle is scoped to one synchronous check on this thread. A panic,
    // reuse, nested call or a lookup for another source cannot carry it over.
    struct Clear;
    impl Drop for Clear {
        fn drop(&mut self) {
            EXPECTED.with(|slot| {
                slot.take();
            });
        }
    }

    fn run<T>(value: Sample, check: impl FnOnce() -> T) -> T {
        EXPECTED.with(|slot| {
            assert!(slot.borrow().is_none());
            slot.replace(Some(value));
        });
        let _clear = Clear;
        check()
    }

    fn frame(cx: &Cx<'_>, at: Point) -> Frame {
        Frame {
            header: cx.header.clone(),
            relay: *cx.tx_id,
            network: cx.params.rules.network_id,
            time: cx.block.time_ms,
            at,
        }
    }

    pub(crate) fn with_committee<T>(
        cx: &Cx<'_>,
        expected: &Committee,
        roster: &Selection,
        check: impl FnOnce() -> T,
    ) -> T {
        run(
            Sample::Committee(Box::new(CertifiedCommittee {
                frame: frame(cx, expected.at),
                decision: *expected,
                roster: roster.clone(),
            })),
            check,
        )
    }

    pub(crate) fn with_act<T>(
        cx: &Cx<'_>,
        expected: &Action,
        original: &Committee,
        ballot: Option<&Ballot>,
        check: impl FnOnce() -> T,
    ) -> T {
        run(
            Sample::Act(Box::new(CertifiedAct {
                frame: frame(cx, expected.request.at),
                decision: expected.clone(),
                original: *original,
                snapshot: ballot.cloned(),
            })),
            check,
        )
    }

    pub(super) fn committee(
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        request: &Committee,
        roster: &Selection,
    ) -> Result<CertifiedCommittee, Fail> {
        if cx.fee.and_then(|fee| fee.champion_position()).is_some() {
            return selected::committee(s, cx, request, roster);
        }
        match EXPECTED.with(RefCell::take) {
            Some(Sample::Committee(c)) if c.decision.source == request.source => Ok(*c),
            None => selected::committee(s, cx, request, roster),
            _ => Err(missing()),
        }
    }

    pub(super) fn act(
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        action: &Action,
        accepted: &Committee,
    ) -> Result<CertifiedAct, Fail> {
        if cx.fee.and_then(|fee| fee.champion_position()).is_some() {
            return selected::act(s, cx, action, accepted);
        }
        match EXPECTED.with(RefCell::take) {
            Some(Sample::Act(a)) if a.decision.request.source == action.request.source => Ok(*a),
            None => selected::act(s, cx, action, accepted),
            _ => Err(missing()),
        }
    }

    #[test]
    fn exact_snapshot_not_equal_totals() {
        let original = Ballot {
            champion: [1; 32],
            digest: [2; 32],
            opens: 10,
            closes: 20,
            expires: 30,
            mode: 3,
            quorum_bps: 500,
            candidates: vec![[3; 32], [4; 32]],
            voters: vec![([5; 32], 10), ([6; 32], 20), ([7; 32], 30)],
            recused: vec![[7; 32]],
        };
        assert!(same_ballot(Some(&original), Some(&original)));
        assert!(same_ballot(None, None));
        assert!(!same_ballot(None, Some(&original)));
        assert!(!same_ballot(Some(&original), None));
        for edit in [
            (|x: &mut Ballot| x.champion[0] ^= 1) as fn(&mut Ballot),
            |x| x.digest[0] ^= 1,
            |x| x.opens += 1,
            |x| x.closes += 1,
            |x| x.expires += 1,
            |x| x.mode = 1,
            |x| x.quorum_bps += 1,
            |x| x.candidates.swap(0, 1),
            |x| x.candidates[0][0] ^= 1,
            |x| x.voters[0].0[0] ^= 1,
            |x| {
                x.voters[0].1 += 1;
                x.voters[1].1 -= 1;
            },
            |x| x.voters.swap(0, 1),
            |x| x.recused[0] = [5; 32],
            |x| x.recused.clear(),
        ] {
            let mut altered = original.clone();
            edit(&mut altered);
            assert!(!same_ballot(Some(&original), Some(&altered)));
        }
    }
}

// Interoperability only. Existing public ST.6 signed-leaf vectors make
// no assertion about committee creation, action authority or its fees.
#[cfg(all(test, feature = "test-clock"))]
pub(crate) mod rehearsal;

#[cfg(test)]
mod interoperability {
    use super::valid_signature;
    use crate::consensus::{Bls, Counted};
    use chain_tx::hash::{unhex, unhex32, B32};
    use keys::bls as crypto;

    pub(crate) struct Verifier;

    impl Bls for Verifier {
        fn decodes_pubkey(&self, k: &[u8; 48]) -> bool {
            crypto::PublicKey::from_bytes(k).is_ok()
        }

        fn decodes_signature(&self, s: &[u8; 96]) -> bool {
            crypto::Signature::from_bytes(s).is_ok()
        }

        fn verify_pop(&self, digest: &B32, key: &[u8; 48], proof: &[u8; 96]) -> bool {
            let Ok(k) = crypto::PublicKey::from_bytes(key) else {
                return false;
            };
            let Ok(p) = crypto::Signature::from_bytes(proof) else {
                return false;
            };
            k.verify_pop(digest, &p)
        }

        fn verify_counted(&self, digest: &B32, keys: &[(&[u8; 48], u16)], sig: &[u8; 96]) -> Counted {
            let Some(sum) = self.key_sum(None, keys) else {
                return Counted::Fails;
            };
            self.verify_sum(digest, &sum, sig)
        }

        fn key_sum(&self, start: Option<[u8; 48]>, keys: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
            let mut decoded = Vec::new();
            for (key, count) in keys {
                decoded.push((crypto::PublicKey::from_bytes(&key[..]).ok()?, *count));
            }
            let refs: Vec<_> = decoded.iter().map(|(key, count)| (key, *count)).collect();
            crypto::key_sum(start, &refs)
        }

        fn verify_sum(&self, digest: &B32, sum: &[u8; 48], sig: &[u8; 96]) -> Counted {
            let Ok(signature) = crypto::Signature::from_bytes(sig) else {
                return Counted::Undecodable;
            };
            if crypto::verify_sum(digest, sum, &signature) {
                Counted::Verifies
            } else {
                Counted::Fails
            }
        }

        fn keep_roster(&self, _: &[[u8; 48]]) {}
        fn keep_foreign(&self, _: &[[u8; 48]]) {}
    }

    #[test]
    fn accepts_only_the_original_catalogue_message() {
        let rows: Vec<serde_json::Value> =
            serde_json::from_slice(include_bytes!("../standing/storage/follow/vectors.json")).unwrap();
        assert!(rows.len() >= 2);
        for row in &rows[..2] {
            let key: [u8; 48] = unhex(row["publicKey"].as_str().unwrap()).unwrap().try_into().unwrap();
            let body = unhex(row["canonical"].as_str().unwrap()).unwrap();
            let mut digest = unhex32(row["signedOver"].as_str().unwrap()).unwrap();
            assert_eq!(&body[body.len() - 100..body.len() - 96], &96u32.to_be_bytes());
            let sig: [u8; 96] = body[body.len() - 96..].try_into().unwrap();
            assert!(valid_signature(&Verifier, &key, &digest, &sig));
            digest[0] ^= 1;
            assert!(!valid_signature(&Verifier, &key, &digest, &sig));
            assert!(!valid_signature(&Verifier, &[0; 48], &digest, &sig));
            assert!(!valid_signature(&Verifier, &key, &digest, &[0; 96]));
        }
    }
}

// V3 only. A claim can be read by the fee layer, but only a checked
// approval carries authority. A transaction ID by itself is insufficient.
pub(crate) struct ApprovalClaims {
    pub(crate) op: u16,
    pub(crate) champion: B32,
    pub(crate) network: B32,
    pub(crate) asset: B32,
    pub(crate) term: u32,
    pub(crate) revision: u32,
    pub(crate) source: B32,
    pub(crate) at: Point,
    pub(crate) tx_id: B32,
    pub(crate) max_fee: u128,
    pub(crate) max_work: u64,
    pub(crate) expires_at: u64,
    pub(crate) tip_per_ru: u128,
    pub(crate) max_bytes: u32,
    pub(crate) payment: Option<decisions::Payment>,
}

pub(crate) struct VerifiedApproval {
    claims: ApprovalClaims,
    original: Committee,
    approved_action: Option<Action>,
    frame: Frame,
    parent: B32,
    bytes: usize,
}
impl core::fmt::Debug for VerifiedApproval {
    fn fmt(&self, out: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        out.debug_struct("VerifiedApproval")
            .field("op", &self.claims.op)
            .field("height", &self.claims.at.height)
            .field("transaction", &self.claims.at.transaction)
            .finish_non_exhaustive()
    }
}
impl VerifiedApproval {
    pub(crate) fn claims(&self) -> &ApprovalClaims {
        &self.claims
    }
    pub(crate) fn committee(&self) -> &Committee {
        &self.original
    }
    pub(crate) fn action(&self) -> Option<&Action> {
        self.approved_action.as_ref()
    }
    pub(crate) fn matches(&self, cx: &Cx<'_>) -> bool {
        let Some(p) = cx.fee.and_then(|f| f.champion_position()) else {
            return false;
        };
        self.parent != ZERO32
            && self.bytes > 0
            && p.matches(cx)
            && p.op_version() == 3
            && p.op == self.claims.op
            && p.parent_root == self.parent
            && p.wire_size() == self.bytes
            && p.network == self.claims.network
            && p.tx_id == self.claims.tx_id
            && p.height == self.claims.at.height
            && p.transaction == self.claims.at.transaction
            && p.ordinal == self.claims.at.ordinal
            && p.ordinal == 0
            && self.frame.matches(cx, self.claims.at)
    }
}

// This is independent of fixture::with_committee and fixture::with_act.
// No side effects, and no admission or fee rights on any incomplete path.
pub(crate) fn verified_approval(s: &dyn StateWrite, cx: &Cx<'_>) -> Result<VerifiedApproval, Fail> {
    let p = cx.fee.and_then(|f| f.champion_position()).ok_or_else(missing)?;
    require(
        !p.is_member_draft()
            && !p.is_wallet_preview()
            && p.op_version() == 3
            && p.matches(cx)
            && p.parent_root != ZERO32
            && p.tx_id != ZERO32
            && p.wire_size() > 0,
        codes::NOT_RELEASED,
    )?;
    let (d, a, terms) = flex::preflight(s, cx, p)?;
    let (at, source, payment) = if let Some(action) = &a {
        require(action.payments.len() == 1, codes::NOT_RELEASED)?;
        (action.request.at, action.request.source, Some(action.payments[0]))
    } else {
        (d.at, d.source, None)
    };
    require(
        terms.matches(cx.header, p.wire_size())
            && terms.asset == cx.params.rules.currency_asset
            && terms.tip_per_ru == 0
            && source != ZERO32
            && d.champion != ZERO32,
        codes::NOT_RELEASED,
    )?;
    let claims = ApprovalClaims {
        op: p.op,
        champion: d.champion,
        network: d.network,
        asset: terms.asset,
        term: d.term,
        revision: d.revision,
        source,
        at,
        tx_id: p.tx_id,
        max_fee: terms.max_fee,
        max_work: terms.max_work,
        expires_at: terms.expires_at,
        tip_per_ru: terms.tip_per_ru,
        max_bytes: terms.max_bytes,
        payment,
    };
    let result = VerifiedApproval {
        claims,
        original: d,
        approved_action: a,
        frame: Frame { header: cx.header.clone(), relay: p.tx_id, network: p.network, time: p.time_ms, at },
        parent: p.parent_root,
        bytes: p.wire_size(),
    };
    require(result.matches(cx), codes::NOT_RELEASED)?;
    Ok(result)
}

#[cfg(test)]
pub(crate) fn synthetic_approval(
    cx: &Cx<'_>,
    claims: ApprovalClaims,
    original: Committee,
    action: Option<Action>,
) -> Result<VerifiedApproval, Fail> {
    // Synthetic economic controls never represent a selected execution.
    // No production frame can have this byte count or parent.
    require(
        cx.fee.and_then(|v| v.champion_position()).is_none()
            && claims.tx_id == *cx.tx_id
            && claims.network == cx.params.rules.network_id
            && claims.network == original.network
            && claims.champion == original.champion
            && claims.champion != ZERO32
            && claims.term == original.term
            && claims.revision == original.revision
            && claims.max_fee == cx.header.max_fee
            && claims.max_work == cx.header.max_work
            && claims.tip_per_ru == 0
            && cx.header.tip_per_ru == 0
            && claims.max_bytes > 0
            && claims.expires_at == cx.header.expires_at
            && claims.expires_at > cx.block.time_ms
            && claims.source != ZERO32
            && claims.asset == cx.params.rules.currency_asset,
        codes::NOT_RELEASED,
    )?;
    match action.as_ref() {
        Some(a) => require(
            claims.op == chain_tx::champion_lifecycle::ACT
                && a.request.at == claims.at
                && a.request.source == claims.source
                && a.request.champion == claims.champion
                && a.request.committee_source == original.source
                && a.payments.len() == 1
                && claims.payment.as_ref() == a.payments.first(),
            codes::NOT_RELEASED,
        )?,
        None => require(
            claims.op == chain_tx::champion_governance::RESHARE
                && claims.payment.is_none()
                && original.at == claims.at
                && original.source == claims.source,
            codes::NOT_RELEASED,
        )?,
    }
    let frame = Frame {
        header: cx.header.clone(),
        relay: *cx.tx_id,
        network: claims.network,
        time: cx.block.time_ms,
        at: claims.at,
    };
    Ok(VerifiedApproval { claims, original, approved_action: action, frame, parent: ZERO32, bytes: 0 })
}

// V3 authenticates only the committee sampled for this precise 1136 term.
pub(crate) use flex::member;
pub(crate) use flex::review_rows;
#[cfg(test)]
pub(crate) use flex::test_review_term;
pub(crate) use flex::voted;
pub(crate) use flex::wallet;
pub use flex::MemberCheck;
pub use flex::{WalletCheck, WalletRole};

pub(crate) fn retain_setup(s: &mut dyn StateWrite, cx: &Cx<'_>, approval: &VerifiedApproval) -> Result<(), Fail> {
    flex::retain(s, cx, approval)
}

mod flex {
    mod member;
    pub(crate) use member::{member, wallet};
    use member::{Endorsement, Plan, ACT_ROLE};
    pub use member::{MemberCheck, WalletCheck, WalletRole};
    mod voted;
    pub(crate) use voted::voted;
    mod stored;
    pub(super) use stored::retain;
    pub(crate) use stored::review_rows;
    #[cfg(test)]
    pub(crate) use stored::test_review_term;

    use super::super::{
        draw_history::{self, First},
        p61_flex as v3,
        timeline::Timeline,
    };
    use super::*;
    use crate::consensus::{Bls, Counted, RosterEntry};
    use crate::fees::AcceptedPosition;
    use chain_tx::{
        champion_keys::{JOINT_QUORUM, JOINT_SEATS},
        consensus::validator_key_id,
    };

    struct Cohort {
        first: First,
        entries: Vec<RosterEntry>,
        excluded: Vec<u8>,
    }
    impl Cohort {
        fn verifies(&self, bls: &dyn Bls, digest: &B32, proof: &v3::Proof) -> bool {
            let n = self.first.holders.len();
            let s = &self.first.policy;
            if self.excluded.len() != proof.bits.len()
                || self.excluded.iter().zip(&proof.bits).any(|(a, b)| a & b != 0)
                || !(1..=usize::from(s.seats)).contains(&n)
                || !matches!((s.seats, s.threshold), (32, 22) | (128, 86))
                || proof.bits.len() != n.div_ceil(8)
                || (!n.is_multiple_of(8) && proof.bits[n / 8] >> (n % 8) != 0)
            {
                return false;
            }
            let mut signers = Vec::new();
            let mut occupied = 0u32;
            let mut total = 0u32;
            let mut last = ZERO32;
            for (i, h) in self.first.holders.iter().enumerate() {
                if h.count == 0 || h.key_id <= last || h.key_id != validator_key_id(&h.pubkey) {
                    return false;
                }
                last = h.key_id;
                total += u32::from(h.count);
                if proof.bits[i / 8] & (1 << (i % 8)) != 0 {
                    occupied += u32::from(h.count);
                    // Count occupied seats for quorum, once per key for BLS.
                    signers.push((&h.pubkey, 1u16));
                }
            }
            total == u32::from(s.seats)
                && occupied >= u32::from(s.threshold)
                && bls.decodes_signature(&proof.aggregate)
                && bls.verify_counted(digest, &signers, &proof.aggregate) == Counted::Verifies
        }
        fn eligible(
            &self,
            s: &dyn StateWrite,
            cx: &Cx<'_>,
            proof: &v3::Proof,
            day: u32,
            actors: &[(B32, B32)],
            duties: &draw_history::Duties,
        ) -> Result<(), Fail> {
            require(
                draw_history::eligible(s, cx, &self.first, &self.entries, &proof.bits, day, actors, duties)?,
                codes::NOT_RELEASED,
            )?;
            // All 32 potential signers were priced cold in the fixed
            // schedule. Cache residency must never change the verdict.
            Ok(())
        }
    }

    fn reopen(t: &Timeline<'_>, d: &Committee, terms: &v3::Statement) -> Option<Cohort> {
        let source = terms.source().ok()?;
        if d.source != source || source == ZERO32 || !matches_record(terms, d) {
            return None;
        }
        fresh(t, terms, d.at.height)
    }

    fn fresh(t: &Timeline<'_>, terms: &v3::Statement, height: u64) -> Option<Cohort> {
        let source = terms.source().ok()?;
        let issued = t.issued(&source)?;
        if issued.witness_height() >= height || terms.anchor_height >= height {
            return None;
        }
        let f = issued.draw();
        let entries = f
            .holders
            .iter()
            .map(|h| {
                let i = issued.entries().binary_search_by_key(&h.key_id, |e| e.key_id).ok()?;
                issued.entries().get(i).copied()
            })
            .collect::<Option<Vec<_>>>()?;
        let s = terms;
        if !draw_history::issuance::is_certificate_policy(t.schedule(), t.parent(), f)
            || s.term != f.term
            || s.network != f.network
            || s.rule != f.rule
            || s.champion != f.champion
            || s.release_slot != f.release_slot
            || s.release_ms != f.release_ms
            || s.trigger_slot != f.trigger_slot
            || s.trigger_epoch != f.trigger_epoch
            || s.anchor_height != f.anchor_height
            || s.anchor_root != f.anchor_root
            || s.policy != f.policy.binding
            || s.draw_epoch != f.draw_epoch
            || s.draw_day != f.draw_day
            || s.draw_root != f.draw_root
            || s.mix != f.mix
            || s.table != f.table
            || s.authority != f.authority()
            || s.seats != f.policy.seats
            || s.threshold != f.policy.threshold
            || s.installed_ms < t.schedule().slot_start_ms(f.first_attempt_slot)?
        {
            return None;
        }
        let (_, _, _, id, list) = t.first_round(&s.champion, s.term, s.attempt, 1)?;
        if id != s.first_id || list.seat_table != f.table || list.out.len() != f.holders.len().div_ceil(8) {
            return None;
        }
        Some(Cohort { first: f.clone(), entries, excluded: list.out.clone() })
    }

    fn matches_record(s: &v3::Statement, d: &Committee) -> bool {
        d.champion == s.champion
            && d.network == s.network
            && d.group_key == s.group_key
            && d.key_id == s.key_id
            && d.grant_id == s.grant_id
            && d.authority == s.authority
            && d.transcript == s.transcript
            && d.commitments == s.round1s
            && d.draw_seats == s.seats
            && d.threshold == s.threshold
            && d.floor == s.floor
            && d.day == s.draw_day
            && d.term == s.term
            && d.revision == s.revision
            && d.roster_root == s.draw_root
            && d.bill.champion == d.champion
            && d.bill.subject == d.source
            && d.bill.budget == ZERO32
            && d.bill.quote == ZERO32
            && d.bill.amount == s.terms.max_fee
            && d.bill.term == s.term
            && d.bill.revision == s.revision
            && d.bill.op == chain_tx::champion_governance::RESHARE
    }

    struct Receipt {
        wire: Vec<u8>,
        statement: v3::Statement,
        cohort: Cohort,
        installed: u64,
    }

    fn historic(t: &Timeline<'_>, d: &Committee) -> Result<Receipt, Fail> {
        require(
            usize::from(d.draw_seats) == JOINT_SEATS && usize::from(d.threshold) == JOINT_QUORUM,
            codes::NOT_RELEASED,
        )?;
        let a = t.flex_appointment(d.at.height, d.at.transaction).ok_or_else(missing)?;
        require(
            a.op_version == 3
                && a.height == d.at.height
                && a.transaction == d.at.transaction
                && d.at.ordinal == 0
                && a.height <= t.finalized().0
                && a.parent != ZERO32
                && a.relay != ZERO32,
            codes::NOT_RELEASED,
        )?;
        let wire = decisions::flex_appointment_wire(&a.body, &d.source)?;
        let statement = v3::prefix(&wire).map_err(|_| missing())?;
        let installed = t.schedule().slot_start_ms(a.slot).ok_or_else(missing)?;
        require(
            statement.rule == a.header.rule_version
                && statement.terms.matches(&a.header, a.wire_size)
                && statement.valid_from_ms <= installed
                && installed < statement.expires_ms,
            codes::NOT_RELEASED,
        )?;
        let cohort = stored::load(t, d, &statement, a.relay, installed)?;
        Ok(Receipt { wire, statement, cohort, installed })
    }

    fn preceding(
        p: &AcceptedPosition<'_>,
        t: &Timeline<'_>,
        s: &v3::Statement,
        height: u64,
    ) -> Result<Option<(u32, Cohort)>, Fail> {
        if s.term == 0 {
            return Ok(None);
        }
        let d = decisions::immutable_flex(p, &s.champion, s.old_term, s.old_revision)?.ok_or_else(missing)?;
        require(
            d.at.height < height
                && d.at.height == s.old_height
                && d.at.transaction == s.old_tx
                && d.at.ordinal == s.old_ordinal
                && d.source == s.old_source,
            codes::NOT_RELEASED,
        )?;
        let prior = historic(t, &d)?;
        let old = &prior.statement;
        require(
            old.network == s.network
                && old.champion == s.champion
                && old.release_slot == s.release_slot
                && old.release_ms == s.release_ms
                && old.term.checked_add(1) == Some(s.term)
                && old.term == s.old_term
                && old.revision == s.old_revision
                && old.key_id == s.old_key_id
                && old.grant_id == s.old_grant_id
                && old.transcript == s.old_transcript
                && old.authority == s.old_authority,
            codes::NOT_RELEASED,
        )?;
        Ok(Some((old.attempt, prior.cohort)))
    }

    // Check current eligibility only for new endorsements. A historical
    // appointment is replayed at its original inclusion time.
    fn setup_endorsements(
        p: &AcceptedPosition<'_>,
        t: &Timeline<'_>,
        d: &Committee,
        r: Receipt,
        (s, cx, day): (&dyn StateWrite, &Cx<'_>, u32),
    ) -> Result<(Endorsement, Option<Endorsement>), Fail> {
        let prior = preceding(p, t, &r.statement, d.at.height)?;
        let decode = if p.is_member_draft() { v3::decode_draft } else { v3::decode };
        let (statement, fresh, old) =
            decode(&r.wire, r.cohort.first.holders.len(), prior.as_ref().map(|(_, cohort)| cohort.first.holders.len()))
                .map_err(|_| missing())?;
        let source = statement.compare(&r.statement, r.installed).map_err(|_| missing())?;
        require(source == d.source, codes::NOT_RELEASED)?;
        let duties = draw_history::serving(s, &d.network, &d.champion, p.time_ms)?.ok_or_else(missing)?;
        r.cohort.eligible(s, cx, &fresh, day, &[], &duties)?;
        let incoming = Endorsement {
            attempt: statement.attempt,
            role: v3::DRAW,
            digest: statement.digest(v3::DRAW).map_err(|_| missing())?,
            cohort: r.cohort,
            proof: fresh,
        };
        let previous = match (prior, old) {
            (None, None) if statement.term == 0 => None,
            (Some((attempt, prev)), Some(proof)) => {
                prev.eligible(s, cx, &proof, day, &[], &duties)?;
                Some(Endorsement {
                    attempt,
                    role: v3::PREVIOUS,
                    digest: statement.digest(v3::PREVIOUS).map_err(|_| missing())?,
                    cohort: prev,
                    proof,
                })
            }
            _ => return Err(missing()),
        };
        Ok((incoming, previous))
    }

    // The committee attests to the result it checked, including the transcript.
    // The chain still checks both 1136 records and the exact accepted grant.
    // The certificate supplies the outcome instead of the raw openings.
    #[cfg(test)]
    use draw_history::generation_floor;

    #[cfg(test)]
    // Joint profile, 32 seats. Each step has 64 turns. Turn zero
    // may be early. A copy may land during the following turn.
    fn counts(start: u64, step: u8, turn: u32, slot: u64) -> bool {
        let base = match step {
            1 => 0,
            2 => 64,
            _ => return false,
        };
        let Some(k) = turn.checked_sub(base).filter(|k| *k < 64) else {
            return false;
        };
        let k = u64::from(k);
        let from = if k == 0 { 0 } else { 60 + 30 * k };
        let before = 60 + 30 * (k + 2).min(64);
        slot.checked_sub(start).is_some_and(|elapsed| (from..before).contains(&elapsed))
    }

    fn setup_records(t: &Timeline<'_>, cohort: &Cohort, s: &v3::Statement, at: Point) -> Option<()> {
        use chain_tx::{
            champion_keys::{check_list, list_digest, term_of},
            ids::{kind, object_id},
        };
        let d = &cohort.first;
        let schedule = t.schedule();
        let chronology = t.attempt(&d.champion, d.term, s.attempt)?;
        let floor = chronology.floor;
        if t.network() != d.network
            || t.first_slot() > d.first_attempt_slot
            || chronology.trigger_slot != d.trigger_slot
            || floor != s.floor
            || chronology.first != Some(s.first_id)
            || chronology.second != Some(s.second_id)
        {
            return None;
        }
        let grant = t.grant(&s.champion, s.term, &s.grant_id, &s.key_id, &s.group_key)?;
        let (height, root) = t.finalized();
        if root == ZERO32
            || height < grant.height
            || grant.height >= at.height
            || grant.relay == ZERO32
            || object_id(&grant.relay, 0, kind::CAPABILITY) != s.grant_id
            || grant.time_ms != s.installed_ms
            || schedule.slot_start_ms(grant.slot)? != grant.time_ms
            || term_of(s.release_ms, grant.not_before) != Some(s.term)
            || grant.not_before > s.valid_from_ms
            || grant.expires_at < s.expires_ms
        {
            return None;
        }
        let first = t.first_round(&d.champion, d.term, s.attempt, 1)?;
        let second = t.first_round(&d.champion, d.term, s.attempt, 2)?;
        let result = chronology.results_start?;
        if first.0 >= second.0
            || first.1 >= second.1
            || !chronology.valid_result(result)
            || grant.slot < result
            || first.4.out.len() != d.holders.len().div_ceil(8)
            || !second.4.out.is_empty()
            || first.4.seats.len() != second.4.seats.len()
            || first.4.seats.iter().zip(&second.4.seats).any(|(a, b)| a & b != *b)
        {
            return None;
        }
        for ((slot, h, tx, id, body), expected_id, expected) in
            [(first, s.first_id, s.first_digest), (second, s.second_id, s.second_digest)]
        {
            if id != expected_id
                || body.seat_table != d.table
                || body.champion != d.champion
                || body.term != d.term
                || body.attempt != s.attempt
                || !chronology.accepts(body.step, body.turn, slot)
                || !t.unique_list(&id)
                || (h, tx) >= (grant.height, grant.transaction)
                || check_list(body).is_err()
                || body.mark != 0
                || body.digest == ZERO32
                || body.seats.len() != JOINT_SEATS.div_ceil(8)
                || body.seats.iter().map(|b| b.count_ones()).sum::<u32>() < u32::from(floor)
                || list_digest(&d.network, body) != expected
            {
                return None;
            }
        }
        Some(())
    }

    // The approval deadline covers the original appointment. A later ACT
    // has its own expiry and approval, but never extends the installed term.
    fn current_term(s: &v3::Statement, appointed: u64, now: u64) -> bool {
        use chain_tx::champion_keys::{in_reach, term_of};
        s.installed_ms <= appointed
            && s.valid_from_ms <= appointed
            && appointed < s.expires_ms
            && appointed <= now
            && in_reach(s.release_ms, s.installed_ms, s.term)
            && term_of(s.release_ms, appointed) == Some(s.term)
            && term_of(s.release_ms, now) == Some(s.term)
    }

    /// The voted path supplies its own authenticated action digest and
    /// permissions. The stored appointment authenticates the committee only.
    // Private to voted: the caller just obtained d from immutable_flex and
    // verified the identical grant and key in parent and current state.
    fn prior_endorsement(
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        d: &Committee,
        digest: &B32,
        proof: &v3::Proof,
        actors: &[(B32, B32)],
    ) -> Result<Endorsement, Fail> {
        let p = cx.fee.and_then(|f| f.champion_position()).ok_or_else(missing)?;
        let t = p.timeline().ok_or_else(missing)?;
        require(
            p.matches(cx)
                && p.ordinal == 0
                && p.op_version() == 4
                && p.op == chain_tx::champion_lifecycle::ACT
                && p.parent_root == t.parent().root
                && t.parent().height.checked_add(1) == Some(p.height)
                && d.at.height < p.height
                && p.network == d.network
                && p.network == t.network()
                && *digest != ZERO32
                && !actors.is_empty()
                && actors.len() <= 8,
            codes::NOT_RELEASED,
        )?;
        require(
            usize::from(d.draw_seats) == JOINT_SEATS && usize::from(d.threshold) == JOINT_QUORUM,
            codes::NOT_RELEASED,
        )?;
        let installed = historic(t, d)?;
        require((1..=JOINT_SEATS).contains(&installed.cohort.first.holders.len()), codes::NOT_RELEASED)?;
        let grant = t.grant(&d.champion, d.term, &d.grant_id, &d.key_id, &d.group_key).ok_or_else(missing)?;
        require(
            current_term(&installed.statement, installed.installed, p.time_ms)
                && grant.height < d.at.height
                && grant.time_ms == installed.statement.installed_ms
                && t.schedule().slot_start_ms(grant.slot) == Some(grant.time_ms)
                && grant.not_before <= installed.installed
                && p.time_ms < grant.expires_at,
            codes::NOT_RELEASED,
        )?;
        let used = installed.cohort.first.holders.len().div_ceil(8);
        require(
            proof.bits.len() == 16 && used <= 16 && proof.bits[used..].iter().all(|b| *b == 0),
            codes::NOT_RELEASED,
        )?;
        let compact = v3::Proof { bits: proof.bits[..used].to_vec(), aggregate: proof.aggregate };
        let day = cx.block.cycle_day().ok_or_else(missing)?;
        let duties = draw_history::serving(s, &d.network, &d.champion, p.time_ms)?.ok_or_else(missing)?;
        installed.cohort.eligible(s, cx, &compact, day, actors, &duties)?;
        Ok(Endorsement {
            role: ACT_ROLE,
            attempt: installed.statement.attempt,
            digest: *digest,
            proof: compact,
            cohort: installed.cohort,
        })
    }

    pub(super) fn preflight(
        s: &dyn StateWrite,
        cx: &Cx<'_>,
        p: &AcceptedPosition<'_>,
    ) -> Result<(Committee, Option<Action>, v3::Terms), Fail> {
        require(!p.is_member_draft() && !p.is_wallet_preview(), codes::NOT_RELEASED)?;
        let plan = prepare(s, cx, p)?;
        plan.first.verify(p.bls)?;
        if let Some(prior) = plan.previous {
            prior.verify(p.bls)?;
        }
        Ok((plan.committee, plan.action, plan.terms))
    }

    // A plan has checked the historical and current eligibility conditions.
    // Only preflight can verify all signatures for the execution path.
    fn prepare(s: &dyn StateWrite, cx: &Cx<'_>, p: &AcceptedPosition<'_>) -> Result<Plan, Fail> {
        let t = p.timeline().ok_or_else(missing)?;
        require(
            p.matches(cx)
                && p.op_version() == 3
                && p.ordinal == 0
                && t.network() == p.network
                && t.parent().root == p.parent_root
                && t.parent().height.checked_add(1) == Some(p.height),
            codes::NOT_RELEASED,
        )?;
        let day = cx.block.cycle_day().ok_or_else(missing)?;
        match p.op {
            chain_tx::champion_governance::RESHARE => {
                let d = decisions::preflight_key(s, cx)?;
                decisions::immutable_key(p, &d)?;
                decisions::current_key(s, cx, &d)?;
                let wire = decisions::flex_key_wire(p, &d.source)?;
                let statement = v3::prefix(&wire).map_err(|_| missing())?;
                require(
                    statement.rule == cx.params.rules.version
                        && statement.network == p.network
                        && statement.terms.matches(cx.header, p.wire_size())
                        && current_term(&statement, p.time_ms, p.time_ms),
                    codes::NOT_RELEASED,
                )?;
                let cohort = reopen(t, &d, &statement).ok_or_else(missing)?;
                setup_records(t, &cohort, &statement, d.at).ok_or_else(missing)?;
                let receipt = Receipt { wire, statement, cohort, installed: p.time_ms };
                let terms = receipt.statement.terms;
                let (first, previous) = setup_endorsements(p, t, &d, receipt, (s, cx, day))?;
                Ok(Plan { committee: d, action: None, terms, first, previous })
            }

            chain_tx::champion_lifecycle::ACT => {
                decisions::personal::gate(cx)?;
                let (a, d, ballot) = decisions::preflight_act(s, cx)?;
                decisions::personal::check_action(s, cx, &a)?;
                let r = &a.request;
                require(
                    ballot.is_none()
                        && r.network == p.network
                        && d.network == p.network
                        && r.champion == d.champion
                        && r.authority_at == d.at
                        && d.at.height < p.height
                        && r.committee_source == d.source
                        && r.roster_root == d.roster_root
                        && r.term == d.term
                        && r.revision == d.revision
                        && p.time_ms < r.expires,
                    codes::NOT_RELEASED,
                )?;
                let original = decisions::immutable_flex(p, &r.champion, r.term, r.revision)?.ok_or_else(missing)?;
                require(original == d, codes::NOT_RELEASED)?;
                decisions::immutable_key(p, &d)?;
                decisions::current_key(s, cx, &d)?;
                let installed = historic(t, &original)?;
                // This term's setup was authenticated and committed only
                // after both the draw and the preceding role succeeded.
                // Do not replay those signatures as approval of this ACT.
                // Match the installed session before accepting the ACT endorsement.
                let h = cx.header;
                require(
                    h.principal == d.champion && h.key_type == 2 && h.key_id == d.key_id && h.auth_ref == d.grant_id,
                    codes::NOT_RELEASED,
                )?;
                // The active term row proves reachability, not the exact time
                // committed by the approved statement. Read the original
                // finalized grant on the same parent and compare both clocks.
                let grant = t.grant(&d.champion, d.term, &d.grant_id, &d.key_id, &d.group_key).ok_or_else(missing)?;
                require(
                    current_term(&installed.statement, installed.installed, p.time_ms)
                        && grant.height < d.at.height
                        && grant.time_ms == installed.statement.installed_ms
                        && t.schedule().slot_start_ms(grant.slot) == Some(grant.time_ms)
                        && grant.not_before <= installed.installed
                        && p.time_ms < grant.expires_at,
                    codes::NOT_RELEASED,
                )?;
                let terms = decisions::flex_terms(p, &r.source)?;
                require(
                    terms.matches(cx.header, p.wire_size())
                        && a.charge.amount == terms.max_fee
                        && a.charge.budget == ZERO32
                        && a.charge.quote == ZERO32
                        && a.charge.subject == r.digest
                        && a.hold.amount == 0,
                    codes::NOT_RELEASED,
                )?;
                let proof = decisions::flex_act_proof(p, &r.source)?;
                let digest = v3::action_digest(cx.params.rules.version, &a, None, &terms).map_err(|_| missing())?;
                let duties = draw_history::serving(s, &d.network, &d.champion, p.time_ms)?.ok_or_else(missing)?;
                installed.cohort.eligible(s, cx, &proof, day, &[(r.runner, r.auditor)], &duties)?;
                let first = Endorsement {
                    role: ACT_ROLE,
                    attempt: installed.statement.attempt,
                    digest,
                    proof,
                    cohort: installed.cohort,
                };
                Ok(Plan { committee: d, action: Some(a), terms, first, previous: None })
            }
            _ => Err(missing()),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::super::interoperability::Verifier;
        use super::*;
        use blst::min_pk::{AggregateSignature, SecretKey};
        use keys::bls::{POP_DST, SIG_DST};

        #[test]
        fn setup_role_digest_is_not_an_action_approval() {
            let first = v3::vectors::sample(false);
            assert!(first.digest(v3::PREVIOUS).is_err());
            let renewal = v3::vectors::sample(true);
            let draw = renewal.digest(v3::DRAW).unwrap();
            let prior = renewal.digest(v3::PREVIOUS).unwrap();
            let (mut action, terms) = v3::vectors::sample_action();
            let original = action.request.source;
            let approval = v3::action_digest(renewal.rule, &action, None, &terms).unwrap();
            for setup in [renewal.source().unwrap(), draw, prior] {
                assert_ne!(approval, setup);
                action.request.source = setup;
                assert!(v3::action_digest(renewal.rule, &action, None, &terms).is_err());
            }
            action.request.source = original;
            action.request.committee_source[0] ^= 1;
            assert!(v3::action_digest(renewal.rule, &action, None, &terms).is_err());
        }

        #[test]
        fn changed_list_pair_or_draw_fails_statement_comparison() {
            let edits: [fn(&mut v3::Statement); 7] = [
                |s| std::mem::swap(&mut s.first_id, &mut s.second_id),
                |s| std::mem::swap(&mut s.first_digest, &mut s.second_digest),
                |s| s.anchor_root[0] ^= 1,
                |s| s.draw_root[0] ^= 1,
                |s| s.table[0] ^= 1,
                |s| s.transcript[0] ^= 1,
                |s| s.round1s[0] ^= 1,
            ];
            for next in [false, true] {
                let expected = v3::vectors::sample(next);
                let at = expected.valid_from_ms;
                let source = expected.compare(&expected, at).unwrap();
                for edit in edits {
                    let mut other = expected.clone();
                    edit(&mut other);
                    assert_ne!(other.source(), Ok(source));
                    assert!(other.compare(&expected, at).is_err());
                }
                let mut same = expected.clone();
                same.second_id = same.first_id;
                assert!(same.source().is_err());
                let mut wrong = expected.clone();
                wrong.attempt = 1;
                assert!(wrong.source().is_err());
            }
        }

        #[test]
        fn appointment_requires_valid_grant_and_current_term() {
            for next in [false, true] {
                let s = v3::vectors::sample(next);
                let at = s.valid_from_ms;
                let end = chain_tx::champion_keys::term_start(s.release_ms, s.term + 1).unwrap();
                assert!(current_term(&s, at, at));
                assert!(!current_term(&s, at, end));
                assert!(!current_term(&s, s.expires_ms, end));
                let mut late = s.clone();
                late.installed_ms = at + 1;
                assert!(!current_term(&late, at, at));
                assert!(late.source().is_err());
                let mut missing = s.clone();
                missing.grant_id = ZERO32;
                assert!(missing.source().is_err());
                let mut changed = s.clone();
                changed.grant_id[0] ^= 1;
                assert!(changed.compare(&s, at).is_err());
                let mut key = s.clone();
                key.key_id[0] ^= 1;
                assert!(key.source().is_err());
            }
        }

        #[test]
        fn renewal_rejects_broken_prior_lineage() {
            let s = v3::vectors::sample(true);
            assert!(s.source().is_ok());
            let edits: [fn(&mut v3::Statement); 9] = [
                |s| s.old_source = ZERO32,
                |s| s.old_authority = ZERO32,
                |s| s.old_height = 0,
                |s| s.old_ordinal = 1,
                |s| s.old_revision = s.revision,
                |s| s.old_term = s.term,
                |s| s.old_grant_id = s.grant_id,
                |s| s.old_key_id = s.key_id,
                |s| s.old_transcript = s.transcript,
            ];
            for edit in edits {
                let mut other = s.clone();
                edit(&mut other);
                assert!(other.source().is_err());
            }
            let mut unrelated = s.clone();
            unrelated.old_tx ^= 1;
            assert!(unrelated.source().is_ok());
            assert!(unrelated.compare(&s, s.valid_from_ms).is_err());
        }

        #[test]
        fn generation_does_not_drop_to_the_approval_threshold() {
            for (hour, before, after) in [(24u64, 31, 29), (48, 29, 27), (72, 27, 25), (120, 25, 24), (168, 24, 23)] {
                let boundary = hour * 3_600_000;
                assert_eq!(generation_floor(boundary - 1), before);
                assert_eq!(generation_floor(boundary), after);
                assert!(usize::from(after) > JOINT_QUORUM);
            }
            assert_eq!(generation_floor(0), 31);
            assert_eq!(generation_floor(u64::MAX), 23);
        }

        #[test]
        fn list_window_is_half_open_for_each_step() {
            for (step, base) in [(1, 0), (2, 64)] {
                assert!(!counts(900, step, base, 899));
                assert!(counts(900, step, base, 900));
                assert!(counts(900, step, base, 1019));
                assert!(!counts(900, step, base, 1020));
                assert!(!counts(900, step, base + 1, 989));
                assert!(counts(900, step, base + 1, 990));
                assert!(counts(900, step, base + 63, 2879));
                assert!(!counts(900, step, base + 63, 2880));
                assert!(!counts(900, step, base + 64, 2880));
            }
            assert!(!counts(900, 2, 63, 900));
            assert!(!counts(900, 1, 64, 900));
            assert!(!counts(900, 0, 0, 900));
        }

        #[test]
        fn policy_is_bound_into_both_setup_roles() {
            let mut s = v3::vectors::sample(true);
            let old = s.source().unwrap();
            let draw = s.digest(v3::DRAW).unwrap();
            let previous = s.digest(v3::PREVIOUS).unwrap();
            assert_ne!(draw, previous);
            s.policy[0] ^= 1;
            assert_ne!(s.source().unwrap(), old);
            assert_ne!(s.digest(v3::DRAW).unwrap(), draw);
            assert_ne!(s.digest(v3::PREVIOUS).unwrap(), previous);
        }

        #[test]
        fn appointment_deadline_does_not_extend_or_shorten_the_active_term() {
            let s = v3::vectors::sample(false);
            let end = chain_tx::champion_keys::term_start(s.release_ms, 1).unwrap();
            assert!(current_term(&s, s.valid_from_ms, s.valid_from_ms));
            assert!(current_term(&s, s.valid_from_ms, end - 1));
            assert!(!current_term(&s, s.expires_ms, s.expires_ms));
            assert!(!current_term(&s, s.valid_from_ms, end));
            let mut wrong = s.clone();
            wrong.term = 1;
            assert!(!current_term(&wrong, s.valid_from_ms, end));
            wrong = s.clone();
            wrong.installed_ms = s.valid_from_ms + 1;
            assert!(!current_term(&wrong, s.valid_from_ms, end - 1));
        }

        #[test]
        fn direct_1136_uses_historical_seat_multiplicity_and_distinct_action_domains() {
            let keys = (1..=5u8).map(|i| SecretKey::key_gen(&[i; 32], &[]).unwrap()).collect::<Vec<_>>();
            let public = keys.iter().map(|k| k.sk_to_pk().compress()).collect::<Vec<_>>();
            for (seats, threshold) in [(32, 22), (128, 86)] {
                draw_history::with_first(&public, |schedule, parent, network, id, policy, evidence| {
                    let policy = draw_history::Policy { seats, threshold, ..policy };
                    let first = draw_history::first(schedule, &parent, &network, &id, policy, evidence).unwrap();
                    let cohort = Cohort { first, entries: vec![], excluded: vec![0] };
                    let holders = &cohort.first.holders;
                    assert!((2..=4).contains(&holders.len()));
                    for h in holders {
                        let i = public.iter().position(|k| k == &h.pubkey).unwrap();
                        let pd = chain_tx::consensus::pop_digest(&network, &h.key_id, &[i as u8 + 1; 20]);
                        assert!(Verifier.verify_pop(&pd, &h.pubkey, &keys[i].sign(&pd, POP_DST, &[]).compress()));
                    }
                    // Hardware-independent synthetic interoperability checks only.
                    // No issuance, service role, policy source or actual grant.
                    let statement = v3::vectors::sample(false);
                    let key = statement.digest(v3::DRAW).unwrap();
                    let (action, terms) = v3::vectors::sample_action();
                    let act = v3::action_digest(statement.rule, &action, None, &terms).unwrap();
                    let sign = |mask: u8, digest: &B32| {
                        let signatures = holders
                            .iter()
                            .enumerate()
                            .filter(|(i, _)| mask & (1 << *i) != 0)
                            .map(|(_, h)| {
                                keys[public.iter().position(|p| *p == h.pubkey).unwrap()].sign(digest, SIG_DST, &[])
                            })
                            .collect::<Vec<_>>();
                        let refs = signatures.iter().collect::<Vec<_>>();
                        let aggregate = AggregateSignature::aggregate(&refs, true).unwrap().to_signature().compress();
                        v3::Proof { bits: vec![mask], aggregate }
                    };
                    let mut outcomes = [false; 2];
                    for mask in 1..(1u8 << holders.len()) {
                        let occupied: u16 = holders
                            .iter()
                            .enumerate()
                            .filter(|(i, _)| mask & (1 << *i) != 0)
                            .map(|(_, h)| h.count)
                            .sum();
                        let passed = occupied >= threshold;
                        outcomes[usize::from(passed)] = true;
                        let proof = sign(mask, &key);
                        assert_eq!(cohort.verifies(&Verifier, &key, &proof), passed);
                        assert!(!cohort.verifies(&Verifier, &act, &proof));
                        let mut a = sign(mask, &act);
                        assert_eq!(cohort.verifies(&Verifier, &act, &a), passed);
                        assert!(!cohort.verifies(&Verifier, &key, &a));
                        a.bits[0] |= 0x80;
                        assert!(!cohort.verifies(&Verifier, &act, &a));
                    }
                    assert_eq!(outcomes, [true, true]);
                });
            }
        }
    }
}
