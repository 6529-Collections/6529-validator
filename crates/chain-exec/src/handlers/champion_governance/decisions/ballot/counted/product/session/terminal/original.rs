//! Bind the economic effect to the exact original ACT. The old payload is
//! supplied as data only. It cannot establish a result, a permission, a
//! session assignment or a fresh action. Call after admission::payment.
use super::*;

pub(super) fn verify(d: &Domain, seal: &Seal, checked: &Checked, original: &lifecycle::Act) -> Result<(), Fail> {
    // admission::payment already matched the immutable cut, cursor and
    // origin receipt. Keep that decision separate from this payment source.
    let e = seal.expected;
    valid(
        e.vote == checked.key.vote
            && e.vote == seal.opening.offer.vote
            && checked.key.network == d.network
            && checked.key.champion == d.binding.champion
            && checked.source != ZERO32
            && checked.source != e.vote
            && checked.source != d.binding.source
            && checked.session != ZERO32
            && (checked.session != seal.opening.original.id
                || (d.binding.closes < seal.opening.original.ends && checked.until <= seal.opening.original.ends)),
    )?;
    compare(d, &seal.opening, checked.winner, &checked.payment, checked.until, original)
}

// Compare the supplied original with the counted choice using the same
// typed digest as payment::choices. The fresh wake and index used by
// Movement have their own digest, even when the amount stays the same.
fn compare(
    d: &Domain,
    opening: &Opening,
    winner: B32,
    payment: &Payment,
    until: u64,
    original: &lifecycle::Act,
) -> Result<(), Fail> {
    let b = &d.binding;
    let offer = opening.offer;
    let vote = digest(d)?;
    valid(
        d.kind == 1
            && b.op == lifecycle::ACT
            && offer.network == d.network
            && offer.champion == b.champion
            && offer.revision == b.version
            && offer.policy == d.policy
            && offer.asset != ZERO32
            && offer.vote == vote
            && offer.winner == winner
            && match d.mode {
                1 | 2 => winner == d.action,
                3 => d.ranked.contains(&winner),
                _ => false,
            },
    )?;
    valid(
        offer.payment == *payment
            && original.kind == 1
            && original.mandate == 0
            && payment.mandate == 0
            && original.amount != 0
            && original.amount == payment.amount
            && original.recipient == payment.recipient
            && original.recipient != ZERO32
            && original.recipient != b.champion
            && original.recipient != original.runner
            && original.recipient != original.auditor,
    )?;
    // A shorter ballot window or payment deadline is valid. A new request
    // cannot revive a result or extend the original payment permission.
    valid(
        b.closes < until
            && until <= opening.deadline
            && opening.deadline != u64::MAX
            && opening.deadline <= opening.envelope_expires
            && opening.deadline <= b.expires
            && b.expires <= original.expires,
    )?;
    valid(original.digest(&d.network, &offer.asset, &b.champion, b.version) == winner)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ASSET: B32 = [5; 32];
    const RECIPIENT: B32 = [6; 32];
    const OPEN: u64 = 410 * DAY_MS;
    const CLOSE: u64 = OPEN + DAY_MS;
    const DEADLINE: u64 = CLOSE + 20_000;

    fn act(amount: u128) -> lifecycle::Act {
        lifecycle::Act {
            wake: OPEN / DAY_MS,
            index: 1,
            kind: 1,
            amount,
            recipient: RECIPIENT,
            mandate: 0,
            leaf: [7; 32],
            runner: [8; 32],
            auditor: [9; 32],
            expires: CLOSE + 30_000,
        }
    }

    fn identifier(d: &Domain, original: &lifecycle::Act) -> B32 {
        original.digest(&d.network, &ASSET, &d.binding.champion, d.binding.version)
    }

    fn effect(original: &lifecycle::Act) -> Payment {
        Payment { recipient: original.recipient, amount: original.amount, mandate: original.mandate }
    }

    // Pure comparisons exercise the existing typed ACT and tally. They
    // construct no entitlement, authenticated register or approval token.
    fn count(d: &Domain, choice: u8) -> Option<B32> {
        let mut tally = Tally::new(d).unwrap();
        let mark = Marker::checked(choice, d.binding.opens, d).unwrap();
        tally.include(d, 1, [31; 32], Some(5), Some(mark)).unwrap();
        tally.include(d, 2, [32; 32], Some(95), None).unwrap();
        tally.finish(d, 2, 1).unwrap()
    }

    fn sample(mode: u8) -> (Domain, Opening, lifecycle::Act) {
        let original = act(8);
        let mut d = Domain {
            network: [1; 32],
            binding: Binding {
                champion: [2; 32],
                version: 5,
                source: [3; 32],
                op: lifecycle::ACT,
                opens: OPEN,
                closes: CLOSE,
                expires: CLOSE + 25_000,
            },
            action: ZERO32,
            policy: [4; 32],
            plan: [10; 32],
            kind: 1,
            mode,
            quorum_bps: 500,
            ranked: vec![],
        };
        if mode == 3 {
            d.ranked = (1..=8).map(|amount| identifier(&d, &act(amount))).collect();
            d.action = d.ranked[0];
        } else {
            d.action = identifier(&d, &original);
        }
        let winner = count(&d, if mode == 3 { 8 } else { 1 }).unwrap();
        let opening = Opening {
            offer: Offer {
                network: d.network,
                champion: d.binding.champion,
                revision: d.binding.version,
                policy: d.policy,
                vote: digest(&d).unwrap(),
                winner,
                asset: ASSET,
                payment: effect(&original),
            },
            original: Session { ordinal: 41, id: [11; 32], starts: OPEN, ends: OPEN + 500 },
            deadline: DEADLINE,
            envelope_expires: CLOSE + 30_000,
            limits: Limits { per_act: 8, per_day: 20, total_out: 80, max_fee: 40, bytes: 400, work: 100 },
        };
        (d, opening, original)
    }

    fn compare_opening(d: &Domain, opening: &Opening, act: &lifecycle::Act) -> Result<(), Fail> {
        compare(d, opening, opening.offer.winner, &opening.offer.payment, DEADLINE, act)
    }

    #[test]
    fn binary_actions_and_the_eighth_rank_require_their_exact_original_payment() {
        for mode in [1, 2, 3] {
            let (d, opening, original) = sample(mode);
            let winner = opening.offer.winner;
            assert_eq!(winner, identifier(&d, &original));
            if mode == 3 {
                assert_eq!(winner, d.ranked[7]);
                assert_ne!(winner, d.action);
            } else {
                assert_eq!(winner, d.action);
                assert_eq!(count(&d, 2), None);
            }
            compare_opening(&d, &opening, &original).unwrap();
        }
    }

    #[test]
    fn neither_a_real_loser_nor_an_orphan_candidate_can_replace_the_winner() {
        let (d, mut opening, _) = sample(3);
        let selected = opening.offer.winner;
        let loser = act(1);
        opening.offer.winner = identifier(&d, &loser);
        opening.offer.payment = effect(&loser);
        assert_eq!(opening.offer.winner, d.action);
        assert!(compare(&d, &opening, selected, &opening.offer.payment, DEADLINE, &loser).is_err());
        for mode in [1, 2, 3] {
            let (d, mut opening, _) = sample(mode);
            let orphan = act(9);
            opening.offer.winner = identifier(&d, &orphan);
            opening.offer.payment = effect(&orphan);
            assert!(compare_opening(&d, &opening, &orphan).is_err());
        }
    }

    #[test]
    fn a_fresh_wake_and_every_other_changed_act_field_fail_as_old_data() {
        let (d, opening, _) = sample(3);
        for field in 0..11 {
            let mut a = act(8);
            match field {
                0 => a.amount -= 1,
                1 => a.recipient[0] ^= 1,
                2 => a.kind += 1,
                3 => a.mandate = 1,
                4 => a.wake += 1,
                5 => a.index += 1,
                6 => a.leaf[0] ^= 1,
                7 => a.runner[0] ^= 1,
                8 => a.auditor[0] ^= 1,
                9 => a.expires += 1,
                _ => a.expires -= 1,
            }
            assert!(compare_opening(&d, &opening, &a).is_err(), "field {field}");
        }
    }

    #[test]
    fn relabeling_both_amount_or_recipient_copies_cannot_change_a_counted_choice() {
        let (d, opening, original) = sample(2);
        for field in 0..2 {
            let mut changed = act(8);
            if field == 0 {
                changed.amount = 7;
            } else {
                changed.recipient = [70; 32];
            }
            let altered = effect(&changed);
            assert!(compare(&d, &opening, opening.offer.winner, &altered, DEADLINE, &original).is_err());
            let mut other = opening;
            other.offer.payment = altered;
            assert!(compare_opening(&d, &other, &changed).is_err());
        }
    }

    #[test]
    fn foreign_scope_or_a_stale_vote_identity_is_never_a_match() {
        let (d, opening, original) = sample(3);
        for field in 0..14 {
            let mut other = d.clone();
            match field {
                0 => other.network[0] ^= 1,
                1 => other.binding.champion[0] ^= 1,
                2 => other.binding.version += 1,
                3 => other.binding.source[0] ^= 1,
                4 => other.binding.opens += 1,
                5 => other.binding.closes -= 1,
                6 => other.binding.expires -= 1,
                7 => other.policy[0] ^= 1,
                8 => other.plan[0] ^= 1,
                9 => other.action[0] ^= 1,
                10 => other.ranked.swap(0, 1),
                11 => other.quorum_bps += 1,
                12 => other.binding.op = 0,
                _ => other.kind += 1,
            }
            assert!(compare_opening(&other, &opening, &original).is_err(), "domain {field}");
        }
        for field in 0..7 {
            let mut other = opening;
            match field {
                0 => other.offer.network[0] ^= 1,
                1 => other.offer.champion[0] ^= 1,
                2 => other.offer.revision += 1,
                3 => other.offer.policy[0] ^= 1,
                4 => other.offer.asset[0] ^= 1,
                5 => other.offer.vote[0] ^= 1,
                _ => other.offer.winner = ZERO32,
            }
            assert!(compare_opening(&d, &other, &original).is_err(), "offer {field}");
        }
        // Even if the offer and the new vote ID agree, reusing the old
        // candidate bytes in a different ACT scope must fail.
        for field in 0..4 {
            let mut other = d.clone();
            let mut changed = opening;
            match field {
                0 => other.network[0] ^= 1,
                1 => other.binding.champion[0] ^= 1,
                2 => other.binding.version += 1,
                _ => changed.offer.asset[0] ^= 1,
            }
            changed.offer.network = other.network;
            changed.offer.champion = other.binding.champion;
            changed.offer.revision = other.binding.version;
            changed.offer.vote = digest(&other).unwrap();
            assert!(compare_opening(&other, &changed, &original).is_err(), "scope {field}");
        }
    }

    #[test]
    fn a_matching_digest_alone_cannot_turn_an_ineligible_effect_into_a_payment() {
        let (domain, opening, _) = sample(2);
        for field in 0..8 {
            let mut d = domain.clone();
            let mut o = opening;
            let mut a = act(8);
            match field {
                0 => a.kind = 2,
                1 => a.mandate = 1,
                2 => a.amount = 0,
                3 => a.recipient = ZERO32,
                4 => a.recipient = d.binding.champion,
                5 => a.recipient = a.runner,
                6 => a.recipient = a.auditor,
                _ => d.kind = 2,
            }
            d.action = identifier(&d, &a);
            o.offer.winner = count(&d, 1).unwrap();
            o.offer.vote = digest(&d).unwrap();
            o.offer.payment = effect(&a);
            assert!(compare_opening(&d, &o, &a).is_err(), "effect {field}");
        }
    }

    #[test]
    fn an_earlier_cutoff_is_valid_but_no_deadline_can_be_extended() {
        let (mut d, opening, original) = sample(2);
        let result = |o: &Opening, until| compare(&d, o, o.offer.winner, &o.offer.payment, until, &original);
        assert!(result(&opening, CLOSE).is_err());
        result(&opening, CLOSE + 1).unwrap();
        result(&opening, DEADLINE).unwrap();
        assert!(result(&opening, DEADLINE + 1).is_err());
        let mut short = opening;
        short.deadline = DEADLINE - 1;
        result(&short, DEADLINE - 1).unwrap();
        assert!(result(&short, DEADLINE).is_err());
        for field in 0..3 {
            let mut other = opening;
            match field {
                0 => other.envelope_expires = DEADLINE - 1,
                1 => other.deadline = d.binding.expires + 1,
                _ => other.deadline = u64::MAX,
            }
            assert!(result(&other, DEADLINE).is_err(), "deadline {field}");
        }
        // Recompute the vote ID so that expiry itself is the only defect.
        let mut other = opening;
        d.binding.expires = original.expires + 1;
        other.offer.vote = digest(&d).unwrap();
        assert!(compare_opening(&d, &other, &original).is_err());
    }

    #[test]
    fn an_existing_closed_fixture_without_the_winning_act_must_still_refuse_payment() {
        use super::super::super::super::tests::with_completed;
        use super::super::super::check;
        use super::super::tests::{registry, seed};

        // Existing V36 fixture has a completed tally but arbitrary rank
        // bytes. It tests the receipt boundary, not payment authorization.
        with_completed(|s, cx, d, p, r, ledger, cut| {
            let width = u64::from(cx.params.slot_ms);
            let (mut seal, first, current) = seed(
                s,
                cx,
                d,
                p,
                ledger,
                cut,
                ([52; 32], p.session_start * width, (p.cutoff + 2) * width, p.cutoff * width),
            )?;
            let rows = registry(d, &mut seal, first);
            let mut order = Order::open(cx, d, &rows, seal)?;
            assert!(order.advance()?);
            let proof = Proof { ledger, order: &order, current };
            let checked = check(s, cx, d, p, r, &proof)?;
            let mut old = act(checked.payment.amount);
            old.recipient = checked.payment.recipient;
            old.wake = d.binding.opens / DAY_MS;
            old.expires = d.binding.expires;
            assert_ne!(old.digest(&d.network, &p.asset, &d.binding.champion, d.binding.version), checked.winner,);
            assert!(verify(d, &seal, &checked, &old).is_err());
            for field in 0..3 {
                let mut stale = seal;
                match field {
                    0 => stale.expected.cut[0] ^= 1,
                    1 => stale.expected.prior[0] ^= 1,
                    _ => stale.expected.index += 1,
                }
                let mut order = Order::open(cx, d, &rows, stale)?;
                assert!(order.advance()?);
                let proof = Proof { ledger, order: &order, current };
                assert!(check(s, cx, d, p, r, &proof).is_err(), "checkpoint {field}");
            }
            Ok(())
        })
        .unwrap();
    }
}
