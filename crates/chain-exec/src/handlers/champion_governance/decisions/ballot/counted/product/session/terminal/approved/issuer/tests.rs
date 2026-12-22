//! Comparisons below the signature and history readers. No test issues
//! a grant, a committee decision, an accepted history or a VerifiedVote.
use super::*;
use crate::handlers::champion_governance::budget::Charge;
use decisions::{Point, Request};

const OPEN: u64 = 2 * DAY_MS;
const CLOSE: u64 = OPEN + 60_000;
const NOW: u64 = CLOSE + 200;
const AT: Point = Point { height: 91, transaction: 3, ordinal: 0 };

fn limits() -> Limits {
    Limits { per_act: 50, per_day: 60, total_out: 100, max_fee: 25, work: 1000, bytes: 1500 }
}

fn receipt(mode: u8) -> (Domain, B32, admission::issuer::Original) {
    let terms =
        life::vote_terms::Terms::registered([1; 32], 7, mode, Some(CLOSE - OPEN), Some(500), true, false).unwrap();
    let binding = Binding {
        champion: [2; 32],
        version: 1,
        source: [3; 32],
        op: lifecycle::ACT,
        opens: OPEN,
        closes: CLOSE,
        expires: CLOSE + 5_000,
    };
    let network = [4; 32];
    let old = admission::issuer::Original {
        act: lifecycle::Act {
            wake: OPEN / DAY_MS,
            mandate: 0,
            index: 0,
            kind: 1,
            recipient: [5; 32],
            amount: 40,
            leaf: [6; 32],
            runner: [7; 32],
            auditor: ZERO32,
            expires: binding.expires,
        },
        terms,
        founder: [8; 32],
        protected: 1,
        charter: [9; 32],
        original: Session { ordinal: 5, id: [10; 32], starts: OPEN - 500, ends: CLOSE + 3_000 },
        limits: limits(),
        deadline: CLOSE + 1_000,
        envelope_expires: binding.expires,
        source: binding.source,
        asset: [11; 32],
        assignment: [12; 32],
    };
    let doc = terms
        .document(&network, &old.founder, &old.asset, &old.act.recipient, old.limits.per_act, old.limits.per_day)
        .unwrap();
    let policy = membership::ClosePolicy { terms: doc, exclude_shared: true, exclude_champions: false };
    let winner = old.act.digest(&network, &old.asset, &binding.champion, binding.version);
    let mut d = Domain {
        network,
        binding,
        action: winner,
        policy: policy.commitment(),
        plan: [13; 32],
        kind: 1,
        mode,
        quorum_bps: terms.quorum_bps,
        ranked: vec![],
    };
    if mode == 3 {
        let mut other = old.act.clone();
        other.amount -= 1;
        d.ranked = vec![other.digest(&network, &old.asset, &binding.champion, binding.version), winner];
        d.action = chain_tx::hash::keccak256_parts(&[b"6529/champion/voted-actions/v1", &[2], &d.ranked.concat()]);
    }
    (d, winner, old)
}

fn proposal() -> (Domain, Prior, Seal, voted::Body) {
    let (d, winner, opened) = receipt(3);
    proposal_for(d, winner, opened)
}

fn proposal_for(d: Domain, winner: B32, opened: admission::issuer::Original) -> (Domain, Prior, Seal, voted::Body) {
    let old = reconstruct(&d, &winner, opened).unwrap();
    let o = old.opening;
    let expected = Expected { vote: o.offer.vote, cut: [14; 32], index: 3, prior: [15; 32] };
    let seal = Seal { roots: ([16; 32], [17; 32]), opening: o, expected };
    let current = lifecycle::Act { index: 1, leaf: [18; 32], expires: o.deadline, ..old.act.clone() };
    let body = voted::Body {
        phase: voted::PAY,
        source: [19; 32],
        action: d.action,
        policy: d.policy,
        plan: d.plan,
        vote: expected.vote,
        cut: expected.cut,
        winner,
        session: o.original.id,
        assignment: old.assignment,
        session_ordinal: o.original.ordinal,
        session_start: o.original.starts,
        session_end: o.original.ends,
        opens: OPEN,
        closes: CLOSE,
        expires: d.binding.expires,
        issued_at: CLOSE + 100,
        deadline: o.deadline,
        mode: d.mode,
        quorum_bps: d.quorum_bps,
        term: 5,
        revision: 6,
        committee_source: [20; 32],
        roster_root: [21; 32],
        authority_height: 80,
        authority_item: 1,
        champion: o.offer.champion,
        version: o.offer.revision,
        proofs: vec![lifecycle::Proof {
            act: current,
            runner_key: 1,
            auditor_key: 0,
            runner_sig: [0; 64],
            auditor_sig: [0; 64],
        }],
        asset: o.offer.asset,
        max_fee: o.limits.max_fee,
        max_work: o.limits.work,
        max_bytes: o.limits.bytes,
        fee_expires: o.deadline,
        bitmap: [0; 16],
        aggregate: [0; 96],
        group: old.terms.group,
        group_version: old.terms.version,
        exclude_shared: old.terms.exclude_shared,
        exclude_champions: old.terms.exclude_champions,
        bound: 7,
    };
    (d, old, seal, body)
}

#[test]
fn original_matches_the_complete_approved_choice() {
    for mode in 1..=3 {
        let (d, winner, old) = receipt(mode);
        let verified = reconstruct(&d, &winner, old).unwrap();
        assert_eq!(verified.opening.offer.winner, winner);
        for i in 0..25 {
            let (mut d, mut winner, mut old) = receipt(mode);
            match i {
                0 => old.act.amount -= 1,
                1 => old.act.recipient = [22; 32],
                2 => old.act.kind = 4,
                3 => old.act.mandate = 1,
                4 => old.asset = [22; 32],
                5 => old.founder = [22; 32],
                6 => old.protected += 1,
                7 => old.charter = ZERO32,
                8 => old.source = [22; 32],
                9 => old.original.starts = OPEN + 1,
                10 => old.original.ends = OPEN,
                11 => old.assignment = ZERO32,
                12 => old.envelope_expires = old.deadline - 1,
                13 => old.deadline = CLOSE,
                14 => old.terms.exclude_shared = false,
                15 => old.terms.exclude_champions = true,
                16 => old.terms.group = [22; 32],
                17 => old.terms.version += 1,
                18 => old.limits.per_act += 1,
                19 => old.limits.per_day += 1,
                20 => d.binding.closes += 1,
                21 => d.binding.expires += 1,
                22 => d.quorum_bps += 1,
                23 => d.kind = 4,
                _ => winner = if mode == 3 { d.ranked[0] } else { [22; 32] },
            }
            assert!(reconstruct(&d, &winner, old).is_err(), "mode {mode}, field {i}");
        }
    }
}

#[test]
fn payment_cannot_retarget_the_count_or_replace_its_budget() {
    let (d, old, seal, body) = proposal();
    bind_vote(&d, &old, seal, &body).unwrap();
    for i in 0..27 {
        let mut s = seal;
        let mut b = body.clone();
        match i {
            0 => b.phase = voted::OPEN,
            1 => b.champion = [23; 32],
            2 => b.version += 1,
            3 => b.asset = [23; 32],
            4 => b.winner = d.ranked[0],
            5 => b.vote = [23; 32],
            6 => b.cut = [23; 32],
            7 => b.policy = [23; 32],
            8 => b.plan = [23; 32],
            9 => b.action = b.winner,
            10 => b.opens += 1,
            11 => b.closes += 1,
            12 => b.expires += 1,
            13 => b.deadline += 1,
            14 => b.mode = 1,
            15 => b.quorum_bps += 1,
            16 => b.group = [23; 32],
            17 => b.group_version += 1,
            18 => b.exclude_shared = false,
            19 => b.exclude_champions = true,
            20 => s.opening.limits.work += 1,
            21 => s.opening.limits.max_fee += 1,
            22 => s.opening.limits.total_out += 1,
            23 => s.opening.offer.payment.amount -= 1,
            24 => s.opening.original.ordinal += 1,
            25 => b.bound = 0,
            _ => b.bound = u64::MAX,
        }
        assert!(bind_vote(&d, &old, s, &b).is_err(), "field {i}");
    }
}

#[test]
fn session_must_match_the_observation_and_the_current_assignment() {
    let (d, old, _, mut body) = proposal();
    let mut first = Pick { row: old.opening.original, assignment: old.assignment, from: CLOSE, until: body.deadline };
    let check = |pick: Pick, b: &voted::Body| bind_session(&d.binding, &old, pick, (pick.row, pick.assignment), b);
    check(first, &body).unwrap();
    assert!(bind_session(&d.binding, &old, first, (first.row, ZERO32), &body).is_err());
    first.assignment = [24; 32];
    body.assignment = first.assignment;
    assert!(check(first, &body).is_err());
    first.row.id = [25; 32];
    body.session = first.row.id;
    assert!(check(first, &body).is_err());
    first.row.ordinal += 1;
    body.session_ordinal = first.row.ordinal;
    first.row.starts = CLOSE + 1;
    first.from = first.row.starts;
    body.session_start = first.row.starts;
    check(first, &body).unwrap();
    for i in 0..7 {
        let mut b = body.clone();
        let mut p = first;
        match i {
            0 => b.session = old.opening.original.id,
            1 => b.session_ordinal -= 1,
            2 => b.session_start -= 1,
            3 => b.session_end += 1,
            4 => b.assignment = old.assignment,
            5 => p.from -= 1,
            _ => p.until += 1,
        }
        assert!(check(p, &b).is_err(), "field {i}");
    }
}

fn action(offer: Offer, b: &voted::Body) -> Action {
    let a = &b.proofs[0].act;
    let request = Request {
        network: offer.network,
        champion: offer.champion,
        version: offer.revision,
        digest: a.digest(&offer.network, &offer.asset, &offer.champion, offer.revision),
        source: b.source,
        at: AT,
        authority_at: Point { height: b.authority_height, transaction: b.authority_item, ordinal: 0 },
        committee_source: b.committee_source,
        term: b.term,
        revision: b.revision,
        roster_root: b.roster_root,
        wake: a.wake,
        index: a.index,
        leaf: a.leaf,
        runner: a.runner,
        auditor: a.auditor,
        expires: a.expires,
    };
    let charge = Charge {
        champion: offer.champion,
        budget: ZERO32,
        quote: ZERO32,
        op: lifecycle::ACT,
        term: b.term,
        revision: b.revision,
        subject: request.digest,
        amount: b.max_fee,
    };
    let hold = Charge { op: decisions::APPLY, amount: 0, ..charge };
    Action { request, asset: offer.asset, charge, hold, payments: vec![offer.payment] }
}

#[test]
fn ordered_payment_matches_the_independent_offer_and_rejects_invalid_proofs() {
    use super::super::super::super::super::executor::voted::current;

    let (_, old, _, body) = proposal();
    let offer = old.opening.offer;
    let item = u16::try_from(AT.transaction).unwrap();
    let build = |b: &voted::Body| current(offer.network, AT.height, item, b);
    let exact = build(&body).unwrap();
    assert_eq!(exact, action(offer, &body));
    bind_request(&offer, &exact, &body, AT, NOW).unwrap();
    for i in 0..11 {
        let mut b = body.clone();
        match i {
            0 => b.proofs.clear(),
            1 => b.proofs.push(body.proofs[0].clone()),
            2 => b.phase = voted::OPEN,
            3 => b.authority_height = AT.height,
            4 => b.proofs[0].act.kind = 4,
            5 => b.proofs[0].act.mandate = 1,
            6 => b.proofs[0].act.amount = 0,
            7 => b.proofs[0].act.runner = ZERO32,
            8 => b.proofs[0].act.auditor = [4; 32],
            9 => b.proofs[0].auditor_key = 1,
            _ => b.proofs[0].auditor_sig[0] = 1,
        }
        assert!(build(&b).is_err(), "field {i}");
    }

    // A valid shape and a matching, freshly computed request digest are
    // insufficient if the chosen payment or the ordered entry changed.
    for i in 0..4 {
        let mut b = body.clone();
        let mut position = item;
        match i {
            0 => b.proofs[0].act.amount -= 1,
            1 => b.proofs[0].act.recipient = [26; 32],
            2 => b.proofs[0].act = old.act.clone(),
            _ => position += 1,
        }
        let changed = current(offer.network, AT.height, position, &b).unwrap();
        assert!(bind_request(&offer, &changed, &b, AT, NOW).is_err(), "change {i}");
    }
}

#[test]
fn a_fresh_daily_request_keeps_the_same_offer_until_the_first_term_or_earlier_deadline() {
    use chain_tx::champion_keys::CHAMPION_TERM_MS;

    let end = OPEN + CHAMPION_TERM_MS;
    assert_eq!(end, OPEN + 30 * DAY_MS);
    for deadline in [end + DAY_MS, OPEN + 3 * DAY_MS] {
        let (mut d, _, mut opened) = receipt(1);
        opened.original.starts = OPEN;
        opened.original.ends = end;
        opened.deadline = deadline;
        opened.envelope_expires = end + DAY_MS;
        opened.act.expires = opened.envelope_expires;
        d.binding.expires = opened.envelope_expires;
        d.action = opened.act.digest(&d.network, &opened.asset, &d.binding.champion, d.binding.version);
        let winner = d.action;
        let (d, old, seal, body) = proposal_for(d, winner, opened);
        let row = old.opening.original;
        let offer = old.opening.offer;
        let until = deadline.min(end);
        let first = Pick { row, assignment: old.assignment, from: CLOSE, until };
        let request = |issued: u64| {
            let mut b = body.clone();
            b.issued_at = issued;
            b.fee_expires = issued + 60_000;
            b.proofs[0].act.wake = issued / DAY_MS;
            b.proofs[0].act.expires = b.fee_expires;
            b
        };
        let check = |b: &voted::Body, now| {
            bind_vote(&d, &old, seal, b)?;
            bind_session(&d.binding, &old, first, (row, old.assignment), b)?;
            bind_request(&offer, &action(offer, b), b, AT, now)?;
            window(&d.binding, &old.opening, row, row, b.issued_at, now, (b.fee_expires, end + DAY_MS))
        };

        // The old request has time left on its fee envelope at midnight.
        let midnight = OPEN + DAY_MS;
        let stale = request(midnight - 30_000);
        assert_eq!(check(&stale, midnight - 1).unwrap(), midnight + 30_000);
        assert!(bind_request(&offer, &action(offer, &stale), &stale, AT, midnight).is_err());
        assert!(window(
            &d.binding,
            &old.opening,
            row,
            row,
            stale.issued_at,
            midnight,
            (stale.fee_expires, end + DAY_MS)
        )
        .is_err());
        let fresh = request(midnight);
        assert_ne!(action(offer, &fresh).request.digest, action(offer, &stale).request.digest);
        assert_eq!(check(&fresh, midnight).unwrap(), fresh.fee_expires);
        assert!(check(&fresh, fresh.fee_expires).is_err());

        let last = request(until - 30_000);
        assert_eq!(check(&last, until - 1).unwrap(), until);
        assert!(check(&request(until), until).is_err());
        let mut changed = last;
        changed.proofs[0].act.amount -= 1;
        assert!(check(&changed, until - 1).is_err());
    }
}

#[test]
fn current_payment_is_single_fresh_and_has_no_service_charge() {
    let (_, old, _, body) = proposal();
    let offer = old.opening.offer;
    let proposed = action(offer, &body);
    bind_request(&offer, &proposed, &body, AT, NOW).unwrap();
    assert!(bind_request(&offer, &proposed, &body, AT, NOW + DAY_MS).is_err());
    for i in 0..23 {
        let mut a = proposed.clone();
        let mut b = body.clone();
        match i {
            0 => a.request.at.transaction += 1,
            1 => a.request.at.ordinal += 1,
            2 => a.request.authority_at.height += 1,
            3 => a.request.authority_at.transaction += 1,
            4 => a.request.committee_source = [26; 32],
            5 => a.request.term += 1,
            6 => a.request.revision += 1,
            7 => a.request.roster_root = [26; 32],
            8 => a.request.source = [26; 32],
            9 => a.request.digest = offer.winner,
            10 => a.request.leaf = [26; 32],
            11 => a.payments.push(offer.payment),
            12 => a.payments[0].recipient = [26; 32],
            13 => a.payments[0].amount += 1,
            14 => a.payments[0].mandate = 1,
            15 => a.charge.amount += 1,
            16 => a.charge.budget = [26; 32],
            17 => a.charge.quote = [26; 32],
            18 => a.hold.amount = 1,
            19 => b.proofs.clear(),
            20 => b.proofs.push(body.proofs[0].clone()),
            21 => b.proofs[0].act = old.act.clone(),
            _ => b.fee_expires -= 1,
        }
        assert!(bind_request(&offer, &a, &b, AT, NOW).is_err(), "field {i}");
    }
}

#[test]
fn exact_principal_and_only_available_fee_room_can_be_reserved() {
    let l = limits();
    assert_eq!(remaining(l, l, 40, 20, 1, 21).unwrap(), 65);
    assert_eq!(remaining(l, l, 40, 20, 1, 55).unwrap(), 45);
    assert_eq!(remaining(l, l, 40, 20, 1, 60).unwrap(), 40);
    assert!(remaining(l, l, 40, 20, 1, 61).is_err());
    assert!(remaining(l, l, 40, 20, 1, 20).is_err());
    assert!(remaining(l, l, 40, 21, 1, 22).is_err());
    assert!(remaining(l, l, 0, 20, 1, 21).is_err());
    assert!(remaining(l, l, 40, u128::MAX, 1, u128::MAX).is_err());
    assert!(remaining(l, l, 40, 1, u128::MAX, u128::MAX).is_err());
    for cap in [
        Limits { per_act: 39, ..l },
        Limits { per_day: 59, ..l },
        Limits { total_out: 60, ..l },
        Limits { work: l.work - 1, ..l },
        Limits { bytes: l.bytes - 1, ..l },
        Limits { max_fee: l.max_fee - 1, ..l },
    ] {
        assert!(remaining(cap, l, 40, 20, 1, 21).is_err());
    }
    let max = Limits { per_act: u128::MAX, per_day: u128::MAX, total_out: u128::MAX, max_fee: u128::MAX, ..l };
    assert_eq!(remaining(max, max, u128::MAX - 1, 0, 0, 0).unwrap(), u128::MAX);
}
