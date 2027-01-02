//! Exercise retained evidence, not the issuance of committee signatures.
use super::*;
use chain_tx::champions::DAY_MS;

const OPENS: u64 = 20_800 * DAY_MS;
const CLOSES: u64 = OPENS + DAY_MS;
const DEADLINE: u64 = CLOSES + 12_000;

fn terms() -> Terms {
    Terms::registered([31; 32], 3, 3, None, None, true, true).unwrap()
}

// Each candidate has one amount authorized for the one registered recipient.
// Every choice is authorized for the same service, wake and payment.
fn example(n: usize) -> (Domain, storage::Row) {
    fixture(n, [1; 32], OPENS)
}

fn fixture(n: usize, network: B32, opens: u64) -> (Domain, storage::Row) {
    let closes = opens.checked_add(DAY_MS).unwrap();
    let deadline = closes.checked_add(12_000).unwrap();
    let t = terms();
    let champion = [2; 32];
    let asset = [3; 32];
    let founder = [4; 32];
    let recipient = [5; 32];
    let doc = t.document(&network, &founder, &asset, &recipient, 100, 400).unwrap();
    let policy = ClosePolicy { terms: doc, exclude_shared: true, exclude_champions: true };
    let acts: Vec<_> = (0..n)
        .map(|index| Act {
            wake: opens / DAY_MS,
            mandate: 0,
            index: 2,
            kind: 1,
            recipient,
            amount: 60 - index as u128,
            leaf: [8; 32],
            runner: [12; 32],
            auditor: ZERO32,
            expires: deadline + 1,
        })
        .collect();
    let ranked: Vec<_> = acts.iter().map(|a| a.digest(&network, &asset, &champion, 3)).collect();
    let d = Domain {
        network,
        binding: Binding {
            champion,
            version: 3,
            source: [6; 32],
            op: lifecycle::ACT,
            opens,
            closes,
            expires: deadline,
        },
        action: keccak256_parts(&[b"6529/champion/voted-actions/v1", &[n as u8], &ranked.concat()]),
        policy: policy.commitment(),
        plan: [7; 32],
        kind: 1,
        mode: 3,
        quorum_bps: 500,
        ranked,
    };
    let row = storage::Row {
        vote: digest(&d).unwrap(),
        receipt: [9; 32],
        founder,
        protected: 1,
        charter: [18; 32],
        terms: t,
        limits: Limits { per_act: 100, per_day: 400, total_out: 500, max_fee: 11, bytes: 12_000, work: 600_000 },
        original: Session { ordinal: 4, id: [19; 32], starts: opens.saturating_sub(1), ends: opens + 1 },
        deadline,
        assignment: [20; 32],
        asset,
        acts,
    };
    (d, row)
}

fn issued_link(s: &mut State, d: &Domain, row: &storage::Row) {
    let value = super::super::record(&row.vote, &row.receipt);
    s.set(&super::super::origin(d), value).unwrap();
}

#[test]
fn distinct_scopes_and_every_rank_roundtrip_with_half_open_boundaries() {
    for n in 1..=8 {
        let (d, row) = example(n);
        let mut s = State::new();
        let grant = row.verify(&d).unwrap();
        assert!(record(&mut s, &d, &grant).is_err());
        issued_link(&mut s, &d, &grant.row);
        record(&mut s, &d, &grant).unwrap();
        let saved = s.roots();
        let roles = parties(&s, &d).unwrap();
        assert_eq!(roles.evidence(), grant.evidence());
        assert_eq!(roles.affected(), &[[5; 32]]);
        let expected = vec![[2; 32], [12; 32]];
        assert_eq!(roles.roles(), expected);
        let expected: Vec<_> = expected.into_iter().skip(1).map(|user| (user, ZERO32)).collect();
        assert_eq!(roles.pairs(), expected);
        for (i, id) in d.ranked.iter().enumerate() {
            let proof = original(&s, &d, id).unwrap();
            assert_eq!(proof.act, grant.row.acts[i]);
            assert_eq!(proof.act.amount, 60 - i as u128);
            assert_eq!(proof.act.recipient, [5; 32]);
            assert_eq!(proof.deadline, DEADLINE);
            assert_eq!(proof.envelope_expires, DEADLINE);
            assert_eq!(proof.terms.duration_ms, DAY_MS);
            assert_eq!(proof.original.ends, OPENS + 1);
            assert!(proof.original.ends < CLOSES && CLOSES + 1 < proof.deadline);
        }
        assert!(original(&s, &d, &[99; 32]).is_err());
        assert!(record(&mut s, &d, &grant).is_err());
        assert_eq!(s.roots(), saved);
    }
}

#[test]
fn different_vote_terms_source_rank_or_preimage_cannot_replace_a_grant() {
    for case in 0..20 {
        let (mut d, mut row) = example(3);
        match case {
            0 => row.acts[0].amount += 1,
            1 => row.acts[1].recipient = [9; 32],
            2 => row.acts[2].wake += 1,
            3 => row.acts.swap(0, 2),
            4 => row.acts[0].runner = ZERO32,
            5 => row.acts[1].auditor = [15; 32],
            6 => row.terms.version += 1,
            7 => row.terms.exclude_shared = false,
            8 => row.terms.exclude_champions = false,
            9 => row.terms.duration_ms -= 1,
            10 => row.terms.quorum_bps = 501,
            11 => row.terms.mode = 2,
            12 => row.terms.group = [29; 32],
            13 => row.protected = 2,
            14 => row.original.ends = OPENS,
            15 => row.deadline = CLOSES,
            16 => row.deadline = DEADLINE + 1,
            17 => d.binding.source = [30; 32],
            18 => d.binding.version += 1,
            19 => row.acts.push(row.acts[0].clone()),
            _ => unreachable!(),
        }
        assert!(row.verify(&d).is_err(), "case {case}");
    }
}

#[test]
fn missing_origin_and_corrupt_or_truncated_rows_never_issue_parties() {
    let (d, row) = example(8);
    let mut s = State::new();
    issued_link(&mut s, &d, &row);
    let grant = row.verify(&d).unwrap();
    record(&mut s, &d, &grant).unwrap();
    let key = subkey(&grant.row.vote, 25);
    let bytes = s.get(&key).unwrap().unwrap();
    assert_eq!(bytes.len(), 1_767);
    let mut fork = s.fork();
    fork.delete(&super::super::origin(&d)).unwrap();
    assert!(parties(&fork, &d).is_err());
    for offset in [0, 4, 5, 37, 69, 100, 200, 300, 400, bytes.len() - 34, bytes.len() - 1] {
        let mut fork = s.fork();
        let mut changed = bytes.clone();
        changed[offset] ^= 1;
        if offset < 4 {
            assert!(fork.set(&key, changed).is_err());
            continue;
        }
        fork.set(&key, changed).unwrap();
        assert!(parties(&fork, &d).is_err(), "corrupt byte {offset}");
        let mut truncated = s.fork();
        if offset > 4 {
            truncated.set(&key, bytes[..offset].to_vec()).unwrap();
            assert!(parties(&truncated, &d).is_err(), "truncated at {offset}");
        }
    }
    let mut extra = bytes;
    extra.push(0);
    fork = s.fork();
    fork.set(&key, extra).unwrap();
    assert!(parties(&fork, &d).is_err());
    assert_eq!(parties(&s, &d).unwrap().evidence(), grant.evidence());
}

#[test]
fn short_lived_opening_never_extends_or_shortens_service_authority() {
    let (d, row) = example(1);
    let b = &d.binding;
    assert_eq!(b.closes - b.opens, DAY_MS);
    assert!(opening_window(OPENS, OPENS, OPENS + 1, b, DEADLINE).is_ok());
    assert!(opening_window(OPENS, OPENS, CLOSES, b, DEADLINE).is_ok());
    assert!(opening_window(OPENS, OPENS + 1, CLOSES, b, DEADLINE).is_err());
    assert!(opening_window(OPENS, OPENS, OPENS, b, DEADLINE).is_err());
    assert!(opening_window(OPENS, OPENS, CLOSES, b, CLOSES).is_err());
    assert!(opening_window(OPENS, OPENS, CLOSES, b, DEADLINE + 1).is_err());
    assert!(opening_window(CLOSES + 1, OPENS, DEADLINE, b, DEADLINE).is_err());
    let mut short = row;
    short.acts[0].expires = DEADLINE - 1;
    assert!(short.verify(&d).is_err());
}

#[test]
fn paid_count_has_no_priority_and_cannot_overstate_capacity() {
    let p = Plan {
        owner: [22; 32],
        asset: [3; 32],
        allocation: [25; 32],
        bound: 1024,
        pairs: 8,
        per_page: 20,
        per_pair: 3,
        empty: 1,
        finish: 10,
        close_slot: 21,
        per_slot: 0,
        session_start: 20,
        cutoff: 30,
        proof_slots: 0,
        signing_slots: 0,
    };
    let c = Capacity {
        profile: [45; 32],
        rules: 19,
        until: p.cutoff,
        per_slot: 128,
        crossing_extra: 0,
        crossing_slack: 0,
        other_system_ru: 0,
        guaranteed_ru: 0,
        opening_ru: 10,
        opening_limit: 100,
    };
    assert!(fee_only(&p, &c, p.bound, 64).is_ok());
    // At slot 18 there are two full slots before the close at 20.
    // Earlier transactions raising the live counter by one must be covered.
    assert!(cover_census(&p, &c, 768, 18).is_ok());
    assert!(cover_census(&p, &c, 769, 18).is_err());
    assert!(cover_census(&p, &c, u64::MAX, 18).is_err());
    assert!(cover_census(&p, &c, 0, 21).is_err());
    for case in 0..16 {
        let (mut moved, mut cap, mut bound, mut max_items) = (p, c, p.bound, 64);
        match case {
            0 => moved.per_slot = 1,
            1 => moved.proof_slots = 1,
            2 => moved.signing_slots = 1,
            3 => moved.close_slot = moved.session_start,
            4 => moved.session_start = u64::MAX,
            5 => cap.guaranteed_ru = 1,
            6 => cap.guaranteed_ru = 2_000_000,
            7 => cap.other_system_ru = 2_400_000,
            8 => cap.crossing_extra = 1,
            9 => cap.crossing_slack = 1,
            10 => cap.until += 1,
            11 => cap.per_slot -= 1,
            12 => max_items = 0,
            13 => bound -= 1,
            14 => {
                bound = 0;
                moved.bound = bound;
            }
            15 => {
                bound = u64::MAX;
                moved.bound = bound;
            }
            _ => unreachable!(),
        }
        assert!(fee_only(&moved, &cap, bound, max_items).is_err(), "case {case}");
    }
}

#[test]
fn original_approved_amount_and_assignment_survive_reconstruction() {
    use super::super::super::session::terminal::approved::issuer::opening;
    let (d, row) = example(8);
    let mut s = State::new();
    let grant = row.verify(&d).unwrap();
    issued_link(&mut s, &d, &grant.row);
    record(&mut s, &d, &grant).unwrap();
    let initial = s.roots();
    for (index, id) in d.ranked.iter().enumerate() {
        let (accepted, assignment) = opening(&s, &d, id).unwrap();
        assert_eq!(accepted.offer.winner, *id);
        assert_eq!(accepted.offer.payment.amount, 60 - index as u128);
        assert_eq!(accepted.offer.payment.recipient, [5; 32]);
        assert_eq!(accepted.deadline, DEADLINE);
        assert_eq!(accepted.envelope_expires, DEADLINE);
        assert_eq!(assignment, [20; 32]);
    }
    assert!(opening(&s, &d, &[99; 32]).is_err());
    assert_eq!(s.roots(), initial);
}

// Install the authenticated row shape for close and archive tests. This
// helper cannot reach the entry point or issue any committee permission.
pub(in super::super::super::super) fn install_example(
    s: &mut State,
    n: usize,
    network: B32,
    opens: u64,
) -> (Domain, Terms, B32) {
    let (d, row) = fixture(n, network, opens);
    let grant = row.verify(&d).unwrap();
    issued_link(s, &d, &grant.row);
    record(s, &d, &grant).unwrap();
    (d, grant.row.terms, grant.row.receipt)
}

#[test]
fn retained_fixture_uses_the_requested_network_and_closing_clock() {
    let mut s = State::new();
    let network = [45; 32];
    let opens = OPENS + 555;
    let (d, t, receipt) = super::install_example(&mut s, 3, network, opens);
    assert_eq!(d.network, network);
    assert_eq!(d.binding.opens, opens);
    assert_eq!(d.binding.closes, opens + DAY_MS);
    assert_eq!(t, terms());
    let grant = parties(&s, &d).unwrap();
    assert_eq!(grant.row.receipt, receipt);
    assert_eq!(grant.row.acts.len(), 3);
    assert_eq!(grant.row.deadline, d.binding.closes + 12_000);
}

// Isolated successor to fixture(), retaining its synthetic service and terms.
// Nothing here creates a committee permission or executes OPEN.
pub(in super::super::super::super) fn retained_ballot(
    network: B32,
    opens: u64,
    closes: u64,
    deadline: u64,
    p: &Plan,
    r: Tariff,
    cap: Capacity,
) -> (Domain, Reservation, Parties) {
    let (mut d, mut row) = fixture(2, network, opens);
    row.terms.duration_ms = closes - opens;
    d.binding.closes = closes;
    d.binding.expires = deadline;
    row.deadline = deadline;
    for act in &mut row.acts {
        act.expires = deadline + 1;
    }
    row.asset = p.asset;
    let policy = ClosePolicy {
        terms: row
            .terms
            .document(
                &network,
                &row.founder,
                &row.asset,
                &row.acts[0].recipient,
                row.limits.per_act,
                row.limits.per_day,
            )
            .unwrap(),
        exclude_shared: true,
        exclude_champions: true,
    };
    d.policy = policy.commitment();
    d.plan = p.commitment();
    d.ranked = row.acts.iter().map(|a| a.digest(&network, &p.asset, &d.binding.champion, d.binding.version)).collect();
    d.action = keccak256_parts(&[b"6529/champion/voted-actions/v1", &[2], &d.ranked.concat()]);
    let t = Reservation {
        capacity: cap,
        policy,
        group: [31; 32],
        group_version: 3,
        before_transactions: true,
        session: [81; 32],
        starts: d.binding.closes,
        ends: row.deadline,
        deadline: row.deadline,
    };
    row.vote = digest(&d).unwrap();
    row.receipt = t.commitment(&d, p, r).unwrap();
    let parties = row.verify(&d).unwrap();
    (d, t, parties)
}
