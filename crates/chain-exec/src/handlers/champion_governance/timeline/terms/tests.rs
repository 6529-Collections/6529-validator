//! Real state transitions, with synthetic accepted envelopes. No receipt,
//! window, range result or index flag is passed in by a payment caller.
use super::*;
use crate::handlers::champion_governance::budget;
use chain_state::{state::StateWrite, Overlay};
use chain_tx::ids::NETWORK_ID_CHAIN_1 as NET;

const WHO: B32 = [40; 32];
const START: u64 = 1_800_000_000_000;
fn clock(n: u32) -> u64 {
    term_start(START, n - 1).unwrap()
}
fn sample(s: &State, prior: B32, height: u64, time: u64, rule: u32) -> (SignedBlockHeader, StateCommitment) {
    let (app_state_root, registration_root) = s.roots();
    let fields = StateCommitment {
        network_id: NET,
        rule_version: rule,
        height,
        native_time: time,
        app_state_root,
        registration_root,
        ..Default::default()
    };
    let header = SignedBlockHeader {
        network_id: NET,
        rule_version: rule,
        height,
        slot: height + 1,
        parent_root: prior,
        proposer_key_id: [1; 32],
        randao_reveal: [0; 96],
        state_commitment: fields.hash(),
        body_root: [2; 32],
        results_root: [3; 32],
        body_bytes: 0,
        body_encoding: 0,
        resources: vec![],
        signature: [0; 96],
    };
    (header, fields)
}

struct Rig {
    state: State,
    index: TermIndex,
}
impl Rig {
    fn begin() -> Self {
        let mut state = State::new();
        typed::put(&mut state, &keys::champion_release(&WHO), &ChampionRelease { slot: 1, time_ms: START }).unwrap();
        let (h, f) = sample(&state, [8; 32], 10, START - 1, 18);
        let index = TermIndex::start(&h, &f, &state).unwrap();
        Self { state, index }
    }
    fn fork(&self) -> Self {
        Self { state: self.state.fork(), index: self.index.clone() }
    }
    fn advance(&mut self, time: u64, mutate: impl FnOnce(&mut dyn StateWrite)) -> Result<TermAnchor, ExecError> {
        let prior = self.index.tip.ok_or_else(bad)?;
        let mut edit = Overlay::new(&self.state);
        mutate(&mut edit);
        let prepared = edit.prepare().unwrap();
        let mut after = self.state.fork();
        after.commit(prepared.clone()).unwrap();
        let (h, f) = sample(&after, prior.block, prior.height + 1, time, 19);
        self.index.push(&h, &f, &self.state, &after, &prepared)?;
        self.state = after;
        Ok(self.index.tip.unwrap())
    }
    fn idle(&mut self, time: u64) -> TermAnchor {
        self.advance(time, |_| {}).unwrap()
    }
    fn install(&mut self, n: u32, case: Case) -> TermAnchor {
        let height = self.index.tip.unwrap().height + 1;
        let source = [u8::try_from(n).unwrap(); 32];
        let at = clock(n) + 1;
        self.advance(at, |s| {
            let c = Committee {
                network: NET,
                champion: WHO,
                term: n - 1,
                revision: n,
                day: n + 1,
                draw_seats: 32,
                floor: 31,
                threshold: 22,
                roster_root: [3; 32],
                group_key: source,
                key_id: chain_tx::ids::key_id(2, &source),
                grant_id: source,
                authority: [5; 32],
                transcript: source,
                commitments: source,
                source,
                at: decisions::Point { height, transaction: 1, ordinal: 0 },
                bill: budget::Charge {
                    champion: WHO,
                    budget: ZERO32,
                    quote: ZERO32,
                    op: chain_tx::champion_governance::RESHARE,
                    term: n - 1,
                    revision: n,
                    subject: source,
                    amount: 500,
                },
            };
            let p = Principal {
                kind: Principal::PERSON,
                status: Principal::ACTIVE,
                flags: if case == Case::Veto { 0 } else { chain_tx::champions::PRINCIPAL_CHAMPION },
                ..Default::default()
            };
            let tk = ChampionTermKey { time_ms: clock(n), key_id: c.key_id, grant_id: c.grant_id };
            let grant = Capability {
                version: 1,
                grantor: WHO,
                grantee_kind: chain_tx::ops::GRANTEE_KEY,
                grantee: c.key_id,
                ops: if case == Case::BadPolicy { vec![] } else { vec![chain_tx::champion_lifecycle::ACT] },
                not_before: clock(n),
                expires_at: clock(n + 1),
                created_height: height - 1,
                status: if case == Case::Withdrawn { Capability::REVOKED } else { Capability::ACTIVE },
                accept_mode: 1,
                ..Default::default()
            };
            typed::put(s, &keys::principal(&WHO), &p).unwrap();
            typed::put(s, &keys::champion_term_key(&WHO, c.term), &tk).unwrap();
            typed::put(s, &keys::capability(&c.grant_id), &grant).unwrap();
            decisions::install_review_term(s, &c).unwrap();
        })
        .unwrap()
    }
    fn revoke(&mut self, n: u32, time: u64) -> Result<TermAnchor, ExecError> {
        let id = self.index.book.rows[&(WHO, n)].receipt.grant_id;
        self.advance(time, |s| {
            let k = keys::capability(&id);
            let mut g = typed::get::<Capability, _>(s, &k).unwrap();
            g.status = Capability::REVOKED;
            g.version += 1;
            typed::put(s, &k, &g).unwrap();
        })
    }
    fn query(&self, lo: u32, hi: u32) -> (B32, Option<u32>) {
        let (digest, row) = self.index.first_term(&WHO, lo, hi).unwrap();
        (digest, row.map(|r| r.receipt().revision))
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Case {
    Eligible,
    Veto,
    Withdrawn,
    BadPolicy,
}

#[test]
fn all_15576_ranges_match_sequential_selection_even_after_late_revoke_and_lapse() {
    let mut r = Rig::begin();
    let mut eligible = Vec::new();
    for n in 1..=176 {
        let case = match n % 11 {
            0 | 2 => Case::Eligible,
            1..=5 => Case::Veto,
            _ => Case::Withdrawn,
        };
        r.install(n, case);
        if case == Case::Eligible {
            eligible.push(n);
            if n % 2 == 0 {
                r.revoke(n, clock(n) + 2).unwrap();
            }
        }
        assert_eq!(r.index.last_completed(&WHO), n - 1);
        assert!(r.index.first_term(&WHO, 1, n).is_err());
    }
    r.idle(clock(177));
    assert_eq!(r.index.last_completed(&WHO), 176);
    for lo in 1..=176 {
        for hi in lo..=176 {
            let linear = eligible.iter().copied().find(|n| *n >= lo && *n <= hi);
            assert_eq!(r.query(lo, hi).1, linear);
        }
    }
    assert_eq!(r.query(1, 176).1, Some(2));
    assert_eq!(r.query(3, 10).1, None);
    assert!(r.index.first_term(&WHO, 0, 1).is_err());
    assert!(r.index.first_term(&WHO, 7, 6).is_err());
    assert!(r.index.first_term(&[22; 32], 1, 1).is_err());
}

#[test]
fn skipped_deadline_and_exact_expiry_bind_the_covering_accepted_header() {
    let mut r = Rig::begin();
    let installation = r.install(1, Case::Eligible);
    let predecessor = r.idle(clock(2) - 1);
    let mut gap = r.fork();
    let expiry = r.revoke(1, clock(2)).unwrap();
    gap.idle(clock(2) + 1);
    let row = &r.index.book.rows[&(WHO, 1)];
    assert_eq!(row.installed(), installation);
    assert_eq!(row.revoked(), None);
    assert_eq!(row.end(), Some(expiry));
    assert_eq!(gap.index.book.rows[&(WHO, 1)].end(), Some(predecessor));
    assert_eq!(r.query(1, 1).1, gap.query(1, 1).1);
    assert_ne!(r.query(1, 1).0, gap.query(1, 1).0);
}

#[test]
fn reorg_uses_its_own_first_withdrawal_and_never_substitutes_a_later_appointment() {
    let mut first = Rig::begin();
    let mut sibling = first.fork();
    let mut replay = Rig::begin();
    for r in [&mut first, &mut replay] {
        r.install(1, Case::Eligible);
        let revoked = r.revoke(1, clock(1) + 2).unwrap();
        r.revoke(1, clock(1) + 3).unwrap();
        assert_eq!(r.index.book.rows[&(WHO, 1)].revoked(), Some(revoked));
        r.install(2, Case::Eligible);
        r.idle(clock(3));
    }
    sibling.install(1, Case::Withdrawn);
    sibling.install(2, Case::Eligible);
    sibling.idle(clock(3));
    assert_eq!(first.query(1, 2), replay.query(1, 2));
    assert_eq!(first.query(1, 2).1, Some(1));
    assert_eq!(sibling.query(1, 2).1, Some(2));
    assert_ne!(first.query(1, 2).0, sibling.query(1, 2).0);
}

#[test]
fn receipt_omission_malformed_tail_and_broken_ancestry_cannot_create_a_valid_gap() {
    let mut r = Rig::begin();
    r.install(1, Case::Eligible);
    let key = chain_state::keys::KeyBuilder::new(decisions::HISTORY).b32(&WHO).u32(1).build();
    let mut short = key.clone();
    short.pop();
    let mut part = key.clone();
    part.push(1);
    let bytes = r.state.get(&key).unwrap().unwrap();
    for altered in [short, part] {
        assert!(r.fork().advance(START + 2, |s| s.set(&altered, bytes.clone()).unwrap()).is_err());
    }
    let (h, f) = sample(&r.state, [91; 32], 21, START + 2, 18);
    assert!(TermIndex::start(&h, &f, &r.state).is_err());
    let mut omitted = r.fork();
    assert!(omitted.advance(START + 2, |s| s.delete(&key).unwrap()).is_err());
    assert!(omitted.index.tip.is_none());
    let mut fork = r.fork();
    let (other, fields) = sample(&r.state, [5; 32], 12, START + 2, 19);
    let none = r.state.prepare(Default::default()).unwrap();
    assert!(fork.index.push(&other, &fields, &r.state, &r.state, &none).is_err());
    assert!(fork.index.tip.is_none());
    r.idle(clock(2));
    assert_eq!(r.query(1, 1).1, Some(1));
}

#[test]
fn bad_payment_policy_denies_only_ranges_crossing_that_assignment() {
    let mut r = Rig::begin();
    r.install(1, Case::Eligible);
    r.install(2, Case::BadPolicy);
    r.install(3, Case::Eligible);
    r.idle(clock(4));
    assert!(matches!(r.index.first_term(&WHO, 1, 3), Err(Fail::Rule(_))));
    assert_eq!(r.query(1, 1).1, Some(1));
    assert_eq!(r.query(3, 3).1, Some(3));
}

#[test]
fn selected_view_rejects_missing_and_equal_state_sibling_projections() {
    use crate::{
        consensus::ffg::{ChainCheckpoint, Finality},
        handlers::standing::follow::retained::Archive,
    };
    use chain_tx::schedule::{decode_schedule_file, schedule_root, Schedule};
    let entries = decode_schedule_file(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../chain-node/release/schedule.bin"
    )))
    .unwrap();
    let schedule = Schedule::new(entries, NET);
    let first = schedule.entries().iter().find(|e| e.rule_version == 19).unwrap().activation_slot;
    let mut state = State::new();
    let finality = Finality {
        finalized: ChainCheckpoint { epoch: schedule.epoch(first - 1).unwrap(), root: [5; 32] },
        ..Default::default()
    };
    typed::put(&mut state, &keys::finality(), &finality).unwrap();
    let header = |at, root, height, rule| {
        let (mut h, mut f) = sample(&state, root, height, schedule.slot_start_ms(at).unwrap(), rule);
        f.epoch = schedule.epoch(at).unwrap();
        f.rule_schedule_root = schedule_root(schedule.activated(at));
        h.slot = at;
        h.state_commitment = f.hash();
        (h, f)
    };
    let mut archive = Archive::new(&schedule).unwrap();
    let (h0, f0) = header(first - 1, [1; 32], 20, 18);
    let old = archive.append(&h0, &f0).unwrap();
    let (h, f) = header(first, old.root, 21, 19);
    let tip = archive.append(&h, &f).unwrap();
    archive.retain(Archive::witness(&h, &f, &state, &keys::finality()).unwrap()).unwrap();
    let index = TermIndex::start(&h0, &f0, &state).unwrap();
    let mut canonical = index.clone();
    let mut sibling = index.clone();
    let mut other = h.clone();
    other.body_root = [17; 32];
    let unchanged = state.prepare(Default::default()).unwrap();
    canonical.push(&h, &f, &state, &state, &unchanged).unwrap();
    sibling.push(&other, &f, &state, &state, &unchanged).unwrap();
    let now = schedule.slot_start_ms(first + 1).unwrap();
    for (proof, accepted) in [(Some(&canonical), true), (Some(&index), false), (Some(&sibling), false), (None, false)] {
        let mut view = archive.view(tip).unwrap();
        if let Some(verified) = proof {
            view = view.with_terms(verified);
        }
        let timeline = Timeline::open(&view, tip, &state, now, first, &[]).unwrap();
        let result = timeline.last_completed(&WHO);
        if accepted {
            assert_eq!(result, Ok(0))
        } else {
            assert!(matches!(result, Err(Fail::Stop(_))));
        }
    }
}
