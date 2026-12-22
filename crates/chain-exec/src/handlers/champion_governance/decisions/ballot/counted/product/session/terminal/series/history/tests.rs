//! Session identity and grant boundaries. The signed-header archive
//! fixture exercises real state proofs without supplying a payment permit.
use super::*;
use crate::handlers::champion_governance::budget;
use chain_tx::ids::NETWORK_ID_CHAIN_1 as NET;

pub(super) fn committee(start: u64) -> (Committee, Capability, ChampionTermKey) {
    let group_key = [223; 32];
    let champion = [40; 32];
    let c = Committee {
        network: NET,
        champion,
        term: 0,
        revision: 1,
        day: 1,
        draw_seats: 4,
        floor: 4,
        threshold: 3,
        roster_root: [33; 32],
        group_key,
        key_id: chain_tx::ids::key_id(2, &group_key),
        grant_id: [224; 32],
        authority: [225; 32],
        transcript: [226; 32],
        commitments: [222; 32],
        source: [8; 32],
        at: decisions::Point { height: 101, transaction: 6, ordinal: 0 },
        bill: budget::Charge {
            champion,
            budget: ZERO32,
            quote: ZERO32,
            op: chain_tx::champion_governance::RESHARE,
            term: 0,
            revision: 1,
            subject: [8; 32],
            amount: 500,
        },
    };
    let grant = Capability {
        version: 1,
        grantor: champion,
        grantee_kind: GRANTEE_KEY,
        grantee: c.key_id,
        ops: vec![lifecycle::ACT],
        not_before: start + 1,
        expires_at: start + clock::CHAMPION_TERM_MS + 1,
        status: Capability::ACTIVE,
        accept_mode: 1,
        created_height: 98,
        ..Default::default()
    };
    let tk = ChampionTermKey { time_ms: start, key_id: c.key_id, grant_id: c.grant_id };
    (c, grant, tk)
}

#[test]
fn exact_committee_grant_and_release_set_the_contractual_session() {
    let start = 1_800_000_000_000;
    let (c, g, k) = committee(start);
    let at = start + 100;
    let w = window(&c, start, at, &g, &k).unwrap();
    let (row, assignment) = fixture(&c, start, at, &g, &k).unwrap();
    assert!(row == w.row && assignment == w.assignment);
    assert_eq!(w.row.ordinal, 1);
    assert_eq!(w.row.starts, at);
    assert_eq!(w.row.ends, start + clock::CHAMPION_TERM_MS);
    let mut short = g.clone();
    short.expires_at = at + 1;
    let shorter = window(&c, start, at, &short, &k).unwrap();
    assert_eq!(shorter.row.ends, at + 1);
    assert!(w.row.id != shorter.row.id && w.assignment != shorter.assignment);
    assert!(window(&c, start, at + 1, &short, &k).is_err());
    assert!(window(&c, start, start, &g, &k).is_err());
    let mut revoked = g.clone();
    revoked.status = Capability::REVOKED;
    revoked.version += 1;
    let recovered = window(&c, start, at, &revoked, &k).unwrap();
    assert!(w.row == recovered.row && w.assignment == recovered.assignment);
}

#[test]
fn assignment_is_not_interchangeable_with_another_approval_or_grant() {
    let start = 1_800_000_000_000;
    let (c, g, k) = committee(start);
    let at = start + 100;
    let w = window(&c, start, at, &g, &k).unwrap();
    let changes: [fn(&mut Committee); 8] = [
        |v| v.network = [4; 32],
        |v| v.at.transaction += 1,
        |v| v.at.height += 1,
        |v| v.source = [6; 32],
        |v| v.roster_root = [9; 32],
        |v| v.authority = [3; 32],
        |v| v.transcript = [7; 32],
        |v| v.commitments = [10; 32],
    ];
    for change in changes {
        let mut d = c;
        change(&mut d);
        let new = window(&d, start, at, &g, &k).unwrap();
        assert!(w.row.id != new.row.id && w.assignment != new.assignment);
    }
    let rejects: [fn(&mut Committee); 8] = [
        |v| v.champion = [0; 32],
        |v| v.at.ordinal = 1,
        |v| v.at.height = 98,
        |v| v.revision = 2,
        |v| v.term = 1,
        |v| v.key_id = [3; 32],
        |v| v.grant_id = [7; 32],
        |v| v.group_key = [10; 32],
    ];
    for change in rejects {
        let mut d = c;
        change(&mut d);
        assert!(window(&d, start, at, &g, &k).is_err());
    }
    let malformed: [fn(&mut Capability); 7] = [
        |g| g.grantor = [5; 32],
        |g| g.grantee = [4; 32],
        |g| g.grantee_kind = 0,
        |g| g.ops.clear(),
        |g| g.ops.push(1),
        |g| g.created_height = 0,
        |g| g.not_before = g.expires_at,
    ];
    for change in malformed {
        let mut bad = g.clone();
        change(&mut bad);
        assert!(window(&c, start, at, &bad, &k).is_err());
    }
}

#[test]
fn only_an_exact_scheduled_expiry_crosses_a_gap_on_the_same_height() {
    let a = Position { height: 14, index: 9, time: 12, prefix: [11; 32], overlay: ([12; 32], [13; 32]) };
    let b = Position { index: 10, time: 15, prefix: [15; 32], ..a };
    assert!(b.follows(a).is_err());
    b.scheduled(a, 15).unwrap();
    assert!(b.scheduled(a, 16).is_err());
    for bad in [
        Position { time: 12, ..b },
        Position { index: 9, ..b },
        Position { prefix: a.prefix, ..b },
        Position { height: 13, ..b },
        Position { overlay: (ZERO32, ZERO32), ..b },
    ] {
        assert!(bad.scheduled(a, bad.time).is_err());
    }
}

// Use a synthetic ancestor chain and real validator proof codecs. No
// signature, vote, or payment permission is inferred from this fixture.
pub(super) mod archive {
    use super::super::super::super::super::super::tests::with_completed;
    use super::*;
    use crate::{
        consensus::ffg::{ChainCheckpoint, Finality},
        fees::ChampionFrame,
        handlers::standing::follow::retained::Archive,
        Block,
    };
    use chain_state::{state::StateWrite, StateCommitment};
    use chain_tx::{
        block::SignedBlockHeader,
        hash::list_root,
        schedule::{decode_schedule_file, schedule_root, Schedule},
    };
    pub(in super::super) fn step(
        schedule: &Schedule,
        state: &State,
        slot: u64,
        height: u64,
        prior: B32,
    ) -> (SignedBlockHeader, StateCommitment) {
        let (app_state_root, registration_root) = state.roots();
        let version = schedule.rules_at(slot).unwrap().version;
        let fields = StateCommitment {
            network_id: NET,
            rule_version: version,
            height,
            native_time: schedule.slot_start_ms(slot).unwrap(),
            epoch: schedule.epoch(slot).unwrap(),
            app_state_root,
            registration_root,
            roster_root: [8; 32],
            rule_schedule_root: schedule_root(schedule.activated(slot)),
            ..Default::default()
        };
        let header = SignedBlockHeader {
            network_id: NET,
            rule_version: version,
            height,
            slot,
            parent_root: prior,
            proposer_key_id: [1; 32],
            randao_reveal: [0; 96],
            state_commitment: fields.hash(),
            body_root: list_root("6529.BodyRoot.v1", &[]),
            results_root: list_root("6529.TxResults.v1", &[]),
            body_bytes: 0,
            body_encoding: 0,
            resources: vec![],
            signature: [0; 96],
        };
        (header, fields)
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Case {
        Active,
        Revoked,
        Replaced,
        MissingEvidence,
        Freeze,
        Inactive,
        LaterHold,
        CurrentRevoke,
    }

    fn trial(case: Case) {
        let mut entries = decode_schedule_file(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../chain-node/release/schedule.bin"
        )))
        .unwrap();
        entries.retain(|e| e.rule_version <= 18);
        let schedule = Schedule::new(entries, NET);
        let epoch = schedule.epoch(schedule.entries().last().unwrap().activation_slot).unwrap() + 2;
        let end = schedule.epoch_first_slot(epoch).unwrap();
        let before = schedule.slot_start_ms(end - 4).unwrap();
        let installed = schedule.slot_start_ms(end - 3).unwrap();
        let close = schedule.slot_start_ms(end - 1).unwrap();
        let now = schedule.slot_start_ms(end + 17).unwrap();
        let release = before - 3000;
        let (c, mut g, tk) = committee(release);
        let champ = c.champion;
        // The grant may expire without a block precisely at the expiry.
        g.expires_at = if case == Case::CurrentRevoke { now + 1 } else { close + 1 };
        let key = SessionKey {
            key_type: 2,
            status: SessionKey::ACTIVE,
            public_key: c.group_key.to_vec(),
            grant_id: c.grant_id,
            added_height: g.created_height,
            ..Default::default()
        };
        let p = typed::Principal {
            status: typed::Principal::ACTIVE,
            kind: typed::Principal::PERSON,
            flags: chain_tx::champions::PRINCIPAL_CHAMPION,
            ..Default::default()
        };
        let grant_key = keys::capability(&c.grant_id);
        let signer_key = keys::session_key(&champ, &c.key_id);
        let principal_key = keys::principal(&champ);
        let freeze_key = governance::Freeze::key(&champ);
        let release_key = keys::champion_release(&champ);
        let mut state = State::new();
        typed::put(&mut state, &principal_key, &p).unwrap();
        typed::put(&mut state, &grant_key, &g).unwrap();
        typed::put(&mut state, &signer_key, &key).unwrap();
        typed::put(&mut state, &release_key, &ChampionRelease { time_ms: release, slot: end - 5 }).unwrap();
        typed::put(&mut state, &keys::champion_term_key(&champ, 0), &tk).unwrap();

        let mut archive = Archive::new(&schedule).unwrap();
        let (h0, f0) = step(&schedule, &state, end - 4, 100, [7; 32]);
        let zero = archive.append(&h0, &f0).unwrap();
        let (h1, f1) = step(&schedule, &state, end - 3, 101, zero.root);
        let one = archive.append(&h1, &f1).unwrap();
        let retain = |a: &mut Archive<'_>, h: &SignedBlockHeader, f: &StateCommitment, s: &State| {
            for k in [&grant_key, &signer_key, &principal_key, &freeze_key, &release_key] {
                if case == Case::MissingEvidence && h.height == 102 && k == &grant_key {
                    continue;
                }
                let proof = Archive::witness(h, f, s, k).unwrap();
                a.retain(proof).unwrap();
            }
        };
        retain(&mut archive, &h1, &f1, &state);
        let revoke = |s: &mut State, height: u64| {
            let mut revoked = g.clone();
            revoked.version += 1;
            revoked.status = Capability::REVOKED;
            typed::put(s, &grant_key, &revoked).unwrap();
            let mut k = key.clone();
            k.status = SessionKey::REVOKED;
            k.revoked_height = height;
            if case == Case::Replaced {
                k.grant_id = [12; 32];
                k.status = SessionKey::ACTIVE;
                k.revoked_height = 0;
            }
            typed::put(s, &signer_key, &k).unwrap();
        };
        if matches!(case, Case::Revoked | Case::Replaced) {
            revoke(&mut state, 102);
        }
        if case == Case::Freeze {
            let f = governance::Freeze { since: close, until: close + 1, ..Default::default() };
            f.store(&mut state, &champ).unwrap();
        }
        if case == Case::Inactive {
            let mut held = p.clone();
            held.status = typed::Principal::HELD;
            typed::put(&mut state, &principal_key, &held).unwrap();
        }
        let (h2, f2) = step(&schedule, &state, end - 1, 102, one.root);
        let two = archive.append(&h2, &f2).unwrap();
        retain(&mut archive, &h2, &f2, &state);
        if case != Case::CurrentRevoke {
            state.delete(&grant_key).unwrap();
            state.delete(&signer_key).unwrap();
        }
        typed::put(&mut state, &principal_key, &p).unwrap();
        let finality = Finality { finalized: ChainCheckpoint { epoch, root: two.root }, ..Default::default() };
        typed::put(&mut state, &keys::finality(), &finality).unwrap();
        let (h3, f3) = step(&schedule, &state, end + 16, 103, two.root);
        let parent = archive.append(&h3, &f3).unwrap();
        // A revocation in the current pre-ACT state also checks the last
        // parent for evidence that the grant was active an instant earlier.
        retain(&mut archive, &h3, &f3, &state);
        archive.retain(Archive::witness(&h3, &f3, &state, &keys::finality()).unwrap()).unwrap();
        let v = archive.view(parent).unwrap();
        let frames = [
            ChampionFrame { header: &h1, sections: &[], items: &[] },
            ChampionFrame { header: &h2, sections: &[], items: &[] },
        ];
        let timeline = Timeline::open(&v, parent, &state, now, end - 3, &frames).unwrap();
        let mut overlay = state.fork();
        if case == Case::CurrentRevoke {
            revoke(&mut overlay, 104);
        }
        if case == Case::LaterHold {
            let f = governance::Freeze { since: now, until: now + 1, ..Default::default() };
            f.store(&mut overlay, &champ).unwrap();
        }

        with_completed(|_, cx, _, _, _, _, _| {
            let block = Block { height: 104, time_ms: now };
            let context = Cx { block: &block, ..*cx };
            let source = grant::Source {
                state: &overlay,
                cx: &context,
                timeline: &timeline,
                champion: champ,
                prefix: [29; 32],
                index: 3,
            };
            assert_eq!(
                source.standing(close).is_err(),
                matches!(case, Case::Freeze | Case::Inactive | Case::LaterHold)
            );
            let row = source.resolve(&c, release, close, false);
            if case == Case::MissingEvidence {
                assert!(matches!(row, Err(Fail::Stop(_))));
                return Ok(());
            }
            let row = row?;
            let live = window(&c, release, installed, &g, &tk)?;
            assert!(row.window.row == live.row && row.window.assignment == live.assignment);
            assert_eq!(row.eligible, !matches!(case, Case::Revoked | Case::Replaced | Case::Freeze | Case::Inactive));
            assert_eq!(
                row.revoked.map(|r| r.height),
                match case {
                    Case::Revoked | Case::Replaced => Some(102),
                    Case::CurrentRevoke => Some(104),
                    _ => None,
                }
            );
            if case == Case::CurrentRevoke {
                let original = grant::Source { state: &state, ..source };
                assert!(original.resolve(&c, release, close, false)?.revoked.is_none());
            } else {
                assert_eq!(source.covering(close + 1)?.height, 102);
                assert!(!chain_state::records::exists(&overlay, &grant_key)?);
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn expiry_replays_accepted_state_including_later_revocation_or_replacement() {
        for case in [Case::Active, Case::Revoked, Case::Replaced] {
            trial(case);
        }
    }
    #[test]
    fn historical_or_current_freeze_and_inactivity_reject() {
        for case in [Case::Freeze, Case::Inactive, Case::LaterHold] {
            trial(case);
        }
    }
    #[test]
    fn missing_anchor_is_never_an_eligible_or_absent_grant() {
        trial(Case::MissingEvidence);
    }
    #[test]
    fn same_height_revocation_reverts_with_the_overlay() {
        trial(Case::CurrentRevoke);
    }
}
