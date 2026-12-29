//! A poll and a ranked decision share one wave and the same voter.
//! A count that spans two blocks must keep the original export settings.
use super::*;
use chain_exec::decisions::{self as dec, export, main_stage, polls};
use chain_state::records;
use chain_tx::{
    codes::{self, NOT_AUTHORIZED_FOR_OBJECT as WRONG_USER, STALE_VERSION as STALE},
    ids::kind,
    ops::code,
    submission_edit::EDIT_WINDOW_MS,
    wave_ops::{self as wo, entry, DecisionConfig},
};

pub(crate) const CASE: Case = Case {
    name: "DECISIONS",
    calendar,
    anchor: accounts,
    votes: Some(delivery::voter_lists),
    // Reopen after the draft, signed act, edit, first ballot and partial
    // count. Commit the new vote budget and replacement ballot separately.
    volatile: &[1, 12, 18, 46, 2880],
    durable: &[5, 21, 48, 2882, 2886],
    blocks: 476,
    requests: run,
};

const ACT: B32 = [0xae; 32];
const RESULT_SLOT: u64 = 2880;

fn send(life: &mut Story<'_>, who: u8, op: &Op, expected: u16) -> B32 {
    let principal = match op {
        Op::SettlementRequest(_) | Op::VoteRelease(_) => ZERO32,
        _ => person(who),
    };
    let order =
        transaction(&life.chain, life.next(), who, principal, (op.code(), op.version()), op.to_value(), expected);
    life.submit_signed(order, principal, (0, 0))
}

fn decision(life: &Story<'_>, d: B32) -> typed::Decision {
    typed::get(&life.chain.state, &keys::decision(&d)).unwrap()
}

fn read_entry(life: &Story<'_>, id: B32) -> typed::Entry {
    typed::get(&life.chain.state, &keys::entry(&id)).unwrap()
}

fn open(life: &mut Story<'_>, wave_id: B32, first_result: u64) -> B32 {
    let config = DecisionConfig {
        kind: dec::RANK,
        credit_source: dec::CREDIT_TDH,
        credit_scope: dec::SCOPE_DECISION,
        credit_mode: 1,
        min_vote: -1000,
        max_vote: 1000,
        first_result,
        gaps: vec![DAY],
        rolling: true,
        time_lock: 3_600_000,
        winners_per_result: 1,
        max_entries_per_author: 3,
        outcome_template_hash: [81; 32],
        ballots: 1,
        ..Default::default()
    };
    let draft = Op::DecisionCreate(Box::new(wo::DecisionCreate {
        wave_id,
        expected_version: 1,
        decision: Box::new(config),
        ..Default::default()
    }));
    let denied = object_id(&send(life, 2, &draft, WRONG_USER), 0, kind::DECISION);
    assert!(!records::exists(&life.chain.state, &keys::decision(&denied)).unwrap());
    let decision_id = object_id(&send(life, 1, &draft, 0), 0, kind::DECISION);
    let route = |expected_export_version, export_line| {
        Op::DecisionExportSet(wo::DecisionExportSet {
            wave_id,
            decision_id,
            expected_export_version,
            export_line,
            export_notice_sec: 86_400,
            export_window_sec: 604_800,
        })
    };
    let first = wallet(2).address();
    let second = wallet(3).address();
    send(life, 2, &route(0, first), WRONG_USER);
    send(life, 1, &route(0, first), 0);
    let publish = Op::DecisionOpen(wo::DecisionOpen { decision_id, expected_config_version: 1, ..Default::default() });
    send(life, 2, &publish, WRONG_USER);
    assert_eq!(decision(life, decision_id).status, dec::status::DRAFT);
    send(life, 1, &publish, 0);
    assert_eq!(decision(life, decision_id).status, dec::status::PUBLISHED);
    send(life, 1, &route(0, second), STALE);
    send(life, 1, &route(1, first), codes::NO_CHANGE);
    assert_eq!(export::head(&life.chain.state, &decision_id).unwrap(), 1);
    send(life, 1, &route(1, second), 0);
    for (round, expected) in [(0, first), (1, second)] {
        let settings = export::settings_for(&life.chain.state, &decision_id, round).unwrap().settings.unwrap();
        assert_eq!((settings.from_occurrence, settings.export_line), (round, expected));
    }
    decision_id
}

fn content(label: u8) -> Vec<u8> {
    [&[1, 0x55, 0x12, 0x20][..], &[label; 32]].concat()
}

fn post(life: &mut Story<'_>, decision_id: B32, author: u8, label: u8, act: Option<B32>) -> B32 {
    let principal = person(author);
    let request = |life: &Story<'_>, expected_config_version, expected| {
        let submission = wo::SubmissionCreate {
            decision_id,
            expected_config_version,
            manifest_hash: [label; 32],
            content_cid: content(label),
        };
        let mut fields = submission.to_fields();
        let mut version = 1;
        if let Some(hash) = act {
            fields.push(b(hash));
            version = 2;
        }
        transaction(
            &life.chain,
            life.next(),
            author,
            principal,
            (code::SUBMISSION_CREATE, version),
            S(fields),
            expected,
        )
    };
    if act.is_some() {
        life.reject_signed(request(life, 0, 0), codes::FIELD_BOUND);
    }
    let failed = life.submit_signed(request(life, 2, STALE), principal, (0, 0));
    assert!(!records::exists(&life.chain.state, &keys::entry(&object_id(&failed, 0, kind::ENTRY))).unwrap());
    let id = object_id(&life.submit_signed(request(life, 1, 0), principal, (0, 0)), 0, kind::ENTRY);
    let e = read_entry(life, id);
    assert_eq!((e.author, e.status, e.act_hash), (principal, entry::ACTIVE, act));
    id
}

fn vote(decision_id: B32, entry_id: B32, amount: i64) -> Op {
    Op::VoteSet(wo::VoteSet {
        decision_id,
        expected_config_version: 1,
        entry_id,
        amount,
        prior_vote_version: 0,
        budget_scope: dec::SCOPE_DECISION,
    })
}

fn entries(life: &mut Story<'_>, d: B32) -> (B32, B32) {
    let old = post(life, d, 2, 70, None);
    let act = post(life, d, 3, 71, Some(ACT));
    let release = Op::VoteRelease(wo::VoteRelease { decision_id: d, voter: person(4) });
    send(life, 5, &release, codes::NOT_FOUND);
    send(life, 4, &vote(d, old, 95), 0);
    send(life, 4, &vote(d, old, 99), STALE);
    send(life, 5, &release, codes::NO_CHANGE);
    let edit = |entry_id| {
        Op::SubmissionEdit(wo::SubmissionEdit {
            entry_id,
            expected_version: 1,
            manifest_hash: [72; 32],
            content_cid: content(72),
        })
    };
    send(life, 3, &edit(old), WRONG_USER);
    let new = object_id(&send(life, 2, &edit(old), 0), 0, kind::ENTRY);
    let prior = read_entry(life, old);
    let link: typed::EntryEditedTo = typed::get(&life.chain.state, &keys::entry_edited_to(&old)).unwrap();
    assert_eq!((prior.status, prior.total, link.next), (entry::EDITED, 95, new));
    let revised = read_entry(life, new);
    assert_eq!((revised.created_ms, revised.total, revised.list_index), (prior.created_ms, 0, prior.list_index));
    assert_eq!((revised.manifest_hash, revised.content_cid, revised.act_hash), ([72; 32], content(72), None));
    send(life, 5, &release, 0);
    assert!(!records::exists(&life.chain.state, &keys::vote(&person(4), &d, &old)).unwrap());
    let budget = keys::voter_budget(&person(4), &d);
    assert!(!records::exists(&life.chain.state, &budget).unwrap());
    send(life, 4, &vote(d, new, 10), 0);
    send(life, 4, &vote(d, act, 20), 0);
    let held: typed::VoterBudget = typed::get(&life.chain.state, &budget).unwrap();
    assert_eq!((held.active_votes, held.spent), (2, 30));
    let third = post(life, d, 2, 73, None);
    let withdraw = Op::SubmissionWithdraw(wo::SubmissionWithdraw { entry_id: third, expected_version: 1 });
    send(life, 3, &withdraw, WRONG_USER);
    assert_eq!(decision(life, d).active_entries, 3);
    send(life, 2, &withdraw, 0);
    assert_eq!((read_entry(life, third).status, decision(life, d).active_entries), (entry::WITHDRAWN, 2));
    let end = prior.created_ms + EDIT_WINDOW_MS;
    let at = life.next() + (end - life.time()) / 30_000;
    life.before(at);
    assert_eq!(life.time(), end);
    send(life, 2, &edit(new), codes::EDIT_WINDOW_CLOSED);
    (new, act)
}

fn poll(life: &mut Story<'_>, wave_id: B32, close_time: u64) -> B32 {
    let snap: typed::Meta = typed::get(&life.chain.state, &keys::meta()).unwrap();
    let create = |snapshot_day| {
        Op::PollCreate(wo::PollCreate {
            wave_id,
            options_hash: [23; 32],
            option_count: 3,
            max_choices: 2,
            close_time,
            min_tdh: 1,
            only_posters: false,
            snapshot_day,
        })
    };
    let day = snap.tdh_cycle_current;
    let denied = object_id(&send(life, 2, &create(day), WRONG_USER), 0, kind::POLL);
    assert!(!records::exists(&life.chain.state, &keys::poll(&denied)).unwrap());
    send(life, 1, &create(day - 1), STALE);
    let poll_id = object_id(&send(life, 1, &create(day), 0), 0, kind::POLL);
    let ballot = |selection, prior_version| {
        Op::PollBallotSet(wo::PollBallotSet { poll_id, selection, prior_version, wallet: wallet(4).address() })
    };
    send(life, 3, &ballot(1, 0), codes::NOT_IN_IDENTITY);
    send(life, 4, &ballot(7, 0), codes::POLL_CHOICES);
    send(life, 4, &ballot(5, 0), 0);
    send(life, 4, &ballot(2, 0), STALE);
    let q: typed::Poll = typed::get(&life.chain.state, &keys::poll(&poll_id)).unwrap();
    assert_eq!((q.ballots, q.tallies), (1, vec![1, 0, 1]));
    send(life, 4, &ballot(2, 1), 0);
    let q: typed::Poll = typed::get(&life.chain.state, &keys::poll(&poll_id)).unwrap();
    assert_eq!((q.ballots, q.tallies), (1, vec![0, 1, 0]));
    poll_id
}

fn settle(life: &mut Story<'_>, d: B32, time: u64, (edited, act): (B32, B32)) {
    let step = Op::SettlementRequest(wo::SettlementRequest { decision_id: d, occurrence: 0, max_entries: 1 });
    send(life, 5, &step, codes::RESULT_NOT_DUE);
    assert_eq!(life.time(), time);
    assert!(!records::exists(&life.chain.state, &keys::result(&d, time)).unwrap());
    send(life, 5, &step, 0);
    let interim = export::settings_for_result(&life.chain.state, &d, time).unwrap();
    assert!(interim.lookup.settings.is_none());
    let partial = interim.result.unwrap();
    assert_eq!((partial.stage, partial.next), (dec::count::STAGE_SCORING, 1));
    assert_eq!((partial.winners[0].entry_id, partial.winners[0].score), (edited, 10));
    assert!(!main_stage::result_yes(&life.chain.state, &d, time, &act, &ACT, 1, 20).unwrap());
    send(life, 4, &vote(d, edited, 40), codes::RESULT_PENDING);
    send(life, 2, &step, 0);
    let final_height = life.chain.height;
    send(life, 5, &step, codes::RESULT_NOT_DUE);
    let end = export::settings_for_result(&life.chain.state, &d, time).unwrap();
    let result = end.result.unwrap();
    assert_eq!(
        (result.settled_height, result.status, result.stage),
        (final_height, dec::RESULT_DECIDED, dec::STAGE_FINAL)
    );
    let [winner] = &result.winners[..] else { panic!("expected one winner") };
    assert_eq!((winner.entry_id, winner.score, winner.rank), (act, 20, 1));
    assert_eq!(read_entry(life, act).status, entry::WINNER);
    let settings = end.lookup.settings.unwrap();
    assert_eq!((settings.version, settings.from_occurrence, settings.export_line), (1, 0, wallet(2).address()));
    let approved = |hash| main_stage::result_yes(&life.chain.state, &d, time, &act, &hash, 1, 20).unwrap();
    assert!(approved(ACT));
    assert!(!approved([0xaf; 32]));
}

fn run(life: &mut Story<'_>, cut: u64) {
    life.voting_prefix(cut);
    let wave = Op::WaveCreate(wo::WaveCreate { wave_type: 1, ..Default::default() });
    let w = object_id(&send(life, 1, &wave, 0), 0, kind::WAVE);
    assert_eq!(life.next(), cut);
    let time = life.time() + DAY;
    let d = open(life, w, time);
    let candidates = entries(life, d);
    let close = time - 60_000;
    let q = poll(life, w, close);
    life.before(cut + RESULT_SLOT - 2);
    assert_eq!(life.time(), close);
    let late = Op::PollBallotSet(wo::PollBallotSet {
        poll_id: q,
        selection: 1,
        prior_version: 2,
        wallet: wallet(4).address(),
    });
    send(life, 4, &late, codes::POLL_CLOSED);
    settle(life, d, time, candidates);
    let result: typed::ResultRecord = typed::get(&life.chain.state, &keys::result(&q, close)).unwrap();
    assert_eq!(result.outcome_hash, polls::outcome_hash(&q, &[23; 32], 1, &[0, 1, 0]).unwrap());
    assert_eq!(typed::get::<typed::PollCount, _>(&life.chain.state, &keys::poll_count(&w)).unwrap().open, 0);
    let archive =
        Op::DecisionArchive(wo::DecisionArchive { decision_id: d, expected_config_version: 1, disposition: 1 });
    send(life, 2, &archive, WRONG_USER);
    send(life, 1, &archive, 0);
    assert_eq!(decision(life, d).status, dec::status::ARCHIVED);
    assert_eq!(typed::get::<typed::Wave, _>(&life.chain.state, &keys::wave(&w)).unwrap().decisions, 0);
    send(life, 5, &Op::VoteRelease(wo::VoteRelease { decision_id: d, voter: person(4) }), 0);
    assert!(!records::exists(&life.chain.state, &keys::voter_budget(&person(4), &d)).unwrap());
}
