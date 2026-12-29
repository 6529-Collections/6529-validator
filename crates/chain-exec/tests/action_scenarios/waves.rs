//! Signed wave actions share the state their producers wrote.
use super::*;
use chain_exec::decisions::{self, export, polls};
use chain_tx::{
    codes::{self, Reject, NOT_AUTHORIZED_FOR_OBJECT as WRONG_USER, STALE_VERSION as STALE},
    curation as cu,
    ids::{kind, object_id},
    mixed::MixedRequest,
    ops::{self, Op},
    private_groups as pg,
    submission_edit::EDIT_WINDOW_MS,
    testing::SessionKey,
    wave_ops::{self as wo, entry, group},
};

#[test]
fn a_winner_needs_both_a_final_result_and_the_exact_act_on_its_native_entry() {
    use chain_exec::decisions::main_stage::{marked, result_yes};
    use chain_exec::typed::{Decision, Entry, ResultRecord, Winner};
    use chain_state::state::StateWrite;
    let mut s = State::new();
    let decision = [1; 32];
    let entry = [2; 32];
    let act = [3; 32];
    let other = [4; 32];
    let time = 123;
    let dk = keys::decision(&decision);
    let ek = keys::entry(&entry);
    let rk = keys::result(&decision, time);
    let yes = |s: &State| result_yes(s, &decision, time, &entry, &act, 2, 333);
    assert!(marked(&s, &decision).unwrap());
    assert!(!yes(&s).unwrap());
    // Valid family and version header, but no Decision fields.
    s.set(&dk, [&dk[..2], &2u16.to_be_bytes()].concat()).unwrap();
    assert!(marked(&s, &decision).unwrap());
    let mut d = Decision { origin: decisions::NATIVE, ..Default::default() };
    typed::put(&mut s, &dk, &d).unwrap();
    assert!(marked(&s, &decision).unwrap());
    d.ever_main_stage = Some(false);
    typed::put(&mut s, &dk, &d).unwrap();
    assert!(!marked(&s, &decision).unwrap());
    d.designation = 1;
    typed::put(&mut s, &dk, &d).unwrap();
    assert!(marked(&s, &decision).unwrap());

    let mut result = ResultRecord {
        winners: vec![
            Winner { entry_id: other, rank: 1, score: 440, ..Default::default() },
            Winner { entry_id: entry, rank: 2, score: 333, ..Default::default() },
        ],
        status: decisions::RESULT_DECIDED,
        stage: decisions::STAGE_FINAL,
        settled_height: 1234,
        ..Default::default()
    };
    typed::put(&mut s, &rk, &result).unwrap();
    assert!(!yes(&s).unwrap());
    let mut e = Entry { decision_id: decision, origin: decisions::NATIVE, ..Default::default() };
    typed::put(&mut s, &ek, &e).unwrap();
    assert!(!yes(&s).unwrap());
    e.act_hash = Some(act);
    typed::put(&mut s, &ek, &e).unwrap();
    assert!(yes(&s).unwrap());
    for (id, hash, rank, score) in [
        (entry, act, 1, 333),
        (entry, act, 17, 333),
        (entry, act, 2, 334),
        (entry, act, 2, 0),
        (other, act, 2, 333),
        (entry, other, 2, 333),
        (entry, ZERO32, 2, 333),
    ] {
        assert!(!result_yes(&s, &decision, time, &id, &hash, rank, score).unwrap());
    }
    assert!(!result_yes(&s, &decision, time + 1, &entry, &act, 2, 333).unwrap());
    let (app, reg) = s.roots();
    let recorded = |keys| State::decode_witness(&s.witness(&keys).encode_witness(), &app, &reg).unwrap();
    assert!(matches!(marked(&recorded(Default::default()), &decision), Err(chain_exec::Fail::Stop(_))));
    assert!(matches!(yes(&recorded([rk.clone()].into())), Err(chain_exec::Fail::Stop(_))));
    assert!(yes(&recorded([rk.clone(), ek.clone()].into())).unwrap());
    e.decision_id = other;
    typed::put(&mut s, &ek, &e).unwrap();
    assert!(!yes(&s).unwrap());
    e.decision_id = decision;
    typed::put(&mut s, &ek, &e).unwrap();
    for (status, stage, height) in [(1, 3, 1234), (2, 2, 1234), (2, 3, 0)] {
        result.status = status;
        result.stage = stage;
        result.settled_height = height;
        typed::put(&mut s, &rk, &result).unwrap();
        assert!(!yes(&s).unwrap());
    }
}

fn readers(x: &mut Run, reader: u8) -> wo::GroupRef {
    let create = Op::GroupCreate(wo::GroupCreate {
        visibility: group::PUBLIC,
        predicate_mode: group::LIST_ONLY,
        includes: vec![wo::Member { kind: group::PRINCIPAL, value: person(reader) }],
        ..Default::default()
    });
    let group_id = object_id(&x.previous(1, &create, 0), 0, kind::GROUP);
    wo::GroupRef { group_id, version: 1 }
}

fn draft(x: &mut Run, wave_id: B32) -> B32 {
    object_id(&x.previous(1, &earlier::ranked_decision(wave_id), 0), 0, kind::DECISION)
}

fn publish(x: &mut Run, decision_id: B32) {
    let open = Op::DecisionOpen(wo::DecisionOpen { decision_id, expected_config_version: 1, ..Default::default() });
    x.previous(1, &open, 0);
}

/// A new decision, open for entries, with no former designation.
pub(super) fn open_ranked(x: &mut Run) -> B32 {
    let wave = x.new_wave();
    let id = draft(x, wave);
    publish(x, id);
    assert!(!decisions::main_stage::marked(&x.s, &id).unwrap());
    id
}

fn candidate(decision_id: B32, version: u32, act: B32) -> Value {
    let mut fields = wo::SubmissionCreate {
        decision_id,
        expected_config_version: version,
        manifest_hash: [2; 32],
        content_cid: cid(2),
    }
    .to_fields();
    fields.push(Value::Bytes(act.to_vec()));
    S(fields)
}

fn entry(x: &Run, id: B32) -> typed::Entry {
    typed::get(&x.s, &keys::entry(&id)).unwrap()
}

/// The signed entry, vote and count used by the decision authority scenarios.
pub(super) fn win(x: &mut Run, decision: B32, act: B32) -> (u64, B32) {
    let id = x.request(2, person(2), (ops::code::SUBMISSION_CREATE, 2), candidate(decision, 1, act), 0);
    let e = object_id(&id, 0, kind::ENTRY);
    let time = T + DAY;
    assert_eq!(entry(x, e).act_hash, Some(act));
    x.previous(3, &vote(decision, e, 333, 0), 0);
    assert!(!decisions::main_stage::result_yes(&x.s, &decision, time, &e, &act, 1, 333).unwrap());
    x.now = time;
    x.previous(
        4,
        &Op::SettlementRequest(wo::SettlementRequest { decision_id: decision, occurrence: 0, max_entries: 1 }),
        0,
    );
    assert_eq!(entry(x, e).status, entry::WINNER);
    assert_eq!(entry(x, e).act_hash, Some(act));
    assert_eq!(decisions::main_stage::result_yes(&x.s, &decision, time, &e, &act, 1, 333).unwrap(), act != ZERO32);
    (time, e)
}

fn cid(label: u8) -> Vec<u8> {
    [&[1u8, 0x55, 0x12, 0x20][..], &[label; 32]].concat()
}

#[test]
fn a_signed_act_survives_the_count_and_cannot_be_changed_after_settlement() {
    use chain_tx::schema;
    let mut x = Run::new();
    x.funded_day();
    let d = open_ranked(&mut x);
    let act = [0xca; 32];
    let op = (ops::code::SUBMISSION_CREATE, 2);
    let signed = x.signed_request(2, person(2), op, candidate(d, 1, act));
    let altered = x.signed_request(2, person(2), op, candidate(d, 1, [0xcb; 32]));
    assert_ne!(signed.tx_id().unwrap(), altered.tx_id().unwrap());
    let bytes = signed.encode().unwrap();
    let calendar = actions::calendar(&chain_tx::Rules::v1(actions::NET));
    let slot = calendar.entries().last().unwrap().activation_slot;
    assert!(SignedTx::decode_admitted(&bytes, calendar.rules_at(slot - 1).unwrap()).is_err());
    assert_eq!(SignedTx::decode_admitted(&bytes, &x.p.rules).unwrap(), signed);
    let reg = schema::extended_work_registry();
    let name = "SubmissionCreate2Body";
    let text = concat!(
        "SubmissionCreate2Body(bytes32 decisionId,uint32 expectedConfigVersion,",
        "bytes32 manifestHash,bytes contentCid,bytes32 actHash)"
    );
    assert_eq!(reg.encode_type(name), text);
    let hash = reg.type_hash(name);
    assert_eq!(hash, chain_tx::hash::keccak256(text.as_bytes()));
    assert_eq!(chain_tx::hash::hex(&hash), "0x7e33e0cfbfa6ee86ca3c3651af08d877b6ab11bdbd2b7557d9eff8dd21e00de1");
    assert_eq!(reg.type_hash("SubmissionCreateBody"), schema::registry().type_hash("SubmissionCreateBody"));
    println!("SIGNED_ACT|{}|{}", chain_tx::hash::hex(&hash), chain_tx::hash::hex(&signed.tx_id().unwrap()));

    x.uncharged(2, person(2), op, candidate(d, 0, act), Reject::field(codes::FIELD_BOUND, 2, 0));
    let stale = x.request(2, person(2), op, candidate(d, 2, act), STALE);
    assert!(!records::exists(&x.s, &keys::entry(&object_id(&stale, 0, kind::ENTRY))).unwrap());
    let (time, id) = win(&mut x, d, act);
    let wave_id = typed::get::<typed::Decision, _>(&x.s, &keys::decision(&d)).unwrap().wave_id;
    let moderate = Op::ModerationDecide(wo::ModerationDecide {
        wave_id,
        policy_version: 1,
        action: 1,
        subjects: vec![wo::SubjectRef { subject_id: id, version: entry(&x, id).version }],
        reason_hash: [55; 32],
        until: 0,
    });
    x.previous(1, &moderate, codes::ENTRY_NOT_ACTIVE);
    let answer = |act| decisions::main_stage::result_yes(&x.s, &d, time, &id, &act, 1, 333).unwrap();
    assert!(answer(act));
    assert!(!answer([0xcb; 32]));
    assert!(!decisions::main_stage::marked(&x.s, &d).unwrap());
}

#[test]
fn an_ordinary_winner_and_a_new_edit_have_no_power_to_issue() {
    let mut x = Run::new();
    x.funded_day();
    let first = open_ranked(&mut x);
    let second = open_ranked(&mut x);
    let act = [0xad; 32];
    let tx = x.request(2, person(2), (ops::code::SUBMISSION_CREATE, 2), candidate(first, 1, act), 0);
    let old = object_id(&tx, 0, kind::ENTRY);
    let edit = Op::SubmissionEdit(wo::SubmissionEdit {
        entry_id: old,
        expected_version: 1,
        manifest_hash: [7; 32],
        content_cid: cid(7),
    });
    let replacement = object_id(&x.previous(2, &edit, 0), 0, kind::ENTRY);
    assert_eq!((entry(&x, old).status, entry(&x, old).act_hash), (entry::EDITED, Some(act)));
    assert_eq!(entry(&x, replacement).act_hash, None);
    x.previous(3, &vote(first, replacement, 44, 0), 0);
    let (time, ordinary) = win(&mut x, second, ZERO32);
    x.previous(
        4,
        &Op::SettlementRequest(wo::SettlementRequest { decision_id: first, occurrence: 0, max_entries: 1 }),
        0,
    );
    assert_eq!(entry(&x, replacement).status, entry::WINNER);
    for (decision, id) in [(first, old), (first, replacement), (second, ordinary)] {
        assert!(!decisions::main_stage::result_yes(&x.s, &decision, time, &id, &act, 1, 1).unwrap());
    }
}

fn submit(x: &mut Run, who: u8, decision_id: B32) -> B32 {
    let op = Op::SubmissionCreate(wo::SubmissionCreate {
        decision_id,
        expected_config_version: 1,
        manifest_hash: [who; 32],
        content_cid: cid(who),
    });
    object_id(&x.previous(who, &op, 0), 0, kind::ENTRY)
}

fn vote(decision_id: B32, entry_id: B32, amount: i64, prior_vote_version: u64) -> Op {
    Op::VoteSet(wo::VoteSet {
        decision_id,
        expected_config_version: 1,
        entry_id,
        amount,
        prior_vote_version,
        budget_scope: decisions::SCOPE_DECISION,
    })
}

#[test]
fn a_curation_keeps_its_entries_and_public_posts_separate() {
    let mut x = Run::new();
    x.funded_day();
    let curators = readers(&mut x, 2);
    let missing = Op::WaveCreate(wo::WaveCreate {
        wave_type: wo::wave::CHAT,
        post_group: wo::GroupRef { version: 2, ..curators },
        ..Default::default()
    });
    let denied = object_id(&x.previous(1, &missing, codes::GROUP_NOT_FOUND), 0, kind::WAVE);
    assert!(!records::exists(&x.s, &keys::wave(&denied)).unwrap());
    let wave_id = x.new_wave();
    let d = draft(&mut x, wave_id);
    publish(&mut x, d);
    let item_id = submit(&mut x, 3, d);
    let create = Op::CurationCreate(cu::CurationCreate {
        wave_id,
        expected_version: 1,
        curators,
        metadata_cid: cid(6),
        order_key: [8; 16],
    });
    let denied = cu::curation_id(&x.previous(2, &create, WRONG_USER));
    assert!(!records::exists(&x.s, &keys::curation(&denied)).unwrap());
    let curation_id = cu::curation_id(&x.previous(1, &create, 0));
    let list = |x: &Run| typed::get::<typed::Curation, _>(&x.s, &keys::curation(&curation_id)).unwrap();
    assert_eq!((list(&x).status, list(&x).version, list(&x).entry_count), (cu::status::OPEN, 1, 0));
    let item = |version, key| {
        Op::CurationEntrySet(cu::CurationEntrySet {
            curation_id,
            expected_curation_version: 1,
            item_id,
            act: if key == 0 { cu::act::REMOVE } else { cu::act::SET },
            expected_version: version,
            order_key: [key; 16],
        })
    };
    let post = |version, key| {
        Op::CurationPostSet(cu::CurationPostSet {
            curation_id,
            expected_curation_version: 1,
            post_id: item_id,
            act: if key == 0 { cu::act::REMOVE } else { cu::act::SET },
            expected_version: version,
            order_key: [key; 16],
        })
    };
    let ek = keys::curation_entry(&curation_id, &item_id);
    let pk = keys::curation_post(&curation_id, &item_id);
    x.previous(1, &item(0, 7), WRONG_USER);
    x.previous(2, &item(0, 7), 0);
    x.previous(2, &item(0, 6), STALE);
    x.previous(2, &post(0, 5), 0);
    x.previous(2, &post(0, 9), STALE);
    x.previous(2, &item(1, 0), 0);
    assert_eq!(list(&x).entry_count, 0);
    assert!(!records::exists(&x.s, &ek).unwrap());
    assert_eq!(
        typed::get::<typed::CurationPost, _>(&x.s, &pk).unwrap(),
        typed::CurationPost { version: 1, order_key: [5; 16] }
    );
    x.previous(2, &post(1, 4), 0);
    x.previous(2, &item(0, 7), 0);
    x.previous(2, &item(1, 6), 0);
    assert_eq!(list(&x).entry_count, 1);
    let restrict = Op::WavePolicyReplace(Box::new(wo::WavePolicyReplace {
        wave_id,
        expected_version: 1,
        read_group: curators,
        ..Default::default()
    }));
    x.previous(1, &restrict, 0);
    x.previous(2, &post(2, 9), WRONG_USER);
    assert_eq!(
        typed::get::<typed::CurationPost, _>(&x.s, &pk).unwrap(),
        typed::CurationPost { version: 2, order_key: [4; 16] }
    );
    x.previous(2, &post(2, 0), 0);
    assert!(!records::exists(&x.s, &pk).unwrap());
    let retained = typed::CurationEntry { order_key: [6; 16], version: 2 };
    assert_eq!(typed::get::<typed::CurationEntry, _>(&x.s, &ek).unwrap(), retained);

    let replace = Op::CurationReplace(cu::CurationReplace {
        curation_id,
        expected_version: 1,
        curators,
        metadata_cid: cid(9),
        order_key: [3; 16],
    });
    x.previous(2, &replace, WRONG_USER);
    x.previous(1, &replace, 0);
    x.previous(1, &replace, STALE);
    assert_eq!((list(&x).version, list(&x).metadata_cid, list(&x).order_key), (2, cid(9), [3; 16]));
    x.previous(2, &item(2, 0), STALE);
    let close = Op::CurationClose(cu::CurationClose { curation_id, expected_version: 2 });
    x.previous(2, &close, WRONG_USER);
    x.previous(1, &close, 0);
    x.previous(1, &close, codes::CURATION_CLOSED);
    x.previous(2, &item(2, 0), codes::CURATION_CLOSED);
    assert_eq!((list(&x).status, list(&x).version, list(&x).entry_count), (cu::status::CLOSED, 3, 1));
    assert_eq!(typed::get::<typed::CurationEntry, _>(&x.s, &ek).unwrap(), retained);
    assert_eq!((x.principal_cash(1), x.principal_cash(2)), (BAL, BAL));
}

#[test]
fn mixed_votes_and_ratings_commit_together_or_pay_one_fee_for_a_refusal() {
    let mut x = Run::new();
    let snapshot_day = x.funded_day();
    let wave_id = x.new_wave();
    let d = draft(&mut x, wave_id);
    publish(&mut x, d);
    let id = submit(&mut x, 2, d);
    let create = Op::PollCreate(wo::PollCreate {
        wave_id,
        options_hash: [23; 32],
        option_count: 3,
        max_choices: 2,
        close_time: T + DAY,
        min_tdh: 1,
        only_posters: false,
        snapshot_day,
    });
    let poll_id = object_id(&x.previous(1, &create, 0), 0, kind::POLL);
    let voter = wallet(3).address();
    let ballot = |selection, prior_version| {
        Op::PollBallotSet(wo::PollBallotSet { poll_id, selection, prior_version, wallet: voter })
    };
    let poll = |x: &Run| typed::get::<typed::Poll, _>(&x.s, &keys::poll(&poll_id)).unwrap();
    x.previous(2, &ballot(1, 0), codes::NOT_IN_IDENTITY);
    x.previous(3, &ballot(7, 0), codes::POLL_CHOICES);
    x.previous(3, &ballot(5, 0), 0);
    x.previous(3, &ballot(2, 0), STALE);
    assert_eq!((poll(&x).ballots, poll(&x).tallies), (1, vec![1, 0, 1]));

    let rate = |value, prior_version| {
        Op::RatingSet(ops::RatingSet {
            matter: ops::MATTER_NIC,
            target_kind: ops::TARGET_PRINCIPAL,
            target: person(2),
            category: ZERO32,
            category_name: String::new(),
            value,
            prior_version,
        })
    };
    let batch =
        |prior| Op::MixedRequest(MixedRequest { entries: vec![rate(4, 0), vote(d, id, 11, 0), ballot(2, prior)] });
    let rk = keys::rating(&person(3), ops::MATTER_NIC, ops::TARGET_PRINCIPAL, &person(2), &ZERO32);
    let total = keys::rating_total(ops::TARGET_PRINCIPAL, &person(2), ops::MATTER_NIC, &ZERO32);
    let rater = keys::rater_budget(&person(3), ops::MATTER_NIC);
    let budget = keys::voter_budget(&person(3), &d);
    let vk = keys::vote(&person(3), &d, &id);
    let bk = keys::poll_ballot(&poll_id, &chain_exec::tdh::lone_cid(&voter));
    let poll_before = poll(&x);
    let fees_before = x.person_paid[3];
    x.previous(3, &batch(0), STALE);
    assert!(x.person_paid[3] > fees_before);
    assert_eq!(x.principal_cash(3), BAL);
    assert_eq!(poll(&x), poll_before);
    for key in [&rk, &total, &rater, &vk, &budget] {
        assert!(!records::exists(&x.s, key).unwrap());
    }
    assert_eq!(typed::get::<typed::PollBallot, _>(&x.s, &bk).unwrap(), typed::PollBallot { selection: 5, version: 1 });
    assert_eq!(typed::get::<typed::Entry, _>(&x.s, &keys::entry(&id)).unwrap().total, 0);
    let at = x.height;
    x.previous(3, &batch(1), 0);
    let rating: typed::Rating = typed::get(&x.s, &rk).unwrap();
    let voted: typed::Vote = typed::get(&x.s, &vk).unwrap();
    assert_eq!((rating.value, rating.updated_height), (4, at));
    assert_eq!((voted.value, voted.updated_height), (11, at));
    assert_eq!(typed::get::<typed::RatingTotal, _>(&x.s, &total).unwrap(), typed::RatingTotal { sum: 4, raters: 1 });
    assert_eq!(typed::get::<typed::VoterBudget, _>(&x.s, &budget).unwrap().spent, 11);
    assert_eq!(typed::get::<typed::Entry, _>(&x.s, &keys::entry(&id)).unwrap().total, 11);
    assert_eq!(typed::get::<typed::PollBallot, _>(&x.s, &bk).unwrap(), typed::PollBallot { selection: 2, version: 2 });
    assert_eq!((poll(&x).ballots, poll(&x).tallies), (1, vec![0, 1, 0]));

    x.previous(3, &rate(-7, 0), STALE);
    x.previous(3, &vote(d, id, 5, 0), STALE);
    assert_eq!(typed::get::<typed::Rating, _>(&x.s, &rk).unwrap(), rating);
    assert_eq!(typed::get::<typed::Vote, _>(&x.s, &vk).unwrap(), voted);
    x.previous(3, &rate(-7, at), 0);
    x.previous(3, &vote(d, id, 5, at), 0);
    let spent: typed::RaterBudget = typed::get(&x.s, &rater).unwrap();
    assert_eq!((spent.spent, spent.count), (7, 1));
    assert_eq!(typed::get::<typed::RatingTotal, _>(&x.s, &total).unwrap(), typed::RatingTotal { sum: -7, raters: 1 });
    assert_eq!(typed::get::<typed::VoterBudget, _>(&x.s, &budget).unwrap().spent, 5);
    assert_eq!(typed::get::<typed::Rating, _>(&x.s, &rk).unwrap().value, -7);
    assert_eq!(typed::get::<typed::Entry, _>(&x.s, &keys::entry(&id)).unwrap().total, 5);
    assert_eq!(x.principal_cash(3), BAL);

    x.now = T + DAY;
    x.previous(3, &ballot(4, 2), codes::POLL_CLOSED);
    // Voting stops at the deadline even when the queue runs later.
    let result_key = keys::result(&poll_id, x.now);
    let end = (x.now / DAY + 1) * DAY;
    assert!(x.queue(end - 1).ran.is_empty());
    assert!(!records::exists(&x.s, &result_key).unwrap());
    let open_polls = |x: &Run| typed::get::<typed::PollCount, _>(&x.s, &keys::poll_count(&wave_id)).unwrap().open;
    assert_eq!(open_polls(&x), 1);
    let at = x.height;
    let close = x.queue(end);
    assert_eq!((close.ran.len(), close.work), (1, 14_800));
    assert!(x.queue(end).ran.is_empty());
    assert_eq!((poll(&x).status, open_polls(&x)), (polls::poll_status::CLOSED, 0));
    let result: typed::ResultRecord = typed::get(&x.s, &result_key).unwrap();
    assert_eq!(result.outcome_hash, polls::outcome_hash(&poll_id, &[23; 32], 1, &[0, 1, 0]).unwrap());
    assert_eq!((result.stage, result.settled_height), (decisions::STAGE_FINAL, at));
}

#[test]
fn settlement_scores_the_edit_and_keeps_the_export_chosen_at_opening() {
    let mut x = Run::new();
    x.funded_day();
    let wave_id = x.new_wave();
    let d = draft(&mut x, wave_id);
    let route = |expected_export_version, export_line| {
        Op::DecisionExportSet(wo::DecisionExportSet {
            wave_id,
            decision_id: d,
            expected_export_version,
            export_line,
            export_notice_sec: 86_400,
            export_window_sec: 604_800,
        })
    };
    let first = wallet(8).address();
    let second = wallet(9).address();
    x.previous(2, &route(0, first), WRONG_USER);
    x.previous(1, &route(0, first), 0);
    publish(&mut x, d);
    x.previous(1, &route(0, second), STALE);
    x.previous(1, &route(1, first), codes::NO_CHANGE);
    x.previous(1, &route(1, second), 0);
    assert_eq!(export::head(&x.s, &d).unwrap(), 2);
    assert_eq!(export::settings_for(&x.s, &d, 1).unwrap().settings.unwrap().export_line, second);

    let old = submit(&mut x, 2, d);
    let other = submit(&mut x, 3, d);
    x.previous(4, &vote(d, old, 95, 0), 0);
    let edit = |entry_id| {
        Op::SubmissionEdit(wo::SubmissionEdit {
            entry_id,
            expected_version: 1,
            manifest_hash: [7; 32],
            content_cid: cid(7),
        })
    };
    x.now = T + EDIT_WINDOW_MS - 1;
    x.previous(3, &edit(old), WRONG_USER);
    let new = object_id(&x.previous(2, &edit(old), 0), 0, kind::ENTRY);
    assert_eq!((entry(&x, old).status, entry(&x, old).total), (entry::EDITED, 95));
    let link: typed::EntryEditedTo = typed::get(&x.s, &keys::entry_edited_to(&old)).unwrap();
    assert_eq!(link.next, new);
    let revised = entry(&x, new);
    assert_eq!((revised.created_ms, revised.total, revised.list_index), (T, 0, entry(&x, old).list_index));
    assert_eq!(revised.content_cid, cid(7));
    x.now += 1;
    x.previous(2, &edit(new), codes::EDIT_WINDOW_CLOSED);
    x.previous(5, &Op::VoteRelease(wo::VoteRelease { decision_id: d, voter: person(4) }), 0);
    assert!(!records::exists(&x.s, &keys::vote(&person(4), &d, &old)).unwrap());
    x.previous(4, &vote(d, new, 10, 0), 0);
    x.previous(4, &vote(d, other, 20, 0), 0);
    let progress = Op::SettlementRequest(wo::SettlementRequest { decision_id: d, occurrence: 0, max_entries: 1 });
    x.now = T + DAY - 1;
    x.previous(5, &progress, codes::RESULT_NOT_DUE);
    x.now += 1;
    assert!(!records::exists(&x.s, &keys::result(&d, x.now)).unwrap());
    x.previous(5, &progress, 0);
    let interim = export::settings_for_result(&x.s, &d, x.now).unwrap();
    assert!(interim.lookup.settings.is_none());
    let partial = interim.result.unwrap();
    assert_eq!((partial.stage, partial.next), (decisions::count::STAGE_SCORING, 1));
    assert_eq!((partial.winners[0].entry_id, partial.winners[0].score), (new, 10));
    x.previous(4, &vote(d, new, 40, 0), codes::RESULT_PENDING);
    let at = x.height;
    x.previous(6, &progress, 0);
    x.previous(5, &progress, codes::RESULT_NOT_DUE);
    let final_result = export::settings_for_result(&x.s, &d, x.now).unwrap();
    let result = final_result.result.unwrap();
    assert_eq!(
        (result.settled_height, result.status, result.stage),
        (at, decisions::RESULT_DECIDED, decisions::STAGE_FINAL)
    );
    assert_eq!(result.winners.len(), 1);
    let winner = &result.winners[0];
    assert_eq!((winner.entry_id, winner.score, winner.rank), (other, 20, 1));
    assert_eq!(entry(&x, other).status, entry::WINNER);
    assert_eq!(entry(&x, new).status, entry::ACTIVE);
    let settings = final_result.lookup.settings.unwrap();
    assert_eq!((settings.version, settings.from_occurrence, settings.export_line), (1, 0, first));
    let decision: typed::Decision = typed::get(&x.s, &keys::decision(&d)).unwrap();
    assert_eq!((decision.next_result_time, decision.next_occurrence, decision.active_entries), (T + 2 * DAY, 1, 1));
    assert_eq!((x.principal_cash(5), x.principal_cash(6)), (BAL, BAL));
}

// Epoch signatures use the group's current key. The epoch substitutes for
// a wallet nonce and a successful proposal advances only its index.
fn epoch_tx(x: &Run, g: B32, n: u32, key: &SessionKey, op: Op) -> SignedTx {
    let r = &x.p.rules;
    let header = TxHeader {
        rule_version: r.version,
        principal: g,
        key_type: pg::KEY_TYPE_EPOCH,
        key_id: pg::epoch_key_id(&key.public_key()),
        nonce: n.into(),
        not_before: x.now - 1000,
        expires_at: x.now + 60_000,
        fee_mode: 3,
        max_fee: 20_000_000_000_000_000_000,
        max_work: pg::max_work_range(op.code(), r).unwrap().0,
        ..Default::default()
    };
    let mut t = SignedTx {
        network_id: r.network_id,
        header,
        op_type: op.code(),
        op_version: op.version(),
        body: op.to_value(),
        signatures: vec![],
    };
    let mut sig = key.entry(&t.tx_id().unwrap());
    sig.key_type = pg::KEY_TYPE_EPOCH;
    t.signatures.push(sig);
    t
}

// The epoch envelope checks every condition before reserving any fees.
// Exercise the exact refusal on a full view and on the touched keys alone.
fn free_refusal(x: &Run, t: &SignedTx, expected: Reject) {
    let r = &x.p.rules;
    let bytes = t.encode().unwrap();
    let block = Block { height: x.height, time_ms: x.now };
    let pricing = x.pricing();
    let block_fees = BlockFees {
        fee_rules: &pricing,
        base_fees: fees::base_fees_of(&x.s, &pricing).unwrap(),
        ru_so_far: 0,
        proposer: (ZERO32, ZERO32),
    };
    let check = |v: &dyn StateView| {
        let env = Env { params: &x.p, block, tdh: &x.lists, entry_ordinal: &EntryOrdinal::new() };
        let (a, s) = tx::admit_signed_at(v, &bytes, r, &block, &Native).unwrap();
        let step = FeeStep::new(&block_fees, s.fee_allowance, r)
            .at_slot(pg::RefSlots::uniform(block.height, u64::from(r.slot_ms)));
        assert_eq!(tx::execute_charged(v, &env, &a, &s.cosigners, &step).unwrap(), TxOutcome::Inadmissible(expected));
    };
    let rec = Recorder::new(&x.s);
    check(&rec);
    let (app, reg) = x.s.roots();
    let witness = State::decode_witness(&x.s.witness(&rec.keys()).encode_witness(), &app, &reg).unwrap();
    check(&witness);
    println!("FREE|{:04X}|{:04X}|{}|{}", t.op_type, expected.code, chain_tx::hash::hex(&t.tx_id().unwrap()), x.height);
}

#[test]
fn a_reader_joins_then_the_group_pays_for_proposals_until_restart() {
    let mut x = Run::new();
    let wave = Op::WaveCreate(wo::WaveCreate {
        wave_type: wo::wave::CHAT,
        read_group: readers(&mut x, 2),
        ..Default::default()
    });
    let wave_id = object_id(&x.previous(1, &wave, 0), 0, kind::WAVE);
    let first = SessionKey::from_seed(b"test wave creation key");
    let key = SessionKey::from_seed(b"test wave proposal key");
    let next = SessionKey::from_seed(b"test wave next key");
    let start = Op::PrivateGroupCreate(pg::PrivateGroupCreate {
        wave_id,
        class: pg::RULE,
        disclosure: pg::PUBLIC,
        commit_key: first.public_key(),
        inbox_key: [2; 32],
        relay: [3; 32],
        day_cap: 1,
        pay_until_ms: T + DAY,
    });
    x.previous(2, &start, WRONG_USER);
    let g = object_id(&x.previous(1, &start, 0), 0, kind::PRIVATE_GROUP);
    x.previous(1, &start, codes::WAVE_HAS_GROUP);
    let group = |x: &Run, id| typed::get::<typed::PrivateGroup, _>(&x.s, &keys::private_group(&id)).unwrap();
    let current = |x: &Run| typed::get::<typed::WaveGroup, _>(&x.s, &keys::wave_group(&wave_id)).unwrap().g;
    let epoch = |x: &Run, n| typed::get::<typed::KeyEpoch, _>(&x.s, &keys::key_epoch(&g, n)).unwrap();
    assert_eq!(current(&x), g);
    assert_eq!((group(&x, g).payer, group(&x, g).payer_wallet), (person(1), wallet(1).address()));
    assert_eq!((group(&x, g).epoch, group(&x, g).commit_key), (0, first.public_key()));

    // A reader pays its own join fee even with a group cap of one.
    let commit = |n, ref_slot, next_key| {
        Op::KeyEpochCommit(Box::new(pg::KeyEpochCommit {
            g,
            n,
            ref_slot,
            entry_hash: [2; 32],
            epoch_commitment: [3; 32],
            next_key,
            next_inbox: [4; 32],
            next_relay: [5; 32],
        }))
    };
    x.now += 1;
    x.previous(3, &commit(0, x.height - 1, key.public_key()), codes::JOINER_NOT_READER);
    let reader_paid = x.person_paid[2];
    x.previous(2, &commit(0, x.height - 1, key.public_key()), 0);
    assert!(x.person_paid[2] > reader_paid);
    x.previous(2, &commit(0, x.height - 1, key.public_key()), codes::EPOCH_MISMATCH);
    let joined = group(&x, g);
    assert_eq!((joined.epoch, joined.top_epoch, joined.commit_key, joined.day_spent), (1, 1, key.public_key(), 0));
    assert_eq!((epoch(&x, 1).status, epoch(&x, 1).proposals, epoch(&x, 1).entry_hash), (pg::PENDING, 0, [2; 32]));

    let proposal = |n, index| Op::KeyEpochProposal(pg::KeyEpochProposal { g, n, index, entry_hash: [7; 32] });
    let t = epoch_tx(&x, g, 1, &key, proposal(1, 0));
    let pk = keys::proposal_entry(&g, 1, 0);
    free_refusal(&x, &t, Reject::new(codes::GROUP_DAY_CAP));
    assert!(!records::exists(&x.s, &pk).unwrap());
    assert_eq!(group(&x, g), joined);
    let payer =
        Op::PrivateGroupPayerSet(pg::PrivateGroupPayerSet { g, day_cap: 10u128.pow(18), pay_until_ms: T + DAY });
    x.previous(2, &payer, WRONG_USER);
    x.previous(1, &payer, 0);
    assert_eq!(group(&x, g).day_cap, 10u128.pow(18));

    let before = x.person_paid[1];
    let bad_index = Reject::field(codes::PROPOSAL_INDEX, 3, 0);
    x.submit_signed(1, t, Some(0), None, bad_index);
    let charge = x.person_paid[1] - before;
    assert!(charge > 0);
    assert_eq!(group(&x, g).day_spent, charge);
    assert_eq!(epoch(&x, 1).proposals, 1);
    assert_eq!(
        typed::get::<typed::ProposalEntry, _>(&x.s, &pk).unwrap(),
        typed::ProposalEntry { entry_hash: [7; 32], included_ms: x.now }
    );
    free_refusal(&x, &epoch_tx(&x, g, 1, &key, proposal(1, 2)), bad_index);
    assert_eq!((x.principal_cash(1), x.cash(1)), (BAL, BAL));
    let rotate = epoch_tx(&x, g, 1, &key, commit(1, x.height - 1, next.public_key()));
    x.submit_signed(1, rotate, Some(0), None, Reject::header(codes::KEY_REVOKED, 4));
    let rotated = group(&x, g);
    assert_eq!((rotated.epoch, rotated.commit_key), (2, next.public_key()));
    assert!(rotated.day_spent > charge);
    assert_eq!(rotated.day_spent, x.person_paid[1] - before);
    assert!(records::exists(&x.s, &pk).unwrap());

    let fresh = SessionKey::from_seed(b"test wave restart key");
    let restart = Op::PrivateGroupRestart(pg::PrivateGroupRestart {
        g,
        expected_epoch: 2,
        expected_policy_version: 1,
        class: pg::RULE,
        disclosure: pg::PUBLIC,
        commit_key: fresh.public_key(),
        inbox_key: [8; 32],
        relay: [9; 32],
        day_cap: 10u128.pow(18),
        pay_until_ms: T + DAY,
    });
    x.now = T + pg::T_EXCL - 1;
    x.previous(1, &restart, codes::GROUP_RATE);
    x.now += 1;
    x.previous(2, &restart, WRONG_USER);
    assert_eq!((current(&x), group(&x, g)), (g, rotated));
    let successor = object_id(&x.previous(1, &restart, 0), 0, kind::PRIVATE_GROUP);
    x.previous(1, &restart, codes::PRIVATE_GROUP_RESTARTED);
    assert_eq!(current(&x), successor);
    assert_eq!((group(&x, g).status, group(&x, g).successor), (pg::RESTARTED, successor));
    let active = group(&x, successor);
    assert_eq!(
        (active.status, active.epoch, active.day_spent, active.commit_key),
        (pg::ACTIVE, 0, 0, fresh.public_key())
    );
    for n in 0..=2 {
        assert!(!records::exists(&x.s, &keys::key_epoch(&g, n)).unwrap());
    }
    assert!(!records::exists(&x.s, &pk).unwrap());
    free_refusal(&x, &epoch_tx(&x, g, 2, &next, proposal(2, 0)), Reject::header(codes::PRIVATE_GROUP_RESTARTED, 2));
    assert_eq!((x.principal_cash(1), x.cash(1), x.principal_cash(2)), (BAL, BAL, BAL));
}
