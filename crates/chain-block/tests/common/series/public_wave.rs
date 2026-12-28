//! The daily list gives one holder TDH. A group created under the prior
//! rules determines who can curate the wave.
use super::*;
use chain_exec::{decisions::pauses::covers, handlers::lifecycle::pause_status};
use chain_state::records;
use chain_tx::{
    codes::{self, NOT_AUTHORIZED_FOR_OBJECT as WRONG_USER, STALE_VERSION as STALE},
    curation as cu,
    ids::kind,
    wave_ops::{self as wo, group},
};
#[path = "public_wave/ratings.rs"]
mod ratings;

pub(crate) const CASE: Case = Case {
    name: "PUBLIC_WAVE",
    calendar,
    anchor: accounts,
    votes: Some(delivery::voter_lists),
    volatile: &[0, 7, 15, 24, 37, 47, 59],
    durable: &[1, 10, 16, 26, 42, 55, 62],
    blocks: 482,
    requests: run,
};

fn request(life: &mut Story<'_>, who: u8, op: &Op, expected: u16) -> B32 {
    let signer = person(who);
    let order = transaction(&life.chain, life.next(), who, signer, (op.code(), op.version()), op.to_value(), expected);
    life.submit_signed(order, signer, (0, 0))
}

fn run(life: &mut Story<'_>, cut: u64) {
    life.voting_prefix(cut);
    let group = Op::GroupCreate(wo::GroupCreate {
        visibility: group::PUBLIC,
        predicate_mode: group::LIST_ONLY,
        includes: vec![wo::Member { kind: group::PRINCIPAL, value: person(2) }],
        ..Default::default()
    });
    let group_id = object_id(&request(life, 1, &group, 0), 0, kind::GROUP);
    assert_eq!(life.next(), cut);
    let group_key = keys::group_def(&group_id, 1);
    let membership: typed::GroupDef = typed::get(&life.chain.state, &group_key).unwrap();
    assert_eq!(membership.activation_height, life.chain.height);
    assert_eq!(membership.includes, vec![wo::Member { kind: group::PRINCIPAL, value: person(2) }]);
    let missing = Op::WaveCreate(wo::WaveCreate {
        wave_type: wo::wave::CHAT,
        post_group: wo::GroupRef { group_id, version: 2 },
        ..Default::default()
    });
    let denied = object_id(&request(life, 1, &missing, codes::GROUP_NOT_FOUND), 0, kind::WAVE);
    assert!(!records::exists(&life.chain.state, &keys::wave(&denied)).unwrap());
    let make = Op::WaveCreate(wo::WaveCreate { wave_type: wo::wave::CHAT, ..Default::default() });
    let wave = object_id(&request(life, 1, &make, 0), 0, kind::WAVE);
    let record: typed::Wave = typed::get(&life.chain.state, &keys::wave(&wave)).unwrap();
    assert_eq!((record.controller, record.status, record.version), (person(1), wo::wave::OPEN, 1));
    let decision = publish(life, wave);
    pauses(life, decision);
    let entry = submit(life, decision);
    assert_eq!(life.next(), cut + 15);
    ratings::mixed(life, decision, entry);
    ratings::delegated(life);
    assert_eq!(life.next(), cut + 30);
    let curators = wo::GroupRef { group_id, version: 1 };
    let curation = curate(life, wave, curators, entry);
    moderate(life, wave, entry);
    restrict(life, wave, curators, curation, entry);
    close(life, wave, decision);
    assert_eq!(typed::get::<typed::GroupDef, _>(&life.chain.state, &group_key).unwrap(), membership);
    for code in (0x0501..=0x0509).chain([0x0601, 0x0602, 0x0701, 0x0702]).chain(0x0801..=0x0804) {
        assert!(life.ok.contains(&code) && life.refused.contains(&code), "missing pair {code:04X}");
    }
}

fn cid(value: u8) -> Vec<u8> {
    [&[1u8, 0x55, 0x12, 0x20][..], &[value; 32]].concat()
}

fn publish(life: &mut Story<'_>, wave_id: B32) -> B32 {
    let config = wo::DecisionConfig {
        kind: wo::decision::RANK,
        credit_source: chain_exec::decisions::CREDIT_TDH,
        credit_scope: chain_exec::decisions::SCOPE_DECISION,
        credit_mode: 1,
        min_vote: -1000,
        max_vote: 1000,
        first_result: life.time() + DAY,
        gaps: vec![DAY],
        rolling: true,
        time_lock: 3_600_000,
        winners_per_result: 1,
        max_entries_per_author: 3,
        outcome_template_hash: [81; 32],
        ballots: 1,
        ..Default::default()
    };
    let create = Op::DecisionCreate(Box::new(wo::DecisionCreate {
        wave_id,
        expected_version: 1,
        decision: Box::new(config),
        ..Default::default()
    }));
    let decision_id = object_id(&request(life, 1, &create, 0), 0, kind::DECISION);
    let open = Op::DecisionOpen(wo::DecisionOpen { decision_id, expected_config_version: 1, ..Default::default() });
    request(life, 1, &open, 0);
    let record: typed::Decision = typed::get(&life.chain.state, &keys::decision(&decision_id)).unwrap();
    assert_eq!((record.wave_id, record.status), (wave_id, wo::decision::PUBLISHED));
    decision_id
}

fn pauses(life: &mut Story<'_>, decision_id: B32) {
    let future = life.time() + 600_000;
    let set = |pause_id, expected_pause_version, start, end| {
        Op::WavePauseSet(wo::WavePauseSet {
            decision_id,
            expected_config_version: 1,
            pause_id,
            expected_pause_version,
            start,
            end,
            reason: 1,
        })
    };
    let cancel = |pause_id, expected_pause_version| {
        Op::WavePauseRemove(wo::WavePauseRemove { decision_id, pause_id, expected_pause_version })
    };
    let pause =
        |life: &Story<'_>, n| typed::get::<typed::Pause, _>(&life.chain.state, &keys::pause(&decision_id, n)).unwrap();
    let at = keys::pause_at(&decision_id, 0);
    let first = set(0, 0, future, future + 1_800_000);
    request(life, 2, &first, WRONG_USER);
    assert!(!records::exists(&life.chain.state, &at).unwrap());
    request(life, 1, &first, 0);
    let original = pause(life, 1);
    assert_eq!((original.start, original.end, original.version), (future, future + 1_800_000, 1));
    request(life, 1, &set(1, 1, future + 30_000, future + 900_000), codes::PAUSE_START_IMMUTABLE);
    assert_eq!(pause(life, 1), original);
    request(life, 1, &set(1, 1, future, future + 900_000), 0);
    let edited = typed::get::<typed::PauseAt, _>(&life.chain.state, &at).unwrap();
    assert_eq!((edited.pause_id, edited.start, edited.end), (1, future, future + 900_000));
    request(life, 1, &cancel(1, 1), STALE);
    request(life, 2, &cancel(1, 2), WRONG_USER);
    request(life, 1, &cancel(1, 2), 0);
    let cancelled = pause(life, 1);
    assert_eq!((cancelled.status, cancelled.version), (pause_status::REMOVED, 3));
    assert!(!records::exists(&life.chain.state, &at).unwrap());

    // A running pause still covers the instant at which the controller cancels it.
    let start = life.time();
    request(life, 1, &set(0, 0, start, 0), 0);
    let end = life.time();
    request(life, 1, &cancel(2, 1), 0);
    let live = pause(life, 2);
    assert_eq!((live.status, live.version, live.end), (pause_status::ACTIVE, 2, end));
    let indexed = typed::get::<typed::PauseAt, _>(&life.chain.state, &at).unwrap();
    assert_eq!((indexed.pause_id, indexed.start, indexed.end), (2, start, end));
    assert!(covers(&indexed, start) && covers(&indexed, end));
    assert!(!covers(&indexed, start - 1) && !covers(&indexed, end + 1));
    request(life, 1, &cancel(2, 2), codes::PAUSE_ENDED);
    assert_eq!(pause(life, 2), live);
}

fn submit(life: &mut Story<'_>, decision_id: B32) -> B32 {
    let op = Op::SubmissionCreate(wo::SubmissionCreate {
        decision_id,
        expected_config_version: 1,
        manifest_hash: [70; 32],
        content_cid: cid(70),
    });
    object_id(&request(life, 3, &op, 0), 0, kind::ENTRY)
}

fn list(life: &Story<'_>, id: B32) -> typed::Curation {
    typed::get(&life.chain.state, &keys::curation(&id)).unwrap()
}

fn act(key: u8) -> u8 {
    if key == 0 {
        cu::act::REMOVE
    } else {
        cu::act::SET
    }
}

fn item(curation_id: B32, item_id: B32, expected_version: u32, key: u8) -> Op {
    Op::CurationEntrySet(cu::CurationEntrySet {
        curation_id,
        expected_curation_version: 1,
        item_id,
        act: act(key),
        expected_version,
        order_key: [key; 16],
    })
}

fn post(curation_id: B32, post_id: B32, expected_curation_version: u32, expected_version: u32, key: u8) -> Op {
    Op::CurationPostSet(cu::CurationPostSet {
        curation_id,
        expected_curation_version,
        post_id,
        act: act(key),
        expected_version,
        order_key: [key; 16],
    })
}

fn curate(life: &mut Story<'_>, wave_id: B32, curators: wo::GroupRef, entry: B32) -> B32 {
    let create = Op::CurationCreate(cu::CurationCreate {
        wave_id,
        expected_version: 1,
        curators,
        metadata_cid: cid(6),
        order_key: [8; 16],
    });
    let denied = cu::curation_id(&request(life, 2, &create, WRONG_USER));
    assert!(!records::exists(&life.chain.state, &keys::curation(&denied)).unwrap());
    let id = cu::curation_id(&request(life, 1, &create, 0));
    let original = list(life, id);
    assert_eq!((original.status, original.version, original.entry_count), (cu::status::OPEN, 1, 0));

    // A post and a decision entry can share the same ID without sharing order or version.
    let ek = keys::curation_entry(&id, &entry);
    let pk = keys::curation_post(&id, &entry);
    request(life, 1, &item(id, entry, 0, 7), WRONG_USER);
    request(life, 2, &item(id, entry, 0, 7), 0);
    request(life, 2, &item(id, entry, 0, 6), STALE);
    assert_eq!(
        typed::get::<typed::CurationEntry, _>(&life.chain.state, &ek).unwrap(),
        typed::CurationEntry { version: 1, order_key: [7; 16] }
    );
    request(life, 2, &post(id, entry, 1, 0, 5), 0);
    request(life, 2, &post(id, entry, 1, 0, 9), STALE);
    request(life, 2, &item(id, entry, 1, 0), 0);
    assert_eq!(list(life, id).entry_count, 0);
    assert!(!records::exists(&life.chain.state, &ek).unwrap());
    assert_eq!(
        typed::get::<typed::CurationPost, _>(&life.chain.state, &pk).unwrap(),
        typed::CurationPost { version: 1, order_key: [5; 16] }
    );
    request(life, 2, &post(id, entry, 1, 1, 4), 0);
    request(life, 2, &item(id, entry, 0, 7), 0);
    request(life, 2, &item(id, entry, 1, 6), 0);
    assert_eq!(list(life, id).entry_count, 1);

    let replace = Op::CurationReplace(cu::CurationReplace {
        curation_id: id,
        expected_version: 1,
        curators,
        metadata_cid: cid(9),
        order_key: [3; 16],
    });
    request(life, 2, &replace, WRONG_USER);
    request(life, 1, &replace, 0);
    request(life, 1, &replace, STALE);
    let changed = list(life, id);
    assert_eq!((changed.version, changed.metadata_cid, changed.order_key), (2, cid(9), [3; 16]));
    request(life, 2, &item(id, entry, 2, 0), STALE);
    id
}

fn moderate(life: &mut Story<'_>, wave_id: B32, subject_id: B32) {
    let moderate = |version| {
        Op::ModerationDecide(wo::ModerationDecide {
            wave_id,
            policy_version: 1,
            action: wo::wave::DISQUALIFY,
            subjects: vec![wo::SubjectRef { subject_id, version }],
            reason_hash: [55; 32],
            until: 0,
        })
    };
    let mk = keys::moderation(&wave_id, &subject_id);
    let read = |x: &Story<'_>| typed::get::<typed::Entry, _>(&x.chain.state, &keys::entry(&subject_id)).unwrap();
    let entry = read(life);
    request(life, 2, &moderate(1), WRONG_USER);
    request(life, 1, &moderate(2), STALE);
    assert!(!records::exists(&life.chain.state, &mk).unwrap());
    assert_eq!(read(life), entry);
    request(life, 1, &moderate(1), 0);
    let changed = read(life);
    assert_eq!((changed.status, changed.version), (wo::entry::DISQUALIFIED, 2));
    request(life, 1, &moderate(2), codes::ENTRY_NOT_ACTIVE);
    assert_eq!(read(life), changed);
    let decision: typed::Moderation = typed::get(&life.chain.state, &mk).unwrap();
    assert_eq!((decision.decided_by, decision.reason_hash, decision.version), (person(1), [55; 32], 1));
}

fn wave(life: &Story<'_>, id: B32) -> typed::Wave {
    typed::get(&life.chain.state, &keys::wave(&id)).unwrap()
}

fn restrict(life: &mut Story<'_>, wave_id: B32, read_group: wo::GroupRef, curation_id: B32, entry: B32) {
    let original = wave(life, wave_id);
    let old_key = keys::wave_policy(&wave_id, 1);
    let old: typed::WavePolicy = typed::get(&life.chain.state, &old_key).unwrap();
    let policy = Op::WavePolicyReplace(Box::new(wo::WavePolicyReplace {
        wave_id,
        expected_version: 1,
        read_group,
        ..Default::default()
    }));
    request(life, 2, &policy, WRONG_USER);
    assert_eq!(wave(life, wave_id), original);
    request(life, 1, &policy, 0);
    let at = life.chain.height;
    request(life, 1, &policy, STALE);
    let changed = wave(life, wave_id);
    assert_eq!((changed.version, changed.policy_version, changed.read_group), (2, 2, read_group));
    assert_ne!(changed.policy_hash, original.policy_hash);
    assert_eq!(typed::get::<typed::WavePolicy, _>(&life.chain.state, &old_key).unwrap(), old);
    let latest: typed::WavePolicy = typed::get(&life.chain.state, &keys::wave_policy(&wave_id, 2)).unwrap();
    assert_eq!((latest.read_group, latest.activation_height), (read_group, at));

    // Restricting readership prevents reordering public posts but still permits removal.
    let pk = keys::curation_post(&curation_id, &entry);
    request(life, 2, &post(curation_id, entry, 2, 2, 9), WRONG_USER);
    assert_eq!(
        typed::get::<typed::CurationPost, _>(&life.chain.state, &pk).unwrap(),
        typed::CurationPost { version: 2, order_key: [4; 16] }
    );
    request(life, 2, &post(curation_id, entry, 2, 2, 0), 0);
    assert!(!records::exists(&life.chain.state, &pk).unwrap());
    let close = Op::CurationClose(cu::CurationClose { curation_id, expected_version: 2 });
    request(life, 2, &close, WRONG_USER);
    request(life, 1, &close, 0);
    request(life, 1, &close, codes::CURATION_CLOSED);
    request(life, 2, &item(curation_id, entry, 2, 0), codes::CURATION_CLOSED);
    let final_list = list(life, curation_id);
    assert_eq!((final_list.status, final_list.version, final_list.entry_count), (cu::status::CLOSED, 3, 1));
    let ek = keys::curation_entry(&curation_id, &entry);
    assert_eq!(
        typed::get::<typed::CurationEntry, _>(&life.chain.state, &ek).unwrap(),
        typed::CurationEntry { version: 2, order_key: [6; 16] }
    );
}

fn close(life: &mut Story<'_>, wave_id: B32, decision_id: B32) {
    let close = Op::WaveClose(wo::WaveClose { wave_id, expected_version: 2, disposition: wo::wave::ARCHIVE });
    request(life, 2, &close, WRONG_USER);
    request(life, 1, &close, codes::DECISIONS_LIVE);
    let open_wave = wave(life, wave_id);
    assert_eq!((open_wave.status, open_wave.decisions), (wo::wave::OPEN, 1));
    let archive = Op::DecisionArchive(wo::DecisionArchive { decision_id, expected_config_version: 1, disposition: 1 });
    request(life, 1, &archive, 0);
    assert_eq!(wave(life, wave_id).decisions, 0);
    request(life, 1, &close, 0);
    request(life, 1, &close, codes::WAVE_CLOSED);
    let closed = wave(life, wave_id);
    assert_eq!((closed.status, closed.version), (wo::wave::CLOSED, 3));
}
