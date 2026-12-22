//! Wave examples in `vectors/spec/vectors-waves.json`. Rule 7's
//! entry and its [7] key rules (`rv7Entry`), and one fault per step-6 rule
//! of 1.15's operations (`step6`), each body rebuilt from the generator's
//! cases. chain-exec replays `wavesGate`, `levelClause` and the stateful
//! vectors (`membership`, `membershipWorst`, `operations`, `waveRep`,
//! `ratingScanWaves`).

use chain_tx::codes::Reject;
use chain_tx::hash::{hex, keccak256, B32, ZERO32};
use chain_tx::header::TxHeader;
use chain_tx::ops::{Op, RatingSet};
use chain_tx::rules::Rules;
use chain_tx::wave_ops as wo;
use serde_json::Value as Json;

fn file() -> Json {
    let path = format!("{}/vectors/spec/vectors-waves.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn s(v: &Json) -> &str {
    v.as_str().unwrap_or_else(|| panic!("not a string: {v}"))
}

fn result(v: &Json) -> Result<(), Reject> {
    let r = v.as_array().unwrap();
    let (code, detail) = (r[0].as_u64().unwrap() as u16, r[1].as_u64().unwrap() as u32);
    if code == 0 {
        Ok(())
    } else {
        Err(Reject { code, detail })
    }
}

#[test]
fn the_entry_and_its_key_rules() {
    let v = &file()["rv7Entry"];
    let p = chain_tx::waves::entry_params(keccak256(b"waves file"));
    let want: Vec<(u64, &str)> =
        v["params"].as_array().unwrap().iter().map(|x| (x["key"].as_u64().unwrap(), s(&x["value"]))).collect();
    assert_eq!(p.len(), want.len());
    for ((k, val), (wk, wv)) in p.iter().zip(&want) {
        assert_eq!((u64::from(*k), hex(val)), (*wk, wv.to_string()), "0x{k:04X}");
    }
    assert_eq!(hex(&chain_tx::params::encode_params(&p)), s(&v["paramsBytes"]));
    assert_eq!(hex(&chain_tx::params::params_hash(&p)), s(&v["paramsHash"]));
    // 3.2's [7] rules on a rule set's values, by the reference's names. The
    // wavesImportFileHash rule relates two entries (`Schedule::check`, the
    // import lane's) and is not this test's.
    let name_of = |msg: &str| -> Option<&'static str> {
        [
            ("maxDecisionsPerWave", "maxDecisionsPerWave"),
            ("maxEntriesPerAuthor", "maxEntriesPerAuthor"),
            ("minGapMs", "gaps"),
            ("maxTimeLockMs", "maxTimeLockMs"),
            ("maxLivePauses", "maxLivePauses"),
            ("maxActiveEntries", "maxActiveEntries"),
            ("maxVotesPerVoter", "maxVotesPerVoter"),
            ("importRecordsPerBlock", "importRecordsPerBlock"),
            ("maxTxWork at least 5,870,000", "maxTxWork"),
            ("maxVoteAbs below 2^54", "spent"),
            ("wavesImportFileHash non-zero only beside", "wavesImportFileHash"),
        ]
        .into_iter()
        .find(|(prefix, _)| msg.starts_with(prefix))
        .map(|(_, n)| n)
    };
    let mut seen = 0;
    for case in v["keyRules"].as_array().unwrap() {
        let name = s(&case["name"]);
        let want: Vec<&str> = case["faults"].as_array().unwrap().iter().map(s).collect();
        if !case["previousHash"].is_null() {
            continue;
        }
        let x = &case["values"];
        let n = |k: &str| x[k].as_u64().unwrap();
        let mut r = Rules::row7_preview([1; 32]);
        r.slot_ms = case["slotMs"].as_u64().unwrap() as u32;
        r.import_records_per_block = n("importRecordsPerBlock") as u32;
        r.max_decisions_per_wave = n("maxDecisionsPerWave") as u16;
        r.max_entries_per_author = n("maxEntriesPerAuthor") as u8;
        r.min_gap_ms = n("minGapMs");
        r.max_gap_ms = n("maxGapMs");
        r.max_time_lock_ms = n("maxTimeLockMs");
        r.max_live_pauses = n("maxLivePauses") as u16;
        r.max_active_entries = n("maxActiveEntries") as u16;
        r.max_votes_per_voter = n("maxVotesPerVoter") as u16;
        // maxTxWork and maxVoteAbs are not [7] keys; a case that names one
        // sets it.
        if x.get("maxTxWork").is_some() {
            r.max_tx_work = n("maxTxWork");
        }
        if x.get("maxVoteAbs").is_some() {
            r.max_vote_abs = n("maxVoteAbs");
        }
        // The values the commit rule and the maxTxWork floor read, where a
        // case gives them.
        if x.get("systemWorkBps").is_some() {
            r.system_work_bps = n("systemWorkBps") as u16;
        }
        if x.get("stateRuPerByte").is_some() {
            r.state_ru_per_byte = n("stateRuPerByte") as u32;
        }
        // The entry's waves file hash, beside importFileHash: the case's, or
        // a non-zero one where it names none (the reference's default).
        let hash = |k: &str| x.get(k).map(|h| chain_tx::hash::unhex32(s(h)).unwrap());
        r.waves_import_file_hash = hash("wavesImportFileHash").unwrap();
        r.import_file_hash = hash("importFileHash").unwrap_or([1; 32]);
        // Another clock's own rules (a 15-second slot) are not [7]'s.
        let mut got: Vec<&str> = r.faults_test_only().iter().filter_map(|m| name_of(m)).collect();
        // 3.2's commit rule, which `faults_test_only` leaves to the rule
        // set's own clock, at the values rows 2 to 6 leave (rule version
        // 3's vestRule 2 and offRosterWorkBps 2,000, which the preview
        // keeps at launch): the reference names it after
        // importRecordsPerBlock, before maxTxWork.
        let at_row7 = Rules { vest_rule: 2, off_roster_work_bps: 2_000, ..r.clone() };
        if !at_row7.commit_rule_holds() {
            let at = got.iter().position(|n| matches!(*n, "maxTxWork" | "spent" | "wavesImportFileHash"));
            got.insert(at.unwrap_or(got.len()), "commitRule");
        }
        assert_eq!(got, want, "{name}");
        seen += 1;
    }
    assert_eq!(seen, 25, "every case but the three that relate two entries");
}

/// 3.2's commit rule at row 7's values, part by part
/// (`commitPartsAtRow7`, `commitRecordsAtRow7`), and the largest
/// importRecordsPerBlock it holds at: with the vote scan, without it, and
/// with the vote scan at systemWorkBps 2,000 (`importRecordsPerBlockMost`,
/// draft A). Row 7's rule set as a chain reaches it: rule version 3's
/// vestRule 2 and offRosterWorkBps 2,000 over the preview.
#[test]
fn the_commit_rule_by_part_and_the_most_import_records() {
    use chain_tx::rules::{COMMIT_NS_MAX, COMMIT_SHARE_BPS};
    let v = &file()["rv7Entry"];
    let at_row7 = Rules { vest_rule: 2, off_roster_work_bps: 2_000, ..Rules::row7_preview([1; 32]) };
    let (n, p) = at_row7.system_commit_records();
    let want = &v["commitPartsAtRow7"];
    let got = [
        ("chunked", p.chunked),
        ("raise", p.raise),
        ("scan", p.scan),
        ("sweep", p.sweep),
        ("offRoster", p.off_roster),
        ("renewalMarks", p.renewal_marks),
        ("shared", p.shared),
        ("ratingScan", p.rating_scan),
        ("queue", p.queue),
        ("membershipDay", p.membership_day),
        ("import", p.import),
        ("attestCleanUp", p.attest_clean_up),
        ("voteScan", p.vote_scan),
    ];
    assert_eq!(want.as_object().unwrap().len(), got.len());
    for (k, x) in got {
        assert_eq!(Some(x), want[k].as_u64(), "{k}");
    }
    assert_eq!((p.ptdh, Some(n)), (0, v["commitRecordsAtRow7"].as_u64()));
    // The reference's most_import_records: a binary search below 2^20,
    // the vote scan's part left out where the rule set had no 0x0660.
    let most = |r: &Rules, waves: bool| -> u64 {
        let holds = |x: u32| {
            let r = Rules { import_records_per_block: x, ..r.clone() };
            let (n, p) = r.system_commit_records();
            let n = if waves { n } else { n - p.vote_scan };
            let ok = u128::from(n) * u128::from(COMMIT_NS_MAX) * 10_000
                <= u128::from(r.vote_deadline_ms) * 1_000_000 * u128::from(COMMIT_SHARE_BPS);
            if waves {
                assert_eq!(ok, r.commit_rule_holds(), "importRecordsPerBlock {x}");
            }
            ok
        };
        let (mut lo, mut hi) = (0u32, 1 << 20);
        while hi - lo > 1 {
            let mid = (lo + hi) / 2;
            (lo, hi) = if holds(mid) { (mid, hi) } else { (lo, mid) };
        }
        u64::from(lo)
    };
    let m = &v["importRecordsPerBlockMost"];
    let doubled = Rules { system_work_bps: 2_000, ..at_row7.clone() };
    assert_eq!(
        (most(&at_row7, true), most(&at_row7, false), most(&doubled, true)),
        (n_of(&m["withWaves"]), n_of(&m["withoutWaves"]), n_of(&m["withWavesAtSystemWorkBps2000"]))
    );
    assert_eq!(m.as_object().unwrap().len(), 3);
}

fn n_of(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a number: {v}"))
}

/// The generator's bodies (`vectors_waves.step6_vectors`).
fn clause() -> wo::Clause {
    wo::Clause { metric: 1, category: ZERO32, rater: ZERO32, min: 0, max: 10 }
}

fn group_create() -> wo::GroupCreate {
    wo::GroupCreate { visibility: 1, predicate_mode: 2, clauses: vec![clause()], ..Default::default() }
}

const P0: B32 = [0x30; 32];
const P1: B32 = [0x31; 32];

/// A stand-in for a present zero in an optional bytes32: the body is
/// encoded with it, then its 32 bytes are zeroed, which CE's decoder
/// refuses (0x0101) before step 6 can see it.
const PRESENT_ZERO: B32 = [0xab; 32];

/// The reference's `decision_config()`: a RANK decision's 25 fields.
fn decision_config() -> wo::DecisionConfig {
    let most = (1i64 << 53) - 1;
    wo::DecisionConfig {
        kind: 1,
        credit_source: 1,
        credit_scope: 1,
        credit_mode: 1,
        min_vote: -most,
        max_vote: most,
        first_result: 1_764_115_200_000 + 86_400_000,
        gaps: vec![86_400_000],
        rolling: true,
        time_lock: 3_600_000,
        winners_per_result: 1,
        max_entries_per_author: 3,
        outcome_template_hash: keccak256(b"template"),
        ballots: 1,
        ..Default::default()
    }
}

/// The body's struct name and CE fields, for the decode-refusal cases.
fn body_of(op: &Op) -> (&'static str, Vec<chain_tx::schema::Value>) {
    match op {
        Op::GroupCreate(b) => ("GroupCreateBody", b.to_fields()),
        Op::GroupReplace(b) => ("GroupReplaceBody", b.to_fields()),
        Op::WaveCreate(b) => ("WaveCreateBody", b.to_fields()),
        Op::WavePolicyReplace(b) => ("WavePolicyReplaceBody", b.to_fields()),
        other => panic!("no decode-refusal case for {other:?}"),
    }
}

fn step6_body(op: &str, name: &str) -> Option<Op> {
    let mem = wo::Member { kind: 1, value: P1 };
    let gc = group_create();
    let wc = wo::WaveCreate { wave_type: 1, ..Default::default() };
    let md = wo::ModerationDecide {
        wave_id: [9; 32],
        policy_version: 1,
        action: 1,
        subjects: vec![wo::SubjectRef { subject_id: [0x0a; 32], version: 1 }],
        reason_hash: [0x0b; 32],
        until: 0,
    };
    let rs = RatingSet {
        matter: 1,
        target_kind: 2,
        target: [0x0c; 32],
        category: ZERO32,
        category_name: String::new(),
        value: 1,
        prior_version: 0,
    };
    let gr = wo::GroupReplace {
        group_id: [0x0d; 32],
        expected_version: 1,
        predicate_mode: 2,
        clauses: vec![clause()],
        ..Default::default()
    };
    let rg = wo::RoleGrant {
        scope_id: [0x0e; 32],
        role: wo::role::MODERATOR,
        member: P1,
        expires_at: 0,
        expected_version: 0,
    };
    let rr = wo::RoleRevoke { scope_id: [0x0e; 32], role: wo::role::MODERATOR, member: P1, expected_version: 1 };
    let gref = wo::GroupRef { group_id: [0x21; 32], version: 0 };
    let wp = wo::WavePolicyReplace { wave_id: [0x0f; 32], expected_version: 1, ..Default::default() };
    let dec = wo::WavePolicyReplace { decision_id: [0x10; 32], expected_config_version: 1, ..wp.clone() };
    let wpr = |b: wo::WavePolicyReplace| Op::WavePolicyReplace(Box::new(b));
    let cl = wo::WaveClose { wave_id: [0x11; 32], expected_version: 1, disposition: 1 };
    Some(match (op, name) {
        // A present zero optional is no CE: the case's field carries
        // PRESENT_ZERO, which the test zeroes in the bytes it decodes.
        ("groupCreate", "zeroController") => Op::GroupCreate(wo::GroupCreate { controller: PRESENT_ZERO, ..gc }),
        ("groupCreate", "zeroDefHash") => Op::GroupCreate(wo::GroupCreate { def_hash: PRESENT_ZERO, ..gc }),
        ("groupReplace", "zeroGroupId") => Op::GroupReplace(wo::GroupReplace { group_id: ZERO32, ..gr }),
        ("groupReplace", "expectedVersionZero") => Op::GroupReplace(wo::GroupReplace { expected_version: 0, ..gr }),
        ("groupReplace", "zeroNewController") => {
            Op::GroupReplace(wo::GroupReplace { new_controller: PRESENT_ZERO, ..gr })
        }
        ("groupReplace", "zeroDefHash") => Op::GroupReplace(wo::GroupReplace { def_hash: PRESENT_ZERO, ..gr }),
        ("groupReplace", "mode") => Op::GroupReplace(wo::GroupReplace { predicate_mode: 3, ..gr }),
        ("groupReplace", "minAboveMax") => {
            Op::GroupReplace(wo::GroupReplace { clauses: vec![wo::Clause { min: 11, ..clause() }], ..gr })
        }
        ("groupReplace", "listOnlyNoInclude") => {
            Op::GroupReplace(wo::GroupReplace { predicate_mode: 1, clauses: vec![], ..gr })
        }
        ("groupReplace", "inBothLists") => {
            Op::GroupReplace(wo::GroupReplace { includes: vec![mem], excludes: vec![mem], ..gr })
        }
        ("groupReplace", "valid") => Op::GroupReplace(gr),
        ("waveCreate", "zeroController") => Op::WaveCreate(wo::WaveCreate { controller: PRESENT_ZERO, ..wc }),
        ("roleGrant", "zeroScope") => Op::RoleGrant(wo::RoleGrant { scope_id: ZERO32, ..rg }),
        ("roleGrant", "role") => Op::RoleGrant(wo::RoleGrant { role: 4, ..rg }),
        ("roleGrant", "zeroMember") => Op::RoleGrant(wo::RoleGrant { member: ZERO32, ..rg }),
        ("roleGrant", "valid") => Op::RoleGrant(rg),
        ("roleRevoke", "zeroScope") => Op::RoleRevoke(wo::RoleRevoke { scope_id: ZERO32, ..rr }),
        ("roleRevoke", "role") => Op::RoleRevoke(wo::RoleRevoke { role: 0, ..rr }),
        ("roleRevoke", "zeroMember") => Op::RoleRevoke(wo::RoleRevoke { member: ZERO32, ..rr }),
        ("roleRevoke", "expectedVersionZero") => Op::RoleRevoke(wo::RoleRevoke { expected_version: 0, ..rr }),
        ("roleRevoke", "valid") => Op::RoleRevoke(rr),
        ("wavePolicyReplace", "zeroWave") => wpr(wo::WavePolicyReplace { wave_id: ZERO32, ..wp }),
        ("wavePolicyReplace", "expectedVersionZero") => wpr(wo::WavePolicyReplace { expected_version: 0, ..wp }),
        ("wavePolicyReplace", "zeroDecisionId") => {
            wpr(wo::WavePolicyReplace { decision_id: PRESENT_ZERO, expected_config_version: 1, ..wp })
        }
        ("wavePolicyReplace", "configVersionAtHub") => wpr(wo::WavePolicyReplace { expected_config_version: 1, ..wp }),
        ("wavePolicyReplace", "configVersionZeroAtDecision") => {
            wpr(wo::WavePolicyReplace { expected_config_version: 0, ..dec })
        }
        ("wavePolicyReplace", "zeroNewController") => wpr(wo::WavePolicyReplace { new_controller: PRESENT_ZERO, ..wp }),
        ("wavePolicyReplace", "newControllerAtDecision") => wpr(wo::WavePolicyReplace { new_controller: P0, ..dec }),
        ("wavePolicyReplace", "hubGroupAtDecision") => wpr(wo::WavePolicyReplace { read_group: gref, ..dec }),
        ("wavePolicyReplace", "zeroGroupWithVersion") => {
            wpr(wo::WavePolicyReplace { post_group: wo::GroupRef { group_id: ZERO32, version: 3 }, ..wp })
        }
        ("wavePolicyReplace", "decisionGroupAtHub") => wpr(wo::WavePolicyReplace { submit_group: gref, ..wp }),
        ("wavePolicyReplace", "badCid") => wpr(wo::WavePolicyReplace { metadata_cid: vec![1, 2], ..wp }),
        ("wavePolicyReplace", "decisionAtHub") => {
            wpr(wo::WavePolicyReplace { decision: Some(Box::new(decision_config())), ..wp })
        }
        ("wavePolicyReplace", "noDecisionAtDecision") => wpr(dec),
        ("wavePolicyReplace", "validHub") => wpr(wo::WavePolicyReplace { post_group: gref, ..wp }),
        ("waveClose", "zeroWave") => Op::WaveClose(wo::WaveClose { wave_id: ZERO32, ..cl }),
        ("waveClose", "expectedVersionZero") => Op::WaveClose(wo::WaveClose { expected_version: 0, ..cl }),
        ("waveClose", "disposition") => Op::WaveClose(wo::WaveClose { disposition: 2, ..cl }),
        ("waveClose", "valid") => Op::WaveClose(cl),
        ("groupCreate", "committedVisibility") => Op::GroupCreate(wo::GroupCreate { visibility: 2, ..gc }),
        ("groupCreate", "mode") => Op::GroupCreate(wo::GroupCreate { predicate_mode: 3, ..gc }),
        ("groupCreate", "xtdhMetric") => {
            Op::GroupCreate(wo::GroupCreate { clauses: vec![wo::Clause { metric: 5, ..clause() }], ..gc })
        }
        ("groupCreate", "tdhWithRater") => {
            Op::GroupCreate(wo::GroupCreate { clauses: vec![wo::Clause { rater: P0, ..clause() }], ..gc })
        }
        ("groupCreate", "boundAndOrder") => {
            Op::GroupCreate(wo::GroupCreate { clauses: vec![wo::Clause { min: 1 << 53, max: 0, ..clause() }], ..gc })
        }
        ("groupCreate", "minAboveMax") => {
            Op::GroupCreate(wo::GroupCreate { clauses: vec![wo::Clause { min: 11, ..clause() }], ..gc })
        }
        ("groupCreate", "listOnlyClause") => {
            Op::GroupCreate(wo::GroupCreate { predicate_mode: 1, includes: vec![mem], ..gc })
        }
        ("groupCreate", "listOnlyNoInclude") => {
            Op::GroupCreate(wo::GroupCreate { predicate_mode: 1, clauses: vec![], ..gc })
        }
        ("groupCreate", "addressNotWord") => {
            Op::GroupCreate(wo::GroupCreate { includes: vec![wo::Member { kind: 2, value: [1; 32] }], ..gc })
        }
        ("groupCreate", "inBothLists") => {
            Op::GroupCreate(wo::GroupCreate { includes: vec![mem], excludes: vec![mem], ..gc })
        }
        ("waveCreate", "waveType") => Op::WaveCreate(wo::WaveCreate { wave_type: 2, ..wc }),
        ("waveCreate", "zeroGroupWithVersion") => {
            Op::WaveCreate(wo::WaveCreate { post_group: wo::GroupRef { group_id: ZERO32, version: 3 }, ..wc })
        }
        ("waveCreate", "badCid") => Op::WaveCreate(wo::WaveCreate { metadata_cid: vec![1, 2], ..wc }),
        ("moderationDecide", "reservedAction") => Op::ModerationDecide(wo::ModerationDecide { action: 2, ..md }),
        ("moderationDecide", "noSubject") => Op::ModerationDecide(wo::ModerationDecide { subjects: vec![], ..md }),
        ("moderationDecide", "zeroReason") => Op::ModerationDecide(wo::ModerationDecide { reason_hash: ZERO32, ..md }),
        ("moderationDecide", "until") => Op::ModerationDecide(wo::ModerationDecide { until: 5, ..md }),
        ("ratingSet", "waveTargetWithoutWaves" | "waveZeroCategory") => Op::RatingSet(rs),
        ("ratingSet", "nicOfWave") => Op::RatingSet(RatingSet { matter: 2, ..rs }),
        ("ratingSet", "waveCategoryAll") => Op::RatingSet(RatingSet { category: [0xff; 32], ..rs }),
        ("ratingSet", "waveNameForNoCategory") => Op::RatingSet(RatingSet { category_name: "Art".into(), ..rs }),
        _ => panic!("a step-6 case this test does not know: {op} {name}"),
    })
}

#[test]
fn every_step_6_case() {
    let v = file();
    let h = TxHeader { principal: P0, ..TxHeader::default() };
    let (waves, without) = (Rules::row7_preview([1; 32]), Rules::row6_preview([1; 32]));
    let (mut run, mut decoded) = (0, 0);
    for case in v["step6"].as_array().unwrap() {
        let (op, name) = (s(&case["op"]), s(&case["name"]));
        let body = step6_body(op, name).unwrap();
        if case["decodeRefusesFirst"].as_bool() == Some(true) {
            // A present zero: the reference's step 6 refuses the field
            // (its result); CE's decoder refuses the same field first,
            // 0x0101.
            let (struct_name, fields) = body_of(&body);
            let reg = chain_tx::schema::registry();
            let mut raw = reg
                .encode_vec(&chain_tx::schema::Ty::Struct(struct_name), &chain_tx::schema::Value::Struct(fields))
                .unwrap();
            let at = raw.windows(32).position(|w| w == PRESENT_ZERO).expect("the stand-in in the bytes");
            raw[at..at + 32].fill(0);
            let field = result(&case["result"]).unwrap_err().detail >> 16;
            let got = reg.decode_body(struct_name, &mut chain_tx::schema::Reader::new(&raw));
            assert_eq!(got.map(|_| ()), Err(Reject::field(chain_tx::codes::MALFORMED, field, 0)), "{op} {name}");
            decoded += 1;
            continue;
        }
        let rules = if case["waves"].as_bool() == Some(false) { &without } else { &waves };
        assert_eq!(body.check(&h, rules), result(&case["result"]), "{op} {name}");
        run += 1;
    }
    assert_eq!((run, decoded), (54, 7), "all 61 cases");
}
