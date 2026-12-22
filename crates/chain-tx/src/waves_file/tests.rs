use super::*;

fn uuid(n: u8) -> Uuid {
    let mut u = [0u8; 16];
    u[0] = 0x50;
    u[15] = n;
    u
}

fn cid(n: u8) -> Vec<u8> {
    let mut c = vec![0x01, 0x55, 0x12, 0x20];
    c.extend_from_slice(&[n; 32]);
    c
}

/// A file with a row in every list (made-up values), not held to the rules.
fn every_list() -> WavesFile {
    let cfg = DecisionConfig {
        kind: RANK,
        credit_source: CREDIT_REP,
        creditor: [7; 32],
        credit_scope: SCOPE_DECISION,
        credit_mode: 1,
        min_vote: -5,
        max_vote: 9,
        first_result: 1_000,
        gaps: vec![3_600_000, 7_200_000],
        rolling: true,
        time_lock: 60_000,
        winners_per_result: 1,
        max_entries_per_author: 3,
        outcome_template_hash: [9; 32],
        ballots: 1,
        threshold: -1,
        hold_ms: 2,
        max_winners: 3,
        ..DecisionConfig::default()
    };
    WavesFile {
        header: Header {
            freeze_ms: 77,
            exporter_revision: [3; 20],
            identities_file_hash: [4; 32],
            docs_root: [5; 32],
            drop_archive_root: [6; 32],
            main_stage: MAIN_LIVE,
            main_stage_decision: uuid(9),
            ..Header::default()
        },
        groups: vec![GroupRow {
            legacy_id: uuid(1),
            controller: uuid(2),
            def_hash: [8; 32],
            predicate_mode: ALL_CLAUSES,
            clauses: vec![RowClause { metric: METRIC_REP, category: [1; 32], rater: uuid(3), min: -4, max: 4 }],
            includes: vec![RowMember::profile(&uuid(2))],
            excludes: vec![RowMember::address(&[0xAA; 20])],
            stored_includes: 0,
            stored_excludes: 17,
            created_ms: 12,
        }],
        members: vec![MemberRow { group: uuid(1), list: LIST_EXCLUDE, member: RowMember::address(&[0xBB; 20]) }],
        waves: vec![WaveRow {
            legacy_id: uuid(4),
            controller: uuid(2),
            read_group: uuid(1),
            post_group: ZERO16,
            admin_group: uuid(1),
            metadata_cid: cid(1),
            status: WAVE_OPEN,
            created_ms: 13,
        }],
        decisions: vec![DecisionRow {
            legacy_id: uuid(9),
            wave: uuid(4),
            submit_group: uuid(1),
            vote_group: ZERO16,
            metadata_cid: vec![],
            config: cfg,
            credit_category: "Art".into(),
            creditor: uuid(2),
            status: PUBLISHED,
            phase: PHASE_OPEN,
            config_version: 2,
            next_occurrence: 4,
            next_result_time: 99,
            pause_seq: 1,
            created_ms: 14,
        }],
        pauses: vec![PauseRow {
            decision: uuid(9),
            pause_id: 1,
            start: 5,
            end: 0,
            reason: 2,
            version: 1,
            status: PAUSE_ACTIVE,
        }],
        entries: vec![EntryRow {
            legacy_id: uuid(10),
            decision: uuid(9),
            author: uuid(2),
            manifest_hash: [11; 32],
            content_cid: vec![],
            status: ENTRY_ACTIVE,
            created_ms: 15,
            last_increase_ms: 16,
            result_time: 0,
            rank: 0,
            history: vec![HistoryRow { t: 16, total_after: -(1i128 << 100) }],
        }],
        votes: vec![VoteRow { decision: uuid(9), voter: uuid(3), entry: uuid(10), value: i64::MIN }],
        results: vec![ResultRow {
            decision: uuid(9),
            d: 50,
            occurrence: 0,
            status: RESULT_DECIDED,
            pause_id: 0,
            winners: vec![WinnerRow { entry: uuid(10), rank: 1, score: i128::MAX }],
        }],
        polls: vec![PollRow {
            legacy_id: uuid(12),
            wave: uuid(4),
            options_hash: [12; 32],
            option_count: 2,
            max_choices: 1,
            close_time: 60,
            min_tdh: 1,
            only_posters: true,
            ballots: 3,
            tallies: vec![2, 1],
        }],
        wave_rep: vec![WaveRepRow { rater: uuid(3), wave: uuid(4), category: "Art".into(), value: -7 }],
    }
    .with_counts()
}

#[test]
fn every_list_round_trips() {
    let f = every_list();
    let raw = f.encode();
    assert_eq!(&raw[..4], &[0x41, 0x1D, 0x00, 0x01]);
    assert_eq!(WavesFile::decode(&raw).unwrap(), f);
    // The creditor is CE's optional: absent is one zero byte.
    let mut g = f.clone();
    g.decisions[0].config.creditor = ZERO32;
    assert_eq!(g.encode().len() + 32, raw.len());
    assert_eq!(WavesFile::decode(&g.encode()).unwrap(), g);
}

#[test]
fn rule_one_refusals() {
    let f = every_list();
    let raw = f.encode();
    let decode = |b: &[u8]| WavesFile::decode(b).unwrap_err();
    // A trailing byte.
    let mut b = raw.clone();
    b.push(0);
    assert!(matches!(decode(&b), FileError::Decode { code: codes::TRAILING_BYTES, .. }));
    // Another schema or version.
    let mut b = raw.clone();
    b[3] = 2;
    assert_eq!(decode(&b), FileError::Schema { id: WAVES_SCHEMA, version: 2 });
    // A header count other than its list.
    let mut g = f.clone();
    g.header.vote_count = 2;
    assert!(matches!(decode(&g.encode()), FileError::Count { list: "votes", header: 2, actual: 1 }));
    // A present optional holding zero, and an optional's tag of 2.
    let mut b = raw.clone();
    let creditor_tag = find(&raw, &[1, 7, 7, 7]).unwrap();
    b[creditor_tag + 1..creditor_tag + 33].copy_from_slice(&[0; 32]);
    assert!(matches!(decode(&b), FileError::Decode { code: codes::MALFORMED, .. }));
    let mut b = raw.clone();
    let tag = find(&b, &[1, 7, 7, 7]).unwrap();
    b[tag] = 2;
    assert!(matches!(decode(&b), FileError::Decode { code: codes::MALFORMED, .. }));
    // An inline list of 17: past CE's bound.
    let mut g = f.clone();
    g.groups[0].includes = (0..17u8).map(|i| RowMember::address(&[i + 1; 20])).collect();
    assert!(matches!(decode(&g.encode()), FileError::Decode { code: codes::FIELD_BOUND, .. }));
    for e in [decode(&b), decode(&g.encode())] {
        assert_eq!(e.rule(), 1);
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// 1.16's `series`, enumerated: every (index, time) up to `until`.
fn series(c: &DecisionConfig, until: u64) -> Vec<(u64, u64)> {
    let m = c.gaps.len() as u64;
    let (mut out, mut j, mut t) = (Vec::new(), 0u64, c.first_result);
    while t <= until {
        if c.schedule_end != 0 && t > c.schedule_end {
            break;
        }
        out.push((j, t));
        if m == 0 || (!c.rolling && j >= m) {
            break;
        }
        t += c.gaps[(j % m) as usize];
        j += 1;
    }
    out
}

#[test]
fn series_index_is_the_series() {
    let h = 3_600_000u64;
    let configs = [
        (vec![], false, 0),
        (vec![2 * h], true, 0),
        (vec![2 * h, 2 * h, 3 * h], true, 0),
        (vec![h, 5 * h], false, 0),
        (vec![h, 2 * h, 4 * h], true, 1_000 + 20 * h),
        (vec![3 * h], false, 1_000 + 2 * h),
    ];
    for (gaps, rolling, schedule_end) in configs {
        let c = DecisionConfig {
            kind: RANK,
            first_result: 1_000,
            gaps: gaps.clone(),
            rolling,
            schedule_end,
            ..DecisionConfig::default()
        };
        let until = 1_000 + 60 * h;
        let all = series(&c, until);
        for t in (0..=until).step_by((h / 4) as usize).chain(all.iter().map(|x| x.1)) {
            let want = all.iter().find(|x| x.1 == t).map(|x| x.0);
            assert_eq!(series_index(&c, t), want, "{gaps:?} rolling {rolling} end {schedule_end} at {t}");
        }
    }
    // A far time of a rolling series: no walk.
    let c =
        DecisionConfig { kind: RANK, first_result: 1_000, gaps: vec![h, 2 * h], rolling: true, ..Default::default() };
    let k = 1_000_000_000u64;
    assert_eq!(series_index(&c, 1_000 + k * 3 * h), Some(2 * k));
    assert_eq!(series_index(&c, 1_000 + k * 3 * h + h), Some(2 * k + 1));
    assert_eq!(series_index(&c, 1_000 + k * 3 * h + 1), None);
}

#[test]
fn config_rules_items() {
    let ok = DecisionConfig {
        kind: RANK,
        credit_source: CREDIT_TDH,
        credit_scope: SCOPE_DECISION,
        credit_mode: 1,
        min_vote: -10,
        max_vote: 10,
        first_result: 5,
        gaps: vec![3_600_000],
        rolling: true,
        winners_per_result: 1,
        max_entries_per_author: 3,
        ballots: 1,
        ..DecisionConfig::default()
    };
    let k = Limits::ROW7;
    assert_eq!(config_rules(&ok, &k), Ok(()));
    let item = |f: &dyn Fn(&mut DecisionConfig)| {
        let mut c = ok.clone();
        f(&mut c);
        config_rules(&c, &k).unwrap_err()
    };
    assert_eq!(item(&|c| c.kind = 3), (0x010A, 1));
    assert_eq!(item(&|c| c.credit_source = 5), (0x010A, 2));
    assert_eq!(item(&|c| c.credit_source = CREDIT_TDH_XTDH), (0x010A, 2), "reserved in rule version 7");
    assert_eq!(item(&|c| c.credit_source = CREDIT_XTDH), (0x010A, 2), "reserved in rule version 7");
    assert_eq!(item(&|c| c.creditor = [1; 32]), (0x010D, 4));
    assert_eq!(item(&|c| c.min_vote = 1), (codes::FIELD_BOUND, 7));
    assert_eq!(item(&|c| c.max_vote = 0), (codes::FIELD_BOUND, 8));
    assert_eq!(item(&|c| c.gaps = vec![1]), (codes::FIELD_BOUND, 15));
    assert_eq!(item(&|c| c.max_entries_per_author = 0), (codes::FIELD_BOUND, 20));
    // Row 7's entry allows 255 entries an author (P61 draft A); a narrower
    // key refuses above it.
    let mut c = ok.clone();
    c.max_entries_per_author = 255;
    assert_eq!(config_rules(&c, &k), Ok(()));
    c.max_entries_per_author = 65;
    assert_eq!(config_rules(&c, &Limits { max_entries_per_author: 64, ..k }), Err((codes::FIELD_BOUND, 20)));
    // Gaps up to 200 years.
    c.gaps = vec![6_307_200_000_000];
    assert_eq!(config_rules(&c, &k), Ok(()));
    c.gaps = vec![6_307_200_000_001];
    assert_eq!(config_rules(&c, &k), Err((codes::FIELD_BOUND, 15)));
    assert_eq!(item(&|c| c.ballots = 2), (0x010A, 22));
    assert_eq!(item(&|c| c.hold_ms = 1), (0x010D, 24));
    assert_eq!(item(&|c| c.kind = APPROVE), (0x010D, 23));
    let approve = |c: &mut DecisionConfig| {
        c.kind = APPROVE;
        c.threshold = 1;
    };
    assert_eq!(
        item(&|c| {
            approve(c);
        }),
        (0x010D, 14)
    );
    let mut a = ok.clone();
    approve(&mut a);
    (a.first_result, a.gaps, a.rolling) = (0, vec![], false);
    assert_eq!(config_rules(&a, &k), Ok(()));
}

/// The import's credit categories: a DRAFT or PUBLISHED decision's with
/// REP credit, in file order; an ENDED or ARCHIVED one's, and an empty
/// name, none (P61 draft A, 1.15's order 4).
#[test]
fn credit_categories_of_running_rep_decisions() {
    let f = every_list();
    let d = f.decisions[0].clone();
    let row = |status: u8, credit_source: u8, name: &str| DecisionRow {
        status,
        credit_category: name.into(),
        config: DecisionConfig { credit_source, ..d.config.clone() },
        ..d.clone()
    };
    let g = WavesFile {
        decisions: vec![
            row(PUBLISHED, CREDIT_REP, "Art"),
            row(ENDED, CREDIT_REP, "Old"),
            row(DRAFT, CREDIT_REP, "Music"),
            row(ARCHIVED, CREDIT_REP, "Gone"),
            row(PUBLISHED, CREDIT_TDH, "Not REP"),
            row(DRAFT, CREDIT_REP, ""),
        ],
        ..f
    };
    assert_eq!(g.credit_category_names().collect::<Vec<_>>(), vec!["Art", "Music"]);
}

#[test]
fn ids_and_member_order() {
    // An imported object's id: the UUID in the high 16 bytes of the parent.
    let u = uuid(7);
    let mut parent = ZERO32;
    parent[..16].copy_from_slice(&u);
    assert_eq!(legacy_object_id(&u, 0x0501), crate::ids::derived_id(&parent, 0, 0x0501));
    assert_eq!(legacy_object_id(&u, 0x0101), crate::ids::holder_id(&u));
    // Members ascend by CE: kind, then value.
    let a = RowMember::address(&[0xFF; 20]);
    let p = RowMember::profile(&uuid(1));
    assert!(p.ce() < a.ce() && p < a);
    assert!(is_address_word(&a.value) && !is_address_word(&p.value) && !is_address_word(&ZERO32));
}

/// An integral's step at its edges: exact, so a product of exactly 2^127
/// (past int128 itself) whose sum is back in range counts, and the sum
/// alone decides; as the reference's integers do.
#[test]
fn integral_step_at_its_edges() {
    let two_63 = 1i128 << 63;
    let two_64 = 1i128 << 64;
    // total * dt = 2^127, one past i128::MAX: from -1 the sum is i128::MAX.
    assert_eq!(integral_step(-1, two_63, two_64), Some(i128::MAX));
    assert_eq!(integral_step(0, two_63, two_64), None);
    // The same product negative: i128::MIN from 0, past it from -1.
    assert_eq!(integral_step(0, -two_63, two_64), Some(i128::MIN));
    assert_eq!(integral_step(0, two_63, -two_64), Some(i128::MIN));
    assert_eq!(integral_step(-1, -two_63, two_64), None);
    // From i128::MIN a negative step leaves the range, a positive one not.
    assert_eq!(integral_step(i128::MIN, 1, -1), None);
    assert_eq!(integral_step(i128::MIN, -1, 1), None);
    assert_eq!(integral_step(i128::MIN, -1, -1), Some(i128::MIN + 1));
    // A total of i128::MIN: its size is 2^127.
    assert_eq!(integral_step(0, i128::MIN, 1), Some(i128::MIN));
    assert_eq!(integral_step(1, i128::MIN, 1), Some(i128::MIN + 1));
    assert_eq!(integral_step(0, i128::MIN, -1), None);
    // A product past 2^128 never comes back; a zero total or step adds 0.
    assert_eq!(integral_step(i128::MIN, 1 << 100, 1 << 30), None);
    assert_eq!(integral_step(i128::MAX, 0, two_64), Some(i128::MAX));
    assert_eq!(integral_step(i128::MIN, 1 << 100, 0), Some(i128::MIN));
    // An ordinary history: 40 for 4 hours.
    assert_eq!(integral_step(0, 40, 4 * 3_600_000), Some(576_000_000));
}

/// Judge 6's probe (the reference's `windowBeforeTimeZero`): a PUBLISHED
/// decision of a file frozen at 1,000 whose next result is at 1,000 and
/// whose time lock is 30 days. Rows rule 1 refuses it, nextResultTime at
/// least the time lock, so a count's score window never starts before time
/// 0; a time lock of 1,000 passes that test. The config is the
/// reference's `config()` with its overrides.
#[test]
fn a_score_window_before_time_zero() {
    let all: serde_json::Value = serde_json::from_str(include_str!("../../vectors/spec/waves-import.json")).unwrap();
    let v = &all["wavesImportDecisions"]["windowBeforeTimeZero"];
    let n = |k: &str| v[k].as_u64().unwrap();
    let (t_w, next, lock) = (n("freezeMs"), n("nextResultTime"), n("timeLock"));
    let most = Limits::ROW7.max_vote_abs as i64;
    let cfg = DecisionConfig {
        kind: RANK,
        credit_source: CREDIT_TDH,
        credit_scope: SCOPE_DECISION,
        credit_mode: 1,
        min_vote: -most,
        max_vote: most,
        first_result: 1_000,
        gaps: vec![3_600_000],
        rolling: true,
        time_lock: lock,
        winners_per_result: 1,
        max_entries_per_author: 3,
        outcome_template_hash: [9; 32],
        ballots: 1,
        ..DecisionConfig::default()
    };
    let wave = WaveRow { legacy_id: uuid(1), ..WaveRow::default() };
    let row = DecisionRow {
        legacy_id: uuid(2),
        wave: uuid(1),
        config: cfg,
        status: PUBLISHED,
        phase: PHASE_OPEN,
        config_version: 1,
        next_result_time: next,
        ..DecisionRow::default()
    };
    let waves: BTreeMap<Uuid, &WaveRow> = [(uuid(1), &wave)].into();
    let mut f = WavesFile {
        header: Header { freeze_ms: t_w, ..Header::default() },
        decisions: vec![row],
        ..WavesFile::default()
    };
    let e = f.check_rows(&waves, &BTreeMap::new(), &Limits::ROW7).unwrap_err();
    assert_eq!(u64::from(e.item()), n("item"), "{e}");
    let FileError::Rows { why, .. } = &e else { panic!("{e}") };
    let tail = v["why"].as_str().unwrap().strip_prefix("rule 7.1: ").unwrap();
    assert!(why.ends_with(&format!(": {tail}")), "{why}");
    f.decisions[0].config.time_lock = next;
    assert_eq!(f.check_rows(&waves, &BTreeMap::new(), &Limits::ROW7), Ok(()));
}

/// The import writes no EDITED entry (D248's status 5, rule version 17):
/// rule 7's entry rule takes a status from ACTIVE to DISQUALIFIED alone,
/// so a row with 5 is refused, "status", as WITHDRAWN's 3 is taken.
#[test]
fn an_imported_entry_is_never_edited() {
    let wave = WaveRow { legacy_id: uuid(1), ..WaveRow::default() };
    let cfg = DecisionConfig {
        kind: 1,
        credit_source: CREDIT_TDH,
        credit_scope: SCOPE_DECISION,
        credit_mode: 1,
        min_vote: -5,
        max_vote: 5,
        first_result: 2_000_000,
        gaps: vec![3_600_000],
        rolling: true,
        time_lock: 0,
        winners_per_result: 1,
        max_entries_per_author: 3,
        outcome_template_hash: [9; 32],
        ballots: 1,
        ..DecisionConfig::default()
    };
    let d = DecisionRow {
        legacy_id: uuid(2),
        wave: uuid(1),
        config: cfg,
        status: PUBLISHED,
        phase: PHASE_OPEN,
        config_version: 1,
        next_result_time: 2_000_000,
        ..DecisionRow::default()
    };
    let entry = |status: u8| EntryRow {
        legacy_id: uuid(3),
        decision: uuid(2),
        author: uuid(4),
        manifest_hash: [5; 32],
        status,
        created_ms: 500_000,
        ..EntryRow::default()
    };
    let waves: BTreeMap<Uuid, &WaveRow> = [(uuid(1), &wave)].into();
    let file = |status: u8| WavesFile {
        header: Header { freeze_ms: 1_000_000, ..Header::default() },
        decisions: vec![d.clone()],
        entries: vec![entry(status)],
        ..WavesFile::default()
    };
    assert_eq!(file(3).check_rows(&waves, &BTreeMap::new(), &Limits::ROW7), Ok(()), "WITHDRAWN");
    let e = file(5).check_rows(&waves, &BTreeMap::new(), &Limits::ROW7).unwrap_err();
    let FileError::Rows { why, .. } = &e else { panic!("{e}") };
    assert_eq!(why, "entry 0: status");
}
