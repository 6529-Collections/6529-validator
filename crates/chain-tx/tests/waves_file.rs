//! P61 4.7's Waves v1 file (rule version 7) against the network's reference
//! (`vectors/spec/waves-import.json`): the reference's file, its hash, its
//! roots and one refusal per rule (`wavesFile`, from `waves.py`); and
//! 1.16's rules for the decisions half's rows (4.7's rule 7) on the rows of
//! the reference's import vector, with each of its mutations refused at the
//! item it names (`wavesImportDecisions.rowRules`, from `decisions.py`).

use std::collections::BTreeSet;

use chain_tx::hash::{keccak256, unhex, unhex32, B32};
use chain_tx::waves_file::*;
use serde_json::Value as Json;

const HOUR: u64 = 3_600_000;
const DAY: u64 = 86_400_000;

fn vectors() -> Json {
    let path = format!("{}/vectors/spec/waves-import.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(j: &Json) -> Vec<u8> {
    unhex(j.as_str().unwrap()).unwrap()
}

fn b32(j: &Json) -> B32 {
    unhex32(j.as_str().unwrap()).unwrap()
}

fn b16(j: &Json) -> Uuid {
    bytes(j).try_into().unwrap()
}

fn num(j: &Json) -> u64 {
    j.as_u64().unwrap()
}

/// The reference's made-up UUIDs: `bytes([0x10 + i]) * 16`.
fn uuid(i: u8) -> Uuid {
    [0x10 + i; 16]
}

/// The decisions vector's: the first 16 bytes of keccak256 of a label.
fn u(label: &str) -> Uuid {
    keccak256(label.as_bytes())[..16].try_into().unwrap()
}

/// The decisions vector's `_id`.
fn id(label: &str) -> B32 {
    keccak256(format!("rv7 decisions {label}").as_bytes())
}

fn identities_hash() -> B32 {
    keccak256(b"identities")
}

fn read(raw: &[u8], profiles: &BTreeSet<Uuid>) -> Result<WavesFile, FileError> {
    WavesFile::read(raw, &Context { identities_hash: identities_hash(), profiles, limits: Limits::ROW7 })
}

/// The reference's file: three groups (criteria, a stored list of 17, an
/// exclusion), two public waves and three wave REP rows; its bytes, hash
/// and roots, and each refusal's rule (and rule 7's item).
#[test]
fn the_reference_file_and_its_refusals() {
    let v = &vectors()["wavesFile"];
    let raw = bytes(&v["file"]);
    assert_eq!(file_hash(&raw), b32(&v["wavesImportFileHash"]));
    assert_eq!(identities_hash(), b32(&v["identitiesFileHash"]));
    let profiles: BTreeSet<Uuid> = (1..=8).map(uuid).collect();
    let f = read(&raw, &profiles).unwrap();
    assert_eq!(f.encode(), raw, "decode and encode give the same bytes");
    assert!(f.waves.iter().all(|w| w.read_group == ZERO16), "public waves only");
    let sizes = (f.groups.len(), f.members.len(), f.waves.len(), f.decisions.len(), f.wave_rep.len());
    assert_eq!(sizes, (3, 18, 2, 0, 3));
    assert_eq!(f.header.docs_root, docs_root(&[(6, keccak256(b"group two"), b"group two".to_vec())]));
    let w = legacy_object_id(&uuid(0x31), 0x0501);
    assert_eq!(f.header.drop_archive_root, drop_archive_root(&[(w, b"{}\n".to_vec())]));
    // Every profile the file names is one the identities hold.
    assert!(f.profiles_named().is_subset(&profiles));
    // A profile the identities file lacks: rule 3.
    let fewer: BTreeSet<Uuid> = profiles.iter().copied().filter(|p| *p != uuid(4)).collect();
    assert_eq!(read(&raw, &fewer).unwrap_err().rule(), 3);
    // Rule 11 against the vector's activation, freezeMs itself, and its
    // genesis time T0: an activation one millisecond earlier, or a T0 one
    // millisecond after freezeMs, refuses the file.
    let (at, t0) = (num(&v["activationTimeMs"]), num(&v["genesisTimeMs"]));
    assert_eq!((f.header.freeze_ms, f.check_activation(at, t0)), (at, Ok(())));
    assert_eq!(f.check_activation(at, at), Ok(()));
    assert_eq!(f.check_activation(at - 1, t0).unwrap_err().rule(), RULE_ACTIVATION);
    let e = f.check_activation(at, at + 1).unwrap_err();
    assert_eq!(e.rule(), RULE_ACTIVATION);
    assert!(e.to_string().contains("before the genesis time"), "{e}");
    // A group and a wave created at freezeMs itself pass rules 4 and 6.
    let mut at_freeze = f.clone();
    (at_freeze.groups[0].created_ms, at_freeze.waves[0].created_ms) = (at, at);
    assert_eq!(read(&at_freeze.encode(), &profiles).map(|_| ()), Ok(()));
    let cases = v["invalid"].as_array().unwrap();
    assert_eq!(cases.len(), 26);
    let mut public_rule = 0;
    for c in cases {
        let got = read(&bytes(&c["file"]), &profiles).and_then(|f| f.check_activation(at, t0)).unwrap_err();
        let item = c.get("item").map_or(0, num);
        assert_eq!((u64::from(got.rule()), u64::from(got.item())), (num(&c["rule"]), item), "{}: {got}", c["name"]);
        if c["name"] == "membersOnlyWave" {
            public_rule = got.rule();
        }
    }
    assert_eq!(public_rule, RULE_PUBLIC, "the public decision rule");
}

/// 4.7's waves rule 1 bound (`wavesFile.maxFileBytes`, `oneByteOver`,
/// draft A): 64 MiB passes the length check, one byte more is refused
/// with the reference's text, and `read` checks it before it decodes; no
/// file of that size is shipped, so a 64 MiB buffer stands for one.
#[test]
fn a_file_past_64_mib_is_refused_by_rule_1() {
    let v = &vectors()["wavesFile"];
    assert_eq!(WAVES_FILE_MAX_BYTES, num(&v["maxFileBytes"]));
    assert_eq!(WAVES_FILE_MAX_BYTES, 64 * 1024 * 1024);
    assert_eq!(check_length(WAVES_FILE_MAX_BYTES), Ok(()));
    let e = check_length(WAVES_FILE_MAX_BYTES + 1).unwrap_err();
    assert_eq!((e.rule(), e.to_string()), (1, v["oneByteOver"].as_str().unwrap().to_string()));
    assert_eq!(check_length(0), Ok(()));
    // read: the length before the bytes. A buffer of zeros one past the
    // cap is refused for its length, not as another schema.
    let profiles = BTreeSet::new();
    let over = vec![0u8; WAVES_FILE_MAX_BYTES as usize + 1];
    let got = read(&over, &profiles).unwrap_err();
    drop(over);
    assert_eq!(got, e);
    let at = vec![0u8; WAVES_FILE_MAX_BYTES as usize];
    let got = read(&at, &profiles).unwrap_err();
    assert_eq!((got.rule(), matches!(got, FileError::Schema { .. })), (1, true), "{got}");
}

/// Rules 4 and 5's member and clause forms (the groups reviewer's finding
/// 2 on draft B): a kind-1 stored member row with a non-zero tail is
/// rule 5's "a profile member's form"; two distinct clauses out of order
/// are rule 4's "clauses not strictly ascending" (clauseRepeated covers a
/// repeat); a kind-1 inline member with a bad tail is rule 4's form even
/// when its UUID is one the identities file lacks, the form before rule
/// 3's presence.
#[test]
fn the_member_and_clause_forms() {
    let base = WavesFile::decode(&bytes(&vectors()["wavesFile"]["file"])).unwrap();
    let profiles: BTreeSet<Uuid> = (1..=8).map(uuid).collect();
    let refused = |f: &WavesFile| read(&f.clone().with_counts().encode(), &profiles).unwrap_err();
    assert!(read(&base.encode(), &profiles).is_ok());
    // (1) A stored kind-1 member with a byte in its tail.
    let mut stored = base.clone();
    let row = stored.members.iter_mut().find(|r| r.member.kind == MEMBER_PROFILE).expect("a kind-1 stored member");
    row.member.value[31] = 1;
    let e = refused(&stored);
    assert_eq!(e.rule(), 5, "{e}");
    assert!(e.to_string().contains("a profile member's form"), "{e}");
    // (2) Group one's first two clauses, distinct, swapped.
    let mut swapped = base.clone();
    let g = &mut swapped.groups[0];
    assert!(g.clauses.len() >= 2 && g.clauses[0] != g.clauses[1]);
    g.clauses.swap(0, 1);
    let e = refused(&swapped);
    assert_eq!(e.rule(), 4, "{e}");
    assert!(e.to_string().contains("clauses not strictly ascending"), "{e}");
    // (3) An inline kind-1 member with a bad tail and a UUID the
    // identities file lacks: rule 4, not 3.
    let mut inline = base.clone();
    let m = inline.groups[0].includes.iter_mut().rev().find(|m| m.kind == MEMBER_PROFILE).expect("an inline profile");
    let unknown = uuid(0x7E);
    assert!(!profiles.contains(&unknown));
    m.value[..16].copy_from_slice(&unknown);
    m.value[16..].fill(1);
    let e = refused(&inline);
    assert_eq!(e.rule(), 4, "{e}");
    assert!(e.to_string().contains("a profile member's form"), "{e}");
    // With its tail zero, the same UUID is rule 3's.
    let m = inline.groups[0].includes.iter_mut().find(|m| m.value[..16] == unknown).unwrap();
    m.value[16..].fill(0);
    assert_eq!(refused(&inline).rule(), 3);
}

/// The public-waves rule (the coordinator's private-default ruling): a wave
/// row with a read group is refused, in the wave loop right after rule 6's
/// group check, so a group missing from the file is still rule 6 and every
/// later rule meets it first; a row naming a wave the file leaves out keeps
/// its own rule (7.1 a decision, 7.6 a poll, 8 a wave REP row).
#[test]
fn a_members_only_wave_is_refused() {
    let all = vectors();
    let base = WavesFile::decode(&bytes(&all["wavesFile"]["file"])).unwrap();
    let profiles: BTreeSet<Uuid> = (1..=8).map(uuid).collect();
    let rule_of =
        |f: &WavesFile| read(&f.clone().with_counts().encode(), &profiles).err().map(|e| (e.rule(), e.item()));
    assert_eq!(rule_of(&base), None);
    let group = base.groups[2].legacy_id;
    let mut private = base.clone();
    private.waves[1].read_group = group;
    assert_eq!(rule_of(&private), Some((RULE_PUBLIC, 0)));
    let e = read(&private.encode(), &profiles).unwrap_err();
    assert!(e.to_string().contains("only public waves are imported"), "{e}");
    // A read group the file lacks: rule 6 still.
    let mut missing = base.clone();
    missing.waves[1].read_group = uuid(0x7E);
    assert_eq!(rule_of(&missing), Some((6, 0)));
    // A later fault in a file with a private wave meets the rule first.
    private.header.main_stage = 4;
    assert_eq!(rule_of(&private), Some((RULE_PUBLIC, 0)));
    // The members-only wave left out: what named it keeps its own rule.
    let mut left_out = base.clone();
    let gone = left_out.waves.remove(1).legacy_id;
    assert!(left_out.wave_rep.iter().any(|r| r.wave == gone));
    assert_eq!(rule_of(&left_out), Some((8, 0)), "a wave REP row of the wave");
    left_out.wave_rep.retain(|r| r.wave != gone);
    assert_eq!(rule_of(&left_out), None);
    let v = &all["wavesImportDecisions"];
    let rows = decision_rows(&v["rows"], gone);
    let mut profiles2 = profiles.clone();
    profiles2.extend(rows.entries.iter().map(|e| e.author));
    profiles2.extend(["rich", "seller"].map(u));
    let with_rows = WavesFile {
        header: Header { freeze_ms: num(&v["freezeMs"]), ..left_out.header.clone() },
        decisions: rows.decisions,
        entries: rows.entries,
        votes: rows.votes,
        results: rows.results,
        polls: rows.polls,
        ..left_out
    }
    .with_counts();
    let e = read(&with_rows.encode(), &profiles2).unwrap_err();
    assert_eq!((e.rule(), e.item()), (7, 1), "a decision of the wave: {e}");
    let mut polls_only = with_rows.clone();
    let keep = polls_only.waves[0].legacy_id;
    polls_only.decisions.iter_mut().for_each(|d| d.wave = keep);
    let e = read(&polls_only.with_counts().encode(), &profiles2).unwrap_err();
    assert_eq!((e.rule(), e.item()), (7, 6), "a poll of the wave: {e}");
}

/// A JSON config of the decisions vector.
fn config(j: &Json) -> DecisionConfig {
    DecisionConfig {
        kind: num(&j["kind"]) as u8,
        credit_source: num(&j["creditSource"]) as u8,
        credit_param: b32(&j["creditParam"]),
        creditor: b32(&j["creditor"]),
        credit_scope: num(&j["creditScope"]) as u8,
        credit_mode: num(&j["creditMode"]) as u8,
        min_vote: j["minVote"].as_i64().unwrap(),
        max_vote: j["maxVote"].as_i64().unwrap(),
        per_entry_cap: num(&j["perEntryCap"]),
        participation_start: num(&j["participationStart"]),
        participation_end: num(&j["participationEnd"]),
        voting_start: num(&j["votingStart"]),
        voting_end: num(&j["votingEnd"]),
        first_result: num(&j["firstResult"]),
        gaps: j["gaps"].as_array().unwrap().iter().map(num).collect(),
        rolling: j["rolling"].as_bool().unwrap(),
        schedule_end: num(&j["scheduleEnd"]),
        time_lock: num(&j["timeLock"]),
        winners_per_result: num(&j["winnersPerResult"]) as u8,
        max_entries_per_author: num(&j["maxEntriesPerAuthor"]) as u8,
        outcome_template_hash: b32(&j["outcomeTemplateHash"]),
        ballots: num(&j["ballots"]) as u8,
        threshold: j["threshold"].as_i64().unwrap(),
        hold_ms: num(&j["holdMs"]),
        max_winners: num(&j["maxWinners"]) as u32,
    }
}

/// The decisions vector's rows as the file's, in the reference file's
/// first wave (the vector names its wave by a chain id, and groups none).
fn decision_rows(rows: &Json, wave: Uuid) -> WavesFile {
    let list = |k: &str| rows[k].as_array().unwrap().clone();
    let mut f = WavesFile::default();
    for d in list("decisions") {
        f.decisions.push(DecisionRow {
            legacy_id: b16(&d["legacyId"]),
            wave,
            submit_group: ZERO16,
            vote_group: ZERO16,
            metadata_cid: bytes(&d["metadataCid"]),
            config: config(&d["config"]),
            credit_category: d["creditCategory"].as_str().unwrap().to_string(),
            creditor: b16(&d["creditor"]),
            status: num(&d["status"]) as u8,
            phase: num(&d["phase"]) as u8,
            config_version: num(&d["configVersion"]) as u32,
            next_occurrence: num(&d["nextOccurrence"]) as u32,
            next_result_time: num(&d["nextResultTime"]),
            pause_seq: num(&d["pauseSeq"]) as u32,
            created_ms: num(&d["createdMs"]),
        });
    }
    assert!(list("pauses").is_empty());
    for e in list("entries") {
        let history = e["history"]
            .as_array()
            .unwrap()
            .iter()
            .map(|h| HistoryRow { t: num(&h["t"]), total_after: h["totalAfter"].as_i64().unwrap().into() })
            .collect();
        f.entries.push(EntryRow {
            legacy_id: b16(&e["legacyId"]),
            decision: b16(&e["decision"]),
            author: b16(&e["author"]),
            manifest_hash: b32(&e["manifestHash"]),
            content_cid: bytes(&e["contentCid"]),
            status: num(&e["status"]) as u8,
            created_ms: num(&e["createdMs"]),
            last_increase_ms: num(&e["lastIncreaseMs"]),
            result_time: num(&e["resultTime"]),
            rank: num(&e["rank"]) as u8,
            history,
        });
    }
    for v in list("votes") {
        f.votes.push(VoteRow {
            decision: b16(&v["decision"]),
            voter: b16(&v["voter"]),
            entry: b16(&v["entry"]),
            value: v["value"].as_i64().unwrap(),
        });
    }
    for r in list("results") {
        let winners = r["winners"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| WinnerRow {
                entry: b16(&w["entry"]),
                rank: num(&w["rank"]) as u8,
                score: w["score"].as_i64().unwrap().into(),
            })
            .collect();
        f.results.push(ResultRow {
            decision: b16(&r["decision"]),
            d: num(&r["D"]),
            occurrence: num(&r["occurrence"]) as u32,
            status: num(&r["status"]) as u8,
            pause_id: num(&r["pauseId"]) as u32,
            winners,
        });
    }
    for q in list("polls") {
        f.polls.push(PollRow {
            legacy_id: b16(&q["legacyId"]),
            wave,
            options_hash: b32(&q["optionsHash"]),
            option_count: num(&q["optionCount"]) as u8,
            max_choices: num(&q["maxChoices"]) as u8,
            close_time: num(&q["closeTime"]),
            min_tdh: num(&q["minTdh"]),
            only_posters: q["onlyPosters"].as_bool().unwrap(),
            ballots: num(&q["ballots"]) as u32,
            tallies: q["tallies"].as_array().unwrap().iter().map(|t| num(t) as u32).collect(),
        });
    }
    f
}

/// Each list in its key's order (the reference's `_sort_rows`).
fn sort_rows(f: &mut WavesFile) {
    f.decisions.sort_by_key(|r| r.legacy_id);
    f.pauses.sort_by_key(|r| (r.decision, r.pause_id));
    f.entries.sort_by_key(|r| r.legacy_id);
    f.votes.sort_by_key(|r| (r.decision, r.voter, r.entry));
    f.results.sort_by_key(|r| (r.decision, r.d));
    f.polls.sort_by_key(|r| r.legacy_id);
}

fn decision<'a>(f: &'a mut WavesFile, label: &str) -> &'a mut DecisionRow {
    f.decisions.iter_mut().find(|d| d.legacy_id == u(label)).unwrap()
}

fn entry<'a>(f: &'a mut WavesFile, label: &str) -> &'a mut EntryRow {
    f.entries.iter_mut().find(|e| e.legacy_id == u(label)).unwrap()
}

type Mutation = Box<dyn Fn(&mut WavesFile)>;

/// `n` ACTIVE entries of decision `label` with no history (the
/// reference's `arch_entries`): authors "archived author {i}", or all
/// "archived author 0"; the decision set to `status` first.
fn archived_entries(f: &mut WavesFile, n: usize, one_author: bool, status: Option<u8>, label: &str, t_w: u64) {
    if let Some(st) = status {
        decision(f, label).status = st;
    }
    for i in 0..n {
        let a = if one_author { 0 } else { i };
        f.entries.push(EntryRow {
            legacy_id: u(&format!("archived entry {i}")),
            decision: u(label),
            author: u(&format!("archived author {a}")),
            manifest_hash: id(&format!("archived entry {i}")),
            content_cid: vec![],
            status: ENTRY_ACTIVE,
            created_ms: t_w - DAY,
            last_increase_ms: 0,
            result_time: 0,
            rank: 0,
            history: vec![],
        });
    }
}

/// `n` open-ended pauses of decision `label`, all live at T_w, its
/// pauseSeq `n`.
fn live_pauses(f: &mut WavesFile, label: &str, n: u32, t_w: u64) {
    decision(f, label).pause_seq = n;
    for i in 1..=n {
        f.pauses.push(PauseRow {
            decision: u(label),
            pause_id: i,
            start: t_w - DAY,
            end: 0,
            reason: 1,
            version: 1,
            status: PAUSE_ACTIVE,
        });
    }
}

/// The ARCHIVED decision made ENDED, with `change` made to its config.
fn ended_config(f: &mut WavesFile, change: impl Fn(&mut DecisionConfig)) {
    let d = decision(f, "approve, archived");
    d.status = ENDED;
    change(&mut d.config);
}

/// Entry A's first history row at 2^80, `dt` ms before its second.
fn integral_at(f: &mut WavesFile, dt: u64) {
    let e = entry(f, "A");
    let t1 = e.history[1].t;
    e.history[0] = HistoryRow { t: t1 - dt, total_after: IMPORT_TOTAL_MAX as i128 };
    e.created_ms = t1 - dt;
}

/// The reference's row mutations, by name (`row_fault_vectors`).
fn mutation(name: &str, t_w: u64) -> Mutation {
    let pause = |start: u64, end: u64, version: u32| PauseRow {
        decision: u("live"),
        pause_id: 1,
        start,
        end,
        reason: 1,
        version,
        status: PAUSE_ACTIVE,
    };
    match name {
        "the import vector's file" => Box::new(|_| {}),
        // The keys bind live decisions only: an ARCHIVED one is
        // held to 3.2's largest maxLivePauses, 64, and to no
        // maxActiveEntries.
        "an ARCHIVED decision with 3 ACTIVE entries, maxActiveEntries 2" => {
            Box::new(move |f| archived_entries(f, 3, false, None, "approve, archived", t_w))
        }
        // An author's entries likewise: a PUBLISHED decision's
        // within its config, an ENDED or ARCHIVED one's within 255.
        "an ARCHIVED decision with 4 ACTIVE entries of one author, its config's limit 3" => {
            Box::new(move |f| archived_entries(f, 4, true, None, "approve, archived", t_w))
        }
        "an ENDED decision with 4 ACTIVE entries of one author, its config's limit 3" => {
            Box::new(move |f| archived_entries(f, 4, true, Some(ENDED), "approve, archived", t_w))
        }
        "an ENDED decision with 3 ACTIVE entries, maxActiveEntries 2" => {
            Box::new(move |f| archived_entries(f, 3, false, Some(ENDED), "approve, archived", t_w))
        }
        "an ARCHIVED decision with 256 ACTIVE entries of one author (AuthorEntries a uint8)" => {
            Box::new(move |f| archived_entries(f, 256, true, None, "approve, archived", t_w))
        }
        "a PUBLISHED decision with 4 ACTIVE entries of one author, its config's limit 3" => {
            Box::new(move |f| archived_entries(f, 4, true, None, "live", t_w))
        }
        // The exporter raises the live decision's limit to the most one
        // author holds (config_limit_raised, draft E); it stays PUBLISHED.
        "a PUBLISHED decision with 5 ACTIVE entries of one author, its config's limit 3 raised to 5" => {
            Box::new(move |f| {
                archived_entries(f, 5, true, None, "live", t_w);
                let d = decision(f, "live");
                assert_eq!((d.config.max_entries_per_author, d.status), (3, PUBLISHED));
                d.config.max_entries_per_author = 5;
            })
        }
        "a PUBLISHED decision's 2 ACTIVE entries, maxActiveEntries 1" => Box::new(|_| {}),
        "an ARCHIVED decision with 64 live pauses" => Box::new(move |f| live_pauses(f, "approve, archived", 64, t_w)),
        "an ARCHIVED decision with 65 live pauses" => Box::new(move |f| live_pauses(f, "approve, archived", 65, t_w)),
        "a PUBLISHED decision with 17 live pauses" => Box::new(move |f| live_pauses(f, "live", 17, t_w)),
        "an entry with a contentCid" => Box::new(|f| {
            let mut cid = vec![0x01, 0x55, 0x12, 0x20];
            cid.extend_from_slice(&id("a cid on an entry"));
            entry(f, "A").content_cid = cid;
        }),
        // An ACTIVE entry of a PUBLISHED APPROVE decision at its threshold
        // (12 of 10): imported as it is; its next VOTE_SET approves it.
        "an ACTIVE APPROVE entry at its threshold: imported, approved at its next VOTE_SET" => Box::new(move |f| {
            let wave = decision(f, "live").wave;
            let ap = u("approve, at its threshold");
            let most = (1i64 << 53) - 1;
            let config = DecisionConfig {
                kind: APPROVE,
                credit_source: CREDIT_TDH,
                credit_scope: SCOPE_DECISION,
                credit_mode: 1,
                min_vote: -most,
                max_vote: most,
                time_lock: 0,
                winners_per_result: 1,
                max_entries_per_author: 3,
                outcome_template_hash: id("template"),
                ballots: 1,
                threshold: 10,
                ..DecisionConfig::default()
            };
            f.decisions.push(DecisionRow {
                legacy_id: ap,
                wave,
                config,
                status: PUBLISHED,
                phase: PHASE_OPEN,
                config_version: 1,
                created_ms: t_w - DAY,
                ..DecisionRow::default()
            });
            f.entries.push(EntryRow {
                legacy_id: u("at threshold"),
                decision: ap,
                author: u("auA"),
                manifest_hash: id("at threshold"),
                content_cid: vec![],
                status: ENTRY_ACTIVE,
                created_ms: t_w - DAY,
                last_increase_ms: 0,
                result_time: 0,
                rank: 0,
                history: vec![HistoryRow { t: t_w - HOUR, total_after: 12 }],
            });
            f.votes.push(VoteRow { decision: ap, voter: u("rich"), entry: u("at threshold"), value: 12 });
        }),
        "a voter with 300 votes in one decision" => Box::new(move |f| {
            decision(f, "live").config.max_entries_per_author = 3;
            for i in 0..300 {
                f.entries.push(EntryRow {
                    legacy_id: u(&format!("many {i}")),
                    decision: u("live"),
                    author: u(&format!("many author {}", i / 3)),
                    manifest_hash: id(&format!("many manifest {i}")),
                    content_cid: vec![],
                    status: ENTRY_ACTIVE,
                    created_ms: t_w - 3 * DAY,
                    last_increase_ms: t_w - HOUR,
                    result_time: 0,
                    rank: 0,
                    history: vec![HistoryRow { t: t_w - HOUR, total_after: 1 }],
                });
                f.votes.push(VoteRow {
                    decision: u("live"),
                    voter: u("many"),
                    entry: u(&format!("many {i}")),
                    value: 1,
                });
            }
        }),
        "an ENDED decision with card-set credit" => Box::new(|f| {
            let d = decision(f, "approve, archived");
            d.status = ENDED;
            d.config.credit_source = 5;
        }),
        "decisions out of order" => Box::new(|f| f.decisions.reverse()),
        "nextOccurrence not nextResultTime's index" => Box::new(|f| decision(f, "live").next_occurrence = 2),
        "a PUBLISHED decision's config fails step 6" => {
            Box::new(|f| decision(f, "live").config.max_entries_per_author = 0)
        }
        "a PUBLISHED decision with card-set credit" => Box::new(|f| decision(f, "live").config.credit_source = 5),
        "a PUBLISHED decision with TDH-plus-xTDH credit" => {
            Box::new(|f| decision(f, "live").config.credit_source = CREDIT_TDH_XTDH)
        }
        "an ENDED decision with TDH-plus-xTDH credit" => Box::new(|f| {
            let d = decision(f, "approve, archived");
            d.status = ENDED;
            d.config.credit_source = CREDIT_TDH_XTDH;
        }),
        "a pause ending before it starts" => Box::new(move |f| {
            decision(f, "live").pause_seq = 1;
            f.pauses.push(pause(t_w - DAY, t_w - 2 * DAY, 1));
        }),
        "two history rows before the window" => Box::new(|f| {
            let e = entry(f, "A");
            let t = e.history[0].t - HOUR;
            e.history.insert(0, HistoryRow { t, total_after: 50 });
        }),
        "the history's last total not the votes' sum" => {
            Box::new(|f| entry(f, "B").history.last_mut().unwrap().total_after = 899)
        }
        "history on a winner" => {
            Box::new(move |f| entry(f, "won before").history = vec![HistoryRow { t: t_w - DAY, total_after: 1 }])
        }
        "a vote on a winner" => Box::new(|f| {
            f.votes.push(VoteRow { decision: u("live"), voter: u("rich"), entry: u("won before"), value: 5 })
        }),
        "a vote of 0" => Box::new(|f| {
            f.votes.iter_mut().find(|v| v.voter == u("rich")).unwrap().value = 0;
            entry(f, "A").history.last_mut().unwrap().total_after = 0;
        }),
        "a result's occurrence not its place" => Box::new(|f| f.results[0].occurrence = 1),
        "a result at the next result time" => Box::new(|f| {
            let nrt = decision(f, "live").next_result_time;
            f.results[0].d = nrt;
            entry(f, "won before").result_time = nrt;
        }),
        "a result's ranks not from 1" => Box::new(|f| {
            f.results[0].winners[0].rank = 2;
            entry(f, "won before").rank = 2;
        }),
        // Past T_w as well as the next result time: rule 7.3's
        // createdMs test meets it first.
        "an entry created after T_w" => Box::new(|f| {
            let nrt = decision(f, "live").next_result_time;
            entry(f, "A").created_ms = nrt + 1;
        }),
        "a history longer than 4.7's 131,000 rows" => Box::new(move |f| {
            let n = u64::from(MAX_HISTORY) + 1;
            entry(f, "A").history = (0..n).map(|i| HistoryRow { t: t_w - 200_000 + i, total_after: 400 }).collect();
        }),
        "a vote above its config's perEntryCap" => Box::new(|f| decision(f, "live").config.per_entry_cap = 300),
        "a totalAfter above 2^80" => Box::new(|f| entry(f, "A").history[0].total_after = IMPORT_TOTAL_MAX as i128 + 1),
        // Entry A's first row 2^80, dt ms before its second: the second
        // row's integralAt is 2^80 x dt.
        "an integralAt of 2^120" => Box::new(|f| integral_at(f, 1 << 40)),
        "an integralAt above 2^120" => Box::new(|f| integral_at(f, (1 << 40) + 1)),
        "an ENDED decision with xTDH credit" => Box::new(|f| {
            let d = decision(f, "approve, archived");
            d.status = ENDED;
            d.config.credit_source = CREDIT_XTDH;
        }),
        "lastIncreaseMs before the history's last raise" => Box::new(|f| {
            let e = entry(f, "A");
            e.last_increase_ms = e.history[0].t;
        }),
        "an entry of a DRAFT" => Box::new(|f| {
            decision(f, "approve, archived").status = DRAFT;
            entry(f, "A").decision = u("approve, archived");
        }),
        "a pause at version 0" => Box::new(move |f| {
            decision(f, "live").pause_seq = 1;
            f.pauses.push(pause(t_w - DAY, t_w - HOUR, 0));
        }),
        "a DECIDED result naming a pause" => Box::new(move |f| {
            decision(f, "live").pause_seq = 1;
            f.pauses.push(pause(t_w - 3 * DAY, t_w - HOUR, 1));
            f.results[0].pause_id = 1;
        }),
        "a poll's maxChoices above its options" => Box::new(|f| f.polls[0].max_choices = 3),
        "an ENDED decision with a non-zero creditParam" => Box::new(|f| {
            let d = decision(f, "approve, archived");
            d.status = ENDED;
            d.config.credit_param = id("a category");
        }),
        "an ENDED APPROVE decision's next fields, unchecked" => Box::new(move |f| {
            let d = decision(f, "approve, archived");
            d.status = ENDED;
            d.config.kind = APPROVE;
            d.config.threshold = 10;
            (d.next_occurrence, d.next_result_time) = (5, t_w - HOUR);
        }),
        "a SKIPPED result's pauseId within pauseSeq, no pause row" => Box::new(move |f| {
            decision(f, "approve, archived").pause_seq = 2;
            f.results.push(ResultRow {
                decision: u("approve, archived"),
                d: t_w - DAY,
                occurrence: 0,
                status: RESULT_SKIPPED,
                pause_id: 1,
                winners: vec![],
            });
        }),
        "a one-row history: no raise, any lastIncreaseMs" => Box::new(|f| {
            let e = entry(f, "A");
            let last = *e.history.last().unwrap();
            e.history = vec![last];
            e.last_increase_ms = e.created_ms;
        }),
        "entries over maxEntriesPerAuthor, one of them a WINNER" => {
            Box::new(|f| decision(f, "live").config.max_entries_per_author = 1)
        }
        "configVersion at 2^31" => Box::new(|f| decision(f, "live").config_version = COUNTER_LIMIT),
        "pauseSeq at 2^31" => Box::new(|f| decision(f, "live").pause_seq = COUNTER_LIMIT),
        "nextOccurrence at 2^31" => Box::new(|f| decision(f, "live").next_occurrence = COUNTER_LIMIT),
        "a pause's version at 2^31" => Box::new(move |f| {
            decision(f, "live").pause_seq = 1;
            f.pauses.push(pause(t_w - 2 * DAY, t_w - DAY, COUNTER_LIMIT));
        }),
        "a result's occurrence at 2^31" => Box::new(|f| f.results[0].occurrence = COUNTER_LIMIT),
        "a decision created after T_w" => Box::new(move |f| decision(f, "approve, archived").created_ms = t_w + 1),
        "an ENDED decision of kind 3" => Box::new(|f| ended_config(f, |c| c.kind = 3)),
        "an ENDED decision with credit source 6" => Box::new(|f| ended_config(f, |c| c.credit_source = 6)),
        "an ENDED decision with credit scope 3" => Box::new(|f| ended_config(f, |c| c.credit_scope = 3)),
        "a firstResult past T_w + 2^53 - 1" => {
            Box::new(move |f| decision(f, "approve, archived").config.first_result = t_w + FUTURE_MAX + 1)
        }
        "a pause's end past T_w + 2^53 - 1" => Box::new(move |f| {
            decision(f, "live").pause_seq = 1;
            f.pauses.push(PauseRow { status: PAUSE_REMOVED, ..pause(t_w - DAY, t_w + FUTURE_MAX + 1, 1) });
        }),
        "a poll's closeTime past T_w + 2^53 - 1" => Box::new(move |f| f.polls[0].close_time = t_w + FUTURE_MAX + 1),
        "a poll with a zero legacyId" => Box::new(|f| f.polls[0].legacy_id = ZERO16),
        "a WINNER ranked 17 beside a result of 1 winner" => Box::new(|f| entry(f, "won before").rank = 17),
        "an entry twice among a result's winners" => Box::new(|f| {
            let w = |rank, score| WinnerRow { entry: u("won before"), rank, score };
            f.results[0].winners = vec![w(1, 777), w(2, 700)];
        }),
        "a WINNER whose result the file does not hold" => Box::new(|f| entry(f, "won before").result_time -= HOUR),
        other => panic!("a mutation this test does not know: {other}"),
    }
}

/// 1.16's rows rules on the reference's import rows, carried in the
/// reference's file: the rows pass, and each mutation the reference makes
/// is refused with rule 7 at the item it names (or passes where it says
/// 0), through the start check's whole order. A history of 131,001 rows
/// has no CE bytes (the list's bound is 131,000, rule 1), so that case
/// runs `check` on the file as built, as the tooling does before it
/// writes one.
#[test]
fn the_decisions_rows_and_each_mutation() {
    let all = vectors();
    let v = &all["wavesImportDecisions"];
    let t_w = num(&v["freezeMs"]);
    let base = WavesFile::decode(&bytes(&all["wavesFile"]["file"])).unwrap();
    let wave = base.waves[0].legacy_id;
    let rows = decision_rows(&v["rows"], wave);
    let mut profiles: BTreeSet<Uuid> = (1..=8).map(uuid).collect();
    for label in ["rich", "seller", "many", "auA"] {
        profiles.insert(u(label));
    }
    profiles.extend(rows.entries.iter().map(|e| e.author));
    profiles.extend((0..100).map(|k| u(&format!("many author {k}"))));
    profiles.extend((0..3).map(|k| u(&format!("archived author {k}"))));
    let cases = v["rowRules"].as_array().unwrap();
    assert_eq!(cases.len(), 64);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let mut f = WavesFile {
            header: Header { freeze_ms: t_w, ..base.header.clone() },
            decisions: rows.decisions.clone(),
            entries: rows.entries.clone(),
            votes: rows.votes.clone(),
            results: rows.results.clone(),
            polls: rows.polls.clone(),
            ..base.clone()
        };
        mutation(name, t_w)(&mut f);
        if name != "decisions out of order" {
            sort_rows(&mut f);
        }
        let f = f.with_counts();
        let raw = f.encode();
        // The case's keys: row 7's, or the reference's with
        // maxActiveEntries lowered (`row_fault_vectors`' keys).
        let limits = match name {
            "an ARCHIVED decision with 3 ACTIVE entries, maxActiveEntries 2" => {
                Limits { max_active_entries: 2, ..Limits::ROW7 }
            }
            "a PUBLISHED decision's 2 ACTIVE entries, maxActiveEntries 1" => {
                Limits { max_active_entries: 1, ..Limits::ROW7 }
            }
            "an ENDED decision with 3 ACTIVE entries, maxActiveEntries 2" => {
                Limits { max_active_entries: 2, ..Limits::ROW7 }
            }
            _ => Limits::ROW7,
        };
        let ctx = Context { identities_hash: identities_hash(), profiles: &profiles, limits };
        let checked = f.check(&ctx);
        if f.entries.iter().any(|e| e.history.len() > MAX_HISTORY as usize) {
            let e = WavesFile::decode(&raw).unwrap_err();
            assert!(matches!(e, FileError::Decode { code: chain_tx::codes::FIELD_BOUND, .. }), "{name}: {e}");
        } else {
            let read = WavesFile::read(&raw, &ctx).map(|_| ());
            assert_eq!(read, checked, "{name}: the bytes and the file as built");
        }
        // The reference's reason, "rule 7.N: <why>", is this check's: the
        // why names the same test, after the row this reader names.
        let want_why = c["why"].as_str().unwrap();
        let got = match checked {
            Ok(()) => {
                assert_eq!(want_why, "", "{name}");
                0
            }
            Err(e) => {
                assert_eq!(e.rule(), 7, "{name}: {e}");
                let FileError::Rows { item, why } = &e else { panic!("{name}: {e}") };
                let tail =
                    want_why.strip_prefix(&format!("rule 7.{item}: ")).unwrap_or_else(|| panic!("{name}: {want_why}"));
                assert!(
                    why == tail || why.ends_with(&format!(": {tail}")),
                    "{name}: {why} is not the reference's {tail}"
                );
                e.item()
            }
        };
        assert_eq!(u64::from(got), num(&c["item"]), "{name}");
    }
}

/// Rows rule 1: every decision of a CLOSED wave is ARCHIVED (the
/// reference's `closedWave`): the ARCHIVED decision alone passes in a
/// CLOSED wave, and the same decision ENDED is refused with 7.1's reason.
#[test]
fn a_closed_waves_decisions_are_archived() {
    let all = vectors();
    let v = &all["wavesImportDecisions"];
    let t_w = num(&v["freezeMs"]);
    let base = WavesFile::decode(&bytes(&all["wavesFile"]["file"])).unwrap();
    let rows = decision_rows(&v["rows"], base.waves[0].legacy_id);
    let mut profiles: BTreeSet<Uuid> = (1..=8).map(uuid).collect();
    profiles.extend(["rich", "seller"].map(u));
    profiles.extend(rows.entries.iter().map(|e| e.author));
    let arch = rows.decisions.iter().find(|d| d.legacy_id == u("approve, archived")).unwrap();
    let cases = v["closedWave"].as_array().unwrap();
    assert_eq!(cases.len(), 2);
    for c in cases {
        let mut f = WavesFile {
            header: Header { freeze_ms: t_w, ..base.header.clone() },
            decisions: vec![DecisionRow { status: num(&c["status"]) as u8, ..arch.clone() }],
            ..base.clone()
        };
        f.waves[0].status = WAVE_CLOSED;
        let f = f.with_counts();
        let ctx = Context { identities_hash: identities_hash(), profiles: &profiles, limits: Limits::ROW7 };
        let want_why = c["why"].as_str().unwrap();
        match f.check(&ctx) {
            Ok(()) => assert_eq!((num(&c["item"]), want_why), (0, "")),
            Err(e) => {
                assert_eq!((e.rule(), u64::from(e.item())), (7, num(&c["item"])), "{e}");
                let FileError::Rows { why, .. } = &e else { panic!("{e}") };
                assert!(why.ends_with(want_why.strip_prefix("rule 7.1: ").unwrap()), "{why}");
            }
        }
    }
}

/// Edges the reference's cases leave out: an ARCHIVED decision's counters
/// at 2^31 - 1 and its createdMs at T_w itself pass rows rule 1, and a
/// pause's version at 2^31 - 1 passes rule 2; createdMs one millisecond
/// later is refused at rule 1; a schedule time at T_w + 2^53 - 1 passes
/// and each of the seven one past it is refused; a WINNER ranked 17 passes
/// beside a 16-winner result and is refused beside 15.
#[test]
fn counters_below_2_31_and_created_at_t_w_pass() {
    let all = vectors();
    let v = &all["wavesImportDecisions"];
    let t_w = num(&v["freezeMs"]);
    let base = WavesFile::decode(&bytes(&all["wavesFile"]["file"])).unwrap();
    let rows = decision_rows(&v["rows"], base.waves[0].legacy_id);
    let mut profiles: BTreeSet<Uuid> = (1..=8).map(uuid).collect();
    profiles.extend(["rich", "seller"].map(u));
    profiles.extend(rows.entries.iter().map(|e| e.author));
    let ctx = Context { identities_hash: identities_hash(), profiles: &profiles, limits: Limits::ROW7 };
    let file = || WavesFile {
        header: Header { freeze_ms: t_w, ..base.header.clone() },
        decisions: rows.decisions.clone(),
        entries: rows.entries.clone(),
        votes: rows.votes.clone(),
        results: rows.results.clone(),
        polls: rows.polls.clone(),
        ..base.clone()
    };
    let mut f = file();
    let d = decision(&mut f, "approve, archived");
    let most = COUNTER_LIMIT - 1;
    (d.config_version, d.pause_seq, d.next_occurrence, d.created_ms) = (most, most, most, t_w);
    assert_eq!(f.with_counts().check(&ctx), Ok(()));
    // A pause's version at 2^31 - 1 passes rows rule 2 (the reference's
    // "a pause's version at 2^31" one higher).
    let mut f = file();
    decision(&mut f, "live").pause_seq = 1;
    f.pauses.push(PauseRow {
        decision: u("live"),
        pause_id: 1,
        start: t_w - 2 * DAY,
        end: t_w - DAY,
        reason: 1,
        version: most,
        status: PAUSE_ACTIVE,
    });
    assert_eq!(f.with_counts().check(&ctx), Ok(()));
    let mut f = file();
    decision(&mut f, "approve, archived").created_ms = t_w + 1;
    assert_eq!(f.with_counts().check(&ctx).map_err(|e| (e.rule(), e.item())), Err((7, 1)));
    // A schedule time at T_w + 2^53 - 1 itself passes rows rule 1; each of
    // the seven one past it is refused there (the reference's case moves
    // firstResult alone).
    let latest = t_w + FUTURE_MAX;
    let mut f = file();
    decision(&mut f, "approve, archived").config.first_result = latest;
    assert_eq!(f.with_counts().check(&ctx), Ok(()));
    let times: [fn(&mut DecisionRow, u64); 7] = [
        |d, t| d.config.participation_start = t,
        |d, t| d.config.participation_end = t,
        |d, t| d.config.voting_start = t,
        |d, t| d.config.voting_end = t,
        |d, t| d.config.first_result = t,
        |d, t| d.config.schedule_end = t,
        |d, t| d.next_result_time = t,
    ];
    for (k, set) in times.iter().enumerate() {
        let mut f = file();
        set(decision(&mut f, "approve, archived"), latest + 1);
        let e = f.with_counts().check(&ctx).unwrap_err();
        assert_eq!((e.rule(), e.item()), (7, 1), "time {k}: {e}");
        assert!(e.to_string().ends_with("a schedule time past T_w + 2^53 - 1"), "time {k}: {e}");
    }
    // A WINNER ranked 17 passes beside a result of 16 winners (rows rule
    // 3): fifteen more winners ranked 2 to 16 in the result, and one ranked
    // 17 at the same result time that the result does not list.
    let mut f = file();
    let won = entry(&mut f, "won before").clone();
    assert_eq!((won.rank, f.results[0].winners.len()), (1, 1));
    for k in 2..=17u8 {
        let e = EntryRow {
            legacy_id: u(&format!("winner {k}")),
            manifest_hash: id(&format!("winner {k}")),
            rank: k,
            ..won.clone()
        };
        if k <= RESULT_WINNERS {
            f.results[0].winners.push(WinnerRow { entry: e.legacy_id, rank: k, score: 0 });
        }
        f.entries.push(e);
    }
    sort_rows(&mut f);
    assert_eq!(f.clone().with_counts().check(&ctx), Ok(()));
    // With the rank-16 winner gone from the result and the file, rank 17
    // is refused.
    f.results[0].winners.pop();
    f.entries.retain(|e| e.rank != 16);
    let e = f.with_counts().check(&ctx).unwrap_err();
    assert_eq!((e.rule(), e.item()), (7, 3), "{e}");
    assert!(e.to_string().ends_with("a winner above 16 beside a result of fewer"), "{e}");
}

/// A Main Stage left out (OUT) with its decision in the file: rule 9; the
/// same file with the Main Stage LIVE passes.
#[test]
fn the_main_stage_choice() {
    let all = vectors();
    let v = &all["wavesImportDecisions"];
    let t_w = num(&v["freezeMs"]);
    let base = WavesFile::decode(&bytes(&all["wavesFile"]["file"])).unwrap();
    let rows = decision_rows(&v["rows"], base.waves[0].legacy_id);
    let mut profiles: BTreeSet<Uuid> = (1..=8).map(uuid).collect();
    profiles.extend(["rich", "seller"].map(u));
    profiles.extend(rows.entries.iter().map(|e| e.author));
    let mut f = WavesFile {
        header: Header { freeze_ms: t_w, main_stage: MAIN_OUT, main_stage_decision: u("live"), ..base.header.clone() },
        decisions: rows.decisions,
        entries: rows.entries,
        votes: rows.votes,
        results: rows.results,
        polls: rows.polls,
        ..base
    };
    f = f.with_counts();
    assert_eq!(read(&f.encode(), &profiles).unwrap_err().rule(), 9);
    f.header.main_stage = MAIN_LIVE;
    assert!(read(&f.encode(), &profiles).is_ok());
    // CLOSED: the decision comes in ARCHIVED with its entries and results,
    // and no votes (P61 draft F): a vote of a decision that is not
    // PUBLISHED is rule 7 item 4, and its entries carry no history.
    let mut closed = f.clone();
    closed.header.main_stage = MAIN_CLOSED;
    let live = u("live");
    closed.decisions.iter_mut().filter(|d| d.legacy_id == live).for_each(|d| d.status = ARCHIVED);
    closed.entries.iter_mut().filter(|e| e.decision == live).for_each(|e| e.history.clear());
    assert!(closed.votes.iter().any(|v| v.decision == live));
    let e = read(&closed.encode(), &profiles).unwrap_err();
    assert_eq!((e.rule(), e.item()), (7, 4), "{e}");
    closed.votes.retain(|v| v.decision != live);
    let closed = closed.with_counts();
    let got = read(&closed.encode(), &profiles).unwrap();
    assert!(got.entries.iter().any(|e| e.decision == live) && !got.results.is_empty());
    // A voter the identities file lacks: rule 3, before rule 7.
    profiles.remove(&u("rich"));
    assert_eq!(read(&f.encode(), &profiles).unwrap_err().rule(), 3);
}
