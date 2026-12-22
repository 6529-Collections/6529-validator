use super::*;
use crate::alerts::needs_you as table_needs_you;
use AlertLevel::{AL1, AL2, AL3, AL4};

const DAY: u64 = 86_400;

fn cfg() -> Cfg {
    Cfg::default()
}

fn raise(code: &str, level: AlertLevel, day: Option<u32>, message: &str) -> Event {
    Event::Raise { code: code.into(), level, day, subject: None, message: message.into() }
}

fn raise_about(code: &str, level: AlertLevel, day: Option<u32>, subject: &str) -> Event {
    Event::Raise { code: code.into(), level, day, subject: Some(subject.into()), message: "m".into() }
}

fn ok(code: &str, day: Option<u32>, subject: Option<&str>) -> Event {
    Event::Succeeded { code: code.into(), day, subject: subject.map(Into::into) }
}

fn clear(code: &str, day: Option<u32>) -> Event {
    Event::Clear { code: code.into(), day }
}

fn days(stages: &[(u32, DayStage)]) -> Event {
    Event::Days { stages: stages.iter().copied().collect() }
}

/// Runs `events` from `s` at `now`, keeping every effect.
fn run(s: Book, events: Vec<Event>, now: u64) -> (Book, Vec<Effect>) {
    events.into_iter().fold((s, Vec::new()), |(s, mut all), e| {
        let (s, fx) = step(&cfg(), s, e, now);
        all.extend(fx);
        (s, all)
    })
}

fn illegal(fx: &[Effect]) -> bool {
    fx.iter().any(|f| matches!(f, Effect::Illegal { .. }))
}

fn restart(s: &Book, now: u64) -> Book {
    let saved: Book = serde_json::from_slice(&serde_json::to_vec(s).unwrap()).unwrap();
    step(&cfg(), Book::default(), Event::Start { reloaded: saved, notes: vec![] }, now).0
}

#[test]
fn a_new_alert_is_logged_saved_and_served() {
    let (s, fx) = step(&cfg(), Book::default(), raise("NO_PEERS", AL3, None, "none"), 100);
    assert_eq!(
        fx,
        vec![Effect::Log { level: AL3, line: "alert AL3 NO_PEERS: none".into() }, Effect::Persist, Effect::Changed]
    );
    let v = view(&cfg(), &s, 100);
    assert_eq!(v.len(), 1);
    assert_eq!((v[0].raised_unix, v[0].needs_you), (100, Some(false)));
    assert_eq!(view(&cfg(), &s, 100 + 3600)[0].needs_you, Some(true), "NO_PEERS needs you after an hour");
}

#[test]
fn a_raise_again_keeps_the_first_time_and_saves_only_what_lasts() {
    let (s, _) = step(&cfg(), Book::default(), raise("NO_PEERS", AL3, None, "a"), 100);
    let (s, fx) = step(&cfg(), s, raise("NO_PEERS", AL3, None, "a"), 200);
    assert!(fx.is_empty());
    let (s, fx) = step(&cfg(), s, raise("NO_PEERS", AL3, None, "b"), 300);
    assert_eq!(fx, vec![Effect::Changed], "new words alone are not saved");
    assert_eq!((s.by_id["NO_PEERS"].raised_unix, s.by_id["NO_PEERS"].message.as_str()), (100, "b"));
}

/// L1(iii): a raise at a more urgent level raises the level, logs it again
/// and asks for a new acknowledgement; a less urgent one leaves it.
#[test]
fn a_record_level_only_rises() {
    let (s, _) = step(&cfg(), Book::default(), raise("SIGNER_STATE", AL2, Some(5), "report"), 1);
    let (mut s, _) = step(&cfg(), s, Event::Acknowledge { id: "SIGNER_STATE:5".into() }, 2);
    assert!(s.by_id["SIGNER_STATE:5"].acknowledged);
    let (s2, fx) = step(&cfg(), s.clone(), raise("SIGNER_STATE", AL1, Some(5), "double vote refused"), 3);
    let a = &s2.by_id["SIGNER_STATE:5"];
    assert_eq!((a.level, a.acknowledged, a.raised_unix), (AL1, false, 1));
    assert!(fx.contains(&Effect::Log { level: AL1, line: "alert AL1 SIGNER_STATE:5: double vote refused".into() }));
    assert!(fx.contains(&Effect::Persist));
    s = s2;
    let (s, _) = step(&cfg(), s, raise("SIGNER_STATE", AL2, Some(5), "again"), 4);
    assert_eq!(s.by_id["SIGNER_STATE:5"].level, AL1);
    assert_eq!(s.by_id["SIGNER_STATE:5"].message, "double vote refused", "the less urgent words don't replace it");
}

#[test]
fn a_condition_takes_the_level_its_owner_gives() {
    let (s, _) = step(&cfg(), Book::default(), raise("UPDATE_DEADLINE", AL2, None, "before Sun"), 1);
    let (s, fx) = step(&cfg(), s, raise("UPDATE_DEADLINE", AL4, None, "nothing to install yet"), 2);
    assert_eq!(s.by_id["UPDATE_DEADLINE"].level, AL4);
    assert!(!illegal(&fx));
}

/// L1(i): an alert that says it tries again ends when the attempt works.
#[test]
fn a_retry_ends_at_its_next_success() {
    let (s, _) = run(
        Book::default(),
        vec![raise("ROSTER", AL2, Some(5), "tries again"), raise("DATA_SOURCE", AL2, None, "no answer")],
        10,
    );
    assert!(table_needs_you(&served(&s.by_id["ROSTER:5"], 10 + DAY), 10 + DAY));
    let (s, fx) = run(s, vec![ok("ROSTER", Some(5), None), ok("DATA_SOURCE", None, None)], 20);
    assert!(view(&cfg(), &s, 20).is_empty(), "ended: no longer shown");
    assert!(!fx.contains(&Effect::Persist), "nothing saved until it has stayed quiet");
    let (s, fx) = step(&cfg(), s, ok("ROSTER", Some(5), None), 30);
    assert!(fx.is_empty(), "a success with nothing more to end is not illegal");
    let (s, _) = step(&cfg(), s, days(&[]), 20 + QUIET - 1);
    assert_eq!(s.by_id.len(), 2);
    let (s, fx) = step(&cfg(), s, days(&[]), 20 + QUIET);
    assert!(s.by_id.is_empty());
    assert!(fx.contains(&Effect::Cleared { level: AL2, line: "alert AL2 ROSTER:5 cleared".into() }));
    assert!(fx.contains(&Effect::Persist));
}

/// The fresh review: a failure that comes and goes is one alert. Within
/// the quiet time it comes back as it was, with no new line or save, and
/// keeps its first time, so "held for a day" can still be reached.
#[test]
fn a_failure_that_comes_and_goes_is_one_alert() {
    let (s, _) = step(&cfg(), Book::default(), raise("NODE", AL2, None, "error"), 10);
    let mut s = s;
    for t in 1..50u64 {
        let (x, fx) = step(&cfg(), s, ok("NODE", None, None), 10 + 600 * t);
        assert!(!fx.contains(&Effect::Persist), "{fx:?}");
        let (x, fx) = step(&cfg(), x, raise("NODE", AL2, None, "error"), 10 + 600 * t + 1);
        assert!(!fx.iter().any(|f| matches!(f, Effect::Log { .. } | Effect::Persist)), "{fx:?}");
        s = x;
    }
    // The same with a subject (a job's PANIC): no save either.
    let (mut s, _) = step(&cfg(), s, raise_about("PANIC", AL1, None, "lease"), 20);
    for t in 1..10u64 {
        let (x, fx1) = step(&cfg(), s, ok("PANIC", None, Some("lease")), 30 * t);
        let (x, fx2) = step(&cfg(), x, raise_about("PANIC", AL1, None, "lease"), 30 * t + 1);
        assert!(!fx1.iter().chain(&fx2).any(|f| matches!(f, Effect::Log { .. } | Effect::Persist)), "{fx1:?} {fx2:?}");
        s = x;
    }
    assert_eq!(s.by_id["NODE"].raised_unix, 10);
    assert!(table_needs_you(&served(&s.by_id["NODE"], 10 + DAY), 10 + DAY));
}

#[test]
fn a_retry_about_two_jobs_ends_when_both_have_worked() {
    let (s, _) = run(
        Book::default(),
        vec![raise_about("PANIC", AL1, None, "lease"), raise_about("PANIC", AL1, None, "timeline")],
        1,
    );
    let (s, _) = step(&cfg(), s, ok("PANIC", None, Some("poll")), 2);
    assert!(s.by_id.contains_key("PANIC"), "another job's success ends nothing");
    let (s, _) = step(&cfg(), s, ok("PANIC", None, Some("lease")), 3);
    assert!(s.by_id.contains_key("PANIC"));
    let (s, _) = step(&cfg(), s, ok("PANIC", None, Some("timeline")), 4);
    assert!(view(&cfg(), &s, 4).is_empty(), "both worked: ended");
}

#[test]
fn a_success_never_ends_a_record() {
    let (s, _) = step(&cfg(), Book::default(), raise("SIGNER_STATE", AL1, Some(5), "refused"), 1);
    let (s, fx) = step(&cfg(), s, ok("SIGNER_STATE", Some(5), Some("key")), 2);
    assert!(s.by_id.contains_key("SIGNER_STATE:5"));
    assert!(fx.is_empty());
}

#[test]
fn clearing_a_record_is_illegal_unless_it_has_a_clean_up() {
    let (s, _) =
        run(Book::default(), vec![raise("SPLIT", AL1, Some(5), "two roots"), raise("OFFLINE", AL3, Some(5), "off")], 1);
    let (s, fx) = step(&cfg(), s, clear("SPLIT", Some(5)), 2);
    assert!(s.by_id.contains_key("SPLIT:5"));
    assert_eq!(fx, vec![Effect::Illegal { from: "Record SPLIT:5".into(), event: "Clear".into() }]);
    let (s, fx) = step(&cfg(), s, clear("OFFLINE", Some(5)), 3);
    assert!(!s.by_id.contains_key("OFFLINE:5"));
    assert!(!illegal(&fx));
}

/// L1(iv) and the review's R1: a day's alerts end when the day moves past
/// their step, and CLOCK:day not before the signing window closes.
#[test]
fn a_day_alert_ends_when_its_day_moves_on() {
    let (s, _) = run(
        Book::default(),
        vec![
            raise("WAITING_WEIGHTS", AL3, Some(5), "w"),
            raise("CLOCK", AL2, Some(5), "c"),
            raise("ROSTER", AL2, Some(5), "r"),
            raise("SPLIT", AL1, Some(5), "s"),
        ],
        1,
    );
    let (s, _) = step(&cfg(), s, days(&[(5, DayStage::Waiting)]), 2);
    assert_eq!(s.by_id.len(), 4);
    let (s, _) = step(&cfg(), s, days(&[(5, DayStage::Signing)]), 3);
    assert!(!s.by_id.contains_key("WAITING_WEIGHTS:5"));
    assert!(s.by_id.contains_key("CLOCK:5"), "the sign step still runs");
    let (s, _) = step(&cfg(), s, days(&[(5, DayStage::Live)]), 4);
    assert!(!s.by_id.contains_key("CLOCK:5"));
    assert!(s.by_id.contains_key("ROSTER:5"));
    let (s, _) = step(&cfg(), s, days(&[(5, DayStage::Past)]), 5);
    assert!(s.by_id.contains_key("ROSTER:5"), "a certified day's roster may still be retried");
    let (s, _) = step(&cfg(), s, days(&[(5, DayStage::Gone)]), 6);
    assert_eq!(s.by_id.keys().collect::<Vec<_>>(), vec!["SPLIT:5"]);
}

/// L1(ii): a watcher's alert saved before a restart is not shown after it,
/// unless the new watcher raises it again; then it keeps its first time.
#[test]
fn a_restart_holds_what_its_owner_must_say_again() {
    let (s, _) = run(
        Book::default(),
        vec![
            raise("NO_MESH", AL3, None, "mesh"),
            raise("KEY_ELSEWHERE", AL1, None, "other computer"),
            raise("SPLIT", AL1, Some(5), "two roots"),
            raise("ROSTER", AL2, Some(5), "tries again"),
        ],
        1_000,
    );
    let s = restart(&s, 5_000);
    assert!(s.by_id["NO_MESH"].stale && s.by_id["ROSTER:5"].stale);
    assert!(!s.by_id["KEY_ELSEWHERE"].stale && !s.by_id["SPLIT:5"].stale);
    let shown: Vec<String> = view(&cfg(), &s, 5_000).into_iter().map(|a| a.id).collect();
    assert_eq!(shown, vec!["KEY_ELSEWHERE", "SPLIT:5"]);
    // The new process's owner raises ROSTER again: its first time stays.
    let (s, _) = step(&cfg(), s, raise("ROSTER", AL2, Some(5), "tries again"), 6_000);
    assert_eq!(s.by_id["ROSTER:5"].raised_unix, 1_000);
    assert!(!s.by_id["ROSTER:5"].stale);
    // NO_MESH is never raised again: it goes after the grace.
    let (s, _) = step(&cfg(), s, days(&[]), 5_000 + STALE_GRACE - 1);
    assert!(s.by_id.contains_key("NO_MESH"));
    let (s, fx) = step(&cfg(), s, days(&[]), 5_000 + STALE_GRACE);
    assert!(!s.by_id.contains_key("NO_MESH"));
    assert!(!fx.iter().any(|f| matches!(f, Effect::Cleared { .. })), "a hidden alert ends without a line");
}

/// A PANIC from before a restart about a job that never runs again: raised
/// again about another job, it ends with that one.
#[test]
fn a_revived_retry_is_about_what_raised_it_now() {
    let (s, _) = step(&cfg(), Book::default(), raise_about("PANIC", AL1, None, "lease"), 6_000);
    let s = restart(&s, 7_000);
    let (s, _) = step(&cfg(), s, raise_about("PANIC", AL1, None, "timeline"), 7_100);
    assert_eq!(s.by_id["PANIC"].raised_unix, 6_000, "its first time stays");
    let (s, _) = step(&cfg(), s, ok("PANIC", None, Some("timeline")), 7_200);
    assert!(view(&cfg(), &s, 7_200).is_empty(), "the lease's subject went with the restart");
}

/// L1(vi): a start's notes replace the earlier start's, dated now.
#[test]
fn the_start_notes_are_this_starts() {
    let note = |m: &str| Note { code: "STORE".into(), level: AL2, day: None, message: m.into() };
    let s = step(&cfg(), Book::default(), Event::Start { reloaded: Book::default(), notes: vec![note("old")] }, 10).0;
    let s = step(&cfg(), Book::default(), Event::Start { reloaded: s, notes: vec![] }, 20).0;
    assert!(s.by_id.is_empty(), "the earlier start's note goes");
    let s = step(&cfg(), Book::default(), Event::Start { reloaded: s, notes: vec![note("new")] }, 30).0;
    assert_eq!((s.by_id["STORE"].raised_unix, s.by_id["STORE"].message.as_str()), (30, "new"));
    // Two repairs in one start: both are said.
    let s = step(&cfg(), Book::default(), Event::Start { reloaded: s, notes: vec![note("one."), note("two.")] }, 40).0;
    assert_eq!(s.by_id["STORE"].message, "one. two.");
}

/// The display lane's ask: rc.10's report-only SIGNER_STATE and "holds no
/// TDH" NOT_GRANTED come back under their own codes.
#[test]
fn a_saved_rc10_book_is_migrated() {
    let rc10 = r#"{"by_id":{
        "SIGNER_STATE:20764":{"id":"SIGNER_STATE:20764","level":"AL2","code":"SIGNER_STATE","cycle_day":20764,
            "message":"This validator couldn't sign its daily report, so the report wasn't sent. (locked)","raised_unix":5,"acknowledged":false},
        "SIGNER_STATE:20765":{"id":"SIGNER_STATE:20765","level":"AL1","code":"SIGNER_STATE","cycle_day":20765,
            "message":"Key abcd didn't sign: it would have voted twice.","raised_unix":6,"acknowledged":false},
        "NOT_GRANTED:20763":{"id":"NOT_GRANTED:20763","level":"AL4","code":"NOT_GRANTED","cycle_day":20763,
            "message":"Key abcd's authorization came from 0x12, a wallet that holds no TDH, so it does not count.","raised_unix":7,"acknowledged":false},
        "STORE":{"id":"STORE","level":"AL2","code":"STORE","cycle_day":null,"message":"x","raised_unix":0,"acknowledged":false}}}"#;
    let mut saved: Book = serde_json::from_str(rc10).unwrap();
    // A code this release has no row for (rc.10's pages had words for it).
    let mut old = saved.by_id["STORE"].clone();
    old.id = "READS_MISSING:20760".into();
    old.code = "READS_MISSING".into();
    old.cycle_day = Some(20_760);
    saved.by_id.insert(old.id.clone(), old);
    let (s, fx) = step(&cfg(), Book::default(), Event::Start { reloaded: saved, notes: vec![] }, 100);
    let ids: Vec<&String> = s.by_id.keys().collect();
    assert_eq!(ids, vec!["NO_TDH:20763", "REPORT_UNSIGNED:20764", "SIGNER_STATE:20765"]);
    assert_eq!(s.by_id["REPORT_UNSIGNED:20764"].code, "REPORT_UNSIGNED");
    assert!(!illegal(&fx));
    // SIGNER_STATE at AL1 and a recent NO_TDH need the holder; the report doesn't.
    let needs = |code: &str| code == "SIGNER_STATE" || code == "NO_TDH";
    assert!(view(&cfg(), &s, 20_765 * DAY).iter().all(|a| a.needs_you == Some(needs(&a.code))));
}

#[test]
fn an_illegal_raise_is_kept_and_reported() {
    let (s, fx) = step(&cfg(), Book::default(), raise("READS_MISSING", AL2, Some(5), "x"), 1);
    assert!(s.by_id.contains_key("READS_MISSING:5"), "nothing is lost");
    assert_eq!(
        fx[0],
        Effect::Illegal {
            from: "absent READS_MISSING:5".into(),
            event: "Raise READS_MISSING at AL2 about day 5".into()
        }
    );
    let (_, fx) = step(&cfg(), s, raise("ROSTER", AL2, None, "no day"), 2);
    assert!(illegal(&fx));
    assert_eq!(view(&cfg(), &Book::default(), 0), vec![]);
}

#[test]
fn eviction_keeps_what_holds_now() {
    let small = Cfg { cap: 3, stale_grace: STALE_GRACE, quiet: QUIET };
    let mut s = Book::default();
    for e in [
        raise("NO_PEERS", AL3, None, "c"),
        raise("SPLIT", AL1, Some(1), "old"),
        raise("EVIDENCE", AL4, Some(2), "note"),
        raise("SPLIT", AL1, Some(3), "new"),
    ] {
        s = step(&small, s, e, 10).0;
    }
    let ids: Vec<&String> = s.by_id.keys().collect();
    assert_eq!(ids, vec!["NO_PEERS", "SPLIT:1", "SPLIT:3"], "the least urgent record went");
    for d in 4..8 {
        s = step(&small, s, raise("SPLIT", AL1, Some(d), "more"), 10 + u64::from(d)).0;
    }
    assert!(s.by_id.contains_key("NO_PEERS"), "a held condition goes last");
    assert_eq!(s.by_id.len(), 3);
}

#[test]
fn the_view_hides_acknowledged_and_stale_alerts() {
    let (s, _) = run(
        Book::default(),
        vec![raise("SPLIT", AL1, Some(5), "s"), raise("LOG", AL2, None, "disk"), raise("LIVE_GAP", AL3, Some(4), "g")],
        1,
    );
    let (s, _) = step(&cfg(), s, Event::Acknowledge { id: "SPLIT:5".into() }, 2);
    let v: Vec<String> = view(&cfg(), &s, 2).into_iter().map(|a| a.id).collect();
    assert_eq!(v, vec!["LOG", "LIVE_GAP:4"]);
    let every: Vec<String> = all(&cfg(), &s, 2).into_iter().map(|a| a.id).collect();
    assert_eq!(every, vec!["SPLIT:5", "LOG", "LIVE_GAP:4"]);
}

#[test]
fn the_book_reads_an_rc10_file_and_writes_it_back() {
    let rc10 = r#"{"by_id":{"CLOCK":{"id":"CLOCK","level":"AL2","code":"CLOCK","cycle_day":null,"message":"off","raised_unix":3,"acknowledged":true}}}"#;
    let b: Book = serde_json::from_str(rc10).unwrap();
    assert_eq!(b.by_id["CLOCK"].subjects, BTreeSet::new());
    let again = serde_json::to_string(&b).unwrap();
    assert!(again.contains(r#""stale":false"#) && !again.contains("subjects"));
}

// ------------------------------------------------- random event sequences

/// xorshift64*: the same sequences on every run and platform.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn pick<T: Clone>(&mut self, v: &[T]) -> T {
        v[(self.next() % v.len() as u64) as usize].clone()
    }
}

const CODES: [&str; 14] = [
    "NO_PEERS",
    "CLOCK",
    "PANIC",
    "ROSTER",
    "SIGNER_STATE",
    "WAITING_WEIGHTS",
    "SPLIT",
    "OFFLINE",
    "KEY_ELSEWHERE",
    "NO_MESH",
    "UPDATE_DEADLINE",
    "STORE",
    "NOT_GRANTED",
    "MADE_UP",
];

fn random_event(r: &mut Rng, s: &Book) -> Event {
    let code = r.pick(&CODES).to_string();
    let day = r.pick(&[None, Some(1u32), Some(2)]);
    let level = r.pick(&[AL1, AL2, AL3, AL4]);
    match r.next() % 9 {
        0..=2 => Event::Raise {
            code,
            level,
            day,
            subject: r.pick(&[None, Some("a".into()), Some("b".into())]),
            message: r.pick(&["x".into(), "y".into()]),
        },
        3 => Event::Clear { code, day },
        4 => Event::Succeeded { code, day, subject: r.pick(&[None, Some("a".into()), Some("b".into())]) },
        5 => Event::Days {
            stages: [1u32, 2]
                .into_iter()
                .map(|d| {
                    (d, r.pick(&[DayStage::Waiting, DayStage::Signing, DayStage::Live, DayStage::Past, DayStage::Gone]))
                })
                .collect(),
        },
        6 => Event::Acknowledge { id: s.by_id.keys().next().cloned().unwrap_or_default() },
        _ => Event::Start { reloaded: s.clone(), notes: vec![] },
    }
}

/// DESIGN.md 2.5's invariants 2-6, over 300 sequences of 60 events each.
#[test]
fn random_sequences_keep_the_invariants() {
    let small = Cfg { cap: 6, stale_grace: 200, quiet: 300 };
    // How often each case came up, so the test shows it tried them.
    let (mut records, mut illegal_seen, mut starts, mut revived) = (0u32, 0u32, 0u32, 0u32);
    for seed in 1..=300u64 {
        let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut s = Book::default();
        let mut now = 0u64;
        for _ in 0..60 {
            now += r.next() % 20;
            let e = random_event(&mut r, &s);
            let before = s.clone();
            let (after, fx) = step(&small, s, e.clone(), now);
            // 3. the cap.
            assert!(after.by_id.len() <= small.cap, "seed {seed}: {} alerts", after.by_id.len());
            records += u32::from(after.by_id.values().any(|a| row_of(a).is_some_and(|r| r.kind == Kind::Record)));
            illegal_seen += u32::from(illegal(&fx));
            starts += u32::from(matches!(e, Event::Start { .. }));
            revived += u32::from(
                matches!(&e, Event::Raise { code, day, .. } if before.by_id.get(&id_of(code, *day)).is_some_and(|b| b.stale)),
            );
            // 5. an illegal clear changes nothing.
            if illegal(&fx) && matches!(e, Event::Clear { .. }) {
                assert_eq!(before, after, "seed {seed}");
            }
            for (id, b) in &before.by_id {
                let is_record = row_of(b).is_some_and(|r| r.kind == Kind::Record);
                match after.by_id.get(id) {
                    // 2. a record's level never falls.
                    Some(a) if is_record && !b.stale => assert!(a.level <= b.level, "seed {seed}: {id} fell"),
                    // 2. a record goes only by eviction, its clean-up, or a start that migrates it.
                    None if is_record && !b.stale => {
                        let cleaned = matches!(&e, Event::Clear { .. }) && row_of(b).is_some_and(|r| r.clean_up);
                        let evicted = before.by_id.len() >= small.cap;
                        let migrated = matches!(&e, Event::Start { .. });
                        assert!(cleaned || evicted || migrated, "seed {seed}: {id} lost on {e:?}");
                    }
                    _ => {}
                }
            }
            // 4. a restart keeps every alert but this start's notes, with its first time.
            if let Event::Start { reloaded, .. } = &e {
                for (id, b) in &reloaded.by_id {
                    // This start's notes replace them; a code at a level or
                    // shape with no row can never end, so it goes.
                    if row_of(b).is_none_or(|r| r.kind == Kind::StartNote) {
                        continue;
                    }
                    let mut m = b.clone();
                    migrate(&mut m);
                    let kept = after.by_id.get(&m.id);
                    assert!(
                        kept.is_some_and(|a| a.raised_unix == b.raised_unix),
                        "seed {seed}: {id} lost at the restart"
                    );
                }
            }
            // 6. nothing stale or acknowledged is served as needing you.
            for a in all(&small, &after, now) {
                let held = &after.by_id[&a.id];
                assert!(!held.stale);
                if held.acknowledged {
                    assert_eq!(a.needs_you, Some(false));
                }
            }
            s = after;
        }
    }
    assert!(
        records > 1000 && illegal_seen > 500 && starts > 500 && revived > 10,
        "{records} {illegal_seen} {starts} {revived}"
    );
}
