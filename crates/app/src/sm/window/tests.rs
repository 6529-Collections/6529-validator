use super::*;

fn cfg() -> Cfg {
    Cfg::default()
}

fn look(service: Service, answered: bool, taken: u64) -> Look {
    Look { taken, service, answered, miss: None, run: Some(1), paused: false, progress: None }
}

fn running(taken: u64) -> Look {
    look(Service::Running, true, taken)
}

/// An app with its window open on the page, signed in to run 1.
fn on_the_page() -> State {
    let mut s = State::new(false);
    s = step(&cfg(), s, Event::Opened(1), 0).0;
    s = step(&cfg(), s, Event::Poll(running(0), None), 0).0;
    assert!(matches!(s.sign_in, SignIn::Minting { seq: 1, .. }), "{:?}", s.sign_in);
    let (s, fx) = step(&cfg(), s, Event::Login(1, Ok("http://127.0.0.1:7655".into())), 10);
    assert_eq!(fx, vec![Effect::LoadPage(1, "/login".into())]);
    assert_eq!(s.shown, Shown::Page);
    s
}

fn word(w: &str) -> Event {
    Event::Word(w.into(), None)
}

fn jobs(fx: &[Effect]) -> Vec<Job> {
    fx.iter()
        .filter_map(|f| match f {
            Effect::RunJob(_, j) => Some(*j),
            _ => None,
        })
        .collect()
}

fn shown_screen(s: &State) -> Option<Screen> {
    match &s.shown {
        Shown::Screen(x) => Some(x.clone()),
        _ => None,
    }
}

/// Inventory A1: a second press while a job runs used to pin its screen and
/// drop the job, so the screen stayed for good. Now nothing changes, the
/// log says so, and the screens say what still runs.
#[test]
fn a_second_press_while_a_job_runs_changes_nothing() {
    let s = on_the_page();
    let (s, fx) = step(&cfg(), s, Event::Menu(Item::Service, None), 20);
    assert_eq!(s.pin, Some(Pin::ConfirmStop));
    assert!(fx.contains(&Effect::OpenWindow(Why::MenuStop)));
    let (s, fx) = step(&cfg(), s, word("stop"), 30);
    assert_eq!(jobs(&fx), vec![Job::Service(Action::Stop)]);
    assert_eq!(shown_screen(&s), Some(Screen::Stopping));
    let (s, fx) = step(&cfg(), s, word("restart"), 40);
    assert!(jobs(&fx).is_empty());
    assert!(fx.iter().any(|f| matches!(f, Effect::Log(l) if l.contains("nothing done"))));
    assert_eq!(view(&cfg(), &s, 40).busy, Some("stopping the validator service"));
    assert!(!fx.iter().any(|f| matches!(f, Effect::ShowScreen(_))), "Stopping says it already: not loaded again");
    // The Stop's own Pause, pressed meanwhile, is refused too (it used to
    // leave the screen and drop the Pause).
    let (s, fx) = step(&cfg(), s, word("pause"), 41);
    assert!(jobs(&fx).is_empty());
    assert_eq!(shown_screen(&s), Some(Screen::Stopping));
    // The Stop ends: its screen stays until a look taken after it.
    let id = s.job.as_ref().unwrap().id;
    let (s, _) = step(&cfg(), s, Event::JobDone(id, Ok(())), 50);
    assert_eq!(view(&cfg(), &s, 50).want, Shown::Screen(Screen::Stopping));
    let (s, _) = step(&cfg(), s, Event::Poll(running(45), None), 55);
    assert_eq!(view(&cfg(), &s, 55).want, Shown::Screen(Screen::Stopping), "a look from before the Stop's end");
    let (s, _) = step(&cfg(), s, Event::Poll(look(Service::Stopped, false, 60), None), 60);
    assert_eq!(shown_screen(&s), Some(Screen::Stopped));
    assert_eq!(view(&cfg(), &s, 60).busy, None);
}

/// Inventory A1: the end of a Stop used to unpin whatever was pinned at the
/// next look, so a Log opened meanwhile closed.
#[test]
fn a_jobs_end_leaves_the_holders_screen() {
    let s = on_the_page();
    let (s, _) = step(&cfg(), s, Event::Menu(Item::Service, None), 20);
    let (s, _) = step(&cfg(), s, word("stop"), 30);
    let (s, _) = step(&cfg(), s, Event::Menu(Item::Log, None), 35);
    assert_eq!(shown_screen(&s), Some(Screen::Log));
    let id = s.job.as_ref().unwrap().id;
    let (s, _) = step(&cfg(), s, Event::JobDone(id, Ok(())), 40);
    let (s, _) = step(&cfg(), s, Event::Poll(look(Service::Stopped, false, 45), None), 45);
    assert_eq!(shown_screen(&s), Some(Screen::Log), "the Log stays");
    let (s, _) = step(&cfg(), s, word("back"), 50);
    assert_eq!(shown_screen(&s), Some(Screen::Stopped));
}

/// Inventory A1: Starting used to stay 180 s whatever the service did.
#[test]
fn starting_ends_when_the_service_stops_or_the_start_fails() {
    let mut s = State::new(false);
    s = step(&cfg(), s, Event::Opened(1), 0).0;
    s = step(&cfg(), s, Event::Poll(look(Service::Stopped, false, 0), None), 0).0;
    let (s, fx) = step(&cfg(), s, Event::Menu(Item::Service, None), 10);
    assert_eq!(jobs(&fx), vec![Job::Service(Action::Start)]);
    let id = s.job.as_ref().unwrap().id;
    let (s, _) = step(&cfg(), s, Event::JobDone(id, Ok(())), 20);
    // A look begun before the job's end still reads Stopped: not the end.
    let (s1, _) = step(&cfg(), s.clone(), Event::Poll(look(Service::Stopped, false, 15), None), 25);
    assert_eq!(shown_screen(&s1), Some(Screen::Starting));
    // One begun after it: the start didn't take.
    let (s2, _) = step(&cfg(), s.clone(), Event::Poll(look(Service::Stopped, false, 30), None), 30);
    assert_eq!(shown_screen(&s2), Some(Screen::Stopped));
    // This run failed (its progress file is newer than the press).
    let mut failed = look(Service::Running, false, 30);
    failed.progress = Some(ProgressLook { started_unix_ms: 1, failed: true, ..ProgressLook::default() });
    let (s3, _) = step(&cfg(), s.clone(), Event::Poll(failed, None), 30);
    assert_eq!(s3.after_start, None, "the start's own wait ends; the service's state says the rest");
    // At 180 s the usual screens come back.
    let (s4, _) = step(&cfg(), s, Event::Poll(look(Service::Running, false, 30), None), 20 + 180_001);
    assert_eq!(s4.after_start, None);
}

/// A run that failed before the press is the old news on the NotRunning
/// screen, not this start's failure.
#[test]
fn an_earlier_runs_failure_doesnt_end_starting() {
    let mut s = State::new(false);
    s = step(&cfg(), s, Event::Opened(1), 0).0;
    let mut old = look(Service::Down, false, 0);
    old.progress = Some(ProgressLook { started_unix_ms: 5_000, failed: true, ..ProgressLook::default() });
    s = step(&cfg(), s, Event::Poll(old.clone(), None), 0).0;
    let (s, _) = step(&cfg(), s, word("start"), 10);
    let id = s.job.as_ref().unwrap().id;
    let (s, _) = step(&cfg(), s, Event::JobDone(id, Ok(())), 20);
    let mut again = old;
    again.service = Service::Running;
    again.taken = 30;
    let (s, _) = step(&cfg(), s, Event::Poll(again, None), 30);
    assert_eq!(shown_screen(&s), Some(Screen::Starting));
}

/// Inventory A1: a sign-in that failed used to be tried again at every
/// look, each one a login token on the node.
#[test]
fn a_failed_sign_in_waits_longer_each_time_and_then_says_why() {
    let mut s = State::new(false);
    s = step(&cfg(), s, Event::Opened(1), 0).0;
    s = step(&cfg(), s, Event::Poll(running(0), None), 0).0;
    let mut now = 0;
    let mut mints = vec![];
    for _ in 0..6 {
        let SignIn::Minting { seq, .. } = s.sign_in else { panic!("{:?}", s.sign_in) };
        let (next, _) = step(&cfg(), s, Event::Login(seq, Err((MissKind::Other, "refused".into()))), now);
        s = next;
        let SignIn::Failed { retry_at, .. } = s.sign_in else { panic!() };
        // Looks every 4 s until the retry is due: no mint before it.
        while now + 4_000 < retry_at {
            now += 4_000;
            let (next, fx) = step(&cfg(), s, Event::Poll(running(now), None), now);
            assert!(!fx.iter().any(|f| matches!(f, Effect::Mint(_))));
            s = next;
        }
        now = retry_at;
        let (next, fx) = step(&cfg(), s, Event::Poll(running(now), None), now);
        assert!(fx.iter().any(|f| matches!(f, Effect::Mint(_))));
        mints.push(now);
        s = next;
    }
    let gaps: Vec<u64> = mints.windows(2).map(|w| w[1] - w[0]).collect();
    assert_eq!(gaps, vec![8_000, 16_000, 32_000, 60_000, 60_000]);
    assert!(matches!(shown_screen(&s), Some(Screen::Error(e)) if e.contains("refused")));
    // It works at last: the page.
    let SignIn::Minting { seq, .. } = s.sign_in else { panic!() };
    let (s, fx) = step(&cfg(), s, Event::Login(seq, Ok("http://127.0.0.1:7655".into())), now + 1);
    assert!(fx.iter().any(|f| matches!(f, Effect::LoadPage(..))));
    assert_eq!(s.shown, Shown::Page);
}

/// Inventory A6: answers are matched by number. One that failed and was
/// tried again is answered late: only the newer one loads.
#[test]
fn a_sign_in_answer_is_matched_by_its_number() {
    let mut s = State::new(false);
    s = step(&cfg(), s, Event::Opened(1), 0).0;
    s = step(&cfg(), s, Event::Poll(running(0), None), 0).0;
    assert!(matches!(s.sign_in, SignIn::Minting { seq: 1, .. }));
    // The web view failed meanwhile and the window was closed and opened:
    // sign-in 1 still runs, and serves it.
    s = step(&cfg(), s, Event::Login(1, Err((MissKind::Other, "x".into()))), 1).0;
    s = step(&cfg(), s, Event::Poll(running(4_001), None), 4_001).0;
    assert!(matches!(s.sign_in, SignIn::Minting { seq: 2, .. }), "{:?}", s.sign_in);
    let (s, fx) = step(&cfg(), s, Event::Login(1, Ok("http://127.0.0.1:7655".into())), 4_002);
    assert!(!fx.iter().any(|f| matches!(f, Effect::LoadPage(..))), "the earlier sign-in's: {fx:?}");
    let (_, fx) = step(&cfg(), s, Event::Login(2, Ok("http://127.0.0.1:7655".into())), 4_003);
    assert_eq!(fx, vec![Effect::LoadPage(2, "/login".into())]);
}

/// The review: the page signs in again where it was when it was left,
/// not where an old visit to the log left it.
#[test]
fn the_page_signs_in_again_where_it_was_left() {
    let s = on_the_page();
    let (s, _) = step(&cfg(), s, Event::Menu(Item::Log, Some("http://127.0.0.1:7655/keys".into())), 20);
    let (s, _) = step(&cfg(), s, word("back"), 30);
    let SignIn::Minting { seq, .. } = s.sign_in else { panic!() };
    let (s, fx) = step(&cfg(), s, Event::Login(seq, Ok("http://127.0.0.1:7655".into())), 40);
    assert_eq!(fx, vec![Effect::LoadPage(seq, "/login?next=/keys".into())]);
    // The page answers; the holder goes on to /days.
    let (s, _) = step(&cfg(), s, Event::Poll(running(50), Some("http://127.0.0.1:7655/days".into())), 50);
    assert_eq!(s.reopen, None);
    // Hours later a Stop: the window leaves the page from /days.
    let (s, _) = step(&cfg(), s, Event::Menu(Item::Service, None), 60);
    assert_eq!(s.reopen.as_deref(), Some("http://127.0.0.1:7655/days"));
}

/// The review: on macOS the failed web view is kept and loads again: what
/// the window wants is drawn into it ("The page stopped" was left blank).
#[test]
fn a_reused_web_view_draws_what_the_window_wants() {
    let s = on_the_page();
    let (s, _) = step(&cfg(), s, Event::PageFailed(Mend::Stopped, None), 20);
    let (_, fx) = step(&cfg(), s, Event::Reused(1), 21);
    assert!(fx.contains(&Effect::ShowScreen(Screen::PageStopped)), "{fx:?}");
}

/// The review: a sign-in that failed for one run starts over for the next.
#[test]
fn a_new_run_starts_a_failed_sign_in_over() {
    let mut s = State::new(false);
    s = step(&cfg(), s, Event::Opened(1), 0).0;
    s = step(&cfg(), s, Event::Poll(running(0), None), 0).0;
    let (s, _) = step(&cfg(), s, Event::Login(1, Err((MissKind::Other, "refused".into()))), 1);
    assert!(matches!(s.sign_in, SignIn::Failed { tries: 1, .. }));
    let mut l = running(2);
    l.run = Some(2);
    let (s, fx) = step(&cfg(), s, Event::Poll(l, None), 2);
    assert!(fx.iter().any(|f| matches!(f, Effect::Mint(_))), "no wait for the old run's back-off: {fx:?}");
    assert!(matches!(s.sign_in, SignIn::Minting { failures: 0, .. }));
}

/// The review: no second Start is offered between a Start's end and the
/// page's answer.
#[test]
fn no_second_start_right_after_one_worked() {
    let mut s = State::new(false);
    s = step(&cfg(), s, Event::Opened(1), 0).0;
    s = step(&cfg(), s, Event::Poll(look(Service::Stopped, false, 0), None), 0).0;
    let (s, _) = step(&cfg(), s, Event::Menu(Item::Service, None), 1);
    let id = s.job.as_ref().unwrap().id;
    let (s, _) = step(&cfg(), s, Event::JobDone(id, Ok(())), 2);
    assert!(!view(&cfg(), &s, 2).menu.service_enabled);
    // A look taken after the Start: Stop is offered again, though the page
    // hasn't answered yet (a start that sticks can still be stopped).
    let (s, _) = step(&cfg(), s, Event::Poll(look(Service::Running, false, 3), None), 3);
    assert!(view(&cfg(), &s, 3).menu.service_enabled);
}

/// The review: OK on the sign-in's error tries again at once, and the
/// screen comes back only if that try fails too.
#[test]
fn ok_on_the_sign_in_error_tries_again() {
    let mut s = State::new(false);
    s = step(&cfg(), s, Event::Opened(1), 0).0;
    s = step(&cfg(), s, Event::Poll(running(0), None), 0).0;
    let mut now = 0;
    for _ in 0..5 {
        let SignIn::Minting { seq, .. } = s.sign_in else { panic!("{:?}", s.sign_in) };
        s = step(&cfg(), s, Event::Login(seq, Err((MissKind::Other, "refused".into()))), now).0;
        let SignIn::Failed { retry_at, .. } = s.sign_in else { panic!() };
        now = retry_at;
        s = step(&cfg(), s, Event::Poll(running(now), None), now).0;
    }
    assert!(matches!(shown_screen(&s), Some(Screen::Error(_))));
    let (s, fx) = step(&cfg(), s, word("cancel"), now + 1);
    assert!(!matches!(shown_screen(&s), Some(Screen::Error(_))), "{fx:?}");
}

/// The review: closing the window during a sign-in doesn't start a second
/// one when it opens again: the first one's answer serves it.
#[test]
fn a_sign_in_goes_on_across_a_close() {
    let mut s = State::new(false);
    s = step(&cfg(), s, Event::Opened(1), 0).0;
    s = step(&cfg(), s, Event::Poll(running(0), None), 0).0;
    s = step(&cfg(), s, Event::CloseButton, 5).0;
    let (s, fx) = step(&cfg(), s, Event::Opened(2), 6);
    assert!(!fx.iter().any(|f| matches!(f, Effect::Mint(_))), "{fx:?}");
    let (_, fx) = step(&cfg(), s, Event::Login(1, Ok("http://127.0.0.1:7655".into())), 7);
    assert!(fx.iter().any(|f| matches!(f, Effect::LoadPage(1, _))), "{fx:?}");
}

/// The review: a rebuilt web view draws once, when it is there.
#[test]
fn a_rebuilt_web_view_draws_once() {
    let s = on_the_page();
    let (s, fx) = step(&cfg(), s, Event::PageFailed(Mend::Rebuild, None), 20);
    assert_eq!(fx, vec![Effect::Rebuild], "nothing drawn into the old one");
    let (_, fx) = step(&cfg(), s, Event::Opened(2), 21);
    assert_eq!(fx.iter().filter(|f| matches!(f, Effect::Mint(_) | Effect::ShowScreen(_))).count(), 1, "{fx:?}");
}

#[test]
fn a_late_sign_in_answer_is_not_used() {
    let s = on_the_page();
    let (s, fx) = step(&cfg(), s, Event::Login(1, Ok("http://127.0.0.1:7655".into())), 20);
    assert!(!fx.iter().any(|f| matches!(f, Effect::LoadPage(..))));
    assert_eq!(s.shown, Shown::Page);
}

/// A new run of the validator: the window signs in again, on the same page.
#[test]
fn a_new_run_signs_in_again_on_the_same_page() {
    let s = on_the_page();
    let mut l = running(20);
    l.run = Some(2);
    let (s, fx) = step(&cfg(), s, Event::Poll(l, Some("http://127.0.0.1:7655/keys".into())), 20);
    assert!(fx.contains(&Effect::Mint(2)));
    let (_, fx) = step(&cfg(), s, Event::Login(2, Ok("http://127.0.0.1:7655".into())), 30);
    assert_eq!(fx, vec![Effect::LoadPage(2, "/login?next=/keys".into())]);
}

/// Inventory A4: leaving "The page stopped" by Log, Back or an error used
/// to keep the mender stopped, so the next single failure closed the window.
#[test]
fn leaving_the_page_stopped_resets_the_mender() {
    let s = on_the_page();
    let (s, fx) = step(&cfg(), s, Event::PageFailed(Mend::Stopped, None), 20);
    assert_eq!(s.pin, Some(Pin::PageStopped));
    assert!(fx.contains(&Effect::Rebuild));
    let (s, fx) = step(&cfg(), s, Event::Menu(Item::Log, None), 30);
    assert!(fx.contains(&Effect::ResetMender));
    assert_eq!(s.pin, Some(Pin::Log));
    let (_, fx) = step(&cfg(), s, word("back"), 40);
    assert!(!fx.contains(&Effect::ResetMender), "only leaving The page stopped resets it");
}

#[test]
fn every_holders_screen_goes_with_the_window() {
    let s = on_the_page();
    let (s, _) = step(&cfg(), s, Event::BrowserLink(Err("not running".into())), 20);
    assert!(matches!(s.pin, Some(Pin::Error(_))));
    let (s, fx) = step(&cfg(), s, Event::CloseButton, 30);
    assert_eq!(s.pin, None);
    assert!(fx.contains(&Effect::CloseWindow(Why::CloseButton)));
}

/// rc.10's first-close notice: once, on the close button only.
#[test]
fn the_first_close_says_once_that_the_validator_runs_on() {
    let s = on_the_page();
    let (s, fx) = step(&cfg(), s, Event::CloseButton, 20);
    assert!(fx.contains(&Effect::TellBackground));
    let (s, _) = step(&cfg(), s, Event::Opened(2), 30);
    let (_, fx) = step(&cfg(), s, Event::CloseButton, 40);
    assert!(!fx.contains(&Effect::TellBackground));
    // Never on Quit, nor when the page failed.
    let s = on_the_page();
    let (s, _) = step(&cfg(), s, Event::Menu(Item::Quit, None), 20);
    let (_, fx) = step(&cfg(), s, Event::CloseButton, 30);
    assert!(!fx.contains(&Effect::TellBackground));
    let (_, fx) = step(&cfg(), on_the_page(), Event::PageFailed(Mend::Close, None), 20);
    assert!(!fx.contains(&Effect::TellBackground));
    // Told in an earlier run of the app: never again.
    let s = State { told_background: true, ..on_the_page() };
    let (_, fx) = step(&cfg(), s, Event::CloseButton, 20);
    assert!(!fx.contains(&Effect::TellBackground));
}

/// Inventory A2: a permission prompt nobody answers no longer blocks
/// every later press.
#[test]
fn a_job_with_no_answer_is_given_up_after_ten_minutes() {
    let s = on_the_page();
    let (s, _) = step(&cfg(), s, word("restart"), 20);
    let id = s.job.as_ref().unwrap().id;
    let (s, _) = step(&cfg(), s, Event::Poll(running(20 + 599_999), None), 20 + 599_999);
    assert!(s.job.is_some());
    let (s, fx) = step(&cfg(), s, Event::Poll(running(20 + 600_000), None), 20 + 600_000);
    assert!(s.job.is_none());
    assert!(matches!(s.pin, Some(Pin::GivenUp { job: Job::Service(Action::Restart), minutes: 10, .. })));
    assert!(
        matches!(shown_screen(&s), Some(Screen::NoAnswer(w)) if w.contains("10 minutes")),
        "not a failure: the outcome isn't known"
    );
    assert!(fx.contains(&Effect::OpenWindow(Why::Failed)));
    let (s, fx) = step(&cfg(), s, Event::JobDone(id, Ok(())), 700_000);
    assert!(fx.contains(&Effect::Poke));
    assert!(!fx.iter().any(|f| matches!(f, Effect::Illegal(..))));
    assert_eq!(s.pin, None, "the late answer is what happened: the screen that waited for it goes");
    assert!(s.after_start.is_some(), "a Restart that worked late waits for its page like one in time");
    let (_, fx) = step(&cfg(), s, word("restart"), 700_001);
    assert_eq!(jobs(&fx), vec![Job::Service(Action::Restart)], "the next press is taken");
}

/// The review: a job's end, a refused press or a browser link never load
/// the Log view or a report again (a comment typed in it would go).
#[test]
fn the_log_and_a_report_are_never_loaded_again_behind_the_holder() {
    let s = on_the_page();
    let (s, _) = step(&cfg(), s, Event::Menu(Item::Pause, None), 20);
    let id = s.job.as_ref().unwrap().id;
    let (s, fx) = step(&cfg(), s, Event::ShowReport("the report".into(), None), 25);
    assert!(fx.contains(&Effect::ShowScreen(Screen::Report("the report".into()))));
    let (s, fx) = step(&cfg(), s, Event::Menu(Item::Pause, None), 26);
    assert!(!fx.iter().any(|f| matches!(f, Effect::ShowScreen(_))), "refused: {fx:?}");
    let (s, fx) = step(&cfg(), s, Event::BrowserLink(Ok(())), 27);
    assert!(!fx.iter().any(|f| matches!(f, Effect::ShowScreen(_))), "a link: {fx:?}");
    let (_, fx) = step(&cfg(), s, Event::JobDone(id, Ok(())), 30);
    assert!(!fx.iter().any(|f| matches!(f, Effect::ShowScreen(_))), "the job's end: {fx:?}");
}

/// The review: within the page's patience a look may miss; a sign-in that
/// answers then is still used.
#[test]
fn a_sign_in_answer_within_the_pages_patience_is_used() {
    let mut s = on_the_page();
    let mut l = running(20);
    l.run = Some(2);
    s = step(&cfg(), s, Event::Poll(l, None), 20).0;
    let SignIn::Minting { seq, .. } = s.sign_in else { panic!("{:?}", s.sign_in) };
    s = step(&cfg(), s, Event::Poll(look(Service::Running, false, 25), None), 25).0;
    let (_, fx) = step(&cfg(), s, Event::Login(seq, Ok("http://127.0.0.1:7655".into())), 30);
    assert!(fx.iter().any(|f| matches!(f, Effect::LoadPage(..))), "{fx:?}");
}

/// Inventory A2: a stop under way used to read as Starting.
#[test]
fn a_stop_under_way_shows_as_stopping() {
    let s = on_the_page();
    let t = 20 + 10_001;
    let (s, _) = step(&cfg(), s, Event::Poll(look(Service::Stopping, false, t), None), t);
    assert_eq!(shown_screen(&s), Some(Screen::Stopping));
    assert!(!view(&cfg(), &s, t).menu.service_enabled, "no Stop while it stops");
    // A stop that hangs: the screen with Restart and the log, and Stop again.
    let later = t + 30_000;
    let (s, _) = step(&cfg(), s, Event::Poll(look(Service::Stopping, false, later), None), later);
    assert_eq!(shown_screen(&s), Some(Screen::NotAnswering));
    assert!(view(&cfg(), &s, later).menu.service_enabled);
}

/// The review: Start from the tray clears the holder's old screen, and
/// the window opens before the job asks for permission.
#[test]
fn start_from_the_tray_opens_the_window_first_and_clears_the_old_screen() {
    let mut s = State::new(false);
    s = step(&cfg(), s, Event::Opened(1), 0).0;
    s = step(&cfg(), s, Event::Poll(look(Service::Stopped, false, 0), None), 0).0;
    s = step(&cfg(), s, Event::PrepareFailed("no".into()), 1).0;
    let (s, fx) = step(&cfg(), s, Event::Menu(Item::Service, None), 10);
    let open = fx.iter().position(|f| *f == Effect::OpenWindow(Why::StartValidator)).unwrap();
    let run = fx.iter().position(|f| matches!(f, Effect::RunJob(..))).unwrap();
    assert!(open < run, "{fx:?}");
    assert_eq!(s.pin, None);
    assert_eq!(shown_screen(&s), Some(Screen::Starting));
}

/// The review: a sign-in that answers after the window moved to another
/// screen loads nothing, and keeps the page's address for later.
#[test]
fn a_sign_in_answer_after_the_window_moved_on_loads_nothing() {
    let mut s = on_the_page();
    let mut l = running(20);
    l.run = Some(2);
    s = step(&cfg(), s, Event::Poll(l, Some("http://127.0.0.1:7655/keys".into())), 20).0;
    let SignIn::Minting { seq, .. } = s.sign_in else { panic!("{:?}", s.sign_in) };
    s = step(&cfg(), s, Event::Menu(Item::Log, None), 25).0;
    let (s, fx) = step(&cfg(), s, Event::Login(seq, Ok("http://127.0.0.1:7655".into())), 30);
    assert!(!fx.iter().any(|f| matches!(f, Effect::LoadPage(..))), "{fx:?}");
    assert_eq!(s.reopen.as_deref(), Some("http://127.0.0.1:7655/keys"));
    // Back: the page again, on the same address.
    let (s, fx) = step(&cfg(), s, word("back"), 40);
    let SignIn::Minting { seq, .. } = s.sign_in else { panic!("{fx:?}") };
    let (_, fx) = step(&cfg(), s, Event::Login(seq, Ok("http://127.0.0.1:7655".into())), 50);
    assert_eq!(fx, vec![Effect::LoadPage(seq, "/login?next=/keys".into())]);
}

/// The review: after Open in your browser, "The page stopped" comes back
/// with its buttons on.
#[test]
fn the_page_stopped_comes_back_after_open_in_your_browser() {
    let s = on_the_page();
    let (s, _) = step(&cfg(), s, Event::PageFailed(Mend::Stopped, None), 20);
    let (s, _) = step(&cfg(), s, Event::Opened(2), 21);
    assert_eq!(shown_screen(&s), Some(Screen::PageStopped));
    let (_, fx) = step(&cfg(), s, Event::BrowserLink(Ok(())), 30);
    assert!(fx.contains(&Effect::ShowScreen(Screen::PageStopped)), "{fx:?}");
}

#[test]
fn an_answer_for_no_job_is_illegal() {
    let (_, fx) = step(&cfg(), on_the_page(), Event::JobDone(42, Ok(())), 20);
    assert!(matches!(&fx[0], Effect::Illegal(_, e) if e == "JobDone(42)"));
}

/// macOS: the first run's preparation used to come back as a Start's
/// answer with no Start running.
#[test]
fn a_failed_preparation_says_why() {
    let (s, fx) = step(&cfg(), State::new(false), Event::PrepareFailed("needs your permission".into()), 0);
    assert_eq!(s.pin, Some(Pin::Failed(Action::Start, "needs your permission".into())));
    assert!(fx.contains(&Effect::OpenWindow(Why::Failed)));
}

#[test]
fn the_menu_follows_the_job_and_the_page() {
    let s = on_the_page();
    let v = view(&cfg(), &s, 20);
    assert!(v.menu.pause_enabled && v.menu.service_enabled && v.menu.browser_enabled);
    let (s, _) = step(&cfg(), s, Event::Menu(Item::Pause, None), 20);
    let v = view(&cfg(), &s, 20);
    assert!(!v.menu.pause_enabled && !v.menu.service_enabled);
    assert_eq!(v.busy, Some("pausing signing"));
    assert_eq!(busy_note("pausing signing"), "The app is still pausing signing. Try again when it's done.");
}

/// Pause's answer didn't arrive: the screens say it may have gone through
/// and the app is checking, in place of the busy note, until the job ends.
/// A pause the check found done ends with no error screen; one it didn't
/// find ends with its words.
#[test]
fn a_lost_answer_says_checking_until_the_job_ends() {
    let s = on_the_page();
    let (s, fx) = step(&cfg(), s, Event::Menu(Item::Pause, None), 20);
    let id = match fx.iter().find(|f| matches!(f, Effect::RunJob(..))) {
        Some(Effect::RunJob(id, Job::Pause)) => *id,
        other => panic!("{other:?}"),
    };
    assert_eq!(view(&cfg(), &s, 20).checking, None);
    let (s, fx) = step(&cfg(), s, Event::JobChecking(id), 30);
    let note = "The validator's answer to Pause signing didn't arrive. It may have gone through; checking.";
    assert_eq!(view(&cfg(), &s, 30).checking, Some(note));
    assert_eq!(view(&cfg(), &s, 30).busy, Some("pausing signing"));
    assert_eq!(fx, vec![Effect::Log(format!("window: pausing signing: {note}"))]);
    // Found done: no error.
    let (done, fx) = step(&cfg(), s.clone(), Event::JobDone(id, Ok(())), 40);
    assert_eq!(view(&cfg(), &done, 40).checking, None);
    assert_eq!(done.pin, None);
    assert!(!fx.iter().any(|f| matches!(f, Effect::OpenWindow(_))), "{fx:?}");
    // Not found: its words on the error screen.
    let why = "The validator's answer to Pause signing didn't arrive, and its status still shows signing on. Press \
               Pause signing again.";
    let (failed, _) = step(&cfg(), s, Event::JobDone(id, Err(why.into())), 40);
    assert_eq!(failed.pin, Some(Pin::Error(why.into())));
    // A check for no job is a move the machine has no row for.
    let (_, fx) = step(&cfg(), failed, Event::JobChecking(id), 50);
    assert!(matches!(&fx[0], Effect::Illegal(_, e) if e == &format!("JobChecking({id})")), "{fx:?}");
}

// ------------------------------------------------- random event sequences

/// The owner, 9 Nov 2026: the Log screen's bar has the page's tabs. A tab
/// opens its page in this window, signed in as the app, while the page
/// answers: the Log goes, as with Back, and the sign-in opens that page.
#[test]
fn a_tab_on_the_log_opens_its_page() {
    let s = on_the_page();
    let (s, _) = step(&cfg(), s, Event::Menu(Item::Log, Some("http://127.0.0.1:7655/keys".into())), 20);
    assert_eq!(shown_screen(&s), Some(Screen::Log));
    assert_eq!(view(&cfg(), &s, 20).page_down, None, "the page answers");
    let (s, fx) = step(&cfg(), s, word("open\n/network"), 30);
    assert_eq!(s.pin, None);
    assert!(fx.iter().any(|f| matches!(f, Effect::Log(l) if l == "window: /network pressed on Log, no job")), "{fx:?}");
    let SignIn::Minting { seq, .. } = s.sign_in else { panic!("{:?}", s.sign_in) };
    let (s, fx) = step(&cfg(), s, Event::Login(seq, Ok("http://127.0.0.1:7655".into())), 40);
    assert_eq!(fx, vec![Effect::LoadPage(seq, "/login?next=/network".into())], "the tab's page, not /keys");
    assert_eq!(s.shown, Shown::Page);
    assert_eq!(s.open_at, None);
    // a load that fails signs in on the same page
    assert_eq!(s.reopen.as_deref(), Some("http://127.0.0.1:7655/network"));
    // Today is the page's own start; How TDH is computed, its own page
    for (path, login) in
        [("/", "/login"), ("/help/tdh", "/login?next=/help/tdh"), ("/certificate", "/login?next=/certificate")]
    {
        let (s, _) = step(&cfg(), s.clone(), Event::ShowReport("r".into(), None), 50);
        let (s, _) = step(&cfg(), s, word(&format!("open\n{path}")), 60);
        let SignIn::Minting { seq, .. } = s.sign_in else { panic!() };
        let (_, fx) = step(&cfg(), s, Event::Login(seq, Ok("http://127.0.0.1:7655".into())), 70);
        assert_eq!(fx, vec![Effect::LoadPage(seq, login.into())], "{path}");
    }
}

/// While the page doesn't answer, a tab changes nothing: the bar says why
/// (crate::pages::closed_line, from the view's page_down), and no press
/// waits to open a page later.
#[test]
fn a_tab_while_the_page_doesnt_answer_changes_nothing() {
    let s = on_the_page();
    let (s, _) = step(&cfg(), s, Event::Menu(Item::Log, None), 20);
    let (s, _) = step(&cfg(), s, Event::Poll(look(Service::Stopped, false, 30), None), 30);
    assert_eq!(shown_screen(&s), Some(Screen::Log), "the Log stays");
    assert_eq!(view(&cfg(), &s, 30).page_down, Some(Screen::Stopped));
    let before = s.clone();
    let (s, fx) = step(&cfg(), s, word("open\n/network"), 40);
    assert_eq!((s.pin.clone(), s.open_at.clone(), s.shown.clone()), (before.pin, None, before.shown));
    assert!(!fx.iter().any(|f| matches!(f, Effect::Mint(_) | Effect::Poke)), "{fx:?}");
    assert!(fx.iter().any(|f| matches!(f, Effect::Log(l) if l.contains("doesn't answer; nothing done"))));
    // a page the list doesn't hold, never
    let s = on_the_page();
    let (s, _) = step(&cfg(), s, Event::Menu(Item::Log, None), 20);
    let (s, fx) = step(&cfg(), s, word("open\n/keys/stop"), 30);
    assert_eq!(s.pin, Some(Pin::Log));
    assert!(!fx.iter().any(|f| matches!(f, Effect::Poke)));
}

/// page_down: the screen the window would show for the page, the holder's
/// own screen aside.
#[test]
fn page_down_is_the_screen_behind_the_holders() {
    let s = on_the_page();
    assert_eq!(view(&cfg(), &s, 10).page_down, None);
    let (s, _) = step(&cfg(), s, Event::ShowReport("r".into(), None), 20);
    let (s1, _) = step(&cfg(), s.clone(), Event::Poll(look(Service::Down, false, 30), None), 30);
    assert_eq!(view(&cfg(), &s1, 30).want, Shown::Screen(Screen::Report("r".into())));
    assert_eq!(view(&cfg(), &s1, 30).page_down, Some(Screen::NotRunning));
    let (s2, _) = step(&cfg(), s.clone(), Event::Poll(look(Service::Missing, false, 30), None), 30);
    assert_eq!(view(&cfg(), &s2, 30).page_down, Some(Screen::Missing));
    // a Stop pressed from the tray while the report shows
    let (s3, _) = step(&cfg(), s, Event::Menu(Item::Service, None), 30);
    let (s3, _) = step(&cfg(), s3, word("stop"), 31);
    assert_eq!(view(&cfg(), &s3, 31).page_down, Some(Screen::Stopping));
}

/// "The page stopped" (crate::mend): a tab opens its page as Reopen does,
/// with a fresh start for the mender.
#[test]
fn a_tab_on_the_page_stopped_mends_again() {
    let s = on_the_page();
    let (s, _) = step(&cfg(), s, Event::PageFailed(Mend::Stopped, None), 20);
    let (s, _) = step(&cfg(), s, Event::Opened(2), 21);
    assert_eq!(shown_screen(&s), Some(Screen::PageStopped));
    let (s, _) = step(&cfg(), s, Event::Poll(running(30), None), 30);
    let (s, fx) = step(&cfg(), s, word("open\n/history"), 40);
    assert!(fx.contains(&Effect::ResetMender), "{fx:?}");
    assert_eq!(s.open_at.as_deref(), Some("/history"));
}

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

fn random_event(r: &mut Rng, s: &State, now: u64) -> Event {
    let services = [
        Service::Running,
        Service::Stopped,
        Service::Down,
        Service::Changing,
        Service::Stopping,
        Service::Missing,
        Service::Unknown,
    ];
    match r.next() % 12 {
        0..=3 => {
            let mut l = look(r.pick(&services), !r.next().is_multiple_of(3), now.saturating_sub(r.next() % 3_000));
            l.run = Some(1 + r.next() % 2);
            if !l.answered {
                l.miss = r.pick(&[
                    None,
                    Some((MissKind::Forbidden, "f".into())),
                    Some((MissKind::NotTheValidator, "n".into())),
                ]);
            }
            Event::Poll(l, None)
        }
        4 => Event::Menu(r.pick(&[Item::Open, Item::Log, Item::Pause, Item::Service, Item::Browser]), None),
        5 => Event::Word(
            r.pick(&[
                "start",
                "stop",
                "restart",
                "pause",
                "back",
                "cancel",
                "reopen",
                "allow-user",
                "open\n/network",
                "open\n/",
            ])
            .into(),
            None,
        ),
        6 => Event::JobDone(s.job.as_ref().map_or(99, |j| j.id), r.pick(&[Ok(()), Err("no".to_string())])),
        7 => {
            let seq = match &s.sign_in {
                SignIn::Minting { seq, .. } => *seq,
                _ => 0,
            };
            Event::Login(seq, r.pick(&[Ok("http://127.0.0.1:1".into()), Err((MissKind::Other, "x".into()))]))
        }
        8 => Event::PageFailed(r.pick(&[Mend::Reload, Mend::Rebuild, Mend::Stopped, Mend::Close]), None),
        9 => match r.next() % 4 {
            0 => Event::Opened(r.next() % 4),
            1 => Event::ShowReport("r".into(), None),
            2 => Event::PrepareFailed("p".into()),
            _ => Event::JobDone(s.given_up.first().map_or(98, |g| g.id), r.pick(&[Ok(()), Err("late".to_string())])),
        },
        10 => Event::CloseButton,
        _ => Event::BrowserLink(r.pick(&[Ok(()), Err("x".to_string())])),
    }
}

/// DESIGN.md 3.4's invariants over 300 sequences of 80 events each.
#[test]
fn random_sequences_keep_the_invariants() {
    for seed in 1..=300u64 {
        let mut r = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
        let mut s = State::new(false);
        let mut now = 0u64;
        let mut told = 0;
        for _ in 0..80 {
            now += r.next() % 120_000;
            let e = random_event(&mut r, &s, now);
            let before = s.clone();
            let (after, fx) = step(&cfg(), s, e.clone(), now);
            let w = view(&cfg(), &after, now).want;
            // 2. Stopping and Restarting show only with their job, a Stop
            //    that just ended, or a service the system says stops.
            if w == Shown::Screen(Screen::Stopping) && after.pin.is_none() {
                let stop = after.job.as_ref().is_some_and(|j| j.job == Job::Service(Action::Stop));
                let stopping = after.last.as_ref().is_some_and(|l| l.service == Service::Stopping);
                assert!(stop || after.after_stop.is_some() || stopping, "seed {seed}: {e:?}");
            }
            if w == Shown::Screen(Screen::Restarting) {
                assert!(after.job.as_ref().is_some_and(|j| j.job == Job::Service(Action::Restart)), "seed {seed}");
            }
            // 3. Nothing in the way and the page answers: the page.
            let clear = after.pin.is_none() && after.job.is_none() && after.after_start.is_none();
            if clear && after.after_stop.is_none() && after.last.as_ref().is_some_and(|l| l.answered) {
                assert_eq!(w, Shown::Page, "seed {seed}");
            }
            // 5. A look, or a job that worked, never changes a holder's
            //    screen, unless a job was given up.
            if matches!(e, Event::Poll(..) | Event::JobDone(_, Ok(()))) {
                let late = matches!(&e, Event::JobDone(id, _) if before.given_up.iter().any(|g| g.id == *id));
                let gave_up = after.given_up.len() > before.given_up.len() || late;
                assert!(
                    after.pin == before.pin || gave_up,
                    "seed {seed}: {:?} became {:?} on {e:?}",
                    before.pin,
                    after.pin
                );
            }
            // 1. An answer for the running job ends it.
            if let (Event::JobDone(id, _), Some(r)) = (&e, &before.job) {
                if r.id == *id {
                    assert!(after.job.is_none(), "seed {seed}");
                }
            }
            // 8. The bar's tabs say the page is down only while it doesn't
            //    answer or something is in the way, and a tab pressed then
            //    leaves the holder's screen.
            if clear && after.after_stop.is_none() && after.last.as_ref().is_some_and(|l| l.answered) {
                assert_eq!(view(&cfg(), &after, now).page_down, None, "seed {seed}");
            }
            if matches!(&e, Event::Word(w, _) if w.starts_with("open\n"))
                && !before.last.as_ref().is_some_and(|l| l.answered)
            {
                assert_eq!(after.pin, before.pin, "seed {seed}");
            }
            // 6. One sign-in at a time.
            let mints = fx.iter().filter(|f| matches!(f, Effect::Mint(_))).count();
            assert!(mints <= 1, "seed {seed}");
            if mints == 1 {
                assert!(!matches!(before.sign_in, SignIn::Minting { .. }), "seed {seed}: a second mint");
            }
            // 7. The notice, once.
            told += fx.iter().filter(|f| **f == Effect::TellBackground).count();
            assert!(told <= 1, "seed {seed}");
            s = after;
        }
    }
}
