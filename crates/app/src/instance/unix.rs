//! The one-app check on macOS, in Unix terms, so its tests run on Linux
//! too: a lock on a file in the app's folder, held for as long as the
//! first copy runs, and the first copy's socket beside it, on which a later
//! copy asks (crate::instance) and the updater asks it to quit.

use crate::instance::{self, Answer, Asked, Checked, Claim, Next, Own, Place, Verdict};
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::Shutdown;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The first copy's hold on the app's name: the lock in the app's folder,
/// and its socket beside it. It lets them go when dropped, or at once with
/// [`Held::let_go`].
pub struct Held(Arc<Hold>);

/// [`Held`], shared with the socket's thread, which lets it go when the
/// copy quits for a later one.
struct Hold {
    lock: Mutex<Option<std::fs::File>>,
    socket: PathBuf,
}

impl Hold {
    /// The socket goes first, while the lock still says it is this copy's,
    /// then the lock. Once only: a later first copy's socket stays. From
    /// here on the app starts nothing more (instance::quitting).
    fn let_go(&self) {
        instance::now_quitting();
        let Ok(mut lock) = self.lock.lock() else { return };
        if let Some(file) = lock.take() {
            let _ = std::fs::remove_file(&self.socket);
            drop(file);
        }
    }
}

impl Held {
    /// Lets the app's name go now, before the copy that quits does anything
    /// else: a copy that is slow to end, or never does, no longer holds up
    /// the next one. It stops listening; later copies start as the first.
    pub fn let_go(&self) {
        self.0.let_go();
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.0.let_go();
    }
}

/// The lock, in the app's folder: the first copy writes its process ID in
/// it, for a later copy's log line and its look at the first.
pub const LOCK: &str = "app.lock";
/// The first copy's socket: a later copy asks on it (crate::instance).
pub const SOCKET: &str = "app.sock";
/// The last minute's asks, one Unix second per line (crate::instance).
const ASKS: &str = "app.asks";
/// How long a later copy waits for a first copy that quits for it.
const HAND_OVER: Duration = Duration::from_secs(10);
/// How long the first copy waits for a request's second line
/// (instance::has_second_line). A later copy sends both lines at once and
/// then says it has finished; the updater sends one and waits.
const SECOND_LINE: Duration = Duration::from_millis(300);
/// How long a later copy that found no one listening waits for a first
/// copy that does: as long as a take-over can take, and a moment more. A
/// copy taking over binds its socket once it has the lock, which it waits
/// for up to [`HAND_OVER`]: 0.1.0-rc.14 stops listening when it starts to
/// quit and keeps the lock until it ends. The wait ends as soon as a copy
/// listens, or once the lock has stayed free for [`FREE_FOR`].
const SETTLE: Duration = Duration::from_secs(HAND_OVER.as_secs() + 2);
/// How long the lock must stay free, with no copy listening, before a copy
/// waiting out [`SETTLE`] claims it: a copy taking over looks for the lock
/// every 100 ms ([`wait_for_lock`]), so it has it well before then.
const FREE_FOR: Duration = Duration::from_secs(1);

/// The one-app check in `dir` (the app's folder), for this copy, `own`
/// (sys::single_instance; tests use their own folder). `place_of` says
/// where the copy that holds the lock runs from, from its process ID, when
/// the system tells. The first copy: `held`, and `on_ask` runs whenever a
/// later copy asks (crate::instance::answer). A later one, or one whose
/// check failed: no `held`, after asking the first on its socket, unless it
/// only started in the menu bar or more than [`instance::ASKS_PER_MINUTE`]
/// asked in the last minute. It asks a first copy of an older release to
/// quit, and one of its own release or a newer one to show its window
/// (crate::instance::first_ask). When the first quits (an older release,
/// or one from a place that goes away while this one runs from a folder
/// that lasts), this one runs. When the first doesn't answer, doesn't
/// quit, or can't hand over, the `notice` says so, and `again` checks once
/// more after it. With the log's line.
pub fn single_instance_in(
    dir: &Path,
    own: Own,
    place_of: impl Fn(u32) -> Option<Place>,
    background: bool,
    on_ask: impl Fn(Answer) + Send + 'static,
) -> Checked<Held> {
    let _ = std::fs::create_dir_all(dir);
    let opened = std::fs::OpenOptions::new().create(true).truncate(false).read(true).write(true).open(dir.join(LOCK));
    let file = opened.map_err(|e| format!("the lock could not be opened: {e}"));
    // Twice at most: once more when no one answered and another copy may
    // be taking the first's place. The second time counts as no new ask.
    let mut settled = false;
    loop {
        let claim = match &file {
            Err(why) => Claim::Failed(why.clone()),
            Ok(f) => match f.try_lock() {
                Ok(()) => Claim::First,
                Err(std::fs::TryLockError::WouldBlock) => Claim::Held,
                Err(std::fs::TryLockError::Error(e)) => Claim::Failed(e.to_string()),
            },
        };
        let verdict = instance::verdict(&claim, background);
        if verdict == Verdict::Run {
            if let Ok(f) = file {
                let (held, note) = first(dir, f, own.place, own.release, on_ask);
                let line = instance::line(&claim, LOCK, None) + &note;
                return Checked { held: Some(held), line, notice: None, again: None };
            }
        }
        let pid = file.as_ref().ok().and_then(holder_pid);
        let asked = if verdict == (Verdict::Exit { show_other: true }) {
            match ask_first(dir, &own, pid.and_then(&place_of), !settled) {
                // The first quits for this copy: this one runs once the
                // lock is free.
                Ok(answer) => match file.as_ref().map(|f| wait_for_lock(f, HAND_OVER)) {
                    Ok(true) => {
                        let f = file.expect("open");
                        let (held, note) = first(dir, f, own.place, own.release, on_ask);
                        let line = instance::took_over_line(LOCK, answer) + &note;
                        return Checked { held: Some(held), line, notice: None, again: None };
                    }
                    _ => Asked::QuitLate,
                },
                Err(asked) => asked,
            }
        } else {
            Asked::Tray
        };
        // No answer: a copy may be taking over from the one that held the
        // lock, and bind its socket at any moment, even just as the last
        // try failed. Wait for whichever copy listens next (at once when one
        // does), then ask it, once. A copy that listens now may be the new
        // one, and the pid in the lock may not have changed or be readable,
        // so neither tells a take-over from a copy that doesn't answer.
        if claim == Claim::Held && matches!(asked, Asked::Unreachable(_)) && !settled {
            settled = true;
            if let Ok(f) = &file {
                wait_listening(dir, f, SETTLE);
            }
            continue;
        }
        let notice = instance::notice(&claim, &asked);
        let line = instance::exit_line(&claim, LOCK, pid, &asked, notice.is_some());
        // After the notice, once more: the other copy may have ended.
        let again = match (notice, file) {
            (Some(_), Ok(f)) => {
                let (dir, own) = (dir.to_path_buf(), own);
                let again: instance::Again<Held> = Box::new(move || match f.try_lock() {
                    Ok(()) => {
                        let (held, note) = first(&dir, f, own.place, own.release, on_ask);
                        Ok((held, instance::after_notice_line(LOCK) + &note))
                    }
                    Err(_) => Err(instance::still_held_line(LOCK)),
                });
                Some(again)
            }
            _ => None,
        };
        return Checked { held: None, line, notice, again };
    }
}

/// Whether a copy listens on the socket in `dir` now.
fn listening(dir: &Path) -> bool {
    UnixStream::connect(dir.join(SOCKET)).is_ok()
}

/// Waits up to `within` for a copy to listen on the socket in `dir`, or for
/// the lock on `f` to stay free for [`FREE_FOR`]: then the first copy quit
/// with no one taking over, and the next claim takes the name. Each look
/// at the lock lets it go at once, so a copy taking over still gets it.
fn wait_listening(dir: &Path, f: &std::fs::File, within: Duration) {
    let until = Instant::now() + within;
    let mut free_since: Option<Instant> = None;
    while !listening(dir) && Instant::now() < until {
        let free = f.try_lock().is_ok() && f.unlock().is_ok();
        match free_since {
            Some(t) if free && t.elapsed() >= FREE_FOR => return,
            Some(_) if free => {}
            _ => free_since = free.then(Instant::now),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// The first copy, of `release`: its process ID in the lock, and its
/// socket, on which it answers each later copy (instance::answer) and runs
/// `on_ask`. When it quits for a later copy, the socket's thread lets the
/// name go itself, so the later copy runs even while this copy's window
/// thread is held. With a note for the log's line when the socket could
/// not be made (a later copy then gets no answer).
fn first(
    dir: &Path,
    file: std::fs::File,
    here: Place,
    release: &'static str,
    on_ask: impl Fn(Answer) + Send + 'static,
) -> (Held, String) {
    {
        use std::os::unix::fs::FileExt as _;
        let pid = format!("{}\n", std::process::id());
        let _ = file.set_len(0).and_then(|()| file.write_all_at(pid.as_bytes(), 0));
    }
    let mut note = if here.lasting() { String::new() } else { format!("; it runs from {}", here.where_words()) };
    let socket = dir.join(SOCKET);
    // A socket left by a copy that ended: the lock says none runs now.
    let _ = std::fs::remove_file(&socket);
    let hold = Arc::new(Hold { lock: Mutex::new(Some(file)), socket: socket.clone() });
    match UnixListener::bind(&socket) {
        Ok(listener) => {
            use std::os::unix::fs::PermissionsExt as _;
            let _ = std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600));
            let hold = Arc::clone(&hold);
            std::thread::spawn(move || {
                for conn in listener.incoming() {
                    let Ok(mut stream) = conn else {
                        std::thread::sleep(Duration::from_millis(200));
                        continue;
                    };
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let request = read_request(&stream);
                    // A later copy's look for a copy that listens: nothing
                    // asked, nothing done.
                    if request.trim().is_empty() {
                        continue;
                    }
                    let answer = instance::answer(here, release, &request);
                    // Quitting for an update: its watch starts nothing from
                    // here on, before the updater lets the mark go.
                    if answer == Answer::QuitForUpdate {
                        crate::update::SWAPPING.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    let _ = stream.write_all(answer.reply().as_bytes());
                    drop(stream);
                    // Quitting for a later copy, which waits for the lock.
                    if matches!(answer, Answer::HandOver | Answer::QuitForNewer) {
                        hold.let_go();
                    }
                    on_ask(answer);
                    if matches!(answer, Answer::HandOver | Answer::QuitForUpdate | Answer::QuitForNewer) {
                        return;
                    }
                }
            });
        }
        Err(e) => {
            note.push_str(&format!("; later copies cannot ask it to show its window ({}: {e})", socket.display()))
        }
    }
    (Held(hold), note)
}

/// A request on the first copy's socket: its first line, and the second
/// that a later copy sends with the request to quit
/// (instance::take_over_request). The updater sends that request alone,
/// so the first waits [`SECOND_LINE`] at most.
fn read_request(stream: &UnixStream) -> String {
    let mut reader = BufReader::new(stream.take(256));
    let mut request = String::new();
    let _ = reader.read_line(&mut request);
    if instance::has_second_line(&request) {
        let _ = stream.set_read_timeout(Some(SECOND_LINE));
        let _ = reader.read_line(&mut request);
    }
    request
}

/// The first copy's process ID, from the lock (none from a copy that hasn't
/// written it yet).
fn holder_pid(mut f: &std::fs::File) -> Option<u32> {
    use std::io::Seek as _;
    let mut text = String::new();
    f.rewind().ok()?;
    f.read_to_string(&mut text).ok()?;
    text.trim().parse().ok()
}

/// A later copy asks the first, which runs from `holder` (when known), at
/// most [`instance::ASKS_PER_MINUTE`] a minute, on its socket
/// (instance::first_ask); `count`: this start's first ask, noted against
/// that. `Ok`: the first's answer that it quits, so this copy waits for the
/// lock. `Err`: what this copy did, before it exits.
fn ask_first(dir: &Path, own: &Own, holder: Option<Place>, count: bool) -> Result<Answer, Asked> {
    if count {
        let asks = dir.join(ASKS);
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let (text, n) = instance::note_ask(&std::fs::read_to_string(&asks).unwrap_or_default(), now);
        let _ = std::fs::write(&asks, text);
        if !instance::may_ask(n) {
            return Err(Asked::TooMany(n));
        }
    }
    let socket = dir.join(SOCKET);
    let mut what = instance::first_ask(own.place, holder);
    // At most twice: only a request to quit is asked again, as a request to
    // show its window (instance::after).
    for _ in 0..2 {
        match instance::after(what, ask(&socket, &instance::ask_line(what, own.place, own.release))) {
            Next::Wait(answer) => return Ok(answer),
            Next::Exit(asked) => return Err(asked),
            Next::Again(again) => what = again,
        }
    }
    Err(Asked::Unreachable(None))
}

/// One request on the first's socket, and its answer. The first binds the
/// socket just after it takes the lock: a copy that starts in between
/// tries for a second. A first copy that has stopped, or hangs, takes the
/// request and never answers: 3 s, then `Err`.
fn ask(socket: &Path, request: &str) -> Result<Answer, String> {
    let mut why = String::new();
    for _ in 0..10 {
        match UnixStream::connect(socket) {
            Ok(mut stream) => {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
                stream.write_all(request.as_bytes()).map_err(|e| e.to_string())?;
                // All of it sent: a first copy that reads a second line
                // needn't wait for one.
                let _ = stream.shutdown(Shutdown::Write);
                let mut line = String::new();
                BufReader::new((&stream).take(64)).read_line(&mut line).map_err(|e| e.to_string())?;
                return Answer::from_reply(&line).ok_or_else(|| match line.trim() {
                    "" => "it closed the connection without an answer".to_string(),
                    other => format!("it answered {other:?}"),
                });
            }
            Err(e) => why = e.to_string(),
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(why)
}

/// Waits up to `within` for the lock on `f`.
fn wait_for_lock(f: &std::fs::File, within: Duration) -> bool {
    let until = Instant::now() + within;
    loop {
        match f.try_lock() {
            Ok(()) => return true,
            Err(std::fs::TryLockError::WouldBlock) if Instant::now() < until => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(_) => return false,
        }
    }
}

/// After the updater's swap: the running app, if any, is asked on its
/// socket to quit ([`instance::QUIT_FOR_UPDATE`]), and it opens the new one
/// once it has ended. An app that isn't open stays closed. The log's words.
pub fn ask_app_to_quit(dir: &Path) -> String {
    let Ok(mut stream) = UnixStream::connect(dir.join(SOCKET)) else {
        return "the app wasn't open, so it stays closed".into();
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut line = String::new();
    let asked = stream.write_all(instance::QUIT_FOR_UPDATE.as_bytes()).and_then(|()| {
        // The request alone: the app needn't wait for a second line.
        let _ = stream.shutdown(Shutdown::Write);
        BufReader::new((&stream).take(64)).read_line(&mut line)
    });
    match (asked, Answer::from_reply(&line)) {
        (Ok(_), Some(Answer::QuitForUpdate)) => "the open app quits and opens the new one".into(),
        (Ok(_), Some(Answer::Ignore)) => "the open app runs from the disk image, so it stays as it is".into(),
        (Ok(_), _) => format!("the open app answered {:?}, so it runs on until it is quit", line.trim()),
        (Err(e), _) => format!("the open app couldn't be asked to quit ({e}), so it runs on until it is quit"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::instance::{Notice, NOT_ANSWERING, OLDER_RUNNING};
    use std::path::PathBuf;
    use std::sync::mpsc;

    fn dir(what: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("va-{what}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// Whether app.lock in `d` is free, waiting for it up to 10 seconds.
    /// A program another test thread starts holds a copy of every open
    /// file between its fork and its exec, the lock's too, and the lock
    /// goes with its last copy: on Linux, while other threads start
    /// programs, a lock just let go can still be held at the next look (as
    /// in update.rs's one_swap_at_a_time). A notice's check again runs
    /// once, so a test waits for the lock before it presses OK.
    fn lock_freed(d: &Path) -> bool {
        let until = Instant::now() + Duration::from_secs(10);
        loop {
            let free = std::fs::File::open(d.join(LOCK)).is_ok_and(|f| f.try_lock().is_ok());
            if free || Instant::now() >= until {
                return free;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// A copy of `release` at `place`.
    fn own(place: Place, release: &'static str) -> Own {
        Own { place, release }
    }

    /// The check as a copy of `release` at `place` sees it; nothing known of
    /// the copy that holds the lock.
    fn check(
        d: &Path,
        place: Place,
        release: &'static str,
        background: bool,
        on_ask: impl Fn(Answer) + Send + 'static,
    ) -> (Option<Held>, String, Option<Notice>) {
        let c = check_all(d, place, release, background, on_ask);
        (c.held, c.line, c.notice)
    }

    /// [`check`], all of it.
    fn check_all(
        d: &Path,
        place: Place,
        release: &'static str,
        background: bool,
        on_ask: impl Fn(Answer) + Send + 'static,
    ) -> Checked<Held> {
        single_instance_in(d, own(place, release), |_| None, background, on_ask)
    }

    /// A first copy of an earlier release, as its socket answers: it holds
    /// the lock, reads one line of each of `asks` requests (as releases
    /// before this one read), and answers it with `reply`, telling `said`
    /// each line it read. Once it answers that it quits, it stops listening
    /// and lets the lock go, as its end would; `stays`: that much later.
    /// The lines it read.
    fn earlier_copy(
        d: &Path,
        reply: fn(&str) -> &'static str,
        asks: usize,
        stays: Option<Duration>,
    ) -> (std::thread::JoinHandle<Vec<String>>, mpsc::Receiver<String>) {
        std::fs::create_dir_all(d).unwrap();
        let mut lock = std::fs::OpenOptions::new().create(true).truncate(true).write(true).open(d.join(LOCK)).unwrap();
        lock.try_lock().unwrap();
        // Its process ID, as every copy since the socket came writes it.
        writeln!(lock, "{}", std::process::id()).unwrap();
        let _ = std::fs::remove_file(d.join(SOCKET));
        let listener = UnixListener::bind(d.join(SOCKET)).unwrap();
        let (said, heard) = mpsc::channel();
        let copy = std::thread::spawn(move || {
            let mut read = Vec::new();
            for conn in listener.incoming().take(asks) {
                let mut stream = conn.unwrap();
                let mut line = String::new();
                BufReader::new((&stream).take(256)).read_line(&mut line).unwrap();
                let answer = reply(line.trim());
                stream.write_all(answer.as_bytes()).unwrap();
                read.push(line.trim().to_string());
                if answer == "updating\n" || answer == "quitting\n" {
                    break;
                }
            }
            drop(listener);
            let _ = said.send(read.join(","));
            if let Some(stays) = stays {
                std::thread::sleep(stays);
            }
            drop(lock);
            read
        });
        (copy, heard)
    }

    /// B138: a later copy asks the first on its socket, which shows its
    /// window; nothing is started, and past three asks a minute a later
    /// copy only exits.
    #[test]
    fn a_later_copy_asks_the_first_and_exits() {
        let d = dir("later");
        let (tx, rx) = mpsc::channel();
        let (first, line, _) = check(&d, Place::Lasting, "0.1.0-rc.15", false, move |a| {
            let _ = tx.send(a);
        });
        assert!(first.is_some(), "{line}");
        assert_eq!(line, "instance: the first copy (app.lock)");
        let pid = std::process::id();
        let (second, line, notice) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| panic!("never the first"));
        assert!(second.is_none() && notice.is_none());
        assert_eq!(
            line,
            format!(
                "instance: another copy is running (app.lock, pid {pid}); it was asked to show its window, since this \
                 copy isn't of a newer release; exiting"
            )
        );
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(Answer::Stay));
        // Start at login while the app runs: not asked.
        let (third, line, notice) = check(&d, Place::Lasting, "0.1.0-rc.15", true, |_| panic!("never the first"));
        assert!(third.is_none() && notice.is_none() && line.contains("not asked"), "{line}");
        // The disk image's copy, opened while the app runs from Applications:
        // the first shows its window and stays.
        let (fourth, line, _) = check(&d, Place::DiskImage, "0.1.0-rc.15", false, |_| panic!("never the first"));
        assert!(fourth.is_none() && line.contains("it was asked to show its window"), "{line}");
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(Answer::Show));
        // Two asks so far this minute; the third may, the fourth not.
        let (_, line, _) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| panic!("never the first"));
        assert!(line.contains("it was asked to show its window"), "{line}");
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(Answer::Stay));
        let (fifth, line, notice) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| panic!("never the first"));
        assert!(fifth.is_none() && notice.is_none());
        assert!(
            line.contains("4 later starts in the last minute (at most 3 ask), so this one did not ask it"),
            "{line}"
        );
        assert!(rx.recv_timeout(Duration::from_millis(500)).is_err(), "not asked");
        drop(first);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// B138, the tester's order: the app opened from the disk image, then
    /// from Applications. The first quits for the second, which runs:
    /// whether or not the second knows where the first runs from.
    #[test]
    fn the_copy_from_applications_takes_over() {
        for known in [false, true] {
            let d = dir(&format!("takeover-{known}"));
            let (tx, rx) = mpsc::channel();
            let (first, line, _) = check(&d, Place::Translocated, "0.1.0-rc.15", false, move |a| {
                let _ = tx.send(a);
            });
            assert_eq!(
                line,
                "instance: the first copy (app.lock); it runs from macOS's temporary copy of it (App Translocation)"
            );
            // The first quits when asked to: here, the test ends its hold.
            let quit = std::thread::spawn(move || {
                assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(Answer::HandOver));
                drop(first);
            });
            let holder = move |_| known.then_some(Place::Translocated);
            let second = single_instance_in(&d, own(Place::Lasting, "0.1.0-rc.15"), holder, false, |_| {});
            quit.join().unwrap();
            assert!(second.held.is_some(), "{}", second.line);
            assert_eq!(
                second.line,
                "instance: the first copy (app.lock), after the copy that ran from a place that goes away quit for it"
            );
            // It is the first now: a later copy asks it.
            let (third, line, _) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| panic!("never the first"));
            assert!(third.is_none() && line.contains("it was asked to show its window"), "{line}");
            drop(second.held);
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// A newer release opened while an older copy runs: the older quits
    /// for it, and the newer runs (the tester's case, where the older
    /// showed nothing).
    #[test]
    fn an_older_release_quits_for_a_newer_one() {
        let d = dir("older-quits");
        let (tx, rx) = mpsc::channel();
        let (first, line, _) = check(&d, Place::Lasting, "0.1.0-rc.15", false, move |a| {
            let _ = tx.send(a);
        });
        assert!(first.is_some(), "{line}");
        let quit = std::thread::spawn(move || {
            assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(Answer::QuitForNewer));
            drop(first);
        });
        let (newer, line, notice) = check(&d, Place::Lasting, "0.1.0-rc.16", false, |_| {});
        quit.join().unwrap();
        assert!(newer.is_some() && notice.is_none(), "{line}");
        assert_eq!(line, "instance: the first copy (app.lock), after the copy of an older release quit for it");
        drop(newer);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A first copy of 0.1.0-rc.14 reads the first line only: from a folder
    /// that lasts it quits as for the updater, and the newer copy runs;
    /// from the disk image it ignores that, and quits when asked to show
    /// its window instead.
    #[test]
    fn a_first_copy_of_0_1_0_rc_14_quits_for_a_newer_one() {
        let d = dir("rc14-quits");
        let (rc14, _) = earlier_copy(&d, |l| if l == "quit-for-update" { "updating\n" } else { "shown\n" }, 1, None);
        let (newer, line, notice) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| {});
        assert_eq!(rc14.join().unwrap(), ["quit-for-update"]);
        assert!(newer.is_some() && notice.is_none(), "{line}");
        assert_eq!(line, "instance: the first copy (app.lock), after the copy of an older release quit for it");
        drop(newer);
        let _ = std::fs::remove_dir_all(&d);

        let d = dir("rc14-image");
        let (rc14, _) = earlier_copy(
            &d,
            |l| match l {
                "quit-for-update" => "ignored\n",
                "show lasting" => "quitting\n",
                _ => "shown\n",
            },
            2,
            None,
        );
        let (newer, line, _) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| {});
        assert_eq!(rc14.join().unwrap(), ["quit-for-update", "show lasting"]);
        assert!(newer.is_some(), "{line}");
        assert!(line.ends_with("after the copy that ran from a place that goes away quit for it"), "{line}");
        drop(newer);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A copy of the same or an earlier release never takes over: the
    /// first shows its window and keeps running.
    #[test]
    fn a_newer_or_the_same_release_is_never_taken_over() {
        for later in ["0.1.0-rc.15", "0.1.0-rc.16"] {
            let d = dir(&format!("never-{later}"));
            let (tx, rx) = mpsc::channel();
            let (first, line, _) = check(&d, Place::Lasting, "0.1.0-rc.16", false, move |a| {
                let _ = tx.send(a);
            });
            assert!(first.is_some(), "{line}");
            let (copy, line, notice) = check(&d, Place::Lasting, later, false, |_| panic!("never the first"));
            assert!(copy.is_none() && notice.is_none(), "{line}");
            assert!(
                line.ends_with("it was asked to show its window, since this copy isn't of a newer release; exiting"),
                "{line}"
            );
            assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(Answer::Stay));
            // Still the first: it holds the lock.
            let (again, _, _) = check(&d, Place::Lasting, later, true, |_| panic!("never the first"));
            assert!(again.is_none());
            drop(first);
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// A first copy holds the lock with no socket (as before the socket
    /// was added, or after its listener ended): a later copy logs it and
    /// shows the notice, and starts nothing.
    #[test]
    fn a_first_copy_with_no_socket() {
        let d = dir("nosocket");
        std::fs::create_dir_all(&d).unwrap();
        let held = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(d.join(LOCK)).unwrap();
        held.try_lock().unwrap();
        // No copy listens, and none takes over: the notice comes once the
        // wait for one ([`SETTLE`]) is over, with an ask of about a second
        // before it and after it.
        let t0 = Instant::now();
        let (copy, line, notice) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| panic!("never the first"));
        assert!(copy.is_none());
        assert_eq!(notice, Some(NOT_ANSWERING));
        assert!(line.starts_with("instance: another copy is running (app.lock); it didn't answer ("), "{line}");
        assert!(line.ends_with("); a notice says so; exiting"), "{line}");
        assert!(t0.elapsed() < SETTLE + Duration::from_secs(5), "{:?}", t0.elapsed());
        // Started at login: it doesn't ask, and shows nothing.
        let (_, line, notice) = check(&d, Place::Lasting, "0.1.0-rc.15", true, |_| panic!("never the first"));
        assert!(notice.is_none() && line.contains("not asked"), "{line}");
        drop(held);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A first copy that doesn't answer (stopped, or hung) or says it quits
    /// and keeps the lock: the later copy shows the notice, not a silent
    /// exit.
    #[test]
    fn a_first_copy_that_does_not_answer_gets_a_notice() {
        // Its socket takes the request, and no answer comes.
        let d = dir("silent");
        std::fs::create_dir_all(&d).unwrap();
        let held = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(d.join(LOCK)).unwrap();
        held.try_lock().unwrap();
        let silent = UnixListener::bind(d.join(SOCKET)).unwrap();
        let (copy, line, notice) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| panic!("never the first"));
        assert!(copy.is_none());
        assert_eq!(notice, Some(NOT_ANSWERING), "{line}");
        assert!(line.contains("it didn't answer (") && line.ends_with("a notice says so; exiting"), "{line}");
        drop((silent, held));
        let _ = std::fs::remove_dir_all(&d);

        // It says it quits for this copy, and still holds the lock 10 s on.
        let d = dir("late");
        let (stuck, _) = earlier_copy(
            &d,
            |l| if l == "quit-for-update" { "updating\n" } else { "shown\n" },
            1,
            Some(Duration::from_secs(12)),
        );
        let (copy, line, notice) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| panic!("never the first"));
        assert!(copy.is_none());
        assert_eq!(notice, Some(NOT_ANSWERING), "{line}");
        assert!(
            line.contains("it said it would quit for this copy, but still held the lock 10 s later; a notice says so"),
            "{line}"
        );
        stuck.join().unwrap();
        let _ = std::fs::remove_dir_all(&d);
    }

    /// After the updater's swap, the open app is asked to quit, and quits
    /// for the new one; with no app open, nothing opens.
    #[test]
    fn the_updater_asks_the_open_app_to_quit() {
        let d = dir("quit-for-update");
        std::fs::create_dir_all(&d).unwrap();
        assert_eq!(ask_app_to_quit(&d), "the app wasn't open, so it stays closed");
        let (tx, rx) = mpsc::channel();
        let (first, line, _) = check(&d, Place::Lasting, "0.1.0-rc.15", true, move |a| {
            let _ = tx.send(a);
        });
        assert!(first.is_some(), "{line}");
        assert_eq!(ask_app_to_quit(&d), "the open app quits and opens the new one");
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(Answer::QuitForUpdate));
        // It listens no more once it quits.
        let _ = ask_app_to_quit(&d);
        assert!(rx.recv_timeout(Duration::from_millis(500)).is_err());
        drop(first);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A first copy of 0.1.0-rc.13 or older shows its window whatever it is
    /// asked, so it can't hand over, however long ago it started: the later
    /// copy shows the notice. When the first ends while the notice is up,
    /// the later copy runs after OK.
    #[test]
    fn an_older_release_that_cannot_hand_over_gets_the_notice() {
        let d = dir("rc13-notice");
        let (rc13, _) = earlier_copy(&d, |_| "shown\n", 1, None);
        let c = check_all(&d, Place::Lasting, "0.1.0-rc.15", false, |_| {});
        assert_eq!(rc13.join().unwrap(), ["quit-for-update"]);
        assert!(c.held.is_none());
        assert_eq!(c.notice, Some(OLDER_RUNNING), "{}", c.line);
        assert!(
            c.line.ends_with(
                "it showed its window instead of quitting, as releases before 0.1.0-rc.14 do; a notice says so; exiting"
            ),
            "{}",
            c.line
        );
        let again = c.again.expect("the check again after the notice");
        assert!(lock_freed(&d), "the other copy has let go of app.lock");
        let (held, line) = again().expect("the other copy has ended");
        assert_eq!(line, "instance: the first copy (app.lock), after the other copy ended while the notice was up");
        drop(held);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The updater sends its request alone and waits for the answer without
    /// saying it has finished (0.1.0-rc.14's updater): the first copy
    /// answers after a short wait for a second line.
    #[test]
    fn the_updaters_request_alone_is_answered_within_a_second() {
        let d = dir("updater-alone");
        let (tx, rx) = mpsc::channel();
        let (first, line, _) = check(&d, Place::Lasting, "0.1.0-rc.15", true, move |a| {
            let _ = tx.send(a);
        });
        assert!(first.is_some(), "{line}");
        let mut stream = UnixStream::connect(d.join(SOCKET)).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let t0 = Instant::now();
        stream.write_all(instance::QUIT_FOR_UPDATE.as_bytes()).unwrap();
        let mut reply = String::new();
        BufReader::new(&stream).read_line(&mut reply).unwrap();
        assert_eq!(reply, "updating\n");
        assert!(t0.elapsed() < Duration::from_secs(1), "{:?}", t0.elapsed());
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)), Ok(Answer::QuitForUpdate));
        drop(first);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A first copy that says it quits and keeps the lock past the 10 s
    /// wait: the later copy shows the notice, and runs if the first lets
    /// go while the notice is up.
    #[test]
    fn a_first_copy_that_quits_late_is_taken_over_after_the_notice() {
        let d = dir("quits-late");
        let (late, _) = earlier_copy(
            &d,
            |l| if l == "quit-for-update" { "updating\n" } else { "shown\n" },
            1,
            Some(Duration::from_secs(11)),
        );
        let c = check_all(&d, Place::Lasting, "0.1.0-rc.15", false, |_| {});
        assert!(c.held.is_none());
        assert_eq!(c.notice, Some(NOT_ANSWERING), "{}", c.line);
        late.join().unwrap();
        let again = c.again.expect("the check again after the notice");
        assert!(lock_freed(&d), "the first copy has let go of app.lock");
        let (held, line) = again().expect("the first has let go");
        assert_eq!(line, "instance: the first copy (app.lock), after the other copy ended while the notice was up");
        drop(held);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A third copy that starts while a later copy takes over finds no one
    /// listening for a moment: it waits for the new first copy and asks
    /// it, and shows no notice.
    #[test]
    fn a_third_copy_during_a_take_over_asks_the_new_first_copy() {
        let d = dir("third");
        // 0.1.0-rc.14: it quits as for the updater, stops listening, and
        // ends 1.5 s later.
        let (rc14, heard) = earlier_copy(
            &d,
            |l| if l == "quit-for-update" { "updating\n" } else { "shown\n" },
            1,
            Some(Duration::from_millis(1_500)),
        );
        let d2 = d.clone();
        let second = std::thread::spawn(move || check_all(&d2, Place::Lasting, "0.1.0-rc.15", false, |_| {}));
        assert_eq!(heard.recv_timeout(Duration::from_secs(5)), Ok("quit-for-update".into()));
        let (third, line, notice) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| panic!("never the first"));
        assert!(third.is_none() && notice.is_none(), "{line}");
        assert!(line.contains("since this copy isn't of a newer release"), "{line}");
        // One ask each: asking again after the wait counts no more.
        assert_eq!(std::fs::read_to_string(d.join(ASKS)).unwrap().lines().count(), 2);
        let second = second.join().unwrap();
        assert!(second.held.is_some(), "{}", second.line);
        rc14.join().unwrap();
        drop(second.held);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The same with a first copy that takes 7 s to end after it stopped
    /// listening, longer than a third copy's asks and a 3 s settle: the
    /// new first copy binds only then, and the third still waits for it
    /// and asks it. A take-over can take [`HAND_OVER`], so the third waits
    /// as long ([`SETTLE`]).
    #[test]
    fn a_third_copy_waits_for_a_take_over_as_long_as_it_can_take() {
        let d = dir("third-slow");
        let (rc14, heard) = earlier_copy(
            &d,
            |l| if l == "quit-for-update" { "updating\n" } else { "shown\n" },
            1,
            Some(Duration::from_secs(7)),
        );
        let d2 = d.clone();
        let second = std::thread::spawn(move || check_all(&d2, Place::Lasting, "0.1.0-rc.15", false, |_| {}));
        assert_eq!(heard.recv_timeout(Duration::from_secs(5)), Ok("quit-for-update".into()));
        let (third, line, notice) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| panic!("never the first"));
        assert!(third.is_none() && notice.is_none(), "{line}");
        assert!(line.contains("since this copy isn't of a newer release"), "{line}");
        let second = second.join().unwrap();
        assert!(second.held.is_some(), "{}", second.line);
        rc14.join().unwrap();
        drop(second.held);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A third copy whose ask fails while a copy listens by then: here the
    /// socket takes the first ask and closes it unanswered, as a quitting
    /// copy's last connection goes, and answers the next. The third asks
    /// once more and gets that answer, with no notice, whether the lock's
    /// pid is the same or can't be read (the copies of a test are threads
    /// of one process; on a Mac, a new copy binding just as the third's
    /// last try fails is the same case).
    #[test]
    fn a_third_copy_asks_once_more_when_its_ask_fails() {
        for pid in [Some(std::process::id()), None] {
            let d = dir("ask-once-more");
            std::fs::create_dir_all(&d).unwrap();
            let mut held =
                std::fs::OpenOptions::new().create(true).truncate(true).write(true).open(d.join(LOCK)).unwrap();
            held.try_lock().unwrap();
            if let Some(pid) = pid {
                writeln!(held, "{pid}").unwrap();
            }
            let listener = UnixListener::bind(d.join(SOCKET)).unwrap();
            let copy = std::thread::spawn(move || {
                let mut asks = Vec::new();
                for conn in listener.incoming() {
                    let stream = conn.unwrap();
                    let request = read_request(&stream);
                    // A look for a copy that listens: nothing asked.
                    if request.trim().is_empty() {
                        continue;
                    }
                    asks.push(request.lines().next().unwrap_or_default().to_string());
                    if asks.len() == 1 {
                        drop(stream);
                        continue;
                    }
                    // A first copy of the same release stays.
                    (&stream).write_all(b"staying\n").unwrap();
                    return asks;
                }
                asks
            });
            let (third, line, notice) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| panic!("never the first"));
            assert!(third.is_none() && notice.is_none(), "{pid:?}: {line}");
            assert!(line.contains("since this copy isn't of a newer release"), "{pid:?}: {line}");
            assert_eq!(copy.join().unwrap().len(), 2, "{pid:?}");
            drop(held);
            let _ = std::fs::remove_dir_all(&d);
        }
    }

    /// A first copy that stops listening as it quits and ends 2 s later,
    /// with no copy taking over (it quit for the updater): a copy started
    /// meanwhile runs once the lock is free, without waiting out
    /// [`SETTLE`].
    #[test]
    fn a_copy_started_while_the_first_quits_runs_once_the_lock_is_free() {
        let d = dir("quit-alone");
        let (rc14, heard) = earlier_copy(&d, |_| "updating\n", 1, Some(Duration::from_secs(2)));
        let mut asker = UnixStream::connect(d.join(SOCKET)).unwrap();
        asker.write_all(instance::QUIT_FOR_UPDATE.as_bytes()).unwrap();
        let _ = asker.shutdown(Shutdown::Write);
        assert_eq!(heard.recv_timeout(Duration::from_secs(5)), Ok("quit-for-update".into()));
        let t0 = Instant::now();
        let c = check_all(&d, Place::Lasting, "0.1.0-rc.15", false, |_| {});
        assert!(c.held.is_some() && c.notice.is_none(), "{}", c.line);
        assert!(t0.elapsed() < Duration::from_secs(6), "{:?}: {}", t0.elapsed(), c.line);
        rc14.join().unwrap();
        drop(c.held);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A first copy whose window's thread is held (a notice up, or busy)
    /// can't act on a request to quit: its socket's thread lets the name go
    /// at once, so the newer copy runs, and the first ends when it can.
    #[test]
    fn a_busy_first_copy_still_lets_a_newer_one_run() {
        let d = dir("busy");
        let (first, line, _) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| {});
        assert!(first.is_some(), "{line}");
        let t0 = Instant::now();
        let (newer, line, notice) = check(&d, Place::Lasting, "0.1.0-rc.16", false, |_| {});
        assert!(newer.is_some() && notice.is_none(), "{line}");
        assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
        assert_eq!(line, "instance: the first copy (app.lock), after the copy of an older release quit for it");
        // The busy copy ends at last: the newer copy's socket stays.
        drop(first);
        let (later, line, _) = check(&d, Place::Lasting, "0.1.0-rc.16", false, |_| panic!("never the first"));
        assert!(later.is_none() && line.contains("isn't of a newer release"), "{line}");
        drop(newer);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Quitting, a copy lets the app's name go before anything else: its
    /// socket goes, and a copy started meanwhile runs, though the quitting
    /// copy still runs.
    #[test]
    fn a_copy_that_quits_lets_go_first() {
        let d = dir("let-go");
        let (first, line, _) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| {});
        let first = first.expect(&line);
        first.let_go();
        assert!(!d.join(SOCKET).exists());
        let (next, line, notice) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| {});
        assert!(next.is_some() && notice.is_none(), "{line}");
        assert_eq!(line, "instance: the first copy (app.lock)");
        // Again, or at its end: the next copy's socket stays.
        first.let_go();
        drop(first);
        assert!(d.join(SOCKET).exists());
        drop(next);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// A first copy that hangs and ends while a later copy waits for its
    /// answer, as another copy takes its place: the pid in the lock tells
    /// the later copy to ask the new first copy, with no notice.
    #[test]
    fn a_later_copy_asks_again_when_the_first_copy_changed() {
        let d = dir("pid-changed");
        std::fs::create_dir_all(&d).unwrap();
        let mut hung = std::fs::OpenOptions::new().create(true).truncate(true).write(true).open(d.join(LOCK)).unwrap();
        hung.try_lock().unwrap();
        writeln!(hung, "999999").unwrap();
        let silent = UnixListener::bind(d.join(SOCKET)).unwrap();
        let d2 = d.clone();
        let later =
            std::thread::spawn(move || check(&d2, Place::Lasting, "0.1.0-rc.15", false, |_| panic!("never the first")));
        // The later copy waits for the hung copy's answer; the hung copy
        // ends, and another takes its place.
        std::thread::sleep(Duration::from_secs(1));
        drop(hung);
        let (next, line, _) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| {});
        assert!(next.is_some(), "{line}");
        let (held, line, notice) = later.join().unwrap();
        assert!(held.is_none() && notice.is_none(), "{line}");
        assert!(line.contains("since this copy isn't of a newer release"), "{line}");
        drop((silent, next));
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Letting the app's name go tells the rest of the app it quits: it
    /// starts nothing more.
    #[test]
    fn letting_go_tells_the_app_it_quits() {
        let d = dir("quitting");
        let (first, line, _) = check(&d, Place::Lasting, "0.1.0-rc.15", false, |_| {});
        let first = first.expect(&line);
        first.let_go();
        assert!(instance::quitting());
        drop(first);
        let _ = std::fs::remove_dir_all(&d);
    }
}
