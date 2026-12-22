//! One app per user. The first copy holds a name for as long as it runs
//! (Windows: a named event in the user's session; macOS: a lock on a file
//! in the app's folder). A later copy asks the first to show its window,
//! unless it was only starting in the tray, and exits.
//!
//! On a Mac a later copy of a newer release takes over instead: the first
//! quits and the later one runs ([`take_over_request`]). A copy that was
//! replaced in Applications while it ran, or that hangs as it quits, may no
//! longer manage to show anything. A later copy that gets no answer, or
//! finds a release that can't hand over, shows a notice that says what to
//! do instead of exiting silently, and runs if the other copy ends while
//! the notice is up.
//!
//! The check fails safe. Up to rc.6 a Windows copy ran as a second app
//! whenever it could not have the event, and a copy started as
//! administrator made the event so that a normal start was refused it
//! (ERROR_ACCESS_DENIED): two apps, two windows, two tray icons. Now a
//! check that fails, for any reason, counts as another copy running: this
//! one asks it to show its window if it can, says why in the log, and
//! exits.
//!
//! Asking never starts a program (B138). Up to rc.7 a later Mac copy asked
//! with `open -b io.6529.validator`, LaunchServices' "open the app". A
//! later copy only gets that far when LaunchServices did not take the
//! first one for the app it was opening (the first ran from the disk image
//! or from macOS's temporary copy, this one from Applications), so `open`
//! started another copy, which found the lock held and asked the same way,
//! without end, until a restart ended the first. Now a Mac copy asks on
//! the first's own socket (`app.sock` beside the lock), as a Windows copy
//! sets the first's event, and at most [`ASKS_PER_MINUTE`] later starts a
//! minute ask at all.

#[cfg(unix)]
pub mod unix;

/// This copy, as the one-app check sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Own {
    /// Where it runs from.
    pub place: Place,
    /// Its release (`crate::RELEASE`).
    pub release: &'static str,
}

/// Set once this copy has let the app's name go (`let_go`): it is
/// quitting, so the rest of the app starts nothing more, as for an update
/// (crate::update::SWAPPING).
static QUITTING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether this copy has let the app's name go and is quitting.
pub fn quitting() -> bool {
    QUITTING.load(std::sync::atomic::Ordering::SeqCst)
}

/// Says this copy has let the app's name go (sys::Instance's `let_go`).
pub fn now_quitting() {
    QUITTING.store(true, std::sync::atomic::Ordering::SeqCst);
}

/// A notice: its first line, and the rest.
pub type Notice = (&'static str, &'static str);

/// The notice of a start that finds another copy holding the app's name
/// that doesn't answer, or said it would quit and didn't (macOS). Pressing
/// OK checks again: this copy runs if the other has ended.
pub const NOT_ANSWERING: Notice = (
    "Another 6529 Validator is still running and doesn't answer.",
    "Quit it from the menu bar or end it in Activity Monitor, then press OK. If it doesn't end, restart the Mac.",
);

/// The notice of a start that finds a release before 0.1.0-rc.14 holding
/// the app's name: it can't hand over (macOS). Pressing OK checks again.
pub const OLDER_RUNNING: Notice = (
    "An older 6529 Validator is still running.",
    "Quit it from the menu bar (Quit app) or end it in Activity Monitor, then press OK.",
);

/// The notice of a first copy that runs from the app's update folder
/// ([`Place::Kept`]), before it quits and the app in Applications opens in
/// its place (macOS). None at a start in the background.
pub const KEPT_COPY: Notice = (
    "This is the copy of 6529 Validator that an update keeps for going back.",
    "It stays in the app's own folder, and the validator isn't set up from it. Press OK to open 6529 Validator \
     from Applications.",
);

/// What a start's one-app check decided (sys::single_instance).
pub struct Checked<H> {
    /// The hold on the app's name: the copy that runs has it.
    pub held: Option<H>,
    /// The log's line.
    pub line: String,
    /// What a copy that exits tells the holder first, if anything.
    pub notice: Option<Notice>,
    /// After the notice: the check again, in case the other copy has ended
    /// meanwhile. `Ok`: this copy runs; `Err`: the log's line, and it exits.
    pub again: Option<Again<H>>,
}

/// [`Checked::again`].
pub type Again<H> = Box<dyn FnOnce() -> Result<(H, String), String> + Send>;

/// What the system said when this copy asked for the app's name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Claim {
    /// The name is this copy's: it is the first.
    First,
    /// Another copy holds the name.
    Held,
    /// The check failed, with the system's reason.
    Failed(String),
}

/// What this copy does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Run: the first copy.
    Run,
    /// Exit, after asking the other copy to show its window or not.
    Exit {
        /// Ask it (not when this copy was only starting in the tray).
        show_other: bool,
    },
}

/// The decision: only the first copy runs, and a failed check counts as
/// another copy running.
pub fn verdict(claim: &Claim, background: bool) -> Verdict {
    match claim {
        Claim::First => Verdict::Run,
        Claim::Held | Claim::Failed(_) => Verdict::Exit { show_other: !background },
    }
}

/// The log's line for the check of `name`. `shown`: whether the other copy
/// was asked to show its window (`None`: not asked).
pub fn line(claim: &Claim, name: &str, shown: Option<bool>) -> String {
    let asked = match shown {
        Some(true) => Asked::Shown,
        Some(false) => Asked::Unreachable(None),
        None => Asked::Tray,
    };
    exit_line(claim, name, None, &asked, false)
}

/// A Windows error code in the log's words.
pub fn windows_error(code: u32) -> String {
    match code {
        5 => "access denied, Windows error 5".into(),
        6 => "the name belongs to another kind of object, Windows error 6".into(),
        c => format!("Windows error {c}"),
    }
}

/// Where this copy of the app runs from (macOS). A copy opened from the
/// disk image, or one macOS runs from a temporary copy (App Translocation:
/// a downloaded app Finder has not moved, the disk image's included), goes
/// away when the disk image is ejected or at the next restart, and one in
/// the app's update folder at the next update: neither the login item nor
/// the validator's or the updater's LaunchAgent may name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// An ordinary folder: Applications, or wherever the holder keeps it.
    Lasting,
    /// A read-only volume: the disk image.
    DiskImage,
    /// macOS's temporary copy (`/AppTranslocation/` in its path).
    Translocated,
    /// The app's own update folder (crate::update::in_update_folder): the
    /// release an update keeps for going back, which the Dock can still
    /// open, or a copy an update moves. The next update moves or deletes
    /// it.
    Kept,
}

impl Place {
    /// The place of the program at `path`, whose volume is read-only or not.
    pub fn of(path: &str, read_only: bool) -> Place {
        if path.contains("/AppTranslocation/") {
            Place::Translocated
        } else if read_only {
            Place::DiskImage
        } else {
            Place::Lasting
        }
    }

    /// The place of the program at `program`, whose volume is read-only or
    /// not, for the app whose own folder is `app_dir`: [`Place::Kept`] in
    /// its update folder, else as [`Place::of`] says.
    pub fn at(program: &std::path::Path, read_only: bool, app_dir: &std::path::Path) -> Place {
        if crate::update::in_update_folder(program, app_dir) {
            return Place::Kept;
        }
        Place::of(&program.to_string_lossy(), read_only)
    }

    /// Whether it lasts.
    pub fn lasting(self) -> bool {
        self == Place::Lasting
    }

    /// Its word in a request.
    pub fn word(self) -> &'static str {
        match self {
            Place::Lasting => "lasting",
            Place::DiskImage => "disk-image",
            Place::Translocated => "translocated",
            Place::Kept => "kept",
        }
    }

    fn from_word(w: &str) -> Option<Place> {
        [Place::Lasting, Place::DiskImage, Place::Translocated, Place::Kept].into_iter().find(|p| p.word() == w)
    }

    /// Where, in the log's words.
    pub fn where_words(self) -> &'static str {
        match self {
            Place::Lasting => "a folder that lasts",
            Place::DiskImage => "the disk image",
            Place::Translocated => "macOS's temporary copy of it (App Translocation)",
            Place::Kept => "the app's update folder (the copy an update keeps for going back)",
        }
    }

    /// Why the validator is not set up from here, for the window's screen:
    /// none from a place that lasts.
    pub fn move_words(self) -> Option<&'static str> {
        match self {
            Place::Lasting => None,
            Place::DiskImage => Some(
                "This copy of 6529 Validator runs from the disk image, so the validator would stop when the disk \
                 image is ejected. Drag 6529 Validator to Applications and open it there.",
            ),
            Place::Translocated => Some(
                "macOS runs this copy of 6529 Validator from a temporary folder, as it does for an app opened from \
                 the disk image or from Downloads, so the validator would stop at the next restart. Drag 6529 \
                 Validator to Applications and open it there.",
            ),
            Place::Kept => Some(
                "This copy of 6529 Validator is the one an update keeps for going back, and the next update \
                 removes it, so the validator isn't set up from here. Quit it, then open 6529 Validator from \
                 Applications.",
            ),
        }
    }
}

/// A later copy's request to the first, one line on the first's socket
/// (macOS): show your window; the asker runs from `asker`.
pub fn request(asker: Place) -> String {
    format!("show {}\n", asker.word())
}

/// The request of the app's own program run by the updater (macOS,
/// `--install-dmg` and `--roll-back`), once it has replaced the app: quit,
/// and open the new app, which is now where this one was.
pub const QUIT_FOR_UPDATE: &str = "quit-for-update\n";

/// A later copy's request that the first quit for it if the first is of
/// an older release: the updater's request ([`QUIT_FOR_UPDATE`]), then a
/// line with where this copy runs from and its release. A first copy of
/// 0.1.0-rc.14 reads the first line only and quits as for the updater (from
/// a folder that lasts) or ignores it; 0.1.0-rc.13 and older show their
/// window. Later releases read both lines and quit only for a newer
/// release ([`answer`]). Only a copy from a folder that lasts sends it
/// ([`first_ask`]).
pub fn take_over_request(asker: Place, release: &str) -> String {
    format!("{QUIT_FOR_UPDATE}from {} {release}\n", asker.word())
}

/// Whether a request whose first line is `first` may have a second
/// ([`take_over_request`]): the first copy then reads on, for a moment
/// only, since the updater sends that line alone.
pub fn has_second_line(first: &str) -> bool {
    first.trim() == QUIT_FOR_UPDATE.trim()
}

/// Whether release `theirs` is newer than `mine`: `0.1.0-rc.10` after
/// `0.1.0-rc.9`, and `0.1.0` after every `0.1.0-rc.N`. A name in another
/// form is never newer, and nothing is newer than it.
pub fn newer(theirs: &str, mine: &str) -> bool {
    matches!((release_key(theirs), release_key(mine)), (Some(t), Some(m)) if t > m)
}

/// A release's place in the order: its three numbers, then its candidate
/// number, with the release itself after all its candidates.
fn release_key(name: &str) -> Option<(u64, u64, u64, u64)> {
    let (numbers, candidate) = match name.split_once('-') {
        Some((n, c)) => (n, Some(c)),
        None => (name, None),
    };
    let mut parts = numbers.split('.').map(|p| p.parse::<u64>().ok());
    let (Some(Some(a)), Some(Some(b)), Some(Some(c)), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let rc = match candidate {
        None => u64::MAX,
        Some(c) => c.strip_prefix("rc.")?.parse().ok()?,
    };
    Some((a, b, c, rc))
}

/// What the first copy does about a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// It shows its window.
    Show,
    /// It quits, so that the asker runs: the first runs from a place that
    /// goes away, the asker from one that lasts (opened from the disk image
    /// first, then from Applications).
    HandOver,
    /// It quits for the new release the updater put in its place, which it
    /// opens once it has ended ([`QUIT_FOR_UPDATE`]).
    QuitForUpdate,
    /// It quits for a later copy of a newer release, which runs.
    QuitForNewer,
    /// It shows its window and keeps running: a later copy asked it to
    /// quit, and isn't of a newer release.
    Stay,
    /// Nothing: the updater's request to a copy from the disk image or
    /// macOS's temporary copy, which isn't the app it replaced.
    Ignore,
}

/// The first copy's answer to `request`, as the first runs from `first`
/// and is of release `mine`. Only a copy from a place that lasts takes
/// over: from one that does not, or from an older release. So two copies
/// never hand over to each other, and a newer copy never quits for an
/// older one.
pub fn answer(first: Place, mine: &str, request: &str) -> Answer {
    let mut lines = request.lines().map(str::trim);
    let head = lines.next().unwrap_or_default();
    if head == QUIT_FOR_UPDATE.trim() {
        return match lines.next().filter(|l| !l.is_empty()) {
            // The updater's request. A copy from the disk image or macOS's
            // temporary copy isn't the app the updater replaced: it does
            // nothing, and opens no window.
            None if first.lasting() => Answer::QuitForUpdate,
            None => Answer::Ignore,
            // A later copy's (take_over_request).
            Some(from) => {
                let asker = from.strip_prefix("from ").and_then(|f| f.split_once(' '));
                match asker.map(|(place, release)| (Place::from_word(place), release)) {
                    Some((Some(Place::Lasting), _)) if !first.lasting() => Answer::HandOver,
                    Some((Some(Place::Lasting), theirs)) if newer(theirs, mine) => Answer::QuitForNewer,
                    _ => Answer::Stay,
                }
            }
        };
    }
    let asker = head.strip_prefix("show ").and_then(Place::from_word);
    match asker {
        Some(Place::Lasting) if !first.lasting() => Answer::HandOver,
        _ => Answer::Show,
    }
}

/// What a later copy asks the first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    /// Quit, if this copy is of a newer release ([`take_over_request`]).
    TakeOver,
    /// Show your window ([`request`]); a first copy from a place that goes
    /// away quits instead, for a later copy from one that lasts.
    Show,
}

/// What a later copy at `here` asks first, as the first copy runs from
/// `holder` (when the system says). A copy from a place that goes away
/// never takes over; a first copy from the disk image or macOS's temporary
/// copy gets today's request to show its window, which every release since
/// the socket came hands over for. A first copy in the app's update folder
/// ([`Place::Kept`]) is asked to take over: one of 0.31.2 or later hands
/// over for a copy from a folder that lasts, and an earlier one, which
/// takes itself for the app in place, quits for a newer release, as it did
/// before; asked to show its window, it would stay.
pub fn first_ask(here: Place, holder: Option<Place>) -> Ask {
    if here.lasting() && holder.is_none_or(|h| h.lasting() || h == Place::Kept) {
        Ask::TakeOver
    } else {
        Ask::Show
    }
}

/// The line `ask` sends, from a copy at `here` of `release`.
pub fn ask_line(ask: Ask, here: Place, release: &str) -> String {
    match ask {
        Ask::TakeOver => take_over_request(here, release),
        Ask::Show => request(here),
    }
}

/// What a later copy does after the first's reply to `ask`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Next {
    /// The first quits: wait for the lock, then run.
    Wait(Answer),
    /// Ask again: a first copy of 0.1.0-rc.14 from a place that goes away
    /// ignored the request to quit, and quits when asked to show its window.
    Again(Ask),
    /// Exit, after this.
    Exit(Asked),
}

/// [`Next`] after the first's `reply` to `ask` (`Err`: no answer, why).
/// Only a request to take over is asked again, and only as [`Ask::Show`].
pub fn after(ask: Ask, reply: Result<Answer, String>) -> Next {
    match (ask, reply) {
        (_, Err(why)) => Next::Exit(Asked::Unreachable(Some(why))),
        // Only a release before 0.1.0-rc.14 shows its window when asked to
        // quit: it can't hand over.
        (Ask::TakeOver, Ok(Answer::Show)) => Next::Exit(Asked::Older),
        (Ask::Show, Ok(Answer::Show)) => Next::Exit(Asked::Shown),
        (_, Ok(Answer::Stay)) => Next::Exit(Asked::Stayed),
        (_, Ok(Answer::HandOver)) => Next::Wait(Answer::HandOver),
        (Ask::TakeOver, Ok(a @ (Answer::QuitForUpdate | Answer::QuitForNewer))) => Next::Wait(a),
        (Ask::TakeOver, Ok(Answer::Ignore)) => Next::Again(Ask::Show),
        (Ask::Show, Ok(Answer::QuitForUpdate | Answer::QuitForNewer | Answer::Ignore)) => {
            Next::Exit(Asked::Unreachable(Some("it gave the answer meant for the updater".into())))
        }
    }
}

impl Answer {
    /// The first copy's reply line.
    pub fn reply(self) -> &'static str {
        match self {
            Answer::Show => "shown\n",
            Answer::HandOver => "quitting\n",
            Answer::QuitForUpdate => "updating\n",
            Answer::QuitForNewer => "quitting for newer\n",
            Answer::Stay => "staying\n",
            Answer::Ignore => "ignored\n",
        }
    }

    /// The asker's reading of the reply.
    pub fn from_reply(line: &str) -> Option<Answer> {
        match line.trim() {
            "shown" => Some(Answer::Show),
            "quitting" => Some(Answer::HandOver),
            "updating" => Some(Answer::QuitForUpdate),
            "quitting for newer" => Some(Answer::QuitForNewer),
            "staying" => Some(Answer::Stay),
            "ignored" => Some(Answer::Ignore),
            _ => None,
        }
    }
}

/// At most this many later starts in a minute ask the first copy anything;
/// a start past it only logs and exits. Whatever starts copies in a loop,
/// the app adds nothing to it.
pub const ASKS_PER_MINUTE: usize = 3;

/// The asks file's text (one Unix second per line) with an ask at `now`:
/// its new text, the last minute's asks only (a time ahead of `now` is
/// dropped), and how many that minute holds, this one included.
pub fn note_ask(text: &str, now: u64) -> (String, usize) {
    let mut times: Vec<u64> =
        text.lines().filter_map(|l| l.trim().parse().ok()).filter(|&t| t <= now && now - t < 60).collect();
    times.push(now);
    (times.iter().map(|t| format!("{t}\n")).collect(), times.len())
}

/// Whether a later start may ask, as the `asks` of the last minute (this
/// one's included) stand.
pub fn may_ask(asks: usize) -> bool {
    asks <= ASKS_PER_MINUTE
}

/// What a later copy did about the first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Asked {
    /// It asked; the first showed its window.
    Shown,
    /// It could not ask, or got no answer, with the reason when there is
    /// one.
    Unreachable(Option<String>),
    /// It started in the tray only, so it did not ask.
    Tray,
    /// It did not ask: this many later starts in the last minute.
    TooMany(usize),
    /// It asked; the first said it would quit but still held the name.
    QuitLate,
    /// It asked the first to quit; the first, of a release before
    /// 0.1.0-rc.14, showed its window instead: it can't hand over.
    Older,
    /// It asked the first to quit; the first, of the same release or a
    /// newer one, showed its window instead.
    Stayed,
}

/// The notice a later copy shows before it exits, after `asked`: when
/// another copy holds the app's name and doesn't answer, doesn't quit, or
/// is of a release that can't hand over. None when the check failed (no
/// other copy is known to run), and none for a start at login.
pub fn notice(claim: &Claim, asked: &Asked) -> Option<Notice> {
    match (claim, asked) {
        (Claim::Held, Asked::Unreachable(_) | Asked::QuitLate) => Some(NOT_ANSWERING),
        (Claim::Held, Asked::Older) => Some(OLDER_RUNNING),
        _ => None,
    }
}

/// The log's line for a later copy that exits, after `asked`. `holder`:
/// the first copy's process ID, when known; `told`: it showed a notice
/// ([`notice`]).
pub fn exit_line(claim: &Claim, name: &str, holder: Option<u32>, asked: &Asked, told: bool) -> String {
    let told = if told { "; a notice says so" } else { "" };
    let asked = match asked {
        Asked::Shown => "it was asked to show its window".to_string(),
        Asked::Stayed => "it was asked to show its window, since this copy isn't of a newer release".into(),
        Asked::Unreachable(None) => "it could not be asked to show its window".to_string(),
        Asked::Unreachable(Some(why)) => format!("it didn't answer ({why})"),
        Asked::Tray => "this copy started in the tray only, so the other was not asked to show its window".into(),
        Asked::TooMany(n) => {
            format!("{n} later starts in the last minute (at most {ASKS_PER_MINUTE} ask), so this one did not ask it")
        }
        Asked::QuitLate => "it said it would quit for this copy, but still held the lock 10 s later".into(),
        Asked::Older => "it showed its window instead of quitting, as releases before 0.1.0-rc.14 do".into(),
    };
    let name = match holder {
        Some(pid) => format!("{name}, pid {pid}"),
        None => name.to_string(),
    };
    match claim {
        Claim::First => format!("instance: the first copy ({name})"),
        Claim::Held => format!("instance: another copy is running ({name}); {asked}{told}; exiting"),
        Claim::Failed(why) => {
            format!(
                "instance: the check failed ({name}: {why}), so another copy is taken to be running; {asked}; exiting"
            )
        }
    }
}

/// The log's line for a copy that took over, after the first copy's
/// `answer` that it quits (macOS): it ran from a place that goes away, or
/// is of an older release.
pub fn took_over_line(name: &str, answer: Answer) -> String {
    if answer == Answer::HandOver {
        format!("instance: the first copy ({name}), after the copy that ran from a place that goes away quit for it")
    } else {
        format!("instance: the first copy ({name}), after the copy of an older release quit for it")
    }
}

/// The log's line for a copy that runs after its notice, the other copy
/// having ended meanwhile (macOS).
pub fn after_notice_line(name: &str) -> String {
    format!("instance: the first copy ({name}), after the other copy ended while the notice was up")
}

/// The log's line for a copy that exits after its notice, the other copy
/// still holding `name` (macOS).
pub fn still_held_line(name: &str) -> String {
    format!("instance: after the notice, another copy still holds {name}; exiting")
}

/// The first copy's log line when it quits for a later copy of a newer
/// release (macOS).
pub const NEWER_QUIT_LINE: &str = "exit: a copy of a newer release started, so this one quits for it";

/// The first copy's log line when it quits for a later copy (macOS).
pub fn hand_over_line(first: Place) -> String {
    format!(
        "exit: a copy from a folder that lasts started, and this one runs from {}, so it quits for it",
        first.where_words()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_first_copy_runs_and_a_failed_check_exits() {
        assert_eq!(verdict(&Claim::First, false), Verdict::Run);
        assert_eq!(verdict(&Claim::First, true), Verdict::Run);
        assert_eq!(verdict(&Claim::Held, false), Verdict::Exit { show_other: true });
        // Start at login while the app runs: its window stays as it is.
        assert_eq!(verdict(&Claim::Held, true), Verdict::Exit { show_other: false });
        // rc.6 ran here, as a second app.
        let denied = Claim::Failed(windows_error(5));
        assert_eq!(verdict(&denied, false), Verdict::Exit { show_other: true });
        assert_eq!(verdict(&denied, true), Verdict::Exit { show_other: false });
        assert_eq!(verdict(&Claim::Failed(windows_error(6)), false), Verdict::Exit { show_other: true });
        assert_eq!(verdict(&Claim::Failed("anything".into()), false), Verdict::Exit { show_other: true });
    }

    #[test]
    fn each_outcome_has_its_line() {
        let name = r"Local\6529 Validator app";
        assert_eq!(line(&Claim::First, name, None), r"instance: the first copy (Local\6529 Validator app)");
        assert_eq!(
            line(&Claim::Held, name, Some(true)),
            r"instance: another copy is running (Local\6529 Validator app); it was asked to show its window; exiting"
        );
        assert_eq!(
            line(&Claim::Held, name, None),
            r"instance: another copy is running (Local\6529 Validator app); this copy started in the tray only, so the other was not asked to show its window; exiting"
        );
        assert_eq!(
            line(&Claim::Failed(windows_error(5)), name, Some(false)),
            r"instance: the check failed (Local\6529 Validator app: access denied, Windows error 5), so another copy is taken to be running; it could not be asked to show its window; exiting"
        );
        assert_eq!(windows_error(1450), "Windows error 1450");
    }

    #[test]
    fn where_the_app_runs_from() {
        let app = "/Applications/6529 Validator.app/Contents/MacOS/validator-app";
        assert_eq!(Place::of(app, false), Place::Lasting);
        assert_eq!(
            Place::of("/Users/a/Applications/6529 Validator.app/Contents/MacOS/validator-app", false),
            Place::Lasting
        );
        // Opened from the disk image (no quarantine: no translocation).
        assert_eq!(
            Place::of("/Volumes/6529 Validator/6529 Validator.app/Contents/MacOS/validator-app", true),
            Place::DiskImage
        );
        // From the disk image or Downloads, quarantined: macOS's temporary copy.
        let moved = "/private/var/folders/xy/abc123/T/AppTranslocation/00000000-0000-4000-8000-000000000000/d/6529 Validator.app/Contents/MacOS/validator-app";
        assert_eq!(Place::of(moved, true), Place::Translocated);
        assert_eq!(Place::of(moved, false), Place::Translocated);
        assert!(Place::Lasting.move_words().is_none());
        assert!(Place::DiskImage
            .move_words()
            .unwrap()
            .contains("Drag 6529 Validator to Applications and open it there."));
        assert!(Place::Translocated
            .move_words()
            .unwrap()
            .contains("Drag 6529 Validator to Applications and open it there."));
    }

    /// A copy whose program is in the app's update folder (the copy an
    /// update keeps for going back, opened from the Dock) is a place that
    /// goes away, so the validator isn't set up from it. It hands over to a
    /// copy from Applications, of any release (after a Go back the kept one
    /// is the newer), and never takes over from one.
    #[test]
    fn a_copy_in_the_update_folder_is_kept_not_lasting() {
        use std::path::Path;
        let d = std::env::temp_dir().join(format!("validator-app-instance-kept-{}", std::process::id()));
        let program = |app: &Path| app.join("Contents").join("MacOS").join("validator-app");
        let update = d.join("update");
        let kept = update.join("previous").join("6529 Validator.app");
        assert_eq!(Place::at(&program(&kept), false, &d), Place::Kept);
        assert_eq!(Place::at(&program(&update.join("new").join("6529 Validator.app")), false, &d), Place::Kept);
        let app = Path::new("/Applications/6529 Validator.app/Contents/MacOS/validator-app");
        assert_eq!(Place::at(app, false, &d), Place::Lasting);
        assert_eq!(Place::at(&program(&d.join("updates").join("6529 Validator.app")), false, &d), Place::Lasting);
        let image = Path::new("/Volumes/6529 Validator/6529 Validator.app/Contents/MacOS/validator-app");
        assert_eq!(Place::at(image, true, &d), Place::DiskImage);
        assert!(!Place::Kept.lasting());
        assert!(Place::Kept.move_words().unwrap().ends_with("Quit it, then open 6529 Validator from Applications."));
        assert_eq!(request(Place::Kept), "show kept\n");
        // A first copy kept hands over to a later one from Applications.
        assert_eq!(answer(Place::Kept, "0.31.3", &request(Place::Lasting)), Answer::HandOver);
        assert_eq!(answer(Place::Kept, "0.31.3", &take_over_request(Place::Lasting, "0.31.2")), Answer::HandOver);
        assert_eq!(answer(Place::Kept, "0.31.3", &request(Place::DiskImage)), Answer::Show);
        // The updater's request is for the app it replaced, not this one.
        assert_eq!(answer(Place::Kept, "0.31.3", QUIT_FOR_UPDATE), Answer::Ignore);
        // A later copy kept only asks a first one to show its window, even
        // of an older release.
        assert_eq!(first_ask(Place::Kept, Some(Place::Lasting)), Ask::Show);
        assert_eq!(first_ask(Place::Kept, None), Ask::Show);
        assert_eq!(answer(Place::Lasting, "0.31.2", &request(Place::Kept)), Answer::Show);
        // A later copy from Applications asks a first one kept to take over.
        assert_eq!(first_ask(Place::Lasting, Some(Place::Kept)), Ask::TakeOver);
    }

    /// The step from 0.31.1 to 0.31.2, with the Dock opening the copy the
    /// update kept: 0.31.1 runs first from the update folder and takes
    /// itself for the app in place (it knows no Place::Kept), then 6529
    /// Validator 0.31.2 opens from Applications. It sees where the first
    /// copy runs and asks it to take over, and 0.31.1 quits for the newer
    /// release, so the holder isn't left on the kept copy. A kept copy of
    /// 0.31.2 or later hands over the same way, whatever its release.
    #[test]
    fn a_copy_from_applications_takes_over_from_a_kept_one() {
        let ask = first_ask(Place::Lasting, Some(Place::Kept));
        assert_eq!(ask, Ask::TakeOver);
        let line = ask_line(ask, Place::Lasting, "0.31.2");
        assert_eq!(line, take_over_request(Place::Lasting, "0.31.2"));
        // 0.31.1's answer, as a copy that runs from a folder that lasts.
        let old = answer(Place::Lasting, "0.31.1", &line);
        assert_eq!(old, Answer::QuitForNewer);
        assert_eq!(after(ask, Ok(old)), Next::Wait(Answer::QuitForNewer));
        // One that knows it is kept hands over, a newer release too.
        for mine in ["0.31.2", "0.31.3"] {
            let new = answer(Place::Kept, mine, &line);
            assert_eq!(new, Answer::HandOver, "{mine}");
            assert_eq!(after(ask, Ok(new)), Next::Wait(Answer::HandOver));
        }
        // A first copy from the disk image is still asked to show its window.
        assert_eq!(first_ask(Place::Lasting, Some(Place::DiskImage)), Ask::Show);
        assert_eq!(first_ask(Place::Lasting, Some(Place::Translocated)), Ask::Show);
    }

    /// B138: the tester opened the app from the disk image (macOS's
    /// temporary copy), then from Applications. rc.7's second copy asked
    /// LaunchServices, which started a third, and so on. Now the first
    /// quits for the copy in Applications, which runs; any other pair: the
    /// first shows its window and the later copy exits.
    #[test]
    fn a_copy_from_applications_takes_over_from_the_disk_images() {
        for first in [Place::DiskImage, Place::Translocated] {
            assert_eq!(answer(first, "0.1.0-rc.15", &request(Place::Lasting)), Answer::HandOver);
            assert_eq!(answer(first, "0.1.0-rc.15", &request(Place::DiskImage)), Answer::Show);
            assert_eq!(answer(first, "0.1.0-rc.15", &request(Place::Translocated)), Answer::Show);
        }
        for asker in [Place::Lasting, Place::DiskImage, Place::Translocated] {
            assert_eq!(
                answer(Place::Lasting, "0.1.0-rc.15", &request(asker)),
                Answer::Show,
                "a lasting first copy never quits"
            );
        }
        // Anything else on the socket only shows the window.
        assert_eq!(answer(Place::DiskImage, "0.1.0-rc.15", ""), Answer::Show);
        assert_eq!(answer(Place::DiskImage, "0.1.0-rc.15", "quit\n"), Answer::Show);
        assert_eq!(answer(Place::DiskImage, "0.1.0-rc.15", "show elsewhere\n"), Answer::Show);
        // The updater's request: only the app it replaced quits.
        assert_eq!(answer(Place::Lasting, "0.1.0-rc.15", QUIT_FOR_UPDATE), Answer::QuitForUpdate);
        for first in [Place::DiskImage, Place::Translocated] {
            assert_eq!(answer(first, "0.1.0-rc.15", QUIT_FOR_UPDATE), Answer::Ignore);
        }
        assert_eq!(answer(Place::Lasting, "0.1.0-rc.15", "quit-for-update now\n"), Answer::Show);
        for a in
            [Answer::Show, Answer::HandOver, Answer::QuitForUpdate, Answer::QuitForNewer, Answer::Stay, Answer::Ignore]
        {
            assert_eq!(Answer::from_reply(a.reply()), Some(a));
        }
        assert_eq!(Answer::from_reply(""), None);
        assert_eq!(request(Place::Lasting), "show lasting\n");
    }

    /// However copies get started, no more than three a minute ask.
    #[test]
    fn at_most_three_asks_a_minute() {
        let (text, n) = note_ask("", 1_000);
        assert_eq!((text.as_str(), n), ("1000\n", 1));
        assert!(may_ask(n));
        let (text, n) = note_ask(&text, 1_010);
        let (text, n3) = note_ask(&text, 1_020);
        assert!(may_ask(n) && may_ask(n3));
        assert_eq!(n3, 3);
        let (_, n4) = note_ask(&text, 1_030);
        assert_eq!(n4, 4);
        assert!(!may_ask(n4));
        // A start every half second, as rc.7's loop: the fourth and every
        // later one stops.
        let mut text = String::new();
        let asked: Vec<bool> = (0..40)
            .map(|i| {
                let (t, n) = note_ask(&text, 5_000 + i / 2);
                text = t;
                may_ask(n)
            })
            .collect();
        assert_eq!(asked.iter().filter(|a| **a).count(), 3);
        // A minute later, one may ask again; old lines and junk are dropped.
        let (text, n) = note_ask(&text, 5_000 + 20 + 60);
        assert_eq!(n, 1, "{text}");
        assert_eq!(note_ask("junk\n\n5\n", 100).1, 1);
        // A clock that went back: the times ahead are dropped.
        assert_eq!(note_ask("2000\n2001\n", 1_000).1, 1);
    }

    #[test]
    fn a_later_copy_says_what_it_did() {
        assert_eq!(
            exit_line(&Claim::Held, "app.lock", Some(4321), &Asked::Shown, false),
            "instance: another copy is running (app.lock, pid 4321); it was asked to show its window; exiting"
        );
        assert_eq!(
            exit_line(&Claim::Held, "app.lock", None, &Asked::Unreachable(Some("Connection refused".into())), true),
            "instance: another copy is running (app.lock); it didn't answer (Connection refused); a notice says so; exiting"
        );
        // Windows: setting the first's event failed.
        assert_eq!(
            exit_line(&Claim::Held, r"Local\6529 Validator app", None, &Asked::Unreachable(None), false),
            r"instance: another copy is running (Local\6529 Validator app); it could not be asked to show its window; exiting"
        );
        assert_eq!(
            exit_line(&Claim::Held, "app.lock", Some(7), &Asked::TooMany(4), false),
            "instance: another copy is running (app.lock, pid 7); 4 later starts in the last minute (at most 3 ask), so this one did not ask it; exiting"
        );
        assert!(exit_line(&Claim::Held, "app.lock", Some(7), &Asked::QuitLate, true)
            .contains("still held the lock 10 s later"));
        assert_eq!(
            took_over_line("app.lock", Answer::HandOver),
            "instance: the first copy (app.lock), after the copy that ran from a place that goes away quit for it"
        );
        assert_eq!(
            hand_over_line(Place::DiskImage),
            "exit: a copy from a folder that lasts started, and this one runs from the disk image, so it quits for it"
        );
    }

    /// Releases in order: the candidates by number, then the release.
    #[test]
    fn a_newer_release_is_told_by_its_name() {
        assert!(newer("0.1.0-rc.15", "0.1.0-rc.14"));
        assert!(newer("0.1.0-rc.10", "0.1.0-rc.9"), "by number, not by letter");
        assert!(newer("0.1.0", "0.1.0-rc.15"));
        assert!(newer("0.2.0-rc.1", "0.1.0"));
        assert!(newer("1.0.0", "0.9.9"));
        for (theirs, mine) in [
            ("0.1.0-rc.14", "0.1.0-rc.14"),
            ("0.1.0-rc.14", "0.1.0-rc.15"),
            ("0.1.0-rc.15", "0.1.0"),
            ("0.1.0-rc.15", "junk"),
            ("junk", "0.1.0-rc.15"),
            ("0.1.0-beta.2", "0.1.0-rc.1"),
            ("0.1", "0.0.9"),
            ("0.1.0.1", "0.1.0"),
            ("", "0.1.0-rc.1"),
        ] {
            assert!(!newer(theirs, mine), "{theirs} after {mine}");
        }
    }

    /// The request to take over: 0.1.0-rc.14 reads its first line as the
    /// updater's request; from 0.1.0-rc.15 the first copy reads both, and
    /// quits only for a newer release from a folder that lasts.
    #[test]
    fn the_first_copy_quits_only_for_a_newer_release() {
        let req = take_over_request(Place::Lasting, "0.1.0-rc.15");
        assert_eq!(req, "quit-for-update\nfrom lasting 0.1.0-rc.15\n");
        assert_eq!(req.lines().next().map(|l| l.trim() == QUIT_FOR_UPDATE.trim()), Some(true));
        assert!(has_second_line(QUIT_FOR_UPDATE) && has_second_line("quit-for-update"));
        assert!(!has_second_line("show lasting\n") && !has_second_line(""));
        assert_eq!(answer(Place::Lasting, "0.1.0-rc.14", &req), Answer::QuitForNewer);
        assert_eq!(answer(Place::Lasting, "0.1.0-rc.15", &req), Answer::Stay, "the same release");
        assert_eq!(answer(Place::Lasting, "0.1.0-rc.16", &req), Answer::Stay, "a newer first copy");
        assert_eq!(answer(Place::Lasting, "junk", &req), Answer::Stay, "a release it can't place");
        // A first copy from a place that goes away quits for one that lasts,
        // whatever the releases.
        for first in [Place::DiskImage, Place::Translocated] {
            assert_eq!(answer(first, "0.1.0-rc.16", &req), Answer::HandOver);
        }
        // Never for a copy from a place that goes away.
        let from_image = take_over_request(Place::DiskImage, "0.1.0-rc.16");
        assert_eq!(answer(Place::Lasting, "0.1.0-rc.14", &from_image), Answer::Stay);
        assert_eq!(answer(Place::DiskImage, "0.1.0-rc.14", &from_image), Answer::Stay);
        // The updater's request alone, as before.
        assert_eq!(answer(Place::Lasting, "0.1.0-rc.16", QUIT_FOR_UPDATE), Answer::QuitForUpdate);
        assert_eq!(answer(Place::DiskImage, "0.1.0-rc.16", QUIT_FOR_UPDATE), Answer::Ignore);
        // A second line in another form: it stays.
        for odd in ["quit-for-update\njunk\n", "quit-for-update\nfrom lasting\n", "quit-for-update\nfrom moon 9.9.9\n"]
        {
            assert_eq!(answer(Place::Lasting, "0.1.0-rc.14", odd), Answer::Stay, "{odd:?}");
        }
    }

    /// What a later copy asks, and what it does with each reply.
    #[test]
    fn what_a_later_copy_asks_and_does_next() {
        assert_eq!(first_ask(Place::Lasting, None), Ask::TakeOver);
        assert_eq!(first_ask(Place::Lasting, Some(Place::Lasting)), Ask::TakeOver);
        // A first copy from a place that goes away: the request every
        // release since the socket came hands over for.
        assert_eq!(first_ask(Place::Lasting, Some(Place::DiskImage)), Ask::Show);
        assert_eq!(first_ask(Place::Lasting, Some(Place::Translocated)), Ask::Show);
        for here in [Place::DiskImage, Place::Translocated] {
            assert_eq!(first_ask(here, None), Ask::Show, "{here:?} never takes over");
        }
        assert_eq!(ask_line(Ask::Show, Place::Lasting, "0.1.0-rc.15"), "show lasting\n");
        assert_eq!(
            ask_line(Ask::TakeOver, Place::Lasting, "0.1.0-rc.15"),
            take_over_request(Place::Lasting, "0.1.0-rc.15")
        );
        let shown = Next::Exit(Asked::Shown);
        let wrong = Next::Exit(Asked::Unreachable(Some("it gave the answer meant for the updater".into())));
        let cases = [
            (Ask::TakeOver, Ok(Answer::QuitForNewer), Next::Wait(Answer::QuitForNewer)),
            // 0.1.0-rc.14, as for the updater.
            (Ask::TakeOver, Ok(Answer::QuitForUpdate), Next::Wait(Answer::QuitForUpdate)),
            (Ask::TakeOver, Ok(Answer::HandOver), Next::Wait(Answer::HandOver)),
            // 0.1.0-rc.14 from the disk image: ask it to show its window.
            (Ask::TakeOver, Ok(Answer::Ignore), Next::Again(Ask::Show)),
            // 0.1.0-rc.13 and older show their window whatever they are
            // asked: they can't hand over. A later release says it stays.
            (Ask::TakeOver, Ok(Answer::Show), Next::Exit(Asked::Older)),
            (Ask::TakeOver, Ok(Answer::Stay), Next::Exit(Asked::Stayed)),
            (Ask::Show, Ok(Answer::Show), shown),
            (Ask::Show, Ok(Answer::HandOver), Next::Wait(Answer::HandOver)),
            (Ask::Show, Ok(Answer::QuitForUpdate), wrong.clone()),
            (Ask::Show, Ok(Answer::QuitForNewer), wrong.clone()),
            (Ask::Show, Ok(Answer::Ignore), wrong),
            (Ask::TakeOver, Err("timed out".into()), Next::Exit(Asked::Unreachable(Some("timed out".into())))),
        ];
        for (ask, reply, want) in cases {
            assert_eq!(after(ask, reply.clone()), want, "{ask:?} {reply:?}");
        }
    }

    /// The notice comes only when another copy holds the name and doesn't
    /// answer, doesn't quit, or runs a replaced program.
    #[test]
    fn a_notice_only_when_the_other_copy_needs_the_holder() {
        let older = Asked::Older;
        assert_eq!(notice(&Claim::Held, &Asked::Unreachable(Some("refused".into()))), Some(NOT_ANSWERING));
        assert_eq!(notice(&Claim::Held, &Asked::Unreachable(None)), Some(NOT_ANSWERING));
        assert_eq!(notice(&Claim::Held, &Asked::QuitLate), Some(NOT_ANSWERING));
        assert_eq!(notice(&Claim::Held, &older), Some(OLDER_RUNNING));
        for asked in [Asked::Shown, Asked::Stayed, Asked::Tray, Asked::TooMany(4)] {
            assert_eq!(notice(&Claim::Held, &asked), None, "{asked:?}");
        }
        // The check failed: no other copy is known to run.
        assert_eq!(notice(&Claim::Failed("denied".into()), &Asked::Unreachable(None)), None);
        assert_eq!(notice(&Claim::Failed("denied".into()), &older), None);
        assert_eq!(
            exit_line(&Claim::Held, "app.lock", Some(7), &Asked::Unreachable(Some("Connection refused".into())), true),
            "instance: another copy is running (app.lock, pid 7); it didn't answer (Connection refused); a notice says so; exiting"
        );
        assert_eq!(
            exit_line(&Claim::Held, "app.lock", Some(7), &older, true),
            "instance: another copy is running (app.lock, pid 7); it showed its window instead of quitting, as \
             releases before 0.1.0-rc.14 do; a notice says so; exiting"
        );
        assert_eq!(
            took_over_line("app.lock", Answer::QuitForNewer),
            "instance: the first copy (app.lock), after the copy of an older release quit for it"
        );
        assert_eq!(took_over_line("app.lock", Answer::QuitForUpdate), took_over_line("app.lock", Answer::QuitForNewer));
        assert_eq!(
            after_notice_line("app.lock"),
            "instance: the first copy (app.lock), after the other copy ended while the notice was up"
        );
        assert_eq!(
            still_held_line("app.lock"),
            "instance: after the notice, another copy still holds app.lock; exiting"
        );
    }

    /// Only a first copy of a release before 0.1.0-rc.14 answers "shown"
    /// to a request to take over: it can't hand over, whenever it started,
    /// so the later copy shows the notice.
    #[test]
    fn a_release_that_cannot_hand_over_is_told_by_its_answer() {
        assert_eq!(after(Ask::TakeOver, Ok(Answer::Show)), Next::Exit(Asked::Older));
        assert_eq!(notice(&Claim::Held, &Asked::Older), Some(OLDER_RUNNING));
        assert_eq!(notice(&Claim::Failed("denied".into()), &Asked::Older), None);
        // Asked to show its window, any release shows it: no notice.
        assert_eq!(notice(&Claim::Held, &Asked::Shown), None);
    }
}
