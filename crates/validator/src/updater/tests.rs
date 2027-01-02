//! The updater's tests: its checks of the list and the node's record, and
//! whole runs on a system that installs by writing files.

use super::*;
use node_api::install::DebArch;
use node_api::sm::auto::{Outcome, Phase};
use releases::{Release, ReleaseFile};
use sha2::Digest;
use std::sync::Mutex;

pub(super) const SECRET: [u8; 32] = [7; 32];
const A: &str = "0.1.0-rc.14";
const B: &str = "0.1.0-rc.15";

pub(super) fn key() -> [u8; 65] {
    keys::eip712::public_key_of_secret(&SECRET).unwrap()
}

fn tmp(name: &str) -> PathBuf {
    // Parallel tests can use the same name in the same process.
    static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let d = std::env::temp_dir().join(format!("validator-updater-{name}-{}-{n}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn two_computers_with_the_same_name_keep_separate_files() {
    let first = tmp("same-name");
    let marker = first.join("state");
    std::fs::write(&marker, b"first").unwrap();
    let second = tmp("same-name");
    assert_ne!(first, second);
    assert_eq!(std::fs::read(marker).unwrap(), b"first");
    assert!(!second.join("state").exists());
}

/// One run of the updater that went through, trusting lists signed with
/// `keys` and co-signed with the test key (`releases::testing`). A run that
/// found the lock taken did nothing ([`Ran::Busy`]), so it runs again once
/// the lock is free: a child another test thread forked holds the last
/// run's lock until it starts its own program, longer under load. A
/// skipped run never counts as one that ran.
fn run_once(sys: &dyn System, data: &DataDir, keys: &[[u8; 65]], env: &dyn Env) -> Res<()> {
    run_with(sys, data, releases::testing::historical_trust(keys), env)
}

fn run_with(sys: &dyn System, data: &DataDir, trust: Trust<'_>, env: &dyn Env) -> Res<()> {
    let until = std::time::Instant::now() + Duration::from_secs(10);
    loop {
        match run_here(sys, data, trust, env)? {
            Ran::Done => return Ok(()),
            Ran::Busy if std::time::Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
            Ran::Busy => panic!("the updater's lock stayed taken for 10 seconds"),
        }
    }
}

fn sha(bytes: &[u8]) -> String {
    releases::hex(&sha2::Sha256::digest(bytes))
}

/// A release's program and its `release.json` in `dir`; its software ID.
pub(super) fn program(dir: &Path, version: &str) -> [u8; 32] {
    std::fs::create_dir_all(dir).unwrap();
    let exe = format!("the validator of {version}").into_bytes();
    std::fs::write(dir.join("validator"), &exe).unwrap();
    let manifest = serde_json::json!({
        "format": 1, "name": "validator", "version": "0.1.0", "commit": version,
        "targets": { crate::software::target(): { "sha256": sha(&exe) } }
    })
    .to_string()
    .into_bytes();
    std::fs::write(dir.join("release.json"), &manifest).unwrap();
    keys::keccak256(&manifest)
}

/// The .deb of `version`.
fn deb(version: &str) -> (String, Vec<u8>) {
    (format!("6529-validator_{version}_amd64.deb"), format!("the package of {version}").into_bytes())
}

pub(super) fn release(version: &str, id: [u8; 32]) -> Release {
    let (name, bytes) = deb(version);
    Release {
        version: version.into(),
        channel: "test".into(),
        severity: None,
        reason: None,
        date: "2026-11-09".into(),
        commit: "a10aa4e53aa578d58335ba89d258bedd46b5c81f".into(),
        software_id: format!("0x{}", releases::hex(&id)),
        notes: "Notes.".into(),
        notes_url: None,
        files: vec![ReleaseFile { name, size: bytes.len() as u64, sha256: sha(&bytes) }],
    }
}

/// The list's order.
fn newest_first(rels: &mut [Release]) {
    rels.sort_by(|x, y| Version::parse(&y.version).unwrap().cmp(&Version::parse(&x.version).unwrap()));
}

fn feed(sequence: u64, releases: Vec<Release>) -> Feed {
    Feed {
        format: 1,
        sequence,
        published: "2026-11-09T12:00:00Z".into(),
        download_page: None,
        min_supported: None,
        deadline: None,
        deadline_reason: None,
        unsafe_versions: vec![],
        checkpoints: vec![],
        beacon_checkpoint: None,
        backup_duty: None,
        rule_starts: vec![],
        content: None,
        releases,
    }
}

/// `f`, signed, as the node holds it and the updater keeps it.
pub(super) fn envelope(f: &Feed) -> Vec<u8> {
    envelope_by(&SECRET, f)
}

/// `f`, co-signed with the test key as 6529 co-signs each list, and
/// signed with `secret`.
fn envelope_by(secret: &[u8; 32], f: &Feed) -> Vec<u8> {
    envelope_of(secret, &releases::testing::co_signed(&f.canonical()))
}

/// `json`, as it is, signed with `secret`, as one envelope.
pub(super) fn envelope_of(secret: &[u8; 32], json: &[u8]) -> Vec<u8> {
    let sig = keys::eip712::sign_prehash(secret, &releases::digest(json)).unwrap();
    let addr = keys::eip712::address_of_secret(secret).unwrap().to_string();
    let sig = releases::SigFile::new(&addr, &sig).to_bytes();
    releases::envelope::encode(json, &sig)
}

/// The node holds `f`, signed, and has downloaded and checked `version`'s
/// .deb.
fn node_holds(data: &DataDir, f: &Feed, version: Option<&str>) {
    std::fs::create_dir_all(data.update()).unwrap();
    std::fs::write(data.update().join(crate::update::HELD_FILE), envelope(f)).unwrap();
    let dir = install::dir(data.root());
    std::fs::create_dir_all(&dir).unwrap();
    let Some(v) = version else { return };
    let (name, bytes) = deb(v);
    std::fs::write(dir.join(&name), &bytes).unwrap();
    let r = Ready {
        format: install::READY_FORMAT,
        version: v.into(),
        name,
        size: bytes.len() as u64,
        sha256: sha(&bytes),
        from: A.into(),
        previous: None,
        install: "deb".into(),
        checked_unix: 1,
    };
    std::fs::write(dir.join(install::READY_FILE), serde_json::to_vec(&r).unwrap()).unwrap();
}

/// What the stand-in node answers.
#[derive(Default)]
struct World {
    now: u64,
    /// The release the node answers as; `None`: it doesn't answer.
    answering: Option<String>,
    /// What the new release does once installed: answer, or not.
    new_answers: bool,
    /// Pauses so far.
    pauses: u32,
    /// The wall clock was set back an hour.
    set_back: bool,
    /// ... at this many pauses.
    set_back_at: Option<u32>,
    /// Looks the node leaves unanswered before it answers again.
    mute: u32,
    voting: bool,
    /// At this many pauses, the holder installs this release's program by
    /// hand in this folder.
    by_hand: Option<(u32, PathBuf, String)>,
    /// The cycles the status lists.
    cycles: Vec<node_api::status::CycleRecord>,
    /// The keys the status lists, by keyId.
    keys: Vec<String>,
    /// When the computer last started ([`Env::boot`]).
    boot: u64,
}

struct Fake {
    world: Mutex<World>,
}

impl Env for Fake {
    fn now(&self) -> u64 {
        let w = self.world.lock().unwrap();
        if w.set_back {
            w.now - 3_600
        } else {
            w.now
        }
    }
    fn mono(&self) -> u64 {
        self.world.lock().unwrap().now
    }
    fn boot(&self) -> u64 {
        self.world.lock().unwrap().boot
    }
    fn pause(&self) {
        let mut w = self.world.lock().unwrap();
        w.now += SAMPLE_EVERY.as_secs();
        w.pauses += 1;
        assert!(w.pauses < 1_000, "the watch never ends");
        if w.set_back_at == Some(w.pauses) {
            w.set_back = true;
        }
        if let Some((at, lib, version)) = w.by_hand.clone() {
            if w.pauses == at {
                program(&lib, &version);
            }
        }
    }
    fn status(&self, _: &DataDir) -> Option<Probe> {
        let v = {
            let mut w = self.world.lock().unwrap();
            if w.mute > 0 {
                w.mute -= 1;
                return None;
            }
            w.answering.clone()?
        };
        let mut s: node_api::status::StatusSnapshot =
            serde_json::from_str(include_str!("../../../node-api/tests/diagnose_status.json")).unwrap();
        s.release = v.clone();
        s.restart_gap = Some(if self.world.lock().unwrap().voting { Gap::Wait("Voting.".into()) } else { Gap::Safe });
        s.update = Some(node_api::status::UpdateView { current: v, listed: true, ..Default::default() });
        let w = self.world.lock().unwrap();
        s.cycles = w.cycles.clone();
        // The node's clock is the updater's here.
        s.now_unix = w.now;
        let mut j = serde_json::to_value(&s).unwrap();
        j["keys"] = w.keys.iter().map(|k| serde_json::json!({ "key": { "key_id": k } })).collect();
        Probe::parse(&serde_json::to_vec(&j).unwrap())
    }
    fn run(&self, _: &DataDir) -> Option<String> {
        Some("run-1".into())
    }
}

/// A .deb system that installs by writing the release's program, and goes
/// back by writing the old one.
struct Deb {
    own: PathBuf,
    lib: PathBuf,
    world: std::sync::Arc<Fake>,
    calls: Mutex<Vec<String>>,
    after_keep: Option<fn(&Deb, &DataDir)>,
    resumed: Mutex<Option<std::fs::File>>,
    no_copy: bool,
    at_recovery: Option<fn(&Deb)>,
    after_install: Option<fn(&Deb, &DataDir)>,
    /// The install writes a key this release doesn't know into config.toml
    /// (as a newer release, or its holder, may).
    new_key: bool,
    /// The system can put config.toml back ([`System::put_config`]).
    puts_config: bool,
    /// The system knows going back would change nothing
    /// ([`System::go_back_refusal`]), as Windows across a version drop
    /// without the installer of the release installed.
    refuses_back: bool,
    /// The system says it is Windows (the holder's Go back asked through
    /// the app is Windows' alone).
    windows: bool,
    /// When the program installed was put in place, as the system says.
    since: Option<u64>,
    /// The way back ends with Windows finishing it at the next restart.
    back_restart: bool,
    /// The release whose installers it holds, for the holder's Go back.
    ready_to: Option<String>,
    /// The way back uninstalls, fails, and installs this release again:
    /// another file of its program.
    back_reinstalls: Option<&'static str>,
    /// The way back swaps the program, and then fails (the service
    /// doesn't start).
    back_fails: bool,
    back_removed: bool,
    /// The service's command line asks for no page (`--no-ui`).
    no_page: bool,
    /// While the way back waits, the holder's own install of this release
    /// ends: the way back stops (`BY_HAND`), as Windows' does. No
    /// installer touches config.toml.
    hand_in_back: Option<&'static str>,
    /// Releases put in place, one at a time, to see what the step's check
    /// says of each ([`probe_with`]), into `seen`.
    probe: Vec<String>,
    seen: Mutex<Vec<(String, Probed)>>,
    /// The installer ends so, and installs nothing.
    install_ends: Option<Installed>,
    /// With [`Deb::install_ends`]: the files of the release before go
    /// back, and the package install is left unfinished, so the status
    /// gives the holder's line ([`Deb::back_line`]), as Linux's way back
    /// without its kept .deb does.
    back_unfinished: bool,
    /// The line [`System::blocked`] gives.
    back_line: Mutex<Option<String>>,
    /// [`System::finished_as_told`].
    finished: std::sync::atomic::AtomicBool,
    /// The way back leaves [`BACK_NOTE`] for the result line
    /// ([`System::take_back_note`]), naming the release gone back to.
    note_on_back: bool,
    back_note: Mutex<Option<(String, String)>>,
    /// [`System::left_stopped`].
    stays_stopped: bool,
    /// [`System::keep_validator`]: the runs that looked, and what it says.
    keeps: Mutex<u32>,
    keep_line: Option<&'static str>,
}

/// What Linux's way back says when only the files went back.
const BACK_NOTE: &str = "Only the files of 0.1.0-rc.14 went back, as another install held the computer's package \
                         system, so dpkg still lists the newer release until the next update installs.";

/// The holder's line when going back left the package install unfinished.
const BACK_LINE: &str = "Going back left this validator's package install unfinished. To finish it, run the command.";

/// Each release put in place, and what the check said of it.
type Probed = Vec<(String, bool)>;

/// A key the releases under test don't know.
const NEW_KEY: &str = "[a_section_from_later]\nkey = 1\n";

impl System for Deb {
    fn install(&self) -> Install {
        if self.windows {
            Install::Windows
        } else {
            Install::Deb(DebArch::Amd64)
        }
    }
    fn installed_program(&self) -> PathBuf {
        self.lib.join("validator")
    }
    fn own_dir(&self) -> Result<PathBuf, String> {
        std::fs::create_dir_all(&self.own).map_err(|e| e.to_string())?;
        Ok(self.own.clone())
    }
    fn service_without_page(&self) -> bool {
        self.no_page
    }
    fn remove_self(&self) -> Vec<String> {
        self.calls.lock().unwrap().push("take the updater off".into());
        vec!["its timer is off".into()]
    }
    fn blocked(&self) -> Option<String> {
        self.back_line.lock().unwrap().clone()
    }
    fn finished_as_told(&self) -> bool {
        self.finished.load(std::sync::atomic::Ordering::SeqCst)
    }
    fn forget_finished(&self) {
        self.finished.store(false, std::sync::atomic::Ordering::SeqCst);
    }
    fn take_back_note(&self) -> Option<(String, String)> {
        self.back_note.lock().unwrap().take()
    }
    fn left_stopped(&self) -> bool {
        self.stays_stopped
    }
    fn keep_validator(&self, data: &DataDir) -> Option<String> {
        assert!(data.root().ends_with("data"), "the node's data folder");
        *self.keeps.lock().unwrap() += 1;
        self.keep_line.map(str::to_string)
    }
    fn check_release(&self, _: &Path, _: &str) -> Result<(), String> {
        Ok(())
    }
    fn lock_installs(&self, _: &Log, wait: bool) -> Result<(), String> {
        if wait {
            if let Some(change) = self.at_recovery {
                change(self);
            }
        }
        Ok(())
    }
    fn keep_way_back(&self, ctx: &Ctx<'_>, from: &str) -> Result<(), String> {
        self.calls.lock().unwrap().push(format!("keep {from}"));
        if let Some(change) = self.after_keep {
            change(self, ctx.data);
        }
        if self.no_copy {
            return Err("no installer kept".into());
        }
        Ok(())
    }
    fn install_file(&self, ctx: &Ctx<'_>, copy: &Path, from: &str, to: &str) -> Installed {
        assert!(copy.starts_with(&self.own), "it installs its own copy");
        if !self.probe.is_empty() {
            let probe: Vec<&str> = self.probe.iter().map(String::as_str).collect();
            self.seen.lock().unwrap().push(("install".into(), probe_with(&self.lib, ctx, &probe)));
        }
        self.calls.lock().unwrap().push(format!("install {to} over {from}"));
        if let Some(end) = &self.install_ends {
            if self.back_unfinished {
                program(&self.lib, from);
                *self.back_line.lock().unwrap() = Some(BACK_LINE.into());
            }
            return end.clone();
        }
        program(&self.lib, to);
        if let Some(change) = self.after_install {
            change(self, ctx.data);
        }
        if self.new_key {
            let cfg = self.lib.parent().unwrap().join("data").join("config.toml");
            let old = std::fs::read_to_string(&cfg).unwrap_or_default();
            std::fs::write(&cfg, format!("{old}{NEW_KEY}")).unwrap();
        }
        let mut w = self.world.world.lock().unwrap();
        w.answering = w.new_answers.then(|| to.to_string());
        Installed::Done
    }
    fn puts_config(&self) -> bool {
        self.puts_config
    }
    fn asked_back_refusal(&self) -> Option<String> {
        (!self.windows).then(|| "only the updater on Windows goes back this way".into())
    }
    fn installed_since(&self) -> Option<u64> {
        self.since
    }
    fn back_ready(&self, _: &Ctx<'_>, _: &str) -> Option<String> {
        self.ready_to.clone()
    }
    fn go_back_refusal(&self, _: &Ctx<'_>, _: &str) -> Option<String> {
        self.refuses_back.then(|| sm::NO_INSTALLER_KEPT.into())
    }
    fn put_config(&self, data: &Path, bytes: &[u8], _: Option<(u32, u32, u32)>) -> Result<(), String> {
        if !self.puts_config {
            return Err(CANT_PUT_BACK.into());
        }
        std::fs::write(data.join("config.toml"), bytes).map_err(|e| e.to_string())
    }
    fn roll_back(&self, ctx: &Ctx<'_>, to: &str) -> Result<(), String> {
        // The holder's Go back is on record before anything changes.
        if let Some(r) = read_handled(&self.own).requests.last() {
            self.calls.lock().unwrap().push(format!("record {} {}", r.key, r.outcome));
        }
        self.calls.lock().unwrap().push(format!("back to {to}"));
        if self.back_restart {
            return Err(sm::RESTART_TO_GO_BACK.into());
        }
        if !self.probe.is_empty() {
            let probe: Vec<&str> = self.probe.iter().map(String::as_str).collect();
            self.seen.lock().unwrap().push(("back".into(), probe_with(&self.lib, ctx, &probe)));
        }
        if let Some(v) = self.hand_in_back {
            program(&self.lib, v);
            return Err(sm::BY_HAND.into());
        }
        if self.back_removed {
            std::fs::remove_file(self.lib.join("validator")).unwrap();
            return Err("neither installer is allowed".into());
        }
        if let Some(v) = self.back_reinstalls {
            let exe = self.lib.join("validator");
            std::fs::remove_file(&exe).unwrap();
            program(&self.lib, v);
            let f = std::fs::File::options().write(true).open(&exe).unwrap();
            f.set_modified(UNIX_EPOCH + Duration::from_secs(1_234_567)).unwrap();
            return Err(format!("{to} didn't install (Windows Installer ended with 1603)"));
        }
        program(&self.lib, to);
        if self.note_on_back {
            *self.back_note.lock().unwrap() = Some((to.into(), BACK_NOTE.into()));
        }
        if self.back_fails {
            return Err("the service didn't start".into());
        }
        self.world.world.lock().unwrap().answering = Some(to.into());
        Ok(())
    }
}

/// A computer on A, whose node holds a list offering B and has downloaded
/// it; `between`: releases listed between A and B.
fn computer(name: &str, new_answers: bool, between: &[&str]) -> (DataDir, Deb) {
    computer_of(name, new_answers, between, A, B, false)
}

/// [`computer`] with releases `a` (installed) and `b` of the caller's;
/// `setup`, each listed with a Setup.exe as well.
fn computer_of(name: &str, new_answers: bool, between: &[&str], a_v: &str, b_v: &str, setup: bool) -> (DataDir, Deb) {
    let root = tmp(name);
    let data = DataDir::new(root.join("data"));
    std::fs::create_dir_all(data.root()).unwrap();
    std::fs::write(data.config(), "").unwrap();
    std::fs::write(data.lock(), b"").unwrap();
    let lib = root.join("lib");
    let a = program(&lib, a_v);
    let b = program(&root.join("b"), b_v);
    let mut rels = vec![release(a_v, a), release(b_v, b)];
    if setup {
        for r in &mut rels {
            let name = format!("6529-Validator-Setup-{}-x64.exe", r.version);
            r.files.push(ReleaseFile { name, size: 7, sha256: "ab".repeat(32) });
        }
    }
    for (i, v) in between.iter().enumerate() {
        rels.push(release(v, [i as u8 + 40; 32]));
    }
    newest_first(&mut rels);
    node_holds(&data, &feed(10, rels), Some(b_v));
    let world = std::sync::Arc::new(Fake {
        world: Mutex::new(World {
            now: releases::time::parse_utc("2026-11-09T14:00:00Z").unwrap(),
            answering: Some(a_v.into()),
            new_answers,
            pauses: 0,
            set_back: false,
            set_back_at: None,
            mute: 0,
            voting: false,
            by_hand: None,
            boot: 0,
            cycles: Vec::new(),
            keys: Vec::new(),
        }),
    });
    let sys = Deb {
        own: root.join("updater"),
        lib,
        world,
        calls: Mutex::new(Vec::new()),
        after_keep: None,
        resumed: Mutex::new(None),
        no_copy: false,
        at_recovery: None,
        after_install: None,
        new_key: false,
        puts_config: true,
        refuses_back: false,
        windows: false,
        since: Some(0),
        back_restart: false,
        ready_to: None,
        back_reinstalls: None,
        back_fails: false,
        back_removed: false,
        no_page: false,
        hand_in_back: None,
        probe: Vec::new(),
        seen: Mutex::new(Vec::new()),
        install_ends: None,
        back_unfinished: false,
        back_line: Mutex::new(None),
        finished: std::sync::atomic::AtomicBool::new(false),
        note_on_back: false,
        back_note: Mutex::new(None),
        stays_stopped: false,
        keeps: Mutex::new(0),
        keep_line: None,
    };
    (data, sys)
}

// The release has been copied, the installer lock taken and the way back
// kept. A change at this point must still stop the install on this run.
fn check_install_change(name: &str, change: fn(&Deb, &DataDir), floor: u64) {
    let (data, mut sys) = computer(name, true, &[]);
    sys.after_keep = Some(change);
    let start = sys.world.now();
    run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    assert_eq!(*sys.calls.lock().unwrap(), [format!("keep {A}")]);
    let state = kept_of(&sys);
    assert_eq!(state.floor, floor);
    assert_eq!(state.machine.phase, Phase::Idle);
    assert!(state.machine.refused.is_none() && state.machine.tries.is_none());
    assert_eq!(sys.world.world.lock().unwrap().answering.as_deref(), Some(A));

    // A later signed list and a safe gap permit a normal retry.
    sys.after_keep = None;
    sys.world.world.lock().unwrap().now = start;
    sys.world.world.lock().unwrap().voting = false;
    std::fs::write(data.config(), "").unwrap();
    let ids = sys.own.join("ids");
    let list = feed(12, vec![release(B, program(&ids, B)), release(A, program(&ids, A))]);
    node_holds(&data, &list, Some(B));
    run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    assert_eq!(sys.calls.lock().unwrap().last(), Some(&format!("install {B} over {A}")));
}

#[test]
fn activation_respects_a_new_unsafe_list() {
    check_install_change(
        "unsafe-during-copy",
        |sys, data| {
            let ids = sys.own.join("ids");
            let mut list = feed(11, vec![release(B, program(&ids, B)), release(A, program(&ids, A))]);
            list.unsafe_versions.push(releases::UnsafeVersion { version: B.into(), reason: "Withdrawn.".into() });
            node_holds(data, &list, None);
        },
        11,
    );
}

#[test]
fn activation_rechecks_the_switch_and_unreadable_settings() {
    check_install_change(
        "off-during-copy",
        |_, data| {
            std::fs::write(data.config(), "[update]\nauto = false\n").unwrap();
        },
        10,
    );
    check_install_change(
        "broken-during-copy",
        |_, data| {
            std::fs::write(data.config(), "[update]\ncheck = ").unwrap();
        },
        10,
    );
}

#[test]
fn activation_refuses_an_expired_list_or_lost_download_record() {
    check_install_change(
        "stale-during-copy",
        |sys, _| {
            sys.world.world.lock().unwrap().now += 31 * 86_400;
        },
        10,
    );
    check_install_change(
        "record-during-copy",
        |_, data| {
            std::fs::remove_file(install::dir(data.root()).join(install::READY_FILE)).unwrap();
        },
        10,
    );
}

#[test]
fn activation_waits_for_a_new_vote_or_a_lost_answer() {
    check_install_change(
        "vote-during-copy",
        |sys, _| {
            sys.world.world.lock().unwrap().voting = true;
        },
        10,
    );
    check_install_change(
        "mute-during-copy",
        |sys, _| {
            sys.world.world.lock().unwrap().mute = 1;
        },
        10,
    );
}

#[test]
fn activation_still_allows_a_node_that_has_not_answered_for_an_hour() {
    let (data, sys) = computer("unanswered-before-copy", true, &[]);
    sys.world.world.lock().unwrap().answering = None;
    run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty());
    sys.world.world.lock().unwrap().now += sm::UNANSWERED_SECS;
    run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    assert_eq!(sys.calls.lock().unwrap().last(), Some(&format!("install {B} over {A}")));
}

#[test]
fn activation_preserves_the_holders_install_by_hand() {
    let (data, mut sys) = computer("hand-during-copy", true, &[]);
    sys.after_keep = Some(|sys, _| {
        program(&sys.lib, "0.1.0-rc.16");
    });
    run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    assert_eq!(*sys.calls.lock().unwrap(), [format!("keep {A}")]);
    let refused = kept_of(&sys).machine.refused.unwrap();
    assert_eq!((refused.version.as_str(), refused.why), (B, sm::Why::ByHand));
}

fn waiting_status(sys: &Deb) -> UpdaterStatus {
    UpdaterStatus::parse(&std::fs::read(sys.own.join(install::UPDATER_STATUS_FILE)).unwrap()).unwrap()
}

#[test]
fn activation_silence_is_not_a_stopped_node_while_the_node_holds_its_lock() {
    let (data, sys) = computer("quiet-node", true, &[]);
    let owner = std::fs::OpenOptions::new().read(true).write(true).open(data.lock()).unwrap();
    owner.try_lock().unwrap();
    sys.world.world.lock().unwrap().answering = None;
    let run = || run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    run();
    sys.world.world.lock().unwrap().now += sm::UNANSWERED_SECS;
    run();
    assert!(sys.calls.lock().unwrap().is_empty());
    assert!(kept_of(&sys).machine.unanswered_since.is_none());
    assert!(waiting_status(&sys).waiting_for.is_some());

    // After the node stops, the hour counts from the first silent look
    // that found the lock free.
    owner.unlock().unwrap();
    run();
    assert!(sys.calls.lock().unwrap().is_empty());
    sys.world.world.lock().unwrap().now += sm::UNANSWERED_SECS;
    run();
    assert_eq!(sys.calls.lock().unwrap().last(), Some(&format!("install {B} over {A}")));
}

#[test]
fn activation_silence_does_not_create_or_assume_a_missing_lock() {
    let (data, sys) = computer("no-node-lock", true, &[]);
    std::fs::remove_file(data.lock()).unwrap();
    sys.world.world.lock().unwrap().answering = None;
    run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    sys.world.world.lock().unwrap().now += sm::UNANSWERED_SECS;
    run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty());
    assert!(!data.lock().exists());
}

#[test]
fn activation_silence_requires_the_lock_still_free_after_the_copy() {
    let (data, mut sys) = computer("node-resumed", true, &[]);
    sys.world.world.lock().unwrap().answering = None;
    sys.after_keep = Some(|sys, data| {
        let owner = std::fs::OpenOptions::new().read(true).write(true).open(data.lock()).unwrap();
        owner.try_lock().unwrap();
        *sys.resumed.lock().unwrap() = Some(owner);
    });
    run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    sys.world.world.lock().unwrap().now += sm::UNANSWERED_SECS;
    run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    assert_eq!(*sys.calls.lock().unwrap(), [format!("keep {A}")]);
    assert!(kept_of(&sys).machine.refused.is_none());
}

#[test]
fn activation_silence_respects_stop_only_after_the_node_stops() {
    let (data, sys) = computer("stopping", true, &[]);
    let owner = std::fs::OpenOptions::new().read(true).write(true).open(data.lock()).unwrap();
    owner.try_lock().unwrap();
    std::fs::write(data.root().join(node_api::sm::intent::STOPPED_FILE), b"").unwrap();
    sys.world.world.lock().unwrap().voting = true;
    run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty());
    owner.unlock().unwrap();
    sys.world.world.lock().unwrap().answering = None;
    run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    assert_eq!(sys.calls.lock().unwrap().last(), Some(&format!("install {B} over {A}")));
}

fn windows_package(name: &str, previous: bool, between: bool) -> (DataDir, Deb) {
    let (data, mut sys) = computer(name, true, &[]);
    sys.windows = true;
    sys.no_copy = true;
    let next = if between { "0.1.0-rc.16" } else { B };
    let ids = sys.own.join("ids");
    let mut rels = vec![release(next, program(&ids, next)), release(A, program(&ids, A))];
    if between {
        rels.insert(1, release(B, program(&ids, B)));
    }
    let bytes = b"test setup";
    for r in &mut rels {
        let name = format!("6529-Validator-Setup-{}-x64.exe", r.version);
        r.files = vec![ReleaseFile { name, size: bytes.len() as u64, sha256: sha(bytes) }];
    }
    let file = &rels[0].files[0];
    let ready = Ready {
        format: install::READY_FORMAT,
        version: next.into(),
        name: file.name.clone(),
        size: file.size,
        sha256: file.sha256.clone(),
        from: A.into(),
        previous: None,
        install: Install::Windows.word().into(),
        checked_unix: 1,
    };
    node_holds(&data, &feed(11, rels), None);
    let dir = install::dir(data.root());
    std::fs::write(dir.join(&ready.name), bytes).unwrap();
    std::fs::write(dir.join(install::READY_FILE), serde_json::to_vec(&ready).unwrap()).unwrap();
    if previous {
        let mut kept = Kept::default();
        kept.machine.installed_last =
            Some(sm::Refused { version: A.into(), sha256: sha(b"earlier setup"), why: sm::Why::Failed });
        std::fs::write(sys.own.join(STATE_FILE), serde_json::to_vec(&kept).unwrap()).unwrap();
    }
    (data, sys)
}

#[test]
fn activation_windows_waits_for_a_missing_repeat_installs_way_back() {
    let (data, mut sys) = windows_package("windows-held-missing", true, false);
    run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    assert_eq!(*sys.calls.lock().unwrap(), [format!("keep {A}")]);
    let state = kept_of(&sys);
    assert!(state.machine.refused.is_none() && state.machine.tries.is_none());
    let shown = waiting_status(&sys);
    assert_eq!(shown.skipped_for.as_deref(), Some(B));
    assert!(shown.skipped.unwrap().contains("by hand"));
    sys.no_copy = false;
    run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    assert_eq!(sys.calls.lock().unwrap().last(), Some(&format!("install {B} over {A}")));
    assert!(waiting_status(&sys).skipped.is_none());
}

#[test]
fn activation_windows_keeps_the_first_update_and_the_skip_over_releases() {
    for (previous, between, next) in [(false, false, B), (true, true, "0.1.0-rc.16")] {
        let (data, sys) = windows_package("windows-no-back", previous, between);
        run_once(&sys, &data, &[key()], &*sys.world).unwrap();
        assert_eq!(sys.calls.lock().unwrap().last(), Some(&format!("install {next} over {A}")));
    }
}

/// rc.26: what the updater skips for a reason the node can't see goes in
/// its status, so the page says it: a release no list names, a newest
/// release it may not install, a config.toml it can't read. Nothing newer,
/// or switched off, says nothing.
#[test]
fn the_status_says_what_the_run_skipped() {
    let status =
        |sys: &Deb| UpdaterStatus::parse(&std::fs::read(sys.own.join(install::UPDATER_STATUS_FILE)).unwrap()).unwrap();
    assert_eq!(Nothing::Unlisted.skipped().as_deref(), Some(UNLISTED_LINE));
    assert_eq!(Nothing::NotAllowed("x.".into()).skipped().as_deref(), Some("x."));
    for n in [Nothing::NotNewer, Nothing::StaleList, Nothing::NotDownloaded("no checked download".into())] {
        assert_eq!(n.skipped(), None, "{n:?}");
    }
    // Installed by hand from a build the list doesn't name.
    let (data, sys) = computer("skip-unlisted", true, &[]);
    program(&sys.lib, "0.1.0-rc.14.9");
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty());
    let s = status(&sys);
    assert_eq!((s.shown, s.skipped.as_deref(), s.skipped_for), (sm::Shown::Idle, Some(UNLISTED_LINE), None));
    // Off: nothing to say.
    std::fs::write(data.config(), "[update]\nauto = false\n").unwrap();
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!((status(&sys).shown, status(&sys).skipped), (sm::Shown::Off, None));
    // A config.toml the updater can't read: nothing installs, and the
    // status says why.
    let (data, sys) = computer("skip-config", true, &[]);
    std::fs::write(data.config(), "[update\nauto = ").unwrap();
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty());
    assert_eq!(status(&sys).skipped.as_deref(), Some(CONFIG_UNREAD_LINE));
    // Read again: installed, and nothing skipped.
    std::fs::write(data.config(), "").unwrap();
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().iter().any(|c| c == &format!("install {B} over {A}")));
    assert_eq!(status(&sys).skipped, None);
    // The newest release one the updater may not install: the line names
    // it, so the node says it only while that release is on offer.
    let (data, sys) = computer("skip-unsafe", true, &[]);
    let ids = tmp("skip-unsafe-ids");
    let mut rels = vec![release(A, program(&ids, A)), release(B, program(&ids, B))];
    newest_first(&mut rels);
    let mut list = feed(11, rels);
    list.unsafe_versions = vec![releases::UnsafeVersion { version: B.into(), reason: "x".into() }];
    node_holds(&data, &list, Some(B));
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty());
    let s = status(&sys);
    assert_eq!(
        (s.skipped.as_deref(), s.skipped_for.as_deref()),
        (Some(format!("{B} is listed as unsafe, so it doesn't install by itself.").as_str()), Some(B))
    );
}

/// A list without a post-quantum co-signature that verifies installs
/// nothing: none, one by the test key that doesn't verify, one by 6529's
/// key (which these runs don't trust) or a member that can't be read. The
/// updater refuses it as any list that doesn't verify, says why, and keeps
/// no copy of it. The same list co-signed installs, and the line that its
/// co-signature verified is said once a list. Must fail: an install from a
/// list without a co-signature that verifies, or the line on every run.
#[test]
fn only_a_list_whose_co_signature_verifies_installs() {
    let zeros = |key: &str| {
        format!("{{\"algorithm\":\"ml-dsa-87\",\"key\":\"{key}\",\"signature\":\"{}AA==\"}}", "A".repeat(6168))
    };
    for (name, member, said) in [
        ("pq-none", None, "it carries no post-quantum co-signature, which this release requires"),
        ("pq-fails", Some(zeros(releases::TEST_FEED_PQ_KEY_ID)), "its post-quantum co-signature doesn't verify"),
        (
            "pq-unknown",
            Some(zeros(releases::pq::RELEASES_PQ_KEY_ID)),
            "its post-quantum co-signature is by a key this release doesn't know",
        ),
        (
            "pq-unreadable",
            Some("{\"algorithm\":\"ml-dsa-87\"}".to_string()),
            "its post-quantum co-signature can't be read",
        ),
    ] {
        let (data, sys) = computer(name, true, &[]);
        std::fs::write(data.config(), "[update]\nauto = true\n").unwrap();
        let held = data.update().join(crate::update::HELD_FILE);
        let good = std::fs::read(&held).unwrap();
        let (json, _) = releases::envelope::decode(&good).unwrap();
        let body = releases::pq::split(json).unwrap().unwrap().0;
        let bare = match &member {
            Some(e) => releases::testing::with_member(&body, e),
            None => body,
        };
        std::fs::write(&held, envelope_of(&SECRET, &bare)).unwrap();
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        let log = || std::fs::read_to_string(sys.own.join("updater.log")).unwrap_or_default();
        assert!(sys.calls.lock().unwrap().is_empty(), "{name}: {:?}", sys.calls.lock().unwrap());
        assert!(log().contains(&format!("the release list the node holds doesn't verify ({said}")), "{}", log());
        assert!(!sys.own.join(LIST_FILE).exists(), "{name}: no copy kept");
        // Co-signed: it installs, and the co-signature's line is said once.
        std::fs::write(held, good).unwrap();
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        assert!(sys.calls.lock().unwrap().iter().any(|c| c == &format!("install {B} over {A}")), "{name}");
        let verified =
            format!("release list 10: post-quantum co-signature verified (key {})", releases::TEST_FEED_PQ_KEY_ID);
        assert_eq!(log().matches(&verified).count(), 1, "{}", log());
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        assert_eq!(log().matches("release list 10: ").count(), 1, "{}", log());
    }
}

#[test]
fn the_named_list_is_replaced_whole_only_when_the_release_is_listed() {
    let (data, sys) = computer("named-list", true, &[]);
    let installed = program(&sys.lib, A);
    let held = data.update().join(crate::update::HELD_FILE);
    let named = sys.own.join(NAMED_LIST_FILE);
    let run = || run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    node_holds(&data, &feed(10, vec![release(A, installed)]), None);
    run();
    assert_eq!(std::fs::read(&named).unwrap(), std::fs::read(&held).unwrap());

    // Replacing the file gives it a new identity. Rewriting it in place would keep the old one.
    #[cfg(unix)]
    let file_id = || std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&named).unwrap());
    #[cfg(windows)]
    let file_id = || windows::file_index(&named).unwrap();
    #[cfg(any(unix, windows))]
    let first = file_id();
    node_holds(&data, &feed(11, vec![release(A, installed)]), None);
    let second = std::fs::read(&held).unwrap();
    run();
    #[cfg(any(unix, windows))]
    assert_ne!(file_id(), first);
    assert_eq!(std::fs::read(&named).unwrap(), second);

    // A newer list can drop this release. Keep the last envelope that named it.
    node_holds(&data, &feed(12, vec![]), None);
    run();
    assert_eq!(std::fs::read(sys.own.join(LIST_FILE)).unwrap(), std::fs::read(&held).unwrap());
    assert_eq!(std::fs::read(&named).unwrap(), second);
    assert!(sys.calls.lock().unwrap().is_empty());
}

/// The lists the updater kept before this release, without the
/// co-signature, are refused as any kept list that doesn't verify: the way
/// back has no list from them, and the floor stays where the state put it.
/// Must fail: a kept list taken on its ECDSA signature alone.
#[test]
fn kept_lists_without_a_co_signature_are_not_read() {
    let own = tmp("pq-kept");
    let f = feed(12, vec![]);
    let bare = envelope_of(&SECRET, &f.canonical());
    let keys = [key()];
    let trust = releases::testing::trust(&keys);
    for file in [LIST_FILE, NAMED_LIST_FILE] {
        std::fs::write(own.join(file), &bare).unwrap();
    }
    let published = releases::time::parse_utc(&f.published).unwrap();
    assert_eq!((kept_list(&own, trust, published), named_list(&own, trust, published)), (None, None));
    assert_eq!(read_kept(&own, trust, Real.now()).floor, 0);
    for file in [LIST_FILE, NAMED_LIST_FILE] {
        std::fs::write(own.join(file), envelope(&f)).unwrap();
    }
    assert_eq!(kept_list(&own, trust, published - 300).map(|f| f.sequence), Some(12));
    assert_eq!(named_list(&own, trust, published - 300).map(|f| f.sequence), Some(12));
    assert_eq!(kept_list(&own, trust, published - 301), None);
    assert_eq!(named_list(&own, trust, published - 301), None);
    assert_eq!(read_kept(&own, trust, Real.now()).floor, 12);
    assert_eq!(read_kept(&own, trust, published - 301).floor, 0);
    assert_eq!(read_kept(&own, trust, published - 300).floor, 12);
}

/// rc.26: every run looks at the validator's own service first, the run
/// that installs and the ones with nothing to do alike, and logs what it
/// did; a look that did nothing says nothing.
#[test]
fn each_run_looks_at_the_validators_service_first() {
    let (data, mut sys) = computer("keep", true, &[]);
    std::fs::write(data.config(), "[update]\nauto = true\n").unwrap();
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(*sys.keeps.lock().unwrap(), 1);
    assert!(sys.calls.lock().unwrap().iter().any(|c| c == &format!("install {B} over {A}")));
    let log = || std::fs::read_to_string(sys.own.join("updater.log")).unwrap_or_default();
    assert!(!log().contains("loaded again"), "{}", log());
    sys.keep_line = Some("the validator's agent wasn't loaded: loaded again");
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(*sys.keeps.lock().unwrap(), 3);
    assert_eq!(log().matches("the validator's agent wasn't loaded: loaded again").count(), 2, "{}", log());
}

/// The holder's Go back on Windows across a version drop, asked through the
/// app ([`install::GO_BACK_FILE`]): the updater's shell goes back through the
/// machine's own guard, outside the machine, which then sees the release
/// before installed and refuses the one left by hand: no
/// [`sm::Effect::RollBack`] of its own. Each request is handled once, by its
/// id, on record before anything changes: one it can't act on is said once,
/// and nothing is tried again; the file stays, the node's.
#[test]
fn the_holders_go_back_across_a_drop_runs_once_through_the_shell() {
    const OLD: &str = "0.1.0-rc.26";
    const NEW: &str = "0.27.0";
    let path = |data: &DataDir| install::dir(data.root()).join(install::GO_BACK_FILE);
    let asked = |data: &DataDir, id: char, to: &str, from: &str, at: u64| {
        let id = id.to_string().repeat(32);
        let r = install::BackAsked {
            format: install::GO_BACK_FORMAT,
            id,
            to: to.into(),
            from: from.into(),
            asked_unix: at,
        };
        std::fs::write(path(data), serde_json::to_vec(&r).unwrap()).unwrap();
    };
    let backs = |sys: &Deb| sys.calls.lock().unwrap().iter().filter(|c| c.starts_with("back to")).count();
    let said = |sys: &Deb, why: &str| {
        let log = std::fs::read_to_string(sys.own.join("updater.log")).unwrap_or_default();
        log.matches(&format!("isn't done: {why}")).count()
    };
    // NEW installed and seen by a run; OLD the release before.
    let (data, mut sys) = computer_of("asked-back", false, &[], OLD, NEW, true);
    sys.windows = true;
    program(&sys.lib, NEW);
    sys.world.world.lock().unwrap().answering = Some(NEW.into());
    let run = |sys: &Deb| run_once(sys, &data, &[key()], &*sys.world.clone()).unwrap();
    run(&sys);
    assert_eq!(kept_of(&sys).machine.installed_seen.as_deref(), Some(NEW));
    let now = sys.world.world.lock().unwrap().now;
    // Refused, each said once (a second run says nothing), the file left.
    let cases: [(&dyn Fn(), &str); 7] = [
        (&|| std::fs::write(path(&data), b"not json").unwrap(), "its file isn't a request"),
        (&|| std::fs::write(path(&data), vec![b' '; 2000]).unwrap(), "its file can't be read as the validator's"),
        (&|| asked(&data, 'a', OLD, "0.26.0", now), "it was asked over 0.26.0, and 0.27.0 is installed"),
        (&|| asked(&data, 'b', OLD, NEW, now - install::GO_BACK_FRESH_SECS - 1), "it was asked more than a day ago"),
        (&|| asked(&data, 'c', OLD, NEW, now + 301), "its time is ahead of this computer's clock"),
        (&|| asked(&data, 'd', "0.27.1", NEW, now), "0.27.1 installs over 0.27.0: the app goes back to it itself"),
        (&|| asked(&data, 'e', "0.1.0-rc.25", NEW, now), "6529's release list doesn't allow going back to 0.1.0-rc.25"),
    ];
    for (write, why) in cases {
        let before = said(&sys, why);
        write();
        run(&sys);
        run(&sys);
        assert_eq!(said(&sys, why), before + 1, "{why}");
        assert!(path(&data).exists());
    }
    // A newline in `to`, and a malformed id: not a request.
    for bad in [
        format!(r#"{{"format":1,"id":"{}","to":"0.1.0-rc.26\nx","from":"0.27.0","asked_unix":{now}}}"#, "f".repeat(32)),
        format!(r#"{{"format":1,"id":"xyz","to":"0.1.0-rc.26","from":"0.27.0","asked_unix":{now}}}"#),
        format!(
            r#"{{"format":1,"id":"{}","to":"0.1.0-rc.26","from":"0.27.0","asked_unix":{now},"x":1}}"#,
            "f".repeat(32)
        ),
    ] {
        std::fs::write(path(&data), bad).unwrap();
        run(&sys);
    }
    assert_eq!(backs(&sys), 0, "{:?}", sys.calls.lock().unwrap());
    // A refused request, once read, gets its result line.
    let r = result_of(&sys);
    assert!(r.asked && r.outcome == sm::Outcome::Failed, "{r:?}");
    assert_eq!(
        r.line,
        asked_back_refused_line("0.1.0-rc.25", "6529's release list doesn't allow going back to 0.1.0-rc.25")
    );
    // Not Windows (or before 1803): the request isn't even read.
    sys.windows = false;
    asked(&data, '1', OLD, NEW, now);
    run(&sys);
    assert_eq!(backs(&sys), 0);
    let handled = std::fs::read_to_string(sys.own.join(GO_BACK_HANDLED)).unwrap();
    assert!(!handled.contains(&"1".repeat(32)), "{handled}");
    sys.windows = true;
    // Asked: the shell goes back once; the machine sees OLD and refuses NEW
    // by hand, with no way back of its own.
    asked(&data, '2', OLD, NEW, now);
    run(&sys);
    assert_eq!(backs(&sys), 1, "{:?}", sys.calls.lock().unwrap());
    let k = kept_of(&sys);
    assert_eq!(k.machine.refused.as_ref().map(|r| (r.version.as_str(), r.why)), Some((NEW, sm::Why::ByHand)));
    assert!(matches!(k.machine.phase, sm::Phase::Idle), "{:?}", k.machine.phase);
    let r = result_of(&sys);
    assert_eq!((r.outcome, r.from.as_str(), r.to.as_str()), (sm::Outcome::RolledBack, OLD, NEW));
    assert_eq!(r.line, asked_back_line(OLD, NEW));
    assert_eq!(r.line, "You asked to go back, and this validator went back from 0.27.0 to 0.1.0-rc.26.");
    assert!(r.asked);
    let record = format!("record {} going back", "2".repeat(32));
    let calls = sys.calls.lock().unwrap().clone();
    assert!(calls.contains(&record), "this request on record before the way back: {calls:?}");
    let handled = std::fs::read_to_string(sys.own.join(GO_BACK_HANDLED)).unwrap();
    assert!(handled.contains(&"2".repeat(32)) && handled.contains("went back"), "{handled}");
    // The same request again, also after an older updater rewrote the
    // state (its record of requests is the updater folder's own file): never
    // twice.
    std::fs::write(sys.own.join(STATE_FILE), b"{}").unwrap();
    run(&sys);
    assert_eq!(backs(&sys), 1);
    // NEW installed again by hand, and a new request within the day: the
    // pair isn't gone back between twice a day.
    program(&sys.lib, NEW);
    sys.world.world.lock().unwrap().answering = Some(NEW.into());
    run(&sys);
    asked(&data, '3', OLD, NEW, now);
    run(&sys);
    assert_eq!(backs(&sys), 1);
    assert_eq!(said(&sys, "going back from 0.27.0 to 0.1.0-rc.26 was done within the last day"), 1);
    // The node is told when it opens again, and a day later that it is
    // ready.
    sys.ready_to = Some(OLD.into());
    run(&sys);
    let at = read_handled(&sys.own).requests.iter().find(|r| r.key == "2".repeat(32)).unwrap().at;
    let status =
        |sys: &Deb| UpdaterStatus::parse(&std::fs::read(sys.own.join(install::UPDATER_STATUS_FILE)).unwrap()).unwrap();
    let opens = format!("Go back opens again by about {}.", when_utc(at + 86_400));
    assert_eq!(status(&sys).back_ready, None);
    assert_eq!(status(&sys).back_waits, Some(install::BackWaits { to: OLD.into(), line: opens }));
    sys.world.world.lock().unwrap().now = at + 86_400 + 1;
    run(&sys);
    assert_eq!((status(&sys).back_ready.as_deref(), status(&sys).back_waits), (Some(OLD), None));
}

/// The holder's Go back waits for the updater and for a fresh list, and
/// goes only where the shared guard lets it; the node is told when it opens,
/// with the checks a request gets; its endings each say so: a way back that
/// changed nothing may be asked again a day later, one that failed after the
/// newer release was uninstalled is never tried again (the steps by hand)
/// and doesn't stop automatic updates, one Windows finishes at the restart
/// says so and then that it went back, and config.toml put back is said,
/// also after the restart.
#[test]
fn the_holders_go_back_waits_and_says_how_it_ended() {
    const OLD: &str = "0.1.0-rc.26";
    const NEW: &str = "0.27.0";
    let path = |data: &DataDir| install::dir(data.root()).join(install::GO_BACK_FILE);
    let asked = |data: &DataDir, id: char, at: u64| {
        let id = id.to_string().repeat(32);
        let r = install::BackAsked {
            format: install::GO_BACK_FORMAT,
            id,
            to: OLD.into(),
            from: NEW.into(),
            asked_unix: at,
        };
        std::fs::write(path(data), serde_json::to_vec(&r).unwrap()).unwrap();
    };
    let backs = |sys: &Deb| sys.calls.lock().unwrap().iter().filter(|c| c.starts_with("back to")).count();
    let setup = |name: &str, between: &[&str]| {
        let (data, mut sys) = computer_of(name, false, between, OLD, NEW, true);
        sys.windows = true;
        program(&sys.lib, NEW);
        sys.world.world.lock().unwrap().answering = Some(NEW.into());
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        (data, sys)
    };
    let run = |sys: &Deb, data: &DataDir| run_once(sys, data, &[key()], &*sys.world.clone()).unwrap();
    let status =
        |sys: &Deb| UpdaterStatus::parse(&std::fs::read(sys.own.join(install::UPDATER_STATUS_FILE)).unwrap()).unwrap();
    let waits = |line: String| Some(install::BackWaits { to: OLD.into(), line });
    let at_of = |sys: &Deb, id: char| {
        read_handled(&sys.own).requests.iter().find(|r| r.key == id.to_string().repeat(32)).map(|r| r.at).unwrap()
    };
    // Idle only: while the updater checks NEW, the one it just installed,
    // nothing goes back, and the node is told by about when Go back opens,
    // to the day (`until`, the latest the check ends).
    let (data, mut sys) = computer_of("asked-probation", true, &[], OLD, NEW, true);
    run(&sys, &data);
    assert!(sys.calls.lock().unwrap().iter().any(|c| c == &format!("install {NEW} over {OLD}")));
    let Phase::Probation { until, .. } = kept_of(&sys).machine.phase else {
        panic!("{:?}", kept_of(&sys).machine.phase)
    };
    sys.windows = true;
    sys.ready_to = Some(OLD.into());
    let now = sys.world.world.lock().unwrap().now;
    asked(&data, '9', now);
    run(&sys, &data);
    assert_eq!(backs(&sys), 0);
    assert_eq!(result_of(&sys).line, asked_back_refused_line(OLD, "the updater was still checking 0.27.0"));
    let st = status(&sys);
    assert!(st.back_ready.is_none(), "{st:?}");
    let opens = format!("Go back opens when the updater has finished checking {NEW}, by about {}.", when_utc(until));
    assert!(opens.contains(" UTC on ") && opens.ends_with(" November."), "{opens}");
    assert_eq!(st.back_waits, waits(opens));
    // A release between the two on the list: the shared guard's own check.
    let (data, sys) = setup("asked-between", &["0.26.0"]);
    let now = sys.world.world.lock().unwrap().now;
    asked(&data, 'a', now);
    run(&sys, &data);
    assert_eq!(backs(&sys), 0);
    assert!(result_of(&sys).line.ends_with("6529's release list doesn't allow going back to 0.1.0-rc.26."));
    // config.toml changed since, and this system can't put it back: the
    // shared guard stops it before anything changes, and it may be asked
    // again a day later.
    let (data, mut sys) = setup("asked-settings-changed", &[]);
    let now = sys.world.world.lock().unwrap().now;
    sys.puts_config = false;
    sys.ready_to = Some(OLD.into());
    std::fs::write(sys.own.join(CONFIG_KEPT), b"").unwrap();
    std::fs::write(sys.own.join(CONFIG_KEPT_RECORD), format!(r#"{{"version":"{OLD}"}}"#)).unwrap();
    std::fs::write(data.config(), "[update]\nauto = true\n").unwrap();
    asked(&data, '1', now);
    run(&sys, &data);
    assert_eq!(backs(&sys), 0);
    let r = result_of(&sys);
    assert_eq!((r.outcome, r.asked), (sm::Outcome::Failed, true));
    assert_eq!(r.line, asked_back_failed_line(OLD, NEW, sm::SETTINGS_CHANGED));
    assert_eq!(
        r.line,
        "You asked to go back from 0.27.0 to 0.1.0-rc.26, and it didn't work: the settings changed since the install. \
         0.27.0 still runs."
    );
    let opens = format!("Go back opens again by about {}.", when_utc(at_of(&sys, '1') + 86_400));
    assert_eq!(status(&sys).back_waits, waits(opens));
    let (data, mut sys) = setup("asked-no-program", &[]);
    sys.back_removed = true;
    sys.ready_to = Some(OLD.into());
    asked(&data, 'a', now);
    run(&sys, &data);
    assert_eq!(backs(&sys), 1);
    let r = result_of(&sys);
    assert_eq!(r.outcome, sm::Outcome::Failed);
    assert!(!r.line.contains("still runs"), "{}", r.line);
    assert!(r.line.contains("verified installer from 6529.io/validator"), "{}", r.line);
    // Idle, both installers held, the list fresh: ready, and the node told.
    let (data, mut sys) = setup("asked-ready", &[]);
    sys.ready_to = Some(OLD.into());
    run(&sys, &data);
    let st = status(&sys);
    assert_eq!((st.back_ready.as_deref(), st.back_waits), (Some(OLD), None));
    // A list published more than two days ago: it waits for a newer one.
    let (data, mut sys) = setup("asked-old-list", &[]);
    sys.ready_to = Some(OLD.into());
    let published = releases::time::parse_utc("2026-11-09T12:00:00Z").unwrap();
    sys.world.world.lock().unwrap().now = published + 2 * 86_400 + 1;
    asked(&data, 'b', published + 2 * 86_400);
    run(&sys, &data);
    assert_eq!(backs(&sys), 0);
    assert!(result_of(&sys).line.contains("published more than two days ago"), "{}", result_of(&sys).line);
    assert_eq!(status(&sys).back_waits, waits("Go back opens once 6529 publishes a newer release list.".into()));
    // When the program was installed: unreadable (the steps by hand), or
    // after the ask.
    let (data, mut sys) = setup("asked-since", &[]);
    let now = sys.world.world.lock().unwrap().now;
    sys.ready_to = Some(OLD.into());
    sys.since = None;
    asked(&data, 'c', now);
    run(&sys, &data);
    assert!(result_of(&sys).line.contains("when 0.27.0 was installed can't be read"));
    assert_eq!(status(&sys).back_waits, waits(asked_back_by_hand_line(OLD, NEW)));
    sys.since = Some(now + 10);
    asked(&data, 'd', now);
    run(&sys, &data);
    assert!(result_of(&sys).line.contains("it was asked before 0.27.0 was installed"));
    assert_eq!(backs(&sys), 0);
    // The holder's own install of NEW while the way back waits: nothing of
    // the updater's ran, so the pair may be asked again a day later.
    sys.since = Some(0);
    sys.hand_in_back = Some(NEW);
    asked(&data, 'e', now);
    run(&sys, &data);
    assert_eq!(backs(&sys), 1);
    let r = result_of(&sys);
    assert_eq!((r.outcome, r.line.clone()), (sm::Outcome::Failed, asked_back_refused_line(OLD, sm::BY_HAND)));
    assert_eq!(
        r.line,
        "You asked to go back to 0.1.0-rc.26, and the updater didn't: another release was installed by hand."
    );
    sys.hand_in_back = None;
    let again = at_of(&sys, 'e') + 86_400;
    assert_eq!(status(&sys).back_waits, waits(format!("Go back opens again by about {}.", when_utc(again))));
    asked(&data, 'f', now);
    run(&sys, &data);
    assert_eq!(backs(&sys), 1);
    assert!(result_of(&sys).line.contains("didn't work within the last day"), "{}", result_of(&sys).line);
    // A day later: ready again, and it fails after NEW was uninstalled
    // (NEW installed again, another file). Automatic updates go on (no
    // "installed again by hand"), the pair is never tried again, and the
    // node gives the steps by hand.
    sys.world.world.lock().unwrap().now = again + 1;
    run(&sys, &data);
    assert_eq!((status(&sys).back_ready.as_deref(), status(&sys).back_waits), (Some(OLD), None));
    sys.back_reinstalls = Some(NEW);
    asked(&data, '2', again + 1);
    run(&sys, &data);
    assert_eq!(backs(&sys), 2);
    let r = result_of(&sys);
    assert_eq!(r.outcome, sm::Outcome::Failed);
    assert_eq!(
        r.line,
        "You asked to go back from 0.27.0 to 0.1.0-rc.26, and it didn't work: 0.1.0-rc.26 didn't install (Windows \
         Installer ended with 1603). 0.27.0 still runs."
    );
    sys.back_reinstalls = None;
    run(&sys, &data);
    let k = kept_of(&sys);
    assert_eq!(k.machine.replaced_on, None);
    assert!(k.machine.refused.as_ref().is_none_or(|r| r.why != sm::Why::Reinstalled), "{:?}", k.machine.refused);
    assert_eq!(status(&sys).back_waits, waits(asked_back_by_hand_line(OLD, NEW)));
    assert_eq!(
        asked_back_by_hand_line(OLD, NEW),
        "To go back, turn off Settings › About › Install updates automatically first, or they install 0.27.0 \
         again. Then copy 0.1.0-rc.26's Setup.exe from %ProgramData%\\6529-validator-updater\\kept\\back as \
         administrator (6529.io/validator has it too), uninstall 0.27.0, and run the copy."
    );
    sys.world.world.lock().unwrap().now += 2 * 86_400;
    let later = sys.world.world.lock().unwrap().now;
    asked(&data, '3', later);
    run(&sys, &data);
    assert_eq!(backs(&sys), 2);
    assert!(result_of(&sys).line.contains("failed before, and the updater doesn't try it again"));
    assert_eq!(status(&sys).back_waits, waits(asked_back_by_hand_line(OLD, NEW)));
    // No usable installer of NEW kept: the updater can't, and says how.
    let (data, mut sys) = setup("asked-no-installer", &[]);
    let now = sys.world.world.lock().unwrap().now;
    sys.refuses_back = true;
    asked(&data, '4', now);
    run(&sys, &data);
    assert_eq!(backs(&sys), 0);
    let r = result_of(&sys);
    assert_eq!(r.line, asked_back_cant_line(OLD, NEW));
    assert!(r
        .line
        .starts_with("You asked to go back to 0.1.0-rc.26, and the updater can't: turn off Settings › About"));
    assert_eq!(read_handled(&sys.own).requests.last().map(|r| r.outcome.clone()).as_deref(), Some(UNCHANGED));
    // Windows finishes it at the restart: said, then, once OLD runs, done,
    // with config.toml put back said in that last line.
    let (data, mut sys) = setup("asked-restart", &[]);
    let now = sys.world.world.lock().unwrap().now;
    std::fs::write(sys.own.join(CONFIG_KEPT), b"").unwrap();
    std::fs::write(sys.own.join(CONFIG_KEPT_RECORD), format!(r#"{{"version":"{OLD}"}}"#)).unwrap();
    std::fs::write(data.config(), "[update]\nauto = true\n").unwrap();
    sys.back_restart = true;
    sys.ready_to = Some(OLD.into());
    asked(&data, '7', now);
    run(&sys, &data);
    assert_eq!(result_of(&sys).line, asked_back_restart_line(OLD, NEW));
    assert_eq!(result_of(&sys).line, "You asked to go back from 0.27.0 to 0.1.0-rc.26. Restart Windows to finish.");
    // Until then, the page says so, and a new request isn't taken.
    assert_eq!(status(&sys).back_waits, waits("Restart Windows to finish going back to 0.1.0-rc.26.".into()));
    asked(&data, '6', now);
    run(&sys, &data);
    assert_eq!(backs(&sys), 1);
    assert_eq!(
        result_of(&sys).line,
        asked_back_refused_line(OLD, "Windows finishes going back from 0.27.0 to 0.1.0-rc.26 at its next restart")
    );
    sys.back_restart = false;
    program(&sys.lib, OLD);
    sys.world.world.lock().unwrap().answering = Some(OLD.into());
    run(&sys, &data);
    assert_eq!(result_of(&sys).line, format!("{} {}", asked_back_line(OLD, NEW), sm::settings_back_line(NEW)));
    assert_eq!(kept_of(&sys).machine.refused.map(|r| (r.version, r.why)), Some((NEW.to_string(), sm::Why::ByHand)));
    // config.toml put back as OLD left it: said.
    let (data, sys) = setup("asked-settings", &[]);
    let now = sys.world.world.lock().unwrap().now;
    std::fs::write(sys.own.join(CONFIG_KEPT), b"").unwrap();
    std::fs::write(sys.own.join(CONFIG_KEPT_RECORD), format!(r#"{{"version":"{OLD}"}}"#)).unwrap();
    std::fs::write(data.config(), "[update]\nauto = true\n").unwrap();
    asked(&data, '8', now);
    run(&sys, &data);
    let r = result_of(&sys);
    assert_eq!(r.line, format!("{} {}", asked_back_line(OLD, NEW), sm::settings_back_line(NEW)));
    assert_eq!(std::fs::read_to_string(data.config()).unwrap(), "");
    assert_eq!(kept_of(&sys).settings_back, None, "said in the asked line, not in the machine's next one");
}

/// A Go back asked through the app that a run left under way is settled by
/// the release installed at a later run: cut short and back on the release
/// it left, it failed, for good when the program changed (the newer
/// release was uninstalled and installed again) and for a day when it
/// didn't; one Windows didn't finish at its restart failed for good, with
/// what that finish did. Only after a restart, and only within two days:
/// later, another release's install says nothing of it.
#[test]
fn the_holders_go_back_left_under_way_is_settled_by_the_release_installed() {
    const OLD: &str = "0.1.0-rc.26";
    const NEW: &str = "0.27.0";
    let setup = |name: &str| {
        let (data, mut sys) = computer_of(name, false, &[], OLD, NEW, true);
        sys.windows = true;
        sys.ready_to = Some(OLD.into());
        program(&sys.lib, NEW);
        sys.world.world.lock().unwrap().answering = Some(NEW.into());
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        (data, sys)
    };
    let run = |sys: &Deb, data: &DataDir| run_once(sys, data, &[key()], &*sys.world.clone()).unwrap();
    let left = |sys: &Deb, outcome: &str, at: u64, program: Option<String>| {
        let one = HandledOne {
            key: "5".repeat(32),
            from: NEW.into(),
            to: OLD.into(),
            outcome: outcome.into(),
            at,
            program,
            settings: false,
        };
        std::fs::write(sys.own.join(GO_BACK_HANDLED), Handled { requests: vec![one] }.bytes()).unwrap();
    };
    let outcome = |sys: &Deb| read_handled(&sys.own).requests[0].outcome.clone();
    let waits = |sys: &Deb| {
        UpdaterStatus::parse(&std::fs::read(sys.own.join(install::UPDATER_STATUS_FILE)).unwrap()).unwrap().back_waits
    };
    let by_hand = Some(install::BackWaits { to: OLD.into(), line: asked_back_by_hand_line(OLD, NEW) });
    let cut = asked_back_failed_line(OLD, NEW, "the updater's run was cut short");
    assert_eq!(cut, "You asked to go back from 0.27.0 to 0.1.0-rc.26, and it didn't work: the updater's run was cut short. 0.27.0 still runs.");
    // Cut short, and NEW is another file since (uninstalled, installed
    // again): failed for good.
    let (data, sys) = setup("asked-cut-changed");
    let now = sys.world.world.lock().unwrap().now;
    left(&sys, GOING_BACK, now, Some("another file".into()));
    run(&sys, &data);
    assert_eq!((outcome(&sys), result_of(&sys).line), (FAILED.to_string(), cut.clone()));
    assert!(result_of(&sys).asked);
    assert_eq!(waits(&sys), by_hand);
    // Cut short before anything changed: a day's wait.
    let (data, sys) = setup("asked-cut-same");
    let now = sys.world.world.lock().unwrap().now;
    left(&sys, GOING_BACK, now, program_now(&sys.installed_program()));
    run(&sys, &data);
    assert_eq!((outcome(&sys), result_of(&sys).line), (UNCHANGED.to_string(), cut));
    assert!(waits(&sys).is_some_and(|w| w.line.starts_with("Go back opens again by about ")), "{:?}", waits(&sys));
    // Left for longer than two days: ended, with no result of its own, and
    // a later install of OLD says nothing of it.
    let (data, sys) = setup("asked-cut-old");
    let now = sys.world.world.lock().unwrap().now;
    let asked_result = |sys: &Deb| {
        std::fs::read(sys.own.join(install::UPDATER_RESULT_FILE))
            .ok()
            .and_then(|b| UpdaterResult::parse(&b).ok())
            .filter(|r| r.asked)
    };
    left(&sys, GOING_BACK, now - ASKED_OPEN - 1, Some("another file".into()));
    run(&sys, &data);
    assert_eq!(outcome(&sys), ENDED);
    program(&sys.lib, OLD);
    sys.world.world.lock().unwrap().answering = Some(OLD.into());
    run(&sys, &data);
    assert_eq!(outcome(&sys), ENDED);
    assert_eq!(asked_result(&sys), None);
    // For Windows to finish at its restart, and NEW still installed: nothing
    // until Windows has restarted. After it, the finish at the run's start
    // put NEW back (its note): failed for good, with that note.
    let (data, sys) = setup("asked-restart-failed");
    let now = sys.world.world.lock().unwrap().now;
    left(&sys, RESTART, now, program_now(&sys.installed_program()));
    let restart = asked_back_restart_line(OLD, NEW);
    sys.world.world.lock().unwrap().boot = now - 3_600;
    run(&sys, &data);
    assert_eq!(outcome(&sys), RESTART);
    let pending = "Restart Windows to finish going back to 0.1.0-rc.26.";
    assert_eq!(waits(&sys), Some(install::BackWaits { to: OLD.into(), line: pending.into() }));
    let note = "0.1.0-rc.26 didn't install when the updater finished going back (x), so 0.27.0 is installed again.";
    *sys.back_note.lock().unwrap() = Some((OLD.into(), note.into()));
    {
        let mut w = sys.world.world.lock().unwrap();
        w.now += 3_600;
        w.boot = now + sm::CLOCK_SLACK + 60;
    }
    run(&sys, &data);
    assert_eq!(outcome(&sys), FAILED);
    let r = result_of(&sys);
    assert_eq!((r.outcome, r.asked), (sm::Outcome::Failed, true));
    assert_eq!(
        r.line,
        format!("{} {note}", asked_back_failed_line(OLD, NEW, "Windows didn't finish it at the restart"))
    );
    assert_ne!(r.line, restart);
    assert_eq!(waits(&sys), by_hand);
}
/// The page's times to the day, rounded up to the minute: `until` is a
/// latest time ("by about").
#[test]
fn the_go_back_times_are_said_to_the_day() {
    let at = |s: &str| releases::time::parse_utc(s).unwrap();
    assert_eq!(when_utc(at("2026-11-24T14:05:00Z")), "14:05 UTC on 24 November");
    assert_eq!(when_utc(at("2026-11-24T14:04:01Z")), "14:05 UTC on 24 November");
    assert_eq!(when_utc(at("2026-12-31T23:59:30Z")), "00:00 UTC on 1 January");
    assert_eq!(when_utc(at("2027-03-01T00:00:00Z")), "00:00 UTC on 1 March");
}

/// The record of requests keeps the newest; when full, a file of no request
/// goes first, then a refusal, then the oldest, and a pair that failed for
/// good, or a way back under way, last. A pair blocks for good only after
/// it failed with the program changed; done, or failed with nothing
/// changed, for a day, and the line says when it opens again.
#[test]
fn the_go_back_record_keeps_what_blocks_longest() {
    let one = |key: &str, from: &str, outcome: &str, at: u64| HandledOne {
        key: key.into(),
        from: from.into(),
        to: "0.1.0-rc.26".into(),
        outcome: outcome.into(),
        at,
        program: None,
        settings: false,
    };
    let mut h = Handled::default();
    h.add(one("failed", "0.27.0", FAILED, 1));
    h.add(one("junk", "", REFUSED, 2));
    h.add(one("refused", "0.27.0", REFUSED, 3));
    for i in 0..(HANDLED_KEPT - 3) {
        h.add(one(&format!("went-{i}"), "0.27.1", WENT_BACK, 10 + i as u64));
    }
    assert_eq!(h.requests.len(), HANDLED_KEPT);
    h.add(one("new-1", "0.27.1", UNCHANGED, 100));
    assert!(!h.seen("junk") && h.seen("refused") && h.seen("failed"));
    h.add(one("new-2", "0.27.1", WENT_BACK, 101));
    assert!(!h.seen("refused") && h.seen("failed") && h.seen("went-0"));
    h.add(one("new-3", "", REFUSED, 102));
    assert!(!h.seen("went-0") && h.seen("failed") && h.seen("new-3"), "the newest stays, even of no request");
    assert_eq!(h.requests.len(), HANDLED_KEPT);
    // The pairs.
    let w = h.pair_blocks("0.27.0", "0.1.0-rc.26", 1_000_000).expect("failed for good");
    assert_eq!(w.why, "going back from 0.27.0 to 0.1.0-rc.26 failed before, and the updater doesn't try it again");
    assert_eq!(w.opens, asked_back_by_hand_line("0.1.0-rc.26", "0.27.0"));
    let day = 86_400;
    let w = h.pair_blocks("0.27.1", "0.1.0-rc.26", 101 + day - 1).expect("within the day");
    assert_eq!(w.why, "going back from 0.27.1 to 0.1.0-rc.26 was done within the last day");
    assert_eq!(w.opens, format!("Go back opens again by about {}.", when_utc(101 + day)));
    assert!(h.pair_blocks("0.27.1", "0.1.0-rc.26", 101 + day).is_none());
    let mut u = Handled::default();
    u.add(one("u", "0.27.0", UNCHANGED, 50));
    let w = u.pair_blocks("0.27.0", "0.1.0-rc.26", 60).expect("within the day");
    assert_eq!(w.why, "going back from 0.27.0 to 0.1.0-rc.26 didn't work within the last day");
    assert!(u.pair_blocks("0.27.0", "0.1.0-rc.26", 50 + day).is_none());
    assert!(u.pair_blocks("0.27.0", "0.1.0-rc.25", 60).is_none());
}

/// The holder's Go back under the real floor, including an earlier
/// release that has a valid entry and both signatures but is too old.
#[test]
fn an_asked_go_back_requires_the_first_enforcing_release_or_newer() {
    let first = releases::assess::FIRST_ENFORCING_RELEASE;
    let (prefix, patch) = first.rsplit_once('.').unwrap();
    let patch: u32 = patch.parse().unwrap();
    let after = format!("{prefix}.{}", patch + 1);
    for (name, back, current, allowed) in [
        ("asked-at-floor", first, after.as_str(), true),
        ("asked-below-floor", "0.31.12", first, false),
        ("asked-old-rc", "0.1.0-rc.26", first, false),
    ] {
        let (data, mut sys) = computer_of(name, false, &[], back, current, true);
        sys.windows = true;
        program(&sys.lib, current);
        sys.world.world.lock().unwrap().answering = Some(current.into());
        let run = || run_with(&sys, &data, releases::testing::trust(&[key()]), &*sys.world).unwrap();
        run();
        let asked = install::BackAsked {
            format: install::GO_BACK_FORMAT,
            id: "b".repeat(32),
            to: back.into(),
            from: current.into(),
            asked_unix: sys.world.world.lock().unwrap().now,
        };
        let path = install::dir(data.root()).join(install::GO_BACK_FILE);
        std::fs::write(path, serde_json::to_vec(&asked).unwrap()).unwrap();
        run();
        let result = result_of(&sys);
        assert!(result.asked, "{name}: {result:?}");
        assert_eq!(result.outcome, if allowed { Outcome::RolledBack } else { Outcome::Failed }, "{name}");
        let calls = sys.calls.lock().unwrap();
        assert_eq!(calls.contains(&format!("back to {back}")), allowed, "{name}: {calls:?}");
    }
}

/// The node's data folder and the two releases in the signed test list.
#[cfg(windows)]
#[derive(Deserialize)]
struct AskedE2e {
    data: PathBuf,
    now: String,
    back: String,
    envelope: PathBuf,
}

/// The holder's Go back on Windows (upgrade_smoke.py, scenario "asked").
/// The test program runs once as SYSTEM on a disposable machine. Its
/// test-feed build checks both signatures and the release floor, as the
/// installed updater does. Keep the node's original list for the run of
/// the previous release's updater after the Go back.
#[cfg(windows)]
#[test]
#[ignore = "end to end on Windows: upgrade_smoke.py's scenario 'asked' runs it, as SYSTEM"]
fn the_asked_go_back_runs_end_to_end_on_windows() {
    let here = std::env::current_exe().unwrap().parent().unwrap().to_path_buf();
    let p: AskedE2e = serde_json::from_slice(&std::fs::read(here.join("e2e-asked.json")).unwrap()).unwrap();
    let sys = windows::here().expect("the .msi's service names the installed program");
    let data = DataDir::new(&p.data);
    let program = sys.installed_program();
    let (now_id, kind) = crate::software::software_id_of(&program, crate::software::target(), "");
    assert_eq!(kind, crate::software::Kind::Release, "{} is a release's program", program.display());
    let bytes = std::fs::read(&p.envelope).unwrap();
    let (json, sig) = releases::envelope::decode(&bytes).unwrap();
    let list = releases::Held::verify_at(json, sig, releases::TRUSTED, Real.now()).unwrap().feed;
    // upgrade_pair.py compiles this test with the newer package. The
    // previous one must be its exact patch predecessor and still eligible.
    assert_eq!(p.now, node_api::RELEASE);
    let (series, patch) = p.now.rsplit_once('.').unwrap();
    let previous = patch.parse::<u64>().unwrap().checked_sub(1).unwrap();
    assert_eq!(p.back, format!("{series}.{previous}"));
    let day = u32::try_from(Real.now() / 86_400).unwrap();
    assert!(releases::may_go_back(&list, &p.back, &p.now, day, true));
    assert!(releases::TRUSTED.allows_release(&p.back) && releases::TRUSTED.allows_release(&p.now));
    assert_eq!(list.releases.len(), 2);
    assert_eq!(list.releases[0].version, p.now);
    assert_eq!(list.releases[0].software_id, format!("0x{}", releases::hex(&now_id)));
    assert_eq!(list.releases[1].version, p.back);
    let held = data.update().join(crate::update::HELD_FILE);
    if held.is_file() && !here.join("held.orig").exists() {
        std::fs::copy(&held, here.join("held.orig")).unwrap();
    }
    std::fs::create_dir_all(data.update()).unwrap();
    std::fs::write(&held, bytes).unwrap();
    assert_eq!(run_here(&sys, &data, releases::TRUSTED, &Real).unwrap(), Ran::Done);
    let report = serde_json::json!({
        "since": sys.installed_since(),
        "index": windows::file_index(&program),
        "program": program,
    });
    std::fs::write(here.join("e2e-asked-report.json"), serde_json::to_vec_pretty(&report).unwrap()).unwrap();
}

/// The machine's half of the holder's Go back: a run that finds the release
/// before installed, after the newer one was seen, refuses the newer one by
/// hand and asks for no way back.
#[test]
fn the_machine_sees_the_holders_go_back_and_refuses_the_release_left() {
    let s = sm::State { installed_seen: Some(B.into()), ..sm::State::default() };
    let f = sm::Facts {
        now: 1_000,
        auto: true,
        installed: A.into(),
        installed_file: None,
        candidate: None,
        gap: sm::Gap::Safe,
        answering: Some(A.into()),
        stopped: false,
        blocked: None,
        finished_as_told: false,
        no_page: false,
        boot: 0,
        vote: None,
        node_now: None,
        urgent: false,
    };
    let (n, fx) = sm::step(&s, Event::Tick(f));
    assert!(!fx.iter().any(|e| matches!(e, sm::Effect::RollBack { .. })), "{fx:?}");
    assert_eq!(n.refused.as_ref().map(|r| (r.version.as_str(), r.why)), Some((B, sm::Why::ByHand)));
}

/// rc.14 review: config.toml is put back only while the release left, or
/// the one gone back to, is the one installed, and a way back stopped for
/// the holder's own install leaves the holder's settings as they were.
#[test]
fn config_toml_never_goes_back_over_a_hand_install() {
    const C: &str = "0.1.0-rc.16";
    // B wrote a key A doesn't know, failed its watch, and the holder's own
    // install of C ends while the way back waits (Windows: another
    // installation, a minute's wait): it stops, and B's settings, the
    // holder's, are back under C.
    let (data, mut sys) = computer("config-hand", false, &[]);
    std::fs::write(data.config(), "[update]\nauto = true\n").unwrap();
    sys.new_key = true;
    sys.hand_in_back = Some(C);
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(sys.calls.lock().unwrap().last().unwrap(), &format!("back to {A}"));
    assert_eq!(std::fs::read_to_string(data.config()).unwrap(), format!("[update]\nauto = true\n{NEW_KEY}"));
    let k = kept_of(&sys);
    assert_eq!(k.machine.refused.map(|r| (r.version, r.why)), Some((B.to_string(), sm::Why::ByHand)));
    // C in place before the way back's config.toml: nothing is put back,
    // and nothing goes back.
    let ids = tmp("config-hand-ids");
    let mut rels = vec![release(A, program(&ids, A)), release(B, program(&ids, B))];
    newest_first(&mut rels);
    let list = feed(10, rels);
    let log = Log::new(None);
    let expect = [B, A];
    let kept: &[u8] = b"kept by A\n";
    sys.hand_in_back = None;
    sys.calls.lock().unwrap().clear();
    std::fs::write(data.config(), "the holder's\n").unwrap();
    let still = || !installed_other(&sys, &list, &expect);
    let ctx = Ctx { data: &data, own: &sys.own, feed: &list, log: &log, still: &still, check_launch: &|_| Ok(()) };
    assert_eq!(sys.roll_back_config(&ctx, A, Some((kept, None))).unwrap_err(), sm::BY_HAND);
    assert_eq!(std::fs::read_to_string(data.config()).unwrap(), "the holder's\n");
    assert!(sys.calls.lock().unwrap().is_empty());
    // The release left still installed: put back as before.
    program(&sys.lib, B);
    std::fs::write(data.config(), "changed by B\n").unwrap();
    assert_eq!(sys.roll_back_config(&ctx, A, Some((kept, None))), Ok(()));
    assert_eq!(std::fs::read_to_string(data.config()).unwrap(), "kept by A\n");
}

/// The releases each check of a run expects: an install, only the release
/// it installs over; a way back, the release left or the one gone back to
/// (a way back cut short may have put its files back already); never a
/// third.
#[test]
fn each_check_expects_only_the_releases_of_its_step() {
    const C: &str = "0.1.0-rc.16";
    let (data, mut sys) = computer("expects", false, &[]);
    sys.probe = vec![A.into(), B.into(), C.into()];
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(sys.calls.lock().unwrap().last().unwrap(), &format!("back to {A}"));
    let seen = sys.seen.lock().unwrap().clone();
    let t = |v: &str, b| (v.to_string(), b);
    assert_eq!(
        seen,
        vec![
            ("install".to_string(), vec![t(A, true), t(B, false), t(C, false)]),
            ("back".to_string(), vec![t(A, true), t(B, true), t(C, false)]),
        ]
    );
}

fn result_of(sys: &Deb) -> UpdaterResult {
    UpdaterResult::parse(&std::fs::read(sys.own.join(install::UPDATER_RESULT_FILE)).unwrap()).unwrap()
}

fn kept_of(sys: &Deb) -> Kept {
    serde_json::from_slice(&std::fs::read(sys.own.join(STATE_FILE)).unwrap()).unwrap()
}

#[test]
fn a_run_installs_the_downloaded_release_and_puts_it_on_probation() {
    let (data, sys) = computer("updated", true, &[]);
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(*sys.calls.lock().unwrap(), vec![format!("keep {A}"), format!("install {B} over {A}")]);
    let r = result_of(&sys);
    assert_eq!((r.outcome, r.line.as_str()), (Outcome::Updated, "Updated to 0.1.0-rc.15."));
    let k = kept_of(&sys);
    assert!(matches!(k.machine.phase, Phase::Probation { .. }), "{:?}", k.machine.phase);
    assert_eq!(k.floor, 10);
    // Its own copy, checked, is what was installed.
    assert!(sys.own.join("work").join(deb(B).0).is_file());
    // The next run sees B installed and on probation: nothing to do.
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(sys.calls.lock().unwrap().len(), 2);
}

#[test]
fn a_release_that_never_answers_goes_back_and_is_refused() {
    let (data, sys) = computer("back", false, &[]);
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    let calls = sys.calls.lock().unwrap().clone();
    assert_eq!(calls.last().unwrap(), &format!("back to {A}"));
    let r = result_of(&sys);
    assert_eq!(r.outcome, Outcome::RolledBack);
    assert_eq!(r.line, "0.1.0-rc.15 didn't run properly, so this validator went back to 0.1.0-rc.14.");
    // The ten minutes, in looks every ten seconds.
    assert!(sys.world.world.lock().unwrap().pauses >= 59);
    let k = kept_of(&sys);
    assert_eq!(k.machine.refused.as_ref().map(|r| r.version.as_str()), Some(B));
    // The next run doesn't try it again.
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(sys.calls.lock().unwrap().len(), calls.len());
}

#[test]
fn a_failed_watch_cannot_cross_the_first_enforcing_release() {
    let first = releases::assess::FIRST_ENFORCING_RELEASE;
    let (data, sys) = computer_of("offer-legacy", true, &[], "0.31.11", "0.31.12", false);
    run_with(&sys, &data, releases::testing::trust(&[key()]), &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty());
    for (name, from, to, back) in [("watch-before", "0.31.12", first, false), ("watch-after", first, "0.31.14", true)] {
        let (data, sys) = computer_of(name, false, &[], from, to, false);
        run_with(&sys, &data, releases::testing::trust(&[key()]), &*sys.world.clone()).unwrap();
        let calls = sys.calls.lock().unwrap().clone();
        assert!(calls.contains(&format!("install {to} over {from}")), "{name}: {calls:?}");
        assert_eq!(calls.contains(&format!("back to {from}")), back, "{name}: {calls:?}");
        assert_eq!(result_of(&sys).outcome, if back { Outcome::RolledBack } else { Outcome::Failed });
        if !back {
            let line = result_of(&sys).line;
            assert!(
                line.contains("this build requires both release signatures") && line.contains("Repair it"),
                "{line}"
            );
            assert!(!line.contains("release list no longer allows"), "{line}");
        }
    }
}

#[test]
fn a_healthy_first_release_never_offers_a_go_back_below_the_minimum() {
    let (old, new) = ("0.31.12", "0.31.13");
    let keys = [key()];
    let trust = releases::testing::trust(&keys);
    for case in ["healthy", "probation", "three-days"] {
        let (data, mut sys) = computer_of(&format!("back-offer-{case}"), true, &[], old, new, true);
        if case == "probation" {
            run_with(&sys, &data, trust, &*sys.world).unwrap();
            assert!(matches!(kept_of(&sys).machine.phase, Phase::Probation { .. }));
        } else {
            program(&sys.lib, new);
            let mut world = sys.world.world.lock().unwrap();
            world.answering = Some(new.into());
            if case == "three-days" {
                world.now = releases::time::parse_utc("2026-11-09T12:00:00Z").unwrap() + 3 * 86_400;
            }
        }
        sys.windows = true;
        sys.ready_to = Some(old.into());
        run_with(&sys, &data, trust, &*sys.world).unwrap();
        let status = UpdaterStatus::parse(&std::fs::read(sys.own.join(install::UPDATER_STATUS_FILE)).unwrap()).unwrap();
        assert!(status.back_ready.is_none(), "{case}");
        let wait = status.back_waits.unwrap();
        assert_eq!(wait.to, old, "{case}");
        assert!(
            wait.line.contains("this build requires both release signatures and refuses 0.31.12"),
            "{case}: {wait:?}"
        );
        assert!(!wait.line.contains("Repair") && !wait.line.contains("opens"), "{case}: {wait:?}");
    }
}

#[test]
fn first_release_repair_is_never_a_holders_go_back() {
    let (old, new) = ("0.31.12", "0.31.13");
    let (data, mut sys) = computer_of("asked-first", true, &[], old, new, true);
    sys.windows = true;
    sys.ready_to = Some(old.into());
    program(&sys.lib, new);
    sys.world.world.lock().unwrap().answering = Some(new.into());
    let run = || run_with(&sys, &data, releases::testing::trust(&[key()]), &*sys.world.clone()).unwrap();
    run();
    let req = install::BackAsked {
        format: install::GO_BACK_FORMAT,
        id: "a".repeat(32),
        from: new.into(),
        to: old.into(),
        asked_unix: sys.world.now(),
    };
    std::fs::write(install::dir(data.root()).join(install::GO_BACK_FILE), serde_json::to_vec(&req).unwrap()).unwrap();
    run();
    assert!(sys.calls.lock().unwrap().is_empty());
    assert!(result_of(&sys).line.contains(&build_refusal(old)), "{}", result_of(&sys).line);
}

/// The first day's vote or prolonged silence on probation may undo this
/// particular installation. Neither a watch failure nor a later offer can.
#[test]
fn first_release_repair_uses_the_saved_pair_once_on_probation() {
    let (old, new) = ("0.31.12", "0.31.13");
    let keys = [key()];
    let trust = releases::testing::trust(&keys);
    for case in ["vote", "silent", "different-old", "different-new", "different-id", "lost", "unsafe"] {
        let (data, sys) = computer_of(&format!("probation-first-{case}"), true, &[], old, new, false);
        let run = || run_with(&sys, &data, trust, &*sys.world.clone()).unwrap();
        run();
        let day = vote_day_of(&sys);
        let mut feed = kept_list(&sys.own, trust, sys.world.now()).unwrap();
        feed.sequence += 1;
        match case {
            "different-old" => feed.releases[1].files[0].sha256 = "12".repeat(32),
            "different-new" => feed.releases[0].files[0].sha256 = "13".repeat(32),
            "different-id" => feed.releases[1].software_id = format!("0x{}", "ff".repeat(32)),
            "lost" => std::fs::remove_file(sys.own.join(LIST_FILE)).unwrap(),
            "unsafe" => {
                feed.unsafe_versions.push(releases::UnsafeVersion { version: old.into(), reason: "Withdrawn.".into() })
            }
            _ => {}
        }
        node_holds(&data, &feed, None);
        if case == "vote" {
            let mut w = sys.world.world.lock().unwrap();
            w.now = u64::from(day) * 86_400 + 3_600;
            w.keys = vec![key_id()];
            w.cycles = vec![day_record(
                day,
                Some("DUAL_RUN_MISMATCH"),
                key_outcome(node_api::status::Outcome::Pending, None, false),
                None,
            )];
        } else {
            sys.world.world.lock().unwrap().answering = None;
            run();
        }
        run();
        run();
        let expected = matches!(case, "vote" | "silent");
        let calls = sys.calls.lock().unwrap();
        assert_eq!(
            calls.iter().filter(|s| s.as_str() == "back to 0.31.12").count(),
            usize::from(expected),
            "{case}: {calls:?}"
        );
        assert_eq!(result_of(&sys).outcome, if expected { Outcome::RolledBack } else { Outcome::Failed }, "{case}");
        assert_eq!(kept_of(&sys).floor, 11);
    }
}

#[test]
fn it_doesnt_go_back_across_releases_in_between() {
    let (data, sys) = computer("far", false, &["0.1.0-rc.14.1"]);
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(!sys.calls.lock().unwrap().iter().any(|c| c.starts_with("back")));
    let r = result_of(&sys);
    assert_eq!((r.outcome, r.line.clone()), (Outcome::Failed, sm::no_back_line(A, B)));
}

#[test]
fn an_older_list_a_list_of_another_key_or_no_download_install_nothing() {
    // A list signed with a key this program doesn't trust.
    let (data, sys) = computer("key", true, &[]);
    let other = keys::eip712::public_key_of_secret(&[9; 32]).unwrap();
    run_once(&sys, &data, &[other], &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty());
    // The floor: a list older than one checked before.
    let (data, sys) = computer("floor", true, &[]);
    std::fs::create_dir_all(&sys.own).unwrap();
    let k = Kept { floor: 11, ..Kept::default() };
    std::fs::write(sys.own.join(STATE_FILE), serde_json::to_vec(&k).unwrap()).unwrap();
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty());
    assert!(std::fs::read_to_string(sys.own.join("updater.log"))
        .unwrap()
        .contains("older than the one checked before"));
    // A state file that can't be read starts again from idle, but the floor
    // is the sequence of the list the updater kept beside it.
    let (data, sys) = computer("floor-kept", true, &[]);
    std::fs::create_dir_all(&sys.own).unwrap();
    std::fs::write(sys.own.join(STATE_FILE), b"{ cut short").unwrap();
    std::fs::write(sys.own.join(LIST_FILE), envelope(&feed(11, vec![]))).unwrap();
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty(), "the node's list (10) is older than the kept one (11)");
    assert_eq!(kept_of(&sys).floor, 11);
    // A kept list of another key raises nothing.
    let (data, sys) = computer("floor-other", true, &[]);
    std::fs::create_dir_all(&sys.own).unwrap();
    std::fs::write(sys.own.join(STATE_FILE), b"{ cut short").unwrap();
    std::fs::write(sys.own.join(LIST_FILE), envelope_by(&[9; 32], &feed(11, vec![]))).unwrap();
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(sys.calls.lock().unwrap().len(), 2, "installed");
    // Automatic updates off.
    let (data, sys) = computer("off", true, &[]);
    std::fs::write(data.config(), "[update]\nauto = false\n").unwrap();
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty());
    let s = UpdaterStatus::parse(&std::fs::read(sys.own.join(install::UPDATER_STATUS_FILE)).unwrap()).unwrap();
    assert_eq!(s.shown, sm::Shown::Off);
}

#[test]
fn a_conflict_or_an_unsaved_list_never_installs() {
    for name in ["same-number", "cant-save"] {
        let (data, sys) = computer(name, true, &[]);
        let saved = sys.own.join(LIST_FILE);
        std::fs::create_dir_all(&sys.own).unwrap();
        if name == "same-number" {
            std::fs::write(&saved, envelope(&feed(10, vec![]))).unwrap();
        } else {
            std::fs::create_dir_all(&saved).unwrap();
        }
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        assert!(sys.calls.lock().unwrap().is_empty(), "{name}");
        assert_eq!(kept_of(&sys).floor, 10);
        let log = std::fs::read_to_string(sys.own.join("updater.log")).unwrap();
        assert!(log.contains(if name == "same-number" { "disagree" } else { "couldn't be kept" }), "{log}");
        if name == "same-number" {
            assert!(log.contains("sequence 10"));
            for path in [saved, data.update().join(crate::update::HELD_FILE)] {
                let bytes = std::fs::read(path).unwrap();
                let (json, _) = releases::envelope::decode(&bytes).unwrap();
                assert!(log.contains(&releases::hex(&releases::digest(json))));
            }
        }
    }
}

/// The listed releases can skip a patch. Both the download and the
/// installed software ID must match, on each kind of install.
#[test]
fn a_direct_update_across_an_unpublished_patch() {
    const OLD: &str = "0.31.14";
    const NEW: &str = "0.31.16";
    let d = tmp("direct");
    let (a, b) = ([14; 32], [16; 32]);
    let installers = [
        (Install::Windows, format!("6529-Validator-Setup-{NEW}-x64.exe")),
        (Install::MacApp, format!("6529-Validator-{NEW}.dmg")),
        (Install::Deb(DebArch::Amd64), format!("6529-validator_{NEW}_amd64.deb")),
        (Install::Deb(DebArch::Arm64), format!("6529-validator_{NEW}_arm64.deb")),
    ];
    let mut candidate = release(NEW, b);
    candidate.files = installers
        .iter()
        .map(|(_, name)| ReleaseFile { name: name.clone(), size: name.len() as u64, sha256: sha(name.as_bytes()) })
        .collect();
    let mut list = feed(6, vec![candidate, release(OLD, a)]);
    list.published = "2026-12-16T12:00:00Z".into();
    list.min_supported = Some(OLD.into());
    let now = releases::time::parse_utc(&list.published).unwrap();
    for (kind, name) in installers {
        let mut ready = Ready {
            format: 1,
            version: NEW.into(),
            name: name.clone(),
            size: name.len() as u64,
            sha256: sha(name.as_bytes()),
            from: OLD.into(),
            previous: None,
            install: kind.word().into(),
            checked_unix: now,
        };
        let offer = |f: &Feed, id, file: &Ready| offered(f, kind, Some(id), now, Some(file), &d);
        let (from, plan) = offer(&list, a, &ready).unwrap();
        assert_eq!((from.as_str(), plan.version.as_str(), plan.back), (OLD, NEW, sm::Back::Yes));
        assert_eq!(plan.src, d.join(&name));
        assert_eq!(offer(&list, b, &ready), Err(Nothing::NotNewer));
        assert_eq!(offer(&list, [15; 32], &ready), Err(Nothing::Unlisted));
        let mut raised = list.clone();
        raised.min_supported = Some(NEW.into());
        assert_eq!(offer(&raised, a, &ready).unwrap().1.back, sm::Back::NotAllowed);
        let mut between = list.clone();
        between.releases.insert(1, release("0.31.15", [15; 32]));
        assert_eq!(offer(&between, a, &ready).unwrap().1.back, sm::Back::Between);
        ready.sha256 = sha(b"different file");
        assert!(matches!(offer(&list, a, &ready), Err(Nothing::NotDownloaded(_))));
    }
}

#[test]
fn the_offer_follows_the_list_and_the_record() {
    let d = tmp("offer");
    let a = program(&d.join("a"), A);
    let b = program(&d.join("b"), B);
    let (name, bytes) = deb(B);
    let ready = Ready {
        format: 1,
        version: B.into(),
        name: name.clone(),
        size: bytes.len() as u64,
        sha256: sha(&bytes),
        from: A.into(),
        previous: None,
        install: "deb".into(),
        checked_unix: 1,
    };
    let i = Install::Deb(DebArch::Amd64);
    let f = feed(5, vec![release(B, b), release(A, a)]);
    let now = releases::time::parse_utc(&f.published).unwrap();
    let (cur, plan) = offered(&f, i, Some(a), now, Some(&ready), &d).unwrap();
    assert_eq!((cur.as_str(), plan.version.as_str(), plan.back), (A, B, sm::Back::Yes));
    assert_eq!(plan.src, d.join(&name));
    // Not listed, nothing newer, unsafe, no download, another file.
    assert_eq!(offered(&f, i, Some([1; 32]), now, Some(&ready), &d), Err(Nothing::Unlisted));
    assert_eq!(offered(&f, i, Some(b), now, Some(&ready), &d), Err(Nothing::NotNewer));
    let mut u = f.clone();
    u.unsafe_versions = vec![releases::UnsafeVersion { version: B.into(), reason: "x".into() }];
    assert_eq!(
        offered(&u, i, Some(a), now, Some(&ready), &d),
        Err(Nothing::NotAllowed(format!("{B} is listed as unsafe, so it doesn't install by itself.")))
    );
    assert!(matches!(offered(&f, i, Some(a), now, None, &d), Err(Nothing::NotDownloaded(_))));
    let other = Ready { sha256: "0".repeat(64), ..ready.clone() };
    assert!(matches!(offered(&f, i, Some(a), now, Some(&other), &d), Err(Nothing::NotDownloaded(_))));
    // A list older than LIST_FRESH_DAYS installs nothing.
    assert_eq!(offered(&f, i, Some(a), now + LIST_FRESH_DAYS * 86_400 + 1, Some(&ready), &d), Err(Nothing::StaleList));
    // The chain's floor holds whatever network config.toml names.
    let (old_a, old_b) = ("0.1.0-rc.7", "0.1.0-rc.8");
    let (name_b, bytes_b) = deb(old_b);
    let old_ready = Ready {
        version: old_b.into(),
        name: name_b,
        size: bytes_b.len() as u64,
        sha256: sha(&bytes_b),
        ..ready.clone()
    };
    let mut o = feed(5, vec![release(old_b, b), release(old_a, a)]);
    let switch = u64::from(keys::provisional::FIRST_SIGNED_DAY_2) * 86_400;
    o.published = releases::time::format_utc(switch);
    let floor = offered(&o, i, Some(a), switch, Some(&old_ready), &d);
    assert_eq!(
        floor,
        Err(Nothing::NotAllowed(
            "0.1.0-rc.8 is older than the 6529 chain needs now, so it doesn't install by itself. Install a newer \
             release from the Update page once it's out."
                .into()
        ))
    );
    // A release in between: no way back.
    let mut g = f.clone();
    g.releases.push(release("0.1.0-rc.14.1", [3; 32]));
    newest_first(&mut g.releases);
    assert_eq!(offered(&g, i, Some(a), now, Some(&ready), &d).unwrap().1.back, sm::Back::Between);
    // One named unsafe only, between the two: no way back either.
    let mut u2 = f.clone();
    u2.unsafe_versions = vec![releases::UnsafeVersion { version: "0.1.0-rc.14.1".into(), reason: "x".into() }];
    assert_eq!(offered(&u2, i, Some(a), now, Some(&ready), &d).unwrap().1.back, sm::Back::Between);
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn the_copy_must_match_the_list() {
    let d = tmp("copy");
    std::fs::write(d.join("f"), b"abc").unwrap();
    let f = || std::fs::File::open(d.join("f")).unwrap();
    let ok = copy_checked(f(), &d.join("w"), "f.deb", 3, &sha(b"abc")).unwrap();
    assert_eq!(std::fs::read(ok).unwrap(), b"abc");
    assert!(copy_checked(f(), &d.join("w"), "f.deb", 3, &sha(b"abd")).is_err());
    assert!(copy_checked(f(), &d.join("w"), "f.deb", 4, &sha(b"abc")).is_err());
    assert!(copy_checked(f(), &d.join("w"), "../f.deb", 3, &sha(b"abc")).is_err());
    assert!(!d.join("w").join("f.deb").exists(), "a copy that doesn't match is removed");
    assert_eq!(utc(1_794_000_000), "2026-11-06 21:20:00Z");
    let _ = std::fs::remove_dir_all(&d);
}

#[cfg(unix)]
#[test]
fn node_reads_use_the_configured_folder_and_only_its_children() {
    let d = tmp("node-folders");
    let data = d.join("data");
    let nested = install::dir(&data);
    std::fs::create_dir_all(&nested).unwrap();
    let file = nested.join("ready.json");
    std::fs::write(&file, b"{}").unwrap();
    assert_eq!(read_node_file(&data, &file, 2).unwrap(), b"{}");
    assert!(open_node_file(&data, &data).is_err());
    assert!(open_node_file(&data, &nested.join("../update/ready.json")).is_err());
    let other = d.join("other.json");
    std::fs::write(&other, b"[]").unwrap();
    assert!(open_node_file(&data, &other).is_err());
    let _ = std::fs::remove_dir_all(&d);
}

/// The files the node writes are read only as the node's own regular files.
#[cfg(unix)]
#[test]
fn a_node_file_behind_a_link_or_not_a_file_is_refused() {
    let d = tmp("nodefile");
    std::fs::write(d.join("real"), b"x").unwrap();
    assert_eq!(read_node_file(&d, &d.join("real"), 10).unwrap(), b"x");
    assert!(read_node_file(&d, &d.join("real"), 0).is_err(), "larger than allowed");
    std::os::unix::fs::symlink(d.join("real"), d.join("link")).unwrap();
    assert!(open_node_file(&d, &d.join("link")).is_err(), "a link");
    std::fs::create_dir(d.join("dir")).unwrap();
    assert!(open_node_file(&d, &d.join("dir")).is_err(), "a folder");
    let fifo = std::ffi::CString::new(d.join("fifo").to_string_lossy().as_bytes()).unwrap();
    // SAFETY: a NUL-terminated path for mkfifo, which reads nothing else.
    #[allow(unsafe_code)]
    let made = unsafe { libc::mkfifo(fifo.as_ptr(), 0o600) };
    assert_eq!(made, 0);
    assert!(open_node_file(&d, &d.join("fifo")).is_err(), "a FIFO, without hanging");
    let _ = std::fs::remove_dir_all(&d);
}

/// The updater reads only what it uses of the node's status, so a newer
/// release's status reads: kinds and values this release doesn't know,
/// fields it doesn't know, and fields it would miss.
#[test]
fn the_probe_reads_any_releases_status() {
    let mut sample: serde_json::Value =
        serde_json::from_str(include_str!("../../../node-api/tests/diagnose_status.json")).unwrap();
    // No update view yet: what runs can't be named, so no answer.
    assert_eq!(Probe::parse(&serde_json::to_vec(&sample).unwrap()), None);
    // One whose list doesn't name it: the name built in.
    sample["update"] = serde_json::to_value(node_api::status::UpdateView::default()).unwrap();
    let newer = |gap: Option<serde_json::Value>| {
        let mut v = sample.clone();
        v["release"] = B.into();
        v["data"]["history"] = "A_KIND_FROM_LATER".into();
        v["tor"]["state"] = "A_STATE_FROM_LATER".into();
        v["clock"]["health"] = "SOMETHING_NEW".into();
        v["alerts"] = serde_json::json!([{ "level": "AL9", "id": "x", "new": true }]);
        v["a_field_from_later"] = serde_json::json!({ "x": [1, 2] });
        let o = v.as_object_mut().unwrap();
        o.remove("name");
        o.remove("rule_version");
        if let Some(g) = gap {
            o.insert("restart_gap".into(), g);
        }
        serde_json::to_vec(&v).unwrap()
    };
    // This release's own type can't read it: the watch must not use it.
    assert!(serde_json::from_slice::<node_api::status::StatusSnapshot>(&newer(None)).is_err());
    let probe = |gap| Probe::parse(&newer(gap)).unwrap();
    assert_eq!(
        probe(Some("Safe".into())),
        Probe { release: B.into(), gap: Gap::Safe, votes: vec![], now: Some(1_793_996_400) }
    );
    let wait = serde_json::json!({ "Wait": "It installs after the slot." });
    assert_eq!(probe(Some(wait)).gap, Gap::Wait("It installs after the slot.".into()));
    // A gap of a kind this release doesn't know, or none it can read: not now.
    let unread = Gap::Wait(GAP_UNREAD.into());
    for g in [
        serde_json::json!({ "WaitUntil": { "at": 5 } }),
        serde_json::json!("Later"),
        serde_json::json!({ "Wait": 5 }),
        serde_json::json!({ "Wait": "two
lines" }),
    ] {
        assert_eq!(probe(Some(g)).gap, unread);
    }
    assert_eq!(probe(None).gap, unread);
    // A release before the hook: this release's rule on its status.
    let mut old = sample.clone();
    old["release"] = A.into();
    let p = Probe::parse(&serde_json::to_vec(&old).unwrap()).unwrap();
    assert_eq!((p.release.as_str(), p.gap), (A, Gap::Safe));
    // No release named, or not a status: no answer.
    let mut nameless = sample.clone();
    nameless.as_object_mut().unwrap().remove("release");
    assert_eq!(Probe::parse(&serde_json::to_vec(&nameless).unwrap()), None);
    assert_eq!(Probe::parse(b"[1]"), None);
    assert_eq!(Probe::parse(br#"{"release":"../x"}"#), None);
}

#[test]
fn recovery_policy_windows_snapshot_cannot_override_newer_verified_limits() {
    const OLD: &str = "0.31.13";
    const NEW: &str = "0.31.14";
    let (data, sys) = computer_of("snapshot-veto", true, &[], OLD, NEW, true);
    std::fs::create_dir_all(&sys.own).unwrap();
    let log = Log::new(None);
    let keys = [key()];
    let trust = releases::testing::trust(&keys);
    let now = sys.world.now();
    let file = data.update().join(crate::update::HELD_FILE);
    let original = std::fs::read(&file).unwrap();
    let (json, sig) = releases::envelope::decode(&original).unwrap();
    let start = Held::verify_at(json, sig, trust, now).unwrap();
    let ctx =
        Ctx { data: &data, own: &sys.own, feed: &start.feed, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
    let check = || {
        let c = recovery_choices(&ctx, trust, OLD, NEW, now);
        (c.previous, c.removed)
    };
    assert_eq!(check(), (true, true));
    let mut list = start.feed.clone();
    list.sequence += 1;
    list.min_supported = Some(NEW.into());
    // A different signer cannot decide either installer.
    std::fs::write(&file, envelope_of(&[9; 32], &releases::testing::co_signed(&list.canonical()))).unwrap();
    assert_eq!(check(), (true, true));
    node_holds(&data, &list, None);
    assert_eq!(check(), (false, true));
    std::fs::remove_file(&file).unwrap();
    assert_eq!(check(), (false, true), "a withdrawn release stays blocked without the node file");
    list.sequence += 1;
    list.releases[1].files.truncate(1);
    list.releases[1].files[0].name = "SHA256SUMS".into();
    node_holds(&data, &list, None);
    assert_eq!(check(), (false, true));
    list.sequence += 1;
    list.min_supported = Some("0.31.15".into());
    node_holds(&data, &list, None);
    assert_eq!(check(), (false, false));
    std::fs::create_dir_all(&sys.own).unwrap();
    std::fs::write(sys.own.join(LIST_FILE), envelope(&list)).unwrap();
    std::fs::remove_file(&file).unwrap();
    assert_eq!(check(), (false, false));
    list.min_supported = None;
    node_holds(&data, &list, None);
    assert_eq!(check(), (false, false), "same newer sequence with different terms");
    list.sequence += 1;
    node_holds(&data, &list, None);
    assert_eq!(check(), (true, true), "the newer list still identifies the compact release");
    list.sequence += 1;
    list.releases[1].software_id = format!("0x{}", "7".repeat(64));
    node_holds(&data, &list, None);
    assert_eq!(check(), (false, true), "a changed ID cannot reuse the old proof");
    list.sequence += 1;
    list.releases.truncate(1);
    node_holds(&data, &list, None);
    assert_eq!(check(), (false, true), "the prior release is gone");
    std::fs::write(sys.own.join(RECOVERY_POLICY), b"broken").unwrap();
    assert_eq!(check(), (false, false), "a damaged recovery list cannot authorize a fallback");
}

fn raise_minimum(sys: &Deb, data: &DataDir) {
    let ids = sys.own.join("ids");
    let mut list = feed(11, vec![release(B, program(&ids, B)), release(A, program(&ids, A))]);
    list.min_supported = Some(B.into());
    node_holds(data, &list, None);
}

#[test]
fn recovery_policy_rechecks_the_signed_minimum_after_the_watch_and_package_wait() {
    for wait in [false, true] {
        let (data, mut sys) = computer("minimum-during-recovery", false, &[]);
        if wait {
            sys.at_recovery = Some(|sys| raise_minimum(sys, &DataDir::new(sys.lib.parent().unwrap().join("data"))));
        } else {
            sys.after_install = Some(raise_minimum);
        }
        run_once(&sys, &data, &[key()], &*sys.world).unwrap();
        assert_eq!(*sys.calls.lock().unwrap(), [format!("keep {A}"), format!("install {B} over {A}")]);
        assert_eq!(kept_of(&sys).floor, 11);
        assert_eq!(result_of(&sys).outcome, sm::Outcome::Failed);
        assert_eq!(std::fs::read(sys.lib.join("validator")).unwrap(), format!("the validator of {B}").as_bytes());
    }
}

#[test]
fn recovery_policy_rechecks_the_chain_day_after_the_package_wait() {
    let (old, new) = ("0.1.0-rc.24", "0.1.0-rc.25");
    let (data, mut sys) = computer_of("rollover-during-recovery", false, &[], old, new, false);
    sys.at_recovery = Some(|sys| {
        sys.world.world.lock().unwrap().now = u64::from(releases::assess::TDH_AGREE_FROM_DAY) * 86_400;
    });
    run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    assert_eq!(*sys.calls.lock().unwrap(), [format!("keep {old}"), format!("install {new} over {old}")]);
    assert_eq!(result_of(&sys).outcome, sm::Outcome::Failed);
}

#[test]
fn recovery_policy_rechecks_the_minimum_during_an_interrupted_install() {
    let (data, mut sys) = computer("partial-minimum", false, &[]);
    std::fs::create_dir_all(&sys.own).unwrap();
    let mut k = Kept::default();
    k.machine.phase = Phase::Installing { from: A.into(), to: B.into(), sha256: sha(&deb(B).1), at: 1 };
    std::fs::write(sys.own.join(STATE_FILE), serde_json::to_vec(&k).unwrap()).unwrap();
    std::fs::write(sys.lib.join("validator"), b"partial install").unwrap();
    sys.at_recovery = Some(|sys| raise_minimum(sys, &DataDir::new(sys.lib.parent().unwrap().join("data"))));
    run_once(&sys, &data, &[key()], &*sys.world).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty());
    assert_eq!(kept_of(&sys).floor, 11);
    assert!(matches!(kept_of(&sys).machine.phase, Phase::Installing { .. }));
}

/// The watch measures its ten minutes on a clock that never goes back:
/// the wall clock set back an hour during the watch doesn't stretch it.
#[test]
fn a_clock_set_back_doesnt_stretch_the_watch() {
    let (data, sys) = computer("clock", false, &[]);
    sys.world.world.lock().unwrap().set_back_at = Some(1);
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(sys.calls.lock().unwrap().last().unwrap(), &format!("back to {A}"));
    let pauses = sys.world.world.lock().unwrap().pauses;
    assert!((59..80).contains(&pauses), "{pauses}");
}

/// About to go back, the updater finds another release installed by hand
/// (by its software ID, not its name): it doesn't go back over it, and
/// doesn't install the release it left. The release before, put back by
/// hand, is gone back to as ever.
#[test]
fn a_hand_install_during_the_watch_isnt_gone_back_over() {
    let (data, sys) = computer("back-by-hand", false, &[]);
    sys.world.world.lock().unwrap().by_hand = Some((30, sys.lib.clone(), A.to_string()));
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(sys.calls.lock().unwrap().last().unwrap(), &format!("back to {A}"));
    for other in ["0.1.0-rc.98", "0.1.0-rc.99"] {
        let (data, sys) = computer(&format!("byhand-{other}"), false, &[]);
        sys.world.world.lock().unwrap().by_hand = Some((30, sys.lib.clone(), other.to_string()));
        check_by_hand(&data, &sys);
    }
}

fn check_by_hand(data: &DataDir, sys: &Deb) {
    run_once(sys, data, &[key()], &*sys.world.clone()).unwrap();
    assert!(!sys.calls.lock().unwrap().iter().any(|c| c.starts_with("back")), "{:?}", sys.calls.lock().unwrap());
    let k = kept_of(sys);
    assert_eq!(k.machine.phase, Phase::Idle);
    assert_eq!(k.machine.refused.map(|r| (r.version, r.why)), Some((B.to_string(), sm::Why::ByHand)));
}

/// A state file the release before can't read in full (a newer release
/// wrote it, before going back here) keeps its refused release and floor.
#[test]
fn a_newer_state_file_keeps_the_refused_release() {
    let (data, sys) = computer("newer-state", true, &[]);
    std::fs::create_dir_all(&sys.own).unwrap();
    let state = serde_json::json!({
        "machine": {
            "phase": "a_phase_from_later",
            "refused": { "version": B, "sha256": sha(&deb(B).1), "why": "A_WHY_FROM_LATER" },
            "a_field_from_later": 1
        },
        "floor": 11
    });
    std::fs::write(sys.own.join(STATE_FILE), state.to_string()).unwrap();
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty(), "B stays refused");
    let k = kept_of(&sys);
    assert_eq!(k.machine.refused.map(|r| (r.version, r.why)), Some((B.to_string(), sm::Why::Failed)));
    assert_eq!(k.floor, 11, "the floor kept, above the node's list");
}

/// The names the updater reads in the node's files and answers, pinned:
/// run/api.json's `url` and `token`, the identity check's path, and the
/// status's `release` and `update.current` / `update.listed`.
#[test]
fn the_names_the_updater_reads_stay_put() {
    let f = node_api::paths::ApiFile { url: "http://127.0.0.1:27183".into(), token: "t".into(), pid: 7 };
    let bytes = serde_json::to_vec(&f).unwrap();
    assert_eq!(ApiAt::parse(&bytes), Some(ApiAt { url: f.url.clone(), token: "t".into() }));
    // A release that adds a field, or drops one the updater doesn't read.
    let looser = br#"{"url":"http://127.0.0.1:27183","token":"t","new":[1]}"#;
    assert_eq!(ApiAt::parse(looser).map(|a| a.token), Some("t".to_string()));
    assert_eq!(ApiAt::parse(br#"{"url":"http://127.0.0.1:27183"}"#), None);
    assert_eq!(node_ui::identity::PATH, "/api/v1/identity");
    let mut s: node_api::status::StatusSnapshot =
        serde_json::from_str(include_str!("../../../node-api/tests/diagnose_status.json")).unwrap();
    s.update = Some(node_api::status::UpdateView { current: B.into(), listed: true, ..Default::default() });
    let v = serde_json::to_value(&s).unwrap();
    assert!(v["release"].is_string());
    assert_eq!((v["update"]["current"].as_str(), v["update"]["listed"].as_bool()), (Some(B), Some(true)));
}

/// What runs is the list's name the node finds by its software ID; the
/// name built in (`release`) only when the node's list doesn't name it.
#[test]
fn the_probe_takes_the_lists_name_for_what_runs() {
    let sample: serde_json::Value =
        serde_json::from_str(include_str!("../../../node-api/tests/diagnose_status.json")).unwrap();
    let with = |update: serde_json::Value| {
        let mut v = sample.clone();
        v["release"] = "0.1.0-rc.12".into();
        v["update"] = update;
        v["restart_gap"] = "Safe".into();
        Probe::parse(&serde_json::to_vec(&v).unwrap()).unwrap().release
    };
    // The two differ (a release whose built-in name wasn't moved on).
    assert_eq!(with(serde_json::json!({ "current": B, "listed": true })), B);
    // Not listed, or no answer: the built-in name.
    assert_eq!(with(serde_json::json!({ "current": B, "listed": false })), "0.1.0-rc.12");
    assert_eq!(with(serde_json::json!({ "listed": true })), "0.1.0-rc.12");
    let mut none = sample.clone();
    none["release"] = B.into();
    assert_eq!(Probe::parse(&serde_json::to_vec(&none).unwrap()), None, "no update view: no answer");
    assert_eq!(with(serde_json::json!({ "current": "../x", "listed": true })), "0.1.0-rc.12");
    // The two the same.
    let mut v = sample.clone();
    v["release"] = B.into();
    v["update"] = serde_json::json!({ "current": B, "listed": true });
    assert_eq!(Probe::parse(&serde_json::to_vec(&v).unwrap()).unwrap().release, B);
}

/// On probation, a run looks three times over about two minutes before it
/// counts as silent; and a run that can't name the installed release from
/// 6529's list (the node withholds it, none kept) changes nothing.
#[test]
fn probation_looks_three_times_and_needs_the_lists_name() {
    let (data, sys) = computer("probation-looks", true, &[]);
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(matches!(kept_of(&sys).machine.phase, Phase::Probation { .. }));
    let silent = |sys: &Deb| match kept_of(sys).machine.phase {
        Phase::Probation { silent, .. } => silent,
        p => panic!("{p:?}"),
    };
    // Two slow answers, then one: not silent.
    sys.world.world.lock().unwrap().mute = 2;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(silent(&sys), 0);
    // Three without an answer: one silent run.
    sys.world.world.lock().unwrap().mute = 3;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(silent(&sys), 1);
    // A newer list that drops B (pulled): still named, from the list kept
    // that named it; not taken for a release left by hand.
    let a_id = program(&tmp("probation-looks-a"), A);
    node_holds(&data, &feed(11, vec![release(A, a_id)]), None);
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(kept_of(&sys).machine.refused.is_none(), "{:?}", kept_of(&sys).machine);
    assert!(matches!(kept_of(&sys).machine.phase, Phase::Probation { .. }));
    // The node's list withheld: named from the kept one, as before.
    std::fs::remove_file(data.update().join(crate::update::HELD_FILE)).unwrap();
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(silent(&sys), 0);
    // And none kept either: nothing changes, B isn't taken as left by hand.
    std::fs::remove_file(sys.own.join(LIST_FILE)).unwrap();
    std::fs::remove_file(sys.own.join(NAMED_LIST_FILE)).unwrap();
    let before = kept_of(&sys);
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    let after = kept_of(&sys);
    assert_eq!((after.machine, after.unnamed_runs), (before.machine.clone(), 1));
    assert!(before.machine.refused.is_none());
}

#[test]
fn a_future_list_cannot_install_or_raise_the_floor() {
    let (data, sys) = computer("future", true, &[]);
    let published = releases::time::parse_utc("2026-11-09T12:00:00Z").unwrap();
    sys.world.world.lock().unwrap().now = published - 301;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty());
    assert!(!sys.own.join(LIST_FILE).exists());
    assert_eq!(kept_of(&sys).floor, 0);
    sys.world.world.lock().unwrap().now = published - 300;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(kept_of(&sys).floor, 10);
    assert!(sys.calls.lock().unwrap().contains(&format!("install {B} over {A}")));
}

/// A list older than LIST_FRESH_DAYS installs nothing, and the updater's
/// status says why, so the page doesn't promise an install within 15
/// minutes.
#[test]
fn a_stale_list_says_why_nothing_installs() {
    let (data, sys) = computer("stale", true, &[]);
    let published = releases::time::parse_utc("2026-11-09T12:00:00Z").unwrap();
    sys.world.world.lock().unwrap().now = published + (LIST_FRESH_DAYS + 1) * 86_400;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty());
    let s = UpdaterStatus::parse(&std::fs::read(sys.own.join(install::UPDATER_STATUS_FILE)).unwrap()).unwrap();
    assert_eq!((s.shown, s.blocked.as_deref()), (sm::Shown::Blocked, Some(STALE_LIST)));
}

/// A release that writes a key the release before doesn't know, then fails
/// its watch, or its probation: going back puts config.toml back as it was
/// before the install, so the release gone back to reads it, and the line
/// says so. A system that can't put it back doesn't go back.
#[test]
fn going_back_puts_the_settings_back() {
    let reads = |data: &DataDir| node_api::Config::parse(&std::fs::read_to_string(data.config()).unwrap()).is_ok();
    let line = format!(
        "0.1.0-rc.15 didn't run properly, so this validator went back to 0.1.0-rc.14. {}",
        sm::settings_back_line(B)
    );
    // The watch.
    let (data, mut sys) = computer("config-watch", false, &[]);
    std::fs::write(data.config(), "[update]\nauto = true\n").unwrap();
    sys.new_key = true;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(sys.calls.lock().unwrap().last().unwrap(), &format!("back to {A}"));
    assert_eq!(std::fs::read_to_string(data.config()).unwrap(), "[update]\nauto = true\n");
    assert!(reads(&data));
    assert_eq!(result_of(&sys).line, line);
    // Probation: two silent runs.
    let (data, mut sys) = computer("config-probation", true, &[]);
    sys.new_key = true;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(matches!(kept_of(&sys).machine.phase, Phase::Probation { .. }));
    assert!(!reads(&data), "the newer release's key");
    for _ in 0..sm::PROBATION_SILENT {
        sys.world.world.lock().unwrap().answering = None;
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    }
    assert_eq!(sys.calls.lock().unwrap().last().unwrap(), &format!("back to {A}"));
    assert_eq!(std::fs::read_to_string(data.config()).unwrap(), "");
    assert!(reads(&data));
    // A system that can't put it back: it stays, and says why.
    let (data, mut sys) = computer("config-cant", false, &[]);
    sys.new_key = true;
    sys.puts_config = false;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(!sys.calls.lock().unwrap().iter().any(|c| c.starts_with("back")));
    assert_eq!(result_of(&sys).line, sm::settings_line(A, B));
    // Known to change nothing (Windows across a version drop without the
    // installer of the release installed): config.toml stays the newer
    // release's, nothing runs, and the line gives the holder's steps.
    let (data, mut sys) = computer("config-refused", false, &[]);
    sys.new_key = true;
    sys.refuses_back = true;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(!sys.calls.lock().unwrap().iter().any(|c| c.starts_with("back")));
    assert!(std::fs::read_to_string(data.config()).unwrap().contains(NEW_KEY));
    assert_eq!(result_of(&sys).line, sm::back_by_hand_line(A, B));
    // Settings unchanged: going back as ever, with no word of them.
    let (data, sys) = computer("config-same", false, &[]);
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(result_of(&sys).line, sm::rolled_back_line(A, B));
}

/// The holder installs the newer release by hand and goes back by hand
/// between two runs of the updater: the program is another file naming the
/// same release, so it counts as on purpose, and the newer release isn't
/// installed again, then or later, under its true reason: installed again
/// by hand.
#[test]
fn a_hand_go_back_between_two_runs_is_never_overruled() {
    let (data, sys) = computer("quick-back", true, &[]);
    // A run that sees A (automatic updates off for it, so it only looks).
    std::fs::write(data.config(), "[update]\nauto = false\n").unwrap();
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    // B by hand, then back to A by hand; automatic updates on again.
    std::thread::sleep(Duration::from_millis(20));
    program(&sys.lib, B);
    program(&sys.lib, A);
    std::fs::write(data.config(), "").unwrap();
    for _ in 0..3 {
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    }
    assert!(sys.calls.lock().unwrap().is_empty(), "{:?}", sys.calls.lock().unwrap());
    let k = kept_of(&sys);
    assert_eq!(k.machine.refused.map(|r| (r.version, r.why)), Some((B.to_string(), sm::Why::Reinstalled)));
}

/// rc.15 re-check, N1 (box run 5): going back left the package install
/// unfinished, and the holder ran the command the status gave. That
/// installs the release gone back to again, so its program is another
/// file, which is not an install by hand: a newer release still installs
/// by itself. The same new file without that line is one.
#[test]
fn finishing_the_install_as_the_status_says_keeps_updates_automatic() {
    const C: &str = "0.1.0-rc.16";
    for told in [true, false] {
        let (data, mut sys) = computer(if told { "told" } else { "told-not" }, true, &[]);
        // B's install fails; A's files go back, and dpkg's record of the
        // package is unfinished: the next run shows the holder's line.
        sys.install_ends = Some(Installed::Failed("the post-installation script failed".into()));
        sys.back_unfinished = true;
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        assert_eq!(sys.calls.lock().unwrap().last().unwrap(), &format!("install {B} over {A}"));
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        let s = UpdaterStatus::parse(&std::fs::read(sys.own.join(install::UPDATER_STATUS_FILE)).unwrap()).unwrap();
        assert_eq!((s.shown, s.blocked.as_deref()), (sm::Shown::Blocked, Some(BACK_LINE)));
        // The holder runs it (dpkg -i of A's .deb): A's program again, as
        // another file, and the line goes. Without the line, the same is
        // an install by hand.
        std::thread::sleep(Duration::from_millis(20));
        let a = program(&sys.lib, A);
        *sys.back_line.lock().unwrap() = None;
        sys.finished.store(told, std::sync::atomic::Ordering::SeqCst);
        // C comes out, and the node downloads it.
        let ids = tmp(if told { "told-ids" } else { "told-not-ids" });
        let mut rels = vec![release(A, a), release(B, program(&ids, B)), release(C, program(&ids, C))];
        newest_first(&mut rels);
        node_holds(&data, &feed(11, rels), Some(C));
        sys.calls.lock().unwrap().clear();
        sys.install_ends = None;
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        let calls = sys.calls.lock().unwrap().clone();
        let k = kept_of(&sys);
        if told {
            assert!(calls.contains(&format!("install {C} over {A}")), "{calls:?}");
            assert_ne!(k.machine.refused.map(|r| r.why), Some(sm::Why::Reinstalled));
            assert!(!sys.finished_as_told(), "said once");
        } else {
            assert!(calls.is_empty(), "{calls:?}");
            assert_eq!(k.machine.refused.map(|r| (r.version, r.why)), Some((C.to_string(), sm::Why::Reinstalled)));
        }
    }
}

/// rc.15 re-check, F2-d: a way back that could put only the files back
/// (going on without the lock another install held, on Linux) says so in
/// its result line, once.
#[test]
fn a_way_back_of_the_files_only_says_so_in_its_result() {
    let (data, mut sys) = computer("back-note", false, &[]);
    sys.note_on_back = true;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(sys.calls.lock().unwrap().last().unwrap(), &format!("back to {A}"));
    let r = result_of(&sys);
    assert_eq!(r.outcome, Outcome::RolledBack);
    assert!(r.line.ends_with(&format!(" {BACK_NOTE}")), "{}", r.line);
    assert_eq!(sys.take_back_note(), None, "said once");
    // A note left by a way back whose result never came (the run cut
    // short) never reaches the result of an install that worked.
    let (data, sys) = computer("back-note-stale", true, &[]);
    *sys.back_note.lock().unwrap() = Some((A.into(), BACK_NOTE.into()));
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    let r = result_of(&sys);
    assert_eq!((r.outcome, r.line), (Outcome::Updated, sm::updated_line(B)));
}

/// rc.15 re-check, F1-a: an administrator keeps the unit disabled and
/// starts the validator by hand after each boot. The computer restarted,
/// and after an hour without an answer the update installs before it is
/// started. The scripts leave it stopped, as it was, with no Stop on file:
/// nothing to watch, so the new release is not rolled back for its
/// silence.
#[test]
fn a_validator_left_stopped_as_it_was_is_updated_not_rolled_back() {
    let (data, mut sys) = computer("left-stopped", false, &[]);
    sys.stays_stopped = true;
    sys.world.world.lock().unwrap().answering = None;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty(), "an hour's wait first");
    sys.world.world.lock().unwrap().now += sm::UNANSWERED_SECS;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    let calls = sys.calls.lock().unwrap().clone();
    assert_eq!(calls, [format!("keep {A}"), format!("install {B} over {A}")], "never back");
    assert_eq!(stopped_on_file(&data), Some(false), "no Stop on file");
    let r = result_of(&sys);
    assert_eq!((r.outcome, r.line.as_str()), (Outcome::Updated, sm::updated_line(B).as_str()));
    assert!(matches!(kept_of(&sys).machine.phase, Phase::Idle));
}

/// A way back that put the older release in place and then failed (its
/// service didn't start): the newer settings are never written over the
/// older release.
#[test]
fn a_failed_way_back_never_writes_the_newer_settings_over_the_older_release() {
    let (data, mut sys) = computer("back-fails", false, &[]);
    std::fs::write(data.config(), "[update]\nauto = true\n").unwrap();
    sys.new_key = true;
    sys.back_fails = true;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(sys.calls.lock().unwrap().last().unwrap(), &format!("back to {A}"));
    assert_eq!(std::fs::read_to_string(data.config()).unwrap(), "[update]\nauto = true\n");
}

/// A validator without its page on this computer (switched off, bound to
/// another address, or run/api.json naming one) can't be asked about the
/// vote or watched: the updater is blocked and says so, and installs
/// nothing. With the page on loopback, it installs as ever.
#[test]
fn a_validator_without_its_page_here_is_never_updated_by_itself() {
    assert!(loopback("127.0.0.1:8080") && loopback("http://[::1]:9/") && loopback("localhost:8080"));
    assert!(!loopback("192.0.2.10:8080") && !loopback("http://192.0.2.10:8080"));
    assert!(loopback("0.0.0.0:8080") && loopback(" 127.0.0.1:7000 "), "every interface, and spaces trimmed");
    let cases: [(&str, &str, Option<&str>); 3] = [
        ("no-page-off", "[ui]\nenabled = false\n", None),
        ("no-page-bind", "[ui]\nbind = \"192.0.2.10:8080\"\nlan = true\n", None),
        ("no-page-api", "", Some("http://192.0.2.10:8080")),
    ];
    for (name, config, api) in cases {
        let (data, sys) = computer(name, true, &[]);
        std::fs::write(data.config(), config).unwrap();
        if let Some(url) = api {
            std::fs::create_dir_all(data.api_file().parent().unwrap()).unwrap();
            std::fs::write(data.api_file(), serde_json::json!({ "url": url, "token": "t", "pid": 1 }).to_string())
                .unwrap();
        }
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        assert!(sys.calls.lock().unwrap().is_empty(), "{name}: {:?}", sys.calls.lock().unwrap());
        let s = UpdaterStatus::parse(&std::fs::read(sys.own.join(install::UPDATER_STATUS_FILE)).unwrap()).unwrap();
        assert_eq!((s.shown, s.blocked.as_deref()), (sm::Shown::Blocked, Some(NO_PAGE_LINE)), "{name}");
        assert!(kept_of(&sys).machine.refused.is_none(), "{name}: nothing refused");
    }
    // The service's own command line without the page (`--no-ui`),
    // through a whole run.
    let (data, mut sys) = computer("no-page-service", true, &[]);
    sys.no_page = true;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty());
    let s = UpdaterStatus::parse(&std::fs::read(sys.own.join(install::UPDATER_STATUS_FILE)).unwrap()).unwrap();
    assert_eq!(s.blocked.as_deref(), Some(NO_PAGE_LINE));
    // No config.toml and no run/api.json: nothing says the page is gone.
    let bare = tmp("no-page-bare");
    std::fs::create_dir_all(&bare).unwrap();
    assert!(!page_elsewhere(None, &DataDir::new(&bare)));
    // On every interface (lan) the page is here too, and a bind's spaces
    // don't change that.
    for config in
        ["[ui]\nbind = \"0.0.0.0:7000\"\nlan = true\n", "[ui]\nlan = true\n", "[ui]\nbind = \" 127.0.0.1:7000\"\n"]
    {
        let (data, sys) = computer("page-every", true, &[]);
        std::fs::write(data.config(), config).unwrap();
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        assert_eq!(sys.calls.lock().unwrap().len(), 2, "{config}: kept and installed");
    }
    // The page on loopback, as given: installs.
    let (data, sys) = computer("page-here", true, &[]);
    std::fs::write(data.config(), "[ui]\nbind = \"127.0.0.1:8080\"\n").unwrap();
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(sys.calls.lock().unwrap().len(), 2, "kept and installed");
}

/// A full disk met by an install: said for an hour (the updater blocked
/// with a line), never counted against the release; then tried again.
#[test]
fn a_full_disk_is_said_and_tried_again() {
    assert!(disk_full(&std::io::Error::from(std::io::ErrorKind::StorageFull)));
    assert!(!disk_full(&std::io::Error::from(std::io::ErrorKind::NotFound)));
    let (data, sys) = computer("disk-full", true, &[]);
    std::fs::create_dir_all(&sys.own).unwrap();
    let now = sys.world.world.lock().unwrap().now;
    let k = Kept { floor: 0, disk_full_at: Some(now - 60), ..Kept::default() };
    std::fs::write(sys.own.join(STATE_FILE), serde_json::to_vec(&k).unwrap()).unwrap();
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty());
    let s = UpdaterStatus::parse(&std::fs::read(sys.own.join(install::UPDATER_STATUS_FILE)).unwrap()).unwrap();
    assert_eq!((s.shown, s.blocked.as_deref()), (sm::Shown::Blocked, Some(DISK_FULL_LINE)));
    assert!(kept_of(&sys).machine.refused.is_none());
    // An hour on: tried again.
    sys.world.world.lock().unwrap().now = now + 3_600;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(sys.calls.lock().unwrap().len(), 2, "kept and installed");
}

/// A full disk met by the installer itself (dpkg, Setup.exe): a try that
/// counts, said for an hour as the copy's full disk is, and tried again
/// only then, so three tries take hours, not the 30 minutes of three runs.
#[test]
fn a_full_disk_in_the_installer_waits_an_hour_between_tries() {
    let (data, mut sys) = computer("disk-full-installer", true, &[]);
    sys.install_ends = Some(Installed::RetryAfterRun(DISK_FULL.into()));
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    let k = kept_of(&sys);
    assert_eq!(k.machine.tries, Some((B.to_string(), 1)));
    assert!(k.machine.refused.is_none());
    let at = k.disk_full_at.expect("the full disk is kept");
    // The next run, 15 minutes on: the line, and no install.
    sys.world.world.lock().unwrap().now = at + 900;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    let s = UpdaterStatus::parse(&std::fs::read(sys.own.join(install::UPDATER_STATUS_FILE)).unwrap()).unwrap();
    assert_eq!((s.shown, s.blocked.as_deref()), (sm::Shown::Blocked, Some(DISK_FULL_LINE)));
    let installs = || sys.calls.lock().unwrap().iter().filter(|c| c.starts_with("install ")).count();
    assert_eq!(installs(), 1);
    // An hour on: the second try.
    sys.world.world.lock().unwrap().now = at + 3_600;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(installs(), 2);
    let k = kept_of(&sys);
    assert_eq!(k.machine.tries, Some((B.to_string(), 2)));
    // The third and last try refuses the release: no line says the updater
    // tries again within the hour, since it won't.
    let at = k.disk_full_at.expect("the full disk is kept");
    sys.world.world.lock().unwrap().now = at + 3_600;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(installs(), 3);
    let k = kept_of(&sys);
    assert!(k.machine.refused.as_ref().is_some_and(|r| r.version == B), "{:?}", k.machine);
    assert_eq!(k.disk_full_at, None);
    let now = sys.world.world.lock().unwrap().now;
    sys.world.world.lock().unwrap().now = now + 900;
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    let s = UpdaterStatus::parse(&std::fs::read(sys.own.join(install::UPDATER_STATUS_FILE)).unwrap()).unwrap();
    assert_ne!(s.blocked.as_deref(), Some(DISK_FULL_LINE));
    assert_eq!(installs(), 3);
}

/// A Go back by hand to a release before the updater (rc.13), whose
/// installer doesn't know it: the updater, named the installed release by
/// its software ID in 6529's list, takes itself off and does nothing else,
/// whatever the node downloaded and whatever phase it was in. A release
/// from the updater's on runs as ever.
#[test]
fn a_release_before_the_updater_takes_the_updater_off() {
    const OLD: &str = "0.1.0-rc.13";
    assert!(before_the_updater(OLD) && !before_the_updater(A) && !before_the_updater(B));
    assert!(!before_the_updater("not a version"), "never on a name it can't read");
    for (name, phase) in [
        ("before-idle", Phase::Idle),
        (
            "before-probation",
            Phase::Probation {
                from: OLD.into(),
                to: A.into(),
                sha256: sha(&deb(A).1),
                until: u64::MAX,
                silent: 0,
                day: None,
                up_since: None,
                seen: None,
                input_seen: None,
                began: None,
                passed: false,
                hangs: false,
                unsent: None,
            },
        ),
    ] {
        let (data, sys) = computer(name, true, &[]);
        let ids = tmp(&format!("{name}-ids"));
        let (a, b) = (program(&ids.join("a"), A), program(&ids.join("b"), B));
        let old = program(&sys.lib, OLD);
        let mut rels = vec![release(A, a), release(B, b), release(OLD, old)];
        newest_first(&mut rels);
        node_holds(&data, &feed(11, rels), Some(B));
        std::fs::create_dir_all(&sys.own).unwrap();
        let k = Kept { machine: sm::State { phase, ..sm::State::default() }, ..Kept::default() };
        std::fs::write(sys.own.join(STATE_FILE), serde_json::to_vec(&k).unwrap()).unwrap();
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        assert_eq!(*sys.calls.lock().unwrap(), ["take the updater off"], "{name}: nothing else");
        assert!(!sys.own.join(install::UPDATER_STATUS_FILE).exists(), "{name}: no status");
        assert!(!sys.own.join(install::UPDATER_RESULT_FILE).exists(), "{name}: no result");
        let log = std::fs::read_to_string(sys.own.join("updater.log")).unwrap();
        assert!(
            log.contains("0.1.0-rc.13 is installed, a release before the automatic updater (0.1.0-rc.14)"),
            "{log}"
        );
    }
}

/// A run cut short while the installer ran left a program its release.json
/// doesn't vouch for (dpkg half way): the release before, whole in the way
/// back, goes back in place, so the next run names it. A whole release no
/// list names is a hand install: nothing goes back, and the release that
/// was installing isn't installed again.
#[test]
fn an_install_cut_short_puts_the_release_before_back() {
    let (data, sys) = computer("cut-short", true, &[]);
    std::fs::create_dir_all(&sys.own).unwrap();
    let k = Kept {
        machine: sm::State {
            phase: Phase::Installing { from: A.into(), to: B.into(), sha256: sha(&deb(B).1), at: 1 },
            ..sm::State::default()
        },
        ..Kept::default()
    };
    std::fs::write(sys.own.join(STATE_FILE), serde_json::to_vec(&k).unwrap()).unwrap();
    // dpkg half way: the program isn't the one its release.json lists.
    let half_way = |lib: &Path| {
        program(lib, A);
        std::fs::write(lib.join("validator"), b"half of the next program").unwrap();
    };
    half_way(&sys.lib);
    std::fs::remove_file(data.update().join(crate::update::HELD_FILE)).unwrap();
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(sys.calls.lock().unwrap().last().map(String::as_str), None, "no list at all: nothing to go back with");
    // With the list kept by an earlier run: back to A.
    let (data, sys) = computer("cut-short-2", true, &[]);
    std::fs::create_dir_all(&sys.own).unwrap();
    std::fs::write(sys.own.join(STATE_FILE), serde_json::to_vec(&k).unwrap()).unwrap();
    std::fs::copy(data.update().join(crate::update::HELD_FILE), sys.own.join(LIST_FILE)).unwrap();
    half_way(&sys.lib);
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert_eq!(sys.calls.lock().unwrap().last().unwrap(), &format!("back to {A}"));
    // A whole release no list names (rc.99), installed by hand: nothing
    // goes back, and B isn't installed over it again.
    let (data, sys) = computer("cut-short-3", true, &[]);
    std::fs::create_dir_all(&sys.own).unwrap();
    std::fs::write(sys.own.join(STATE_FILE), serde_json::to_vec(&k).unwrap()).unwrap();
    std::fs::copy(data.update().join(crate::update::HELD_FILE), sys.own.join(LIST_FILE)).unwrap();
    program(&sys.lib, "0.1.0-rc.99");
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(sys.calls.lock().unwrap().is_empty(), "{:?}", sys.calls.lock().unwrap());
    let m = kept_of(&sys).machine;
    assert_eq!(m.phase, Phase::Idle);
    assert_eq!(m.refused, Some(sm::Refused { version: B.into(), sha256: sha(&deb(B).1), why: sm::Why::ByHand }));
}

/// A partial install can only restore a release still allowed by a recent
/// list at or above the last verified sequence, even with no validator.
#[test]
fn a_cut_short_install_checks_the_saved_list_and_the_recovery_floor() {
    let first = releases::assess::FIRST_ENFORCING_RELEASE;
    for (name, from, to, floor, allow) in [
        ("cut-old-record", "0.31.11", "0.31.12", 10, false),
        ("cut-old-client", "0.31.12", first, 10, true),
        ("cut-restart", "0.31.12", first, 10, true),
        ("cut-old-list", first, "0.31.14", 11, false),
        ("cut-bare", first, "0.31.14", 10, false),
        ("cut-stale", first, "0.31.14", 10, false),
        ("cut-future", first, "0.31.14", 10, false),
        ("cut-ok", first, "0.31.14", 10, true),
    ] {
        let (data, mut sys) = computer_of(name, true, &[], from, to, false);
        sys.back_restart = name == "cut-restart";
        std::fs::create_dir_all(&sys.own).unwrap();
        let k = Kept {
            floor,
            machine: sm::State {
                phase: Phase::Installing { from: from.into(), to: to.into(), sha256: sha(&deb(to).1), at: 1 },
                ..sm::State::default()
            },
            ..Kept::default()
        };
        std::fs::write(sys.own.join(STATE_FILE), serde_json::to_vec(&k).unwrap()).unwrap();
        let path = data.update().join(crate::update::HELD_FILE);
        let mut bytes = std::fs::read(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        if name == "cut-bare" {
            let (json, _) = releases::envelope::decode(&bytes).unwrap();
            bytes = envelope_of(&SECRET, &releases::pq::split(json).unwrap().unwrap().0);
        }
        if name == "cut-stale" {
            sys.world.world.lock().unwrap().now = releases::time::parse_utc("2026-12-12T00:00:00Z").unwrap();
        }
        if name == "cut-future" {
            sys.world.world.lock().unwrap().now = releases::time::parse_utc("2026-11-09T11:54:59Z").unwrap();
        }
        std::fs::write(sys.own.join(LIST_FILE), bytes).unwrap();
        std::fs::write(sys.lib.join("validator"), b"partial install").unwrap();
        run_with(&sys, &data, releases::testing::trust(&[key()]), &*sys.world.clone()).unwrap();
        let calls = sys.calls.lock().unwrap().clone();
        assert_eq!(calls.contains(&format!("back to {from}")), allow, "{name}: {calls:?}");
        assert_eq!(kept_of(&sys).floor, floor);
        if name == "cut-restart" {
            assert!(matches!(kept_of(&sys).machine.phase, Phase::AwaitBack { .. }));
            assert_eq!(calls, ["back to 0.31.12"]);
        }
        if name == "cut-old-client" {
            let (actual, kind) =
                crate::software::software_id_of(&sys.installed_program(), crate::software::target(), "");
            assert_eq!(kind, crate::software::Kind::Release);
            assert_eq!(actual, program(&tmp("cut-old-whole"), from));
            run_with(&sys, &data, releases::testing::trust(&[key()]), &*sys.world.clone()).unwrap();
            assert_eq!(*sys.calls.lock().unwrap(), calls);
        }
    }
}

#[test]
fn first_release_repair_checks_the_previous_manifest_and_program() {
    let (data, sys) = computer_of("repair-program", true, &[], "0.31.12", "0.31.13", false);
    let program = sys.installed_program();
    let log = Log::new(None);
    let list = feed(10, vec![release("0.31.12", self::program(&sys.lib, "0.31.12"))]);
    let ctx = Ctx { data: &data, own: &sys.own, feed: &list, log: &log, still: &|| true, check_launch: &|_| Ok(()) };
    ctx.check_repair_program("0.31.12", &program).unwrap();
    std::fs::write(&program, b"not the old validator").unwrap();
    assert!(ctx.check_repair_program("0.31.12", &program).is_err());
    self::program(&sys.lib, "0.31.11");
    assert!(ctx.check_repair_program("0.31.12", &program).is_err());
}

/// A partial first install may use an old list. The release must still
/// be allowed, with both signatures and the exact file on record.
fn interrupted_first(case: &str, stale: bool, unsafe_new: bool, can_restore: bool, expected: &[&str]) {
    let (old, new) = ("0.31.12", "0.31.13");
    let (data, sys) = computer_of(case, true, &[], old, new, false);
    std::fs::create_dir_all(&sys.own).unwrap();
    let held = data.update().join(crate::update::HELD_FILE);
    let original = std::fs::read(&held).unwrap();
    let (json, _) = releases::envelope::decode(&original).unwrap();
    let mut list = releases::Feed::parse(json).unwrap();
    if stale {
        sys.world.world.lock().unwrap().now = releases::time::parse_utc(&list.published).unwrap() + 31 * 86_400;
    }
    if case == "rule19" {
        sys.world.world.lock().unwrap().now = 1_797_897_600;
    }
    let (name, bytes) = deb(new);
    let k = Kept {
        floor: if case == "behind-floor" { 11 } else { 10 },
        machine: sm::State {
            phase: Phase::Installing { from: old.into(), to: new.into(), sha256: sha(&bytes), at: 1 },
            ..sm::State::default()
        },
        first_repair: (!can_restore).then_some(FirstRepair::Closed),
        unnamed_runs: MAX_UNNAMED_RUNS,
        ..Kept::default()
    };
    std::fs::write(sys.own.join(STATE_FILE), serde_json::to_vec(&k).unwrap()).unwrap();
    std::fs::write(sys.own.join(LIST_FILE), &original).unwrap();
    if unsafe_new {
        list.sequence += 1;
        list.unsafe_versions = vec![releases::UnsafeVersion { version: new.into(), reason: "Update now.".into() }];
        std::fs::write(&held, envelope(&list)).unwrap();
    }
    if case == "below-minimum" {
        list.sequence += 1;
        list.min_supported = Some("0.31.14".into());
        std::fs::write(&held, envelope(&list)).unwrap();
    }
    if case == "unsigned-repair" {
        let bare = envelope_of(&SECRET, &releases::pq::split(json).unwrap().unwrap().0);
        std::fs::write(sys.own.join(LIST_FILE), &bare).unwrap();
        std::fs::write(&held, bare).unwrap();
    }
    if case == "damaged-repair" {
        std::fs::write(install::dir(data.root()).join(name), b"wrong file").unwrap();
    }
    std::fs::write(sys.lib.join("validator"), b"partial").unwrap();
    run_with(&sys, &data, releases::testing::trust(&[key()]), &*sys.world.clone()).unwrap();
    assert_eq!(*sys.calls.lock().unwrap(), expected, "{case}");
    if expected.is_empty() {
        if matches!(case, "unsafe-new" | "below-minimum") {
            let log = std::fs::read_to_string(sys.own.join("updater.log")).unwrap();
            assert!(log.contains("no longer allows 0.31.13") && log.contains("6529.io/validator"), "{log}");
        }
        if case == "rule19" {
            let log = std::fs::read_to_string(sys.own.join("updater.log")).unwrap();
            assert!(log.contains("no longer follows the chain") && log.contains("6529.io/validator"), "{log}");
        }
        assert!(matches!(kept_of(&sys).machine.phase, Phase::Installing { .. }));
        return;
    }
    let (id, kind) = crate::software::software_id_of(&sys.installed_program(), crate::software::target(), "");
    assert_eq!(kind, crate::software::Kind::Release);
    assert_eq!(id, program(&tmp(&format!("{case}-whole")), if can_restore { old } else { new }));
}

#[test]
fn a_partial_first_install_can_finish_with_a_list_31_days_old() {
    interrupted_first("stale", true, false, false, &["install 0.31.13 over 0.31.12"]);
    interrupted_first("stale-back", true, false, true, &["back to 0.31.12"]);
}

#[test]
fn a_partial_first_install_uses_only_an_allowed_release() {
    interrupted_first("unsafe-new", false, true, false, &[]);
    interrupted_first("below-minimum", false, false, false, &[]);
    interrupted_first("unsafe-back", false, true, true, &["back to 0.31.12"]);
}

#[test]
fn repairing_a_partial_install_still_checks_the_floor_signatures_and_bytes() {
    interrupted_first("behind-floor", true, false, false, &[]);
    interrupted_first("unsigned-repair", true, false, false, &[]);
    interrupted_first("damaged-repair", true, true, false, &[]);
}

#[test]
fn first_release_repair_finishes_only_the_verified_interrupted_install() {
    let (old, new) = ("0.31.12", "0.31.13");
    for case in ["finish", "record", "file", "spent"] {
        let (data, sys) = computer_of(&format!("interrupted-first-{case}"), true, &[], old, new, false);
        std::fs::create_dir_all(&sys.own).unwrap();
        let (name, bytes) = deb(new);
        let digest = if case == "record" { "22".repeat(32) } else { sha(&bytes) };
        let k = Kept {
            floor: 10,
            machine: sm::State {
                phase: Phase::Installing { from: old.into(), to: new.into(), sha256: digest, at: 1 },
                ..sm::State::default()
            },
            first_repair: (case == "spent").then_some(FirstRepair::Closed),
            unnamed_runs: MAX_UNNAMED_RUNS,
            ..Kept::default()
        };
        std::fs::write(sys.own.join(STATE_FILE), serde_json::to_vec(&k).unwrap()).unwrap();
        if case == "spent" {
            std::fs::copy(data.update().join(crate::update::HELD_FILE), sys.own.join(LIST_FILE)).unwrap();
        }
        if case == "file" {
            std::fs::write(install::dir(data.root()).join(name), b"wrong file").unwrap();
        }
        std::fs::write(sys.lib.join("validator"), b"partial").unwrap();
        run_with(&sys, &data, releases::testing::trust(&[key()]), &*sys.world.clone()).unwrap();
        let calls = sys.calls.lock().unwrap();
        assert!(!calls.iter().any(|c| c.starts_with("back to")), "{case}: {calls:?}");
        if matches!(case, "finish" | "spent") {
            assert_eq!(*calls, ["install 0.31.13 over 0.31.12"]);
            let (id, kind) = crate::software::software_id_of(&sys.installed_program(), crate::software::target(), "");
            assert_eq!(kind, crate::software::Kind::Release);
            assert_eq!(id, program(&tmp("cut-finished"), new));
        } else {
            assert!(calls.is_empty(), "{case}: {calls:?}");
            assert!(matches!(kept_of(&sys).machine.phase, Phase::Installing { .. }));
        }
    }
}

/// What a Ctx's check says with each of `versions` in place, the program
/// put back after.
fn probe_with(lib: &Path, ctx: &Ctx<'_>, versions: &[&str]) -> Probed {
    let (exe, manifest) = (lib.join("validator"), lib.join("release.json"));
    let before = (std::fs::read(&exe).unwrap(), std::fs::read(&manifest).unwrap());
    let seen = versions
        .iter()
        .map(|v| {
            program(lib, v);
            (v.to_string(), (ctx.still)())
        })
        .collect();
    std::fs::write(&exe, before.0).unwrap();
    std::fs::write(&manifest, before.1).unwrap();
    seen
}

/// A run that finds the lock taken says so and does nothing: no state, no
/// install, no way back. The next run, with the lock free, runs.
#[test]
fn a_run_that_finds_the_lock_taken_does_nothing() {
    let (data, sys) = computer("busy", true, &[]);
    let own = sys.own_dir().unwrap();
    let held = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(sys.lock_file(&own)).unwrap();
    held.try_lock().unwrap();
    assert_eq!(run_here(&sys, &data, releases::testing::trust(&[key()]), &*sys.world.clone()).unwrap(), Ran::Busy);
    assert!(!own.join(STATE_FILE).exists(), "no state written");
    assert!(sys.calls.lock().unwrap().is_empty(), "{:?}", sys.calls.lock().unwrap());
    drop(held);
    // A child another test thread forked meanwhile may hold it a moment
    // longer: run_once waits for that.
    run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
    assert!(own.join(STATE_FILE).exists(), "the next run ran");
}

/// What the Windows task, the systemd timer and the Mac agent start
/// (`validator update install-ready`): a run that finds the lock taken
/// ends well, so the scheduler sees no failure; a lock that can't be
/// opened ends with an error.
#[test]
fn install_ready_ends_well_while_another_run_holds_the_lock() {
    let (data, sys) = computer("busy-cli", true, &[]);
    let own = sys.own_dir().unwrap();
    let lock = sys.lock_file(&own);
    let held = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(&lock).unwrap();
    held.try_lock().unwrap();
    assert!(run_on(&sys, &data, releases::testing::trust(&[key()]), &*sys.world.clone()).is_ok());
    assert!(!own.join(STATE_FILE).exists(), "no state written");
    drop(held);
    // A folder where the lock file goes: it can't be opened.
    std::fs::remove_file(&lock).unwrap();
    std::fs::create_dir(&lock).unwrap();
    assert!(run_on(&sys, &data, releases::testing::trust(&[key()]), &*sys.world.clone()).is_err());
}

/// This computer's key, as the status names it.
fn key_id() -> String {
    format!("0x{}", "ab".repeat(32))
}

/// A certificate this node checked for `root`, at more than two thirds of
/// the weight when `strong`.
fn certificate(day: u32, root: &str, strong: bool) -> node_api::status::CertificateView {
    serde_json::from_value(serde_json::json!({
        "cycle_day": day, "cycle_root": root, "level": if strong { "STRONG" } else { "WEAK" },
        "signed_weight": if strong { 70 } else { 30 }, "w": 100, "weight_own_node": 0, "weight_verified": 0,
        "raw_signed_tdh": 0, "raw_registered_tdh": 0, "network_tdh": 0, "signing_accounts": 3, "roster_count": 5,
        "roster_root": "0x00", "weight_basis": "0x00", "flags": [], "excluded_accounts": 0, "verified_here": true,
        "ours": root == "0xr"
    }))
    .unwrap()
}

/// Day `day`'s record: its data here at 00:15, computed at 00:25 with the
/// result `0xr`, this computer's key `outcome`, and this node's
/// certificate, if any.
fn day_record(
    day: u32,
    not_signed: Option<&str>,
    outcome: node_api::status::KeyOutcome,
    cert: Option<node_api::status::CertificateView>,
) -> node_api::status::CycleRecord {
    use node_api::status::{CycleRecord, WindowView};
    let t = u64::from(day) * 86_400;
    let window = WindowView {
        opens: t,
        closes: t + 19 * 3_600,
        final_at: t + 19 * 3_600 + 1_800,
        frozen_at: t + 7 * 86_400,
        late: false,
    };
    let mut r = CycleRecord::new(day, node_api::types::CycleState::Signed, window, t + 1_500);
    r.finalized_unix = Some(t + 900);
    r.computed_unix = Some(t + 1_500);
    r.cycle_root = Some("0xr".into());
    r.not_signed = not_signed.map(Into::into);
    r.keys = vec![outcome];
    r.certificate = cert;
    r
}

fn key_outcome(o: node_api::status::Outcome, reason: Option<&str>, out: bool) -> node_api::status::KeyOutcome {
    node_api::status::KeyOutcome {
        key_id: key_id(),
        outcome: o,
        reason: reason.map(Into::into),
        signed_unix: out.then_some(1),
        published_unix: out.then_some(1),
        grant_hash: None,
        in_certificate: out,
    }
}

/// The vote's day the probation judges, from the state kept.
fn vote_day_of(sys: &Deb) -> u32 {
    let m = kept_of(sys).machine;
    assert!(matches!(m.phase, Phase::Probation { .. }), "{:?}", m.phase);
    m.vote_day().unwrap()
}

/// On probation, each run reads the day's vote from the node's status, the
/// one the updater already reads: a vote held back sends the release back,
/// with the vote's line; one signed and in the certificate at two thirds
/// ends the probation with its own line.
#[test]
fn probation_reads_the_days_vote_from_the_status() {
    use node_api::status::Outcome as O;
    for (name, held) in [("vote-held", true), ("vote-passed", false)] {
        let (data, sys) = computer(name, true, &[]);
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        let day = vote_day_of(&sys);
        {
            let mut w = sys.world.world.lock().unwrap();
            w.now = u64::from(day) * 86_400 + 3_600;
            w.keys = vec![key_id()];
            w.cycles = vec![if held {
                day_record(day, Some("DUAL_RUN_MISMATCH"), key_outcome(O::Pending, None, false), None)
            } else {
                day_record(day, None, key_outcome(O::Signed, None, true), Some(certificate(day, "0xr", true)))
            }];
        }
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        let r = result_of(&sys);
        if held {
            assert_eq!(sys.calls.lock().unwrap().last().unwrap(), &format!("back to {A}"), "{name}");
            assert_eq!((r.outcome, r.line), (Outcome::RolledBack, sm::vote_back_line(A, B)));
            assert_eq!(kept_of(&sys).machine.refused.map(|r| r.why), Some(sm::Why::RolledBack));
        } else {
            assert!(!sys.calls.lock().unwrap().iter().any(|c| c.starts_with("back")), "{name}");
            assert_eq!((r.outcome, r.line), (Outcome::Updated, sm::vote_passed_line(B)));
            // Its silence is still watched, until 24 hours after the watch.
            let m = kept_of(&sys).machine;
            assert!(matches!(m.phase, Phase::Probation { passed: true, .. }), "{:?}", m.phase);
        }
    }
}

/// The probe reads each cycle's vote from the status, loosely: a record it
/// can't read is left out, a field it doesn't know changes nothing, and
/// only this computer's keys count.
#[test]
fn the_probe_reads_each_cycles_vote() {
    use node_api::status::Outcome as O;
    let mut s: serde_json::Value =
        serde_json::from_str(include_str!("../../../node-api/tests/diagnose_status.json")).unwrap();
    s["release"] = B.into();
    s["update"] = serde_json::json!({ "current": B, "listed": true });
    s["restart_gap"] = "Safe".into();
    s["signing_paused"] = true.into();
    s["keys"] = serde_json::json!([{ "key": { "key_id": key_id() }, "a_field_from_later": 1 }]);
    let mut other = key_outcome(O::Signed, None, true);
    other.key_id = format!("0x{}", "cd".repeat(32));
    let mut r = day_record(20, None, key_outcome(O::Signed, None, true), Some(certificate(20, "0xr", true)));
    r.keys.push(other);
    r.other_roots = vec![certificate(20, "0xother", false)];
    let signer = key_outcome(O::NotSigned, Some("SIGNER_STATE"), false);
    let mut held = day_record(19, Some("DUAL_RUN_MISMATCH"), signer, None);
    held.computed_unix = None;
    let mut cycles = vec![serde_json::to_value(&r).unwrap(), serde_json::to_value(&held).unwrap()];
    cycles[0]["a_field_from_later"] = 1.into();
    cycles.push(serde_json::json!({ "day": 18, "state": "A_STATE_FROM_LATER" }));
    s["cycles"] = cycles.into();
    // The signing record's refusal for good, of day 19, at the first level;
    // day 20's, a record that failed for a passing reason, at the second.
    let alert = |level: &str, day: u32| {
        serde_json::json!({ "id": format!("SIGNER_STATE:{day}"), "level": level, "code": "SIGNER_STATE",
            "cycle_day": day, "message": "x", "raised_unix": 1, "acknowledged": false })
    };
    s["alerts"] = serde_json::json!([alert("AL1", 19), alert("AL2", 20), { "level": "AL9", "new": true }]);
    s["now_unix"] = (20 * 86_400 + 3_600).into();
    let p = Probe::parse(&serde_json::to_vec(&s).unwrap()).unwrap();
    assert_eq!(p.now, Some(20 * 86_400 + 3_600), "the node's own time");
    assert_eq!(p.votes.len(), 2, "{:?}", p.votes);
    let v = &p.votes[0];
    let t = 20 * 86_400;
    assert_eq!((v.day, v.closes, v.final_at), (20, t + 19 * 3_600, t + 19 * 3_600 + 1_800));
    assert_eq!((v.input, v.computed_at, v.root.as_deref()), (true, Some(t + 1_500), Some("0xr")));
    assert_eq!(v.keys, vec![sm::KeyVote::Signed { published: true, in_certificate: true }], "this computer's key only");
    assert_eq!(v.agreed, vec!["0xr".to_string()], "the weak root isn't agreed");
    assert!(v.paused);
    let h = &p.votes[1];
    assert_eq!((h.day, h.computed_at, h.not_signed), (19, None, Some(sm::Miss::Mismatch)));
    assert_eq!(h.keys, vec![sm::KeyVote::NotSigned(sm::Miss::Signer)]);
    assert!(h.signer_refused && !v.signer_refused, "only the refusal for good, of its own day");
}

/// A list's deadline for the release installed opens its probation 2 hours
/// 30 minutes before it, to install by 2 hours before; or, when either time
/// falls between 23:15 and 02:00 UTC, where nothing installs, at 22:30 the
/// evening before, to install by 23:00.
#[test]
fn a_deadline_opens_the_probation_in_time() {
    let (h, d) = (3_600, 20_780 * 86_400);
    assert_eq!((DEADLINE_LEAD_SECS, DEADLINE_OPEN_SECS), (2 * h, 30 * 60));
    // Midnight: 21:30 the evening before, to install by 22:00.
    assert_eq!(deadline_opens(d), d - 2 * h - 30 * 60);
    // Midday: 09:30.
    assert_eq!(deadline_opens(d + 12 * h), d + 9 * h + 30 * 60);
    // 2 hours before at 23:00, or it or the half hour before it inside
    // 23:15 to 02:00: 22:30.
    for t in [d + h, d + h + 15 * 60, d + 2 * h, d + 3 * h, d + 4 * h, d + 4 * h + 30 * 60 - 1] {
        assert_eq!(deadline_opens(t), d - h - 30 * 60, "{t}");
    }
    // Just outside, either side.
    assert_eq!(deadline_opens(d + h + 15 * 60 - 1), d - 75 * 60 - 1);
    assert_eq!(deadline_opens(d + 4 * h + 30 * 60), d + 2 * h);
    let (soon, into) = (install::RESTART_SOON_SECS, install::VOTE_DAY_SECS);
    let quiet = |x: u64| x % 86_400 >= 86_400 - soon || x % 86_400 < into;
    for t in (d - 86_400..d + 2 * 86_400).step_by(60) {
        let open = deadline_opens(t);
        let by = open + DEADLINE_OPEN_SECS;
        assert!(by + DEADLINE_LEAD_SECS <= t, "{t}: by 2 hours before");
        assert!(!quiet(by) && !quiet(open), "{t}: {open} or {by} is where nothing installs");
        assert!(t - open <= 6 * h, "{t}: no earlier than it needs");
    }
}

/// On probation, a newer release the node downloaded waits for the vote,
/// but never past 6529's list's deadline for the release installed: from
/// `deadline_opens` it installs at the next run, before the probation's
/// end; a deadline after that end waits for it. A deadline for releases
/// below the one installed says nothing.
#[test]
fn a_list_deadline_ends_the_probation_in_time() {
    const C: &str = "0.1.0-rc.16";
    let lead = DEADLINE_LEAD_SECS + DEADLINE_OPEN_SECS;
    for (name, min, at, cut) in [
        ("deadline-opens", C, lead as i64, true),
        ("deadline-not-yet", C, lead as i64 + 1, false),
        ("deadline-after-probation", C, 40 * 3_600, false),
        ("deadline-gone-by", C, -3_600, true),
        ("deadline-of-older", B, -3_600, false),
    ] {
        let (data, sys) = computer(name, true, &[]);
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        let until = match &kept_of(&sys).machine.phase {
            Phase::Probation { until, .. } => *until,
            p => panic!("{name}: {p:?}"),
        };
        let now = sys.world.world.lock().unwrap().now;
        let t = now.checked_add_signed(at).unwrap();
        if name == "deadline-opens" {
            assert_eq!(deadline_opens(t), now, "{name}: opens now, away from 23:15 to 02:00");
            assert!(t < until, "{name}: the deadline comes before the probation's end");
        }
        if name == "deadline-after-probation" {
            assert!(deadline_opens(t) > until, "{name}");
        }
        let ids = tmp(&format!("{name}-ids"));
        let mut f = feed(
            11,
            vec![
                release(C, program(&ids.join("c"), C)),
                release(B, program(&ids.join("b"), B)),
                release(A, program(&ids.join("a"), A)),
            ],
        );
        f.min_supported = Some(min.into());
        f.deadline = Some(releases::time::format_utc(t));
        assert_eq!(f.deadline_unix(), Some(t), "{name}");
        node_holds(&data, &f, Some(C));
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        let cut_now = sys.calls.lock().unwrap().iter().any(|c| c == &format!("install {C} over {B}"));
        assert_eq!(cut_now, cut, "{name}: {:?}", sys.calls.lock().unwrap());
        if !cut {
            assert!(matches!(kept_of(&sys).machine.phase, Phase::Probation { .. }), "{name}");
        }
    }
}

/// On probation, a newer release the node downloaded waits for the vote;
/// 6529's list cuts through when it marks the newer release urgent, or the
/// release installed unsafe: it installs at the next run.
#[test]
fn an_urgent_or_unsafe_list_cuts_through_the_probation() {
    const C: &str = "0.1.0-rc.16";
    for (name, urgent, unsafe_b) in
        [("probation-waits", false, false), ("probation-urgent", true, false), ("probation-unsafe", false, true)]
    {
        let (data, sys) = computer(name, true, &[]);
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        assert!(matches!(kept_of(&sys).machine.phase, Phase::Probation { .. }), "{name}");
        let ids = tmp(&format!("{name}-ids"));
        let mut c = release(C, program(&ids.join("c"), C));
        if urgent {
            c.severity = Some("urgent".into());
            c.reason = Some("Fixes the vote.".into());
        }
        let mut f = feed(11, vec![c, release(B, program(&ids.join("b"), B)), release(A, program(&ids.join("a"), A))]);
        if unsafe_b {
            f.unsafe_versions = vec![releases::UnsafeVersion { version: B.into(), reason: "It signs wrong.".into() }];
        }
        node_holds(&data, &f, Some(C));
        run_once(&sys, &data, &[key()], &*sys.world.clone()).unwrap();
        let cut = sys.calls.lock().unwrap().iter().any(|c| c == &format!("install {C} over {B}"));
        assert_eq!(cut, urgent || unsafe_b, "{name}: {:?}", sys.calls.lock().unwrap());
        if !cut {
            assert!(matches!(kept_of(&sys).machine.phase, Phase::Probation { .. }), "{name}");
        }
    }
}

#[test]
fn update_rule19_blocks_an_interrupted_first_install_that_no_longer_follows_the_chain() {
    interrupted_first("rule19", true, false, false, &[]);
}

#[test]
fn update_rule19_floor_tracks_the_carried_chain_one_schedule() {
    let entries = chain_tx::schedule::decode_schedule_file(chain_node::release_schedule::CARRIED).unwrap();
    let rule = entries.iter().find(|entry| entry.rule_version == 19).unwrap();
    assert_eq!((rule.activation_slot, rule.activation_time_ms), (110_880, 1_797_897_600_000));
    let day = u32::try_from(rule.activation_time_ms / 86_400_000).unwrap();
    assert_eq!(day, releases::RULE_19_FROM_DAY);
    assert_eq!(releases::chain_floor(day - 1), Some("0.1.0-rc.25"));
    assert_eq!(releases::chain_floor(day), Some("0.31.18"));
}

#[test]
fn update_rule20_refuses_an_old_installer_across_the_carried_switch() {
    let entries = chain_tx::schedule::decode_schedule_file(chain_node::release_schedule::CARRIED).unwrap();
    let rule = entries.iter().find(|entry| entry.rule_version == 20).unwrap();
    assert_eq!((rule.activation_slot, rule.activation_time_ms), (133_920, 1_798_588_800_000));
    let cut = rule.activation_time_ms / 1_000;
    let day = u32::try_from(cut / 86_400).unwrap();
    assert_eq!(day, releases::RULE_20_FROM_DAY);
    assert_eq!(releases::chain_floor(day - 1), Some("0.31.18"));
    assert_eq!(releases::chain_floor(day), Some("0.31.21"));

    check_launch_across_midnight("rule20-launch", cut, "0.31.20", "0.31.21");
}

#[test]
fn update_rule21_refuses_an_old_installer_across_the_carried_switch() {
    let entries = chain_tx::schedule::decode_schedule_file(chain_node::release_schedule::CARRIED).unwrap();
    let rule = entries.iter().find(|entry| entry.rule_version == 21).unwrap();
    assert_eq!((rule.activation_slot, rule.activation_time_ms), (148_320, 1_799_020_800_000));
    let cut = rule.activation_time_ms / 1_000;
    let day = u32::try_from(cut / 86_400).unwrap();
    assert_eq!(day, releases::RULE_21_FROM_DAY);
    assert_eq!(releases::chain_floor(day - 1), Some("0.31.21"));
    assert_eq!(releases::chain_floor(day), Some("0.31.22"));

    check_launch_across_midnight("rule21-launch", cut, "0.31.21", "0.31.22");
}

fn check_launch_across_midnight(name: &str, cut: u64, old: &str, new: &str) {
    let (data, sys) = computer_of(name, true, &[], old, new, true);
    let keys = [key()];
    let trust = releases::testing::trust(&keys);
    let mut list = feed(11, vec![release(new, [2; 32]), release(old, [1; 32])]);
    list.published = releases::time::format_utc(cut - 86_400);
    node_holds(&data, &list, None);
    let check = |when, version, action| check_launch(&data, &sys.own, &list, trust, when, version, action);
    for action in [Launch::Install, Launch::GoBack(new), Launch::Restore] {
        assert!(check(cut - 1, old, action).is_ok());
        assert!(check(cut, old, action).is_err());
    }
    assert!(check(cut, new, Launch::Install).is_ok());
}

#[test]
fn update_rule19_windows_recovery_rechecks_both_copies_after_midnight() {
    check_recovery_across_midnight(1_797_897_600, ["0.31.16", "0.31.17", "0.31.18", "0.31.19", "0.31.20"], true);
}

#[test]
fn update_rule20_windows_recovery_rechecks_both_copies_after_midnight() {
    check_recovery_across_midnight(1_798_588_800, ["0.31.19", "0.31.20", "0.31.21", "0.31.22", "0.31.23"], true);
}

#[test]
fn update_rule21_windows_recovery_rechecks_both_copies_after_midnight() {
    // Rule 20 already excludes 0.31.20 before this midnight.
    check_recovery_across_midnight(1_799_020_800, ["0.31.20", "0.31.21", "0.31.22", "0.31.23", "0.31.24"], false);
}

fn check_recovery_across_midnight(cut: u64, versions: [&str; 5], first_allowed_before: bool) {
    let [first, before, minimum, next, stricter] = versions;
    let keys = [key()];
    let trust = releases::testing::trust(&keys);
    for (old, new, permitted) in
        [(first, before, (false, false)), (before, minimum, (false, true)), (minimum, next, (true, true))]
    {
        let (data, sys) = computer_of("midnight-snapshot", true, &[], old, new, true);
        let file = std::fs::read(data.update().join(crate::update::HELD_FILE)).unwrap();
        let (json, sig) = releases::envelope::decode(&file).unwrap();
        let start = Held::verify_at(json, sig, trust, sys.world.now()).unwrap();
        assert!(!releases::assess::fresh_for_install(&start.feed, cut - 1));
        std::fs::create_dir_all(&sys.own).unwrap();
        let log = Log::new(None);
        let ctx = Ctx {
            data: &data,
            own: &sys.own,
            feed: &start.feed,
            log: &log,
            still: &|| true,
            check_launch: &|_| Ok(()),
        };
        let check = |when| {
            let c = recovery_choices(&ctx, trust, old, new, when);
            (c.previous, c.removed)
        };
        assert_eq!(check(cut - 1), (old != first || first_allowed_before, true), "{old} or {new} before midnight");
        assert_eq!(check(cut), permitted, "{old} or {new}");
        let mut later = start.feed.clone();
        later.sequence += 1;
        later.published = releases::time::format_utc(cut);
        later.releases[1].files.truncate(1);
        later.releases[1].files[0].name = "SHA256SUMS".into();
        node_holds(&data, &later, None);
        assert_eq!(check(cut), permitted, "compact list with the same identity");
        later.sequence += 1;
        later.releases.truncate(1);
        node_holds(&data, &later, None);
        assert_eq!(check(cut), (false, permitted.1), "no predecessor on the new list");
        later.sequence += 1;
        later.min_supported = Some(stricter.into());
        node_holds(&data, &later, None);
        assert_eq!(check(cut), (false, false), "a stricter signed minimum still wins");
    }
}

#[test]
fn update_rule19_debian_rechecks_after_the_copy_and_the_recovery_lock() {
    const CUT: u64 = 1_797_897_600;
    for (old, new, rollback) in [("0.31.16", "0.31.17", false), ("0.31.17", "0.31.18", true)] {
        let (data, mut sys) = computer_of("rule19-deb", false, &[], old, new, false);
        let ids = sys.own.join("ids");
        let mut f = feed(11, vec![release(new, program(&ids, new)), release(old, program(&ids, old))]);
        f.published = releases::time::format_utc(CUT - 86_400);
        node_holds(&data, &f, Some(new));
        // Both clocks are well outside the daily vote hold.
        sys.world.world.lock().unwrap().now = CUT - 10 * 3600;
        if rollback {
            sys.at_recovery = Some(|sys| sys.world.world.lock().unwrap().now = CUT + 14 * 3600);
        } else {
            sys.after_keep = Some(|sys, _| sys.world.world.lock().unwrap().now = CUT + 14 * 3600);
        }
        run_with(&sys, &data, releases::testing::trust(&[key()]), &*sys.world).unwrap();
        let mut calls = vec![format!("keep {old}")];
        if rollback {
            calls.push(format!("install {new} over {old}"));
            assert_eq!(result_of(&sys).outcome, sm::Outcome::Failed);
        } else {
            assert_eq!(kept_of(&sys).machine.phase, Phase::Idle);
        }
        assert_eq!(*sys.calls.lock().unwrap(), calls);
        let installed = if rollback { new } else { old };
        assert_eq!(
            std::fs::read(sys.lib.join("validator")).unwrap(),
            format!("the validator of {installed}").as_bytes()
        );
    }
}

#[test]
fn update_rule19_rechecks_the_snapshot_and_current_list_before_launch() {
    const CUT: u64 = 1_797_897_600;
    let (data, sys) = computer_of("launch-window", true, &[], "0.31.17", "0.31.18", true);
    let keys = [key()];
    let trust = releases::testing::trust(&keys);
    let mut list = feed(11, vec![release("0.31.18", [2; 32]), release("0.31.17", [1; 32])]);
    list.published = releases::time::format_utc(CUT - 86_400);
    node_holds(&data, &list, None);
    let check = |when, v, action| check_launch(&data, &sys.own, &list, trust, when, v, action);
    let back = Launch::GoBack("0.31.18");
    assert!(check(CUT - 1, "0.31.17", back).is_ok());
    assert!(check(CUT, "0.31.17", back).is_err());
    assert!(check(CUT - 1, "0.31.17", Launch::Install).is_ok());
    assert!(check(CUT, "0.31.17", Launch::Install).is_err());
    assert!(check(CUT, "0.31.18", Launch::Install).is_ok());
    assert!(check(CUT, "0.31.19", Launch::Install).is_err());
    let mut newer = list.clone();
    newer.min_supported = Some("0.31.18".into());
    node_holds(&data, &newer, None);
    assert!(check(CUT - 1, "0.31.17", back).is_err(), "the same sequence disagrees");
    newer.sequence += 1;
    node_holds(&data, &newer, None);
    assert!(check(CUT - 1, "0.31.17", back).is_err(), "the signed minimum increased");
    assert!(check(CUT, "0.31.18", Launch::Install).is_err(), "a changed offer needs a new plan");
    newer.min_supported = None;
    newer.releases[1].files[0].name = "SHA256SUMS".into();
    node_holds(&data, &newer, None);
    assert!(check(CUT - 1, "0.31.17", back).is_ok(), "same release in a compact list");
    newer.releases[1].software_id = format!("0x{}", "8".repeat(64));
    node_holds(&data, &newer, None);
    assert!(check(CUT - 1, "0.31.17", back).is_err(), "different software at the same version");
}

#[test]
fn a_failed_version_jump_can_restore_only_the_same_eligible_program() {
    const NOW: u64 = 1_797_897_600;
    let (data, sys) = computer_of("restore-jump", true, &[], "0.31.18", "0.31.20", true);
    let keys = [key()];
    let trust = releases::testing::trust(&keys);
    let mut list =
        feed(11, vec![release("0.31.20", [3; 32]), release("0.31.19", [2; 32]), release("0.31.18", [1; 32])]);
    list.published = releases::time::format_utc(NOW - 1);
    node_holds(&data, &list, None);
    let check = |action| check_launch(&data, &sys.own, &list, trust, NOW, "0.31.18", action);
    assert!(check(Launch::GoBack("0.31.20")).is_err());
    assert!(check(Launch::Restore).is_ok());
    let mut newer = list.clone();
    newer.sequence += 1;
    newer.min_supported = Some("0.31.19".into());
    node_holds(&data, &newer, None);
    assert!(check(Launch::Restore).is_err());
    newer.min_supported = None;
    newer.releases[2].software_id = format!("0x{}", "8".repeat(64));
    node_holds(&data, &newer, None);
    assert!(check(Launch::Restore).is_err());
}

#[test]
fn recovery_obeys_the_original_minimum_even_without_a_newer_list() {
    let (data, sys) = computer_of("snapshot-minimum", true, &[], "0.31.18", "0.31.19", true);
    let keys = [key()];
    let trust = releases::testing::trust(&keys);
    let log = Log::new(None);
    let file = std::fs::read(data.update().join(crate::update::HELD_FILE)).unwrap();
    let (json, sig) = releases::envelope::decode(&file).unwrap();
    let mut snapshot = Held::verify_at(json, sig, trust, sys.world.now()).unwrap().feed;
    snapshot.min_supported = Some("0.31.20".into());
    node_holds(&data, &snapshot, None);
    let ctx = Ctx { data: &data, own: &sys.own, feed: &snapshot, log: &log, still: &|| true, check_launch: &no_launch };
    let choices = recovery_choices(&ctx, trust, "0.31.18", "0.31.19", 1_797_897_600);
    assert!(!choices.previous && !choices.removed);
}
