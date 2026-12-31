//! Install and Go back check 6529's signed release list themselves
//! (`validator_app::update::Checks`): the validator's records and status
//! are its word, and a validator someone broke into could offer an older
//! 6529 installer as the newest release.
//!
//! Each test lays out what the validator writes in `run/update/` (its
//! record of the download, the file, its record of the release before, its
//! copy of the list) and what its status says, as an honest validator
//! would or as one that lies. Lists are signed with a throwaway key and
//! co-signed with the test post-quantum key, as the updater's tests sign
//! them, and the checks are given those keys; never 6529's.

use releases::{Feed, Release, ReleaseFile, UnsafeVersion};
use serde_json::{json, Value};
use sha2::Digest;
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use validator_app::list::Follow;
use validator_app::update::{self, Checks, Kept};

/// The key test lists are signed with.
const SECRET: [u8; 32] = [7; 32];
/// Another key: a list it signs is not 6529's.
const OTHER: [u8; 32] = [9; 32];

/// The release this app is, in these tests.
const CURRENT: &str = "0.1.0-rc.14";
const NEWEST: &str = "0.1.0-rc.15";
const OLDER: &str = "0.1.0-rc.13";

/// Every 0.1.0 candidate's Windows installer and Mac disk image have these
/// names; only their bytes differ.
const SETUP: &str = "6529-Validator-Setup-0.1.0-x64.exe";
const DMG: &str = "6529-Validator-0.1.0.dmg";

fn key() -> [u8; 65] {
    keys::eip712::public_key_of_secret(&SECRET).unwrap()
}

/// What the checks trust: `keys` for the signature, and the test key for
/// the post-quantum co-signature.
fn trust(keys: &[[u8; 65]]) -> releases::Trust<'_> {
    releases::testing::historical_trust(keys)
}

fn sha(bytes: &[u8]) -> String {
    releases::hex(&sha2::Sha256::digest(bytes))
}

/// A release's file of `kind` (`windows` or `mac`): its name and bytes.
fn file_of(version: &str, kind: &str) -> (String, Vec<u8>) {
    let name = if kind == "windows" { SETUP } else { DMG };
    (name.to_string(), format!("6529's {kind} file of {version}").into_bytes())
}

fn listed(version: &str, kind: &str) -> ReleaseFile {
    let (name, bytes) = file_of(version, kind);
    ReleaseFile { name, size: bytes.len() as u64, sha256: sha(&bytes) }
}

fn as_file(f: ReleaseFile) -> update::File {
    update::File { name: f.name, size: f.size, sha256: f.sha256 }
}

fn release(version: &str, n: u8) -> Release {
    Release {
        version: version.into(),
        channel: "test".into(),
        severity: None,
        reason: None,
        date: "2026-11-09".into(),
        commit: "a10aa4e53aa578d58335ba89d258bedd46b5c81f".into(),
        software_id: format!("0x{}", releases::hex(&[n; 32])),
        notes: "Notes.".into(),
        notes_url: None,
        files: vec![listed(version, "windows"), listed(version, "mac")],
    }
}

/// A list of `versions`, newest first.
fn feed(sequence: u64, versions: &[&str]) -> Feed {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    Feed {
        format: 1,
        sequence,
        published: releases::time::format_utc(now / 86_400 * 86_400),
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
        releases: versions.iter().enumerate().map(|(i, v)| release(v, i as u8 + 1)).collect(),
    }
}

/// `f`, co-signed with the test key as 6529 co-signs each list and signed
/// with `secret`, as the validator holds it.
fn envelope_by(secret: &[u8; 32], f: &Feed) -> Vec<u8> {
    envelope_of(secret, &releases::testing::co_signed(&f.canonical()))
}

/// `json`, as it is, signed with `secret`, as one envelope.
fn envelope_of(secret: &[u8; 32], json: &[u8]) -> Vec<u8> {
    let sig = keys::eip712::sign_prehash(secret, &releases::digest(json)).unwrap();
    let addr = keys::eip712::address_of_secret(secret).unwrap().to_string();
    releases::envelope::encode(json, &releases::SigFile::new(&addr, &sig).to_bytes())
}

/// One test's folders: the validator's data folder and the app's own.
struct Here {
    root: PathBuf,
}

impl Here {
    fn new(name: &str) -> Here {
        let root = std::env::temp_dir().join(format!("validator-app-list-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("data").join("run").join("update")).unwrap();
        std::fs::create_dir_all(root.join("app")).unwrap();
        Here { root }
    }

    fn data(&self) -> PathBuf {
        self.root.join("data")
    }

    fn app(&self) -> PathBuf {
        self.root.join("app")
    }

    fn run_update(&self) -> PathBuf {
        update::ready_dir(&self.data())
    }

    fn checks<'a>(&'a self, data: &'a Path, app: &'a Path, install: &'a str, keys: &'a [[u8; 65]]) -> Checks<'a> {
        let _ = self;
        Checks { data_dir: data, app_dir: app, install, trust: trust(keys), current: CURRENT, log: &|_| {} }
    }

    /// Install's checks of what the validator wrote, with the test key.
    fn install(&self, kind: &str, status: &Value) -> Result<(update::Ready, update::File), String> {
        let (data, app, keys) = (self.data(), self.app(), [key()]);
        self.checks(&data, &app, kind, &keys).download(Some(status), DAY).map(|(ready, file, _)| (ready, file))
    }

    /// Go back's checks of the release kept, with the test key.
    /// The app's look at the validator between presses, with the test key:
    /// the lines it logs.
    fn look(&self, follow: &mut Follow) -> Vec<String> {
        let lines = RefCell::new(Vec::new());
        follow.look(&self.data(), &self.app(), trust(&[key()]), &|l| lines.borrow_mut().push(l.to_string()));
        lines.into_inner()
    }

    fn go_back(&self, kind: &str, k: &Kept, day: u32) -> Result<Option<update::File>, String> {
        let (data, app, keys) = (self.data(), self.app(), [key()]);
        self.checks(&data, &app, kind, &keys).way_back(k, day)
    }

    /// The validator holds `envelope` (its copy for the app).
    fn holds(&self, envelope: &[u8]) {
        std::fs::write(self.run_update().join(node_api::install::LIST_FILE), envelope).unwrap();
    }

    /// The validator downloaded `bytes` as `name` and says it is `version`'s
    /// checked file: its record and the file, as node-api writes them.
    fn downloaded(&self, kind: &str, version: &str, name: &str, bytes: &[u8]) -> Value {
        std::fs::write(self.run_update().join(name), bytes).unwrap();
        let r = node_api::install::Ready {
            format: node_api::install::READY_FORMAT,
            version: version.into(),
            name: name.into(),
            size: bytes.len() as u64,
            sha256: sha(bytes),
            from: CURRENT.into(),
            previous: None,
            install: kind.into(),
            checked_unix: 1_794_000_000,
        };
        std::fs::write(self.run_update().join(node_api::install::READY_FILE), serde_json::to_vec(&r).unwrap()).unwrap();
        // Its status offers that very file as the newest release.
        json!({ "update": { "newer": true, "latest": version,
            "download": { "state": "READY", "version": version, "sha256": sha(bytes) } } })
    }

    /// The validator's record of the release before (node-api's
    /// `install::Previous`).
    fn ran_before(&self, version: &str, file: &ReleaseFile) {
        let p = node_api::install::Previous {
            format: node_api::install::READY_FORMAT,
            version: version.into(),
            file: node_api::status::UpdateFile {
                name: file.name.clone(),
                size: file.size,
                sha256: file.sha256.clone(),
            },
        };
        std::fs::write(self.run_update().join(node_api::install::PREVIOUS_FILE), serde_json::to_vec(&p).unwrap())
            .unwrap();
    }
}

impl Drop for Here {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// The release kept for going back, as the app records it.
fn kept(version: &str, kind: &str) -> Kept {
    let f = listed(version, kind);
    if kind == "windows" {
        Kept { version: version.into(), name: f.name, sha256: Some(f.sha256) }
    } else {
        Kept { version: version.into(), name: update::MAC_BUNDLE.into(), sha256: None }
    }
}

/// Before the chain's floors move: no floor applies to these releases.
const DAY: u32 = 20_400;

#[test]
fn the_newest_release_the_list_names_installs() {
    for kind in ["windows", "mac"] {
        let h = Here::new(&format!("happy-{kind}"));
        h.holds(&envelope_by(&SECRET, &feed(5, &[NEWEST, CURRENT, OLDER])));
        let (name, bytes) = file_of(NEWEST, kind);
        let status = h.downloaded(kind, NEWEST, &name, &bytes);
        let (ready, file) = h.install(kind, &status).unwrap();
        assert_eq!(ready.version, NEWEST);
        assert_eq!(file, update::File { name, size: bytes.len() as u64, sha256: sha(&bytes) }, "{kind}");
    }
}

/// The finding's attack: rc.13's genuine installer, offered as the newest
/// release with its real size and SHA-256, the validator's status agreeing.
#[test]
fn a_file_the_list_doesnt_name_for_that_release_installs_nothing() {
    for kind in ["windows", "mac"] {
        let h = Here::new(&format!("unnamed-{kind}"));
        h.holds(&envelope_by(&SECRET, &feed(5, &[NEWEST, CURRENT, OLDER])));
        let (name, old_bytes) = file_of(OLDER, kind);
        let status = h.downloaded(kind, NEWEST, &name, &old_bytes);
        assert_eq!(
            h.install(kind, &status).unwrap_err(),
            "The validator's download isn't the file 6529's release list names for 0.1.0-rc.15, so nothing was \
             installed. Press Update now to download it again.",
            "{kind}"
        );
    }
}

#[test]
fn an_older_release_the_list_names_installs_nothing() {
    for kind in ["windows", "mac"] {
        let h = Here::new(&format!("older-{kind}"));
        h.holds(&envelope_by(&SECRET, &feed(5, &[NEWEST, CURRENT, OLDER])));
        let (name, bytes) = file_of(OLDER, kind);
        let status = h.downloaded(kind, OLDER, &name, &bytes);
        let why = h.install(kind, &status).unwrap_err();
        assert!(why.contains(OLDER) && why.contains(NEWEST), "{kind}: {why}");
        // With nothing newer than this release in the list, the same.
        h.holds(&envelope_by(&SECRET, &feed(6, &[CURRENT, OLDER])));
        assert!(h.install(kind, &status).unwrap_err().contains("isn't newer"), "{kind}");
    }
}

#[test]
fn a_list_signed_with_another_key_installs_nothing() {
    for kind in ["windows", "mac"] {
        let h = Here::new(&format!("other-key-{kind}"));
        // Another key's list names the older file as the newest release.
        let mut f = feed(9, &[NEWEST, CURRENT, OLDER]);
        f.releases[0].files = vec![listed(OLDER, "windows"), listed(OLDER, "mac")];
        h.holds(&envelope_by(&OTHER, &f));
        let (name, old_bytes) = file_of(OLDER, kind);
        let status = h.downloaded(kind, NEWEST, &name, &old_bytes);
        let why = h.install(kind, &status).unwrap_err();
        assert!(why.contains("doesn't verify"), "{kind}: {why}");
        // The test key's list with one byte changed: the same.
        let mut tampered = envelope_by(&SECRET, &f);
        let at = tampered.iter().rposition(|b| *b == b'5').unwrap();
        tampered[at] = b'6';
        h.holds(&tampered);
        assert!(h.install(kind, &status).is_err(), "{kind}");
    }
}

/// A list without a post-quantum co-signature that verifies, as releases
/// before this one kept, installs nothing and takes the app nowhere back:
/// neither the validator's copy nor the list the app kept. The page says
/// why, and that the validator's next check brings one. The same list
/// co-signed installs. Must fail: Install or Go back on a list taken on its
/// ECDSA signature alone.
#[test]
fn a_list_without_a_co_signature_installs_nothing() {
    let (name, bytes) = file_of(NEWEST, "windows");
    let f = feed(5, &[NEWEST, CURRENT, OLDER]);
    let bare = envelope_of(&SECRET, &f.canonical());
    let h = Here::new("no-co-signature");
    let status = h.downloaded("windows", NEWEST, &name, &bytes);
    h.holds(&bare);
    let why = h.install("windows", &status).unwrap_err();
    assert!(
        why.starts_with(
            "6529's release list on this computer doesn't verify (it carries no post-quantum co-signature, which \
             this release requires), so nothing was installed."
        ),
        "{why}"
    );
    assert!(why.ends_with("It checks every hour."), "{why}");
    // Go back: the list the app kept before this release, without one, is
    // no list either.
    let own = update::own_dir(&h.app());
    std::fs::create_dir_all(&own).unwrap();
    std::fs::write(own.join(validator_app::list::KEPT_FILE), bare).unwrap();
    assert_eq!(validator_app::list::kept(&h.app(), trust(&[key()])), None);
    let k = kept(OLDER, "windows");
    h.ran_before(OLDER, &listed(OLDER, "windows"));
    assert!(h.go_back("windows", &k, DAY).unwrap_err().contains("doesn't verify"));
    // Co-signed, the same list installs, and Go back has it.
    h.holds(&envelope_by(&SECRET, &f));
    assert!(h.install("windows", &status).is_ok());
    assert!(h.go_back("windows", &k, DAY).unwrap().is_some());
}

#[test]
fn no_list_installs_nothing() {
    let h = Here::new("no-list");
    let (name, bytes) = file_of(NEWEST, "windows");
    let status = h.downloaded("windows", NEWEST, &name, &bytes);
    let why = h.install("windows", &status).unwrap_err();
    assert!(why.contains("nothing was installed"), "{why}");
}

/// The validator can't take the app back to a list it checked before: a
/// genuine older list, which named a file a later list replaced, installs
/// nothing once the app has seen the later one.
#[test]
fn a_list_older_than_the_one_the_app_checked_installs_nothing() {
    let h = Here::new("older-list");
    let (name, bytes) = file_of(NEWEST, "windows");
    // List 4 named this file; list 5 marks the release unsafe.
    let old = feed(4, &[NEWEST, CURRENT]);
    let mut new = feed(5, &[NEWEST, CURRENT]);
    new.unsafe_versions.push(UnsafeVersion { version: NEWEST.into(), reason: "It signs the wrong day.".into() });
    let status = h.downloaded("windows", NEWEST, &name, &bytes);
    h.holds(&envelope_by(&SECRET, &new));
    assert!(h.install("windows", &status).is_err(), "list 5 marks it unsafe");
    h.holds(&envelope_by(&SECRET, &old));
    let why = h.install("windows", &status).unwrap_err();
    assert!(why.contains("older"), "{why}");
}

#[test]
fn a_stale_or_conflicting_list_allows_no_install_or_way_back() {
    for kind in ["windows", "mac"] {
        let h = Here::new(&format!("stale-{kind}"));
        let (name, bytes) = file_of(NEWEST, kind);
        let status = h.downloaded(kind, NEWEST, &name, &bytes);
        let k = kept(OLDER, kind);
        h.ran_before(OLDER, &listed(OLDER, "windows"));
        let mut future = feed(6, &[NEWEST, CURRENT, OLDER]);
        future.published = "2099-01-01T00:00:00Z".into();
        h.holds(&envelope_by(&SECRET, &future));
        assert!(h.install(kind, &status).unwrap_err().contains("five minutes ahead"));
        assert!(h.go_back(kind, &k, DAY).is_err());
        assert!(validator_app::list::kept(&h.app(), trust(&[key()])).is_none());
        let mut stale = feed(4, &[NEWEST, CURRENT, OLDER]);
        stale.published = "2000-01-01T00:00:00Z".into();
        h.holds(&envelope_by(&SECRET, &stale));
        assert!(h.install(kind, &status).unwrap_err().contains("30 days"));
        h.holds(b"missing");
        assert!(h.go_back(kind, &k, DAY).unwrap_err().contains("30 days"));
        let mut valid = feed(5, &[NEWEST, CURRENT, OLDER]);
        h.holds(&envelope_by(&SECRET, &valid));
        h.install(kind, &status).unwrap();
        h.go_back(kind, &k, DAY).unwrap();
        valid.releases[0].notes = "Different notes.".into();
        h.holds(&envelope_by(&SECRET, &valid));
        assert!(h.install(kind, &status).unwrap_err().contains("disagree"));
        assert!(h.go_back(kind, &k, DAY).unwrap_err().contains("disagree"));
    }
}

#[test]
fn a_newer_list_must_be_kept_before_installing_or_going_back() {
    let h = Here::new("cannot-keep");
    let (name, bytes) = file_of(NEWEST, "windows");
    let status = h.downloaded("windows", NEWEST, &name, &bytes);
    h.holds(&envelope_by(&SECRET, &feed(5, &[NEWEST, CURRENT, OLDER])));
    std::fs::create_dir_all(update::own_dir(&h.app()).join(validator_app::list::KEPT_FILE)).unwrap();
    assert!(h.install("windows", &status).unwrap_err().contains("couldn't save"));
    assert!(h.go_back("windows", &kept(OLDER, "windows"), DAY).unwrap_err().contains("couldn't save"));
}

#[test]
fn the_app_cannot_go_back_across_the_first_enforcing_release() {
    for kind in ["windows", "mac"] {
        let h = Here::new(&format!("floor-{kind}"));
        let (data, app, keys) = (h.data(), h.app(), [key()]);
        let first = releases::assess::FIRST_ENFORCING_RELEASE;
        let mut checks = h.checks(&data, &app, kind, &keys);
        checks.trust = releases::testing::trust(&keys);
        h.holds(&envelope_by(&SECRET, &feed(5, &["0.31.14", first, "0.31.12"])));
        h.ran_before("0.31.12", &listed("0.31.12", "windows"));
        checks.current = "0.31.11";
        assert!(checks.way_back(&kept("0.31.12", kind), DAY).is_err());
        checks.current = first;
        let err = checks.way_back(&kept("0.31.12", kind), DAY).unwrap_err();
        assert!(err.contains("doesn't allow going back"), "{err}");
        checks.current = "0.31.14";
        h.ran_before(first, &listed(first, "windows"));
        checks.way_back(&kept(first, kind), DAY).unwrap();
    }
}

/// The finding's Go back: a kept release the list doesn't name (or names
/// unsafe), with the validator's record and status agreeing.
#[test]
fn go_back_only_to_a_release_the_list_names() {
    for kind in ["windows", "mac"] {
        let h = Here::new(&format!("back-unnamed-{kind}"));
        let k = kept(OLDER, kind);
        h.ran_before(OLDER, &listed(OLDER, "windows"));
        h.holds(&envelope_by(&SECRET, &feed(5, &[NEWEST, CURRENT])));
        let why = h.go_back(kind, &k, DAY).unwrap_err();
        assert!(why.contains(OLDER) && why.contains("nothing changed"), "{kind}: {why}");
        // Named, but listed unsafe: the same.
        let mut f = feed(6, &[NEWEST, CURRENT, OLDER]);
        f.unsafe_versions.push(UnsafeVersion { version: OLDER.into(), reason: "It signs the wrong day.".into() });
        h.holds(&envelope_by(&SECRET, &f));
        assert!(h.go_back(kind, &k, DAY).is_err(), "{kind}");
    }
}

#[test]
fn recovery_policy_go_back_uses_the_new_minimum_and_the_chain_day_even_with_a_kept_copy() {
    for kind in ["windows", "mac"] {
        let h = Here::new(&format!("back-min-{kind}"));
        let k = kept(OLDER, kind);
        h.ran_before(OLDER, &listed(OLDER, "windows"));
        let mut list = feed(5, &[NEWEST, CURRENT, OLDER]);
        h.holds(&envelope_by(&SECRET, &list));
        let cutoff = releases::assess::TDH_DAYS_FROM_DAY;
        assert!(h.go_back(kind, &k, cutoff - 1).is_ok(), "{kind}");
        assert!(h.go_back(kind, &k, cutoff).is_err(), "{kind}");
        list.sequence += 1;
        list.min_supported = Some(CURRENT.into());
        h.holds(&envelope_by(&SECRET, &list));
        assert!(h.go_back(kind, &k, DAY).is_err(), "{kind}");

        // A compact list still identifies the Mac app, but no longer
        // supplies the file hash Windows needs to open the installer.
        list.sequence += 1;
        list.releases[2].files.truncate(1);
        list.releases[2].files[0].name = "SHA256SUMS".into();
        h.holds(&envelope_by(&SECRET, &list));
        assert!(h.go_back(kind, &k, DAY).is_err(), "{kind}");
        list.sequence += 1;
        list.min_supported = Some(OLDER.into());
        h.holds(&envelope_by(&SECRET, &list));
        assert_eq!(h.go_back(kind, &k, DAY).is_ok(), kind == "mac", "{kind}");
    }
}

/// On Windows the kept installer is checked against the list's size and
/// SHA-256 for that release, whatever the validator's record says.
#[test]
fn the_kept_installer_is_checked_against_the_list() {
    let h = Here::new("back-file");
    let k = kept(OLDER, "windows");
    let mut said = listed(OLDER, "windows");
    said.sha256 = sha(b"another file");
    said.size = 12;
    h.ran_before(OLDER, &said);
    h.holds(&envelope_by(&SECRET, &feed(5, &[NEWEST, CURRENT, OLDER])));
    let file = h.go_back("windows", &k, DAY).unwrap().unwrap();
    assert_eq!(file, as_file(listed(OLDER, "windows")));
    // Never to this release itself.
    assert!(h.go_back("windows", &kept(CURRENT, "windows"), DAY).is_err());
}

/// Go back to the release this one was installed over, which the list
/// still names and allows.
#[test]
fn go_back_to_the_release_before_when_the_list_allows_it() {
    for kind in ["windows", "mac"] {
        let h = Here::new(&format!("back-{kind}"));
        let k = kept(OLDER, kind);
        h.ran_before(OLDER, &listed(OLDER, "windows"));
        h.holds(&envelope_by(&SECRET, &feed(5, &[NEWEST, CURRENT, OLDER])));
        let file = h.go_back(kind, &k, DAY).unwrap();
        assert_eq!(file, (kind == "windows").then(|| as_file(listed(OLDER, "windows"))), "{kind}");
    }
}

/// The updater's rule: when the validator's list doesn't verify (the
/// release that failed may have broken it), Go back uses the list the app
/// checked before. Install never does.
#[test]
fn go_back_uses_the_list_the_app_kept_when_the_validators_doesnt_verify() {
    let h = Here::new("back-kept");
    let (name, bytes) = file_of(NEWEST, "windows");
    let status = h.downloaded("windows", NEWEST, &name, &bytes);
    h.holds(&envelope_by(&SECRET, &feed(5, &[NEWEST, CURRENT, OLDER])));
    h.install("windows", &status).unwrap();
    h.holds(b"not a list");
    assert!(h.install("windows", &status).is_err());
    let k = kept(OLDER, "windows");
    h.ran_before(OLDER, &listed(OLDER, "windows"));
    assert!(h.go_back("windows", &k, DAY).unwrap().is_some());
    // With no list kept either: nothing changes.
    std::fs::remove_dir_all(h.app()).unwrap();
    std::fs::create_dir_all(h.app()).unwrap();
    assert!(h.go_back("windows", &k, DAY).is_err());
}

/// The app's floor follows the validator's lists between presses, from its
/// look at the validator: a list seen there makes a later replay of an
/// older one install nothing, though no press came between.
#[test]
fn a_list_seen_between_presses_refuses_an_older_one_later() {
    let (name, bytes) = file_of(NEWEST, "windows");
    // List 4 named this file; list 5, which came after, marks it unsafe.
    let old = envelope_by(&SECRET, &feed(4, &[NEWEST, CURRENT]));
    let mut f5 = feed(5, &[NEWEST, CURRENT]);
    f5.unsafe_versions.push(UnsafeVersion { version: NEWEST.into(), reason: "It signs the wrong day.".into() });
    // With no look in between, the replayed list 4 alone installs its file.
    let unseen = Here::new("seen-control");
    let status = unseen.downloaded("windows", NEWEST, &name, &bytes);
    unseen.holds(&old);
    assert!(unseen.install("windows", &status).is_ok());
    // With a look while the validator held list 5, it doesn't.
    let h = Here::new("seen");
    let status = h.downloaded("windows", NEWEST, &name, &bytes);
    let mut follow = Follow::default();
    assert!(h.look(&mut follow).is_empty(), "no copy yet: nothing to say");
    h.holds(&envelope_by(&SECRET, &f5));
    assert_eq!(h.look(&mut follow), ["update: 6529's release list 5 is kept; the app takes no older one"]);
    assert!(h.look(&mut follow).is_empty(), "an unchanged copy isn't read again");
    h.holds(&old);
    let why = h.install("windows", &status).unwrap_err();
    assert!(why.contains("(number 4) is older than the one the app checked before (number 5)"), "{why}");
    let mut again = Follow::default();
    assert!(h.look(&mut again)[0].contains("is older than the one the app checked before"));
    // A copy that doesn't verify is said, and keeps nothing.
    h.holds(&envelope_by(&OTHER, &feed(9, &[NEWEST, CURRENT])));
    assert!(h.look(&mut follow)[0].contains("doesn't verify"));
    h.holds(&old);
    assert!(h.install("windows", &status).is_err());
}

/// A look on the poller's thread and a press on the install thread can
/// keep a list at the same moment: the app's kept list is then the newer,
/// whole, every time.
#[test]
fn two_lists_kept_at_once_leave_the_newer() {
    let four = Here::new("race-4");
    let five = Here::new("race-5");
    four.holds(&envelope_by(&SECRET, &feed(4, &[NEWEST, CURRENT])));
    five.holds(&envelope_by(&SECRET, &feed(5, &[NEWEST, CURRENT])));
    let (d4, d5, keys) = (four.data(), five.data(), [key()]);
    for round in 0..100 {
        let app = four.root.join(format!("app-{round}"));
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|s| {
            for data in [&d4, &d5] {
                let (app, start, keys) = (&app, &start, &keys);
                s.spawn(move || {
                    start.wait();
                    let _ = validator_app::list::from_validator(data, app, trust(keys), &|_| {});
                });
            }
        });
        let kept = validator_app::list::kept(&app, trust(&keys)).map(|f| f.sequence);
        assert_eq!(kept, Some(5), "round {round}");
    }
}

#[test]
fn update_rule19_checks_both_native_installers_and_retained_files_at_launch() {
    let day = 20_809;
    for kind in ["windows", "mac"] {
        let h = Here::new(&format!("rule19-{kind}"));
        let (data, app, keys) = (h.data(), h.app(), [key()]);
        let mut checks = h.checks(&data, &app, kind, &keys);
        h.holds(&envelope_by(&SECRET, &feed(5, &["0.31.17", CURRENT])));
        let (name, bytes) = file_of("0.31.17", kind);
        let status = h.downloaded(kind, "0.31.17", &name, &bytes);
        assert!(checks.download(Some(&status), day - 1).is_ok());
        let result = checks.download(Some(&status), day);
        assert!(result.is_err_and(|why| why.contains("no longer follows the chain")));
        h.holds(&envelope_by(&SECRET, &feed(6, &["0.31.18", "0.31.17"])));
        checks.current = "0.31.18";
        h.ran_before("0.31.17", &listed("0.31.17", kind));
        let prior = kept("0.31.17", kind);
        assert!(checks.way_back(&prior, day - 1).is_ok());
        assert!(checks.way_back(&prior, day).is_err());
    }
}
