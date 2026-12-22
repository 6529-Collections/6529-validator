//! `validator service install|uninstall|status|start|stop|restart` (ARCHITECTURE.md
//! section 14): lane packaging. Installs the validator as a systemd unit (Linux), a
//! launchd daemon (macOS) or a Windows service, running `validator run
//! --data-dir <dir> --no-browser` as an unprivileged account.
//!
//! | | Linux | macOS | Windows |
//! | --- | --- | --- | --- |
//! | Service | `/etc/systemd/system/6529-validator.service` | `/Library/LaunchDaemons/io.6529.validator.plist` | service `6529-validator` |
//! | Account | `validator6529` (created) | `_validator6529` (created, hidden) | `NT SERVICE\6529-validator` (virtual) |
//! | Data | `/var/lib/6529-validator` | `/Library/Application Support/6529-validator` | `%ProgramData%\6529-validator` |
//! | Template | `packaging/systemd/` | `packaging/launchd/` | none (`sc.exe`) |
//!
//! `install` works out every step first (a plan: [`plan_install`]), prints
//! it with `--dry-run`, and otherwise carries it out. It creates the account
//! and the data directory (readable by that account only), writes the
//! service, and enables and starts it once the data directory holds a
//! `config.toml`; before that it says what to run next (`validator init`
//! as the service account), and running `install` again starts it. It is
//! safe to run again, after an upgrade too. `uninstall` stops and removes
//! the service and keeps the data directory (the keys and the signer state)
//! and the account. `status` asks the service manager.
//!
//! `stop` stops the service and keeps it stopped, after a restart too,
//! until `start`, which starts it and has it start with the machine again.
//! The app's Stop and Start run them (crates/app; on Windows through the UAC
//! prompt). Stopped stays stopped on purpose: someone moving the validator
//! to another computer must not find the old one signing again after a
//! reboot (one key on two machines signs twice). Stop is kept in the data
//! directory too (`service-stopped`, B143), and `install`, which every
//! installer and upgrade runs, leaves a stopped validator stopped and says
//! so; rc.7's Stop, kept only in the service manager, counts as one.
//! `restart` stops it and
//! starts it again in one command, so the app's Restart asks for permission
//! once (B116), and leaves it set to start with the machine.
//!
//! On Windows the service manager starts `validator service run --data-dir
//! <dir>`, which reports to it and runs `validator run` as a child process,
//! in a job object with every program the run starts (service/job.rs);
//! stopping the service ends them all at once, which the node is built to
//! survive at any moment (ARCHITECTURE.md section 4).
//!
//! Exit codes: 0 done (`status`: running); 1 failed (`status`: not
//! installed); 2 usage; 3 (`status` only) installed but not running.

use crate::cli;
use std::fmt::Write as _;
use std::path::Path;
use std::process::{Command, ExitCode};

/// The systemd unit's and the Windows service's name.
pub const SERVICE_NAME: &str = "6529-validator";
/// The launchd daemon's label.
pub const LAUNCHD_LABEL: &str = "io.6529.validator";
/// The Windows service's display name: the Services app and Task
/// Manager's Services tab. The app and Installed apps are "6529 Validator";
/// the background part is the service (owner, rc.7: one product, two
/// plainly named parts). `service install` sets it on a service that
/// already exists too, so an upgrade renames an older one. The service's
/// name, [`SERVICE_NAME`], never changes: upgrades find it by that.
pub const DISPLAY_NAME: &str = "6529 Validator service";
/// The Windows service's description (the owner's words).
const DESCRIPTION: &str = "Signs the daily TDH result in the background, even with the app closed";

const SYSTEMD_TEMPLATE: &str = include_str!("../../../packaging/systemd/6529-validator.service");
const LAUNCHD_TEMPLATE: &str = include_str!("../../../packaging/launchd/io.6529.validator.plist");

/// How many times, a second apart, a Mac install or restart tries to load
/// the daemon after booting it out, and a stop or uninstall asks whether
/// launchd has let it go. launchd lets the old daemon go only once its
/// validator has stopped, and refuses a bootstrap until then: up to 20 s
/// for the validator to stop, as long as the app waits for it, then
/// launchd's ExitTimeOut, 60 s in the plist. After the last try the
/// command fails, and says so.
const MAC_RELOAD_TRIES: u8 = 80;

/// The documentation the messages point to.
const GUIDE: &str = "docs/install/";

const HELP: &str =
    "usage: validator service install|uninstall|status|start|stop|restart [--data-dir DIR] [--user NAME] [--binary PATH] [--dry-run]
       validator service add-user --sid SID|--name NAME [--data-dir DIR] [--dry-run]
       validator service record-stop|clear-stop --data-dir DIR
       validator service remove-updater
       validator service firewall --data-dir DIR

Runs the validator as a service that starts with the machine: a systemd unit
on Linux, a launchd daemon on macOS, a Windows service. Needs root (sudo) or,
on Windows, an Administrator PowerShell; --dry-run needs neither and changes
nothing.

  install     create the service account and the data directory, write and
              register the service; it is enabled and started once the data
              directory holds config.toml (run `validator init` first, as the
              service account, then `install` again). Safe to run again.
  uninstall   stop and remove the service; the data directory (keys and
              signer state) and the account are kept. To stop your keys
              too, use the page's Settings › Leave first
  status      whether the service is installed and running
  stop        stop it; it stays stopped, after a restart too, until start
  start       start it, and start it with the machine again
  restart     stop it, then start it: start's steps after stop's
  add-user    (Windows) let one more Windows user open this computer's
              validator, as the installer lets the user who installed it:
              read access to the folder, run\\ and logs\\; give --sid SID
              (`whoami /user` shows yours) or --name NAME
  record-stop, clear-stop
              put the holder's Stop on file in DIR, or take it off, and
              nothing else: the Mac app runs them beside launchctl for its
              own agent, so its Stop holds as every other Stop does
  remove-updater
              (Windows) take the automatic updater off this computer: its
              scheduled task first, and a run under way ended, then its
              folders once no run uses them; the installer runs it when the
              product is removed
  firewall    (Windows) with Settings › Access on, a Windows Firewall rule
              that lets the local network reach the page's port, for the
              installed validator.exe only; with it off, no rule. The
              automatic updater runs it at startup and every 15 minutes

  --data-dir DIR   the data directory (default: /var/lib/6529-validator on
                   Linux; on macOS the system service's folder, /Library/
                   Application Support/6529-validator, while the app uses
                   ~/Library/Application Support/6529-validator;
                   %ProgramData%\\6529-validator on Windows)
  --user NAME      the account it runs as (Linux default validator6529, macOS
                   _validator6529; Windows always uses NT SERVICE\\6529-validator)
  --binary PATH    the validator binary the service runs (default: this one)
  --sid SID        (add-user) the Windows user, by SID
  --name NAME      (add-user) the Windows user, by name (NAME or DOMAIN\\NAME)
  --dry-run        print every step and file, change nothing

exit codes, for scripts: 0 done (status: running), 1 failed (status: not
installed), 2 wrong command, 3 (status) installed but not running
6529 never starts a DM with you or asks for a seed phrase.
";

/// The operating system a plan is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Platform {
    /// systemd.
    Linux,
    /// launchd.
    MacOs,
    /// The Windows service manager.
    Windows,
}

impl Platform {
    /// The platform this binary runs on, if it has a service manager here.
    pub fn current() -> Option<Platform> {
        if cfg!(target_os = "linux") {
            Some(Platform::Linux)
        } else if cfg!(target_os = "macos") {
            Some(Platform::MacOs)
        } else if cfg!(windows) {
            Some(Platform::Windows)
        } else {
            None
        }
    }

    fn manager(self) -> &'static str {
        match self {
            Platform::Linux => "systemd on Linux",
            Platform::MacOs => "launchd on macOS",
            Platform::Windows => "the Windows service manager",
        }
    }

    /// The account the service runs as unless `--user` names another.
    pub fn default_user(self) -> &'static str {
        match self {
            Platform::Linux => "validator6529",
            Platform::MacOs => "_validator6529",
            Platform::Windows => "NT SERVICE\\6529-validator",
        }
    }

    /// The service's data directory unless `--data-dir` names another
    /// (ARCHITECTURE.md section 5.2). `program_data` is Windows'
    /// `%ProgramData%`.
    pub fn default_data_dir(self, program_data: Option<&str>) -> String {
        match self {
            Platform::Linux => "/var/lib/6529-validator".into(),
            Platform::MacOs => "/Library/Application Support/6529-validator".into(),
            Platform::Windows => {
                format!("{}\\{}", program_data.unwrap_or("C:\\ProgramData").trim_end_matches(['\\', '/']), SERVICE_NAME)
            }
        }
    }

    /// The service definition's file (none on Windows: the registry).
    pub fn service_file(self) -> Option<String> {
        match self {
            Platform::Linux => Some(format!("/etc/systemd/system/{SERVICE_NAME}.service")),
            Platform::MacOs => Some(format!("/Library/LaunchDaemons/{LAUNCHD_LABEL}.plist")),
            Platform::Windows => None,
        }
    }

    /// The binary used when `--binary` is not given and this one is at
    /// the stable path: then upgrades replace what that path points to
    /// and the service follows (docs/install).
    fn stable_binary(self) -> Option<&'static str> {
        match self {
            Platform::Linux | Platform::MacOs => Some("/usr/local/bin/validator"),
            Platform::Windows => None,
        }
    }
}

/// What `install` and `uninstall` work with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    /// The platform.
    pub platform: Platform,
    /// The binary the service runs: an absolute path.
    pub binary: String,
    /// The data directory: an absolute path.
    pub data_dir: String,
    /// The account (Linux, macOS).
    pub user: String,
}

/// What a data directory holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirState {
    /// It does not exist.
    Missing,
    /// It exists and is empty.
    Empty,
    /// It holds `config.toml`: a validator's data directory.
    Configured,
    /// It holds other things: not a validator's data directory.
    Other,
    /// What an install left when `validator init` did not finish: no
    /// `config.toml`, only `init`'s own folders (the ones that hold keys,
    /// signer state, grants and the store empty), at most its password
    /// file, and `service-new`. Planned as [`DirState::Empty`]: `init`
    /// finishes it (live bug 5: a first .msi whose `init` failed left a
    /// folder every later install refused).
    Unfinished,
    /// It cannot be read without root or Administrator rights: after an
    /// install it belongs to the service account. Only a dry run sees this;
    /// it plans as if the directory were set up.
    Unreadable,
}

/// What the machine already has, looked up before planning.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
    /// The account exists.
    pub user_exists: bool,
    /// A group named like the account exists (Linux).
    pub group_exists: bool,
    /// The data directory.
    pub data_dir: DirState,
    /// The service is registered (its file exists, or Windows knows it).
    pub service_exists: bool,
    /// A login shell that refuses logins (Linux).
    pub nologin: String,
    /// B143: the data directory holds [`STOPPED_FILE`]: the holder stopped it.
    pub stopped_file: bool,
    /// The data directory holds [`NEW_FILE`]: installed before `init`, not
    /// started yet.
    pub new_file: bool,
    /// The service is set not to start with the machine and is not running
    /// (Windows: start type manual or disabled; systemd: disabled; launchd:
    /// disabled): how rc.7 and earlier kept the holder's Stop.
    pub set_not_to_start: bool,
    /// [`STOPPED_FILE`] could not be looked at (why): an install refuses,
    /// since it can't tell whether the holder stopped the validator.
    pub record_error: Option<String>,
    /// The set-up data folder the installed service runs now, when it is
    /// another than this one: an install here would take the service off a
    /// validator that runs there, so it refuses (the twelfth review).
    pub moves_from: Option<String>,
    /// This process runs as SYSTEM (Windows), as the .msi's custom actions
    /// do: only then does `install` set up the automatic updater. An
    /// administrator's own environment, which their unelevated programs may
    /// change, never names where SYSTEM's task looks.
    pub system: bool,
    /// Windows, as SYSTEM, for the .msi's program: the program `install`
    /// copies as the automatic updater's, this running one (the .msi runs
    /// validator-setup.exe), when the installed release.json lists it
    /// ([`updater_source_at`]); else why not, and the updater stays as it
    /// is. None: not looked at.
    pub updater_from: Option<Result<String, String>>,
    /// Windows: why the data folder isn't used ([`data_dir_refusal`]), if
    /// so. `install`, `start` and `restart` refuse it; `stop` stops the
    /// service and writes nothing in it.
    pub data_dir_refusal: Option<String>,
    /// Windows: something is at `logs` in the data folder (a folder, or a
    /// link there), so `install` doesn't make it.
    pub logs_dir: bool,
    /// Windows: the same for `run`.
    pub run_dir: bool,
}

/// SYSTEM's SID.
const SYSTEM_SID: &str = "S-1-5-18";
/// The administrators' SID.
const ADMINS_SID: &str = "S-1-5-32-544";

/// The rights that change a folder or what it holds (winnt.h): add a file
/// or a folder, write extended attributes, delete a child, write
/// attributes, delete, change the list or the owner, and generic all and
/// write.
const CHANGE: u32 = 0x2 | 0x4 | 0x10 | 0x40 | 0x100 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;

/// The rights on the data folder itself that the service's account never
/// has once `install` has set its permissions: delete a child, delete,
/// change the list or the owner, and generic all and write.
const NOT_ON_FOLDER: u32 = 0x40 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;

/// An entry of a folder's list of permissions.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum Entry {
    /// Allows the rights `mask` to `sid`; `inherit_only`: only to what is
    /// in the folder, not the folder itself.
    Allow {
        /// Whom.
        sid: String,
        /// The rights.
        mask: u32,
        /// Only for what is in the folder.
        inherit_only: bool,
    },
    /// Denies something, which never lets anyone in.
    Deny,
    /// A kind this check doesn't read (an object or a conditional entry),
    /// which might allow anything.
    Unknown,
}

/// Something directly in the Windows data folder.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct Inside {
    /// Its name.
    pub name: String,
    /// A link or a junction.
    pub link: bool,
    /// Its owner's SID; none on a drive that keeps no owners.
    pub owner: Option<String>,
    /// For `logs` and `run` ([`GUARDED`]), when each is a plain folder: its
    /// list and the installer's file in it.
    pub guarded: Option<Guarded>,
    /// An administrator's own, that no other account may change, which a
    /// run with the administrators' rights gives them ([`adoptable`]).
    pub adoptable: bool,
}

/// `logs` or `run` in the Windows data folder, as Windows describes them
/// ([`guarded_refusal`]).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct Guarded {
    /// Its list of permissions; none: it has none.
    pub list: Option<Vec<Entry>>,
    /// The installer's file in it ([`KEEP_FILE`]), read without following a
    /// link there: whether it is one, its owner and its list; none: not
    /// there.
    pub keep: Option<(bool, Option<String>, Option<Vec<Entry>>)>,
}

/// The folders in the Windows data folder that SYSTEM's steps act in (the
/// .msi's grants, `install`'s permissions, the rollback's restore): never
/// empty, so never a junction, and the service may neither delete nor
/// rename them ([`guarded_steps`]).
pub const GUARDED: [&str; 2] = ["logs", "run"];

/// The installer's file in each folder of [`GUARDED`]: the administrators'
/// with its own list, which gives the service nothing, so the service can't
/// delete it and the folder is never empty. Only an empty folder can be
/// made a junction.
pub const KEEP_FILE: &str = "installer.keep";

/// [`KEEP_FILE`]'s security descriptor: owned by the administrators, SYSTEM
/// and the administrators full, nothing inherited.
#[cfg_attr(not(windows), allow(dead_code))]
pub const KEEP_SDDL: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";

/// What [`KEEP_FILE`] says to whoever opens the folder.
#[cfg_attr(not(windows), allow(dead_code))]
pub const KEEP_TEXT: &str = "The 6529 Validator installer keeps this file here, so this folder is never empty. Leave \
                             it in place.\r\n";

/// The Windows data folder as Windows describes it, each path read through
/// one handle that doesn't follow a link there.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct DataFolder {
    /// A folder, not a link, a junction or a file.
    pub plain: bool,
    /// Its owner's SID, who may always change its list of permissions;
    /// none on a drive that keeps no owners (FAT, exFAT).
    pub owner: Option<String>,
    /// Its list of permissions; none: it has none, which lets everyone in.
    pub list: Option<Vec<Entry>>,
    /// What is directly in it.
    pub inside: Vec<Inside>,
    /// The SIDs directly in the local Administrators group, read with the
    /// folder, for the refusal's words only: what an administrator's own
    /// account owns, any program that account runs may change, even one
    /// without the administrators' rights, so it is refused all the same
    /// until a run with them gives it to the administrators
    /// ([`adopt_admins_own`]).
    pub admins: Vec<String>,
}

/// SYSTEM or the administrators.
fn admin_in(sid: &str) -> bool {
    sid == SYSTEM_SID || sid == ADMINS_SID
}

/// Whether `sid` is in `f`'s Administrators group, as one account.
fn one_admin(f: &DataFolder, sid: &str) -> bool {
    !admin_in(sid) && f.admins.iter().any(|a| a.eq_ignore_ascii_case(sid))
}

/// What fixes a file or folder an administrator's own account owns: a run
/// with the administrators' rights gives it to them.
const ONE_ADMINS_FIX: &str = "Update now in the 6529 Validator app, or validator service install again from \
                              PowerShell opened as administrator, gives it to the administrators";

/// Whether what an administrator's own account (`owner`, one of `members`)
/// owns may be given to the administrators: no account but SYSTEM, the
/// administrators and the service (`svc`) may change it, the owner's own
/// entries included, which would let it change it still. Anything else
/// stays as it is, and refused.
#[cfg_attr(not(windows), allow(dead_code))]
fn adoptable(owner: &str, list: Option<&[Entry]>, members: &[String], svc: &str) -> bool {
    let one = !admin_in(owner) && owner != svc && members.iter().any(|m| m.eq_ignore_ascii_case(owner));
    one && list.is_some_and(|l| {
        l.iter().all(|e| match e {
            Entry::Unknown => false,
            Entry::Deny => true,
            Entry::Allow { sid, mask, .. } => admin_in(sid) || *sid == svc || mask & CHANGE == 0,
        })
    })
}

/// Gives to the administrators what an administrator's own account owns
/// in the Windows data folder `dir`, the folder and what is directly in
/// it, when no other account may change it ([`adoptable`]): a holder's
/// config.toml written by an editor from a prompt opened as
/// administrator, or rc.13's install from one. Each is opened on itself,
/// never through a link, and checked and given on that one handle. Run
/// only with the administrators' rights: the .msi's install as SYSTEM,
/// `validator service install` from PowerShell opened as administrator,
/// and the updater before its check. The lines for the log, one for each.
#[cfg(windows)]
pub fn adopt_admins_own(dir: &str) -> Adopted {
    data_folder::adopt(Path::new(dir), &service_sid(SERVICE_NAME), true, false)
}

/// Why what is in the folders `validator init` keeps private in the
/// Windows data folder `dir` stops the service, if so: [`Adopted::refused`]
/// of a look that gives nothing.
#[cfg(windows)]
fn private_refusal(dir: &str) -> Option<String> {
    data_folder::adopt(Path::new(dir), &service_sid(SERVICE_NAME), false, false).refused.into_iter().next()
}

/// What [`adopt_admins_own`] did: a line for the log for each item given
/// or left, and why the folder isn't used, for anything in the folders
/// `validator init` keeps private (the keys first) that isn't SYSTEM's,
/// the administrators' or the service's and wasn't given to them: the
/// check of the folder doesn't read inside them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Adopted {
    /// For the log.
    pub lines: Vec<String>,
    /// Why the folder isn't used, with the fix; none when it may be.
    pub refused: Vec<String>,
}

/// `validator init`'s own: `path`, which it made or found directly in the
/// data folder, given to the administrators only as [`adopt_admins_own`]
/// gives an item (an administrator's own account owns it, and no other
/// account may change it); anything else stays as it is, for the check to
/// judge.
///
/// # Errors
///
/// It can't be opened, read, or given.
#[cfg(windows)]
pub fn adopt_made(path: &Path) -> Result<(), String> {
    data_folder::adopt_path(path, &service_sid(SERVICE_NAME)).map_err(|e| format!("{}: {e}", path.display()))
}

/// The private folders of the Windows data folder that `validator service
/// install` sets aside and deletes, whole, when anything in them is wrong
/// ([`adopt_admins_own_and_reset`]): a tester's rc.12 install left `tor`
/// open to a user's account, and rc.13 on refused it. Everything in them
/// the validator makes again, so the folder is renamed whole to
/// `<name>.untrusted-<UTC time>` beside it ([`aside_name`]), where no other
/// account may change anything, closed, deleted, and made again, empty;
/// nothing in it is used again: Tor's state (its guards and onion-service
/// keys) and directory cache (p2p/src/tor/mod.rs, `TorSettings::in_dir`),
/// lyrebird's state (node-net/src/bridges/mod.rs, `pt_state`), the node's
/// identity key, its address book and its record sequence
/// (node-api/src/paths.rs, node-net/src/book.rs,
/// node-net/src/exchange.rs). The validator gets a new onion address and a
/// new node identity. Nothing in either is ever run: lyrebird is the one
/// beside the validator's own program (p2p/src/tor/lyrebird.rs,
/// `beside_this_program`) or the holder's, named in config.toml
/// (node-net/src/bridges/held.rs). `keys`, `secrets`, `signer` and `run`
/// are never set aside: a key another account could have swapped for its
/// own can't be told from the validator's, so they keep refusing, with the
/// fix.
#[cfg_attr(not(windows), allow(dead_code))]
pub const RESET_TREES: [&str; 2] = ["tor", "p2p"];

/// Whether the private folder `below` the data folder (one name, as
/// `validator init` lays it out) is one of [`RESET_TREES`].
#[cfg_attr(not(windows), allow(dead_code))]
pub fn resettable(below: &Path) -> bool {
    let mut parts = below.components();
    match (parts.next(), parts.next()) {
        (Some(std::path::Component::Normal(name)), None) => {
            RESET_TREES.iter().any(|t| name.to_str().is_some_and(|n| n.eq_ignore_ascii_case(t)))
        }
        _ => false,
    }
}

/// What marks a folder set aside: `<name>.untrusted-<UTC time>`.
#[cfg_attr(not(windows), allow(dead_code))]
pub const ASIDE_MARK: &str = ".untrusted-";

/// Whether `name`, directly in the data folder, is a folder of
/// [`RESET_TREES`] set aside (`tor.untrusted-...`, `p2p.untrusted-...`,
/// as Windows reads names): only these are deleted by the next install and
/// passed by the folder's check, never another name with the mark (a
/// manual rename of the wrong folder).
pub fn is_aside_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    RESET_TREES.iter().any(|t| lower.starts_with(&format!("{t}{ASIDE_MARK}")))
}

/// The name the folder `name` is set aside as, `stamp` the UTC time
/// (`20261115T001500Z`).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn aside_name(name: &str, stamp: &str) -> String {
    format!("{name}{ASIDE_MARK}{stamp}")
}

/// The log's one line for the folder `tree` set aside, where `what` was
/// wrong, and `note` what became of it.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn reset_line(tree: &str, what: &str, note: &str) -> String {
    format!("{tree} is set aside ({what}): {note}; the validator makes it again")
}

/// The fix for the folder `top` of [`RESET_TREES`] in the data folder,
/// whatever is wrong in it or with it: the installer, which stops the
/// validator, deletes it whole and lets the validator make it again; and,
/// when the installer stops for another reason, the same by hand.
pub fn tree_fix(top: &str) -> String {
    let name = top.rsplit(['\\', '/']).next().unwrap_or(top);
    format!(
        "nothing in {top} that another account could have changed is used. Run the 6529 Validator installer \
         again, which stops the validator, deletes {top} and lets the validator make it again. If the installer \
         says a program has something in it open, restart Windows and run it again. If it stops here for another \
         reason, stop the validator (the app's Stop), then in PowerShell opened as administrator run Rename-Item \
         -LiteralPath \"{top}\" -NewName {}, run the installer again, which deletes that folder, and Start the \
         validator",
        aside_name(name, "manual")
    )
}

/// [`adopt_admins_own`], and then each private folder of [`RESET_TREES`]
/// with anything wrong in it set aside and deleted, whole, when the data
/// folder itself passes its check and no validator runs on it:
/// `validator service install` with the administrators' rights only (the
/// .msi's step, which stops the service first, or PowerShell opened as
/// administrator). Never the updater, which runs beside the service.
#[cfg(windows)]
pub fn adopt_admins_own_and_reset(dir: &str) -> Adopted {
    data_folder::adopt(Path::new(dir), &service_sid(SERVICE_NAME), true, true)
}

/// Why the Windows data folder `dir` isn't used, if so. SYSTEM (the .msi)
/// and the administrators (the app's Stop and Start) write in it and set
/// its permissions, so:
///
/// - It is a plain folder that SYSTEM or the administrators own. A
///   junction the service's own account put there would send those writes
///   where that account chose; a folder another account made before the
///   install would stay that account's to open.
/// - No other account than SYSTEM, the administrators and the service may
///   change it. Once `install` has set its permissions (`granted`), the
///   service may not delete or rename it either.
/// - Nothing directly in it is a link or a junction, or belongs to another
///   account than those three: what another account put there before the
///   install would stay its own.
pub fn data_dir_refusal(dir: &str, f: &DataFolder, granted: bool) -> Option<String> {
    let svc = service_sid(SERVICE_NAME);
    let admin = admin_in;
    let aside = format!(
        "Move it aside (in PowerShell opened as administrator: Rename-Item -LiteralPath \"{dir}\" -NewName \
         6529-validator.old), run the 6529 Validator installer again, which makes a new one, and copy back only \
         what you know is yours"
    );
    if !f.plain {
        return Some(format!(
            "{dir} isn't a plain folder (it is a link, a junction or a file), so the service won't use it: the \
             validator's own account could have put a link there. In PowerShell opened as administrator, cmd /c \
             rmdir \"{dir}\" removes a link and nothing it points to; then run the 6529 Validator installer again"
        ));
    }
    let Some(owner) = &f.owner else {
        return Some(format!(
            "{dir} is on a drive that keeps no owners (FAT or exFAT), so the service won't use it: any account \
             could change it. Keep the data folder on an NTFS drive"
        ));
    };
    if !admin(owner) && !one_admin(f, owner) {
        return Some(format!(
            "{dir} is owned by {owner}, not SYSTEM or the administrators, so the service won't use it: another \
             account could have made it before the install. {aside}"
        ));
    }
    let Some(list) = &f.list else {
        return Some(format!("{dir} has no list of permissions, so any account may change it. {aside}"));
    };
    for e in list {
        match e {
            Entry::Unknown => {
                return Some(format!(
                    "{dir} has a permission of a kind this check doesn't read, which could let another account \
                     change it, so the service won't use it. {aside}"
                ))
            }
            Entry::Allow { sid, mask, .. } if !admin(sid) && *sid != svc && mask & CHANGE != 0 => {
                return Some(format!(
                    "{dir} lets {sid} change it, so the service won't use it. In PowerShell opened as \
                     administrator, icacls \"{dir}\" /remove:g *{sid} /L takes that away; then install again"
                ))
            }
            Entry::Allow { sid, mask, inherit_only: false } if granted && *sid == svc && mask & NOT_ON_FOLDER != 0 => {
                return Some(format!(
                    "{dir} still lets the service's account delete or rename it, so its permissions didn't \
                     change. Run the 6529 Validator installer again"
                ))
            }
            _ => {}
        }
    }
    // An administrator's own, whose list passed above: a run with the
    // administrators' rights gives it to them.
    if one_admin(f, owner) {
        return Some(format!(
            "{dir} is owned by {owner}, an administrator's own account, not the administrators, so the service \
             won't use it: any program that account runs could change it. {ONE_ADMINS_FIX}"
        ));
    }
    for i in &f.inside {
        let path = format!("{dir}\\{}", i.name);
        // A link is refused whatever its name: SYSTEM's steps change the
        // data folder's list by path, passed on to what is in it.
        if i.link {
            return Some(format!(
                "{path} is a link or a junction, so the service won't use {dir}: the validator's own account could \
                 have put it there. In PowerShell opened as administrator, cmd /c rmdir \"{path}\" (or del for a \
                 file) removes the link and nothing it points to; then run the 6529 Validator installer again"
            ));
        }
        // What an install set aside and couldn't delete: nothing reads it,
        // only SYSTEM, the administrators and the service may put a name
        // there, and the next install deletes it. While another account
        // owns it, it is refused: that account could change its list, which
        // the data folder's passes by path would carry on.
        if is_aside_name(&i.name) {
            if let Some(o) = i.owner.as_deref().filter(|o| !admin(o) && *o != svc) {
                return Some(format!(
                    "{path} is a folder an earlier install set aside, owned by {o}, so the service won't use {dir}. \
                     Run the 6529 Validator installer again, which makes it the administrators' and deletes it. If \
                     its log says that couldn't be done (this computer's policy took the backup and restore \
                     privileges from the administrators), an administrator deletes the folder by hand"
                ));
            }
            continue;
        }
        // `tor` or `p2p` itself another account's: refused, with the fix
        // that deletes it whole (an administrator's own, that no other
        // account may change, is given to the administrators first).
        if resettable(Path::new(&i.name)) {
            if let Some(o) = i.owner.as_deref().filter(|o| !admin(o) && *o != svc && !(one_admin(f, o) && i.adoptable))
            {
                return Some(format!("{path} is owned by {o}, so the service won't use {dir}: {}", tree_fix(&path)));
            }
            continue;
        }
        if let Some(o) = &i.owner {
            if one_admin(f, o) && i.adoptable {
                return Some(format!(
                    "{path} is owned by {o}, an administrator's own account, not the administrators, so the \
                     service won't use {dir}: any program that account runs could change it. {ONE_ADMINS_FIX}"
                ));
            }
            // Its own list lets another account change it, or its owner
            // by an entry of its own (a file moved in from a profile): the
            // folder's own permissions first.
            if one_admin(f, o) {
                return Some(format!(
                    "{path} is owned by {o}, an administrator's own account, and its permissions let that account \
                     or another change it, so the service won't use {dir}. In PowerShell opened as administrator, \
                     icacls \"{path}\" /reset /T /L /Q gives it the folder's own permissions. {ONE_ADMINS_FIX}"
                ));
            }
            if !admin(o) && *o != svc {
                return Some(format!(
                    "{path} is owned by {o}, not SYSTEM, the administrators or the service, so the service won't \
                     use {dir}: another account could have put it there before the install. {aside}"
                ));
            }
        }
    }
    None
}

/// Why `logs` and `run` in the Windows data folder `dir` aren't as
/// `install` sets them up ([`guarded_steps`]), if so: each a plain folder
/// that SYSTEM or the administrators own; on the folder itself the
/// service's account may not delete or rename it or change its list, and
/// no other account may change it; and [`KEEP_FILE`] in it, not a link,
/// SYSTEM's or the administrators', that no other account may change or
/// delete. Then the service can't empty either folder, so can't make it a
/// junction under SYSTEM's later steps. Checked once `install` has set them
/// up, and by the updater before each installer.
pub fn guarded_refusal(dir: &str, f: &DataFolder) -> Option<String> {
    let svc = service_sid(SERVICE_NAME);
    let admin = admin_in;
    let again = "Run the 6529 Validator installer again, which sets it up";
    // An entry that lets another account than SYSTEM and the
    // administrators change it; on the folder itself, the service may add
    // to it and change what is in it.
    let opens = |list: &Option<Vec<Entry>>, folder: bool| match list {
        None => true,
        Some(list) => list.iter().any(|e| match e {
            Entry::Unknown => true,
            Entry::Deny => false,
            Entry::Allow { sid, .. } if admin(sid) => false,
            Entry::Allow { sid, mask, inherit_only } if folder && *sid == svc => {
                !inherit_only && mask & NOT_ON_FOLDER != 0
            }
            Entry::Allow { mask, .. } => mask & CHANGE != 0,
        }),
    };
    for name in GUARDED {
        let path = format!("{dir}\\{name}");
        let Some(i) = f.inside.iter().find(|i| i.name.eq_ignore_ascii_case(name)) else {
            return Some(format!("{path} isn't there, so the service won't use {dir}. {again}"));
        };
        let Some(g) = &i.guarded else {
            return Some(format!("{path} isn't a plain folder, so the service won't use {dir}. {again}"));
        };
        if !i.owner.as_deref().is_some_and(admin) {
            return Some(format!(
                "{path} isn't owned by SYSTEM or the administrators, so the service won't use {dir}. {again}"
            ));
        }
        if opens(&g.list, true) {
            return Some(format!(
                "{path} lets another account change it, or the service delete or rename it, so the service won't \
                 use {dir}. {again}"
            ));
        }
        let keep = format!("{path}\\{KEEP_FILE}");
        match &g.keep {
            None => return Some(format!("{keep} isn't there, so the service won't use {dir}. {again}")),
            Some((link, owner, list)) => {
                if *link || !owner.as_deref().is_some_and(admin) || opens(list, false) {
                    return Some(format!(
                        "{keep} isn't the installer's own file, so the service won't use {dir}. {again}"
                    ));
                }
            }
        }
    }
    None
}

/// The Windows data folder's permissions as `install` makes a new one, in
/// one call: owned by the administrators; SYSTEM and the administrators
/// full; the service's account may read the folder and add files and
/// folders to it, and change everything in it. Nothing from
/// %ProgramData%, which lets every user add files.
#[cfg_attr(not(windows), allow(dead_code))]
pub fn data_dir_sddl() -> String {
    let svc = service_sid(SERVICE_NAME);
    format!("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200af;;;{svc})(A;OICIIO;0x1301bf;;;{svc})")
}

use node_api::sm::intent::{self, Effect as IntentEffect, Event as IntentEvent, Intent};
/// B143: the holder's Stop, kept in the data directory. `stop` (and the
/// app's Stop, which runs it) writes it, `start` and `restart` remove it,
/// and while it is there `install`, and so every installer and upgrade,
/// leaves the validator stopped and set not to start, and says so. The
/// service manager's own setting alone did not survive: the .msi's
/// upgrade removes the old service before it installs the new one. The
/// rules are one machine, `node_api::sm::intent`; the plans below carry
/// out its effects.
pub use node_api::sm::intent::{NEW_FILE, STOPPED_FILE, STOPPED_TEXT};

/// One step of a plan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// Run a program; an exit code outside `ok` fails the plan (an empty
    /// `ok` accepts any).
    Run {
        /// The program and its arguments.
        argv: Vec<String>,
        /// The exit codes that count as success.
        ok: Vec<i32>,
        /// Attempts, a second apart (launchd may still be unloading the
        /// previous daemon).
        tries: u8,
    },
    /// Write a file with a Unix mode (ignored on Windows).
    Write {
        /// The path.
        path: String,
        /// The contents.
        contents: String,
        /// The mode.
        mode: u32,
    },
    /// Remove a file if it exists.
    Remove {
        /// The path.
        path: String,
    },
    /// Remove the Task Scheduler folder `folder` (directly under the root)
    /// only if it holds no task and no folder, asked through Task
    /// Scheduler's own object; say what was done. Never fails.
    RemoveTaskFolder {
        /// The folder, as `\Name`.
        folder: String,
    },
    /// Create a directory and its parents (Windows; on Unix `install -d`).
    CreateDir {
        /// The path.
        path: String,
    },
    /// Create a hidden macOS service account with a free ID below 500.
    CreateMacUser {
        /// The account's name.
        name: String,
    },
    /// Wait until the Windows service has stopped (60 s at most).
    WaitStopped,
    /// Wait until launchd has let the validator's daemon go after a
    /// bootout ([`MAC_RELOAD_TRIES`] s at most): it does only once the
    /// validator has stopped.
    WaitUnloaded,
    /// Say something to the operator.
    Note(String),
    /// Windows: make the automatic updater's folder with its own list of
    /// rights in one call, owned by the administrators and open to SYSTEM
    /// and the administrators alone, or check the one there: never a folder
    /// made first and locked after, when any user could add a file to it in
    /// between.
    MakeUpdaterDir {
        /// The folder.
        path: String,
    },
    /// Windows: make the folder of the automatic updater's own program with
    /// its own list in one call, owned by the administrators (SYSTEM and the
    /// administrators full, Users read), or check the one there.
    MakeUpdaterProgramDir {
        /// The folder ([`windows_updater_program_dir`]).
        path: String,
    },
    /// Windows: put the program in `dir` as the automatic updater's own copy
    /// ([`UPDATER_EXE`]), with the release manifest beside it, in the folder
    /// [`Step::MakeUpdaterProgramDir`] made or checked. The new copy is made
    /// first under another name; then a copy that
    /// runs there (the updater mid-watch) is moved aside, which Windows
    /// allows for a running program, and the new one takes its name. Copies
    /// moved aside earlier go once nothing runs them.
    CopyUpdater {
        /// The program to copy.
        from: String,
        /// The folder of the updater's program
        /// ([`windows_updater_program_dir`]).
        dir: String,
    },
    /// Write a file as UTF-16LE with its byte-order mark (what `schtasks
    /// /XML` reads).
    WriteUtf16 {
        /// The path.
        path: String,
        /// The text.
        contents: String,
    },
    /// Remove a folder and everything in it.
    RemoveTree {
        /// The folder.
        path: String,
    },
    /// Windows: make [`KEEP_FILE`] anew in the folder `name` of the data
    /// folder ([`GUARDED`]), with [`KEEP_SDDL`] in the same call, no link
    /// followed below the data folder.
    KeepFile {
        /// The data folder.
        data_dir: String,
        /// The folder in it.
        name: String,
    },
    /// Windows: `step` (an icacls that sets a folder's list and passes it on
    /// down the tree), unless the list of the data folder `path`, or of its
    /// folder `name`, is already the one it sets for the service `account`
    /// ([`list_set`]). Every install after the first changes nothing, and
    /// walks nothing below.
    UnlessSet {
        /// The data folder.
        path: String,
        /// `logs` or `run` in it; none: the data folder itself.
        name: Option<String>,
        /// The service's account, as icacls names it (`*SID`).
        account: String,
        /// The icacls.
        step: Box<Step>,
    },
    /// Windows: check `logs` and `run` in the data folder as `install` sets
    /// them up ([`guarded_refusal`]), and the folder again; one that fails
    /// ends the plan.
    CheckGuarded {
        /// The data folder.
        path: String,
    },
    /// Windows: wait, for at most [`UPDATER_END_SECS`], until no run of the
    /// automatic updater holds its lock ([`updater_lock`]); one still
    /// holding it fails the step.
    WaitUpdaterEnded {
        /// The lock file.
        lock: String,
    },
    /// Windows: check the data folder again ([`data_dir_refusal`]); one
    /// that fails ends the plan. Before SYSTEM writes in it, and after its
    /// permissions change (`granted`).
    CheckDataDir {
        /// The data folder.
        path: String,
        /// `install` has set its permissions.
        granted: bool,
    },
    /// Windows: make the data folder with its permissions in one call
    /// ([`data_dir_sddl`]), so no account can put anything in it first.
    MakeDataDir {
        /// The data folder.
        path: String,
    },
    /// A step whose failure doesn't end the plan: it says so and the plan
    /// goes on.
    Optional(Box<Step>),
    /// Steps that only count together, done in order. The first that fails
    /// stops them, and then each of `on_fail` runs, whatever the one before
    /// it did. It never ends the plan: the automatic updater's setup must
    /// never fail an install of the validator.
    Sequence {
        /// What the steps do together, for the plan's lines.
        what: String,
        /// The steps.
        steps: Vec<Step>,
        /// What runs after a step failed.
        on_fail: Vec<Step>,
    },
}

/// The automatic updater's scheduled task (rc.14), as SYSTEM.
pub const UPDATER_TASK: &str = r"\6529 Validator\Update";

/// The automatic updater's own copy of the program
/// ([`windows_updater_program_dir`]). The task runs this copy, not the
/// .msi's validator.exe, so Setup.exe can replace that one while the
/// updater waits for it.
pub const UPDATER_EXE: &str = "validator-updater.exe";

/// The automatic updater's folder on Windows,
/// `%ProgramData%\6529-validator-updater` (as
/// `node_api::install::updater_dir`), outside the validator's data folder so
/// the validator can't replace what is in it. It holds the updater's state,
/// log and kept installers, never a program.
pub fn windows_updater_dir() -> String {
    let program_data =
        std::env::var("ProgramData").ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| r"C:\ProgramData".into());
    format!(r"{}\6529-validator-updater", program_data.trim_end_matches(['\\', '/']))
}

/// The folder of the automatic updater's own copy of the program,
/// `%ProgramFiles%\6529 Validator Updater`. The task runs that program as
/// SYSTEM, so it lives where only SYSTEM and the administrators may make a
/// folder: in `%ProgramData%` every user may, and could make it first.
pub fn windows_updater_program_dir() -> String {
    let program_files = std::env::var("ProgramFiles")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| r"C:\Program Files".into());
    format!(r"{}\6529 Validator Updater", program_files.trim_end_matches(['\\', '/']))
}

/// The program the automatic updater's task runs.
pub fn windows_updater_exe() -> String {
    format!(r"{}\{UPDATER_EXE}", windows_updater_program_dir())
}

/// `s` ready to go between double quotes on a Windows command line: the
/// backslashes that end it doubled, or the last would escape the closing
/// quote (`"C:\data\"` reads as `C:\data"`). A path can't hold a quote.
fn before_closing_quote(s: &str) -> String {
    let trailing = s.len() - s.trim_end_matches('\\').len();
    format!("{s}{}", "\\".repeat(trailing))
}

/// The task's definition for `schtasks /Create /XML`: SYSTEM runs `exe
/// service firewall --data-dir data_dir` (Settings › Access's rule in
/// Windows Firewall, crate::firewall; rc.27), then `exe update
/// install-ready --data-dir data_dir`, each quoted, 5 minutes after boot
/// and every 15 minutes; a run still going when the next is due is left
/// alone; at most 2 hours; on battery too; a run missed while the machine
/// was off starts when it can. The firewall's step comes first: it takes a
/// moment, and install-ready may wait for the day's vote.
pub fn updater_task_xml(exe: &str, data_dir: &str) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>6529 Validator</Author>
    <Description>Installs a 6529 Validator release the validator has downloaded and checked, after the day's vote, and goes back if it doesn't start. Keeps the page's Windows Firewall rule in step with Settings › Access.</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Enabled>true</Enabled>
      <Delay>PT5M</Delay>
    </BootTrigger>
    <TimeTrigger>
      <Enabled>true</Enabled>
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>
      <Repetition>
        <Interval>PT15M</Interval>
        <StopAtDurationEnd>false</StopAtDurationEnd>
      </Repetition>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="System">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>true</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>
    <Priority>7</Priority>
  </Settings>
  <Actions Context="System">
    <Exec>
      <Command>"{exe}"</Command>
      <Arguments>service firewall --data-dir "{dir}"</Arguments>
    </Exec>
    <Exec>
      <Command>"{exe}"</Command>
      <Arguments>update install-ready --data-dir "{dir}"</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        exe = xml(exe),
        dir = xml(&before_closing_quote(data_dir))
    )
}

/// The Task Scheduler folder of [`UPDATER_TASK`]: `schtasks /Delete`
/// deletes the task and leaves its folder.
pub const UPDATER_TASK_FOLDER: &str = r"\6529 Validator";

/// The PowerShell that removes the task folder `folder` (`\Name`, directly
/// under the root) only if it holds no task, hidden ones included, and no
/// folder, through Task Scheduler's own object (never its words, which
/// Windows translates); it prints what it did. Any error ends it with 1
/// before it prints anything, except a missing folder (0x80070002).
fn task_folder_removal(folder: &str) -> Vec<String> {
    let name = folder.trim_start_matches('\\');
    let script = format!(
        "$ErrorActionPreference = 'Stop'; $s = New-Object -ComObject Schedule.Service; $s.Connect(); \
         try {{ $f = $s.GetFolder('{folder}') }} \
         catch {{ if ($_.Exception.HResult -ne 0x80070002) {{ throw }}; 'there is no task folder {folder}'; exit 0 }}; \
         $t = @($f.GetTasks(1)).Count; $d = @($f.GetFolders(0)).Count; \
         if ($t -or $d) {{ \"the task folder {folder} is kept: it isn't empty (tasks: $t, folders: $d)\"; exit 0 }}; \
         $s.GetFolder('\\').DeleteFolder('{name}', 0); 'the task folder {folder} is removed'"
    );
    ["powershell.exe", "-NoProfile", "-NonInteractive", "-InputFormat", "None", "-Command", &script]
        .iter()
        .map(|a| a.to_string())
        .collect()
}

/// Deletes the automatic updater's task; a task that isn't there is no
/// failure.
fn delete_updater_task() -> Step {
    run_any(&["schtasks", "/Delete", "/TN", UPDATER_TASK, "/F"])
}

/// What a plan says when `install` runs by hand, not as SYSTEM.
pub const UPDATER_LEFT: &str =
    "Automatic updates are left as they are: only the 6529 Validator installer sets them up. To set them up, run \
     the installer again.";

/// What a plan says when the program that runs isn't the installed
/// release (`why`, from [`updater_source_at`]): nothing of the automatic
/// updater changes.
pub fn updater_kept(why: &str) -> String {
    format!(
        "Automatic updates are left as they are: {why}. The next update sets them up again. To set them up with \
         this release now, restart Windows, then run the installer again."
    )
}

/// Whether `o.binary` is the .msi's validator.exe.
fn msi_program(o: &Options) -> bool {
    node_api::install::Install::of("windows", "x86_64", Path::new(&o.binary))
        == Some(node_api::install::Install::Windows)
}

/// The program `install` copies as the automatic updater's: `program`,
/// the one that runs, when it is the release the .msi installed. It must
/// be in the folder of `installed` (the .msi's validator.exe), and the
/// release.json there must name this build's version and list
/// `program`'s SHA-256 for `target`. The .msi runs validator-setup.exe,
/// which nothing else runs or holds. A copy of the release before (a file
/// that was in use, replaced only when Windows restarts) would otherwise
/// run beside the new release's release.json.
///
/// # Errors
///
/// Why `program` isn't that release's, in words for the install log.
pub fn updater_source_at(program: &Path, installed: &Path, target: &str) -> Result<String, String> {
    use sha2::Digest;
    let shown = program.display().to_string();
    let Some(folder) = installed.parent() else { return Err(format!("{} has no folder", installed.display())) };
    let same = |a: &Path| match (std::fs::canonicalize(a), std::fs::canonicalize(folder)) {
        (Ok(a), Ok(b)) => a == b,
        _ => same_dir(&a.display().to_string(), &folder.display().to_string(), Platform::Windows),
    };
    if !program.parent().is_some_and(same) {
        return Err(format!("{shown} isn't in {}, beside the installed release.json", folder.display()));
    }
    let manifest = folder.join("release.json");
    let named = manifest.display();
    let bytes = std::fs::read(&manifest).map_err(|e| format!("{named} can't be read ({e})"))?;
    let v: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| format!("{named} isn't JSON"))?;
    let version = v.get("version").and_then(|s| s.as_str()).unwrap_or_default();
    if version != node_api::VERSION {
        return Err(format!("{named} names version {version:?}, and this program is {}", node_api::VERSION));
    }
    let Some(listed) = v.pointer(&format!("/targets/{target}/sha256")).and_then(|s| s.as_str()) else {
        return Err(format!("{named} lists no program for {target}"));
    };
    let data = std::fs::read(program).map_err(|e| format!("{shown} can't be read ({e})"))?;
    let actual: String = sha2::Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
    if !listed.eq_ignore_ascii_case(&actual) {
        return Err(format!("{shown} isn't the program {named} lists (its SHA-256 is {actual}, the list's {listed})"));
    }
    Ok(shown)
}

/// The automatic updater's setup on Windows (rc.14), when `o.binary` is
/// the .msi's program and this process runs as SYSTEM, as the .msi's
/// custom actions do ([`Probe::system`]). Run by hand, it leaves the
/// updater as it is and says so: the paths would come from the
/// administrator's own environment, which their other programs may change.
///
/// 1. The updater's folder, made with its own list in one call, or the one
///    there checked ([`Step::MakeUpdaterDir`]).
/// 2. The folder of its program, [`windows_updater_program_dir`], the same
///    way ([`Step::MakeUpdaterProgramDir`]).
///
///    A folder another account made or can change stops the setup at
///    either step, and the task is deleted: no task runs a program from a
///    folder that failed its check. Nothing under a refused folder is
///    touched: a link in it could point anywhere.
/// 3. Its program and task, as one [`Step::Sequence`] that never fails:
///    the copy, then the task, which runs that copy. A step that fails there
///    leaves the task before as it was, so automatic updates go on with the
///    copy before.
///
/// None of it fails an install of the validator.
///
/// The copy is of the program that runs, the .msi's validator-setup.exe,
/// never of validator.exe by its path: a program that held validator.exe
/// open through an update leaves the old file there until Windows
/// restarts. When the running program isn't the release that the
/// installed release.json lists ([`Probe::updater_from`]), the updater is
/// left as it is, and the plan says why ([`updater_kept`]).
fn windows_updater_steps(o: &Options, p: &Probe) -> Vec<Step> {
    if !msi_program(o) {
        return Vec::new();
    }
    if !p.system {
        return vec![Step::Note(UPDATER_LEFT.into())];
    }
    let from = match &p.updater_from {
        Some(Ok(from)) => from.clone(),
        Some(Err(why)) => return vec![Step::Note(updater_kept(why))],
        None => return vec![Step::Note(updater_kept("this program wasn't checked against release.json"))],
    };
    let dir = windows_updater_dir();
    let xml_path = format!(r"{dir}\task.xml");
    vec![Step::Sequence {
        what: "the automatic updater's setup".into(),
        steps: vec![
            Step::MakeUpdaterDir { path: dir },
            Step::MakeUpdaterProgramDir { path: windows_updater_program_dir() },
            Step::Sequence {
                what: "the setup of the updater's program and task".into(),
                steps: vec![
                    Step::CopyUpdater { from, dir: windows_updater_program_dir() },
                    Step::WriteUtf16 {
                        path: xml_path.clone(),
                        contents: updater_task_xml(&windows_updater_exe(), &o.data_dir),
                    },
                    run_step(&["schtasks", "/Create", "/TN", UPDATER_TASK, "/XML", &xml_path, "/F"]),
                    Step::Remove { path: xml_path.clone() },
                ],
                on_fail: vec![Step::Remove { path: xml_path }],
            },
        ],
        on_fail: vec![delete_updater_task()],
    }]
}

/// The lock a run of the automatic updater holds for its whole length, in
/// `kept\` of its folder (the Windows updater's `lock_file`).
pub fn updater_lock() -> String {
    format!(r"{}\kept\lock", windows_updater_dir())
}

/// How long the removal of the automatic updater waits for a run of it to
/// end, in seconds.
pub const UPDATER_END_SECS: u64 = 60;

/// What the removal says when the updater's folder `dir` stays (the line
/// before it says why). Only SYSTEM and the administrators may open the
/// folder. `rmdir` removes a link in it and nothing it points to.
pub fn updater_dir_kept(dir: &str) -> String {
    format!(
        "The automatic updater's folder {dir} stays. After Windows restarts, cmd /c rmdir /s /q \"{dir}\" in \
         PowerShell opened as administrator removes it."
    )
}

/// The automatic updater taken off Windows (the .msi's RemoveUpdater on
/// uninstall, never on an upgrade; `validator service uninstall`; the
/// repair the updater names when its folder fails its check):
///
/// 1. The task is switched off, so no new run starts, then a run under way
///    is ended (`schtasks /End`), then the task is deleted. Deleting a task
///    doesn't end its run. Each is matched by its exit code alone, and
///    none stops the removal: a task that isn't there, or a run that
///    isn't, is nothing to stop for.
/// 2. Its Task Scheduler folder ([`UPDATER_TASK_FOLDER`]), which
///    `schtasks /Delete` leaves, goes only when it holds no task and no
///    folder: a task or folder of anyone else's keeps it there. A failure
///    here doesn't stop the removal either.
/// 3. Only once no run holds the updater's lock ([`updater_lock`], waited
///    for up to [`UPDATER_END_SECS`]) does the updater's folder go. A run
///    still under way works on paths in it, as SYSTEM, and any account may
///    make a folder in `%ProgramData%`: one made again under the run could
///    hand it files of that account's. A run that doesn't end leaves the
///    folder, and the removal says so.
/// 4. The folder of its program, which only SYSTEM and the administrators
///    may change.
pub fn plan_remove_updater() -> Vec<Step> {
    vec![
        Step::Optional(Box::new(run_any(&["schtasks", "/Change", "/TN", UPDATER_TASK, "/DISABLE"]))),
        Step::Optional(Box::new(run_any(&["schtasks", "/End", "/TN", UPDATER_TASK]))),
        Step::Optional(Box::new(delete_updater_task())),
        Step::RemoveTaskFolder { folder: UPDATER_TASK_FOLDER.into() },
        Step::Sequence {
            what: "the removal of the updater's folder".into(),
            steps: vec![
                Step::WaitUpdaterEnded { lock: updater_lock() },
                Step::RemoveTree { path: windows_updater_dir() },
            ],
            on_fail: vec![Step::Note(updater_dir_kept(&windows_updater_dir()))],
        },
        Step::Optional(Box::new(Step::RemoveTree { path: windows_updater_program_dir() })),
    ]
}

fn run_step(argv: &[&str]) -> Step {
    Step::Run { argv: argv.iter().map(|s| s.to_string()).collect(), ok: vec![0], tries: 1 }
}

fn run_any(argv: &[&str]) -> Step {
    Step::Run { argv: argv.iter().map(|s| s.to_string()).collect(), ok: vec![], tries: 1 }
}

fn run_retry(argv: &[&str], tries: u8) -> Step {
    Step::Run { argv: argv.iter().map(|s| s.to_string()).collect(), ok: vec![0], tries }
}

// ---------------------------------------------------------------------------
// Paths and names

/// Checks an account name: `[a-z_][a-z0-9_-]{0,31}`, which useradd, dscl
/// and systemd all accept (a name must not start with a digit).
pub fn check_user(name: &str) -> Result<(), String> {
    let mut chars = name.chars();
    let first_ok = chars.next().is_some_and(|c| c.is_ascii_lowercase() || c == '_');
    let rest_ok = chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    if first_ok && rest_ok && name.len() <= 32 {
        Ok(())
    } else {
        Err(format!(
            "account name {name:?}: use lowercase letters, digits, '_' and '-', starting with a letter or '_', at most 32"
        ))
    }
}

/// Normalizes and checks a path for `platform`: absolute, no `.` or `..`,
/// characters the service files take without quoting (Unix), no `"`
/// (Windows). Returns the normalized form.
pub fn check_path(platform: Platform, what: &str, path: &str) -> Result<String, String> {
    match platform {
        Platform::Windows => {
            let p = path.replace('/', "\\");
            let p = p.trim_end_matches('\\');
            let bytes = p.as_bytes();
            let drive = bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'\\';
            if !drive {
                return Err(format!(
                    "{what} {path:?} must be an absolute path such as C:\\ProgramData\\6529-validator"
                ));
            }
            if p.contains(['"', '\n', '\r', '\t', '*', '?', '<', '>', '|']) || p[2..].contains(':') {
                return Err(format!("{what} {path:?} has a character Windows paths cannot hold here"));
            }
            if p.split('\\').any(|c| c == "." || c == "..") {
                return Err(format!("{what} {path:?} must not contain . or .."));
            }
            Ok(p.to_string())
        }
        Platform::Linux | Platform::MacOs => {
            if !path.starts_with('/') {
                return Err(format!("{what} {path:?} must be an absolute path such as /var/lib/6529-validator"));
            }
            let p = path.trim_end_matches('/');
            let p = if p.is_empty() { "/" } else { p };
            let space_ok = platform == Platform::MacOs;
            if let Some(c) =
                p.chars().find(|&c| !(c.is_ascii_alphanumeric() || "/._+-@".contains(c) || (space_ok && c == ' ')))
            {
                return Err(format!(
                    "{what} {path:?}: the character {c:?} is not allowed here; use letters, digits and / . _ + - @"
                ));
            }
            if p.split('/').any(|c| c == "." || c == "..") || p.contains("//") {
                return Err(format!("{what} {path:?} must not contain . , .. or //"));
            }
            Ok(p.to_string())
        }
    }
}

/// Directories that must never be the data directory (the plan may give
/// it to the service account and restrict who can read it).
fn shared_dir(platform: Platform, data_dir: &str) -> bool {
    let lower = data_dir.to_ascii_lowercase();
    let shared: &[&str] = match platform {
        Platform::Linux => &[
            "/",
            "/bin",
            "/boot",
            "/dev",
            "/etc",
            "/home",
            "/lib",
            "/media",
            "/mnt",
            "/opt",
            "/proc",
            "/root",
            "/run",
            "/sbin",
            "/srv",
            "/sys",
            "/tmp",
            "/usr",
            "/usr/local",
            "/var",
            "/var/lib",
            "/var/tmp",
        ],
        Platform::MacOs => &[
            "/",
            "/applications",
            "/library",
            "/library/application support",
            "/opt",
            "/private",
            "/system",
            "/tmp",
            "/users",
            "/usr",
            "/usr/local",
            "/var",
            "/volumes",
        ],
        Platform::Windows => {
            // A drive's root; anything under Windows; Program Files and
            // ProgramData themselves; Users and each user's profile.
            let parts: Vec<&str> = lower.split('\\').collect();
            let top = parts.get(1).copied().unwrap_or("");
            return parts.len() <= 1
                || top == "windows"
                || (parts.len() <= 2 && ["program files", "program files (x86)", "programdata"].contains(&top))
                || (parts.len() <= 3 && top == "users");
        }
    };
    shared.contains(&lower.as_str())
}

/// Paths a systemd service with `ProtectHome=yes` and `PrivateTmp=yes`
/// cannot see.
fn hidden_from_systemd(path: &str) -> bool {
    ["/home", "/root", "/run/user", "/tmp", "/var/tmp"].iter().any(|p| path == *p || path.starts_with(&format!("{p}/")))
}

// ---------------------------------------------------------------------------
// The service files

/// The systemd unit for `o`.
pub fn systemd_unit(o: &Options) -> String {
    let default_dir = o.data_dir == Platform::Linux.default_data_dir(None);
    SYSTEMD_TEMPLATE
        .lines()
        .filter(|l| default_dir || !l.starts_with("StateDirectory"))
        .map(|l| {
            l.replace("{{USER}}", &o.user).replace("{{BINARY}}", &o.binary).replace("{{DATA_DIR}}", &o.data_dir) + "\n"
        })
        .collect()
}

/// XML text escaping.
fn xml(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

/// The launchd property list for `o`.
pub fn launchd_plist(o: &Options) -> String {
    LAUNCHD_TEMPLATE
        .replace("{{USER}}", &xml(&o.user))
        .replace("{{BINARY}}", &xml(&o.binary))
        .replace("{{DATA_DIR}}", &xml(&o.data_dir))
}

/// The Windows service's command line: this binary's `service run`.
pub fn windows_command_line(o: &Options) -> String {
    format!("\"{}\" service run --data-dir \"{}\"", o.binary, o.data_dir)
}

// ---------------------------------------------------------------------------
// Plans

/// The steps of `install`.
///
/// # Errors
///
/// A data directory that is not a validator's, or a binary or data
/// directory the service could not use.
pub fn plan_install(o: &Options, p: &Probe) -> Result<Vec<Step>, String> {
    if shared_dir(o.platform, &o.data_dir) {
        return Err(format!(
            "{} is a shared system directory; use a directory of its own, such as {}",
            o.data_dir,
            o.platform.default_data_dir(None)
        ));
    }
    if let Some(why) = &p.data_dir_refusal {
        return Err(why.clone());
    }
    if p.data_dir == DirState::Other {
        return Err(format!(
            "{} is not empty and holds no config.toml, so it is not a validator's data directory; \
             choose a new or empty directory",
            o.data_dir
        ));
    }
    // The service runs a validator in another folder now: moving it here
    // would leave that one stopped by nobody.
    if let Some(d) = &p.moves_from {
        return Err(format!(
            "the service runs the validator in {d}, not {}; to move it, uninstall it first ({}validator service \
             uninstall), or install again with --data-dir {d}",
            o.data_dir,
            sudo(o.platform)
        ));
    }
    // Read as a Stop, it would be set not to start with no record beside
    // it, which a later install could take for an older release's Stop.
    if let Some(e) = &p.record_error {
        return Err(format!(
            "{} could not be read ({e}), so the install can't tell whether you stopped the validator; \
             fix that file's rights and install again",
            data_file(o, STOPPED_FILE)
        ));
    }
    let configured = matches!(p.data_dir, DirState::Configured | DirState::Unreadable);
    // B143: a validator the holder stopped stays stopped, upgraded or not.
    let event = IntentEvent::Install { configured, legacy_stop: legacy_stop(p), exists: p.service_exists };
    let (_, fx) = intent::step(intent_of(p), event);
    let start = fx.contains(&IntentEffect::StartNow);
    // The holder's Stop: Windows itself refuses every start.
    let hold = fx.contains(&IntentEffect::Disable { hold: true });
    // The machine's files before the service manager's part go on file as
    // soon as the data directory exists, before the service is written or
    // set not to start; the rest after it (intent.rs: a service set not to
    // start always has a file beside it).
    let cut = fx
        .iter()
        .position(|e| matches!(e, IntentEffect::SetToStart | IntentEffect::StartNow | IntentEffect::Disable { .. }))
        .unwrap_or(fx.len());
    let (filed_first, filed_after) = fx.split_at(cut);
    let mut s = Vec::new();
    if p.data_dir == DirState::Unreadable {
        s.push(Step::Note(format!(
            "{} cannot be read without {}; the steps below assume it is set up.",
            o.data_dir,
            if o.platform == Platform::Windows { "Administrator rights" } else { "root" }
        )));
    }
    match o.platform {
        Platform::Linux => {
            for (what, path) in [("the binary", &o.binary), ("the data directory", &o.data_dir)] {
                if hidden_from_systemd(path) {
                    return Err(format!(
                        "{what} {path} is under /home, /root, /tmp or /run/user, which the service cannot see \
                         (ProtectHome, PrivateTmp); install the binary to /usr/local/bin and keep the data in \
                         /var/lib/6529-validator ({GUIDE}linux.md)"
                    ));
                }
            }
            if !p.user_exists {
                let mut argv = vec!["useradd", "--system", "--home-dir", &o.data_dir, "--no-create-home"];
                argv.extend(["--shell", &p.nologin]);
                if p.group_exists {
                    argv.extend(["--gid", &o.user]);
                } else {
                    argv.push("--user-group");
                }
                argv.push(&o.user);
                s.push(run_step(&argv));
            }
            s.push(run_step(&["install", "-d", "-m", "0700", "-o", &o.user, &o.data_dir]));
            if configured {
                s.push(run_step(&["chown", "-R", &o.user, &o.data_dir]));
            }
            s.extend(file_steps(o, filed_first));
            let unit = Platform::Linux.service_file().unwrap_or_default();
            s.push(Step::Write { path: unit, contents: systemd_unit(o), mode: 0o644 });
            s.push(run_step(&["systemctl", "daemon-reload"]));
            if start {
                s.push(run_step(&["systemctl", "enable", SERVICE_NAME]));
                s.push(run_step(&["systemctl", "restart", SERVICE_NAME]));
            } else if hold {
                // The holder's Stop: a run started from outside, waiting
                // on the old program, ends too.
                s.push(run_any(&["systemctl", "disable", "--now", SERVICE_NAME]));
            } else {
                s.push(run_any(&["systemctl", "disable", SERVICE_NAME]));
            }
        }
        Platform::MacOs => {
            let target = format!("system/{LAUNCHD_LABEL}");
            if !p.user_exists {
                s.push(Step::CreateMacUser { name: o.user.clone() });
            }
            s.push(run_step(&["install", "-d", "-m", "0700", "-o", &o.user, &o.data_dir]));
            s.push(run_step(&["install", "-d", "-m", "0700", "-o", &o.user, &format!("{}/logs", o.data_dir)]));
            if configured {
                s.push(run_step(&["chown", "-R", &o.user, &o.data_dir]));
            }
            s.extend(file_steps(o, filed_first));
            let plist = Platform::MacOs.service_file().unwrap_or_default();
            if start {
                // Set to start before it is unloaded (as on Windows).
                s.push(run_step(&["launchctl", "enable", &target]));
            }
            s.push(run_any(&["launchctl", "bootout", &target]));
            s.push(Step::Write { path: plist.clone(), contents: launchd_plist(o), mode: 0o644 });
            if start {
                s.push(run_step(&["launchctl", "enable", &target]));
                s.push(run_retry(&["launchctl", "bootstrap", "system", &plist], MAC_RELOAD_TRIES));
            } else {
                s.push(run_step(&["launchctl", "disable", &target]));
            }
        }
        Platform::Windows => {
            // A user's profile is closed to the service's account.
            let in_profile = o.binary.get(2..).is_some_and(|rest| rest.to_ascii_lowercase().starts_with("\\users\\"));
            if in_profile {
                return Err(format!(
                    "the binary {} is in a user's folder, which the service's account cannot read; \
                     copy it to C:\\Program Files\\6529 Validator first ({GUIDE}windows.md)",
                    o.binary
                ));
            }
            let cmd = windows_command_line(o);
            let account = Platform::Windows.default_user();
            // The service's own account by its SID: "NT SERVICE" is a name
            // Windows translates, and icacls refuses an unknown name.
            let account_sid = format!("*{}", service_sid(SERVICE_NAME));
            if p.data_dir == DirState::Missing {
                s.push(Step::MakeDataDir { path: o.data_dir.clone() });
            }
            // Again, just before SYSTEM writes in it: one another account
            // made, or put a link in place of, since the probe looked.
            s.push(Step::CheckDataDir { path: o.data_dir.clone(), granted: false });
            s.extend(file_steps(o, filed_first));
            if p.service_exists {
                // Set to start before it is stopped: cut in between, a
                // service set not to start and stopped, with no file, would
                // read as an older release's Stop.
                if start {
                    s.push(run_step(&["sc.exe", "config", SERVICE_NAME, "start=", "delayed-auto"]));
                }
                s.push(run_any(&["sc.exe", "stop", SERVICE_NAME]));
                s.push(Step::WaitStopped);
                s.push(run_step(&[
                    "sc.exe",
                    "config",
                    SERVICE_NAME,
                    "binPath=",
                    &cmd,
                    "obj=",
                    account,
                    "DisplayName=",
                    DISPLAY_NAME,
                ]));
            } else {
                // Made as it will be left: a cut before its start (the
                // grants below can take minutes on a large folder) leaves a
                // service the next boot starts, not one set to start by hand.
                s.push(run_step(&[
                    "sc.exe",
                    "create",
                    SERVICE_NAME,
                    "binPath=",
                    &cmd,
                    "start=",
                    if hold {
                        "disabled"
                    } else if start {
                        "delayed-auto"
                    } else {
                        "demand"
                    },
                    "obj=",
                    account,
                    "DisplayName=",
                    DISPLAY_NAME,
                ]));
            }
            // Only the privileges the validator uses, from its next start,
            // set before anything that could fail and start the service
            // again (carry_out). A service's token holds
            // SeImpersonatePrivilege otherwise, with which code that took
            // over the service could make itself SYSTEM.
            s.push(run_step(&["sc.exe", "privs", SERVICE_NAME, REQUIRED_PRIVILEGES]));
            s.extend(windows_data_dir_steps(o, p, &account_sid));
            s.push(run_step(&["sc.exe", "description", SERVICE_NAME, DESCRIPTION]));
            s.push(run_step(&[
                "sc.exe",
                "failure",
                SERVICE_NAME,
                "reset=",
                "86400",
                "actions=",
                "restart/30000/restart/60000/restart/300000",
            ]));
            s.push(run_step(&["sc.exe", "failureflag", SERVICE_NAME, "1"]));
            if start {
                s.push(run_step(&["sc.exe", "config", SERVICE_NAME, "start=", "delayed-auto"]));
                s.push(run_step(&["sc.exe", "start", SERVICE_NAME]));
            } else {
                s.push(run_step(&[
                    "sc.exe",
                    "config",
                    SERVICE_NAME,
                    "start=",
                    if hold { "disabled" } else { "demand" },
                ]));
            }
            s.extend(windows_updater_steps(o, p));
        }
    }
    s.extend(file_steps(o, filed_after));
    Ok(s)
}

/// The Windows service's privileges (`sc.exe privs`, so
/// SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO): Windows takes every other one
/// out of its token when it starts. SeChangeNotifyPrivilege lets it pass
/// through folders it may not list. The validator needs no other.
pub const REQUIRED_PRIVILEGES: &str = "SeChangeNotifyPrivilege";

/// The Windows data folder's permissions, set by `install` (as SYSTEM in
/// the .msi). SYSTEM and the administrators (by SID, whatever the
/// language) have full control. The service's own account may change
/// everything in the folder, but on the folder itself it may only read and
/// add files and folders. It can't delete the folder, rename it, or put a
/// junction in its place, which SYSTEM's later steps would follow. Nothing
/// is inherited from %ProgramData%, which every user may read and add to.
///
/// `logs` is the one folder in it the service may not delete, so the
/// folder is never empty, and only an empty folder can be made a junction.
/// The administrators own it, so the service can't change that.
///
/// Each icacls gives the same result however often it runs (the .msi runs
/// `install` twice per install): the service's own entries go first
/// (`/remove`), including an older release's Modify on the folder itself,
/// which `/grant:r` alone would keep beside the new ones. Each acts on the
/// path itself (`/L`), never on what a link there points to. The folder is
/// checked again once the service can no longer rename it.
fn windows_data_dir_steps(o: &Options, p: &Probe, account_sid: &str) -> Vec<Step> {
    let logs = format!("{}\\logs", o.data_dir);
    let mut s = vec![
        unless_set(
            &o.data_dir,
            None,
            account_sid,
            run_step(&[
                "icacls",
                &o.data_dir,
                "/inheritance:r",
                "/remove:g",
                account_sid,
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
                &format!("{account_sid}:(RX,WD,AD)"),
                &format!("{account_sid}:(OI)(CI)(IO)M"),
                "/L",
                "/Q",
            ]),
        ),
        Step::CheckDataDir { path: o.data_dir.clone(), granted: true },
    ];
    if !p.logs_dir {
        s.push(Step::CreateDir { path: logs });
    }
    if !p.run_dir {
        s.push(Step::CreateDir { path: format!("{}\\run", o.data_dir) });
    }
    s.extend(guarded_steps(&o.data_dir, account_sid));
    s.push(Step::CheckGuarded { path: o.data_dir.clone() });
    s
}

/// [`Step::UnlessSet`] of `step` for the data folder `path`, or its folder
/// `name`.
fn unless_set(path: &str, name: Option<&str>, account: &str, step: Step) -> Step {
    Step::UnlessSet {
        path: path.to_string(),
        name: name.map(str::to_string),
        account: account.to_string(),
        step: Box::new(step),
    }
}

/// Whether the list of the data folder `f`, or of its folder `name` (`logs`
/// or `run`), is already the one `install` sets for the service `account`
/// (`*SID`): SYSTEM and the administrators full; the service read and add
/// on the folder itself, Modify on what is in it, nothing more; no deny (an
/// earlier release's on `logs`) and no other account that may change it.
/// Then the icacls that sets it, and passes it on down the whole tree, is
/// left out.
fn list_set(f: &DataFolder, name: Option<&str>, account: &str) -> bool {
    let svc = account.trim_start_matches('*');
    let list = match name {
        None => f.plain.then_some(&f.list),
        Some(n) => {
            f.inside.iter().find(|i| i.name.eq_ignore_ascii_case(n)).and_then(|i| i.guarded.as_ref()).map(|g| &g.list)
        }
    };
    let Some(Some(list)) = list else { return false };
    let (mut system, mut admins, mut service) = (false, false, Vec::new());
    for e in list {
        match e {
            Entry::Allow { sid, mask, inherit_only } if sid == svc => service.push((*mask, *inherit_only)),
            Entry::Allow { sid, mask: 0x1f_01ff, inherit_only: false } if sid == SYSTEM_SID => system = true,
            Entry::Allow { sid, mask: 0x1f_01ff, inherit_only: false } if sid == ADMINS_SID => admins = true,
            Entry::Allow { sid, .. } if sid == SYSTEM_SID || sid == ADMINS_SID => {}
            Entry::Allow { mask, .. } if mask & CHANGE == 0 => {}
            Entry::Allow { .. } | Entry::Deny | Entry::Unknown => return false,
        }
    }
    service.sort_unstable();
    system && admins && service == [(0x12_00af, false), (0x13_01bf, true)]
}

/// `logs` and `run` ([`GUARDED`]) set up as the data folder itself is:
/// owned by the administrators, with their own list (SYSTEM and the
/// administrators full; on the folder itself the service may read and add
/// files and folders, below it change everything), none of the data
/// folder's. So the service can't delete or rename them, nor change their
/// list. Then [`KEEP_FILE`] in each, which the service can't delete, so
/// neither is ever empty, and only an empty folder can be made a junction.
/// The same however often it runs: the service's entries, and the deny of
/// delete an earlier release put on `logs`, go first. Each icacls acts on
/// the path itself (`/L`); the file is made with no link followed below the
/// data folder. Whoever makes them (install, add-user) runs these.
fn guarded_steps(data_dir: &str, account_sid: &str) -> Vec<Step> {
    GUARDED
        .iter()
        .flat_map(|name| {
            let dir = format!("{data_dir}\\{name}");
            [
                run_step(&["icacls", &dir, "/setowner", "*S-1-5-32-544", "/L", "/Q"]),
                unless_set(
                    data_dir,
                    Some(name),
                    account_sid,
                    run_step(&[
                        "icacls",
                        &dir,
                        "/inheritance:r",
                        "/remove:g",
                        account_sid,
                        "/remove:d",
                        account_sid,
                        "/grant:r",
                        "*S-1-5-18:(OI)(CI)F",
                        "*S-1-5-32-544:(OI)(CI)F",
                        &format!("{account_sid}:(RX,WD,AD)"),
                        &format!("{account_sid}:(OI)(CI)(IO)M"),
                        "/L",
                        "/Q",
                    ]),
                ),
                Step::KeepFile { data_dir: data_dir.to_string(), name: (*name).to_string() },
            ]
        })
        .collect()
}

/// The intent machine's file effects and notes as steps, in its order; the
/// service manager's part (SetToStart, StartNow, Disable) is each plan's own.
fn file_steps(o: &Options, fx: &[IntentEffect]) -> Vec<Step> {
    fx.iter()
        .filter_map(|f| match *f {
            IntentEffect::WriteNew => {
                Some(Step::Write { path: data_file(o, NEW_FILE), contents: String::new(), mode: 0o600 })
            }
            IntentEffect::WriteStopped => {
                Some(Step::Write { path: data_file(o, STOPPED_FILE), contents: STOPPED_TEXT.into(), mode: 0o600 })
            }
            IntentEffect::RemoveNew => Some(Step::Remove { path: data_file(o, NEW_FILE) }),
            IntentEffect::RemoveStopped => Some(Step::Remove { path: data_file(o, STOPPED_FILE) }),
            IntentEffect::Note(intent::Note::NeedsInit) if fx.contains(&IntentEffect::Disable { hold: true }) => {
                Some(Step::Note(next_steps_note(o, true)))
            }
            IntentEffect::Note(n) => Some(Step::Note(note_words(o, n))),
            IntentEffect::SetToStart
            | IntentEffect::StartNow
            | IntentEffect::Disable { .. }
            | IntentEffect::Refuse(_) => None,
        })
        .collect()
}

/// Whether the holder's Stop is on file in `dir` ([`STOPPED_FILE`]): then
/// nothing but Start runs the validator.
pub fn holder_stop_on_file(dir: &Path) -> bool {
    let path = dir.join(STOPPED_FILE);
    intent::read(intent::Files { stopped: record_there(std::fs::symlink_metadata(&path), &path), new: false })
        == Intent::Stopped
}

/// Whether a look at the record found it, failing closed: anything but
/// "not found" counts as there.
fn record_there<T>(look: std::io::Result<T>, path: &Path) -> bool {
    match look {
        Ok(_) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => {
            tracing::warn!("{} could not be read ({e}); taken as the holder's Stop", path.display());
            true
        }
    }
}

/// What [`holder_stop_on_file`] found: no record, the record, or a record
/// it could not look at (taken as there), with why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Record {
    /// No `service-stopped`.
    Absent,
    /// The holder's Stop.
    Present,
    /// It could not be looked at: counted as there.
    Unreadable(String),
}

/// The record in `dir`, three ways.
pub fn stop_record(dir: &Path) -> Record {
    match std::fs::symlink_metadata(dir.join(STOPPED_FILE)) {
        Ok(_) => Record::Present,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Record::Absent,
        Err(e) => Record::Unreadable(e.to_string()),
    }
}

/// What the holder reads when a start ran nothing because they stopped it.
pub const HOLDER_STOPPED_WORDS: &str =
    "Stopped by you. The validator runs again when you start it: Start in the app, or validator service start.";

/// [`HOLDER_STOPPED_WORDS`] for a run systemd or the Mac daemon started,
/// whose `validator service start` needs sudo.
pub const HOLDER_STOPPED_SUDO: &str =
    "Stopped by you. The validator runs again when you start it: Start in the app, or sudo validator service start.";

/// [`HOLDER_STOPPED_WORDS`] for a run the Mac app's own agent started:
/// `validator service` acts on the system daemon, not the app's agent.
pub const HOLDER_STOPPED_AGENT: &str = "Stopped by you. Press Start in the app to run it again.";

/// The first sentence of every one of them, which readers match.
pub const HOLDER_STOPPED_MARK: &str = "Stopped by you.";

/// The words for a run that waits under the holder's Stop, by who started
/// it (the twelfth review: each names the Start that works there).
pub fn holder_stopped_words(mac_agent: bool, windows: bool) -> &'static str {
    match (mac_agent, windows) {
        (true, _) => HOLDER_STOPPED_AGENT,
        (false, true) => HOLDER_STOPPED_WORDS,
        (false, false) => HOLDER_STOPPED_SUDO,
    }
}

/// Why the Windows service's start runs nothing in `dir`: the holder's
/// Stop on file, or no `config.toml` (a run that can only fail, then be
/// started again every 5 minutes for ever). With the service-specific
/// code the service stops with: 0, a clean stop with no recovery restarts
/// (the holder's Stop on file, no `config.toml`); 1 for a record that
/// couldn't be looked at, a failure Windows' recovery tries again (the
/// holder's real Stop is Disabled, which Windows never starts).
// Only the Windows service's wrapper runs this; its tests run everywhere.
#[cfg(any(windows, test))]
pub fn not_started(dir: &Path) -> Option<(String, u32)> {
    let why = nothing_to_run_words(dir)?;
    let code = u32::from(matches!(stop_record(dir), Record::Unreadable(_)));
    Some((why, code))
}

// Only the Windows service's wrapper runs this; its tests run everywhere.
#[cfg(any(windows, test))]
fn nothing_to_run_words(dir: &Path) -> Option<String> {
    if let Record::Unreadable(e) = stop_record(dir) {
        Some(format!("{} could not be read ({e}), so it counts as the holder's Stop", dir.join(STOPPED_FILE).display()))
    } else if holder_stop_on_file(dir) {
        Some(HOLDER_STOPPED_WORDS.into())
    } else if !dir.join("config.toml").is_file() {
        Some(format!("{} holds no config.toml yet; set it up with validator init", dir.display()))
    } else {
        None
    }
}

/// A Windows service's own SID (its virtual account, `NT SERVICE\NAME`):
/// `S-1-5-80-` and the SHA-1 of the name in capitals, UTF-16LE, read as
/// five little-endian numbers. What `sc showsid NAME` prints, in every
/// language.
pub fn service_sid(name: &str) -> String {
    use sha1::Digest as _;
    let utf16: Vec<u8> = name.to_uppercase().encode_utf16().flat_map(u16::to_le_bytes).collect();
    let digest = sha1::Sha1::digest(&utf16);
    let parts: Vec<String> =
        digest.chunks_exact(4).map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]).to_string()).collect();
    format!("S-1-5-80-{}", parts.join("-"))
}

/// `validator service record-stop|clear-stop --data-dir DIR`: the holder's
/// Stop put on file in DIR, or taken off it, as the intent machine's Stop
/// and Start do, and nothing else. The Mac app's own agent has no
/// `validator service`; the app runs these beside `launchctl` (crates/app,
/// control.rs), so its Stop holds the same way as every other.
fn record(parsed: &cli::Parsed, stop: bool) -> ExitCode {
    let word = if stop { "record-stop" } else { "clear-stop" };
    let Some(dir) = parsed.get("--data-dir") else {
        eprintln!("validator service {word}: --data-dir is needed");
        return ExitCode::from(cli::exit::USAGE);
    };
    match record_in(Path::new(dir), stop) {
        Ok(()) => ExitCode::SUCCESS,
        // The Mac app shows these words as they are.
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(cli::exit::FAILED)
        }
    }
}

/// `validator service firewall --data-dir DIR` (Windows, rc.27): Settings ›
/// Access's rule in Windows Firewall made to match what the node wrote in
/// DIR (crate::firewall). The automatic updater's task runs it as SYSTEM
/// before install-ready, at boot and every 15 minutes (updater_task_xml):
/// the service's own account can't change the firewall. It exits 0
/// whatever came of it (only a missing --data-dir, which the task always
/// gives, is a usage error): Task Scheduler can stop a task at a failed
/// action, and the updater's install-ready comes next. What went wrong is
/// its line, and in firewall.json for the page.
fn firewall(parsed: &cli::Parsed) -> ExitCode {
    let Some(dir) = parsed.get("--data-dir") else {
        eprintln!("validator service firewall: --data-dir is needed");
        return ExitCode::from(cli::exit::USAGE);
    };
    // Task Scheduler keeps nothing a task prints: a change or a failure
    // also goes in the updater's log, once its folder passed its check
    // (crate::firewall::run).
    println!("validator service firewall: {}", firewall_line(Path::new(dir)));
    ExitCode::SUCCESS
}

/// What [`firewall`] did for the data folder `dir`, in a line.
#[cfg(windows)]
fn firewall_line(dir: &Path) -> String {
    // As SYSTEM in folders other accounts may make: no link they made is
    // followed (run() sets it too before any action but `run`).
    trust_only_admins_links();
    if RealSystem.elevated_admin() == Some(false) {
        return "needs PowerShell opened as administrator; nothing changed".into();
    }
    crate::firewall::run(dir, service_program().as_deref(), Path::new(&windows_updater_dir()))
}

/// See the Windows one: elsewhere there is no rule to make.
#[cfg(not(windows))]
fn firewall_line(dir: &Path) -> String {
    format!("Windows Firewall is Windows' alone; nothing changed for {}", dir.display())
}

/// The program the validator's Windows service runs, as the automatic
/// updater finds it: its command line at the Service Control Manager, when
/// that is the .msi's validator.exe (`crate::updater::windows::msi_program`),
/// wherever it was installed. Settings › Access's firewall rule lets the
/// local network reach this program alone (crate::firewall). None without
/// such a service, or when its configuration can't be read.
#[cfg(windows)]
fn service_program() -> Option<std::path::PathBuf> {
    let line = scm::query(SERVICE_NAME).ok()??.config?.command_line;
    crate::updater::windows::msi_program(&line)
}

/// [`record`]'s files in `dir`, by the intent machine's Stop or Start.
pub(crate) fn record_in(dir: &Path, stop: bool) -> Result<(), String> {
    let files = intent::Files { stopped: holder_stop_on_file(dir), new: dir.join(NEW_FILE).exists() };
    let event = if stop {
        IntentEvent::Stop { installed: true }
    } else {
        IntentEvent::Start { configured: dir.join("config.toml").is_file() }
    };
    let (_, fx) = intent::step(intent::read(files), event);
    for f in fx {
        let done = match f {
            IntentEffect::WriteStopped => {
                crate::common::write_file(&dir.join(STOPPED_FILE), STOPPED_TEXT.as_bytes(), true)
            }
            IntentEffect::RemoveStopped => remove_if_there(&dir.join(STOPPED_FILE)),
            IntentEffect::RemoveNew => remove_if_there(&dir.join(NEW_FILE)),
            IntentEffect::Refuse(_) => {
                return Err(format!(
                    "This validator isn't set up yet ({} holds no configuration), so it can't start. Quit the app \
                     and open it again to finish setting it up.",
                    dir.display()
                ))
            }
            _ => Ok(()),
        };
        done.map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    Ok(())
}

fn remove_if_there(p: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(p) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// The holder's intent as the probe found its files.
fn intent_of(p: &Probe) -> Intent {
    intent::read(intent::Files { stopped: p.stopped_file, new: p.new_file })
}

/// rc.7's Stop, kept only in the service manager: set not to start, not
/// running, and no file says otherwise.
fn legacy_stop(p: &Probe) -> bool {
    p.service_exists && p.set_not_to_start && !p.new_file && !p.stopped_file
}

/// A note of the intent machine, in words.
fn note_words(o: &Options, n: intent::Note) -> String {
    match n {
        intent::Note::Started => started_note(o),
        intent::Note::StaysStopped => stopped_note(o),
        intent::Note::NeedsInit => next_steps_note(o, false),
        intent::Note::Stopped => STOPPED_WORDS.into(),
        intent::Note::NothingToStop => format!("No {SERVICE_NAME} service is installed; nothing to stop."),
    }
}

/// What `stop` says once the validator is stopped.
const STOPPED_WORDS: &str = "Stopped: the validator signs nothing, and it stays stopped, after a restart too, until \
     `validator service start`. To stop signing for a while and keep it running, use `validator pause` instead.";

/// A file in the data directory.
fn data_file(o: &Options, name: &str) -> String {
    let sep = if o.platform == Platform::Windows { '\\' } else { '/' };
    format!("{}{sep}{name}", o.data_dir.trim_end_matches(['/', '\\']))
}

/// B143: what `install` says when it leaves a stopped validator stopped.
fn stopped_note(o: &Options) -> String {
    let start = match o.platform {
        Platform::Windows => "validator service start",
        _ => "sudo validator service start",
    };
    format!(
        "The validator stays stopped, as it was left: it signs nothing, after a restart too, until you start it \
         again: {start} (or Start in the app). {} says so.",
        data_file(o, STOPPED_FILE)
    )
}

/// How to run a command as the service account, for the notes.
fn as_service(o: &Options, command: &str) -> String {
    match o.platform {
        Platform::Linux | Platform::MacOs => {
            let dir = if o.data_dir.contains(' ') { format!("\"{}\"", o.data_dir) } else { o.data_dir.clone() };
            format!("sudo -u {} validator {command} --data-dir {dir}", o.user)
        }
        Platform::Windows => format!("validator {command} --data-dir \"{}\"", o.data_dir),
    }
}

fn next_steps_note(o: &Options, held: bool) -> String {
    let mut n = format!(
        "The service is installed but not started: {} holds no config.toml yet. Next{}:\n",
        o.data_dir,
        if o.platform == Platform::Windows { ", in this Administrator PowerShell" } else { "" }
    );
    let _ = writeln!(n, "  1. {}", as_service(o, "init"));
    let _ = writeln!(n, "  2. {}", as_service(o, "keygen"));
    let again = match o.platform {
        Platform::Windows => "validator service install",
        _ => "sudo validator service install",
    };
    let custom = if o.data_dir == o.platform.default_data_dir(std::env::var("ProgramData").ok().as_deref()) {
        String::new()
    } else {
        format!(" --data-dir {}", o.data_dir)
    };
    if held {
        let _ = writeln!(n, "  3. {again}{custom}   (again: it stays stopped, as you left it, until you start it)");
    } else {
        let _ = writeln!(n, "  3. {again}{custom}   (again: this time it starts the service)");
    }
    let _ = write!(n, "Then authorize the key with your wallet ({GUIDE}).");
    n
}

/// Whether a validator holds the lock of the data directory now.
fn running_beside(o: &Options) -> bool {
    let data = node_api::DataDir::new(std::path::PathBuf::from(&o.data_dir));
    data.lock().exists() && crate::run::probe_lock(&data).is_err()
}

fn running_note(o: &Options) -> String {
    format!(
        "Note: a validator is running on {} now. One validator runs per data directory: stop that one (Ctrl-C \
         in its terminal) before the service starts, or the service waits until it stops.",
        o.data_dir
    )
}

fn started_note(o: &Options) -> String {
    let logs = match o.platform {
        Platform::Linux => format!("journalctl -u {SERVICE_NAME} -f"),
        Platform::MacOs => format!("tail -f \"{}/logs/validator.log\"", o.data_dir),
        Platform::Windows => format!("Get-Content \"{}\\logs\\validator.log\" -Wait", o.data_dir),
    };
    format!(
        "The service is enabled and started; it starts with the machine.\n  status: {}\n  logs:   {logs}",
        as_service(o, "status")
    )
}

/// The steps of `uninstall`; none when nothing is installed.
pub fn plan_uninstall(o: &Options, p: &Probe) -> Vec<Step> {
    if !p.service_exists {
        return vec![Step::Note(format!("No {SERVICE_NAME} service is installed; nothing to do."))];
    }
    let mut s = Vec::new();
    let kept = match o.platform {
        Platform::Linux => {
            s.push(run_any(&["systemctl", "disable", "--now", SERVICE_NAME]));
            s.push(Step::Remove { path: Platform::Linux.service_file().unwrap_or_default() });
            s.push(run_step(&["systemctl", "daemon-reload"]));
            s.push(run_any(&["systemctl", "reset-failed", SERVICE_NAME]));
            format!("The account {} was kept (remove it with: sudo userdel {}).", o.user, o.user)
        }
        Platform::MacOs => {
            let target = format!("system/{LAUNCHD_LABEL}");
            s.push(run_any(&["launchctl", "bootout", &target]));
            s.push(Step::WaitUnloaded);
            s.push(Step::Remove { path: Platform::MacOs.service_file().unwrap_or_default() });
            s.push(run_any(&["launchctl", "enable", &target]));
            format!(
                "The account {} was kept (remove it with: sudo dscl . -delete /Users/{} and sudo dscl . -delete /Groups/{}).",
                o.user, o.user, o.user
            )
        }
        Platform::Windows => {
            s.push(run_any(&["sc.exe", "stop", SERVICE_NAME]));
            s.push(Step::WaitStopped);
            s.push(run_step(&["sc.exe", "delete", SERVICE_NAME]));
            s.extend(plan_remove_updater());
            String::new()
        }
    };
    s.push(Step::Note(format!(
        "The service was removed. The data directory {} was kept: it holds the keys and the signer state. \
         Delete it only after revoking the grant, or keep it to install again. {kept}",
        o.data_dir
    )));
    s
}

/// The steps of `stop`: the service stops and stays stopped, after a
/// restart too, until `start`.
pub fn plan_stop(o: &Options, p: &Probe) -> Vec<Step> {
    let (_, fx) = intent::step(intent_of(p), IntentEvent::Stop { installed: p.service_exists });
    let manager = |e: IntentEffect| match (e, o.platform) {
        (IntentEffect::Disable { .. }, Platform::Linux) => {
            vec![run_step(&["systemctl", "disable", "--now", SERVICE_NAME])]
        }
        (IntentEffect::Disable { .. }, Platform::MacOs) => {
            let target = format!("system/{LAUNCHD_LABEL}");
            // Exit 3 or 113 when it is not loaded: already stopped. Then
            // until launchd has let it go: a start right after would meet
            // the old daemon.
            vec![
                run_step(&["launchctl", "disable", &target]),
                run_any(&["launchctl", "bootout", &target]),
                Step::WaitUnloaded,
            ]
        }
        (IntentEffect::Disable { .. }, Platform::Windows) => vec![
            run_step(&["sc.exe", "config", SERVICE_NAME, "start=", "disabled"]),
            // Disabled: Windows refuses every start until Start. 1062: already stopped.
            run_any(&["sc.exe", "stop", SERVICE_NAME]),
            Step::WaitStopped,
        ],
        _ => Vec::new(),
    };
    // A data folder that isn't used: the service still stops and stays
    // set not to start, but nothing is written in that folder.
    if let Some(why) = &p.data_dir_refusal {
        let mut s = vec![Step::Note(format!("{why}. The Stop is kept only in the service's own setting."))];
        if p.service_exists {
            s.extend(fx.iter().filter(|f| file_steps(o, std::slice::from_ref(f)).is_empty()).flat_map(|f| manager(*f)));
        }
        return s;
    }
    if !p.service_exists {
        return file_steps(o, &fx);
    }
    // B143: on file first (the machine's order), so every install and
    // upgrade after this leaves it stopped, even when stopping fails.
    in_order(o, &fx, manager)
}

/// The steps of `start`: the service starts, and starts with the machine
/// again.
///
/// # Errors
///
/// No service is installed, or its data directory holds no `config.toml`.
pub fn plan_start(o: &Options, p: &Probe) -> Result<Vec<Step>, String> {
    if !p.service_exists {
        return Err(format!("no {SERVICE_NAME} service is installed; install it first: validator service install"));
    }
    if let Some(why) = &p.data_dir_refusal {
        return Err(why.clone());
    }
    let configured =
        !matches!(p.data_dir, DirState::Missing | DirState::Empty | DirState::Unfinished | DirState::Other);
    let (_, fx) = intent::step(intent_of(p), IntentEvent::Start { configured });
    if fx.contains(&IntentEffect::Refuse(intent::Refusal::NotConfigured)) {
        return Err(format!(
            "{} holds no config.toml; set it up first ({}), then run `validator service install` again",
            o.data_dir,
            // rc.26: init's own default, auto, as the install's next steps
            // give it (a cloud server gets data-center mode).
            as_service(o, "init")
        ));
    }
    // B143, in the machine's order: set to start, the Stop off file, then
    // started. Half way, either the Stop holds (still on file) or the
    // service is set to start: never set not to start with no file.
    Ok(in_order(o, &fx, |e| start_steps(o, e)))
}

/// The service manager's part of starting: set to start with the machine,
/// or started now.
fn start_steps(o: &Options, e: IntentEffect) -> Vec<Step> {
    let target = format!("system/{LAUNCHD_LABEL}");
    match (e, o.platform) {
        (IntentEffect::SetToStart, Platform::Linux) => vec![run_step(&["systemctl", "enable", SERVICE_NAME])],
        (IntentEffect::StartNow, Platform::Linux) => vec![run_step(&["systemctl", "start", SERVICE_NAME])],
        (IntentEffect::SetToStart, Platform::MacOs) => vec![run_step(&["launchctl", "enable", &target])],
        (IntentEffect::StartNow, Platform::MacOs) => {
            let plist = Platform::MacOs.service_file().unwrap_or_default();
            // Fails when it is already loaded; kickstart then checks it runs.
            vec![
                run_any(&["launchctl", "bootstrap", "system", &plist]),
                run_retry(&["launchctl", "kickstart", &target], 5),
            ]
        }
        (IntentEffect::SetToStart, Platform::Windows) => {
            vec![run_step(&["sc.exe", "config", SERVICE_NAME, "start=", "delayed-auto"])]
        }
        // 1056: already running.
        (IntentEffect::StartNow, Platform::Windows) => vec![Step::Run {
            argv: ["sc.exe", "start", SERVICE_NAME].iter().map(|a| a.to_string()).collect(),
            ok: vec![0, 1056],
            tries: 1,
        }],
        _ => Vec::new(),
    }
}

/// The machine's effects as steps, in its order: the files and notes as
/// [`file_steps`] writes them, the service manager's part from `manager`.
fn in_order(o: &Options, fx: &[IntentEffect], manager: impl Fn(IntentEffect) -> Vec<Step>) -> Vec<Step> {
    let mut s = Vec::new();
    for f in fx {
        let files = file_steps(o, std::slice::from_ref(f));
        if files.is_empty() {
            s.extend(manager(*f));
        } else {
            s.extend(files);
        }
    }
    s
}

/// A Windows user's SID (B136): a local or Active Directory account,
/// `S-1-5-21-` and four numbers, the last (the RID) 500 (Administrator) or
/// 1000 and up; or a Microsoft Entra ID account, `S-1-12-1-` and four
/// numbers. That leaves out every built-in group and service (Everyone
/// S-1-1-0, Users S-1-5-32-545, SYSTEM S-1-5-18, Authenticated Users
/// S-1-5-11, NT SERVICE\..., the domain's own groups below 1000).
pub fn check_sid(sid: &str) -> Result<(), String> {
    let n: Vec<&str> = sid.split('-').collect();
    let numbers = |from: usize| {
        n.len() > from
            && n[from..].iter().all(|p| !p.is_empty() && p.len() <= 10 && p.bytes().all(|b| b.is_ascii_digit()))
    };
    let rid = n.last().and_then(|r| r.parse::<u64>().ok()).unwrap_or(0);
    let user = n.first() == Some(&"S")
        && n.get(1) == Some(&"1")
        && ((n.get(2) == Some(&"5")
            && n.get(3) == Some(&"21")
            && n.len() == 8
            && numbers(4)
            && (rid == 500 || rid >= 1000))
            || (n.get(2) == Some(&"12") && n.get(3) == Some(&"1") && n.len() == 8 && numbers(4)));
    if user {
        Ok(())
    } else {
        Err(format!("{sid} is not a Windows user's SID (S-1-5-21-...; `whoami /user` shows yours)"))
    }
}

/// `validator service add-user` (B136): lets one more Windows user open
/// this computer's validator, as the .msi lets the user who installed it.
/// Read access to the data directory itself (not what is in it), and to
/// `run\` (the running validator's address and token) and `logs\` and
/// everything in them; the folders are made first if missing. Nothing
/// else: the keys and the signer state stay the service's alone.
pub fn plan_add_user(o: &Options, sid: &str) -> Vec<Step> {
    let d = o.data_dir.as_str();
    let (run, logs) = (format!("{d}\\run"), format!("{d}\\logs"));
    let (root, tree) = (format!("*{sid}:(RX)"), format!("*{sid}:(OI)(CI)(RX)"));
    vec![
        Step::CreateDir { path: run.clone() },
        Step::CreateDir { path: logs.clone() },
        run_step(&["icacls", d, "/grant", &root, "/L", "/Q"]),
        run_step(&["icacls", &run, "/grant", &tree, "/L", "/Q"]),
        run_step(&["icacls", &logs, "/grant", &tree, "/L", "/Q"]),
    ]
    .into_iter()
    .chain(guarded_steps(d, &format!("*{}", service_sid(SERVICE_NAME))))
    .collect()
}

/// The Windows user `validator service add-user` names, by SID or by name:
/// its SID and DOMAIN\name, as Windows resolves them, and a user's SID
/// ([`check_sid`]).
fn add_user_account(sid: Option<&str>, name: Option<&str>) -> Result<(String, String), String> {
    let given = match (sid, name) {
        (Some(s), None) => {
            check_sid(s)?;
            s
        }
        (None, Some(n)) if !n.trim().is_empty() && !n.contains(['"', '*', '\0', '\n', '\r']) => n.trim(),
        (None, Some(n)) => return Err(format!("{n:?} is not a Windows user's name")),
        _ => return Err("give the Windows user: --sid SID (`whoami /user` shows it) or --name NAME".into()),
    };
    let (found_sid, who) = lookup_account(given)?;
    check_sid(&found_sid)?;
    Ok((found_sid, who))
}

/// PowerShell, given a SID or an account name in `$x`: the SID, `|`, and
/// DOMAIN\name (.NET's SecurityIdentifier and NTAccount, as Windows maps
/// them).
const LOOKUP_ACCOUNT: &str = "$ErrorActionPreference = 'Stop'; \
    if ($x -like 'S-1-*') { $s = New-Object System.Security.Principal.SecurityIdentifier($x) } \
    else { $s = (New-Object System.Security.Principal.NTAccount($x)).Translate([System.Security.Principal.SecurityIdentifier]) }; \
    $n = $s.Translate([System.Security.Principal.NTAccount]).Value; \
    [Console]::Out.Write($s.Value + '|' + $n)";

/// The account `given` names, through [`LOOKUP_ACCOUNT`]; the value goes in
/// as a quoted literal of an encoded command, so it is never parsed as code.
fn lookup_account(given: &str) -> Result<(String, String), String> {
    let script = format!("$x = '{}'; {LOOKUP_ACCOUNT}", given.replace('\'', "''"));
    let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let argv: Vec<String> =
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", &crate::common::base64(&utf16)]
            .iter()
            .map(|s| s.to_string())
            .collect();
    let (code, out, _) = run_bounded(&argv, std::time::Duration::from_secs(60))?;
    match out.trim().split_once('|') {
        Some((sid, who)) if code == 0 && !who.is_empty() => Ok((sid.to_string(), who.to_string())),
        _ => Err(format!("this computer knows no Windows user {given}")),
    }
}

/// `validator service add-user --sid SID|--name NAME [--data-dir DIR] [--dry-run]`.
fn add_user(parsed: &cli::Parsed) -> ExitCode {
    if Platform::current() != Some(Platform::Windows) {
        eprintln!(
            "validator service add-user: this is for the Windows service; on Linux and macOS the service's folder \
             is its own account's, and `validator open` asks for your password"
        );
        return ExitCode::from(cli::exit::FAILED);
    }
    let data_dir = parsed.get("--data-dir").map(absolute);
    let o = default_binary(Platform::Windows)
        .and_then(|exe| options(Platform::Windows, data_dir.as_deref(), None, None, &exe));
    let o = match o {
        Ok(o) => o,
        Err(e) => {
            eprintln!("validator service add-user: {e}");
            return ExitCode::from(cli::exit::USAGE);
        }
    };
    let (sid, who) = match add_user_account(parsed.get("--sid"), parsed.get("--name")) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("validator service add-user: {e}");
            return ExitCode::from(cli::exit::USAGE);
        }
    };
    if !Path::new(&o.data_dir).join("config.toml").is_file() {
        eprintln!(
            "validator service add-user: {} holds no validator (no config.toml); install 6529 Validator first",
            o.data_dir
        );
        return ExitCode::from(cli::exit::FAILED);
    }
    let steps = plan_add_user(&o, &sid);
    if parsed.has("--dry-run") {
        print!("{}", dry_run(&o, "add-user", &steps));
        return ExitCode::SUCCESS;
    }
    // SYSTEM and administrators grant rights in it: never through a link.
    #[cfg(windows)]
    if let Err(e) = check_data_dir(&o.data_dir) {
        eprintln!("validator service add-user: {e}");
        return ExitCode::from(cli::exit::FAILED);
    }
    let mut out = format!("validator service add-user, {who} ({sid}):\n");
    let result = execute(&steps, &mut RealSystem, &mut out);
    print!("{out}");
    match result {
        Ok(()) => {
            println!("{who} may now open this computer's validator: the app, `validator open` and `validator status`.");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("validator service add-user: {e}");
            ExitCode::from(cli::exit::FAILED)
        }
    }
}

/// The steps of `restart`: the service stops (waiting until it has, on
/// Windows), then starts, and starts with the machine again. A stopped
/// one just starts. Nothing makes it stay stopped in between, so a start
/// that fails leaves it set to start with the machine, as before.
///
/// # Errors
///
/// As [`plan_start`].
pub fn plan_restart(o: &Options, p: &Probe) -> Result<Vec<Step>, String> {
    let start = plan_start(o, p)?;
    let mut s = Vec::new();
    match o.platform {
        Platform::Linux => {
            // One restart: systemd stops a running unit and starts it.
            let (_, fx) = intent::step(intent_of(p), IntentEvent::Restart { configured: true });
            return Ok(in_order(o, &fx, |e| match e {
                IntentEffect::SetToStart => vec![run_step(&["systemctl", "enable", SERVICE_NAME])],
                IntentEffect::StartNow => vec![run_step(&["systemctl", "restart", SERVICE_NAME])],
                _ => Vec::new(),
            }));
        }
        Platform::MacOs => {
            let target = format!("system/{LAUNCHD_LABEL}");
            let plist = Platform::MacOs.service_file().unwrap_or_default();
            // Set to start before it is stopped: a cut in between leaves no
            // service set not to start with no file.
            s.push(run_step(&["launchctl", "enable", &target]));
            // Exit 3 or 113 when it is not loaded: already stopped.
            s.push(run_any(&["launchctl", "bootout", &target]));
            // Then the start, its bootstrap required: launchd refuses it
            // until it has let the old daemon go, and a restart that loads
            // no file fails, rather than leaving the old daemon, or none, in
            // its place ([`MAC_RELOAD_TRIES`]).
            let (_, fx) = intent::step(intent_of(p), IntentEvent::Restart { configured: true });
            s.extend(in_order(o, &fx, |e| match e {
                IntentEffect::StartNow => vec![
                    run_retry(&["launchctl", "bootstrap", "system", &plist], MAC_RELOAD_TRIES),
                    run_retry(&["launchctl", "kickstart", &target], 5),
                ],
                other => start_steps(o, other),
            }));
            return Ok(s);
        }
        Platform::Windows => {
            s.push(run_step(&["sc.exe", "config", SERVICE_NAME, "start=", "delayed-auto"]));
            // 1062 when it is not running: already stopped.
            s.push(run_any(&["sc.exe", "stop", SERVICE_NAME]));
            s.push(Step::WaitStopped);
        }
    }
    s.extend(start);
    Ok(s)
}

// ---------------------------------------------------------------------------
// Status

/// What the service manager says.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServiceState {
    /// It is installed.
    pub installed: bool,
    /// It is running.
    pub running: bool,
    /// It starts with the machine.
    pub enabled: Option<bool>,
    /// The manager's words for its state.
    pub state: String,
    /// The process ID.
    pub pid: Option<u32>,
    /// The last exit code.
    pub last_exit: Option<i64>,
    /// It starts with the machine a little after the others (Windows'
    /// delayed automatic start).
    pub delayed: bool,
}

/// `systemctl show -p ...` output.
pub fn parse_systemctl_show(out: &str) -> ServiceState {
    let get = |k: &str| out.lines().find_map(|l| l.strip_prefix(k).and_then(|r| r.strip_prefix('='))).unwrap_or("");
    let active = get("ActiveState");
    let sub = get("SubState");
    let load = get("LoadState");
    ServiceState {
        installed: !load.is_empty() && load != "not-found",
        running: active == "active",
        enabled: match get("UnitFileState") {
            "" => None,
            s => Some(s == "enabled"),
        },
        state: if sub.is_empty() { active.to_string() } else { format!("{active} ({sub})") },
        pid: get("MainPID").parse().ok().filter(|p| *p != 0),
        last_exit: get("ExecMainStatus").parse().ok(),
        delayed: false,
    }
}

/// `launchctl print system/<label>` output.
pub fn parse_launchctl_print(out: &str) -> ServiceState {
    let get = |k: &str| {
        out.lines().find_map(|l| l.trim().strip_prefix(k).and_then(|r| r.trim_start().strip_prefix('=')).map(str::trim))
    };
    let state = get("state").unwrap_or("").to_string();
    ServiceState {
        installed: true,
        running: state == "running",
        enabled: None,
        pid: get("pid").and_then(|p| p.parse().ok()),
        last_exit: get("last exit code")
            .and_then(|c| c.split(|ch: char| !(ch.is_ascii_digit() || ch == '-')).next())
            .and_then(|c| c.parse().ok()),
        state,
        delayed: false,
    }
}

/// A Windows service's state, as the Service Control Manager reports it
/// (`SERVICE_STOPPED` 1 to `SERVICE_PAUSED` 7): a number, the same in every
/// language. Never sc.exe's words: Windows translates its labels, and its
/// console code page garbles them (a first install on a Windows in Spanish
/// failed on "ESTADO").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum WinState {
    /// 1.
    Stopped,
    /// 2.
    StartPending,
    /// 3.
    StopPending,
    /// 4.
    Running,
    /// 5.
    ContinuePending,
    /// 6.
    PausePending,
    /// 7.
    Paused,
}

impl WinState {
    /// Windows' own name for it, for `validator service status`.
    pub fn word(self) -> &'static str {
        match self {
            WinState::Stopped => "STOPPED",
            WinState::StartPending => "START_PENDING",
            WinState::StopPending => "STOP_PENDING",
            WinState::Running => "RUNNING",
            WinState::ContinuePending => "CONTINUE_PENDING",
            WinState::PausePending => "PAUSE_PENDING",
            WinState::Paused => "PAUSED",
        }
    }
}

/// How a Windows service starts (`QueryServiceConfig`'s start type, and
/// for an automatic one the delayed flag, from the service's registry
/// key).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub enum WinStart {
    /// A driver, at boot.
    Boot,
    /// A driver, at kernel start.
    System,
    /// With the machine; `delayed`: a little after the others.
    Auto {
        /// Delayed automatic start.
        delayed: bool,
    },
    /// By hand (Manual).
    Demand,
    /// Never: Windows refuses every start.
    Disabled,
}

/// A Windows service's configuration, as the Service Control Manager
/// reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct WinConfig {
    /// How it starts.
    pub start: WinStart,
    /// Its command line (`lpBinaryPathName`): the program, quoted, and its
    /// arguments, as the install wrote them.
    pub command_line: String,
}

/// The validator's Windows service, as the Service Control Manager reports
/// it (`QueryServiceStatusEx`, `QueryServiceConfig`; the delayed flag from
/// the service's registry key).
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(not(windows), allow(dead_code))]
pub struct WinService {
    /// Its state.
    pub state: WinState,
    /// Its process, while it has one.
    pub pid: Option<u32>,
    /// Its Win32 exit code: 1066 (`ERROR_SERVICE_SPECIFIC_ERROR`) when
    /// `service_exit` holds the program's own, 1077 when it hasn't run
    /// since the machine started.
    pub win32_exit: u32,
    /// The service's own exit code, with 1066.
    pub service_exit: u32,
    /// Its configuration; None when this account may read its status but
    /// not its configuration.
    pub config: Option<WinConfig>,
}

/// The program a service's command line runs: the quoted path, or
/// everything up to `.exe` when it isn't quoted. The install's own words,
/// not Windows'.
pub fn program_of(command_line: &str) -> Option<String> {
    let c = command_line.trim();
    let path = match c.strip_prefix('"') {
        Some(rest) => rest.split('"').next()?,
        None => {
            let end = c.to_ascii_lowercase().find(".exe")? + 4;
            &c[..end]
        }
    };
    (!path.is_empty()).then(|| path.to_string())
}

/// [`ServiceState`] from the Service Control Manager's answer.
pub fn service_state_of(s: &WinService) -> ServiceState {
    ServiceState {
        installed: true,
        running: s.state == WinState::Running,
        enabled: s.config.as_ref().map(|c| matches!(c.start, WinStart::Auto { .. })),
        delayed: s.config.as_ref().is_some_and(|c| c.start == WinStart::Auto { delayed: true }),
        state: s.state.word().to_string(),
        pid: s.pid.filter(|p| *p != 0),
        // 1066: the program's own exit code is the service's. 1077: never
        // started since the machine did, which is no exit at all.
        last_exit: match s.win32_exit {
            1066 => Some(i64::from(s.service_exit)),
            0 | 1077 => None,
            c => Some(i64::from(c)),
        },
    }
}

/// The Service Control Manager, through Windows' own API: typed numbers,
/// never a program's translated words.
#[cfg(windows)]
mod scm {
    use super::{WinConfig, WinService, WinStart, WinState};
    use windows_service::service::{ServiceAccess, ServiceExitCode, ServiceStartType, ServiceState};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};

    /// The OS error behind a windows-service error.
    fn os_error(e: &windows_service::Error) -> Option<i32> {
        match e {
            windows_service::Error::Winapi(io) => io.raw_os_error(),
            _ => None,
        }
    }

    /// Windows' own words for an error, with its number ("Access is
    /// denied. (os error 5)"), not windows-service's "IO error in winapi
    /// call".
    fn why(e: &windows_service::Error) -> String {
        match e {
            windows_service::Error::Winapi(io) => io.to_string(),
            other => other.to_string(),
        }
    }

    /// `name` as the Service Control Manager reports it, opened with the
    /// least access: to connect, then to query its status and its
    /// configuration, which every user may; only its status when this
    /// account may not read the configuration. `Ok(None)`: Windows says it
    /// does not exist (1060).
    pub(super) fn query(name: &str) -> Result<Option<WinService>, String> {
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(|e| format!("the Service Control Manager: {}", why(&e)))?;
        let (service, with_config) = match manager
            .open_service(name, ServiceAccess::QUERY_STATUS | ServiceAccess::QUERY_CONFIG)
        {
            Ok(s) => (s, true),
            Err(e) if os_error(&e) == Some(1060) => return Ok(None),
            Err(e) if os_error(&e) == Some(5) => (
                manager.open_service(name, ServiceAccess::QUERY_STATUS).map_err(|e| format!("{name}: {}", why(&e)))?,
                false,
            ),
            Err(e) => return Err(format!("{name}: {}", why(&e))),
        };
        let status = service.query_status().map_err(|e| format!("{name}'s status: {}", why(&e)))?;
        let state = match status.current_state {
            ServiceState::Stopped => WinState::Stopped,
            ServiceState::StartPending => WinState::StartPending,
            ServiceState::StopPending => WinState::StopPending,
            ServiceState::Running => WinState::Running,
            ServiceState::ContinuePending => WinState::ContinuePending,
            ServiceState::PausePending => WinState::PausePending,
            ServiceState::Paused => WinState::Paused,
        };
        let (win32_exit, service_exit) = match status.exit_code {
            ServiceExitCode::Win32(c) => (c, 0),
            ServiceExitCode::ServiceSpecific(c) => (1066, c),
        };
        // A configuration that can't be read is None: every reader takes
        // that as "no older Stop", and the state still counts.
        let config = with_config.then(|| service.query_config().ok()).flatten().map(|c| {
            let start = match c.start_type {
                ServiceStartType::BootStart => WinStart::Boot,
                ServiceStartType::SystemStart => WinStart::System,
                ServiceStartType::AutoStart => WinStart::Auto { delayed: delayed_auto_start(name) },
                ServiceStartType::OnDemand => WinStart::Demand,
                ServiceStartType::Disabled => WinStart::Disabled,
            };
            WinConfig { start, command_line: c.executable_path.to_string_lossy().into_owned() }
        });
        Ok(Some(WinService { state, pid: status.process_id, win32_exit, service_exit, config }))
    }

    /// The delayed automatic start flag, where the Service Control Manager
    /// keeps it (`DelayedAutostart` under the service's key; false when it
    /// can't be read). The validator's code is safe Rust only, and
    /// windows-service has no reader for `QueryServiceConfig2`'s flag.
    fn delayed_auto_start(name: &str) -> bool {
        windows_registry::LOCAL_MACHINE
            .open(format!(r"SYSTEM\CurrentControlSet\Services\{name}"))
            .and_then(|k| k.get_u32("DelayedAutostart"))
            .is_ok_and(|v| v != 0)
    }

    /// Whether this process may manage Windows services: the Service
    /// Control Manager grants `SC_MANAGER_CREATE_SERVICE` to Administrators
    /// and SYSTEM only (an elevated PowerShell, or the .msi), never to a
    /// filtered token. Typed: access denied (5) is no; anything else
    /// unexpected is "can't say" (None).
    pub(super) fn elevated_admin() -> Option<bool> {
        match ServiceManager::local_computer(
            None::<&str>,
            ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
        ) {
            Ok(_) => Some(true),
            Err(e) if os_error(&e) == Some(5) => Some(false),
            Err(_) => None,
        }
    }
}

// ---------------------------------------------------------------------------
// The machine

/// What a plan runs against: the real machine, or a test's record.
pub trait System {
    /// Runs a program: its exit code (-1 when killed by a signal), standard
    /// output and standard error.
    ///
    /// # Errors
    ///
    /// The program could not be started.
    fn run(&mut self, argv: &[String]) -> Result<(i32, String, String), String>;
    /// Writes a file.
    ///
    /// # Errors
    ///
    /// The I/O error.
    fn write(&mut self, path: &str, contents: &str, mode: u32) -> Result<(), String>;
    /// Removes a file if it exists.
    ///
    /// # Errors
    ///
    /// The I/O error.
    fn remove(&mut self, path: &str) -> Result<(), String>;
    /// Creates a directory and its parents.
    ///
    /// # Errors
    ///
    /// The I/O error.
    fn create_dir(&mut self, path: &str) -> Result<(), String>;
    /// Waits.
    fn sleep_ms(&mut self, ms: u64);
    /// Says `line` to the operator now, while a step waits: the plan's own
    /// lines are printed once it ends.
    fn say(&mut self, line: &str) {
        eprintln!("{line}");
    }
    /// The validator's Windows service, as the Service Control Manager
    /// reports it ([`WinService`]): `Ok(None)` when Windows says it doesn't
    /// exist.
    ///
    /// # Errors
    ///
    /// Windows couldn't be asked, or this isn't Windows.
    fn windows_service(&mut self) -> Result<Option<WinService>, String>;
    /// Windows: whether this process has an Administrator's rights (an
    /// elevated PowerShell, or SYSTEM as the .msi runs it); None when
    /// Windows can't say.
    fn elevated_admin(&mut self) -> Option<bool>;
    /// Windows: whether this process runs as SYSTEM, from its token.
    fn running_as_system(&mut self) -> bool;
    /// Windows: this running program, as [`updater_source_at`] checks it
    /// against `installed`, the .msi's validator.exe.
    ///
    /// # Errors
    ///
    /// Why it isn't the installed release.
    fn updater_source(&mut self, installed: &str) -> Result<String, String>;
    /// Windows: [`Step::MakeDataDir`].
    ///
    /// # Errors
    ///
    /// It can't be made.
    fn make_data_dir(&mut self, path: &str) -> Result<(), String>;
    /// Windows: the data folder at `path` ([`DataFolder`]); `Ok(None)` when
    /// nothing is there.
    ///
    /// # Errors
    ///
    /// Windows couldn't say.
    fn data_folder(&mut self, path: &str) -> Result<Option<DataFolder>, String>;
    /// [`adopt_admins_own_and_reset`], `install`'s step; nothing where there is
    /// no such folder.
    fn adopt_admins_own(&mut self, _dir: &str) -> Adopted {
        Adopted::default()
    }
    /// Why what is in the data folder's private folders stops the service
    /// ([`private_refusal`]); none where there is no such folder.
    fn private_refusal(&mut self, _dir: &str) -> Option<String> {
        None
    }
    /// [`Step::CopyUpdater`].
    ///
    /// # Errors
    ///
    /// The I/O error.
    fn copy_updater(&mut self, from: &str, dir: &str) -> Result<(), String>;
    /// [`Step::MakeUpdaterDir`].
    ///
    /// # Errors
    ///
    /// It can't be made, or the one there isn't the administrators' with
    /// that list.
    fn make_updater_dir(&mut self, dir: &str) -> Result<(), String>;
    /// [`Step::MakeUpdaterProgramDir`].
    ///
    /// # Errors
    ///
    /// It can't be made, or another account could change the one there.
    fn make_updater_program_dir(&mut self, dir: &str) -> Result<(), String>;
    /// [`Step::WriteUtf16`].
    ///
    /// # Errors
    ///
    /// The I/O error.
    fn write_utf16(&mut self, path: &str, contents: &str) -> Result<(), String>;
    /// [`Step::RemoveTree`]: nothing there is done already.
    ///
    /// # Errors
    ///
    /// The I/O error (a file in use stays).
    fn remove_tree(&mut self, path: &str) -> Result<(), String>;
    /// [`Step::WaitUpdaterEnded`].
    ///
    /// # Errors
    ///
    /// A run still holds the lock after [`UPDATER_END_SECS`], or it can't
    /// be read.
    fn wait_updater_ended(&mut self, lock: &str) -> Result<(), String>;
    /// [`Step::KeepFile`].
    ///
    /// # Errors
    ///
    /// It can't be made, or a link lies in its path.
    fn keep_file(&mut self, data_dir: &str, name: &str) -> Result<(), String>;
}

/// The machine this runs on.
struct RealSystem;

/// How long one command of a plan may take: a minute, or ten for icacls,
/// which sets the data directory's list on every file in it (a large
/// history takes a while). A command that takes longer is ended, and the
/// step fails naming it, so `service install` under the .msi never waits
/// without end (rc.7: Windows installer jobs that hung for 45 minutes).
pub fn time_limit(program: &str) -> std::time::Duration {
    // The program's own name, whichever separator its path uses: a plan
    // names Windows paths on every platform (its tests run everywhere).
    let file = program.rsplit(['/', '\\']).next().unwrap_or(program).to_ascii_lowercase();
    let name = file.strip_suffix(".exe").unwrap_or(&file);
    std::time::Duration::from_secs(if name == "icacls" { 600 } else { 60 })
}

/// The program a plan names bare, as it is run. On Windows, Windows' own
/// tools (sc.exe, icacls, schtasks, PowerShell, cmd, reg, taskkill,
/// rundll32, netsh) by their full path in the system folder: a bare name is looked up in this
/// program's own folder first, which other accounts may change when the
/// validator is installed outside Program Files. Any other name, and every
/// name elsewhere, as given.
#[cfg(windows)]
pub fn system_program(name: &str) -> String {
    static SYSTEM: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let lower = name.to_ascii_lowercase();
    let base = lower.strip_suffix(".exe").unwrap_or(&lower);
    // Windows' default when it wouldn't say: never a lookup by name.
    let dir = SYSTEM.get_or_init(|| system_folder().unwrap_or_else(|| r"C:\Windows\System32".into()));
    match base {
        "sc" | "icacls" | "schtasks" | "cmd" | "reg" | "taskkill" | "rundll32" | "netsh" => {
            format!(r"{dir}\{base}.exe")
        }
        "powershell" => format!(r"{dir}\WindowsPowerShell\v1.0\powershell.exe"),
        _ => name.to_string(),
    }
}

/// See the Windows one: elsewhere every name as given.
#[cfg(not(windows))]
pub fn system_program(name: &str) -> String {
    name.to_string()
}

/// Windows' system folder (`C:\Windows\System32`), from Windows itself,
/// never from an environment variable the caller could set.
#[cfg(windows)]
#[allow(unsafe_code)]
fn system_folder() -> Option<String> {
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut buf = [0u16; 512];
    // SAFETY: the buffer and its length in characters; Windows writes at
    // most that many.
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), 512) } as usize;
    (n > 0 && n < buf.len()).then(|| String::from_utf16_lossy(&buf[..n]))
}

/// Runs `argv` for at most `limit`: its exit code and its output. A program
/// still running then is ended. Windows' own tools run from the system
/// folder ([`system_program`]). Output is read on two threads; a program
/// that leaves a child holding its output open (a service it started) is
/// not waited for past its own exit.
///
/// # Errors
///
/// It could not start, or it ran past `limit`.
pub fn run_bounded(argv: &[String], limit: std::time::Duration) -> Result<(i32, String, String), String> {
    let (program, args) = argv.split_first().ok_or("empty command")?;
    let mut command = Command::new(system_program(program));
    command.args(args);
    run_command_bounded(command, program, &argv.join(" "), limit)
}

/// [`run_bounded`] for a command already made, such as one whose
/// arguments go to the program as written (netsh's, crate::firewall):
/// `program` and `shown` name it in what goes wrong.
///
/// # Errors
///
/// It could not start, or it ran past `limit`.
pub fn run_command_bounded(
    mut command: Command,
    program: &str,
    shown: &str,
    limit: std::time::Duration,
) -> Result<(i32, String, String), String> {
    use std::io::Read as _;
    use std::process::Stdio;
    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    let reader = |pipe: Option<Box<dyn std::io::Read + Send>>| {
        let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
        if let Some(mut p) = pipe {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = p.read_to_end(&mut buf);
                let _ = tx.send(buf);
            });
        }
        rx
    };
    let out = reader(child.stdout.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>));
    let err = reader(child.stderr.take().map(|p| Box::new(p) as Box<dyn std::io::Read + Send>));
    let start = std::time::Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if start.elapsed() >= limit => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("`{shown}` did not finish within {} s, so it was ended", limit.as_secs()));
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
            Err(e) => return Err(format!("{program}: {e}")),
        }
    };
    let grace = std::time::Duration::from_secs(2);
    let text = |rx: std::sync::mpsc::Receiver<Vec<u8>>| {
        rx.recv_timeout(grace).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default()
    };
    Ok((status.code().unwrap_or(-1), text(out), text(err)))
}

impl System for RealSystem {
    fn run(&mut self, argv: &[String]) -> Result<(i32, String, String), String> {
        let program = argv.first().map(String::as_str).unwrap_or("");
        run_bounded(argv, time_limit(program))
    }

    fn write(&mut self, path: &str, contents: &str, mode: u32) -> Result<(), String> {
        // A name nobody can guess, made only where nothing is: never a
        // write through a link another account put there first.
        let mut r = [0u8; 8];
        getrandom::getrandom(&mut r).map_err(|e| format!("write {path}: {e}"))?;
        let tmp = format!("{path}.tmp-{}-{}", std::process::id(), keys::hex::encode(&r));
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)
            .map_err(|e| format!("write {tmp}: {e}"))?;
        if let Err(e) = std::io::Write::write_all(&mut f, contents.as_bytes()) {
            drop(f);
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("write {tmp}: {e}"));
        }
        drop(f);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(mode))
                .map_err(|e| format!("chmod {tmp}: {e}"))?;
        }
        #[cfg(not(unix))]
        let _ = mode;
        // The administrators', as the data folder's check asks of what is
        // in it, whoever of them runs this.
        #[cfg(windows)]
        if let Err(e) = own_by_admins(Path::new(&tmp)) {
            let _ = std::fs::remove_file(&tmp);
            return Err(format!("write {path}: {e}"));
        }
        std::fs::rename(&tmp, path).map_err(|e| {
            let _ = std::fs::remove_file(&tmp);
            format!("write {path}: {e}")
        })
    }

    fn remove(&mut self, path: &str) -> Result<(), String> {
        match std::fs::remove_file(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("remove {path}: {e}")),
            _ => Ok(()),
        }
    }

    fn create_dir(&mut self, path: &str) -> Result<(), String> {
        let p = Path::new(path);
        let made = match std::fs::create_dir(p) {
            Ok(()) => Ok(()),
            // One already there keeps its owner: the data folder's check
            // judges it, and this never makes another's folder pass.
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && p.is_dir() => return Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                p.parent().map_or(Ok(()), std::fs::create_dir_all).and_then(|()| std::fs::create_dir(p))
            }
            Err(e) => Err(e),
        };
        made.map_err(|e| format!("create {path}: {e}"))?;
        // The administrators', as the data folder's check asks: only the
        // folder made here.
        #[cfg(windows)]
        own_by_admins(p)?;
        Ok(())
    }

    fn sleep_ms(&mut self, ms: u64) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }

    #[cfg(windows)]
    fn windows_service(&mut self) -> Result<Option<WinService>, String> {
        scm::query(SERVICE_NAME)
    }

    #[cfg(not(windows))]
    fn windows_service(&mut self) -> Result<Option<WinService>, String> {
        Err("the Windows service exists only on Windows".into())
    }

    #[cfg(windows)]
    fn elevated_admin(&mut self) -> Option<bool> {
        scm::elevated_admin()
    }

    #[cfg(not(windows))]
    fn elevated_admin(&mut self) -> Option<bool> {
        None
    }

    #[cfg(windows)]
    fn running_as_system(&mut self) -> bool {
        crate::updater::windows::running_as_system()
    }

    #[cfg(not(windows))]
    fn running_as_system(&mut self) -> bool {
        false
    }

    fn updater_source(&mut self, installed: &str) -> Result<String, String> {
        let me = std::env::current_exe().map_err(|e| format!("this program's path can't be read ({e})"))?;
        updater_source_at(&me, Path::new(installed), crate::software::target())
    }

    #[cfg(windows)]
    fn data_folder(&mut self, path: &str) -> Result<Option<DataFolder>, String> {
        data_folder::read(Path::new(path))
    }

    #[cfg(windows)]
    fn adopt_admins_own(&mut self, dir: &str) -> Adopted {
        adopt_admins_own_and_reset(dir)
    }

    #[cfg(windows)]
    fn private_refusal(&mut self, dir: &str) -> Option<String> {
        private_refusal(dir)
    }

    #[cfg(windows)]
    fn make_data_dir(&mut self, path: &str) -> Result<(), String> {
        let dir = Path::new(path);
        if let Some(parent) = dir.parent() {
            std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        data_folder::make(dir, &data_dir_sddl()).map_err(|e| format!("make {path}: {e}"))
    }

    #[cfg(not(windows))]
    fn make_data_dir(&mut self, path: &str) -> Result<(), String> {
        Err(format!("{path}: made this way on Windows only"))
    }

    #[cfg(not(windows))]
    fn data_folder(&mut self, _path: &str) -> Result<Option<DataFolder>, String> {
        Ok(None)
    }

    fn copy_updater(&mut self, from: &str, dir: &str) -> Result<(), String> {
        // The task runs the copy as SYSTEM: never one from a folder another
        // account could change (an .msi installed on a drive whose list
        // lets every user change what is made on it).
        #[cfg(windows)]
        if let Some(why) = Path::new(from).parent().and_then(crate::updater::windows::installed_folder_refusal) {
            return Err(why);
        }
        copy_updater_in(Path::new(from), Path::new(dir), &staged_updater_check)
    }

    fn make_updater_dir(&mut self, dir: &str) -> Result<(), String> {
        #[cfg(windows)]
        return crate::updater::windows::make_updater_dir(Path::new(dir));
        #[cfg(not(windows))]
        Err(format!("{dir}: the updater's folder is made on Windows only"))
    }

    fn make_updater_program_dir(&mut self, dir: &str) -> Result<(), String> {
        #[cfg(windows)]
        return crate::updater::windows::make_program_dir(Path::new(dir));
        #[cfg(not(windows))]
        Err(format!("{dir}: the updater's program folder is made on Windows only"))
    }

    fn write_utf16(&mut self, path: &str, contents: &str) -> Result<(), String> {
        std::fs::write(path, utf16_with_bom(contents)).map_err(|e| format!("write {path}: {e}"))
    }

    fn remove_tree(&mut self, path: &str) -> Result<(), String> {
        match std::fs::remove_dir_all(path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(format!("remove {path}: {e}")),
            _ => Ok(()),
        }
    }

    fn wait_updater_ended(&mut self, lock: &str) -> Result<(), String> {
        #[cfg(windows)]
        return crate::updater::windows::wait_unlocked(
            Path::new(lock),
            std::time::Duration::from_secs(UPDATER_END_SECS),
        );
        #[cfg(not(windows))]
        Err(format!("{lock}: the automatic updater runs on Windows only"))
    }

    fn keep_file(&mut self, data_dir: &str, name: &str) -> Result<(), String> {
        #[cfg(windows)]
        return crate::updater::windows::make_file_below(
            Path::new(data_dir),
            &Path::new(name).join(KEEP_FILE),
            KEEP_SDDL,
            KEEP_TEXT.as_bytes(),
        );
        #[cfg(not(windows))]
        Err(format!("{data_dir}\\{name}: made this way on Windows only"))
    }
}

/// `text` as UTF-16LE with its byte-order mark.
fn utf16_with_bom(text: &str) -> Vec<u8> {
    let mut bytes = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes
}

/// A check of the staged program and its manifest ([`staged_updater_check`]).
type StagedCheck<'a> = dyn Fn(&Path, Option<&Path>) -> Result<(), String> + 'a;

/// The checks of the staged copy of the updater's program and its
/// manifest, before either takes its name ([`copy_updater_in`]): copied by
/// path, the bytes are what counts, not the folder they came from. When
/// this program is a release, the copy must be this program byte for byte:
/// its manifest is this program's (the same software ID) and lists the
/// copy's SHA-256, which is this program's. When this program carries
/// 6529's Authenticode signature, as every published release does, the
/// copy must too. A development build (the tests) checks nothing.
fn staged_updater_check(program: &Path, manifest: Option<&Path>) -> Result<(), String> {
    use sha2::Digest;
    let target = crate::software::target();
    let me = std::env::current_exe().map_err(|e| format!("this program's path can't be read ({e})"))?;
    let (id, kind) = crate::software::software_id_of(&me, target, "");
    if kind != crate::software::Kind::Release {
        return Ok(());
    }
    let refuse = |why: &str| {
        Err(format!("{} isn't this release's program ({why}), so it doesn't become the updater's", program.display()))
    };
    let Some(manifest) = manifest else { return refuse("no release.json beside it") };
    let m = std::fs::read(manifest).map_err(|e| format!("read {}: {e}", manifest.display()))?;
    if keys::keccak256(&m) != id {
        return refuse("another release.json");
    }
    let listed = serde_json::from_slice::<serde_json::Value>(&m)
        .ok()
        .and_then(|v| v.pointer(&format!("/targets/{target}/sha256")).and_then(|s| s.as_str()).map(str::to_lowercase));
    let bytes = std::fs::read(program).map_err(|e| format!("read {}: {e}", program.display()))?;
    let actual: String = sha2::Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    if listed.as_deref() != Some(actual.as_str()) {
        return refuse("its SHA-256 isn't the one release.json lists");
    }
    #[cfg(windows)]
    if crate::updater::windows::signed_by_6529_at(&me).is_ok() {
        crate::updater::windows::signed_by_6529_at(program)?;
    }
    Ok(())
}

/// [`Step::CopyUpdater`] on the real machine: the program and the release
/// manifest beside it (its software ID is then the release's).
///
/// 1. Both are copied under new names first. A copy that fails (a full
///    disk) leaves the program there as it was, so the task always has one.
/// 2. The program there is moved aside (Windows lets a running program be
///    renamed, not replaced), and the new one takes its name. If that
///    fails, the one moved aside comes back.
/// 3. The manifest takes its name. A program with no manifest beside it
///    leaves none, so the copy never pairs one release's program with
///    another's manifest.
///
/// Every copy moved aside, or staged and left by a run cut short, goes when
/// nothing runs it.
fn copy_updater_in(from: &Path, dir: &Path, check: &StagedCheck<'_>) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    let stamp = format!(
        "{}-{}",
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs()),
        std::process::id()
    );
    let target = dir.join(UPDATER_EXE);
    let staged = dir.join(format!("{UPDATER_EXE}.new-{stamp}"));
    let manifest = from.parent().map(|p| p.join("release.json")).filter(|m| m.is_file());
    let staged_manifest = dir.join(format!("release.json.new-{stamp}"));
    let unstage = || {
        let _ = std::fs::remove_file(&staged);
        let _ = std::fs::remove_file(&staged_manifest);
    };
    std::fs::copy(from, &staged).map_err(|e| {
        unstage();
        format!("copy {} to {}: {e}", from.display(), staged.display())
    })?;
    if let Some(m) = &manifest {
        std::fs::copy(m, &staged_manifest).map_err(|e| {
            unstage();
            format!("copy {} to {}: {e}", m.display(), staged_manifest.display())
        })?;
    }
    // The copies, not the files they came from, are what takes the names.
    if let Err(e) = check(&staged, manifest.as_ref().map(|_| staged_manifest.as_path())) {
        unstage();
        return Err(e);
    }
    let aside = dir.join(format!("{UPDATER_EXE}.old-{stamp}"));
    let moved = target.exists();
    if moved {
        std::fs::rename(&target, &aside).map_err(|e| {
            unstage();
            format!("move {} aside: {e}", target.display())
        })?;
    }
    if let Err(e) = std::fs::rename(&staged, &target) {
        if moved {
            let _ = std::fs::rename(&aside, &target);
        }
        unstage();
        return Err(format!("put {} in place: {e}", target.display()));
    }
    let to = dir.join("release.json");
    if manifest.is_some() {
        std::fs::rename(&staged_manifest, &to).map_err(|e| {
            unstage();
            format!("put {} in place: {e}", to.display())
        })?;
    } else {
        // A program without its manifest: the one before would name another
        // release beside this program.
        match std::fs::remove_file(&to) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(format!("remove {}: {e}", to.display()));
            }
            _ => {}
        }
    }
    // Copies moved aside, and staged copies an earlier run left (cut short
    // between its steps). One in use (the updater mid-watch) goes at a later
    // install.
    let leftover = |name: &str| {
        [format!("{UPDATER_EXE}.old-"), format!("{UPDATER_EXE}.new-"), "release.json.new-".to_string()]
            .iter()
            .any(|p| name.starts_with(p.as_str()))
    };
    for e in std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?.flatten() {
        if leftover(&e.file_name().to_string_lossy()) {
            let _ = std::fs::remove_file(e.path());
        }
    }
    Ok(())
}

/// Whether `root`, which holds no `config.toml`, holds only what an
/// install and an unfinished `init` leave ([`DirState::Unfinished`]). A
/// folder with a key, signer state, grants or a store (a copy of another
/// machine's validator, say) is not: no installer starts a second signer
/// from it.
pub fn unfinished(root: &Path) -> bool {
    // Read without following a link: a link or a junction anywhere makes
    // it no unfinished folder, and SYSTEM's init never runs in it.
    let dir = |p: &Path| !is_link(p) && std::fs::symlink_metadata(p).is_ok_and(|m| m.is_dir());
    let file = |p: &Path| !is_link(p) && std::fs::symlink_metadata(p).is_ok_and(|m| m.is_file());
    let empty = |d: &Path| std::fs::read_dir(d).is_ok_and(|mut e| e.next().is_none());
    if is_link(root) {
        return false;
    }
    let Ok(entries) = std::fs::read_dir(root) else { return false };
    entries.flatten().all(|e| {
        let path = e.path();
        let is_dir = dir(&path);
        match e.file_name().to_string_lossy().as_ref() {
            // Waiting for init, and the holder's Stop given while it waits.
            // rc.26: and init's record of data-center mode chosen by itself
            // (node-api DataDir::mode_auto), which init writes after
            // config.toml, so seen here only if that one went since.
            NEW_FILE | STOPPED_FILE | node_api::paths::MODE_AUTO_FILE => file(&path),
            // What init makes empty, and what an install's steps add to.
            "keys" | "signer" | "grants" | "node" | "eth" | "tor" | "p2p" | "compare" => is_dir && empty(&path),
            "logs" | "run" => is_dir,
            // init's password, and nothing else.
            "secrets" => {
                is_dir
                    && std::fs::read_dir(&path)
                        .is_ok_and(|d| d.flatten().all(|f| f.file_name() == "password" && file(&f.path())))
            }
            _ => false,
        }
    })
}

fn dir_state(path: &str) -> DirState {
    let p = Path::new(path);
    match std::fs::read_dir(p) {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => DirState::Unreadable,
        Err(_) if !p.exists() => DirState::Missing,
        Err(_) => DirState::Other,
        Ok(mut entries) => {
            if p.join("config.toml").is_file() {
                DirState::Configured
            } else if entries.next().is_none() {
                DirState::Empty
            } else if unfinished(p) {
                DirState::Unfinished
            } else {
                DirState::Other
            }
        }
    }
}

fn succeeds(sys: &mut dyn System, argv: &[&str]) -> bool {
    let argv: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
    matches!(sys.run(&argv), Ok((0, _, _)))
}

/// Looks the machine up for a plan.
fn probe(o: &Options, sys: &mut dyn System) -> Probe {
    let service_exists = match o.platform {
        Platform::Windows => {
            // Only Windows' own "does not exist" (1060) is no service: a
            // Service Control Manager that couldn't be asked counts as one
            // there, so a Stop writes the record and fails loudly, never
            // "nothing to stop" (the twelfth review).
            !matches!(sys.windows_service(), Ok(None))
        }
        Platform::Linux => linux_unit_installed(),
        Platform::MacOs => o.platform.service_file().is_some_and(|f| Path::new(&f).exists()),
    };
    let (user_exists, group_exists) = match o.platform {
        Platform::Linux => (succeeds(sys, &["id", "-u", &o.user]), succeeds(sys, &["getent", "group", &o.user])),
        Platform::MacOs => (
            succeeds(sys, &["dscl", ".", "-read", &format!("/Users/{}", o.user), "UniqueID"]),
            succeeds(sys, &["dscl", ".", "-read", &format!("/Groups/{}", o.user), "PrimaryGroupID"]),
        ),
        Platform::Windows => (true, true),
    };
    let nologin = ["/usr/sbin/nologin", "/sbin/nologin", "/usr/bin/nologin", "/bin/false"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .unwrap_or("/usr/sbin/nologin")
        .to_string();
    let data_dir = dir_state(&o.data_dir);
    let has = |name: &str| Path::new(&o.data_dir).join(name).exists();
    // The holder's Stop, read failing closed, as the guards read it; but a
    // dry run without the rights to read the folder plans as it can see.
    let record = match data_dir {
        DirState::Unreadable => None,
        _ => Some(stop_record(Path::new(&o.data_dir))),
    };
    let stopped_file = match &record {
        None => has(STOPPED_FILE),
        Some(r) => !matches!(r, Record::Absent),
    };
    let record_error = match record {
        Some(Record::Unreadable(e)) => Some(e),
        _ => None,
    };
    // One service per machine, one folder per service: only the folder it
    // runs can hold an older release's Stop (the twelfth review: an install
    // with another --data-dir, then one back, read the first folder as
    // stopped by the holder).
    let service_dir = if service_exists { service_data_dir(o, sys) } else { None };
    let runs_here = service_dir.as_deref().is_none_or(|d| same_dir(d, &o.data_dir, o.platform));
    let moves_from =
        service_dir.filter(|d| !same_dir(d, &o.data_dir, o.platform) && Path::new(d).join("config.toml").is_file());
    let set_not_to_start = service_exists && data_dir == DirState::Configured && runs_here && set_not_to_start(o, sys);
    let data_dir_refusal = match o.platform {
        Platform::Windows => match sys.data_folder(&o.data_dir) {
            Ok(None) => None,
            Ok(Some(f)) => data_dir_refusal(&o.data_dir, &f, false).or_else(|| sys.private_refusal(&o.data_dir)),
            // A dry run without the rights to read it: the run itself
            // refuses an unreadable folder (unreadable_refusal).
            Err(_) if data_dir == DirState::Unreadable => None,
            Err(e) => Some(format!("{}'s owner can't be read ({e}), so the service won't use it", o.data_dir)),
        },
        Platform::Linux | Platform::MacOs => None,
    };
    let system = o.platform == Platform::Windows && sys.running_as_system();
    Probe {
        user_exists,
        group_exists,
        data_dir,
        service_exists,
        nologin,
        stopped_file,
        new_file: has(NEW_FILE),
        set_not_to_start,
        record_error,
        moves_from,
        system,
        updater_from: (system && msi_program(o)).then(|| sys.updater_source(&o.binary)),
        data_dir_refusal,
        logs_dir: std::fs::symlink_metadata(Path::new(&o.data_dir).join("logs")).is_ok(),
        run_dir: std::fs::symlink_metadata(Path::new(&o.data_dir).join("run")).is_ok(),
    }
}

/// The Windows data folder `dir` checked ([`data_dir_refusal`]) before
/// SYSTEM or an administrator acts in it: `Ok` when it is missing or
/// passes. For the updater too, before it runs Setup.exe.
///
/// # Errors
///
/// Why it isn't used.
#[cfg(windows)]
pub fn check_data_dir(dir: &str) -> Result<(), String> {
    match data_folder::read(Path::new(dir)) {
        Ok(None) => Ok(()),
        Ok(Some(f)) => data_dir_refusal(dir, &f, false).or_else(|| private_refusal(dir)).map_or(Ok(()), Err),
        Err(e) => Err(format!("{dir} can't be read ({e}), so the service won't use it")),
    }
}

/// Gives what is at `path` itself (never what a link there points to) to
/// the administrators as its owner. What SYSTEM or an administrator writes
/// directly in the Windows data folder is owned by the administrators, as
/// its check asks ([`data_dir_refusal`]): Windows gives a file to the
/// account that made it, which, from a prompt an administrator opened
/// (not the built-in Administrator), is that administrator's own account.
///
/// # Errors
///
/// It can't be opened, or its owner can't be set.
#[cfg(windows)]
pub fn own_by_admins(path: &Path) -> Result<(), String> {
    data_folder::own_by_admins(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// Whether this process has an administrator's rights (an elevated prompt,
/// or SYSTEM), as `validator service` asks it.
#[cfg(windows)]
pub fn elevated() -> bool {
    scm::elevated_admin() == Some(true)
}

/// The Windows data folder `dir` as `install` leaves it, checked before
/// the updater runs an installer there: [`data_dir_refusal`] once the
/// permissions are set (the service may not delete or rename it), and
/// [`guarded_refusal`]. Every release that updates by itself was installed
/// by an .msi that set both up.
///
/// # Errors
///
/// Why it isn't used.
#[cfg(windows)]
pub fn check_installed_data_dir(dir: &str) -> Result<(), String> {
    match data_folder::read(Path::new(dir)) {
        Ok(None) => Err(format!("{dir} isn't there")),
        Ok(Some(f)) => data_dir_refusal(dir, &f, true)
            .or_else(|| guarded_refusal(dir, &f))
            .or_else(|| private_refusal(dir))
            .map_or(Ok(()), Err),
        Err(e) => Err(format!("{dir} can't be read ({e}), so the service won't use it")),
    }
}

/// Asks Windows never to follow, in this process, a link (a junction) that
/// no administrator made: the redirection trust policy, enforced. Every
/// run of `validator service` (but `run`) and `validator init` asks it on
/// Windows: SYSTEM (the .msi) and the administrators (the app's Stop and
/// Start) run them in a folder the service's account can change. A
/// Windows without the policy says no, and the checks of the data folder
/// stay the guard.
#[cfg(windows)]
pub fn trust_only_admins_links() {
    let _ = data_folder::trust_only_admins_links();
}

/// Why `init` won't write in the Windows data folder `root`, whose folders
/// are `dirs`, if so; `service` is the validator's service as the Service
/// Control Manager reports it, and `system` whether this runs as SYSTEM.
/// SYSTEM runs init in the .msi (InitHome), after the first `install` may
/// have started the service. So it never runs while the service runs in
/// that folder: the validator's account could change the folder under it.
/// In the service's own folder, or as SYSTEM, it never writes through a
/// link or a junction either. Elsewhere a link is the person's own choice
/// (a folder moved to another drive).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn init_refusal(
    root: &Path,
    dirs: &[std::path::PathBuf],
    service: Option<&WinService>,
    system: bool,
) -> Option<String> {
    let ours = service
        .and_then(|s| s.config.as_ref())
        .and_then(|c| data_dir_arg(&c.command_line))
        .is_some_and(|d| same_dir(&d, &root.to_string_lossy(), Platform::Windows));
    if ours && service.is_some_and(|s| s.state != WinState::Stopped) {
        return Some(format!(
            "the {SERVICE_NAME} service runs with {} now, so init changes nothing there; stop it first \
             (validator service stop), run init, then validator service start",
            root.display()
        ));
    }
    if !(ours || system) {
        return None;
    }
    std::iter::once(root).chain(dirs.iter().map(std::path::PathBuf::as_path)).find(|d| is_link(d)).map(|d| {
        format!(
            "{} is a link or a junction, which init doesn't write through here; in PowerShell opened as \
             administrator, cmd /c rmdir \"{}\" removes the link and nothing it points to; then run init again",
            d.display(),
            d.display()
        )
    })
}

/// `validator init`'s check on Windows ([`init_refusal`]), with the service
/// as the Service Control Manager reports it.
#[cfg(windows)]
pub fn windows_init_refusal(root: &Path, dirs: &[std::path::PathBuf]) -> Option<String> {
    let service = scm::query(SERVICE_NAME).ok().flatten();
    init_refusal(root, dirs, service.as_ref(), crate::updater::windows::running_as_system())
}

/// Whether `path` is a link or a junction (or another reparse point that
/// names another path), read without following it.
fn is_link(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|m| {
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            // FILE_ATTRIBUTE_REPARSE_POINT on a folder: a junction or a
            // mount point too.
            m.file_type().is_symlink() || (m.is_dir() && m.file_attributes() & 0x400 != 0)
        }
        #[cfg(not(windows))]
        {
            m.file_type().is_symlink()
        }
    })
}

/// The Windows data folder read through handles opened on each path
/// itself, not on what a link there points to: the folder (whether it is
/// plain, its owner, its list of permissions) and what is directly in it
/// (whether each is a link, and its owner); and the folder made with its
/// permissions in one call.
#[cfg(windows)]
#[allow(unsafe_code)]
mod data_folder {
    use super::{DataFolder, Entry, Inside};
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::path::Path;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_ALREADY_EXISTS};
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
        SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        GetAce, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, READ_CONTROL,
    };

    /// The two kinds of list entry the check reads, and the flag of one
    /// for what is in the folder only (winnt.h).
    const ACCESS_ALLOWED_ACE_TYPE: u8 = 0;
    const ACCESS_DENIED_ACE_TYPE: u8 = 1;
    const INHERIT_ONLY_ACE: u8 = 0x08;

    fn wide(s: &OsStr) -> Vec<u16> {
        s.encode_wide().chain(Some(0)).collect()
    }

    fn last_error() -> i32 {
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    /// `path` opened on itself, never on what a link there points to;
    /// `Ok(None)` when nothing is there.
    fn open(path: &Path) -> Result<Option<std::fs::File>, String> {
        match std::fs::OpenOptions::new()
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(h) => Ok(Some(h)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    }

    /// A SID as text.
    ///
    /// # Safety
    ///
    /// `sid` points at a valid SID.
    unsafe fn sid_text(sid: PSID) -> String {
        // SAFETY: the caller's; `text` is a NUL-terminated string Windows
        // allocates on success, read up to its NUL and then freed.
        unsafe {
            let mut text = null_mut();
            if ConvertSidToStringSidW(sid, &mut text) == 0 || text.is_null() {
                return "an account whose SID can't be read".into();
            }
            let len = (0..).take_while(|&i| *text.add(i) != 0).count();
            let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
            LocalFree(text.cast());
            s
        }
    }

    /// The owner of what `handle` is open on, and its list of permissions
    /// when `with_list`.
    fn security(handle: &std::fs::File, with_list: bool) -> Result<(Option<String>, Option<Vec<Entry>>), String> {
        let (mut owner, mut dacl, mut sd): (PSID, *mut ACL, PSECURITY_DESCRIPTOR) =
            (null_mut(), null_mut(), null_mut());
        let what = OWNER_SECURITY_INFORMATION | if with_list { DACL_SECURITY_INFORMATION } else { 0 };
        // SAFETY: the handle is open with READ_CONTROL for this call;
        // `owner` and `dacl` point into `sd`, which Windows allocates and
        // which is freed after their last use.
        let rc = unsafe {
            GetSecurityInfo(
                handle.as_raw_handle(),
                SE_FILE_OBJECT,
                what,
                &mut owner,
                null_mut(),
                if with_list { &mut dacl } else { null_mut() },
                null_mut(),
                &mut sd,
            )
        };
        if rc != 0 {
            return Err(format!("its permissions can't be read (Windows error {rc})"));
        }
        // SAFETY: as above. Each entry GetAce gives lies inside the list,
        // starting with its header; an allow entry is an ACCESS_ALLOWED_ACE,
        // with its SID at SidStart.
        unsafe {
            let owner = (!owner.is_null()).then(|| sid_text(owner));
            let list = (with_list && !dacl.is_null()).then(|| {
                (0..u32::from((*dacl).AceCount))
                    .map(|i| {
                        let mut ace = null_mut();
                        if GetAce(dacl, i, &mut ace) == 0 || ace.is_null() {
                            return Entry::Unknown;
                        }
                        let header = *ace.cast::<ACE_HEADER>();
                        match header.AceType {
                            ACCESS_ALLOWED_ACE_TYPE => {
                                let a = ace.cast::<ACCESS_ALLOWED_ACE>();
                                Entry::Allow {
                                    sid: sid_text((&raw mut (*a).SidStart).cast()),
                                    mask: (*a).Mask,
                                    inherit_only: header.AceFlags & INHERIT_ONLY_ACE != 0,
                                }
                            }
                            ACCESS_DENIED_ACE_TYPE => Entry::Deny,
                            _ => Entry::Unknown,
                        }
                    })
                    .collect()
            });
            LocalFree(sd);
            Ok((owner, list))
        }
    }

    /// `path` as [`DataFolder`]; `Ok(None)` when nothing is there.
    pub(super) fn read(path: &Path) -> Result<Option<DataFolder>, String> {
        let Some(handle) = open(path)? else { return Ok(None) };
        let attributes = handle.metadata().map_err(|e| e.to_string())?.file_attributes();
        let plain = attributes & FILE_ATTRIBUTE_DIRECTORY != 0 && attributes & FILE_ATTRIBUTE_REPARSE_POINT == 0;
        let (owner, list) = security(&handle, true)?;
        let (admins, svc) = (crate::updater::windows::admin_members(), super::service_sid(super::SERVICE_NAME));
        let mut inside = Vec::new();
        if plain {
            for e in std::fs::read_dir(path).map_err(|e| e.to_string())? {
                let e = e.map_err(|e| e.to_string())?;
                let name = e.file_name().to_string_lossy().into_owned();
                let cant = |why: String| format!("{name} in it can't be read ({why})");
                let h = match open(&e.path()) {
                    Ok(Some(h)) => h,
                    Ok(None) => continue,
                    // `tor` or `p2p`, or what an install set aside, that this
                    // account can't open (another account's, with a list
                    // naming it alone): the walk of its tree refuses it, and
                    // the install deletes it whole.
                    Err(_) if super::resettable(Path::new(&name)) || super::is_aside_name(&name) => {
                        // A link, read from the folder's listing (nothing
                        // opened); a link when that can't say.
                        let link = e.file_type().map(|t| t.is_symlink()).unwrap_or(true);
                        inside.push(Inside { name: name.clone(), link, owner: None, guarded: None, adoptable: false });
                        continue;
                    }
                    Err(why) => return Err(cant(why)),
                };
                let m = h.metadata().map_err(|e| cant(e.to_string()))?;
                let link = m.file_type().is_symlink()
                    || (m.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0
                        && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0);
                let dir = m.file_attributes() & FILE_ATTRIBUTE_DIRECTORY != 0
                    && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0;
                let guarded_dir = dir && super::GUARDED.iter().any(|g| g.eq_ignore_ascii_case(&name));
                let (owner, list) = security(&h, true).map_err(cant)?;
                let one_name = dir || names_of(&h).is_ok_and(|n| n == 1);
                let adoptable =
                    one_name && owner.as_deref().is_some_and(|o| super::adoptable(o, list.as_deref(), &admins, &svc));
                // `logs` and `run`: their list first, then the installer's
                // file, which a folder whose list holds can't swap.
                let guarded = if guarded_dir {
                    let keep = match open(&e.path().join(super::KEEP_FILE)).map_err(cant)? {
                        None => None,
                        Some(k) => {
                            let a = k.metadata().map_err(|e| cant(e.to_string()))?.file_attributes();
                            let (o, l) = security(&k, true).map_err(cant)?;
                            Some((a & FILE_ATTRIBUTE_REPARSE_POINT != 0, o, l))
                        }
                    };
                    Some(super::Guarded { list, keep })
                } else {
                    None
                };
                inside.push(Inside { name, link, owner, guarded, adoptable });
            }
        }
        Ok(Some(DataFolder { plain, owner, list, inside, admins }))
    }

    /// Gives what is at `path` itself, never what a link there points to,
    /// to the administrators as its owner, through one handle on it.
    /// Folders below the data folder walked no deeper than this, and no
    /// more items than [`ADOPT_MAX`] in each tree: a key folder holds a few.
    const ADOPT_DEPTH: usize = 8;
    const ADOPT_MAX: usize = 10_000;

    /// [`super::adopt_admins_own`]: the folder `dir` itself, what is
    /// directly in it, then the keys folder and all it holds, and the
    /// other private folders `validator init` makes, whole. Below `dir`,
    /// each item is opened with no reparse point followed anywhere below
    /// it; a link is left as it is, and never walked into. A folder of
    /// [`super::RESET_TREES`] with anything wrong in it is refused as one,
    /// with the installer as the fix; with `reset`
    /// ([`super::adopt_admins_own_and_reset`]) it is set aside and deleted
    /// instead ([`set_aside`]), and what an earlier one left is deleted.
    pub(super) fn adopt(dir: &Path, svc: &str, give: bool, reset: bool) -> super::Adopted {
        let members = crate::updater::windows::admin_members();
        let mut out = super::Adopted::default();
        // The folder itself, on its own handle: a link there, and nothing
        // below it is looked at.
        match adopt_root(dir, &members, svc, give) {
            Ok(None) => return out,
            Ok(Some(Seen { given: true, owner: Some(o), .. })) => out.lines.push(given(dir, &o)),
            Ok(Some(_)) => {}
            Err(e) => {
                out.lines.push(format!("{} couldn't be given to the administrators ({e})", dir.display()));
                return out;
            }
        }
        let data = node_api::DataDir::new(dir);
        let private: Vec<std::path::PathBuf> = crate::init::layout(&data)
            .into_iter()
            .filter(|(d, private)| *private && d != dir)
            .filter_map(|(d, _)| d.strip_prefix(dir).ok().map(Path::to_path_buf))
            .collect();
        let mut aside = Aside::new(dir, give && reset);
        // What is directly in the folder, which its check reads, first.
        if let Ok(rd) = std::fs::read_dir(dir) {
            let mut seen = 0;
            for e in rd.flatten() {
                let below = std::path::PathBuf::from(e.file_name());
                if !private.contains(&below) {
                    walk(dir, dir, &below, false, 0, &members, svc, give, &mut seen, &mut out);
                }
            }
        }
        // What an earlier set-aside left, deleted once what is directly in
        // the folder is given to the administrators.
        aside.delete_left(&mut out);
        // Then each private tree whole, the keys first (the layout's
        // order), each with its own count.
        for below in &private {
            let top = dir.join(below);
            let mut tree = super::Adopted::default();
            let mut seen = 0;
            walk(dir, &top, below, true, 0, &members, svc, give, &mut seen, &mut tree);
            out.lines.append(&mut tree.lines);
            if seen > ADOPT_MAX {
                out.lines
                    .push(format!("{} holds more than {ADOPT_MAX} items: the rest weren't looked at", top.display()));
            }
            if tree.refused.is_empty() || !super::resettable(below) {
                out.refused.append(&mut tree.refused);
                continue;
            }
            // Nothing in it is read again: it goes whole, whatever is
            // wrong in it, or it is refused as one.
            let what = first_clause(&tree.refused[0]);
            match aside.set_aside(below, svc) {
                Ok(note) => {
                    out.lines.push(super::reset_line(&top.display().to_string(), &what, &note));
                    // Everything else that was wrong, for the record.
                    for why in tree.refused.iter().skip(1).take(20) {
                        out.lines.push(format!("{} also had: {}", top.display(), first_clause(why)));
                    }
                }
                Err(why) => {
                    if give && reset {
                        out.lines.push(format!("{} isn't set aside: {why}", top.display()));
                    }
                    out.refused.push(tree_refusal(dir, &top, &what));
                }
            }
        }
        out
    }

    /// What a refusal says is wrong: its words before ", so the service
    /// won't use", or all of them; a control character in a name another
    /// account chose shown as `?`, so it can't make a line of its own in the
    /// log.
    fn first_clause(why: &str) -> String {
        why.split(", so the service won't use")
            .next()
            .unwrap_or(why)
            .trim_end_matches(',')
            .chars()
            .map(|c| if c.is_control() { '?' } else { c })
            .collect()
    }

    /// Why the folder `dir` isn't used: in its folder `top`, one of
    /// [`super::RESET_TREES`], `what`. Its fix is the installer, which sets
    /// the folder aside whole: nothing that another account could have
    /// changed there is kept, whatever is wrong in it.
    fn tree_refusal(dir: &Path, top: &Path, what: &str) -> String {
        format!("{what}, so the service won't use {}: {}", dir.display(), super::tree_fix(&top.display().to_string()))
    }

    /// The list of a folder set aside, as its own and none inherited:
    /// SYSTEM and the administrators alone.
    const ASIDE_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

    /// Setting the folders of [`super::RESET_TREES`] aside in the data
    /// folder `dir`, with the administrators' rights in `install` only
    /// (`allowed`). Once, before the first: the data folder passes its own
    /// check, so no other account may add, rename or link a name directly
    /// in it ([`super::data_dir_refusal`], what an earlier set-aside left
    /// aside); the validator's service for it isn't running; and its
    /// `node.lock`, made if missing, is held until the step ends, so no
    /// validator starts on it meanwhile.
    struct Aside<'a> {
        dir: &'a Path,
        allowed: bool,
        ready: Option<Result<Option<std::fs::File>, String>>,
    }

    impl<'a> Aside<'a> {
        fn new(dir: &'a Path, allowed: bool) -> Self {
            Aside { dir, allowed, ready: None }
        }

        /// Whether a folder may be set aside now; the lock held from the
        /// first call.
        fn ready(&mut self) -> Result<(), String> {
            if !self.allowed {
                return Err("only the installer sets it aside".into());
            }
            let dir = self.dir;
            let r = self.ready.get_or_insert_with(|| prepare(dir));
            r.as_ref().map(|_| ()).map_err(|e| e.clone())
        }

        /// What an earlier set-aside left directly in the data folder,
        /// deleted ([`delete_tree`]), one line each.
        fn delete_left(&mut self, out: &mut super::Adopted) {
            if !self.allowed {
                return;
            }
            let left: Vec<std::path::PathBuf> = match std::fs::read_dir(self.dir) {
                Ok(rd) => rd
                    .flatten()
                    .filter(|e| super::is_aside_name(&e.file_name().to_string_lossy()))
                    .map(|e| e.path())
                    .collect(),
                Err(_) => return,
            };
            if left.is_empty() {
                return;
            }
            if let Err(why) = self.ready() {
                for p in &left {
                    out.lines.push(format!("{} isn't deleted yet: {why}", p.display()));
                }
                return;
            }
            // Closed and deleted with backup intent, as set_aside does.
            let privileges = Privileges::enable(PRIVILEGES);
            if let Err(why) = &privileges {
                out.lines.push(format!("what an earlier install set aside is deleted without backup intent: {why}"));
            }
            for p in left {
                // The administrators' and closed first, whoever owns it now
                // (a link is left to delete_tree, as itself).
                if let Some(name) = p.file_name() {
                    if let Err(e) = lock_down(self.dir, &name.to_string_lossy()) {
                        out.lines.push(format!("{} couldn't be made the administrators' ({e})", p.display()));
                    }
                }
                match delete_tree(&p) {
                    Ok(()) => out.lines.push(format!("{} is deleted: an earlier install set it aside", p.display())),
                    Err(e) => out.lines.push(format!("{} couldn't be deleted ({e})", p.display())),
                }
            }
        }

        /// The folder `below` the data folder renamed whole to
        /// [`super::aside_name`] beside it, its own list given to SYSTEM and
        /// the administrators alone (what is below it keeps its own),
        /// deleted, and made again, empty, as `validator init` makes it.
        /// Both names are directly in the data folder, which no other
        /// account may change; a rename moves a link as itself, and Windows
        /// refuses it while a program has anything in the folder open (tried
        /// again for a few seconds, as a virus scanner lets go). Only a
        /// handle on the folder itself goes with it. What couldn't be
        /// deleted is left under its new name, which nothing reads and no
        /// check refuses, for the next install. The note for the log.
        fn set_aside(&mut self, below: &Path, svc: &str) -> Result<String, String> {
            self.ready()?;
            // From the rename to the delete: the folder another account may
            // have shut the administrators out of is moved, closed and
            // deleted with backup intent. Without the privileges (this
            // computer's policy), what the administrators may do still is.
            let _privileges = Privileges::enable(PRIVILEGES).ok();
            let top = self.dir.join(below);
            let stamp = p2p::tor::storage::utc_stamp(std::time::SystemTime::now());
            let name = super::aside_name(&below.to_string_lossy(), &stamp);
            let aside = self.dir.join(&name);
            let mut tries = 0;
            while let Err(e) = std::fs::rename(&top, &aside) {
                tries += 1;
                if tries == 5 {
                    // 5 and 32: access denied, a sharing violation.
                    return Err(if matches!(e.raw_os_error(), Some(5 | 32)) {
                        format!(
                            "Windows didn't let it move ({e}): a program has something in it open, a validator or \
                             another account's. Restart Windows, then run the installer again"
                        )
                    } else {
                        format!("Windows didn't let it move ({e})")
                    });
                }
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
            let link = std::fs::symlink_metadata(&aside)
                .map(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
                .unwrap_or(true);
            let mut note = if link {
                // A link there: deleted as itself, nothing it points to
                // touched.
                match std::fs::remove_dir(&aside).or_else(|_| std::fs::remove_file(&aside)) {
                    Ok(()) => "it was a link, deleted as itself".to_string(),
                    Err(e) => {
                        format!("it was a link, set aside as {}, which couldn't be deleted ({e})", aside.display())
                    }
                }
            } else {
                // The administrators' and closed first, on its own handles,
                // so nothing passed on from the data folder by path ever
                // reaches into it again, whoever owned it.
                let closed = lock_down(self.dir, &name);
                match (delete_tree(&aside), closed) {
                    (Ok(()), _) => "it is deleted with all it held".to_string(),
                    (Err(e), Ok(())) => format!(
                        "it is set aside as {}, now the administrators' with its own list closed to every other \
                         account, and couldn't be deleted ({e}); the next install deletes it",
                        aside.display()
                    ),
                    (Err(e), Err(c)) => format!(
                        "it is set aside as {}, which couldn't be closed ({c}) or deleted ({e}); the next install \
                         deletes it",
                        aside.display()
                    ),
                }
            };
            if let Err(e) =
                crate::common::make_dir(&top, true).map_err(|e| e.to_string()).and_then(|()| adopt_path(&top, svc))
            {
                note.push_str(&format!("; it couldn't be made again ({e}), so the validator makes it when it starts"));
            }
            Ok(note)
        }
    }

    /// The folder `name` directly in the data folder `dir`, set aside, made
    /// the administrators' with its own list closed to every other account
    /// ([`ASIDE_SDDL`]), in one change on one handle opened with no link
    /// followed and with backup intent: with the backup, restore and
    /// take-ownership privileges enabled (SYSTEM and an elevated
    /// administrator hold them), Windows grants that whatever its list or
    /// owner says. The privileges go back as they were. A file there is
    /// left as it is: it could have another name, outside the data folder.
    fn lock_down(dir: &Path, name: &str) -> Result<(), String> {
        let _privileges = Privileges::enable(PRIVILEGES)?;
        let h = match crate::updater::windows::open_backup_below(dir, Path::new(name)) {
            Ok(Some(h)) => h,
            Ok(None) => return Err("this Windows can't open it without following a link".into()),
            Err(e) => return Err(e.to_string()),
        };
        let a = h.metadata().map_err(|e| e.to_string())?.file_attributes();
        if a & FILE_ATTRIBUTE_DIRECTORY == 0 || a & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err("it isn't a plain folder, so it stays as it is".into());
        }
        crate::updater::windows::set_owner_and_list_on(&h, &format!("O:BA{ASIDE_SDDL}")).map_err(|e| e.to_string())
    }

    /// What opens what another account shut the administrators out of:
    /// held, not enabled, by SYSTEM and an elevated administrator.
    pub(super) const PRIVILEGES: &[&str] = &["SeBackupPrivilege", "SeRestorePrivilege", "SeTakeOwnershipPrivilege"];

    /// Privileges enabled in this process's token, each put back as it was
    /// when this is dropped.
    pub(super) struct Privileges {
        token: windows_sys::Win32::Foundation::HANDLE,
        before: Vec<windows_sys::Win32::Security::TOKEN_PRIVILEGES>,
    }

    impl Privileges {
        /// Enables each of `names`, held, not enabled, by SYSTEM and an
        /// elevated administrator.
        ///
        /// # Errors
        ///
        /// One can't be looked up or enabled (this account doesn't hold it).
        pub(super) fn enable(names: &[&str]) -> Result<Privileges, String> {
            use windows_sys::Win32::Foundation::{HANDLE, LUID};
            use windows_sys::Win32::Security::{
                AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
                TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
            };
            use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
            let mut token: HANDLE = null_mut();
            // SAFETY: the current process's pseudo-handle; Windows writes
            // `token`.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut token) } == 0
            {
                return Err(format!("this process's token can't be opened (Windows error {})", last_error()));
            }
            let mut held = Privileges { token, before: Vec::new() };
            for name in names {
                let w = wide(OsStr::new(name));
                let mut luid = LUID { LowPart: 0, HighPart: 0 };
                // SAFETY: `w` is NUL-terminated; Windows writes `luid`.
                if unsafe { LookupPrivilegeValueW(std::ptr::null(), w.as_ptr(), &mut luid) } == 0 {
                    return Err(format!("{name} can't be looked up (Windows error {})", last_error()));
                }
                let new = TOKEN_PRIVILEGES {
                    PrivilegeCount: 1,
                    Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
                };
                // SAFETY: zeroed is a valid TOKEN_PRIVILEGES, which Windows
                // fills with what it changed.
                let mut before: TOKEN_PRIVILEGES = unsafe { std::mem::zeroed() };
                let mut size = 0u32;
                // SAFETY: `token` is open with TOKEN_ADJUST_PRIVILEGES; `new`
                // and `before` live through the call, `before` the size given.
                let ok = unsafe {
                    AdjustTokenPrivileges(token, 0, &new, size_of::<TOKEN_PRIVILEGES>() as u32, &mut before, &mut size)
                };
                let err = last_error();
                // Without the privilege it succeeds too, with
                // ERROR_NOT_ALL_ASSIGNED.
                if ok == 0 || err == 1300 {
                    return Err(format!("{name} can't be enabled (Windows error {err})"));
                }
                held.before.push(before);
            }
            Ok(held)
        }
    }

    impl Drop for Privileges {
        fn drop(&mut self) {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::Security::AdjustTokenPrivileges;
            for before in self.before.iter().rev().filter(|b| b.PrivilegeCount > 0) {
                // SAFETY: the token is open with TOKEN_ADJUST_PRIVILEGES;
                // `before` is what Windows gave back for one change.
                unsafe { AdjustTokenPrivileges(self.token, 0, before, 0, null_mut(), null_mut()) };
            }
            // SAFETY: the handle OpenProcessToken gave, closed once.
            unsafe { CloseHandle(self.token) };
        }
    }

    /// [`Aside::ready`]'s checks, once: the data folder's own check with
    /// what an earlier set-aside left left out; the lock, taken first, so a
    /// validator started after it stops at its own; a Windows that opens
    /// with no link followed (10 version 1803 on), as every walk needs; and
    /// the service, which a validator started before the lock shows as
    /// starting or running.
    fn prepare(dir: &Path) -> Result<Option<std::fs::File>, String> {
        let shown = dir.to_string_lossy();
        match read(dir) {
            Ok(Some(mut f)) => {
                // Left out: what an earlier set-aside left, and the folders
                // set aside now, whatever is wrong with them.
                f.inside.retain(|i| !super::is_aside_name(&i.name) && !super::resettable(Path::new(&i.name)));
                if let Some(why) = super::data_dir_refusal(&shown, &f, false) {
                    return Err(format!("the data folder itself fails its check first: {why}"));
                }
            }
            Ok(None) => return Err("the data folder isn't there".into()),
            Err(e) => return Err(format!("the data folder can't be read ({e})")),
        }
        let held = node_lock(dir)?;
        if matches!(crate::updater::windows::open_owner_below(dir, Path::new("node.lock")), Ok(None)) {
            return Err("this Windows can't open what is in the data folder without following a link: Windows 10 \
                        version 1803 and later can"
                .into());
        }
        match super::scm::query(super::SERVICE_NAME) {
            Ok(Some(s)) if s.state != super::WinState::Stopped => {
                let ours = s
                    .config
                    .as_ref()
                    .and_then(|c| super::data_dir_arg(&c.command_line))
                    .is_none_or(|d| super::same_dir(&d, &shown, super::Platform::Windows));
                if ours {
                    return Err(format!("the {} service runs now", super::SERVICE_NAME));
                }
            }
            Ok(_) => {}
            Err(e) => return Err(format!("the {} service can't be read ({e})", super::SERVICE_NAME)),
        }
        Ok(held)
    }

    /// The data folder's `node.lock`, made if missing, opened as itself
    /// (never a link there), and locked: no validator runs on `dir` while
    /// it is held.
    ///
    /// # Errors
    ///
    /// A validator holds it, it is a link, or it can't be opened.
    fn node_lock(dir: &Path) -> Result<Option<std::fs::File>, String> {
        let path = node_api::DataDir::new(dir).lock();
        // Made if missing: a new file, never one there already, a link
        // included.
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&path)
        {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{} can't be made ({e})", path.display())),
        }
        // Opened to read, with no link followed below the data folder, as
        // every other open of what the service may change: a lock needs no
        // more.
        let mut fallback = std::fs::OpenOptions::new();
        fallback.read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        let f = crate::updater::windows::open_below(dir, &path, &fallback)
            .map_err(|e| format!("{} can't be opened ({e})", path.display()))?;
        let a = f.metadata().map_err(|e| format!("{}: {e}", path.display()))?.file_attributes();
        if a & FILE_ATTRIBUTE_REPARSE_POINT != 0 || names_of(&f)? != 1 {
            return Err(format!("{} is a link or has more than one name", path.display()));
        }
        match f.try_lock() {
            Ok(()) => Ok(Some(f)),
            Err(std::fs::TryLockError::WouldBlock) => Err("a validator runs on this folder now".into()),
            Err(std::fs::TryLockError::Error(e)) => Err(format!("{} can't be locked ({e})", path.display())),
        }
    }

    /// Deletes the folder `path` and all in it, never through a link: a
    /// link in it, or at `path` itself, is deleted as itself
    /// (`std::fs::remove_dir_all`, which opens nothing through a reparse
    /// point).
    fn delete_tree(path: &Path) -> std::io::Result<()> {
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 => {
                std::fs::remove_dir(path).or_else(|_| std::fs::remove_file(path))
            }
            Ok(m) if m.is_dir() => std::fs::remove_dir_all(path),
            Ok(_) => std::fs::remove_file(path),
            Err(e) => Err(e),
        }
    }

    /// The line for `path`, given to the administrators from `owner`.
    fn given(path: &Path, owner: &str) -> String {
        format!("{} was {owner}'s, an administrator's own account: now the administrators'", path.display())
    }

    /// What an item was: its owner before, whether it was given to the
    /// administrators, and whether it has more than one name.
    struct Seen {
        owner: Option<String>,
        given: bool,
        names: u32,
        adoptable: bool,
        /// An account other than SYSTEM, the administrators and the
        /// service that its list lets change it, entries passed on from
        /// above included.
        writer: Option<String>,
    }

    /// The data folder `dir` itself, opened by its path as itself:
    /// `Ok(Some(_))` when it is a plain folder (given to the administrators
    /// when [`super::adoptable`]), `Ok(None)` for a link or nothing.
    fn adopt_root(dir: &Path, members: &[String], svc: &str, give: bool) -> Result<Option<Seen>, String> {
        use windows_sys::Win32::Storage::FileSystem::WRITE_OWNER;
        let h = match std::fs::OpenOptions::new()
            .access_mode(WRITE_OWNER | READ_CONTROL | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(dir)
        {
            Ok(h) => h,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let a = h.metadata().map_err(|e| e.to_string())?.file_attributes();
        if a & FILE_ATTRIBUTE_REPARSE_POINT != 0 || a & FILE_ATTRIBUTE_DIRECTORY == 0 {
            return Ok(None);
        }
        adopt_on(&h, true, members, svc, give).map(Some)
    }

    /// `below` the folder `dir`, on one handle with no reparse point
    /// followed below `dir`: itself, then, when `deep` and a plain folder,
    /// what it holds. In a private tree (`deep`), anything left that isn't
    /// SYSTEM's, the administrators' or the service's is refused, with the
    /// fix; `top` names its tree.
    #[allow(clippy::too_many_arguments)]
    fn walk(
        dir: &Path,
        top: &Path,
        below: &Path,
        deep: bool,
        depth: usize,
        members: &[String],
        svc: &str,
        give: bool,
        seen: &mut usize,
        out: &mut super::Adopted,
    ) {
        let path = dir.join(below);
        let stop = |out: &mut super::Adopted, why: String| {
            if deep {
                out.refused.push(why);
            }
        };
        *seen += 1;
        if *seen > ADOPT_MAX || depth > ADOPT_DEPTH {
            if *seen == ADOPT_MAX + 1 || depth > ADOPT_DEPTH {
                stop(out, too_much(dir, top));
            }
            return;
        }
        let h = match crate::updater::windows::open_owner_below(dir, below) {
            Ok(Some(h)) => h,
            // A Windows that can't open with no link followed: nothing
            // below the folder is given, and its private folders can't be
            // checked.
            Ok(None) => {
                stop(
                    out,
                    format!(
                        "this Windows can't open what is in {} without following a link, so the service won't use {}: \
                     Windows 10 version 1803 and later can",
                        top.display(),
                        dir.display()
                    ),
                );
                return;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            Err(e) => {
                out.lines.push(format!("{} couldn't be given to the administrators ({e})", path.display()));
                stop(out, unreadable(dir, &path, &e.to_string()));
                return;
            }
        };
        let a = match h.metadata() {
            Ok(m) => m.file_attributes(),
            Err(e) => {
                stop(out, unreadable(dir, &path, &e.to_string()));
                return;
            }
        };
        if a & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            stop(
                out,
                format!(
                "{} is a link or a junction, so the service won't use {}: the validator's own account could have put \
                 it there. In PowerShell opened as administrator, cmd /c rmdir \"{}\" (or del for a file) removes the \
                 link and nothing it points to; then run the 6529 Validator installer again",
                path.display(),
                dir.display(),
                path.display()
            ),
            );
            return;
        }
        let folder = a & FILE_ATTRIBUTE_DIRECTORY != 0;
        match adopt_on(&h, folder, members, svc, give) {
            Ok(Seen { given: true, owner: Some(o), writer, .. }) => {
                out.lines.push(given(&path, &o));
                if let Some(w) = writer {
                    stop(out, writer_refusal(dir, top, &path, &w));
                }
            }
            Ok(s) => {
                let theirs = s.owner.clone().filter(|o| !super::admin_in(o) && o != svc);
                if s.names > 1 {
                    out.lines.push(format!("{} has more than one name, so it isn't given to anyone", path.display()));
                    if theirs.is_some() || s.writer.is_some() {
                        stop(out, names_refusal(dir, &path));
                    }
                } else if let Some(o) = theirs {
                    stop(out, private_refusal(dir, top, &path, &o, s.adoptable));
                } else if let Some(w) = s.writer {
                    stop(out, writer_refusal(dir, top, &path, &w));
                }
            }
            Err(e) => {
                out.lines.push(format!("{} couldn't be given to the administrators ({e})", path.display()));
                stop(out, unreadable(dir, &path, &e));
            }
        }
        if deep && folder {
            match std::fs::read_dir(&path) {
                Ok(rd) => {
                    for e in rd {
                        match e {
                            Ok(e) => walk(
                                dir,
                                top,
                                &below.join(e.file_name()),
                                true,
                                depth + 1,
                                members,
                                svc,
                                give,
                                seen,
                                out,
                            ),
                            Err(e) => stop(out, unreadable(dir, &path, &e.to_string())),
                        }
                    }
                }
                Err(e) => stop(out, unreadable(dir, &path, &e.to_string())),
            }
        }
    }

    /// Why the folder `dir` isn't used: `path` in it can't be read.
    fn unreadable(dir: &Path, path: &Path, e: &str) -> String {
        format!("{} can't be read ({e}), so the service won't use {}", path.display(), dir.display())
    }

    /// Why the folder `dir` isn't used: its private folder `top` holds more
    /// than the step looks at.
    fn too_much(dir: &Path, top: &Path) -> String {
        format!(
            "{} holds more than {ADOPT_MAX} items, or folders more than {ADOPT_DEPTH} deep, so the service won't use \
             {}: the rest can't be checked. Move what isn't the validator's out of it; then run the 6529 Validator \
             installer again",
            top.display(),
            dir.display()
        )
    }

    /// Why the folder `dir` isn't used: `path` in its private folder `top`
    /// lets `sid` change it.
    fn writer_refusal(dir: &Path, top: &Path, path: &Path, sid: &str) -> String {
        format!(
            "{} lets {sid} change it, so the service won't use {}: what is in {} must stay the validator's. In \
             PowerShell opened as administrator, icacls \"{}\" /reset /T /L /Q gives what is in it the folder's own \
             permissions; then run the 6529 Validator installer again",
            path.display(),
            dir.display(),
            top.display(),
            top.display()
        )
    }

    /// Why the folder `dir` isn't used: the file `path` has another name,
    /// which may be outside the folder, so its permissions are never
    /// changed here.
    fn names_refusal(dir: &Path, path: &Path) -> String {
        format!(
            "{} has more than one name, and another account owns it or may change it, so the service won't use {}: \
             its other name may be outside the folder. If the file is yours, in PowerShell opened as administrator, \
             copy it aside, del \"{}\" (which removes this name only), and copy it back; then run the 6529 Validator \
             installer again",
            path.display(),
            dir.display(),
            path.display()
        )
    }

    /// Why the folder `dir` isn't used: `path`, in its private folder `top`,
    /// is `owner`'s and isn't given to the administrators. The fix, for an
    /// item that is the holder's own: the folder's own permissions, then
    /// the administrators as its owner.
    fn private_refusal(dir: &Path, top: &Path, path: &Path, owner: &str, adoptable: bool) -> String {
        if adoptable {
            return format!(
                "{} is owned by {owner}, an administrator's own account, not the administrators, so the service \
                 won't use {}: any program that account runs could change it. {}",
                path.display(),
                dir.display(),
                super::ONE_ADMINS_FIX
            );
        }
        format!(
            "{} is owned by {owner}, not SYSTEM, the administrators or the service, and another account may change \
             it or it has more than one name, so the service won't use {}: what is in {} must stay the \
             validator's. If it is yours, in PowerShell opened as administrator: icacls \"{}\" /reset /T /L /Q, \
             then icacls \"{}\" /setowner *S-1-5-32-544 /T /L /Q; then run the 6529 Validator installer again",
            path.display(),
            dir.display(),
            top.display(),
            top.display(),
            top.display()
        )
    }

    /// What `h` is open on, given to the administrators when
    /// [`super::adoptable`] and, for a file (`folder` false), it has one
    /// name: its owner and list read, and its owner set, through that one
    /// handle.
    fn adopt_on(h: &std::fs::File, folder: bool, members: &[String], svc: &str, give: bool) -> Result<Seen, String> {
        let (owner, list) = security(h, true)?;
        let names = if folder { 1 } else { names_of(h)? };
        let adoptable =
            names == 1 && owner.as_deref().is_some_and(|o| super::adoptable(o, list.as_deref(), members, svc));
        let take = give && adoptable;
        if take {
            set_admins_owner(h)?;
        }
        let writer = match &list {
            None => Some("every account".to_string()),
            Some(l) => l.iter().find_map(|e| match e {
                Entry::Unknown => Some("another account".to_string()),
                Entry::Allow { sid, mask, .. } if !super::admin_in(sid) && sid != svc && mask & super::CHANGE != 0 => {
                    Some(sid.clone())
                }
                _ => None,
            }),
        };
        Ok(Seen { owner, given: take, names, adoptable, writer })
    }

    /// How many names the file `h` is open on has (hard links).
    fn names_of(h: &std::fs::File) -> Result<u32, String> {
        use windows_sys::Win32::Storage::FileSystem::{GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION};
        // SAFETY: the handle is open through the call; `info` is written by
        // Windows on success.
        unsafe {
            let mut info: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            if GetFileInformationByHandle(h.as_raw_handle(), &mut info) == 0 {
                return Err(format!("its names can't be read (Windows error {})", last_error()));
            }
            Ok(info.nNumberOfLinks)
        }
    }

    /// [`super::adopt_made`]: `path`, opened by its path as itself (a link
    /// is left as it is), given to the administrators when an
    /// administrator's own account owns it and no other account may change
    /// it; anything else stays as it is, for the check to judge.
    pub(super) fn adopt_path(path: &Path, svc: &str) -> Result<(), String> {
        use windows_sys::Win32::Storage::FileSystem::WRITE_OWNER;
        let h = match std::fs::OpenOptions::new()
            .access_mode(WRITE_OWNER | READ_CONTROL | FILE_READ_ATTRIBUTES)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
        {
            Ok(h) => h,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        let a = h.metadata().map_err(|e| e.to_string())?.file_attributes();
        if a & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Ok(());
        }
        let members = crate::updater::windows::admin_members();
        adopt_on(&h, a & FILE_ATTRIBUTE_DIRECTORY != 0, &members, svc, true).map(|_| ())
    }

    pub(super) fn own_by_admins(path: &Path) -> Result<(), String> {
        use windows_sys::Win32::Storage::FileSystem::WRITE_OWNER;
        let h = std::fs::OpenOptions::new()
            .access_mode(WRITE_OWNER | READ_CONTROL)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|e| e.to_string())?;
        set_admins_owner(&h)
    }

    /// Sets the administrators as the owner of what `h` is open on, with
    /// WRITE_OWNER.
    fn set_admins_owner(h: &std::fs::File) -> Result<(), String> {
        use windows_sys::Win32::Security::Authorization::SetSecurityInfo;
        use windows_sys::Win32::Security::{CreateWellKnownSid, WinBuiltinAdministratorsSid, SECURITY_MAX_SID_SIZE};
        // A u32 buffer, so the SID's sub-authorities are aligned.
        let mut sid = [0u32; SECURITY_MAX_SID_SIZE.div_ceil(4) as usize];
        let mut size = SECURITY_MAX_SID_SIZE;
        let psid: PSID = sid.as_mut_ptr().cast();
        // SAFETY: `sid` holds SECURITY_MAX_SID_SIZE bytes, as `size` says.
        if unsafe { CreateWellKnownSid(WinBuiltinAdministratorsSid, null_mut(), psid, &mut size) } == 0 {
            return Err(format!("the administrators' SID can't be made (Windows error {})", last_error()));
        }
        // SAFETY: the handle is open with WRITE_OWNER through the call;
        // `psid` is the SID made above.
        let rc = unsafe {
            SetSecurityInfo(
                h.as_raw_handle(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                psid,
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(format!("its owner can't be set to the administrators (Windows error {rc})"))
        }
    }

    /// Makes the folder `path`, whose parent exists, with the security
    /// descriptor `sddl` in the same call, so nothing can be put in it
    /// before its list applies. One made meanwhile is left for the checks
    /// that follow.
    pub(super) fn make(path: &Path, sddl: &str) -> Result<(), String> {
        let text = wide(OsStr::new(sddl));
        let mut sd: PSECURITY_DESCRIPTOR = null_mut();
        // SAFETY: `text` is NUL-terminated; on success Windows allocates
        // `sd`, freed below.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut sd, null_mut())
        } == 0
        {
            return Err(format!("the folder's permissions couldn't be built (Windows error {})", last_error()));
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let name = wide(path.as_os_str());
        // SAFETY: `name` is NUL-terminated; `sa` points at `sd`, alive until
        // it is freed after this call.
        let made = unsafe { CreateDirectoryW(name.as_ptr(), &sa) } != 0;
        let err = if made { 0 } else { last_error() };
        // SAFETY: `sd` came from ConvertStringSecurityDescriptorToSecurityDescriptorW.
        unsafe { LocalFree(sd) };
        if made || err == ERROR_ALREADY_EXISTS as i32 {
            Ok(())
        } else {
            Err(format!("Windows error {err}"))
        }
    }

    /// The redirection trust policy ([`super::trust_only_admins_links`]).
    /// The Windows error when this Windows has no such policy.
    pub(super) fn trust_only_admins_links() -> Result<(), i32> {
        use windows_sys::Win32::System::Threading::{ProcessRedirectionTrustPolicy, SetProcessMitigationPolicy};
        // PROCESS_MITIGATION_REDIRECTION_TRUST_POLICY is four bytes of
        // flags; bit 0 is EnforceRedirectionTrust.
        let flags: u32 = 1;
        // SAFETY: the buffer is the policy's four bytes, read during the call.
        let set = unsafe { SetProcessMitigationPolicy(ProcessRedirectionTrustPolicy, (&raw const flags).cast(), 4) };
        if set != 0 {
            Ok(())
        } else {
            Err(last_error())
        }
    }
}

/// The data folder the installed service runs, from its command line: the
/// Windows service's (the Service Control Manager's configuration), the
/// systemd unit's `ExecStart`, or the launchd daemon's arguments. None when
/// it can't be read.
fn service_data_dir(o: &Options, sys: &mut dyn System) -> Option<String> {
    match o.platform {
        Platform::Windows => data_dir_arg(&sys.windows_service().ok()??.config?.command_line),
        Platform::Linux | Platform::MacOs => unit_data_dir(o.platform),
    }
}

/// The data folder the installed systemd unit or launchd daemon runs, from
/// its file. None on Windows, or when there is none or it can't be read.
fn unit_data_dir(platform: Platform) -> Option<String> {
    match platform {
        Platform::Windows => None,
        Platform::Linux => ["/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"]
            .iter()
            .find_map(|d| std::fs::read_to_string(Path::new(d).join(format!("{SERVICE_NAME}.service"))).ok())?
            .lines()
            .find(|l| l.trim_start().starts_with("ExecStart="))
            .and_then(data_dir_arg),
        Platform::MacOs => launchd_data_dir(&std::fs::read_to_string(platform.service_file()?).ok()?),
    }
}

/// The service's own data folders on `platform`: its default one, and the
/// one its installed unit or daemon runs when that is another
/// (`service install --data-dir`). Each is made for the service alone,
/// even where it is its account's home, as on Linux, where the .deb and
/// `install` make the account with its data folder as its home (0.31.1).
pub fn service_folders(platform: Platform) -> Vec<std::path::PathBuf> {
    let default = platform.default_data_dir(std::env::var("ProgramData").ok().as_deref());
    std::iter::once(default).chain(unit_data_dir(platform)).map(std::path::PathBuf::from).collect()
}

/// The word after `--data-dir` in a command line, quoted or not.
pub(crate) fn data_dir_arg(line: &str) -> Option<String> {
    let rest = line.split_once("--data-dir")?.1.trim_start();
    let dir = match rest.strip_prefix('"') {
        Some(quoted) => quoted.split('"').next()?,
        None => rest.split_whitespace().next()?,
    };
    (!dir.is_empty()).then(|| dir.to_string())
}

/// The `<string>` after `<string>--data-dir</string>` in a launchd plist.
fn launchd_data_dir(plist: &str) -> Option<String> {
    let after = plist.split_once("<string>--data-dir</string>")?.1;
    let dir = after.split_once("<string>")?.1.split_once("</string>")?.0;
    Some(dir.replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&amp;", "&"))
}

/// Whether two data folder paths are the same folder: Windows' paths in
/// any case, either with a trailing separator.
fn same_dir(a: &str, b: &str, platform: Platform) -> bool {
    let trim = |s: &str| s.trim_end_matches(['/', '\\']).to_string();
    match platform {
        Platform::Windows => trim(a).eq_ignore_ascii_case(&trim(b)),
        _ => trim(a) == trim(b),
    }
}

/// Whether the systemd unit is installed: `install`'s, in
/// /etc/systemd/system, or the .deb's, in /lib/systemd/system (B143: `stop`
/// on a .deb install said there was nothing to stop, so nothing went on
/// file).
fn linux_unit_installed() -> bool {
    ["/etc/systemd/system", "/lib/systemd/system", "/usr/lib/systemd/system"]
        .iter()
        .any(|d| Path::new(d).join(format!("{SERVICE_NAME}.service")).exists())
}

/// Whether the service manager has the service set not to start and it is
/// not running (rc.7's Stop): the Windows service Manual or Disabled and
/// stopped; `systemctl is-enabled` disabled; `launchctl print-disabled
/// system` naming it disabled.
fn set_not_to_start(o: &Options, sys: &mut dyn System) -> bool {
    let out = |sys: &mut dyn System, args: &[&str]| {
        let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
        sys.run(&argv).map(|(_, out, _)| out).unwrap_or_default()
    };
    match o.platform {
        Platform::Windows => {
            // Manual or Disabled, and stopped: an older release's Stop, or
            // one set in the Services app. rc.13's Start sets it to start
            // before it takes the Stop off file, so it leaves no such state.
            // Not when its program is gone: what a failed first install
            // leaves (the service made, the files rolled back), which nobody
            // stopped. A configuration this account can't read is no Stop.
            let Ok(Some(service)) = sys.windows_service() else { return false };
            let Some(config) = &service.config else { return false };
            let program_there = program_of(&config.command_line).is_none_or(|p| Path::new(&p).exists());
            matches!(config.start, WinStart::Demand | WinStart::Disabled)
                && service.state == WinState::Stopped
                && program_there
        }
        // Set not to start and not running, as on Windows: a unit an
        // administrator disabled while it runs is no Stop.
        Platform::Linux => {
            out(sys, &["systemctl", "is-enabled", SERVICE_NAME]).trim() == "disabled"
                && !matches!(
                    out(sys, &["systemctl", "is-active", SERVICE_NAME]).trim(),
                    "active" | "activating" | "reloading"
                )
        }
        Platform::MacOs => {
            launchd_disabled(&out(sys, &["launchctl", "print-disabled", "system"]), LAUNCHD_LABEL)
                && !parse_launchctl_print(&out(sys, &["launchctl", "print", &format!("system/{LAUNCHD_LABEL}")]))
                    .running
        }
    }
}

/// Whether `launchctl print-disabled` lists `label` as disabled (macOS 14
/// says `=> disabled`, earlier ones `=> true`).
pub fn launchd_disabled(listing: &str, label: &str) -> bool {
    let quoted = format!("\"{label}\"");
    listing.lines().any(|l| {
        let l = l.trim();
        l.starts_with(&quoted) && (l.ends_with("=> disabled") || l.ends_with("=> true"))
    })
}

/// IDs from `dscl . -list /Users UniqueID` (or groups' `PrimaryGroupID`).
fn dscl_ids(out: &str) -> Vec<u32> {
    out.lines().filter_map(|l| l.split_whitespace().last()?.parse().ok()).collect()
}

/// A free ID for both the account and its group, in 300-499 (below 500,
/// macOS hides the account; Apple's own accounts use 200-299 and below).
pub fn free_mac_id(users: &str, groups: &str) -> Option<u32> {
    let taken: std::collections::BTreeSet<u32> = dscl_ids(users).into_iter().chain(dscl_ids(groups)).collect();
    (300..500).find(|id| !taken.contains(id))
}

fn shown(argv: &[String]) -> String {
    argv.iter()
        .map(|a| {
            if !a.is_empty() && a.chars().all(|c| c.is_ascii_alphanumeric() || "/._-=:@*,+\\()".contains(c)) {
                a.clone()
            } else {
                format!("\"{}\"", a.replace('"', "\\\""))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn describe(step: &Step) -> String {
    match step {
        Step::Run { argv, .. } => format!("run: {}", shown(argv)),
        Step::Write { path, contents, mode } => {
            let mut s = format!("write {path} (mode {mode:o}):\n");
            for l in contents.lines() {
                let _ = writeln!(s, "    | {l}");
            }
            s.trim_end().to_string()
        }
        Step::Remove { path } => format!("remove {path}"),
        Step::CreateDir { path } => format!("create the directory {path}"),
        Step::CreateMacUser { name } => format!(
            "create the hidden account {name} and its group with a free ID in 300-499 \
             (dscl . -create /Users/{name} UniqueID <id>, UserShell /usr/bin/false, \
             NFSHomeDirectory /var/empty, IsHidden 1)"
        ),
        Step::WaitStopped => format!("wait until {SERVICE_NAME} has stopped"),
        Step::WaitUnloaded => format!("wait until launchd has let the validator go ({MAC_RELOAD_TRIES} s at most)"),
        Step::Note(n) => n.clone(),
        Step::MakeUpdaterDir { path } => format!(
            "make the folder {path} for the automatic updater, with its own list of rights (SYSTEM and the \
             administrators alone), or check the one there"
        ),
        Step::MakeUpdaterProgramDir { path } => format!(
            "make the folder {path} for the automatic updater's program, with its own list of rights (SYSTEM \
             and the administrators full, Users read), or check the one there"
        ),
        Step::CopyUpdater { from, dir } => {
            format!("copy {from} to {dir}\\{UPDATER_EXE}, with its release.json, for the automatic updater")
        }
        Step::WriteUtf16 { path, contents } => {
            let mut s = format!("write {path} (UTF-16):\n");
            for l in contents.lines() {
                let _ = writeln!(s, "    | {l}");
            }
            s.trim_end().to_string()
        }
        Step::RemoveTree { path } => format!("remove {path} and everything in it"),
        Step::RemoveTaskFolder { folder } => {
            format!(
                "remove the Task Scheduler folder {folder} if it holds no task and no folder (it is left otherwise)"
            )
        }
        Step::KeepFile { data_dir, name } => format!(
            "make {data_dir}\\{name}\\{KEEP_FILE} anew, the administrators' with its own list, so {name} is never \
             empty"
        ),
        Step::CheckGuarded { path } => format!(
            "check that logs and run in {path} are plain folders the administrators own, that the service can't \
             delete or rename, each with the installer's file in it"
        ),
        Step::WaitUpdaterEnded { lock } => {
            format!("wait, for up to {UPDATER_END_SECS} seconds, until no run of the automatic updater holds {lock}")
        }
        Step::CheckDataDir { path, .. } => format!(
            "check that {path} is a plain folder that SYSTEM or the administrators own, that no other account \
             may change, with nothing in it another account put there"
        ),
        Step::MakeDataDir { path } => format!(
            "make the folder {path} with its permissions in one call (SYSTEM and the administrators full; \
             {SERVICE_NAME} may read it, add to it and change what is in it)"
        ),
        Step::Optional(inner) => format!("{} (if this fails, the rest goes on)", describe(inner)),
        Step::UnlessSet { step, .. } => format!("{} (unless its list is so already)", describe(step)),
        Step::Sequence { what, steps, on_fail } => {
            let mut s =
                format!("{what}, in order, stopping at the first step that fails (the rest of the plan goes on):");
            let indented = |s: &mut String, mark: &str, step: &Step| {
                for (i, l) in describe(step).lines().enumerate() {
                    let _ = write!(s, "\n    {}{l}", if i == 0 { mark } else { "   " });
                }
            };
            for (i, step) in steps.iter().enumerate() {
                indented(&mut s, &format!("{}. ", i + 1), step);
            }
            if !on_fail.is_empty() {
                s.push_str("\n    If a step fails, then:");
                for step in on_fail {
                    indented(&mut s, "-  ", step);
                }
            }
            s
        }
    }
}

fn create_mac_user(sys: &mut dyn System, name: &str) -> Result<(), String> {
    let list = |sys: &mut dyn System, what: &str, key: &str| -> Result<String, String> {
        let argv = vec!["dscl".to_string(), ".".into(), "-list".into(), what.into(), key.into()];
        match sys.run(&argv)? {
            (0, out, _) => Ok(out),
            (c, _, err) => Err(format!("dscl . -list {what}: exit {c}: {}", err.trim())),
        }
    };
    let users = list(sys, "/Users", "UniqueID")?;
    let groups = list(sys, "/Groups", "PrimaryGroupID")?;
    let id = free_mac_id(&users, &groups).ok_or("no free account ID in 300-499")?.to_string();
    let group = format!("/Groups/{name}");
    let user = format!("/Users/{name}");
    let real = "6529 validator";
    let cmds: [&[&str]; 13] = [
        &["-create", &group],
        &["-create", &group, "PrimaryGroupID", &id],
        &["-create", &group, "RealName", real],
        &["-create", &group, "Password", "*"],
        &["-create", &user],
        &["-create", &user, "UniqueID", &id],
        &["-create", &user, "PrimaryGroupID", &id],
        &["-create", &user, "UserShell", "/usr/bin/false"],
        &["-create", &user, "NFSHomeDirectory", "/var/empty"],
        &["-create", &user, "RealName", real],
        &["-create", &user, "Password", "*"],
        &["-create", &user, "IsHidden", "1"],
        &["-append", &group, "GroupMembership", name],
    ];
    for c in cmds {
        let mut argv = vec!["dscl".to_string(), ".".into()];
        argv.extend(c.iter().map(|s| s.to_string()));
        match sys.run(&argv)? {
            (0, _, _) => {}
            (code, _, err) => return Err(format!("{}: exit {code}: {}", shown(&argv), err.trim())),
        }
    }
    Ok(())
}

/// Waits until the Windows service has stopped, or is gone, as the Service
/// Control Manager reports it, for up to 60 s.
fn wait_stopped(sys: &mut dyn System) -> Result<(), String> {
    for _ in 0..120 {
        match sys.windows_service()? {
            None => return Ok(()),
            Some(s) if s.state == WinState::Stopped => return Ok(()),
            Some(_) => sys.sleep_ms(500),
        }
    }
    Err(format!("{SERVICE_NAME} did not stop within 60 s"))
}

/// Waits until launchd no longer has the validator's daemon loaded, as
/// `launchctl print` reports it (any exit but 0: not loaded, as the app
/// reads it), asking once a second, [`MAC_RELOAD_TRIES`] times at most.
fn wait_unloaded(sys: &mut dyn System) -> Result<(), String> {
    let print = ["launchctl".to_string(), "print".into(), format!("system/{LAUNCHD_LABEL}")];
    for i in 0..MAC_RELOAD_TRIES {
        if sys.run(&print)?.0 != 0 {
            return Ok(());
        }
        if i == 0 {
            sys.say(&format!("launchd has not let the validator go yet; waiting up to {MAC_RELOAD_TRIES} s."));
        }
        sys.sleep_ms(1000);
    }
    Err(format!(
        "launchd still had the validator loaded after {MAC_RELOAD_TRIES} s; check it with sudo validator service status"
    ))
}

/// Windows: why this process may not manage the service, asked of the
/// Service Control Manager itself (the right to create services, which it
/// grants Administrators and SYSTEM only), never whoami's words. None when
/// it may, or when Windows can't say (the steps then fail on their own).
fn rights_refusal(platform: Platform, sys: &mut dyn System) -> Option<String> {
    (platform == Platform::Windows && sys.elevated_admin() == Some(false))
        .then(|| "needs an Administrator PowerShell (or add --dry-run to see the steps)".to_string())
}

/// Carries out an action's plan. An install or a restart that would leave
/// the service started, and fails part way (after it stopped the service,
/// say), starts it once more, as it was: a failure leaves no validator off
/// that nobody stopped. Not while the holder's Stop is on file.
fn carry_out(
    o: &Options,
    action: &str,
    p: &Probe,
    steps: &[Step],
    sys: &mut dyn System,
    out: &mut String,
) -> Result<(), String> {
    let result = execute(steps, sys, out);
    let starts = steps.iter().any(|s| match s {
        Step::Run { argv, .. } => {
            let c = argv.join(" ");
            ["sc.exe start", "systemctl start", "systemctl restart", "launchctl bootstrap", "launchctl kickstart"]
                .iter()
                .any(|w| c.starts_with(w))
        }
        _ => false,
    });
    // "As it was": a service that was there, set to start, and no first
    // install waiting for its start (whose failed .msi rolls the program
    // back, or whose account may not exist yet).
    let was_set_to_start = p.service_exists && !p.new_file && !p.set_not_to_start && !p.stopped_file;
    // Never on a data folder that failed its check, or fails it now
    // (Windows): it may be another account's, or a link, since the plan
    // began.
    let failed_check = result
        .as_ref()
        .err()
        .and_then(|e| failed_step(steps, e))
        .is_some_and(|s| matches!(s, Step::CheckDataDir { .. }));
    let folder_refused = o.platform == Platform::Windows
        && (failed_check
            || match sys.data_folder(&o.data_dir) {
                Ok(Some(f)) => data_dir_refusal(&o.data_dir, &f, false).is_some(),
                Ok(None) | Err(_) => true,
            });
    if result.is_err() && folder_refused {
        let _ = writeln!(out, "The validator isn't started again: its data folder fails its check.");
    }
    if result.is_err() && matches!(action, "install" | "restart") && starts && was_set_to_start && !folder_refused {
        let _ = writeln!(out, "That step failed; starting the validator again, as it was:");
        if let Err(e) = execute(&start_steps(o, IntentEffect::StartNow), sys, out) {
            let _ = writeln!(out, "That failed too ({e}); start it with {}validator service start.", sudo(o.platform));
        }
    }
    result
}

/// What the Windows service reports when `validator run` ends though
/// nobody stopped the service: its exit code, but an exit 0 as
/// [`EXIT_UNASKED`], so the service's recovery actions start it again
/// (live bug 6: signing out of Windows ended the run cleanly, and the
/// validator stayed off until the next boot). Killed, with no code: 1.
// Only the Windows service's wrapper runs this; its tests run everywhere.
#[cfg(any(windows, test))]
pub fn unasked_exit_code(code: Option<i32>) -> u32 {
    match code.map(u32::try_from) {
        Some(Ok(0)) => EXIT_UNASKED,
        Some(Ok(c)) => c,
        _ => 1,
    }
}

/// The service-specific code of a run that ended by itself with exit 0
/// (BSD's EX_TEMPFAIL): a failure, which Windows' recovery restarts.
pub const EXIT_UNASKED: u32 = 75;

/// The step of `steps` that [`execute`]'s error `e` names ("step N (...)
/// failed: ...").
fn failed_step<'a>(steps: &'a [Step], e: &str) -> Option<&'a Step> {
    let n: usize = e.strip_prefix("step ")?.split_once(' ')?.0.parse().ok()?;
    steps.get(n.checked_sub(1)?)
}

/// Carries out a plan, printing each step; stops at the first failure.
///
/// # Errors
///
/// The failed step and why.
pub fn execute(steps: &[Step], sys: &mut dyn System, out: &mut String) -> Result<(), String> {
    for (i, step) in steps.iter().enumerate() {
        if !matches!(step, Step::Note(_)) {
            let _ = writeln!(out, "{}. {}", i + 1, describe(step).lines().next().unwrap_or(""));
        }
        perform(step, sys, out)
            .map_err(|e| format!("step {} ({}) failed: {e}", i + 1, describe(step).lines().next().unwrap_or("")))?;
    }
    Ok(())
}

/// One step of a plan ([`execute`]); `Err`: why it failed.
fn perform(step: &Step, sys: &mut dyn System, out: &mut String) -> Result<(), String> {
    match step {
        Step::Run { argv, ok, tries } => {
            let mut attempt = 1;
            let (code, stdout, stderr) = loop {
                let (code, stdout, stderr) = sys.run(argv)?;
                if ok.is_empty() || ok.contains(&code) || attempt >= *tries {
                    break (code, stdout, stderr);
                }
                // Once, live: a wait of up to a minute and more says so. A
                // bootstrap is where launchd's hold on the old daemon is the
                // likely cause; any other step's line names no cause.
                if attempt == 1 {
                    let detail = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
                    let bootstrap = matches!(&argv[..], [l, b, ..] if l == "launchctl" && b == "bootstrap");
                    let why = if bootstrap { " launchd may still be letting the old validator go." } else { "" };
                    sys.say(&format!(
                        "{}: exit {code} ({detail}).{why} Trying again, a second apart, up to {} more times.",
                        shown(argv),
                        *tries - 1
                    ));
                }
                attempt += 1;
                sys.sleep_ms(1000);
            };
            if !ok.is_empty() && !ok.contains(&code) {
                let detail = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
                let hint = match code {
                    5 if argv[0] == "sc.exe" || argv[0] == "icacls" => " (run PowerShell as Administrator)",
                    _ => "",
                };
                return Err(format!("exit {code}{hint}: {detail}"));
            }
        }
        Step::Write { path, contents, mode } => {
            if let Err(e) = sys.write(path, contents, *mode) {
                // The holder's Stop goes on: a service set not to start
                // and stopped, with no record, reads as an older
                // release's Stop, which the next install puts on file.
                if !path.ends_with(STOPPED_FILE) {
                    return Err(e);
                }
                let _ = writeln!(
                    out,
                    "   {path} could not be written ({e}). Stopping it and setting it not to start anyway, which \
                     counts as your Stop too."
                );
            }
        }
        Step::Remove { path } => sys.remove(path)?,
        Step::CreateDir { path } => sys.create_dir(path)?,
        Step::CreateMacUser { name } => create_mac_user(sys, name)?,
        Step::WaitStopped => wait_stopped(sys)?,
        Step::WaitUnloaded => wait_unloaded(sys)?,
        Step::Note(n) => {
            let _ = writeln!(out, "{n}");
        }
        Step::MakeUpdaterDir { path } => sys.make_updater_dir(path)?,
        Step::MakeUpdaterProgramDir { path } => sys.make_updater_program_dir(path)?,
        Step::CopyUpdater { from, dir } => sys.copy_updater(from, dir)?,
        Step::WriteUtf16 { path, contents } => sys.write_utf16(path, contents)?,
        Step::RemoveTree { path } => sys.remove_tree(path)?,
        Step::RemoveTaskFolder { folder } => {
            let said = match sys.run(&task_folder_removal(folder)) {
                Ok((0, stdout, _)) if !stdout.trim().is_empty() => {
                    stdout.trim().lines().last().unwrap_or_default().trim().to_string()
                }
                Ok((code, stdout, stderr)) => {
                    let why = if stderr.trim().is_empty() { stdout.trim() } else { stderr.trim() };
                    format!("the task folder {folder} is left: PowerShell ended with {code} ({why})")
                }
                Err(e) => format!("the task folder {folder} is left: {e}"),
            };
            let _ = writeln!(out, "   {said}");
        }
        Step::WaitUpdaterEnded { lock } => sys.wait_updater_ended(lock)?,
        Step::KeepFile { data_dir, name } => sys.keep_file(data_dir, name)?,
        Step::UnlessSet { path, name, account, step } => {
            if matches!(sys.data_folder(path), Ok(Some(f)) if list_set(&f, name.as_deref(), account)) {
                let _ = writeln!(out, "   its list is so already: nothing changed, nothing below it walked");
            } else {
                perform(step, sys, out)?;
            }
        }
        Step::CheckGuarded { path } => match sys.data_folder(path) {
            Ok(Some(f)) => {
                data_dir_refusal(path, &f, true).or_else(|| guarded_refusal(path, &f)).map_or(Ok(()), Err)?
            }
            Ok(None) => return Err(format!("{path} isn't there")),
            Err(e) => return Err(format!("{path} can't be read ({e}), so the service won't use it")),
        },
        Step::CheckDataDir { path, granted } => match sys.data_folder(path) {
            Ok(Some(f)) => data_dir_refusal(path, &f, *granted).map_or(Ok(()), Err)?,
            Ok(None) => return Err(format!("{path} isn't there")),
            Err(e) => return Err(format!("{path} can't be read ({e}), so the service won't use it")),
        },
        Step::MakeDataDir { path } => sys.make_data_dir(path)?,
        Step::Optional(inner) => {
            if let Err(e) = perform(inner, sys, out) {
                let _ = writeln!(out, "   that didn't work ({e}); the rest goes on");
            }
        }
        Step::Sequence { what, steps, on_fail } => {
            let first_line = |s: &Step| describe(s).lines().next().unwrap_or("").to_string();
            // A step's own lines (a sequence inside this one) one level in.
            let mut run = |step: &Step, out: &mut String| {
                let mut lines = String::new();
                let result = perform(step, sys, &mut lines);
                for l in lines.lines() {
                    let _ = writeln!(out, "   {l}");
                }
                result
            };
            for (i, step) in steps.iter().enumerate() {
                let _ = writeln!(out, "   {}. {}", i + 1, first_line(step));
                let Err(e) = run(step, out) else { continue };
                let _ = writeln!(out, "   that didn't work ({e}), so {what} stops here");
                for undo in on_fail {
                    // A note says itself; another step is named first.
                    if !matches!(undo, Step::Note(_)) {
                        let _ = writeln!(out, "   then: {}", first_line(undo));
                    }
                    if let Err(e) = run(undo, out) {
                        let _ = writeln!(out, "   that didn't work either ({e})");
                    }
                }
                let _ = writeln!(out, "   The rest of the plan goes on.");
                break;
            }
        }
    }
    Ok(())
}

/// Prints a plan without carrying it out. A note of what the real run
/// leaves in place is said as what would be (round 3: a dry run ended "The
/// service is enabled and started").
pub fn dry_run(o: &Options, action: &str, steps: &[Step]) -> String {
    let mut out = format!("validator service {action} --dry-run, {}: nothing is changed.\n", o.platform.manager());
    let mut n = 0;
    for step in steps {
        if let Step::Note(note) = step {
            let note = note.replacen(
                "The service is enabled and started;",
                "Then the service would be enabled and started;",
                1,
            );
            let _ = writeln!(out, "{note}");
        } else {
            n += 1;
            let _ = writeln!(out, "{n}. would {}", describe(step));
        }
    }
    out
}

fn service_status(o: &Options, sys: &mut dyn System) -> (ServiceState, String) {
    let svc = |args: &[&str]| -> Vec<String> { args.iter().map(|s| s.to_string()).collect() };
    let st = match o.platform {
        Platform::Linux => {
            if !linux_unit_installed() {
                ServiceState::default()
            } else {
                let argv = svc(&[
                    "systemctl",
                    "show",
                    SERVICE_NAME,
                    "-p",
                    "LoadState,ActiveState,SubState,UnitFileState,MainPID,ExecMainStatus",
                ]);
                match sys.run(&argv) {
                    Ok((0, out, _)) => parse_systemctl_show(&out),
                    _ => ServiceState { installed: true, state: "unknown".into(), ..Default::default() },
                }
            }
        }
        Platform::MacOs => {
            if !o.platform.service_file().is_some_and(|f| Path::new(&f).exists()) {
                ServiceState::default()
            } else {
                match sys.run(&svc(&["launchctl", "print", &format!("system/{LAUNCHD_LABEL}")])) {
                    Ok((0, out, _)) => parse_launchctl_print(&out),
                    _ => ServiceState { installed: true, state: "not loaded".into(), ..Default::default() },
                }
            }
        }
        Platform::Windows => match sys.windows_service() {
            Ok(Some(service)) => service_state_of(&service),
            Ok(None) => ServiceState::default(),
            Err(e) => ServiceState { installed: true, state: format!("unknown: {e}"), ..Default::default() },
        },
    };
    let dir = Path::new(&o.data_dir);
    let waits = run_waits(dir, st.pid);
    let (st, held) = with_record(st, &stop_record(dir), waits, o.platform);
    let mut out = String::new();
    if !st.installed {
        let _ = writeln!(out, "{SERVICE_NAME}: not installed ({}).", o.platform.manager());
        let _ = writeln!(out, "Install it with: {}validator service install", sudo(o.platform));
        return (st, out);
    }
    let _ = write!(out, "{SERVICE_NAME}: installed ({}); ", o.platform.manager());
    let _ = write!(out, "{}", if st.running { "running" } else { "not running" });
    if !st.state.is_empty() {
        let _ = write!(out, ", state {}", st.state);
    }
    if let Some(pid) = st.pid {
        let _ = write!(out, ", pid {pid}");
    }
    if let Some(e) = st.enabled {
        let words = match (e, st.delayed) {
            (true, true) => "starts with the machine, a little after the others",
            (true, false) => "starts with the machine",
            (false, _) => "does not start with the machine",
        };
        let _ = write!(out, "; {words}");
    }
    if let (false, Some(code)) = (st.running, st.last_exit) {
        let _ = write!(out, "; last exit code {code}");
        if o.platform == Platform::Windows && code == i64::from(EXIT_UNASKED) {
            let _ = write!(out, " (it ended by itself, so Windows starts it again)");
        }
    }
    let _ = writeln!(out, ".");
    if let Some(line) = held {
        let _ = writeln!(out, "{line}");
    }
    let _ = writeln!(out, "The validator's own status: {}", as_service(o, "status"));
    (st, out)
}

/// Only a dry run plans as it can see: an install that can't read the data
/// folder can't tell whether the holder stopped the validator.
fn unreadable_refusal(o: &Options, state: DirState) -> Option<String> {
    (state == DirState::Unreadable).then(|| {
        format!(
            "{} cannot be read with these rights, so the install can't tell whether you stopped the validator; \
             run it {}",
            o.data_dir,
            if o.platform == Platform::Windows { "in an Administrator PowerShell" } else { "with sudo" }
        )
    })
}

/// Whether the run in `dir` waits for Start: its start file holds no step
/// and says why, and its page is not up (the eleventh review: a record on
/// file beside a run that didn't stop is no wait).
fn run_waits(dir: &Path, pid: Option<u32>) -> bool {
    let data = node_api::DataDir::new(dir.to_path_buf());
    let Some(p) = std::fs::read(data.progress_file())
        .ok()
        .and_then(|b| serde_json::from_slice::<node_api::progress::Progress>(&b).ok())
    else {
        return false;
    };
    let waiting = p.steps.is_empty() && p.events.last().is_some_and(|e| e.text.starts_with(HOLDER_STOPPED_MARK));
    // The service manager's own process when it names one (a page left
    // by a run killed before is no run); else no page up.
    waiting
        && match pid {
            Some(pid) => p.pid == pid,
            None => !dir.join("run").join("api.json").exists(),
        }
}

/// The service manager's state with the holder's record beside it. Only a
/// record that is there counts: a run the service manager started while it
/// is waits and signs nothing, so it is not "running" (exit 3, not 0, for a
/// watchdog). A record this account can't look at (a status run without
/// root, the folder being the service's) changes nothing but a line that
/// says so: a signing validator is never shown as stopped.
fn with_record(
    mut st: ServiceState,
    record: &Record,
    waits: bool,
    platform: Platform,
) -> (ServiceState, Option<String>) {
    if !st.installed {
        return (st, None);
    }
    match record {
        Record::Absent => (st, None),
        // A run going on beside the Stop that didn't wait (a stop that
        // failed): running, and said so.
        Record::Present if st.running && !waits => {
            let line = format!(
                "Your Stop is on file ({STOPPED_FILE}), but the validator still runs: stop it again with \
                 {}validator service stop.",
                sudo(platform)
            );
            (st, Some(line))
        }
        Record::Present => {
            if st.running {
                st.running = false;
                st.state = format!("{}, waiting for Start", st.state);
            }
            let line = format!(
                "Stopped by you ({STOPPED_FILE} is on file): it signs nothing until {}validator service start.",
                sudo(platform)
            );
            (st, Some(line))
        }
        Record::Unreadable(e) => {
            let line = format!(
                "Whether you stopped it can't be read here ({STOPPED_FILE}: {e}); run this with {} to see.",
                if platform == Platform::Windows { "Administrator rights" } else { "sudo" }
            );
            (st, Some(line))
        }
    }
}

fn sudo(p: Platform) -> &'static str {
    match p {
        Platform::Windows => "",
        _ => "sudo ",
    }
}

fn is_root(sys: &mut dyn System) -> bool {
    matches!(sys.run(&["id".to_string(), "-u".into()]), Ok((0, out, _)) if out.trim() == "0")
}

/// The options from the flags, with the defaults of `platform`.
///
/// # Errors
///
/// A bad path or account name, or `--user` on Windows.
pub fn options(
    platform: Platform,
    data_dir: Option<&str>,
    user: Option<&str>,
    binary: Option<&str>,
    current_exe: &str,
) -> Result<Options, String> {
    let program_data = std::env::var("ProgramData").ok();
    let data_dir = match data_dir {
        Some(d) => check_path(platform, "--data-dir", d)?,
        None => platform.default_data_dir(program_data.as_deref()),
    };
    let user = match (platform, user) {
        (Platform::Windows, Some(_)) => {
            return Err(format!(
                "--user: the Windows service always runs as its own account, {}",
                Platform::Windows.default_user()
            ))
        }
        (_, Some(u)) => {
            check_user(u)?;
            u.to_string()
        }
        (_, None) => platform.default_user().to_string(),
    };
    let binary = check_path(platform, "--binary", binary.unwrap_or(current_exe))?;
    if platform == Platform::Windows && !binary.to_ascii_lowercase().ends_with(".exe") {
        return Err(format!("--binary {binary}: the validator program on Windows is validator.exe"));
    }
    Ok(Options { platform, binary, data_dir, user })
}

/// This binary, or the stable path when that is where this binary is.
fn default_binary(platform: Platform) -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot tell where this binary is ({e}); give --binary"))?;
    let canonical = std::fs::canonicalize(&exe).unwrap_or_else(|_| exe.clone());
    if let Some(stable) = platform.stable_binary() {
        if std::fs::canonicalize(stable).is_ok_and(|s| s == canonical) {
            return Ok(stable.to_string());
        }
    }
    let s = canonical.to_string_lossy().into_owned();
    // canonicalize gives \\?\C:\... on Windows; the service manager wants C:\...
    Ok(s.strip_prefix("\\\\?\\").map(str::to_string).unwrap_or(s))
}

fn absolute(path: &str) -> String {
    std::path::absolute(path).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|_| path.to_string())
}

/// Runs `validator service ...`.
pub fn run(args: &[String]) -> ExitCode {
    if args.iter().any(|a| a == "--help" || a == "-h") {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let parsed = match cli::parse(&cli::SERVICE, args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("validator service: {e}\n\n{HELP}");
            return ExitCode::from(cli::exit::USAGE);
        }
    };
    let action = parsed.positional[0].as_str();
    if action == "run" {
        return windows::dispatch(parsed.get("--data-dir"));
    }
    // SYSTEM (the .msi) and the administrators run the rest in a folder the
    // service's account can change: no link it made is followed.
    #[cfg(windows)]
    trust_only_admins_links();
    if action == "add-user" {
        return add_user(&parsed);
    }
    if action == "record-stop" || action == "clear-stop" {
        return record(&parsed, action == "record-stop");
    }
    if action == "firewall" {
        return firewall(&parsed);
    }
    if action == "remove-updater" {
        // The .msi's RemoveUpdater, as SYSTEM, when the product goes.
        // Without an administrator's rights none of it would work, and it
        // would say only that each step failed.
        if RealSystem.elevated_admin() == Some(false) {
            eprintln!("validator service remove-updater: needs PowerShell opened as administrator");
            return ExitCode::from(cli::exit::FAILED);
        }
        let mut out = String::from("validator service remove-updater:\n");
        let result = execute(&plan_remove_updater(), &mut RealSystem, &mut out);
        print!("{out}");
        return match result {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("validator service remove-updater: {e}");
                ExitCode::from(cli::exit::FAILED)
            }
        };
    }
    if parsed.get("--sid").is_some() || parsed.get("--name").is_some() {
        eprintln!("validator service {action}: --sid and --name are for add-user\n\n{HELP}");
        return ExitCode::from(cli::exit::USAGE);
    }
    if !["install", "uninstall", "status", "start", "stop", "restart"].contains(&action) {
        eprintln!("validator service: unknown action {action:?}\n\n{HELP}");
        return ExitCode::from(cli::exit::USAGE);
    }
    let Some(platform) = Platform::current() else {
        eprintln!(
            "validator service: this operating system has no supported service manager; run `validator run` instead"
        );
        return ExitCode::from(cli::exit::FAILED);
    };
    let o = default_binary(platform).and_then(|exe| {
        let data_dir = parsed.get("--data-dir").map(absolute);
        let binary = parsed.get("--binary").map(absolute);
        options(platform, data_dir.as_deref(), parsed.get("--user"), binary.as_deref(), &exe)
    });
    let o = match o {
        Ok(o) => o,
        Err(e) => {
            eprintln!("validator service {action}: {e}");
            return ExitCode::from(cli::exit::USAGE);
        }
    };
    let sys: &mut dyn System = &mut RealSystem;
    if action == "status" {
        let (st, text) = service_status(&o, sys);
        print!("{text}");
        return ExitCode::from(match (st.installed, st.running) {
            (true, true) => cli::exit::OK,
            (true, false) => cli::exit::WAITING,
            _ => cli::exit::FAILED,
        });
    }
    let dry = parsed.has("--dry-run");
    if action == "install" && !dry && !Path::new(&o.binary).is_file() {
        eprintln!("validator service install: no program at {}; give --binary", o.binary);
        return ExitCode::from(cli::exit::FAILED);
    }
    if action == "install" && !dry {
        if let Some(e) = unreadable_refusal(&o, dir_state(&o.data_dir)) {
            eprintln!("validator service install: {e}");
            return ExitCode::from(cli::exit::FAILED);
        }
    }
    // What an administrator's own account owns in the data folder, and no
    // other account may change, is the administrators' before the check,
    // in a run with their rights only (never a dry run); and `tor` or `p2p`
    // with anything wrong in it is set aside and deleted whole, when no
    // validator runs there (adopt_admins_own_and_reset). Each step and why
    // one didn't happen is a line here.
    if action == "install"
        && !dry
        && platform == Platform::Windows
        && (sys.running_as_system() || sys.elevated_admin() == Some(true))
    {
        // What it couldn't give, the check below says, after the folder's
        // own refusal, whose fix comes first.
        for line in &sys.adopt_admins_own(&o.data_dir).lines {
            println!("{line}");
        }
    }
    let p = probe(&o, sys);
    let planned = match action {
        "install" => plan_install(&o, &p),
        "start" => plan_start(&o, &p),
        "stop" => Ok(plan_stop(&o, &p)),
        "restart" => plan_restart(&o, &p),
        _ => Ok(plan_uninstall(&o, &p)),
    };
    let mut steps = match planned {
        Ok(s) => s,
        Err(e) => {
            eprintln!("validator service {action}: {e}");
            return ExitCode::from(cli::exit::FAILED);
        }
    };
    // One validator per data directory: a service started beside one that
    // runs there now waits for its lock (round 3: a dry run on such a
    // directory said nothing of it).
    if action == "install" && running_beside(&o) {
        steps.insert(0, Step::Note(running_note(&o)));
    }
    if dry {
        print!("{}", dry_run(&o, action, &steps));
        return ExitCode::SUCCESS;
    }
    if let Some(e) = rights_refusal(platform, sys) {
        eprintln!("validator service {action}: {e}");
        return ExitCode::from(cli::exit::FAILED);
    }
    if platform != Platform::Windows && !is_root(sys) {
        eprintln!("validator service {action}: needs root; run it with sudo (or add --dry-run to see the steps)");
        return ExitCode::from(cli::exit::FAILED);
    }
    let mut out = format!("validator service {action}, {}:\n", platform.manager());
    let result = carry_out(&o, action, &p, &steps, sys, &mut out);
    print!("{out}");
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("validator service {action}: {e}");
            ExitCode::from(cli::exit::FAILED)
        }
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod job;

/// `validator service run`: the Windows service's entry point.
#[cfg(windows)]
mod windows {
    use super::job::{self, Job};
    use super::SERVICE_NAME;
    use crate::cli;
    use std::ffi::OsString;
    use std::io::Write as _;
    use std::os::windows::process::CommandExt as _;
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, ExitCode, Stdio};
    use std::sync::mpsc;
    use std::sync::OnceLock;
    use std::time::Duration;
    use windows_service::service::{
        ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::{define_windows_service, service_dispatcher};

    /// No console window for the child.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    /// `ERROR_FAILED_SERVICE_CONTROLLER_CONNECT`: not started by the
    /// service manager.
    const NOT_A_SERVICE: i32 = 1063;

    static DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

    define_windows_service!(ffi_service_main, service_main);

    pub(super) fn dispatch(data_dir: Option<&str>) -> ExitCode {
        let Some(dir) = data_dir else {
            eprintln!("validator service run: --data-dir is required");
            return ExitCode::from(cli::exit::USAGE);
        };
        let _ = DATA_DIR.set(PathBuf::from(dir));
        match service_dispatcher::start(SERVICE_NAME, ffi_service_main) {
            Ok(()) => ExitCode::SUCCESS,
            Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(NOT_A_SERVICE) => {
                eprintln!(
                    "validator service run: this is how the Windows service manager starts the validator; \
                     to run it in this window, use `validator run --data-dir \"{dir}\"`"
                );
                ExitCode::from(cli::exit::USAGE)
            }
            Err(e) => {
                eprintln!("validator service run: {e}");
                ExitCode::from(cli::exit::FAILED)
            }
        }
    }

    /// `logs` in the data folder `dir`, made if missing, but never the
    /// data folder itself: install makes that, with its permissions.
    fn logs_dir(dir: &Path) -> std::io::Result<PathBuf> {
        let logs = dir.join("logs");
        match std::fs::create_dir(&logs) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => Err(e),
            _ => Ok(logs),
        }
    }

    fn log(dir: &Path, line: &str) {
        let Ok(logs) = logs_dir(dir) else { return };
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(logs.join("service.log")) {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs());
            let _ = writeln!(f, "unix {} {line}", now.unwrap_or(0));
        }
    }

    fn service_main(_arguments: Vec<OsString>) {
        let dir = DATA_DIR.get().cloned().unwrap_or_default();
        if let Err(e) = run_service(&dir) {
            log(&dir, &format!("the service wrapper failed: {e}"));
        }
    }

    /// `validator run`, as the service runs it.
    fn command(dir: &Path) -> std::io::Result<Command> {
        let exe = std::env::current_exe()?;
        let logs = logs_dir(dir)?;
        let stderr = std::fs::File::create(logs.join("service-stderr.log"))?;
        let mut cmd = Command::new(exe);
        cmd.arg("run")
            .arg("--data-dir")
            .arg(dir)
            .arg("--no-browser")
            .current_dir(dir)
            // The run says it was started by the service manager, which
            // starts it again after a failure (run/progress.json).
            .env("VALIDATOR_UNDER_SERVICE", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(stderr));
        // An empty or malformed GOMEMLIMIT the service was given goes to
        // the run as given: its own main replaces it again, and its log
        // says so, which this wrapper's stderr never reaches.
        if let Some(given) = crate::REPLACED_GO_MEMORY_LIMIT.get() {
            cmd.env("GOMEMLIMIT", given);
        }
        Ok(cmd)
    }

    /// Starts `validator run` in `job` (super::job), so it and every
    /// program it starts end with the service. Returns the run and the job
    /// it runs in, None when Windows refused one: without a job the run
    /// still starts, as the day's vote matters more than what a stop
    /// leaves running.
    fn spawn(dir: &Path, job: Option<Job>) -> std::io::Result<(Child, Option<Job>)> {
        if let Some(job) = job {
            match job.spawn(&mut command(dir)?, CREATE_NO_WINDOW) {
                Ok(child) => return Ok((child, Some(job))),
                Err(e) => log(dir, &format!("validator run could not be started in a job object ({e}); starting it without one, so programs it starts can outlive a stop")),
            }
        }
        Ok((command(dir)?.creation_flags(CREATE_NO_WINDOW).spawn()?, None))
    }

    fn status(state: ServiceState, exit: ServiceExitCode, wait: Duration) -> ServiceStatus {
        ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: exit,
            checkpoint: 0,
            wait_hint: wait,
            process_id: None,
        }
    }

    fn run_service(dir: &Path) -> windows_service::Result<()> {
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let handler = move |event| match event {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                let _ = stop_tx.send(());
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        };
        let handle = service_control_handler::register(SERVICE_NAME, handler)?;
        let ok = ServiceExitCode::Win32(0);
        handle.set_service_status(status(ServiceState::StartPending, ok, Duration::from_secs(10)))?;
        // The holder's Stop on file, or no config.toml: nothing to run, and
        // a clean stop, so no recovery action follows. A start from
        // outside (a recovery restart, the Services app, sc start) runs
        // nothing while Stop is on file; Start removes it first.
        if let Some((why, code)) = super::not_started(dir) {
            log(dir, &format!("not started: {why}"));
            let code = if code == 0 { ok } else { ServiceExitCode::ServiceSpecific(code) };
            handle.set_service_status(status(ServiceState::Stopped, code, Duration::ZERO))?;
            return Ok(());
        }
        let job = Job::new()
            .map_err(|e| {
                log(
                    dir,
                    &format!("Windows refused a job object ({e}); programs validator run starts can outlive a stop"),
                )
            })
            .ok();
        let (mut child, job) = match spawn(dir, job) {
            Ok(started) => started,
            Err(e) => {
                log(dir, &format!("could not start validator run: {e}"));
                handle.set_service_status(status(
                    ServiceState::Stopped,
                    ServiceExitCode::ServiceSpecific(1),
                    Duration::ZERO,
                ))?;
                return Ok(());
            }
        };
        let held = if job.is_some() { "; it and every program it starts end with the service" } else { "" };
        log(dir, &format!("started validator run (pid {}){held}", child.id()));
        handle.set_service_status(status(ServiceState::Running, ok, Duration::ZERO))?;
        loop {
            match stop_rx.recv_timeout(Duration::from_millis(500)) {
                Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => {
                    handle.set_service_status(status(ServiceState::StopPending, ok, Duration::from_secs(30)))?;
                    // The run, then every program it started (Tor's bridge
                    // program, the Python reference), before Windows hears
                    // Stopped: an installer waiting on the stop then
                    // replaces files nothing holds open. Ended at once as a
                    // rule; one held in the kernel (a stuck disk or driver
                    // call) is not waited for past 20 s, so the service
                    // manager hears Stopped and an install or a Restart
                    // waiting on it goes on.
                    let ended = job::end_run(&mut child, job.as_ref(), Duration::from_secs(20));
                    if !ended.run {
                        log(dir, "validator run did not end within 20 s of being ended; reporting stopped anyway");
                    }
                    if !ended.rest {
                        log(dir, "a program validator run started did not end within 20 s; reporting stopped anyway");
                    }
                    // Killed on purpose: not an unclean end for the next
                    // start to report (run.rs, `run/running.json`).
                    let _ = std::fs::remove_file(dir.join("run").join("running.json"));
                    let progress = node_api::DataDir::new(dir).progress_file();
                    let _ = std::fs::remove_file(&progress);
                    // B145: the next run says it was stopped, and when.
                    let at = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_millis() as u64);
                    node_api::progress::write_stopped(&progress, at, "by Windows");
                    log(dir, "stopped by the service manager");
                    handle.set_service_status(status(ServiceState::Stopped, ok, Duration::ZERO))?;
                    return Ok(());
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    if let Ok(Some(exit)) = child.try_wait() {
                        // What it left running ends with it, so Windows'
                        // restart begins with nothing of this run.
                        if job.as_ref().is_some_and(|j| !j.end(Duration::from_secs(20))) {
                            log(dir, "a program validator run started did not end within 20 s of its end");
                        }
                        let code = exit.code().unwrap_or(1);
                        let reported = super::unasked_exit_code(exit.code());
                        log(dir, &format!("validator run exited with code {code}; nobody stopped the service, so it reports {reported} and Windows starts it again"));
                        let exit_code = ServiceExitCode::ServiceSpecific(reported);
                        handle.set_service_status(status(ServiceState::Stopped, exit_code, Duration::ZERO))?;
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// Waits up to `limit` for `child` to exit; whether it did (the Windows
/// service wrapper's stop).
#[cfg_attr(not(windows), allow(dead_code))]
pub fn wait_exit(child: &mut std::process::Child, limit: std::time::Duration) -> bool {
    let start = std::time::Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => return true,
            Ok(None) if start.elapsed() >= limit => return false,
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(50)),
            Err(_) => return false,
        }
    }
}

/// `validator service run` elsewhere: only the Windows service manager
/// uses it.
#[cfg(not(windows))]
mod windows {
    use crate::cli;
    use std::process::ExitCode;

    pub(super) fn dispatch(_data_dir: Option<&str>) -> ExitCode {
        eprintln!("validator service run: only the Windows service manager uses this; run `validator run` instead");
        ExitCode::from(cli::exit::USAGE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn linux() -> Options {
        options(Platform::Linux, None, None, Some("/usr/local/bin/validator"), "/x").unwrap()
    }

    fn mac() -> Options {
        options(Platform::MacOs, None, None, Some("/usr/local/bin/validator"), "/x").unwrap()
    }

    fn win() -> Options {
        Options {
            platform: Platform::Windows,
            binary: "C:\\Program Files\\6529 Validator\\validator.exe".into(),
            data_dir: "C:\\ProgramData\\6529-validator".into(),
            user: Platform::Windows.default_user().into(),
        }
    }

    /// The .msi's second copy of the program, which its steps run
    /// (packaging/windows/validator.wxs).
    const SETUP_EXE: &str = r"C:\Program Files\6529 Validator\validator-setup.exe";

    fn probe_with(data_dir: DirState, user_exists: bool, service_exists: bool) -> Probe {
        Probe {
            user_exists,
            group_exists: false,
            data_dir,
            service_exists,
            nologin: "/usr/sbin/nologin".into(),
            stopped_file: false,
            new_file: false,
            set_not_to_start: false,
            record_error: None,
            moves_from: None,
            system: true,
            updater_from: Some(Ok(SETUP_EXE.into())),
            data_dir_refusal: None,
            // init makes it.
            logs_dir: matches!(data_dir, DirState::Configured | DirState::Unreadable),
            run_dir: matches!(data_dir, DirState::Configured | DirState::Unreadable),
        }
    }

    /// rc.15's known issue: a validator kept disabled and started by hand,
    /// updated before it was started, finds a Stop on file. The command
    /// the changelog gives, `sudo validator service start`, sets the
    /// service to start with the computer, takes the Stop off file, and
    /// starts it, in that order.
    #[test]
    fn service_start_takes_off_a_stop_an_upgrade_put_on_file() {
        let disabled =
            Probe { stopped_file: true, set_not_to_start: true, ..probe_with(DirState::Configured, true, true) };
        let plan = plan_start(&linux(), &disabled).unwrap();
        assert_eq!(runs(&plan), ["systemctl enable 6529-validator", "systemctl start 6529-validator"], "{plan:?}");
        let at = |f: &dyn Fn(&Step) -> bool| plan.iter().position(f).unwrap();
        let run = |w: &'static str| move |s: &Step| matches!(s, Step::Run { argv, .. } if argv.join(" ") == w);
        let enable = at(&run("systemctl enable 6529-validator"));
        let off = at(&|s| matches!(s, Step::Remove { path } if path.ends_with(STOPPED_FILE)));
        let start = at(&run("systemctl start 6529-validator"));
        // Set to start before the Stop comes off: half way, either the Stop
        // still holds or the service is set to start (B143).
        assert!(enable < off && off < start, "{plan:?}");
    }

    /// B143: a validator the holder stopped stays stopped through `install`
    /// (every installer and upgrade runs it), on each platform, whether the
    /// Stop is on file or only rc.7's service setting; a first install, and
    /// one that runs, start as before.
    #[test]
    fn install_leaves_a_stopped_validator_stopped() {
        let starts = |steps: &[Step]| {
            runs(steps).iter().any(|r| {
                r.starts_with("systemctl enable")
                    || r.starts_with("systemctl restart")
                    || r.starts_with("launchctl bootstrap")
                    || r.starts_with("launchctl enable")
                    || r.ends_with("start= delayed-auto")
                    || r.starts_with("sc.exe start")
            })
        };
        let wrote = |steps: &[Step], name: &str| {
            steps.iter().any(|s| matches!(s, Step::Write { path, .. } if path.ends_with(name)))
        };
        for o in [linux(), mac(), win()] {
            let running = probe_with(DirState::Configured, true, true);
            let s = plan_install(&o, &running).unwrap();
            assert!(starts(&s), "{:?}: a running validator starts again", o.platform);
            assert!(!wrote(&s, STOPPED_FILE));
            // The holder's Stop on file.
            let on_file = Probe { stopped_file: true, ..running.clone() };
            let s = plan_install(&o, &on_file).unwrap();
            assert!(!starts(&s), "{:?}: stopped stays stopped", o.platform);
            assert!(matches!(s.last(), Some(Step::Note(n)) if n.contains("stays stopped")), "{:?}", o.platform);
            // rc.7's Stop: the service set not to start, nothing on file.
            let rc7 = Probe { set_not_to_start: true, ..running.clone() };
            let s = plan_install(&o, &rc7).unwrap();
            assert!(!starts(&s), "{:?}: rc.7's Stop is kept", o.platform);
            assert!(wrote(&s, STOPPED_FILE), "{:?}: and put on file", o.platform);
            // Installed before init: set not to start, and the first start
            // still comes (the .msi's two `service install` steps).
            let first = probe_with(DirState::Empty, true, false);
            let s = plan_install(&o, &first).unwrap();
            assert!(!starts(&s) && wrote(&s, NEW_FILE), "{:?}", o.platform);
            let waiting = Probe { set_not_to_start: true, new_file: true, ..running.clone() };
            let s = plan_install(&o, &waiting).unwrap();
            assert!(starts(&s), "{:?}: the first start after init", o.platform);
            assert!(s.iter().any(|x| matches!(x, Step::Remove { path } if path.ends_with(NEW_FILE))));
            // A fresh install over a kept data directory, no service: starts.
            let fresh = probe_with(DirState::Configured, true, false);
            assert!(starts(&plan_install(&o, &fresh).unwrap()), "{:?}", o.platform);
            // Stop records it; Start and Restart clear it.
            let stop = plan_stop(&o, &running);
            assert!(matches!(&stop[0], Step::Write { path, .. } if path.ends_with(STOPPED_FILE)), "{:?}", o.platform);
            for plan in [plan_start(&o, &on_file).unwrap(), plan_restart(&o, &on_file).unwrap()] {
                assert!(plan.iter().any(|x| matches!(x, Step::Remove { path } if path.ends_with(STOPPED_FILE))));
                assert!(starts(&plan));
            }
        }
        // Windows: the holder's Stop is the start type disabled, so Windows
        // itself refuses a recovery restart, the Services app and sc start;
        // a service waiting for init is demand, which install starts.
        let start_type = |steps: &[Step]| {
            runs(steps)
                .iter()
                .rev()
                .find_map(|r| r.strip_prefix("sc.exe config 6529-validator start= ").map(String::from))
        };
        let up = probe_with(DirState::Configured, true, true);
        assert_eq!(start_type(&plan_stop(&win(), &up)).as_deref(), Some("disabled"));
        for stopped in [Probe { stopped_file: true, ..up.clone() }, Probe { set_not_to_start: true, ..up.clone() }] {
            assert_eq!(
                start_type(&plan_install(&win(), &stopped).unwrap()).as_deref(),
                Some("disabled"),
                "{stopped:?}"
            );
        }
        let stopped_no_config = Probe { stopped_file: true, ..probe_with(DirState::Empty, true, true) };
        assert_eq!(start_type(&plan_install(&win(), &stopped_no_config).unwrap()).as_deref(), Some("disabled"));
        assert_eq!(
            start_type(&plan_install(&win(), &probe_with(DirState::Empty, true, false)).unwrap()).as_deref(),
            Some("demand")
        );
        assert_eq!(start_type(&plan_start(&win(), &up).unwrap()).as_deref(), Some("delayed-auto"));
        assert_eq!(data_file(&win(), STOPPED_FILE), r"C:\ProgramData\6529-validator\service-stopped");
        assert_eq!(data_file(&linux(), STOPPED_FILE), "/var/lib/6529-validator/service-stopped");
        assert!(launchd_disabled("disabled services = {\n\t\"io.6529.validator\" => disabled\n}", LAUNCHD_LABEL));
        assert!(launchd_disabled("\t\"io.6529.validator\" => true", LAUNCHD_LABEL));
        assert!(!launchd_disabled("\t\"io.6529.validator\" => enabled", LAUNCHD_LABEL));
        assert!(!launchd_disabled("\t\"io.6529.validator.agent\" => disabled", LAUNCHD_LABEL));
    }

    fn runs(steps: &[Step]) -> Vec<String> {
        steps
            .iter()
            .filter_map(|s| match s {
                Step::Run { argv, .. } => Some(argv.join(" ")),
                Step::UnlessSet { step, .. } => match &**step {
                    Step::Run { argv, .. } => Some(argv.join(" ")),
                    _ => None,
                },
                _ => None,
            })
            .collect()
    }

    fn written(steps: &[Step]) -> Vec<(String, String)> {
        steps
            .iter()
            .filter_map(|s| match s {
                Step::Write { path, contents, .. } => Some((path.clone(), contents.clone())),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn account_names_start_with_a_letter_or_underscore() {
        for good in ["validator6529", "_validator6529", "v", "a-b_c9"] {
            assert!(check_user(good).is_ok(), "{good}");
        }
        // useradd (shadow 4.8) and systemd refuse a leading digit, which is
        // why the account is not called 6529-validator.
        for bad in ["6529-validator", "", "Validator", "a b", "a;b", &"a".repeat(33)] {
            assert!(check_user(bad).is_err(), "{bad}");
        }
        assert!(check_user(Platform::Linux.default_user()).is_ok());
        assert!(check_user(Platform::MacOs.default_user()).is_ok());
    }

    #[test]
    fn paths_are_checked_per_platform() {
        assert_eq!(check_path(Platform::Linux, "x", "/var/lib/6529-validator/").unwrap(), "/var/lib/6529-validator");
        for bad in ["var/lib/x", "/var/lib/a b", "/a/../b", "/a/./b", "/a//b", "/a%b", "/a$b", "/a\"b", "/a\\b"] {
            assert!(check_path(Platform::Linux, "x", bad).is_err(), "{bad}");
        }
        assert_eq!(
            check_path(Platform::MacOs, "x", "/Library/Application Support/6529-validator").unwrap(),
            "/Library/Application Support/6529-validator"
        );
        assert_eq!(check_path(Platform::Windows, "x", "D:/data/6529\\").unwrap(), "D:\\data\\6529");
        for bad in ["data", "\\data", "C:data", "C:\\a\"b", "C:\\a\\..\\b", "C:\\a:b", "C:\\a|b"] {
            assert!(check_path(Platform::Windows, "x", bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn shared_directories_are_refused() {
        for (p, dir) in [
            (Platform::Linux, "/"),
            (Platform::Linux, "/var/lib"),
            (Platform::Linux, "/home"),
            (Platform::MacOs, "/Library/Application Support"),
            (Platform::Windows, "C:"),
            (Platform::Windows, "C:\\ProgramData"),
            (Platform::Windows, "C:\\Windows\\System32"),
            (Platform::Windows, "C:\\Users\\op"),
            (Platform::Windows, "C:\\Program Files"),
        ] {
            let o = Options { platform: p, binary: "/b".into(), data_dir: dir.into(), user: "u".into() };
            let e = plan_install(&o, &probe_with(DirState::Missing, true, false)).unwrap_err();
            assert!(e.contains("shared system directory"), "{dir}: {e}");
        }
        for dir in ["D:\\validator", "C:\\Users\\op\\6529-validator", "C:\\ProgramData\\6529-validator"] {
            let o = Options { data_dir: dir.into(), ..win() };
            assert!(plan_install(&o, &probe_with(DirState::Missing, true, false)).is_ok(), "{dir}");
        }
    }

    #[test]
    fn a_dry_run_without_rights_plans_as_if_set_up() {
        for o in [linux(), mac(), win()] {
            let steps = plan_install(&o, &probe_with(DirState::Unreadable, true, true)).unwrap();
            let Some(Step::Note(first)) = steps.first() else { panic!() };
            assert!(first.contains("cannot be read without"), "{first}");
            let Some(Step::Note(last)) = steps.last() else { panic!() };
            assert!(last.contains("enabled and started"), "{last}");
        }
    }

    #[test]
    fn a_directory_that_is_not_a_validators_is_refused() {
        for o in [linux(), mac(), win()] {
            let e = plan_install(&o, &probe_with(DirState::Other, true, false)).unwrap_err();
            assert!(e.contains("not a validator's data directory"), "{e}");
        }
    }

    #[test]
    fn the_systemd_unit_is_filled_in_and_hardened() {
        let o = linux();
        let unit = systemd_unit(&o);
        assert!(!unit.contains("{{"), "{unit}");
        assert!(unit.contains("\nUser=validator6529\n"));
        assert!(
            unit.contains("\nExecStart=/usr/local/bin/validator run --data-dir /var/lib/6529-validator --no-browser\n")
        );
        assert!(unit.contains("\nReadWritePaths=/var/lib/6529-validator\n"));
        assert!(unit.contains("\nStateDirectory=6529-validator\n"));
        for line in [
            "NoNewPrivileges=yes",
            "ProtectSystem=strict",
            "ProtectHome=yes",
            "PrivateTmp=yes",
            "Restart=on-failure",
            // The kernel's OOM kill of lyrebird (oom_score_adj 1000) does
            // not stop the whole service.
            "OOMPolicy=continue",
            // Inbound TCP on a rack or a Bootstrap (by default 16,384
            // connections, within the config's ceiling of 32,768) needs
            // more than the 1,024 open files systemd gives by default.
            "LimitNOFILE=65536",
            "UMask=0077",
            // Two malloc arenas, as on our own nodes, not glibc's 8 a core.
            "Environment=MALLOC_ARENA_MAX=2",
            "WantedBy=multi-user.target",
        ] {
            assert!(unit.contains(&format!("\n{line}\n")), "{line}");
        }
        // Every line is a section, a comment, blank or Key=Value.
        for line in unit.lines() {
            let ok = line.is_empty()
                || line.starts_with('#')
                || (line.starts_with('[') && line.ends_with(']'))
                || line
                    .split_once('=')
                    .is_some_and(|(k, _)| !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric()));
            assert!(ok, "{line}");
        }
        // Another data directory: no StateDirectory, which only names
        // directories under /var/lib.
        let other = Options { data_dir: "/srv/validator".into(), ..o };
        let unit = systemd_unit(&other);
        assert!(!unit.lines().any(|l| l.starts_with("StateDirectory")));
        assert!(unit.contains("\nReadWritePaths=/srv/validator\n"));
        assert!(unit.contains("--data-dir /srv/validator --no-browser"));
    }

    #[test]
    fn the_launchd_plist_is_filled_in_and_escaped() {
        let o = Options { data_dir: "/Users/Shared/a&b <c>".into(), ..mac() };
        let plist = launchd_plist(&o);
        assert!(!plist.contains("{{"));
        assert!(plist.contains("<string>/Users/Shared/a&amp;b &lt;c&gt;</string>"));
        assert!(plist.contains("<string>/Users/Shared/a&amp;b &lt;c&gt;/logs/launchd-stderr.log</string>"));
        assert!(plist.contains("<key>UserName</key>\n\t<string>_validator6529</string>"));
        assert!(plist.contains(
            "<string>/usr/local/bin/validator</string>\n\t\t<string>run</string>\n\t\t<string>--data-dir</string>"
        ));
        // XML comments may not contain "--".
        for comment in plist.split("<!--").skip(1) {
            let body = comment.split("-->").next().unwrap();
            assert!(!body.contains("--"), "{body}");
        }
        assert_eq!(plist.matches("<dict>").count(), plist.matches("</dict>").count());
        assert_eq!(plist.matches("<array>").count(), plist.matches("</array>").count());
    }

    #[test]
    fn the_windows_command_line_quotes_both_paths() {
        assert_eq!(
            windows_command_line(&win()),
            "\"C:\\Program Files\\6529 Validator\\validator.exe\" service run --data-dir \"C:\\ProgramData\\6529-validator\""
        );
    }

    #[test]
    fn linux_install_before_init_writes_the_unit_and_waits() {
        let steps = plan_install(&linux(), &probe_with(DirState::Missing, false, false)).unwrap();
        assert_eq!(
            runs(&steps),
            vec![
                "useradd --system --home-dir /var/lib/6529-validator --no-create-home --shell /usr/sbin/nologin --user-group validator6529",
                "install -d -m 0700 -o validator6529 /var/lib/6529-validator",
                "systemctl daemon-reload",
                "systemctl disable 6529-validator",
            ]
        );
        let w = written(&steps);
        assert_eq!(w.len(), 2);
        // B143: installed before init, so the next install starts it. On
        // file before the unit, which systemd counts as disabled: cut in
        // between, the unit is never taken for the holder's Stop.
        assert_eq!(w[0].0, "/var/lib/6529-validator/service-new");
        assert_eq!(w[1].0, "/etc/systemd/system/6529-validator.service");
        let Some(Step::Note(note)) = steps.last() else { panic!() };
        assert!(note.contains("sudo -u validator6529 validator init --data-dir /var/lib/6529-validator"), "{note}");
        assert!(note.contains("sudo validator service install   (again"), "{note}");
    }

    #[test]
    fn linux_install_after_init_gives_the_data_to_the_account_and_starts() {
        let mut p = probe_with(DirState::Configured, true, true);
        p.group_exists = true;
        let steps = plan_install(&linux(), &p).unwrap();
        assert_eq!(
            runs(&steps),
            vec![
                "install -d -m 0700 -o validator6529 /var/lib/6529-validator",
                "chown -R validator6529 /var/lib/6529-validator",
                "systemctl daemon-reload",
                "systemctl enable 6529-validator",
                "systemctl restart 6529-validator",
            ]
        );
        let Some(Step::Note(note)) = steps.last() else { panic!() };
        assert!(note.contains("journalctl -u 6529-validator"), "{note}");
        // A group of that name without the account: useradd joins it.
        let mut p = probe_with(DirState::Missing, false, false);
        p.group_exists = true;
        assert!(runs(&plan_install(&linux(), &p).unwrap())[0].contains("--gid validator6529 validator6529"));
    }

    #[test]
    fn linux_refuses_paths_the_sandbox_hides() {
        for (bin, dir) in [("/home/op/validator", "/var/lib/6529-validator"), ("/usr/local/bin/validator", "/root/v")] {
            let o = Options { binary: bin.into(), data_dir: dir.into(), ..linux() };
            let e = plan_install(&o, &probe_with(DirState::Missing, true, false)).unwrap_err();
            assert!(e.contains("ProtectHome"), "{e}");
        }
    }

    #[test]
    fn macos_install_creates_the_hidden_account_and_bootstraps_when_configured() {
        let steps = plan_install(&mac(), &probe_with(DirState::Empty, false, false)).unwrap();
        assert_eq!(steps[0], Step::CreateMacUser { name: "_validator6529".into() });
        assert_eq!(
            runs(&steps),
            vec![
                "install -d -m 0700 -o _validator6529 /Library/Application Support/6529-validator",
                "install -d -m 0700 -o _validator6529 /Library/Application Support/6529-validator/logs",
                "launchctl bootout system/io.6529.validator",
                "launchctl disable system/io.6529.validator",
            ]
        );
        let steps = plan_install(&mac(), &probe_with(DirState::Configured, true, true)).unwrap();
        let r = runs(&steps);
        assert!(r.contains(&"chown -R _validator6529 /Library/Application Support/6529-validator".to_string()));
        assert_eq!(
            &r[r.len() - 2..],
            &[
                "launchctl enable system/io.6529.validator".to_string(),
                "launchctl bootstrap system /Library/LaunchDaemons/io.6529.validator.plist".to_string(),
            ]
        );
        assert_eq!(written(&steps)[0].0, "/Library/LaunchDaemons/io.6529.validator.plist");
    }

    #[test]
    fn windows_refuses_a_binary_in_a_users_folder() {
        let o = Options { binary: "C:\\Users\\op\\Downloads\\validator.exe".into(), ..win() };
        let e = plan_install(&o, &probe_with(DirState::Missing, true, false)).unwrap_err();
        assert!(e.contains("Program Files"), "{e}");
    }

    #[test]
    fn windows_install_creates_restricts_and_starts_when_configured() {
        let steps = plan_install(&win(), &probe_with(DirState::Missing, true, false)).unwrap();
        assert_eq!(steps[0], Step::MakeDataDir { path: "C:\\ProgramData\\6529-validator".into() });
        let r = runs(&steps);
        assert!(r[0].starts_with("sc.exe create 6529-validator binPath= \"C:\\Program Files"), "{}", r[0]);
        assert!(r[0].ends_with("start= demand obj= NT SERVICE\\6529-validator DisplayName= 6529 Validator service"));
        assert!(r.iter().any(|c| c
            == "sc.exe description 6529-validator Signs the daily TDH result in the background, even with the app closed"));
        assert_eq!(
            r[2],
            "icacls C:\\ProgramData\\6529-validator /inheritance:r /remove:g \
             *S-1-5-80-1668233618-2058000131-3982950193-280992258-1137901743 /grant:r *S-1-5-18:(OI)(CI)F \
             *S-1-5-32-544:(OI)(CI)F *S-1-5-80-1668233618-2058000131-3982950193-280992258-1137901743:(RX,WD,AD) \
             *S-1-5-80-1668233618-2058000131-3982950193-280992258-1137901743:(OI)(CI)(IO)M /L /Q"
        );
        assert!(r.iter().any(|c| c == "sc.exe failureflag 6529-validator 1"));
        assert_eq!(r[1], "sc.exe privs 6529-validator SeChangeNotifyPrivilege");
        assert_eq!(r.last().unwrap(), "sc.exe config 6529-validator start= demand");
        // Configured, a first install (or the .msi's, after the older
        // release's removal deleted the service) is made set to start.
        let r = runs(&plan_install(&win(), &probe_with(DirState::Configured, true, false)).unwrap());
        assert!(r[0].starts_with("sc.exe create 6529-validator binPath= "), "{}", r[0]);
        assert!(r[0].contains(" start= delayed-auto obj= "), "{}", r[0]);
        assert_eq!(r.last().unwrap(), "sc.exe start 6529-validator");
        // Installed again once configured: set to start, stop, reconfigure,
        // start.
        let steps = plan_install(&win(), &probe_with(DirState::Configured, true, true)).unwrap();
        let r = runs(&steps);
        assert_eq!(r[0], "sc.exe config 6529-validator start= delayed-auto");
        assert_eq!(r[1], "sc.exe stop 6529-validator");
        assert!(steps.contains(&Step::WaitStopped));
        assert!(r[2].starts_with("sc.exe config 6529-validator binPath= "));
        // An older candidate's service, "6529 Validator", gets the new name.
        assert!(r[2].ends_with("obj= NT SERVICE\\6529-validator DisplayName= 6529 Validator service"), "{}", r[2]);
        assert!(r.iter().any(|c| c.starts_with("sc.exe description 6529-validator Signs the daily TDH")));
        assert_eq!(
            &r[r.len() - 2..],
            &[
                "sc.exe config 6529-validator start= delayed-auto".to_string(),
                "sc.exe start 6529-validator".to_string()
            ]
        );
        assert!(written(&steps).is_empty(), "nothing is written on Windows: the service lives in the registry");
    }

    /// rc.14 security review: the service's token holds only
    /// SeChangeNotifyPrivilege from its next start. A service's token
    /// holds SeImpersonatePrivilege otherwise, and with it code that took
    /// over the validator could make itself SYSTEM. Every Windows install
    /// sets it: a first one, one over an installed service, one that leaves
    /// the validator stopped.
    #[test]
    fn the_windows_service_holds_only_the_privileges_it_needs() {
        let held = Probe { stopped_file: true, ..probe_with(DirState::Configured, true, true) };
        for p in [
            probe_with(DirState::Missing, true, false),
            probe_with(DirState::Configured, true, false),
            probe_with(DirState::Configured, true, true),
            held,
        ] {
            let steps = plan_install(&win(), &p).unwrap();
            let r = runs(&steps);
            let privs: Vec<&String> = r.iter().filter(|c| c.starts_with("sc.exe privs")).collect();
            assert_eq!(privs, ["sc.exe privs 6529-validator SeChangeNotifyPrivilege"], "{r:?}");
            // Right after the service is made or set up, so it applies to
            // the service this install leaves, before any step that could
            // fail and have the install start it again.
            let at = |want: &str| r.iter().position(|c| c.starts_with(want));
            let made = at("sc.exe create").or(at("sc.exe config 6529-validator binPath="));
            assert_eq!(at("sc.exe privs"), made.map(|m| m + 1), "{r:?}");
            assert!(at("sc.exe privs") < at("icacls"), "{r:?}");
            assert!(at("sc.exe start").is_none_or(|start| at("sc.exe privs") < Some(start)), "{r:?}");
            let text = dry_run(&win(), "install", &steps);
            assert!(!text.contains("SeImpersonate"), "{text}");
            assert!(!text.contains("SeAssignPrimaryToken"), "{text}");
        }
        assert!(!REQUIRED_PRIVILEGES.contains("Impersonate"));
        assert_eq!(REQUIRED_PRIVILEGES.split('/').count(), 1);
    }

    /// rc.14 security review: the service's account may change what is in
    /// its data folder, never the folder itself. It can't delete or rename
    /// it, so it can't put a junction in its place for SYSTEM's later steps
    /// to follow. `logs` is the one folder in it the service may not
    /// delete, owned by the administrators, so the folder is never empty
    /// (only an empty folder can be made a junction). Every icacls acts on
    /// the path itself (`/L`).
    #[test]
    fn the_service_may_change_its_data_but_not_its_data_folder() {
        let svc = format!("*{}", service_sid(SERVICE_NAME));
        // A set-up folder whose logs is gone: made again.
        let p = Probe { logs_dir: false, ..probe_with(DirState::Configured, true, true) };
        let steps = plan_install(&win(), &p).unwrap();
        let grants: Vec<&Vec<String>> = steps
            .iter()
            .filter_map(|s| match s {
                Step::Run { argv, .. } if argv[0] == "icacls" => Some(argv),
                Step::UnlessSet { step, .. } => match &**step {
                    Step::Run { argv, .. } => Some(argv),
                    _ => None,
                },
                _ => None,
            })
            .collect();
        assert_eq!(grants.len(), 5, "{grants:?}");
        let root = grants[0];
        assert_eq!(root[1], r"C:\ProgramData\6529-validator");
        let prefix = format!("{svc}:");
        let svc_entries: Vec<&str> = root.iter().filter_map(|a| a.strip_prefix(prefix.as_str())).collect();
        assert_eq!(svc_entries, ["(RX,WD,AD)", "(OI)(CI)(IO)M"]);
        // On the folder itself: read, add a file, add a folder. No delete
        // (D or DE), no full or modify rights, no rights to its list or
        // owner, no delete-child.
        let on_folder = svc_entries[0].trim_matches(['(', ')']).split(',').collect::<Vec<_>>();
        for never in ["D", "DE", "F", "M", "W", "DC", "WDAC", "WO", "GA", "GW"] {
            assert!(!on_folder.contains(&never), "{never} in {on_folder:?}");
        }
        // Modify reaches only what is in it: inherit-only.
        assert!(svc_entries[1].contains("(IO)"));
        assert!(root.contains(&"/inheritance:r".to_string()) && root.contains(&"/grant:r".to_string()));
        // An older release's Modify on the folder itself goes first:
        // /grant:r alone keeps an entry with other inheritance beside the
        // new ones.
        let remove = root.iter().position(|a| a == "/remove:g").expect("the service's old entries removed");
        assert_eq!(root[remove + 1], svc);
        assert!(remove < root.iter().position(|a| a == "/grant:r").unwrap());
        // Checked before SYSTEM writes anything in it, and again once the
        // service can no longer rename it.
        let checks: Vec<usize> = steps
            .iter()
            .enumerate()
            .filter(|(_, s)| matches!(s, Step::CheckDataDir { path, .. } if path == r"C:\ProgramData\6529-validator"))
            .map(|(i, _)| i)
            .collect();
        assert_eq!(checks.len(), 2, "{steps:?}");
        let first_write = steps.iter().position(|s| matches!(s, Step::Write { .. } | Step::Remove { .. }));
        assert!(first_write.is_none_or(|w| checks[0] < w), "{steps:?}");
        // The step, or the one an UnlessSet wraps.
        let is = |s: &Step, g: &Vec<String>| match s {
            Step::Run { argv, .. } => argv == g,
            Step::UnlessSet { step, .. } => matches!(&**step, Step::Run { argv, .. } if argv == g),
            _ => false,
        };
        let at_root = steps.iter().position(|s| is(s, root)).unwrap();
        // Left out when the folder's list is so already: every install
        // after the first walks nothing below.
        assert!(matches!(&steps[at_root], Step::UnlessSet { name: None, .. }), "{:?}", steps[at_root]);
        assert_eq!(checks[1], at_root + 1);
        // logs and run: made when missing, then each the administrators'
        // with its own list, as the folder itself, then the installer's
        // file in it; then both checked.
        let at = |g: &Vec<String>| steps.iter().position(|s| is(s, g));
        let logs = r"C:\ProgramData\6529-validator\logs";
        let made = steps.iter().position(|s| *s == Step::CreateDir { path: logs.into() }).expect("logs made");
        let checked = steps
            .iter()
            .position(|s| *s == Step::CheckGuarded { path: r"C:\ProgramData\6529-validator".into() })
            .expect("logs and run checked");
        for (i, name) in GUARDED.iter().enumerate() {
            let dir = format!(r"C:\ProgramData\6529-validator\{name}");
            let (owner, list) = (grants[1 + 2 * i], grants[2 + 2 * i]);
            assert_eq!(owner.join(" "), format!("icacls {dir} /setowner *S-1-5-32-544 /L /Q"));
            // The service's entries and an earlier release's deny go first,
            // so it is the same however often install runs.
            assert_eq!(
                list.join(" "),
                format!(
                    "icacls {dir} /inheritance:r /remove:g {svc} /remove:d {svc} /grant:r *S-1-5-18:(OI)(CI)F \
                     *S-1-5-32-544:(OI)(CI)F {svc}:(RX,WD,AD) {svc}:(OI)(CI)(IO)M /L /Q"
                )
            );
            let keep = steps
                .iter()
                .position(|s| {
                    *s == Step::KeepFile { data_dir: r"C:\ProgramData\6529-validator".into(), name: (*name).into() }
                })
                .expect("the installer's file");
            assert!(at(grants[0]) < Some(made) && Some(made) < at(owner) && at(owner) < at(list), "{steps:?}");
            assert!(at(list) < Some(keep) && keep < checked, "{steps:?}");
        }
        for g in &grants {
            assert!(g.contains(&"/L".to_string()), "{g:?}");
        }
        // One that holds logs and run: the same grants, nothing made.
        let set_up = plan_install(&win(), &probe_with(DirState::Configured, true, true)).unwrap();
        assert!(!set_up.iter().any(|s| matches!(s, Step::CreateDir { .. })), "{set_up:?}");
        assert_eq!(runs(&set_up).iter().filter(|r| r.starts_with("icacls")).count(), 5);
        // add-user's grants too, and never through a link.
        for s in plan_add_user(&win(), "S-1-5-21-1-2-3-1001") {
            if let Step::Run { argv, .. } = s {
                assert!(argv.contains(&"/L".to_string()), "{argv:?}");
            }
        }
    }

    /// The service's own SID, as the checks read it.
    fn svc() -> String {
        service_sid(SERVICE_NAME)
    }

    /// A data folder as install leaves it: SYSTEM's, SYSTEM and the
    /// administrators full, the service read and add on the folder and
    /// change in what it holds, the installing user's read; what init and
    /// the service made in it.
    fn good_folder() -> DataFolder {
        let allow = |sid: &str, mask: u32, inherit_only: bool| Entry::Allow { sid: sid.into(), mask, inherit_only };
        DataFolder {
            plain: true,
            owner: Some(SYSTEM_SID.into()),
            list: Some(vec![
                allow(SYSTEM_SID, 0x1f_01ff, false),
                allow(ADMINS_SID, 0x1f_01ff, false),
                allow(&svc(), 0x12_00af, false),
                allow(&svc(), 0x13_01bf, true),
                allow("S-1-5-21-1-2-3-1001", 0x12_00a9, false),
                Entry::Deny,
            ]),
            inside: vec![
                Inside {
                    name: "config.toml".into(),
                    link: false,
                    owner: Some(SYSTEM_SID.into()),
                    guarded: None,
                    adoptable: false,
                },
                Inside {
                    name: "logs".into(),
                    link: false,
                    owner: Some(ADMINS_SID.into()),
                    guarded: Some(guarded()),
                    adoptable: false,
                },
                Inside {
                    name: "run".into(),
                    link: false,
                    owner: Some(ADMINS_SID.into()),
                    guarded: Some(guarded()),
                    adoptable: false,
                },
                Inside { name: "node".into(), link: false, owner: Some(svc()), guarded: None, adoptable: false },
            ],
            admins: Vec::new(),
        }
    }

    /// What an administrator's own account owns is refused, as any program
    /// that account runs may change it, with the fix in the words: a run
    /// with the administrators' rights gives it to them, and only when no
    /// other account may change it, the owner's own entries included.
    /// Another account's is refused in the same words as before.
    #[test]
    fn an_administrators_own_files_wait_for_the_administrators() {
        let dir = r"C:\ProgramData\6529-validator";
        let admin = "S-1-5-21-1-2-3-1000";
        let users = "S-1-5-32-545";
        let members = vec![admin.to_string(), "S-1-5-21-1-2-3-500".to_string()];
        let mut f = good_folder();
        f.admins = members.clone();
        f.inside[0].owner = Some(admin.into());
        f.inside[0].adoptable = true;
        let why = data_dir_refusal(dir, &f, false).unwrap();
        assert_eq!(
            why,
            format!(
                "{dir}\\config.toml is owned by {admin}, an administrator's own account, not the administrators, so the \
                 service won't use {dir}: any program that account runs could change it. {ONE_ADMINS_FIX}"
            )
        );
        // Its own permissions let another account, or its owner, change
        // it: the folder's own permissions first, then the same step.
        f.inside[0].adoptable = false;
        let why = data_dir_refusal(dir, &f, false).unwrap();
        assert!(why.contains(r#"icacls "C:\ProgramData\6529-validator\config.toml" /reset /T /L /Q"#), "{why}");
        assert!(why.ends_with(ONE_ADMINS_FIX), "{why}");
        f.inside[0].adoptable = true;
        f.owner = Some(admin.into());
        assert!(data_dir_refusal(dir, &f, false).unwrap().contains("an administrator's own account"));
        // The folder's own list lets its owner change it: that list's fix.
        f.list.as_mut().unwrap().push(Entry::Allow { sid: admin.into(), mask: 0x1f_01ff, inherit_only: false });
        let why = data_dir_refusal(dir, &f, false).unwrap();
        assert!(why.contains(&format!("/remove:g *{admin} /L")), "{why}");
        // Not a member, or Windows couldn't say: refused as before.
        for admins in [vec![], vec!["S-1-5-21-1-2-3-1001".to_string()]] {
            let mut f = good_folder();
            f.admins = admins;
            f.inside[0].owner = Some(admin.into());
            let why = data_dir_refusal(dir, &f, false).unwrap();
            assert!(
                why.starts_with(&format!(
                    r"{dir}\config.toml is owned by {admin}, not SYSTEM, the administrators or the service"
                )),
                "{why}"
            );
        }
        // Given to the administrators: an administrator's own, that only
        // SYSTEM, the administrators and the service may change.
        let allow = |sid: &str, mask: u32| Entry::Allow { sid: sid.into(), mask, inherit_only: false };
        let usual = vec![allow(SYSTEM_SID, 0x1f_01ff), allow(ADMINS_SID, 0x1f_01ff), allow(&svc(), 0x13_01bf)];
        let with = |more: Vec<Entry>| [usual.clone(), more].concat();
        assert!(adoptable(admin, Some(&usual), &members, &svc()));
        assert!(adoptable("s-1-5-21-1-2-3-1000", Some(&usual), &members, &svc()), "SIDs without case");
        assert!(adoptable(admin, Some(&with(vec![allow(users, 0x12_00a9), Entry::Deny])), &members, &svc()));
        // Never: another writer, the owner's own entry, a list it can't
        // read or none, an owner not a member, or already the
        // administrators', SYSTEM's or the service's.
        for (owner, list) in [
            (admin, Some(with(vec![allow(users, 0x13_01bf)]))),
            (admin, Some(with(vec![allow(admin, 0x1f_01ff)]))),
            (admin, Some(with(vec![Entry::Unknown]))),
            (admin, None),
            (users, Some(usual.clone())),
            ("S-1-5-21-1-2-3-1001", Some(usual.clone())),
            (ADMINS_SID, Some(usual.clone())),
            (SYSTEM_SID, Some(usual.clone())),
            (svc().as_str(), Some(usual.clone())),
        ] {
            assert!(!adoptable(owner, list.as_deref(), &members, &svc()), "{owner} {list:?}");
        }
    }

    /// `logs` or `run` as `install` sets them up ([`guarded_steps`]).
    fn guarded() -> Guarded {
        let allow = |sid: &str, mask: u32, inherit_only: bool| Entry::Allow { sid: sid.into(), mask, inherit_only };
        Guarded {
            list: Some(vec![
                allow(SYSTEM_SID, 0x1f_01ff, false),
                allow(ADMINS_SID, 0x1f_01ff, false),
                allow(&svc(), 0x12_00af, false),
                allow(&svc(), 0x13_01bf, true),
                allow("S-1-5-21-1-2-3-1001", 0x12_00a9, false),
            ]),
            keep: Some((
                false,
                Some(ADMINS_SID.into()),
                Some(vec![allow(SYSTEM_SID, 0x1f_01ff, false), allow(ADMINS_SID, 0x1f_01ff, false)]),
            )),
        }
    }

    /// rc.14 security review: `logs` and `run`, where SYSTEM's steps act,
    /// are each the administrators', the service may neither delete nor
    /// rename them, and the installer's file in each, which the service
    /// can't delete, keeps them from ever being empty, so from becoming
    /// junctions. Any other state is refused, with the fix: the installer.
    #[test]
    fn logs_and_run_never_empty_and_never_the_services_to_move() {
        let dir = r"C:\ProgramData\6529-validator";
        assert_eq!(guarded_refusal(dir, &good_folder()), None);
        let with = |name: &str, f: &dyn Fn(&mut Inside)| {
            let mut d = good_folder();
            f(d.inside.iter_mut().find(|i| i.name == name).unwrap());
            guarded_refusal(dir, &d)
        };
        let with_g = |name: &str, f: &dyn Fn(&mut Guarded)| {
            let mut d = good_folder();
            if let Some(g) = d.inside.iter_mut().find(|i| i.name == name).and_then(|i| i.guarded.as_mut()) {
                f(g);
            }
            guarded_refusal(dir, &d)
        };
        for name in GUARDED {
            let path = format!(r"{dir}\{name}");
            let keep = format!(r"{path}\{KEEP_FILE}");
            let refused = |why: Option<String>, what: &str| {
                let why = why.unwrap_or_else(|| panic!("{what} passed"));
                assert!(why.ends_with("Run the 6529 Validator installer again, which sets it up"), "{why}");
                why
            };
            // Gone, a link (no folder read), another account's.
            let mut gone = good_folder();
            gone.inside.retain(|i| i.name != name);
            assert!(refused(guarded_refusal(dir, &gone), "gone").starts_with(&format!("{path} isn't there")));
            assert!(refused(with(name, &|i| i.guarded = None), "a link").contains("isn't a plain folder"));
            let svc_owned = with(name, &|i| i.owner = Some(svc()));
            assert!(refused(svc_owned, "the service's").contains("isn't owned by SYSTEM or the administrators"));
            // The service may delete or rename it (an earlier release's
            // inherited Modify), or another account change it.
            let allow = |sid: String, mask: u32| Entry::Allow { sid, mask, inherit_only: false };
            let moves = with_g(name, &|g| g.list.as_mut().unwrap().push(allow(svc(), 0x13_01bf)));
            assert!(refused(moves, "deletable").contains("or the service delete or rename it"));
            let users = with_g(name, &|g| g.list.as_mut().unwrap().push(allow("S-1-5-32-545".into(), 0x2)));
            assert!(refused(users, "users").contains("lets another account change it"));
            // The installer's file: gone, a link, the service's, or one the
            // service may delete.
            let no_keep = with_g(name, &|g| g.keep = None);
            assert_eq!(refused(no_keep, "no file"), format!("{keep} isn't there, so the service won't use {dir}. Run the 6529 Validator installer again, which sets it up"));
            let own = "isn't the installer's own file";
            assert!(refused(with_g(name, &|g| g.keep.as_mut().unwrap().0 = true), "a link").contains(own));
            let svc_keep = with_g(name, &|g| g.keep.as_mut().unwrap().1 = Some(svc()));
            assert!(refused(svc_keep, "its owner").contains(own));
            let deletable =
                with_g(name, &|g| g.keep.as_mut().unwrap().2.as_mut().unwrap().push(allow(svc(), 0x1_0000)));
            assert!(refused(deletable, "delete").contains(own));
        }
        assert_eq!(KEEP_SDDL, "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)");
    }

    /// rc.14 security reviews: a Windows data folder isn't used when it is
    /// a link or a junction, when an account other than SYSTEM or the
    /// administrators owns it, when another account may change it, or when
    /// something directly in it is a link or another account's. `install`,
    /// `start` and `restart` refuse it with one line that says how to fix
    /// it; `stop` still stops the service and writes nothing in it.
    #[test]
    fn a_linked_or_foreign_data_folder_is_never_used() {
        let dir = r"C:\ProgramData\6529-validator";
        let user = "S-1-5-21-1-2-3-1001";
        let with = |change: &dyn Fn(&mut DataFolder)| {
            let mut f = good_folder();
            change(&mut f);
            f
        };
        assert_eq!(data_dir_refusal(dir, &good_folder(), false), None);
        assert_eq!(data_dir_refusal(dir, &good_folder(), true), None);
        assert_eq!(data_dir_refusal(dir, &with(&|f| f.owner = Some(ADMINS_SID.into())), true), None);
        // rc.13's Modify on the folder itself: fine before install's
        // grants, a failure after them.
        let rc13 = with(&|f| {
            f.list = Some(vec![
                Entry::Allow { sid: SYSTEM_SID.into(), mask: 0x1f_01ff, inherit_only: false },
                Entry::Allow { sid: svc(), mask: 0x13_01bf, inherit_only: false },
            ])
        });
        assert_eq!(data_dir_refusal(dir, &rc13, false), None);
        assert!(data_dir_refusal(dir, &rc13, true).unwrap().contains("still lets the service's account delete"));
        let link = data_dir_refusal(dir, &with(&|f| f.plain = false), false).unwrap();
        assert!(
            link.contains("isn't a plain folder") && link.contains(r#"cmd /c rmdir "C:\ProgramData\6529-validator""#)
        );
        let foreign = data_dir_refusal(dir, &with(&|f| f.owner = Some(user.into())), false).unwrap();
        assert!(foreign.contains(user) && foreign.contains("Rename-Item -LiteralPath"), "{foreign}");
        assert!(!foreign.contains("/setowner"), "taking it over would leave what is in it the other account's");
        let fat = data_dir_refusal(dir, &with(&|f| f.owner = None), false).unwrap();
        assert!(fat.contains("NTFS"), "{fat}");
        let open = data_dir_refusal(dir, &with(&|f| f.list = None), false).unwrap();
        assert!(open.contains("no list of permissions"), "{open}");
        let everyone = with(&|f| {
            f.list.as_mut().unwrap().push(Entry::Allow { sid: "S-1-1-0".into(), mask: 0x1f_01ff, inherit_only: true })
        });
        let changes = data_dir_refusal(dir, &everyone, false).unwrap();
        assert!(changes.contains("lets S-1-1-0 change it") && changes.contains("/remove:g *S-1-1-0"), "{changes}");
        let odd = data_dir_refusal(dir, &with(&|f| f.list.as_mut().unwrap().push(Entry::Unknown)), false).unwrap();
        assert!(odd.contains("of a kind this check doesn't read"), "{odd}");
        let planted = with(&|f| {
            f.inside.push(Inside {
                name: "secrets".into(),
                link: true,
                owner: Some(svc()),
                guarded: None,
                adoptable: false,
            })
        });
        let inner_link = data_dir_refusal(dir, &planted, false).unwrap();
        assert!(inner_link.contains(r"C:\ProgramData\6529-validator\secrets is a link or a junction"), "{inner_link}");
        let squatted = with(&|f| {
            f.inside.push(Inside {
                name: "keys".into(),
                link: false,
                owner: Some(user.into()),
                guarded: None,
                adoptable: false,
            })
        });
        let inner_foreign = data_dir_refusal(dir, &squatted, false).unwrap();
        assert!(inner_foreign.contains(&format!(r"\keys is owned by {user}")), "{inner_foreign}");
        // tor another account's: the fix that deletes it whole, never the
        // data folder moved aside; what an install set aside, whoever owns
        // it, isn't refused.
        let item = |name: &str| Inside {
            name: name.into(),
            link: false,
            owner: Some(user.into()),
            guarded: None,
            adoptable: false,
        };
        let tor_taken = data_dir_refusal(dir, &with(&|f| f.inside.push(item("tor"))), false).unwrap();
        assert!(
            tor_taken.contains(&format!(r"\tor is owned by {user}")) && tor_taken.contains("deletes"),
            "{tor_taken}"
        );
        assert!(!tor_taken.contains("Move it aside") && !tor_taken.contains("/reset"), "{tor_taken}");
        assert!(tor_taken.contains("tor.untrusted-manual"), "{tor_taken}");
        // What an install set aside: passed once the administrators', refused
        // while another account owns it (the installer takes it); another
        // name with the mark is checked as any other.
        let left = |owner: &str| Inside { owner: Some(owner.into()), ..item("p2p.untrusted-20261115T001500Z") };
        assert_eq!(data_dir_refusal(dir, &with(&|f| f.inside.push(left(ADMINS_SID))), false), None);
        let left_taken = data_dir_refusal(dir, &with(&|f| f.inside.push(left(user))), false).unwrap();
        assert!(left_taken.contains("makes it the administrators' and deletes it"), "{left_taken}");
        let keys_aside = data_dir_refusal(dir, &with(&|f| f.inside.push(item("keys.untrusted-x"))), false).unwrap();
        assert!(keys_aside.contains("Move it aside"), "{keys_aside}");
        for why in [&link, &foreign, &fat, &open, &changes, &odd, &inner_link, &inner_foreign, &tor_taken, &left_taken]
        {
            assert!(!why.contains('\n'), "one line: {why}");
        }
        // install makes a new folder with its permissions in one call.
        assert!(data_dir_sddl().starts_with("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200af;;;S-1-5-80-"));
        assert!(data_dir_sddl().ends_with(&format!("(A;OICIIO;0x1301bf;;;{})", svc())));
        let fresh = plan_install(&win(), &probe_with(DirState::Missing, true, false)).unwrap();
        assert_eq!(fresh[0], Step::MakeDataDir { path: dir.into() });
        assert!(!fresh.contains(&Step::CreateDir { path: dir.into() }));
        // The probe reads it on Windows only. A folder that isn't on this
        // machine, so the probe's own reads find nothing there.
        let away = std::env::temp_dir().join(format!("rc14-no-data-folder-{}", std::process::id()));
        let o = Options { data_dir: away.to_string_lossy().into_owned(), ..win() };
        let squatter = with(&|f| f.owner = Some(user.into()));
        let mut fake = Fake { data_folders: vec![squatter.clone()], ..Fake::default() };
        let want = data_dir_refusal(&o.data_dir, &squatter, false);
        assert!(want.is_some());
        assert_eq!(probe(&o, &mut fake).data_dir_refusal, want);
        assert_eq!(probe(&Options { platform: Platform::Linux, ..o.clone() }, &mut fake).data_dir_refusal, None);
        assert_eq!(probe(&o, &mut Fake::default()).data_dir_refusal, None);
        let mut fake = Fake { no_data_folder: true, ..Fake::default() };
        assert_eq!(probe(&o, &mut fake).data_dir_refusal, None, "nothing there: install makes it");
        // One that can't be read is refused, except in a dry run without the
        // rights to read the folder at all.
        let mut fake = Fake { data_folder_error: Some("Windows error 5".into()), ..Fake::default() };
        let why = probe(&o, &mut fake).data_dir_refusal.unwrap();
        assert!(why.contains("can't be read (Windows error 5)"), "{why}");
        // The plans.
        let refused = Probe { data_dir_refusal: Some(link.clone()), ..probe_with(DirState::Configured, true, true) };
        assert_eq!(plan_install(&win(), &refused).unwrap_err(), link);
        assert_eq!(plan_start(&win(), &refused).unwrap_err(), link);
        assert_eq!(plan_restart(&win(), &refused).unwrap_err(), link);
        let stop = plan_stop(&win(), &refused);
        assert_eq!(runs(&stop), ["sc.exe config 6529-validator start= disabled", "sc.exe stop 6529-validator"]);
        assert!(stop.contains(&Step::WaitStopped));
        assert!(
            !stop.iter().any(|s| matches!(s, Step::Write { .. } | Step::Remove { .. } | Step::CreateDir { .. })),
            "nothing written in that folder: {stop:?}"
        );
        assert!(matches!(&stop[0], Step::Note(n) if n.starts_with(&link)), "{stop:?}");
        let gone = Probe { service_exists: false, ..refused };
        assert!(plan_stop(&win(), &gone).iter().all(|s| matches!(s, Step::Note(_))));
    }

    /// A data folder that changes after the probe looked ends the plan at
    /// the next check: at the first, before SYSTEM writes anything there
    /// or changes its permissions; at the second, after the grants (one
    /// that kept its old permissions). And the install, which stopped the
    /// service, doesn't start it again on that folder.
    #[test]
    fn a_data_folder_that_changes_after_the_probe_ends_the_plan() {
        let dir = r"C:\ProgramData\6529-validator";
        // rc.7's Stop, kept only in the service's setting: install puts it
        // on file.
        let held = Probe { set_not_to_start: true, ..probe_with(DirState::Configured, true, true) };
        let steps = plan_install(&win(), &held).unwrap();
        assert!(steps.iter().any(|s| matches!(s, Step::Write { .. })), "the Stop goes on file: {steps:?}");
        let mut link = good_folder();
        link.plain = false;
        let mut foreign = good_folder();
        foreign.owner = Some("S-1-5-21-1-2-3-1001".into());
        for changed in [link, foreign] {
            let mut fake = Fake { data_folders: vec![changed.clone()], ..Fake::default() };
            let e = execute(&steps, &mut fake, &mut String::new()).unwrap_err();
            let why = data_dir_refusal(dir, &changed, false).unwrap();
            assert!(e.starts_with("step 1 (check that") && e.ends_with(&why), "{e}");
            assert!(
                !fake
                    .log
                    .iter()
                    .any(|l| l.starts_with("write") || l.starts_with("run icacls") || l.starts_with("run sc.exe")),
                "{:?}",
                fake.log
            );
        }
        let mut fake = Fake { no_data_folder: true, ..Fake::default() };
        assert!(execute(&steps, &mut fake, &mut String::new()).unwrap_err().contains("isn't there"));
        // Passes the first check, and still lets the service delete it after
        // the grants: the plan ends there, before the service starts.
        let mut kept = good_folder();
        kept.list.as_mut().unwrap().push(Entry::Allow { sid: svc(), mask: 0x13_01bf, inherit_only: false });
        let up = probe_with(DirState::Configured, true, true);
        let steps = plan_install(&win(), &up).unwrap();
        let mut fake = Fake { data_folders: vec![good_folder(), kept.clone()], ..Fake::default() };
        let mut out = String::new();
        let e = carry_out(&win(), "install", &up, &steps, &mut fake, &mut out).unwrap_err();
        assert!(e.contains("still lets the service's account delete"), "{e}");
        assert!(fake.log.iter().any(|l| l.starts_with("run icacls")), "the grants ran: {:?}", fake.log);
        assert!(!fake.log.iter().any(|l| l == "run sc.exe start 6529-validator"), "not started again: {:?}", fake.log);
        assert!(out.contains("isn't started again: its data folder fails its check"), "{out}");
        // A step that fails on a folder that passes: started again, as before.
        let mut fake = Fake {
            answers: vec![("sc.exe description".into(), (1, String::new(), "ERROR".into()))],
            ..Fake::default()
        };
        assert!(carry_out(&win(), "install", &up, &steps, &mut fake, &mut String::new()).is_err());
        assert!(fake.log.iter().any(|l| l == "run sc.exe start 6529-validator"), "{:?}", fake.log);
    }

    /// rc.14 security review: init, which the .msi runs as SYSTEM after the
    /// first install may have started the service, never runs while the
    /// service runs in its folder, and in the service's folder or as
    /// SYSTEM never writes through a link. A person's own folder may be a
    /// link (moved to another drive).
    #[test]
    fn init_never_writes_under_a_running_service_or_through_its_links() {
        let root = std::env::temp_dir().join(format!("rc14-init-{}", std::process::id()));
        let line =
            format!(r#""C:\Program Files\6529 Validator\validator.exe" service run --data-dir "{}""#, root.display());
        let running = win_service(WinState::Running, WinStart::Auto { delayed: true }, &line);
        let why = init_refusal(&root, &[], Some(&running), false).unwrap();
        assert!(why.contains("runs with") && why.contains("validator service stop"), "{why}");
        let stopped = win_service(WinState::Stopped, WinStart::Auto { delayed: true }, &line);
        assert_eq!(init_refusal(&root, &[], Some(&stopped), false), None);
        let elsewhere = win_service(
            WinState::Running,
            WinStart::Auto { delayed: true },
            r#""C:\v.exe" service run --data-dir "D:\other""#,
        );
        assert_eq!(init_refusal(&root, &[], Some(&elsewhere), false), None);
        assert_eq!(init_refusal(&root, &[], None, true), None, "nothing there is no link");
        // A link in the layout: refused in the service's folder and as
        // SYSTEM, not in a person's own folder.
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("target")).unwrap();
        let secrets = root.join("secrets");
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink(root.join("target"), &secrets).is_ok();
        #[cfg(windows)]
        let made = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&secrets)
            .arg(root.join("target"))
            .output()
            .is_ok_and(|o| o.status.success());
        assert!(made);
        let dirs = [secrets.clone()];
        assert!(init_refusal(&root, &dirs, Some(&stopped), false).unwrap().contains("link or a junction"));
        assert!(init_refusal(&root, &dirs, None, true).unwrap().contains("link or a junction"));
        assert_eq!(init_refusal(&root, &dirs, None, false), None, "a person's own folder");
        // unfinished() reads it without following it: no unfinished folder.
        assert!(!unfinished(&root));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The real reader on this machine: a folder made here is plain, and a
    /// link to one isn't, whatever it points to.
    #[cfg(windows)]
    #[test]
    fn the_data_folder_is_read_without_following_a_link() {
        let base = std::env::temp_dir().join(format!("rc14-data-folder-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("data");
        std::fs::create_dir_all(&dir).unwrap();
        let f = data_folder::read(&dir).unwrap().unwrap();
        assert!(f.plain, "{f:?}");
        assert_eq!(data_folder::read(&base.join("missing")).unwrap(), None);
        // A file isn't a folder.
        std::fs::write(base.join("file"), "x").unwrap();
        assert!(!data_folder::read(&base.join("file")).unwrap().unwrap().plain);
        // A link, where this account may make one (Developer Mode or the
        // right to make links).
        let link = base.join("link");
        if std::os::windows::fs::symlink_dir(&dir, &link).is_ok() {
            assert!(!data_folder::read(&link).unwrap().unwrap().plain);
            assert!(check_data_dir(&link.to_string_lossy()).unwrap_err().contains("isn't a plain folder"));
        } else {
            eprintln!("skipped the link part: this account can't make links");
        }
        // A junction, which any account may make in a folder it can change.
        let junction = base.join("junction");
        let made = std::process::Command::new("cmd")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&dir)
            .output()
            .unwrap();
        assert!(made.status.success(), "{made:?}");
        assert!(!data_folder::read(&junction).unwrap().unwrap().plain);
        assert!(check_data_dir(&junction.to_string_lossy()).unwrap_err().contains("isn't a plain folder"));
        // init doesn't write through it either.
        let why = init_refusal(&base, std::slice::from_ref(&junction), None, true).unwrap();
        assert!(why.contains("link or a junction") && why.contains("junction"), "{why}");
        assert_eq!(init_refusal(&dir, &[dir.join("keys")], None, true), None, "a plain folder, no service in it");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// The data folder's icacls on the real file system, over an older
    /// release's permissions and twice in a row (the .msi runs install
    /// twice): the service's Modify on the folder itself goes, and `logs`
    /// keeps one deny. Users (S-1-5-32-545) stands in for the service's
    /// account. Setting an owner needs an administrator's rights, so this
    /// runs only with them.
    #[cfg(windows)]
    #[test]
    fn the_data_folder_grants_hold_on_an_upgrade_and_when_run_again() {
        if scm::elevated_admin() != Some(true) {
            eprintln!("skipped: needs an administrator's rights");
            return;
        }
        let base = std::env::temp_dir().join(format!("rc14-data-grants-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(base.join("logs")).unwrap();
        std::fs::create_dir_all(base.join("run")).unwrap();
        // A file of that name the service could have put there first: made
        // again, the administrators' alone.
        std::fs::write(base.join("run").join(KEEP_FILE), b"planted").unwrap();
        let root = base.to_string_lossy().into_owned();
        // Windows' own calls: a Windows PowerShell started from a pwsh
        // step (CI's) can't load Get-Acl's module, and printed nothing.
        let sddl = |p: &Path| crate::updater::windows::owner_and_list_sddl(p);
        let users = "*S-1-5-32-545";
        // As the .msi makes it: the administrators' (an account's own
        // otherwise, where Windows gives the creator the folder).
        let own: Vec<String> =
            ["icacls", &root, "/setowner", "*S-1-5-32-544", "/Q"].iter().map(|a| a.to_string()).collect();
        let r = RealSystem.run(&own).unwrap();
        assert_eq!(r.0, 0, "{r:?}");
        // What rc.13 left.
        let old = ["icacls", &root, "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"];
        let mut old: Vec<String> = old.iter().map(|a| a.to_string()).collect();
        old.extend([format!("{users}:(OI)(CI)M"), "/Q".into()]);
        let r = RealSystem.run(&old).unwrap();
        assert_eq!(r.0, 0, "{r:?} on {}", sddl(&base));
        assert!(sddl(&base).contains("(A;OICI;0x1301bf;;;BU)"), "{}", sddl(&base));
        // What an earlier build left on logs: a deny of delete.
        let deny: Vec<String> = ["icacls", &format!(r"{root}\logs"), "/deny", &format!("{users}:(DE)"), "/Q"]
            .iter()
            .map(|a| a.to_string())
            .collect();
        let r = RealSystem.run(&deny).unwrap();
        assert_eq!(r.0, 0, "{r:?}");
        let o = Options { data_dir: root.clone(), ..win() };
        let p = probe_with(DirState::Configured, true, true);
        for _ in 0..2 {
            let mut out = String::new();
            // The checks know the service's own SID, not the stand-in's.
            let steps: Vec<Step> = windows_data_dir_steps(&o, &p, users)
                .into_iter()
                .filter(|s| !matches!(s, Step::CheckDataDir { .. } | Step::CheckGuarded { .. }))
                .collect();
            execute(&steps, &mut RealSystem, &mut out).unwrap();
        }
        let folder = sddl(&base);
        assert!(!folder.contains("(A;OICI;0x1301bf;;;BU)"), "the old Modify on the folder itself: {folder}");
        assert!(folder.contains("(A;OICIIO;0x1301bf;;;BU)"), "Modify on what is in it: {folder}");
        assert!(folder.contains("(A;;0x1200af;;;BU)"), "read and add on the folder: {folder}");
        assert_eq!(folder.matches(";;;BU)").count(), 2, "{folder}");
        // logs and run: the administrators', their own list as the
        // folder's, an earlier release's deny gone; the installer's file in
        // each, made again on the second run, the administrators' alone.
        let read = data_folder::read(&base).unwrap().unwrap();
        for name in GUARDED {
            let dir = sddl(&base.join(name));
            assert!(dir.starts_with("O:BAG:") || dir.starts_with("O:BA"), "{dir}");
            assert!(dir.contains("D:P"), "its own list: {dir}");
            assert!(!dir.contains("(D;"), "no deny: {dir}");
            assert!(dir.contains("(A;OICIIO;0x1301bf;;;BU)") && dir.contains("(A;;0x1200af;;;BU)"), "{dir}");
            let keep = sddl(&base.join(name).join(KEEP_FILE));
            assert!(keep.starts_with("O:BA") && keep.contains("D:P"), "{keep}");
            let i = read.inside.iter().find(|i| i.name == name).unwrap();
            let g = i.guarded.as_ref().expect("read as logs or run");
            let (link, owner, list) = g.keep.as_ref().expect("the installer's file read");
            assert!(!link && owner.as_deref() == Some(ADMINS_SID), "{g:?}");
            assert_eq!(list.as_ref().map(Vec::len), Some(2), "{g:?}");
            assert_eq!(std::fs::read_to_string(base.join(name).join(KEEP_FILE)).unwrap(), KEEP_TEXT);
            // The stand-in can't delete it: no entry of its on the file.
            assert!(!keep.contains("BU"), "{keep}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    /// What `install` writes in a fresh data folder (service-new, a folder
    /// it makes) is the administrators', so the folder passes its own
    /// check, whichever administrator runs it. A config.toml this account
    /// owns (as an editor from another administrator's prompt writes it) is
    /// refused, then given to the administrators by the install's step on
    /// one handle, and passes; a file another account may change, a
    /// junction, and one the users own are never given. Needs an
    /// administrator's rights; skipped without them.
    #[cfg(windows)]
    #[test]
    fn what_install_writes_in_the_data_folder_passes_its_own_check() {
        if scm::elevated_admin() != Some(true) {
            eprintln!("skipped: needs an administrator's rights");
            return;
        }
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let base = std::env::temp_dir().join(format!("rc14-install-owner-{}-{stamp}", std::process::id()));
        let root = base.to_string_lossy().into_owned();
        data_folder::make(&base, &data_dir_sddl()).unwrap();
        let mut sys = RealSystem;
        sys.write(&format!(r"{root}\{NEW_FILE}"), "", 0o600).unwrap();
        sys.create_dir(&format!(r"{root}\logs")).unwrap();
        let check = || data_dir_refusal(&root, &data_folder::read(&base).unwrap().unwrap(), false);
        let first = check();
        // This account's own SID, by its form, from whoami.
        let me =
            RealSystem.run(&["whoami".into(), "/user".into(), "/fo".into(), "csv".into(), "/nh".into()]).unwrap().1;
        let sid = me.split('"').find(|p| p.starts_with("S-1-5-")).unwrap_or_default().to_string();
        let mine = base.join("config.toml");
        std::fs::write(&mine, b"[update]\nauto = true\n").unwrap();
        let owner = |who: &str| {
            RealSystem
                .run(&[
                    "icacls".into(),
                    mine.to_string_lossy().into_owned(),
                    "/setowner".into(),
                    format!("*{who}"),
                    "/Q".into(),
                ])
                .unwrap()
        };
        let given = owner(&sid);
        let an_admins = check();
        let members = crate::updater::windows::admin_members();
        let adopted = adopt_admins_own(&root).lines;
        let after_adopt = check();
        let adopted_owner = crate::updater::windows::owner_and_list_sddl(&mine);
        // Another writer: never given, and refused.
        let extra = base.join("extra-writer");
        std::fs::write(&extra, b"x").unwrap();
        let path = |p: &Path| p.to_string_lossy().into_owned();
        let grant = RealSystem.run(&["icacls".into(), path(&extra), "/grant".into(), "*S-1-5-32-545:(M)".into()]);
        let set_extra =
            RealSystem.run(&["icacls".into(), path(&extra), "/setowner".into(), format!("*{sid}"), "/Q".into()]);
        let not_adopted = adopt_admins_own(&root).lines;
        let extra_owner = crate::updater::windows::owner_and_list_sddl(&extra);
        let extra_refused = check();
        let _ = std::fs::remove_file(&extra);
        // A junction: left as it is, and what it points to too.
        let target = base.with_extension("target");
        std::fs::create_dir_all(&target).unwrap();
        let set_target =
            RealSystem.run(&["icacls".into(), path(&target), "/setowner".into(), format!("*{sid}"), "/Q".into()]);
        let junction = base.join("a-junction");
        let made = RealSystem.run(&[
            "cmd".into(),
            "/d".into(),
            "/c".into(),
            "mklink".into(),
            "/J".into(),
            path(&junction),
            path(&target),
        ]);
        let _ = adopt_admins_own(&root);
        let target_owner = crate::updater::windows::owner_and_list_sddl(&target);
        let _ = std::fs::remove_dir(&junction);
        let _ = std::fs::remove_dir_all(&target);
        let users = owner("S-1-5-32-545");
        let users_adopted = adopt_admins_own(&root).lines;
        let refused = check();
        // A folder already there keeps its owner: making it again never
        // gives it to the administrators.
        let theirs = base.join("theirs");
        std::fs::create_dir(&theirs).unwrap();
        let path = theirs.to_string_lossy().into_owned();
        let set = RealSystem.run(&["icacls".into(), path.clone(), "/setowner".into(), format!("*{sid}"), "/Q".into()]);
        let again = sys.create_dir(&path);
        let kept = crate::updater::windows::owner_and_list_sddl(&theirs);
        let _ = std::fs::remove_dir_all(&theirs);
        let owned = own_by_admins(&mine);
        let after = check();
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(set.map(|r| r.0), Ok(0));
        again.unwrap();
        // This account's (SDDL may give it a short name, as LA).
        assert!(kept.starts_with("O:") && !kept.starts_with("O:BA") && !kept.starts_with("O:SY"), "{kept}");
        assert_eq!(first, None, "install's own writes pass");
        assert_eq!(given.0, 0, "{given:?}");
        assert!(members.iter().any(|m| m.eq_ignore_ascii_case(&sid)), "{sid} in {members:?}");
        let an_admins = an_admins.expect("an administrator's own config.toml is refused");
        assert!(an_admins.contains("an administrator's own account"), "{an_admins}");
        assert_eq!(adopted.len(), 1, "{adopted:?}");
        assert!(adopted[0].contains("config.toml") && adopted[0].ends_with("now the administrators'"), "{adopted:?}");
        assert!(adopted_owner.starts_with("O:BA"), "{adopted_owner}");
        assert_eq!(after_adopt, None, "then it passes");
        assert_eq!((grant.map(|r| r.0), set_extra.map(|r| r.0)), (Ok(0), Ok(0)));
        assert!(not_adopted.is_empty(), "{not_adopted:?}");
        assert!(!extra_owner.starts_with("O:BA"), "{extra_owner}");
        assert!(extra_refused.is_some_and(|w| w.contains("extra-writer is owned by")));
        assert_eq!((set_target.map(|r| r.0), made.map(|r| r.0)), (Ok(0), Ok(0)));
        assert!(!target_owner.starts_with("O:BA"), "through a junction: {target_owner}");
        assert_eq!(users.0, 0, "{users:?}");
        assert!(users_adopted.is_empty(), "{users_adopted:?}");
        let refused = refused.expect("a file the users own is refused");
        assert!(refused.contains("config.toml is owned by S-1-5-32-545, not SYSTEM"), "{refused}");
        owned.unwrap();
        assert_eq!(after, None, "the administrators' once given to them");
    }

    /// The elevated tests' own: a temporary folder with %ProgramData%'s list,
    /// the data folder in it with a keys folder, a key and config.toml,
    /// rc.13's `service install` list on it, and each item this account's
    /// own; `private` first runs rc.13 init's advice for a folder every
    /// user may read (`windows_private_command`), by this account's SID.
    #[cfg(windows)]
    fn rc13_folder(name: &str, private: bool) -> (std::path::PathBuf, std::path::PathBuf, String) {
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let base = std::env::temp_dir().join(format!("rc14-{name}-{}-{stamp}", std::process::id()));
        let program_data =
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;FA;;;CO)(A;OICI;0x1200a9;;;BU)(A;CI;0x100116;;;BU)";
        data_folder::make(&base, program_data).unwrap();
        let data = base.join("6529-validator");
        std::fs::create_dir_all(data.join("keys")).unwrap();
        std::fs::write(data.join("config.toml"), b"format = 1\n").unwrap();
        std::fs::write(data.join("keys").join("0x01.keystore.json"), b"{}").unwrap();
        let who = RealSystem.run(&["whoami".into(), "/user".into(), "/fo".into(), "csv".into(), "/nh".into()]);
        let sid = who.map(|r| r.1).unwrap_or_default();
        let sid = sid.split('"').find(|p| p.starts_with("S-1-5-")).unwrap_or_default().to_string();
        let path = data.to_string_lossy().into_owned();
        if private {
            let own = format!("*{sid}:(OI)(CI)F");
            let args =
                ["icacls", &path, "/inheritance:r", "/grant:r", &own, "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"];
            assert_eq!(run_ok(&args), 0);
        }
        rc13_list(&data, private.then_some(sid.as_str()));
        for item in
            [data.clone(), data.join("keys"), data.join("keys").join("0x01.keystore.json"), data.join("config.toml")]
        {
            assert_eq!(run_ok(&["icacls", &item.to_string_lossy(), "/setowner", &format!("*{sid}"), "/Q"]), 0);
        }
        (base, data, sid)
    }

    /// rc.13 `service install`'s list on `dir`, as `icacls dir
    /// /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F
    /// *<the service>:(OI)(CI)M` leaves it (M is 0x1301bf), given from SDDL:
    /// icacls can't name the service's SID where the service isn't
    /// installed (Windows error 1332, as on the CI runners). `kept` is a SID
    /// an earlier icacls gave full control, which /grant:r leaves.
    #[cfg(windows)]
    fn rc13_list(dir: &Path, kept: Option<&str>) {
        let kept = kept.map(|sid| format!("(A;OICI;FA;;;{sid})")).unwrap_or_default();
        let svc = service_sid(SERVICE_NAME);
        let sddl = format!("D:P{kept}(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{svc})");
        crate::updater::windows::set_list_for_tests(dir, &sddl).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    }

    /// A command's exit code, run here.
    #[cfg(windows)]
    fn run_ok(argv: &[&str]) -> i32 {
        RealSystem.run(&argv.iter().map(|a| a.to_string()).collect::<Vec<_>>()).map_or(-1, |r| r.0)
    }

    /// rc.13 init's advice for a folder every user may read gave this
    /// account Full on the data folder itself, passed on to all below it:
    /// the folder's check names that entry and its fix, the step gives
    /// nothing while it is there, and refuses the keys; once the fix is
    /// run, the step gives each to the administrators and the folder
    /// passes. Needs an administrator's rights; skipped without them.
    #[cfg(windows)]
    #[test]
    fn rc13s_private_folder_advice_is_named_with_its_fix() {
        if scm::elevated_admin() != Some(true) {
            eprintln!("skipped: needs an administrator's rights");
            return;
        }
        let (base, data, sid) = rc13_folder("rc13-private", true);
        let dir = data.to_string_lossy().into_owned();
        let check = || check_installed_like(&dir);
        let keys_list = crate::updater::windows::owner_and_list_sddl(&data.join("keys"));
        let first = check();
        let stopped = adopt_admins_own(&dir);
        // As the install's probe and the updater's check say it after
        // their step: the folder's own fix first.
        let said = check();
        // The keys' fix alone: the keys are the administrators', and the
        // entry passed on from the folder still lets this account in.
        let k = data.join("keys").to_string_lossy().into_owned();
        let keys_only = (
            run_ok(&["icacls", &k, "/reset", "/T", "/L", "/Q"]),
            run_ok(&["icacls", &k, "/setowner", "*S-1-5-32-544", "/T", "/L", "/Q"]),
        );
        let keys_fixed = adopt_admins_own(&dir);
        let still = check();
        let fixed = run_ok(&["icacls", &dir, "/remove:g", &format!("*{sid}"), "/L"]);
        let given = adopt_admins_own(&dir);
        let after = check();
        let key = crate::updater::windows::owner_and_list_sddl(&data.join("keys").join("0x01.keystore.json"));
        let _ = std::fs::remove_dir_all(&base);
        assert!(keys_list.contains(&format!(";;;{sid})")) || keys_list.contains(";;;LA)"), "{keys_list}");
        let first = first.expect("refused while the entry is there");
        assert!(first.contains(&format!("lets {sid} change it")) && first.contains("/remove:g"), "{first}");
        assert!(stopped.lines.is_empty(), "{:?}", stopped.lines);
        assert!(stopped.refused.iter().any(|r| r.contains("0x01.keystore.json")), "{:?}", stopped.refused);
        assert_eq!(said.as_deref(), Some(first.as_str()), "the folder's own fix first");
        assert_eq!(keys_only, (0, 0));
        assert!(
            keys_fixed.refused.iter().any(|r| r.contains(&format!("lets {sid} change it"))),
            "{:?}",
            keys_fixed.refused
        );
        assert!(still.is_some_and(|w| w.contains("/remove:g")), "never passes with the folder's entry");
        assert_eq!(fixed, 0);
        assert_eq!(given.lines.len(), 2, "the folder and config.toml left: {:?}", given.lines);
        assert!(given.refused.is_empty(), "{:?}", given.refused);
        assert!(key.starts_with("O:BA") && !key.contains(&sid) && !key.contains(";;;LA)"), "{key}");
        assert_eq!(after, None);
    }

    /// Only `tor` and `p2p` are reset, each by its one name: the private
    /// folders that hold a key the validator can't make again keep
    /// refusing (the coordinator, 14 Nov).
    #[test]
    fn only_tor_and_p2p_are_reset() {
        let data = node_api::DataDir::new(Path::new("C:\\ProgramData\\6529-validator"));
        let root = data.root().to_path_buf();
        let reset: Vec<String> = crate::init::layout(&data)
            .into_iter()
            .filter(|(d, private)| *private && *d != root)
            .filter_map(|(d, _)| d.strip_prefix(&root).ok().map(Path::to_path_buf))
            .filter(|b| resettable(b))
            .map(|b| b.to_string_lossy().into_owned())
            .collect();
        assert_eq!(reset, ["tor", "p2p"]);
        for kept in ["keys", "secrets", "signer", "run", "logs", "", "tor\\state", "p2p/identity.key", "..", "C:\\tor"]
        {
            assert!(!resettable(Path::new(kept)), "{kept}");
        }
        assert!(resettable(Path::new("TOR")) && resettable(Path::new("P2P")), "as Windows reads names");
    }

    /// A folder set aside keeps its name with the mark and the time; the
    /// log's one line says what was wrong and what became of it.
    #[test]
    fn a_folder_set_aside_is_named_and_logged() {
        assert_eq!(aside_name("tor", "20261115T001500Z"), "tor.untrusted-20261115T001500Z");
        assert!(aside_name("p2p", "manual").contains(ASIDE_MARK));
        assert!(is_aside_name("tor.untrusted-20261115T001500Z") && is_aside_name("P2P.untrusted-manual"));
        assert!(!is_aside_name("keys.untrusted-x") && !is_aside_name("tor") && !is_aside_name("xtor.untrusted-1"));
        let line = reset_line(
            "C:\\ProgramData\\6529-validator\\tor",
            "C:\\ProgramData\\6529-validator\\tor\\state lets S-1-5-32-545 change it",
            "it is deleted with all it held",
        );
        assert_eq!(
            line,
            "C:\\ProgramData\\6529-validator\\tor is set aside (C:\\ProgramData\\6529-validator\\tor\\state lets \
             S-1-5-32-545 change it): it is deleted with all it held; the validator makes it again"
        );
    }

    /// The tester's case (rc.12's install, upgraded): `tor` open to the
    /// users, a file in it the users own, and in `p2p` the node's identity
    /// key open to them. The updater's step changes nothing, and the check
    /// refuses each folder as one, with the installer as the fix and never
    /// a reset in place. `install`'s step, while a validator holds the
    /// folder's lock, changes nothing either; once none does, it deletes
    /// `tor` and `p2p` whole and makes them again, one line each, and the
    /// check passes. A key open to the users is still refused, and stays
    /// where it is. Needs an administrator's rights; skipped without them.
    #[cfg(windows)]
    #[test]
    fn an_older_releases_open_tor_and_p2p_are_deleted_and_keys_are_not() {
        if scm::elevated_admin() != Some(true) {
            eprintln!("skipped: needs an administrator's rights");
            return;
        }
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let base = std::env::temp_dir().join(format!("rc18-aside-{}-{stamp}", std::process::id()));
        let program_data =
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;FA;;;CO)(A;OICI;0x1200a9;;;BU)(A;CI;0x100116;;;BU)";
        data_folder::make(&base, program_data).unwrap();
        let data = base.join("6529-validator");
        let (tor, p2p, keys) = (data.join("tor"), data.join("p2p"), data.join("keys"));
        for d in [tor.join("state").join("keystore"), tor.join("cache"), p2p.clone(), keys.clone()] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(data.join("config.toml"), b"format = 1\n").unwrap();
        std::fs::write(data.join("node.lock"), b"").unwrap();
        std::fs::write(tor.join("state").join("keystore").join("onion.key"), b"k").unwrap();
        std::fs::write(tor.join("state").join("planted.json"), b"p").unwrap();
        std::fs::write(tor.join("cache").join("dir.sqlite3"), b"c").unwrap();
        std::fs::write(p2p.join("identity.key"), b"i").unwrap();
        std::fs::write(p2p.join("addrbook"), b"a").unwrap();
        std::fs::write(keys.join("0x01.keystore.json"), b"{}").unwrap();
        rc13_list(&data, None);
        let path = |p: &Path| p.to_string_lossy().into_owned();
        assert_eq!(run_ok(&["icacls", &path(&data), "/setowner", "*S-1-5-32-544", "/T", "/L", "/Q"]), 0);
        // As an older release left them: the users may change all of tor,
        // own a file in it, and may change the identity key.
        assert_eq!(run_ok(&["icacls", &path(&tor), "/grant", "*S-1-5-32-545:(OI)(CI)M", "/T", "/L", "/Q"]), 0);
        let planted = path(&tor.join("state").join("planted.json"));
        assert_eq!(run_ok(&["icacls", &planted, "/setowner", "*S-1-5-32-545", "/L", "/Q"]), 0);
        assert_eq!(run_ok(&["icacls", &path(&p2p.join("identity.key")), "/grant", "*S-1-5-32-545:(M)", "/L", "/Q"]), 0);
        let dir = path(&data);
        let names = || -> Vec<String> {
            std::fs::read_dir(&data).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect()
        };
        let before = check_installed_like(&dir);
        let updater = adopt_admins_own(&dir);
        let after_updater = (names(), tor.join("state").exists());
        // A validator on the folder: its lock held.
        let lock = std::fs::OpenOptions::new().read(true).write(true).open(data.join("node.lock")).unwrap();
        lock.try_lock().unwrap();
        let running = adopt_admins_own_and_reset(&dir);
        let after_running = (names(), tor.join("state").exists());
        drop(lock);
        let reset = adopt_admins_own_and_reset(&dir);
        let after = check_installed_like(&dir);
        let now = names();
        let made_again = |d: &Path| std::fs::read_dir(d).map(|r| r.count() == 0).unwrap_or(false);
        let made = (made_again(&tor), made_again(&p2p));
        let tor_list = crate::updater::windows::owner_and_list_sddl(&tor);
        // Then a key the users may change: refused, and left where it is.
        let key = keys.join("0x01.keystore.json");
        assert_eq!(run_ok(&["icacls", &path(&key), "/grant", "*S-1-5-32-545:(M)", "/L", "/Q"]), 0);
        let keys_open = adopt_admins_own_and_reset(&dir);
        let key_there = key.exists();
        let _ = run_ok(&["icacls", &path(&base), "/grant", "*S-1-5-32-544:(OI)(CI)F", "/T", "/L", "/Q"]);
        let _ = std::fs::remove_dir_all(&base);

        let before = before.expect("refused before the step");
        assert!(before.contains("S-1-5-32-545"), "{before}");
        assert!(before.contains("Run the 6529 Validator installer again, which stops the validator"), "{before}");
        assert!(!before.contains("/reset") && !before.contains("/setowner"), "never in place for tor: {before}");
        assert!(!updater.refused.is_empty(), "the updater's step refuses: {:?}", updater.lines);
        assert!(
            !after_updater.0.iter().any(|n| n.contains(ASIDE_MARK)) && after_updater.1,
            "and changes nothing: {after_updater:?}"
        );
        assert!(running.lines.iter().any(|l| l.contains("a validator runs on this folder now")), "{:?}", running.lines);
        assert!(!running.refused.is_empty(), "refused while a validator runs");
        assert!(!after_running.0.iter().any(|n| n.contains(ASIDE_MARK)) && after_running.1, "{after_running:?}");
        assert!(reset.refused.is_empty(), "{:?}", reset.refused);
        let lines: Vec<&String> = reset.lines.iter().filter(|l| l.contains("it is deleted with all it held")).collect();
        assert_eq!(lines.len(), 2, "one line for tor, one for p2p: {:?}", reset.lines);
        assert!(lines.iter().all(|l| l.contains("S-1-5-32-545")), "{lines:?}");
        assert!(!now.iter().any(|n| n.contains(ASIDE_MARK)), "nothing set aside is left: {now:?}");
        assert_eq!(made, (true, true), "tor and p2p made again, empty");
        assert!(!tor_list.contains(";;;BU)"), "{tor_list}");
        assert_eq!(after, None, "the check passes once deleted");
        assert!(
            keys_open.refused.iter().any(|r| r.contains("0x01.keystore.json") && r.contains("S-1-5-32-545")),
            "{:?}",
            keys_open.refused
        );
        assert!(key_there, "a key is never moved");
    }

    /// A tor another account took (one outside this test's token): its
    /// owner, with a list naming that account alone, passed on to all in
    /// it, so the administrators may neither read it nor change it without
    /// a privilege. The check refuses it with the installer as the fix (the
    /// data folder's read doesn't fail on it); the install's step moves it
    /// aside, makes it the administrators' and closed, and deletes it, all
    /// with backup intent; tor is made again and the check passes. Anything
    /// that stays is under a folder only SYSTEM and the administrators may
    /// open. Needs an administrator's rights; skipped without them.
    #[cfg(windows)]
    #[test]
    fn a_tor_another_account_took_is_taken_and_deleted() {
        if scm::elevated_admin() != Some(true) {
            eprintln!("skipped: needs an administrator's rights");
            return;
        }
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let base = std::env::temp_dir().join(format!("rc18-taken-{}-{stamp}", std::process::id()));
        let program_data =
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;FA;;;CO)(A;OICI;0x1200a9;;;BU)(A;CI;0x100116;;;BU)";
        data_folder::make(&base, program_data).unwrap();
        let data = base.join("6529-validator");
        let tor = data.join("tor");
        std::fs::create_dir_all(tor.join("state")).unwrap();
        std::fs::write(data.join("config.toml"), b"format = 1\n").unwrap();
        std::fs::write(tor.join("state").join("guards.json"), b"g").unwrap();
        std::fs::write(tor.join("planted.json"), b"p").unwrap();
        rc13_list(&data, None);
        let path = |p: &Path| p.to_string_lossy().into_owned();
        assert_eq!(run_ok(&["icacls", &path(&data), "/setowner", "*S-1-5-32-544", "/T", "/L", "/Q"]), 0);
        // Taken by an account outside this test's token: its list naming
        // that account alone, passed on to all in it, then that account
        // its owner (the restore privilege sets any owner).
        let other = "S-1-5-21-1-2-3-1001";
        {
            // With backup intent throughout: once tor's list names only that
            // account, passing it down needs the privilege to list tor.
            let _privileges = data_folder::Privileges::enable(data_folder::PRIVILEGES).unwrap();
            crate::updater::windows::set_list_for_tests(&tor, &format!("D:P(A;OICI;FA;;;{other})")).unwrap();
            let h = crate::updater::windows::open_backup_below(&data, Path::new("tor")).unwrap().unwrap();
            crate::updater::windows::set_owner_and_list_on(&h, &format!("O:{other}D:P(A;OICI;FA;;;{other})")).unwrap();
        }
        let shut = std::fs::read_dir(&tor).is_err();
        let dir = path(&data);
        let before = check_installed_like(&dir);
        let reset = adopt_admins_own_and_reset(&dir);
        let after = check_installed_like(&dir);
        let left: Vec<std::path::PathBuf> = std::fs::read_dir(&data)
            .unwrap()
            .flatten()
            .filter(|e| is_aside_name(&e.file_name().to_string_lossy()))
            .map(|e| e.path())
            .collect();
        let left_lists: Vec<String> = left.iter().map(|p| crate::updater::windows::owner_and_list_sddl(p)).collect();
        let tor_now = std::fs::read_dir(&tor).map(|r| r.count()).ok();
        let _ = run_ok(&["takeown", "/F", &path(&base), "/R", "/D", "Y"]);
        let _ = run_ok(&["icacls", &path(&base), "/grant", "*S-1-5-32-544:(OI)(CI)F", "/T", "/C", "/L", "/Q"]);
        let _ = std::fs::remove_dir_all(&base);

        assert!(shut, "this test's account can't open the taken tor");
        let before = before.expect("refused before the step");
        assert!(before.contains("Run the 6529 Validator installer again, which stops the validator"), "{before}");
        assert!(reset.refused.is_empty(), "{:?} {:?}", reset.refused, reset.lines);
        assert!(reset.lines.iter().any(|l| l.contains(&format!("{} is set aside", path(&tor)))), "{:?}", reset.lines);
        assert_eq!(tor_now, Some(0), "tor made again, empty");
        for l in &left_lists {
            assert!(l.starts_with("O:BA") && l.contains("D:P") && !l.contains(";;;BU)"), "a leftover is closed: {l}");
        }
        assert_eq!(after, None, "the check passes: {:?}", reset.lines);
    }

    /// The folder's check as the updater asks it before the permissions
    /// `install` sets (no `granted`), and what is in the private folders.
    #[cfg(windows)]
    fn check_installed_like(dir: &str) -> Option<String> {
        check_data_dir(dir).err()
    }

    /// In the keys folder, a key another account may change, and a key
    /// with a second name, are never given, and stop the install and the
    /// updater with the fix, which works. Needs an administrator's rights;
    /// skipped without them.
    #[cfg(windows)]
    #[test]
    fn keys_that_cant_be_given_stop_the_install_with_a_fix_that_works() {
        if scm::elevated_admin() != Some(true) {
            eprintln!("skipped: needs an administrator's rights");
            return;
        }
        let (base, data, sid) = rc13_folder("rc13-keys-refused", false);
        let (dir, keys) = (data.to_string_lossy().into_owned(), data.join("keys"));
        let key = keys.join("0x01.keystore.json");
        let granted = run_ok(&["icacls", &key.to_string_lossy(), "/grant", "*S-1-5-32-545:(M)", "/Q"]);
        let stopped = adopt_admins_own(&dir);
        let refused = check_installed_like(&dir);
        // The words' fix, as written.
        let words = stopped.refused.first().cloned().unwrap_or_default();
        let k = keys.to_string_lossy().into_owned();
        let reset = run_ok(&["icacls", &k, "/reset", "/T", "/L", "/Q"]);
        let owner = run_ok(&["icacls", &k, "/setowner", "*S-1-5-32-544", "/T", "/L", "/Q"]);
        let then = adopt_admins_own(&dir);
        let passes = check_installed_like(&dir);
        // A second name: never given, and said.
        let twin = keys.join("0x02.keystore.json");
        let linked = std::fs::hard_link(&key, &twin);
        let names = run_ok(&["icacls", &key.to_string_lossy(), "/setowner", &format!("*{sid}"), "/Q"]);
        let two = adopt_admins_own(&dir);
        let twin_owner = crate::updater::windows::owner_and_list_sddl(&twin);
        let _ = std::fs::remove_file(&twin);
        // A second name directly in the folder: never said as the step's.
        let beside = data.join("beside.json");
        let beside_link = std::fs::hard_link(data.join("config.toml"), &beside);
        let config_owner =
            run_ok(&["icacls", &data.join("config.toml").to_string_lossy(), "/setowner", &format!("*{sid}"), "/Q"]);
        let beside_words = check_installed_like(&dir);
        let _ = std::fs::remove_file(&beside);
        let _ = run_ok(&["icacls", &data.join("config.toml").to_string_lossy(), "/setowner", "*S-1-5-32-544", "/Q"]);
        // A junction in the keys folder, and folders too deep: refused,
        // once the key is the administrators' again.
        let _ = adopt_admins_own(&dir);
        let target = base.with_extension("elsewhere");
        std::fs::create_dir_all(&target).unwrap();
        let junction = keys.join("state");
        let made = run_ok(&["cmd", "/d", "/c", "mklink", "/J", &junction.to_string_lossy(), &target.to_string_lossy()]);
        let linked_words = check_installed_like(&dir);
        let _ = std::fs::remove_dir(&junction);
        let _ = std::fs::remove_dir_all(&target);
        let deep = (0..10).fold(keys.clone(), |p, i| p.join(format!("d{i}")));
        std::fs::create_dir_all(&deep).unwrap();
        let _ = adopt_admins_own(&dir);
        let deep_words = check_installed_like(&dir);
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(granted, 0);
        assert!(stopped.lines.iter().all(|l| !l.contains("0x01.keystore.json")), "{:?}", stopped.lines);
        assert!(words.contains("0x01.keystore.json is owned by") && words.contains("/reset /T /L /Q"), "{words}");
        assert!(refused.is_some_and(|r| r.contains("0x01.keystore.json")));
        assert_eq!((reset, owner), (0, 0));
        assert!(then.refused.is_empty(), "{:?}", then.refused);
        assert_eq!(passes, None, "the fix works");
        assert!(linked.is_ok());
        assert_eq!(names, 0);
        assert!(
            two.lines.iter().any(|l| l.ends_with("has more than one name, so it isn't given to anyone")),
            "{:?}",
            two.lines
        );
        assert!(
            two.refused.iter().any(|r| r.contains("more than one name") && r.contains("del \"")),
            "{:?}",
            two.refused
        );
        assert!(!twin_owner.starts_with("O:BA"), "{twin_owner}");
        assert!(beside_link.is_ok());
        assert_eq!(config_owner, 0);
        let beside_words = beside_words.unwrap_or_default();
        assert!(beside_words.contains("config.toml") || beside_words.contains("beside.json"), "{beside_words}");
        assert!(!beside_words.ends_with(ONE_ADMINS_FIX) || beside_words.contains("/reset"), "{beside_words}");
        assert_eq!(made, 0);
        assert!(
            linked_words.as_deref().is_some_and(|w| w.contains(r"keys\state is a link or a junction")),
            "{linked_words:?}"
        );
        assert!(deep_words.as_deref().is_some_and(|w| w.contains("folders more than 8 deep")), "{deep_words:?}");
    }

    /// rc.13's install from the Windows terminal guide, in another
    /// administrator's prompt: `validator init` made the data folder in
    /// %ProgramData% (here a folder with its list: every user may read and
    /// add, the creator owns what it makes), the keys folder and a key, all
    /// that account's own; rc.13's `service install` then set the folder's
    /// list, which it passed on down. Every item then carries only the
    /// entries passed on to it, for SYSTEM, the administrators and the
    /// service, none for its owner, so the upgrade's step gives each to the
    /// administrators, the keys with the rest, their lists unchanged, and
    /// the check passes. Needs an administrator's rights; skipped without
    /// them.
    #[cfg(windows)]
    #[test]
    fn rc13s_terminal_install_is_given_to_the_administrators_keys_too() {
        if scm::elevated_admin() != Some(true) {
            eprintln!("skipped: needs an administrator's rights");
            return;
        }
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let base = std::env::temp_dir().join(format!("rc14-rc13-keys-{}-{stamp}", std::process::id()));
        let program_data =
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;FA;;;CO)(A;OICI;0x1200a9;;;BU)(A;CI;0x100116;;;BU)";
        data_folder::make(&base, program_data).unwrap();
        let data = base.join("6529-validator");
        let keys = data.join("keys");
        std::fs::create_dir_all(&keys).unwrap();
        let (config, key) = (data.join("config.toml"), keys.join("0x01.keystore.json"));
        std::fs::write(&config, b"format = 1\n").unwrap();
        std::fs::write(&key, b"{}").unwrap();
        let path = |p: &Path| p.to_string_lossy().into_owned();
        let svc = service_sid(SERVICE_NAME);
        let run = |argv: &[&str]| RealSystem.run(&argv.iter().map(|a| a.to_string()).collect::<Vec<_>>()).map(|r| r.0);
        rc13_list(&data, None);
        let me = run(&["whoami"]).ok();
        let who = RealSystem.run(&["whoami".into(), "/user".into(), "/fo".into(), "csv".into(), "/nh".into()]);
        let sid = who.map(|r| r.1).unwrap_or_default();
        let sid = sid.split('"').find(|p| p.starts_with("S-1-5-")).unwrap_or_default().to_string();
        let items = [data.clone(), keys.clone(), key.clone(), config.clone()];
        let owned: Vec<_> =
            items.iter().map(|i| run(&["icacls", &path(i), "/setowner", &format!("*{sid}"), "/Q"])).collect();
        let sddl = |p: &Path| crate::updater::windows::owner_and_list_sddl(p);
        let before: Vec<String> = items.iter().map(|i| sddl(i)).collect();
        let check = || data_dir_refusal(&path(&data), &data_folder::read(&data).unwrap().unwrap(), false);
        let refused = check();
        let adopted = adopt_admins_own(&path(&data));
        let lines = adopted.lines.clone();
        let after: Vec<String> = items.iter().map(|i| sddl(i)).collect();
        let passes = check();
        let _ = std::fs::remove_dir_all(&base);
        assert_eq!(me, Some(0));
        assert!(owned.iter().all(|o| *o == Ok(0)), "{owned:?}");
        // What rc.13 left: only the entries passed on for SYSTEM, the
        // administrators and the service, none for the owner.
        let list = |s: &str| s.split_once("D:").map(|(_, d)| d.to_string()).unwrap_or_default();
        for (item, b) in items.iter().zip(&before) {
            assert!(!b.starts_with("O:BA") && !b.starts_with("O:SY"), "{}: {b}", item.display());
            let dacl = list(b);
            let entries: Vec<&str> =
                dacl.trim_start_matches(|c| c != '(').split(')').filter(|e| !e.is_empty()).collect();
            assert!(!entries.is_empty(), "{b}");
            for e in entries {
                let trustee = e.rsplit(';').next().unwrap_or_default();
                assert!(["SY", "BA", svc.as_str()].contains(&trustee), "{}: {e} in {b}", item.display());
            }
        }
        let refused = refused.expect("an administrator's own folder is refused");
        assert!(refused.contains("an administrator's own account"), "{refused}");
        // Each given, the keys with the rest, on their own lines.
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert!(adopted.refused.is_empty(), "{:?}", adopted.refused);
        assert!(lines.iter().all(|l| l.ends_with("now the administrators'")), "{lines:?}");
        // The folder, what is directly in it, then the keys folder before
        // what it holds.
        assert!(lines[1].contains("config.toml") && lines[3].contains("0x01.keystore.json"), "{lines:?}");
        assert!(
            lines[2].ends_with(&format!(
                "{} was {sid}'s, an administrator's own account: now the administrators'",
                path(&keys)
            )),
            "{lines:?}"
        );
        for ((item, b), a) in items.iter().zip(&before).zip(&after) {
            assert!(a.starts_with("O:BA"), "{}: {a}", item.display());
            assert_eq!(list(a), list(b), "{}: the list unchanged", item.display());
        }
        assert_eq!(passes, None, "then the folder passes");
    }

    /// rc.14 security review: SYSTEM's grants on the data folder, `logs`
    /// and `run` pass their entries on to everything below, and never
    /// through a junction or a link the service put there: the folder it
    /// points to, and the file in it, keep their lists. The real steps of
    /// `install`, run as this administrator, as the .msi runs them as
    /// SYSTEM, over what an earlier release left. Needs an administrator's
    /// rights; skipped without them.
    #[cfg(windows)]
    #[test]
    fn the_grants_never_reach_through_a_junction_below_the_data_folder() {
        if scm::elevated_admin() != Some(true) {
            eprintln!("skipped: needs an administrator's rights");
            return;
        }
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
        let base = std::env::temp_dir().join(format!("rc14-grants-junction-{}-{stamp}", std::process::id()));
        let (data, scratch) = (base.join("data"), base.join("scratch"));
        for d in [data.join("logs"), data.join("run").join("update"), data.join("node"), scratch.clone()] {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(scratch.join("victim.txt"), b"x").unwrap();
        let sddl = |p: &Path| crate::updater::windows::owner_and_list_sddl(p);
        let before = (sddl(&scratch), sddl(&scratch.join("victim.txt")));
        // Junctions, which any account that may add a folder can make, and
        // a link, below the folder, in logs and in run.
        let links =
            [data.join("node").join("j"), data.join("logs").join("j"), data.join("run").join("update").join("j")];
        for l in &links[..2] {
            let made = std::process::Command::new("cmd")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(l)
                .arg(&scratch)
                .output()
                .unwrap();
            assert!(made.status.success(), "{made:?}");
        }
        std::os::windows::fs::symlink_dir(&scratch, &links[2]).unwrap();
        let o = Options { data_dir: data.to_string_lossy().into_owned(), ..win() };
        let p = probe_with(DirState::Configured, true, true);
        // The service's stand-in: Users, whose entries would show.
        let steps: Vec<Step> = windows_data_dir_steps(&o, &p, "*S-1-5-32-545")
            .into_iter()
            .filter(|s| !matches!(s, Step::CheckDataDir { .. } | Step::CheckGuarded { .. }))
            .collect();
        let mut out = String::new();
        let done = execute(&steps, &mut RealSystem, &mut out);
        let after = (sddl(&scratch), sddl(&scratch.join("victim.txt")));
        let root = sddl(&data);
        for l in &links {
            let _ = std::fs::remove_dir(l);
        }
        let _ = std::fs::remove_dir_all(&base);
        done.unwrap_or_else(|e| panic!("{e}\n{out}"));
        assert!(root.contains("(A;OICIIO;0x1301bf;;;BU)"), "the grants were set: {root}");
        assert_eq!(after, before, "the folder behind a junction keeps its list");
        assert!(!after.0.contains(";;;BU)") && !after.1.contains(";;;BU)"), "{after:?}");
    }

    /// The app's Stop and Start (crates/app): stopped stays stopped after a
    /// restart, until start, which has it start with the machine again.
    #[test]
    fn stop_stays_stopped_until_start() {
        let up = probe_with(DirState::Configured, true, true);
        let r = runs(&plan_stop(&win(), &up));
        // Disabled: Windows itself refuses every start until Start (a recovery
        // restart, the Services app, sc start).
        assert_eq!(r, ["sc.exe config 6529-validator start= disabled", "sc.exe stop 6529-validator"]);
        assert!(plan_stop(&win(), &up).contains(&Step::WaitStopped));
        let r = runs(&plan_start(&win(), &up).unwrap());
        assert_eq!(r, ["sc.exe config 6529-validator start= delayed-auto", "sc.exe start 6529-validator"]);
        let start = plan_start(&win(), &up).unwrap();
        assert!(
            start.iter().any(|s| matches!(s, Step::Run { argv, ok, .. } if argv[1] == "start" && ok == &[0, 1056])),
            "already running is fine"
        );
        assert_eq!(runs(&plan_stop(&linux(), &up)), ["systemctl disable --now 6529-validator"]);
        // Set to start, the Stop off file, then started (one machine's order).
        let start = plan_start(&linux(), &up).unwrap();
        assert_eq!(runs(&start), ["systemctl enable 6529-validator", "systemctl start 6529-validator"]);
        let off = start.iter().position(|s| matches!(s, Step::Remove { path } if path.ends_with(STOPPED_FILE)));
        assert_eq!(off, Some(1), "{start:?}");
        assert_eq!(
            runs(&plan_stop(&mac(), &up)),
            ["launchctl disable system/io.6529.validator", "launchctl bootout system/io.6529.validator"]
        );
        assert_eq!(
            runs(&plan_start(&mac(), &up).unwrap()),
            [
                "launchctl enable system/io.6529.validator",
                "launchctl bootstrap system /Library/LaunchDaemons/io.6529.validator.plist",
                "launchctl kickstart system/io.6529.validator"
            ]
        );
        for o in [linux(), mac(), win()] {
            // Nothing installed: stop has nothing to do, start says what to run.
            let none = probe_with(DirState::Configured, true, false);
            assert!(runs(&plan_stop(&o, &none)).is_empty());
            assert!(plan_start(&o, &none).unwrap_err().contains("validator service install"));
            // Not set up yet: start refuses rather than start a service that fails.
            let bare = probe_with(DirState::Empty, true, true);
            assert!(plan_start(&o, &bare).unwrap_err().contains("config.toml"));
            // A dry run without rights plans as if set up.
            assert!(plan_start(&o, &probe_with(DirState::Unreadable, true, true)).is_ok());
        }
    }

    /// B136: add-user takes a user's SID only, and grants it what the .msi
    /// grants the user who installed it, nothing more.
    #[test]
    fn add_user_lets_one_windows_user_read_the_three_folders() {
        for ok in ["S-1-5-21-1111111111-2222222222-3333333333-1001", "S-1-5-21-1-2-3-500", "S-1-12-1-1-2-3-4"] {
            assert_eq!(check_sid(ok), Ok(()), "{ok}");
        }
        for no in [
            "S-1-1-0",
            "S-1-5-18",
            "S-1-5-11",
            "S-1-5-32-545",
            "S-1-5-80-1-2-3-4-5",
            "S-1-5-21-1-2-3-513",
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-1001-7",
            "S-1-5-21-1-2-x-1001",
            "S-1-5-21-1-2--1001",
            "*S-1-5-21-1-2-3-1001",
            "S-1-5-21-1-2-3-1001:(F)",
            "Everyone",
            "",
        ] {
            assert!(check_sid(no).is_err(), "{no}");
        }
        assert!(add_user_account(None, None).is_err());
        assert!(add_user_account(Some("S-1-1-0"), None).unwrap_err().contains("not a Windows user's SID"));
        assert!(add_user_account(None, Some("a\"b")).is_err());
        let o = options(Platform::Windows, Some(r"C:\ProgramData\6529-validator"), None, None, r"C:\v.exe").unwrap();
        let sid = "S-1-5-21-1-2-3-1001";
        let plan: Vec<String> = plan_add_user(&o, sid)
            .iter()
            .map(|s| match s {
                Step::Run { argv, .. } => argv.join(" "),
                Step::CreateDir { path } => format!("mkdir {path}"),
                other => format!("{other:?}"),
            })
            .collect();
        // install's own steps for logs and run come last: the
        // administrators', which the service may not delete or rename, each
        // with the installer's file.
        let svc = format!("*{}", service_sid(SERVICE_NAME));
        let guarded: Vec<String> = guarded_steps(r"C:\ProgramData\6529-validator", &svc)
            .iter()
            .map(|s| match s {
                Step::Run { argv, .. } => argv.join(" "),
                other => format!("{other:?}"),
            })
            .collect();
        assert_eq!(plan[5..], guarded[..]);
        assert_eq!(guarded.len(), 6);
        assert_eq!(
            plan[..5],
            [
                r"mkdir C:\ProgramData\6529-validator\run",
                r"mkdir C:\ProgramData\6529-validator\logs",
                r"icacls C:\ProgramData\6529-validator /grant *S-1-5-21-1-2-3-1001:(RX) /L /Q",
                r"icacls C:\ProgramData\6529-validator\run /grant *S-1-5-21-1-2-3-1001:(OI)(CI)(RX) /L /Q",
                r"icacls C:\ProgramData\6529-validator\logs /grant *S-1-5-21-1-2-3-1001:(OI)(CI)(RX) /L /Q",
            ]
        );
        // The same three grants as the .msi (packaging/windows/validator.wxs),
        // on the path itself, never what a link there points to.
        let wxs = include_str!("../../../packaging/windows/validator.wxs");
        for g in [
            "/grant *[UserSID]:(RX) /L /Q",
            r"\run&quot; /grant *[UserSID]:(OI)(CI)(RX) /L /Q",
            r"\logs&quot; /grant *[UserSID]:(OI)(CI)(RX) /L /Q",
        ] {
            assert!(wxs.contains(g), "{g}");
        }
        assert!(wxs.contains("service add-user --name"));
    }

    /// The account lookup works on Windows: this user (whoami), and the
    /// built-in Everyone, which is a group. A CI runner that runs as a
    /// service's own account (a virtual account, S-1-5-80-...) or as
    /// LocalSystem, LocalService or NetworkService is no Windows user:
    /// add-user refuses it, with the words a holder would read, and the
    /// lookup of this user is skipped, saying why. A normal user is held to
    /// all of it.
    #[cfg(windows)]
    #[test]
    fn add_user_finds_this_windows_user() {
        // This process's SID from .NET's own identity: a SID, the same in
        // every language (never whoami's table).
        let out = Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "[Security.Principal.WindowsIdentity]::GetCurrent().User.Value",
            ])
            .output()
            .unwrap();
        let sid = String::from_utf8_lossy(&out.stdout).trim().to_string();
        assert!(sid.starts_with("S-1-5-"), "{sid}");
        assert!(lookup_account("S-1-1-0").is_ok_and(|(s, _)| check_sid(&s).is_err()), "Everyone is no user");
        assert!(add_user_account(None, Some("no-such-user-b136")).is_err());
        if let Some(what) = service_identity(&sid) {
            let e = add_user_account(Some(&sid), None).unwrap_err();
            assert!(e.contains("is not a Windows user's SID"), "{e}");
            eprintln!(
                "add_user_finds_this_windows_user: the lookup of this user is skipped: the tests run as {what} \
                 ({sid}), which is no Windows user (add-user refuses it, as checked)"
            );
            return;
        }
        let (found, who) = add_user_account(Some(&sid), None).unwrap();
        assert_eq!(found, sid);
        let name = who.rsplit('\\').next().unwrap().to_string();
        let (by_name, _) = add_user_account(None, Some(&name)).unwrap();
        assert_eq!(by_name, sid);
    }

    /// Who runs the tests, when it is a Windows service identity rather
    /// than a user: a service's own account (NT SERVICE\..., S-1-5-80-...),
    /// LocalSystem (S-1-5-18), LocalService (S-1-5-19) or NetworkService
    /// (S-1-5-20).
    fn service_identity(sid: &str) -> Option<&'static str> {
        match sid {
            "S-1-5-18" => Some("LocalSystem"),
            "S-1-5-19" => Some("LocalService"),
            "S-1-5-20" => Some("NetworkService"),
            s if s.starts_with("S-1-5-80-") => Some("a service's own account (NT SERVICE)"),
            _ => None,
        }
    }

    #[test]
    fn service_identities_are_named_and_no_user_is_one() {
        assert_eq!(service_identity("S-1-5-18"), Some("LocalSystem"));
        assert_eq!(service_identity("S-1-5-19"), Some("LocalService"));
        assert_eq!(service_identity("S-1-5-20"), Some("NetworkService"));
        assert!(service_identity("S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464").is_some());
        for user in ["S-1-5-21-1111111111-2222222222-3333333333-1001", "S-1-12-1-1-2-3-4", "S-1-5-21-1-2-3-500"] {
            assert_eq!(service_identity(user), None, "{user}");
            assert_eq!(check_sid(user), Ok(()), "{user}");
        }
        for svc in ["S-1-5-18", "S-1-5-19", "S-1-5-20", "S-1-5-80-1-2-3-4-5"] {
            assert!(check_sid(svc).is_err(), "{svc}");
        }
    }

    /// Windows' own tools run from the system folder, never one of the same
    /// name in this program's folder or on the PATH; any other program as
    /// named.
    #[test]
    fn windows_tools_run_from_the_system_folder() {
        for name in ["validator.exe", r"C:\x\validator.exe", "systemctl", "launchctl"] {
            assert_eq!(system_program(name), name);
        }
        if cfg!(windows) {
            let sc = system_program("sc.exe");
            let dir = std::path::Path::new(&sc).parent().unwrap().to_path_buf();
            assert!(dir.is_absolute() && dir.join("kernel32.dll").is_file(), "{sc}");
            for (name, file) in [
                ("sc.exe", "sc.exe"),
                ("SC.EXE", "sc.exe"),
                ("icacls", "icacls.exe"),
                ("schtasks", "schtasks.exe"),
                ("cmd", "cmd.exe"),
                ("reg", "reg.exe"),
                ("rundll32", "rundll32.exe"),
                ("netsh", "netsh.exe"),
                ("powershell.exe", r"WindowsPowerShell\v1.0\powershell.exe"),
            ] {
                let path = system_program(name);
                assert_eq!(path, format!(r"{}\{file}", dir.display()), "{name}");
                assert!(std::path::Path::new(&path).is_file(), "{path}");
            }
        } else {
            assert_eq!(system_program("sc.exe"), "sc.exe");
        }
    }

    /// A program named taskkill.exe beside this one (as another account
    /// could put one beside validator.exe outside Program Files) is not
    /// what a plan's `taskkill` runs.
    #[cfg(windows)]
    #[test]
    fn a_tool_beside_this_program_is_not_run() {
        struct Remove(std::path::PathBuf);
        impl Drop for Remove {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let beside = std::env::current_exe().unwrap().with_file_name("taskkill.exe");
        assert!(!beside.exists(), "{} is there already", beside.display());
        // Windows' whoami.exe, under the tool's name: it prints no usage line.
        std::fs::copy(system_program("cmd").replace("cmd.exe", "whoami.exe"), &beside).unwrap();
        let _remove = Remove(beside);
        let (_, out, _) = run_bounded(&["taskkill".into(), "/?".into()], std::time::Duration::from_secs(60)).unwrap();
        assert!(out.contains("TASKKILL"), "not Windows' taskkill: {out}");
    }

    /// rc.8: no command of a plan runs without a time limit; one that runs
    /// past it is ended and the step fails naming it.
    #[test]
    fn every_command_has_a_time_limit() {
        assert_eq!(time_limit("sc.exe"), std::time::Duration::from_secs(60));
        assert_eq!(time_limit(r"C:\Windows\System32\icacls.exe"), std::time::Duration::from_secs(600));
        assert_eq!(time_limit("icacls"), std::time::Duration::from_secs(600));
        assert_eq!(time_limit("systemctl"), std::time::Duration::from_secs(60));
        assert_eq!(time_limit("/usr/bin/icacls"), std::time::Duration::from_secs(600));
        assert_eq!(time_limit(r"C:\Windows\System32\SC.EXE"), std::time::Duration::from_secs(60));
        assert_eq!(time_limit("launchctl"), std::time::Duration::from_secs(60));
        let exe = std::env::current_exe().unwrap().display().to_string();
        // This test binary, asked for a test that waits, as a command that hangs.
        let slow =
            vec![exe.clone(), "--exact".into(), "service::tests::a_command_that_hangs".into(), "--ignored".into()];
        let t = std::time::Instant::now();
        let e = run_bounded(&slow, std::time::Duration::from_secs(2)).unwrap_err();
        assert!(t.elapsed() < std::time::Duration::from_secs(20), "{:?}", t.elapsed());
        assert!(e.contains("did not finish within 2 s, so it was ended") && e.contains("a_command_that_hangs"), "{e}");
        // A quick one gives its exit code and output.
        let list =
            vec![exe, "--list".into(), "--exact".into(), "service::tests::every_command_has_a_time_limit".into()];
        let (code, out, _) = run_bounded(&list, std::time::Duration::from_secs(60)).unwrap();
        assert_eq!(code, 0);
        assert!(out.contains("every_command_has_a_time_limit"), "{out}");
        assert!(run_bounded(&["no-such-program-6529".to_string()], std::time::Duration::from_secs(5)).is_err());
    }

    /// A command that hangs, for the test above (run only by it).
    #[test]
    #[ignore = "it sleeps: every_command_has_a_time_limit runs it as a hung command"]
    fn a_command_that_hangs() {
        std::thread::sleep(std::time::Duration::from_secs(120));
    }

    #[test]
    fn a_child_that_ends_is_seen_and_one_that_does_not_is_left() {
        let exe = std::env::current_exe().unwrap();
        let mut quick = Command::new(&exe).args(["--list", "--exact", "nothing"]).spawn().unwrap();
        assert!(wait_exit(&mut quick, std::time::Duration::from_secs(30)));
        let mut slow = Command::new(&exe)
            .args(["--exact", "service::tests::a_command_that_hangs", "--ignored"])
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        assert!(!wait_exit(&mut slow, std::time::Duration::from_millis(300)));
        let _ = slow.kill();
        assert!(wait_exit(&mut slow, std::time::Duration::from_secs(20)));
    }

    /// B116: the app's Restart, one elevated command; it never leaves the
    /// service set to stay stopped.
    #[test]
    fn restart_stops_then_starts() {
        let up = probe_with(DirState::Configured, true, true);
        let w = plan_restart(&win(), &up).unwrap();
        // Set to start first, so a cut after the stop leaves no service set
        // not to start with no file; then the stop, the wait, the start.
        assert_eq!(
            runs(&w),
            [
                "sc.exe config 6529-validator start= delayed-auto",
                "sc.exe stop 6529-validator",
                "sc.exe config 6529-validator start= delayed-auto",
                "sc.exe start 6529-validator"
            ]
        );
        let wait = w.iter().position(|s| s == &Step::WaitStopped).unwrap();
        assert!(wait == 2, "it waits for the stop before it starts");
        assert!(matches!(&w[1], Step::Run { ok, .. } if ok.is_empty()), "already stopped is fine");
        assert_eq!(
            runs(&plan_restart(&linux(), &up).unwrap()),
            ["systemctl enable 6529-validator", "systemctl restart 6529-validator"]
        );
        assert_eq!(
            runs(&plan_restart(&mac(), &up).unwrap()),
            [
                "launchctl enable system/io.6529.validator",
                "launchctl bootout system/io.6529.validator",
                "launchctl enable system/io.6529.validator",
                "launchctl bootstrap system /Library/LaunchDaemons/io.6529.validator.plist",
                "launchctl kickstart system/io.6529.validator"
            ]
        );
        for o in [linux(), mac(), win()] {
            assert!(plan_restart(&o, &probe_with(DirState::Configured, true, false)).is_err());
            assert!(!runs(&plan_restart(&o, &up).unwrap())
                .iter()
                .any(|r| r.contains("demand") || r.contains("disable")));
        }
    }

    /// A Mac restart or install loads the daemon's file again, or fails:
    /// its bootstrap must succeed, tried a second apart for as long as
    /// launchd can take to let the old daemon go. A plain start keeps
    /// "already loaded" as fine.
    #[test]
    fn a_mac_restart_loads_the_new_file_or_fails() {
        let up = probe_with(DirState::Configured, true, true);
        let bootstrap = |steps: &[Step]| {
            steps
                .iter()
                .find_map(|s| match s {
                    Step::Run { argv, ok, tries } if argv.get(1).is_some_and(|a| a == "bootstrap") => {
                        Some((ok.clone(), *tries))
                    }
                    _ => None,
                })
                .expect("a bootstrap")
        };
        assert_eq!(bootstrap(&plan_restart(&mac(), &up).unwrap()), (vec![0], MAC_RELOAD_TRIES));
        assert_eq!(bootstrap(&plan_install(&mac(), &up).unwrap()), (vec![0], MAC_RELOAD_TRIES));
        assert_eq!(bootstrap(&plan_start(&mac(), &up).unwrap()), (vec![], 1));
        // The validator's 20 s to stop, then launchd's ExitTimeOut.
        let exit_timeout: u64 = LAUNCHD_TEMPLATE
            .split("<key>ExitTimeOut</key>")
            .nth(1)
            .and_then(|r| r.split("<integer>").nth(1))
            .and_then(|r| r.split("</integer>").next())
            .and_then(|n| n.trim().parse().ok())
            .expect("ExitTimeOut in the daemon's plist");
        assert!(
            u64::from(MAC_RELOAD_TRIES) >= 20 + exit_timeout,
            "{MAC_RELOAD_TRIES} tries, ExitTimeOut {exit_timeout}"
        );
    }

    /// A Mac restart whose bootstrap launchd keeps refusing fails after
    /// the last try, naming it: it never goes on as if the file were
    /// loaded.
    #[test]
    fn a_mac_restart_whose_bootstrap_keeps_failing_fails() {
        let steps = plan_restart(&mac(), &probe_with(DirState::Configured, true, true)).unwrap();
        let refused = (5, String::new(), "Bootstrap failed: 5: Input/output error".to_string());
        let mut fake = Fake { answers: vec![("launchctl bootstrap".into(), refused)], ..Default::default() };
        let mut out = String::new();
        let Err(e) = execute(&steps, &mut fake, &mut out) else {
            panic!("the restart went on as if the file were loaded");
        };
        assert!(e.contains("launchctl bootstrap system /Library/LaunchDaemons/io.6529.validator.plist"), "{e}");
        assert!(e.contains("Input/output error"), "{e}");
        let tried = fake.log.iter().filter(|l| l.starts_with("run launchctl bootstrap")).count();
        assert_eq!(tried, usize::from(MAC_RELOAD_TRIES));
        assert!(!fake.log.iter().any(|l| l.contains("kickstart")), "{:?}", fake.log);
    }

    /// A Mac stop, and an uninstall, wait until launchd has let the
    /// validator go, as the app does: a start right after would meet the
    /// old daemon. One launchd still holds after MAC_RELOAD_TRIES asks
    /// fails, and says so.
    #[test]
    fn a_mac_stop_waits_until_launchd_lets_the_validator_go() {
        let up = probe_with(DirState::Configured, true, true);
        let after_bootout = |steps: &[Step]| {
            let at = steps
                .iter()
                .position(|s| matches!(s, Step::Run { argv, .. } if argv.get(1).is_some_and(|a| a == "bootout")))
                .expect("a bootout");
            steps.get(at + 1).cloned()
        };
        let stop = plan_stop(&mac(), &up);
        assert_eq!(after_bootout(&stop), Some(Step::WaitUnloaded));
        assert_eq!(after_bootout(&plan_uninstall(&mac(), &up)), Some(Step::WaitUnloaded));
        let asked = |f: &Fake| f.log.iter().filter(|l| l.starts_with("run launchctl print system/")).count();
        let said = |f: &Fake| f.log.iter().filter(|l| l.starts_with("say ")).cloned().collect::<Vec<_>>();
        // launchd has let it go: one ask, nothing said.
        let gone = (113, String::new(), "Could not find service".to_string());
        let mut fake = Fake { answers: vec![("launchctl print".into(), gone)], ..Default::default() };
        let done = execute(&stop, &mut fake, &mut String::new());
        assert!(done.is_ok(), "the stop failed though launchd had let it go");
        assert_eq!(asked(&fake), 1);
        assert!(said(&fake).is_empty(), "{:?}", fake.log);
        // Still loaded: every ask, one line said, then the stop fails.
        let loaded = (0, "state = running".to_string(), String::new());
        let mut fake = Fake { answers: vec![("launchctl print".into(), loaded)], ..Default::default() };
        let Err(e) = execute(&stop, &mut fake, &mut String::new()) else {
            panic!("a stop launchd still holds went on as if it had stopped");
        };
        assert!(e.contains("(wait until launchd has let the validator go (80 s at most)) failed"), "{e}");
        assert!(e.contains("still had the validator loaded after 80 s"), "{e}");
        assert_eq!(asked(&fake), usize::from(MAC_RELOAD_TRIES));
        assert_eq!(said(&fake), ["say launchd has not let the validator go yet; waiting up to 80 s."]);
    }

    /// A launchctl step launchd refuses says so once, live, after its first
    /// refusal, so a wait of up to MAC_RELOAD_TRIES seconds doesn't look
    /// hung; one that succeeds at once says nothing. Only a bootstrap's line
    /// names launchd's hold on the old daemon as the likely cause.
    #[test]
    fn a_refused_launchctl_step_says_once_that_it_tries_again() {
        let steps = plan_restart(&mac(), &probe_with(DirState::Configured, true, true)).unwrap();
        let mut fake = Fake::default();
        execute(&steps, &mut fake, &mut String::new()).unwrap();
        assert!(!fake.log.iter().any(|l| l.starts_with("say ")), "{:?}", fake.log);
        let refused = (5, String::new(), "Bootstrap failed: 5: Input/output error".to_string());
        let mut fake = Fake { answers: vec![("launchctl bootstrap".into(), refused)], ..Default::default() };
        let _ = execute(&steps, &mut fake, &mut String::new());
        let said: Vec<usize> = (0..fake.log.len()).filter(|&i| fake.log[i].starts_with("say ")).collect();
        assert_eq!(said.len(), 1, "says");
        let first = fake.log.iter().position(|l| l.starts_with("run launchctl bootstrap")).unwrap();
        assert_eq!(said[0], first + 1, "{:?}", fake.log);
        assert!(fake.log[first + 2].starts_with("run launchctl bootstrap"), "{:?}", fake.log);
        assert_eq!(
            fake.log[first + 1],
            "say launchctl bootstrap system /Library/LaunchDaemons/io.6529.validator.plist: exit 5 (Bootstrap \
             failed: 5: Input/output error). launchd may still be letting the old validator go. Trying again, a \
             second apart, up to 79 more times."
        );
        // A kickstart refused after a bootstrap that loaded the file: no
        // cause named.
        let gone = (113, String::new(), "Could not find service".to_string());
        let mut fake = Fake { answers: vec![("launchctl kickstart".into(), gone)], ..Default::default() };
        let _ = execute(&steps, &mut fake, &mut String::new());
        let said: Vec<String> = fake.log.iter().filter(|l| l.starts_with("say ")).cloned().collect();
        assert_eq!(
            said,
            ["say launchctl kickstart system/io.6529.validator: exit 113 (Could not find service). Trying again, a \
              second apart, up to 4 more times."]
        );
    }

    /// Every plan, for every probe, leaves the files as the intent machine
    /// says, and starts the service exactly when the machine says StartNow:
    /// the plans carry out the table, on every platform.
    #[test]
    fn every_plan_leaves_the_files_and_the_start_the_machine_says() {
        let starts = |steps: &[Step]| {
            runs(steps).iter().any(|r| {
                r.starts_with("systemctl start")
                    || r.starts_with("systemctl restart")
                    || r.starts_with("launchctl bootstrap")
                    || r.starts_with("launchctl kickstart")
                    || r.starts_with("sc.exe start")
            })
        };
        let mut checked = 0;
        for o in [linux(), mac(), win()] {
            for dir in
                [DirState::Missing, DirState::Empty, DirState::Configured, DirState::Unfinished, DirState::Unreadable]
            {
                for bits in 0..16u8 {
                    let (stopped, new, legacy, exists) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0);
                    let p = Probe {
                        stopped_file: stopped,
                        new_file: new,
                        set_not_to_start: legacy,
                        ..probe_with(dir, true, exists)
                    };
                    let before = intent::Files { stopped, new };
                    let configured = matches!(dir, DirState::Configured | DirState::Unreadable);
                    let plans = [
                        (
                            IntentEvent::Install { configured, legacy_stop: legacy_stop(&p), exists },
                            plan_install(&o, &p),
                        ),
                        (IntentEvent::Stop { installed: exists }, Ok(plan_stop(&o, &p))),
                        (IntentEvent::Start { configured }, plan_start(&o, &p)),
                        (IntentEvent::Restart { configured }, plan_restart(&o, &p)),
                    ];
                    for (event, plan) in plans {
                        let Ok(steps) = plan else { continue };
                        let mut after = before;
                        for s in &steps {
                            match s {
                                Step::Write { path, .. } if path.ends_with(STOPPED_FILE) => after.stopped = true,
                                Step::Write { path, .. } if path.ends_with(NEW_FILE) => after.new = true,
                                Step::Remove { path } if path.ends_with(STOPPED_FILE) => after.stopped = false,
                                Step::Remove { path } if path.ends_with(NEW_FILE) => after.new = false,
                                _ => {}
                            }
                        }
                        let (to, fx) = intent::step(intent::read(before), event);
                        let what = format!("{:?} {dir:?} {p:?} {event:?}", o.platform);
                        assert_eq!(intent::read(after), to, "{what}");
                        assert_eq!(starts(&steps), fx.contains(&IntentEffect::StartNow), "{what}: {steps:?}");
                        // On Windows, the start type it leaves, where it sets
                        // one: Stopped is disabled, New is by hand, Run is
                        // started with the machine.
                        let last_start_type = runs(&steps).iter().rev().find_map(|r| {
                            let (_, rest) = r.split_once(" start= ")?;
                            (r.starts_with("sc.exe config") || r.starts_with("sc.exe create"))
                                .then(|| rest.split(' ').next().unwrap_or_default().to_string())
                        });
                        if let Some(t) = last_start_type {
                            let want = match to {
                                intent::Intent::Stopped => "disabled",
                                intent::Intent::New => "demand",
                                intent::Intent::Run => "delayed-auto",
                            };
                            assert_eq!(t, want, "{what}: {steps:?}");
                        }
                        checked += 1;
                    }
                }
            }
        }
        assert!(checked > 500, "{checked}");
    }

    /// Every plan, cut after any step (a crash, a power cut, a step that
    /// fails): a service set not to start always has a file beside it, so
    /// no install after the cut takes it for an older release's Stop, and a
    /// Start that fails half way leaves the Stop on file or a service set to
    /// start. A model of the machine: the files, whether the service exists
    /// and whether it is set not to start, moved by each step.
    #[test]
    fn a_plan_cut_after_any_step_leaves_no_stop_nobody_gave() {
        #[derive(Clone, Copy, PartialEq, Debug)]
        struct M {
            stopped: bool,
            new: bool,
            exists: bool,
            not_to_start: bool,
            running: bool,
        }
        let apply = |m: &mut M, o: &Options, step: &Step| match step {
            Step::Write { path, .. } if path.ends_with(STOPPED_FILE) => m.stopped = true,
            Step::Write { path, .. } if path.ends_with(NEW_FILE) => m.new = true,
            Step::Remove { path } if path.ends_with(STOPPED_FILE) => m.stopped = false,
            Step::Remove { path } if path.ends_with(NEW_FILE) => m.new = false,
            // A new systemd unit is disabled until it is enabled.
            Step::Write { path, .. } if Some(path.clone()) == o.platform.service_file() && !m.exists => {
                m.exists = true;
                m.not_to_start = o.platform == Platform::Linux;
            }
            Step::Run { argv, .. } => {
                let c = argv.join(" ");
                if c.starts_with("sc.exe create") {
                    m.exists = true;
                    m.not_to_start = !c.contains("start= delayed-auto");
                } else if c.starts_with("sc.exe config") && c.contains(" start= ") {
                    m.not_to_start = !c.contains("start= delayed-auto");
                } else if c.starts_with("sc.exe delete") {
                    m.exists = false;
                } else if c.starts_with("systemctl enable") || c.starts_with("launchctl enable") {
                    m.not_to_start = false;
                } else if c.starts_with("systemctl disable") || c.starts_with("launchctl disable") {
                    m.not_to_start = true;
                }
                if c.starts_with("sc.exe stop") || c.starts_with("launchctl bootout") || c.contains("--now") {
                    m.running = false;
                }
                if c.starts_with("sc.exe start")
                    || c.starts_with("systemctl restart")
                    || c.starts_with("systemctl start")
                    || c.starts_with("launchctl bootstrap")
                    || c.starts_with("launchctl kickstart")
                {
                    m.running = true;
                }
            }
            _ => {}
        };
        // What an install would read as an older release's Stop.
        let looks_stopped_by_nobody = |m: &M| m.exists && m.not_to_start && !m.running && !m.stopped && !m.new;
        let services = |m: &M| (m.exists, m.not_to_start, m.running);
        let mut cuts = 0;
        let mut reboots = 0;
        for o in [linux(), mac(), win()] {
            for dir in [DirState::Missing, DirState::Empty, DirState::Configured, DirState::Unfinished] {
                for bits in 0..32u8 {
                    let (stopped, new, not_to_start, exists, running) =
                        (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0, bits & 8 != 0, bits & 16 != 0);
                    if !exists && (not_to_start || running) {
                        continue;
                    }
                    // Set not to start while it runs (Manual in the Services
                    // app, `launchctl disable` while loaded) is no older Stop.
                    let p = Probe {
                        stopped_file: stopped,
                        new_file: new,
                        set_not_to_start: not_to_start && !running,
                        ..probe_with(dir, true, exists)
                    };
                    let start = M { stopped, new, exists, not_to_start, running };
                    let plans = [
                        ("install", plan_install(&o, &p)),
                        ("stop", Ok(plan_stop(&o, &p))),
                        ("start", plan_start(&o, &p)),
                        ("restart", plan_restart(&o, &p)),
                    ];
                    for (name, plan) in plans {
                        let Ok(steps) = plan else { continue };
                        let mut end = start;
                        steps.iter().for_each(|s| apply(&mut end, &o, s));
                        // A plan that leaves it running and set to start.
                        let starts_it = end.exists && end.running && !end.not_to_start;
                        let mut m = start;
                        let mut touched = false;
                        for (i, step) in steps.iter().enumerate() {
                            apply(&mut m, &o, step);
                            touched |= services(&m) != services(&start);
                            cuts += 1;
                            let at = || format!("{:?} {dir:?} {p:?}: {name} cut after step {i} ({step:?})", o.platform);
                            // The state it began in is not the plan's doing.
                            if m != start {
                                assert!(!looks_stopped_by_nobody(&m), "{} leaves {m:?}", at());
                            }
                            // And the next boot starts it again, from the
                            // plan's first change to the service on. Only
                            // exception: a new systemd unit, from its write to
                            // its `enable` two steps on (daemon-reload between).
                            let unit_write = matches!(step, Step::Write { path, .. }
                                if Some(path.clone()) == o.platform.service_file());
                            let reload =
                                runs(std::slice::from_ref(step)).iter().any(|r| r == "systemctl daemon-reload");
                            let new_unit = o.platform == Platform::Linux && !start.exists && (unit_write || reload);
                            if starts_it && touched && m.exists && !m.stopped && !new_unit {
                                reboots += 1;
                                assert!(!m.not_to_start, "{} leaves {m:?}: the next boot would not start it", at());
                            }
                        }
                    }
                }
            }
        }
        assert!(cuts > 2000 && reboots > 200, "{cuts} cuts, {reboots} reboots");
    }

    /// The guards' look at the record: absent, there, and unreadable, which
    /// counts as there; and what the Windows service's start runs.
    #[test]
    fn the_guards_read_the_holders_stop_and_fail_closed() {
        let root = std::env::temp_dir().join(format!("rc11-service-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        assert!(!holder_stop_on_file(&root));
        assert!(not_started(&root).is_some_and(|(w, _)| w.contains("config.toml")), "no config.toml: nothing to run");
        std::fs::write(root.join("config.toml"), "").unwrap();
        assert_eq!(not_started(&root), None);
        std::fs::write(root.join(NEW_FILE), "").unwrap();
        assert!(!holder_stop_on_file(&root), "waiting for init is no Stop");
        std::fs::write(root.join(STOPPED_FILE), STOPPED_TEXT).unwrap();
        assert!(holder_stop_on_file(&root));
        assert_eq!(not_started(&root).map(|(w, _)| w).as_deref(), Some(HOLDER_STOPPED_WORDS));
        std::fs::remove_file(root.join(STOPPED_FILE)).unwrap();
        // Something there by that name that isn't a file still holds.
        std::fs::create_dir(root.join(STOPPED_FILE)).unwrap();
        assert!(holder_stop_on_file(&root));
        // A look that fails for any reason but "not found" counts as a Stop.
        let p = root.join(STOPPED_FILE);
        assert!(record_there::<()>(Err(std::io::ErrorKind::PermissionDenied.into()), &p));
        assert!(!record_there::<()>(Err(std::io::ErrorKind::NotFound.into()), &p));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Live bug 5: a first .msi whose `init` failed left `service-new`,
    /// `init`'s folders and its password, and the .msi's `run\` and
    /// `logs\`. Every later install refused that folder ("not a
    /// validator's data directory"); now `init` finishes it. A folder with
    /// a key or signer state and no config.toml is still refused.
    #[test]
    fn an_install_finishes_the_folder_an_unfinished_init_left() {
        let root = std::env::temp_dir().join(format!("rc11-service-unfinished-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for d in ["keys", "secrets", "signer", "grants", "node", "eth", "tor", "p2p", "compare", "logs", "run"] {
            std::fs::create_dir_all(root.join(d)).unwrap();
        }
        std::fs::write(root.join("secrets").join("password"), "x").unwrap();
        std::fs::write(root.join(NEW_FILE), "").unwrap();
        std::fs::write(root.join("logs").join("validator.log"), "a line").unwrap();
        let dir = root.display().to_string();
        assert_eq!(dir_state(&dir), DirState::Unfinished);
        for o in [linux(), mac(), win()] {
            let s =
                plan_install(&o, &Probe { new_file: true, ..probe_with(DirState::Unfinished, true, true) }).unwrap();
            assert!(matches!(s.last(), Some(Step::Note(n)) if n.contains("init")), "{:?}: {s:?}", o.platform);
            assert!(plan_start(&o, &probe_with(DirState::Unfinished, true, true)).is_err(), "no config.toml yet");
        }
        // Anything that could sign, or isn't init's, keeps it someone else's.
        for (path, what) in
            [("keys/k.keystore.json", "a key"), ("signer/state", "signer state"), ("notes.txt", "a stranger")]
        {
            std::fs::write(root.join(path), "x").unwrap();
            assert_eq!(dir_state(&dir), DirState::Other, "{what}");
            std::fs::remove_file(root.join(path)).unwrap();
        }
        // Stopped while it waits for init (the review of slice 1.2): still
        // the folder init left, and the install holds the Stop.
        std::fs::write(root.join(STOPPED_FILE), STOPPED_TEXT).unwrap();
        assert_eq!(dir_state(&dir), DirState::Unfinished);
        let held = Probe { new_file: true, stopped_file: true, ..probe_with(DirState::Unfinished, true, true) };
        let s = plan_install(&win(), &held).unwrap();
        assert!(runs(&s).iter().any(|r| r == "sc.exe config 6529-validator start= disabled"), "{s:?}");
        assert!(!runs(&s).iter().any(|r| r.starts_with("sc.exe start")), "{s:?}");
        std::fs::remove_file(root.join(STOPPED_FILE)).unwrap();
        // rc.26: init's record of data-center mode chosen by itself is
        // init's too; a folder by that name is not.
        let record = node_api::DataDir::new(&root).mode_auto();
        std::fs::write(&record, "Amazon EC2\n").unwrap();
        assert_eq!(dir_state(&dir), DirState::Unfinished);
        std::fs::remove_file(&record).unwrap();
        std::fs::create_dir(&record).unwrap();
        assert_eq!(dir_state(&dir), DirState::Other);
        std::fs::remove_dir(&record).unwrap();
        std::fs::write(root.join("config.toml"), "").unwrap();
        assert_eq!(dir_state(&dir), DirState::Configured);
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Live bug 6: a run that ends with exit 0 though nobody stopped the
    /// Windows service is reported as a failure, which Windows' recovery
    /// actions restart; its own failures keep their code.
    #[test]
    fn an_exit_nobody_asked_for_is_a_failure_windows_restarts() {
        assert_eq!(unasked_exit_code(Some(0)), EXIT_UNASKED);
        assert_ne!(EXIT_UNASKED, 0);
        assert_eq!(unasked_exit_code(Some(1)), 1);
        assert_eq!(unasked_exit_code(Some(3)), 3);
        assert_eq!(unasked_exit_code(None), 1, "killed");
        assert_eq!(unasked_exit_code(Some(-1073741510)), 1, "an NTSTATUS such as Ctrl-C's");
    }

    /// The ninth review: an install or a restart that fails after it
    /// stopped the service starts it again, as it was; never while the
    /// holder's Stop is on file.
    #[test]
    fn a_failed_install_or_restart_starts_the_validator_again() {
        let service = |state| win_service(state, WinStart::Auto { delayed: true }, "");
        let up = probe_with(DirState::Configured, true, true);
        // The install fails at the program's path, after the stop; the
        // restart waits in vain for the stop. Neither reaches its own start.
        let install = Fake {
            answers: vec![(
                "sc.exe config 6529-validator binPath=".into(),
                (5, String::new(), "Access is denied.".into()),
            )],
            ..with_service(service(WinState::Stopped))
        };
        let restart = with_service(service(WinState::Running));
        for (action, mut fake) in [("install", install), ("restart", restart)] {
            let steps =
                if action == "install" { plan_install(&win(), &up) } else { plan_restart(&win(), &up) }.unwrap();
            let mut out = String::new();
            assert!(carry_out(&win(), action, &up, &steps, &mut fake, &mut out).is_err(), "{action}");
            let stop = fake.log.iter().position(|l| l.starts_with("run sc.exe stop")).unwrap();
            assert_eq!(
                fake.log[stop..].iter().filter(|l| *l == "run sc.exe start 6529-validator").count(),
                1,
                "{action}: started again: {:?}",
                fake.log
            );
            assert!(out.contains("starting the validator again"), "{out}");
        }
        // Not as it was (the eleventh review): a first install, a service
        // that wasn't there, or one set not to start: nothing starts it.
        for p in [
            Probe { new_file: true, ..up.clone() },
            Probe { service_exists: false, ..up.clone() },
            Probe { set_not_to_start: true, ..up.clone() },
        ] {
            let Ok(steps) = plan_install(&win(), &p) else { continue };
            let mut fake = Fake {
                answers: vec![("icacls".into(), (5, String::new(), "Access is denied.".into()))],
                ..with_service(service(WinState::Stopped))
            };
            let _ = carry_out(&win(), "install", &p, &steps, &mut fake, &mut String::new());
            let failed = fake.log.iter().position(|l| l.starts_with("run icacls")).unwrap();
            assert!(!fake.log[failed..].iter().any(|l| l.starts_with("run sc.exe start")), "{p:?}: {:?}", fake.log);
        }
        // The holder's Stop on file: nothing starts it.
        let held = Probe { stopped_file: true, ..up.clone() };
        let steps = plan_install(&win(), &held).unwrap();
        let mut fake = Fake {
            answers: vec![("sc.exe config 6529-validator binPath=".into(), (5, String::new(), String::new()))],
            ..with_service(service(WinState::Stopped))
        };
        assert!(carry_out(&win(), "install", &held, &steps, &mut fake, &mut String::new()).is_err());
        assert!(!fake.log.iter().any(|l| l.starts_with("run sc.exe start")), "{:?}", fake.log);
    }

    /// The ninth review: a Stop whose record can't be written (a full disk)
    /// still stops the validator and sets it not to start, which reads as
    /// the holder's Stop too; any other write that fails ends the plan.
    #[test]
    fn a_stop_whose_record_cant_be_written_still_stops() {
        let up = probe_with(DirState::Configured, true, true);
        for o in [linux(), mac(), win()] {
            let steps = plan_stop(&o, &up);
            // launchd has let the Mac's daemon go at once.
            let gone = (113, String::new(), "Could not find service".to_string());
            let mut fake = Fake {
                refuse_write: Some(STOPPED_FILE),
                answers: vec![("launchctl print".into(), gone)],
                ..with_service(win_service(WinState::Stopped, WinStart::Disabled, ""))
            };
            let mut out = String::new();
            execute(&steps, &mut fake, &mut out).unwrap();
            let disabled = fake.log.iter().any(|l| {
                l.contains("start= disabled")
                    || l.starts_with("run systemctl disable")
                    || l.starts_with("run launchctl disable")
            });
            assert!(disabled, "{:?}: {:?}", o.platform, fake.log);
            assert!(out.contains("could not be written"), "{out}");
        }
        let steps =
            plan_install(&win(), &Probe { new_file: true, ..probe_with(DirState::Empty, true, false) }).unwrap();
        let mut fake = Fake { refuse_write: Some(NEW_FILE), ..Fake::default() };
        assert!(execute(&steps, &mut fake, &mut String::new()).is_err(), "service-new is no Stop: the plan ends");
    }

    /// The ninth review: an install that can't read the holder's record
    /// refuses, rather than set the service not to start with no record
    /// beside it.
    #[test]
    fn an_install_that_cant_read_the_record_refuses() {
        let p =
            Probe { record_error: Some("Access is denied.".into()), ..probe_with(DirState::Configured, true, true) };
        for o in [linux(), mac(), win()] {
            let e = plan_install(&o, &p).unwrap_err();
            assert!(e.contains("can't tell whether you stopped the validator"), "{e}");
        }
    }

    /// The ninth review: a run waiting under the holder's Stop is not
    /// "running" in `validator service status`, which says why.
    #[test]
    fn status_says_a_waiting_run_is_stopped_by_you() {
        let root = std::env::temp_dir().join(format!("rc11-service-status-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let o = Options { data_dir: root.display().to_string(), ..win() };
        // The service's process is this one, as the run that waits writes
        // its own (`run_waits` matches them).
        let mine = std::process::id();
        let fake = || {
            with_service(WinService {
                pid: Some(mine),
                ..win_service(WinState::Running, WinStart::Auto { delayed: true }, "")
            })
        };
        let (st, text) = service_status(&o, &mut fake());
        assert!(st.running && !text.contains("Stopped by you"), "{text}");
        std::fs::write(root.join(STOPPED_FILE), STOPPED_TEXT).unwrap();
        // The record beside a run that didn't wait: it still runs.
        let (st, text) = service_status(&o, &mut fake());
        assert!(st.running && text.contains("still runs"), "{text}");
        // The run waits, as its start file says: stopped by you.
        crate::progress::waiting(&node_api::DataDir::new(root.clone()), HOLDER_STOPPED_WORDS);
        let (st, text) = service_status(&o, &mut fake());
        assert!(!st.running, "{text}");
        assert!(text.contains("waiting for Start") && text.contains("Stopped by you"), "{text}");
        // Another process than the one that wrote the wait: it still runs.
        let other =
            WinService { pid: Some(mine + 1), ..win_service(WinState::Running, WinStart::Auto { delayed: true }, "") };
        let (st, text) = service_status(&o, &mut with_service(other));
        assert!(st.running && text.contains("still runs"), "{text}");
        let _ = std::fs::remove_dir_all(&root);
        // The tenth review: a record this account can't read (a status run
        // without root) never shows a signing validator as stopped.
        let running = ServiceState { installed: true, running: true, state: "RUNNING".into(), ..Default::default() };
        let (st, line) =
            with_record(running.clone(), &Record::Unreadable("Permission denied".into()), false, Platform::Linux);
        assert!(st.running && st.state == "RUNNING", "{st:?}");
        let line = line.unwrap();
        assert!(
            line.contains("can't be read here") && line.contains("sudo") && !line.contains("Stopped by you"),
            "{line}"
        );
        assert_eq!(with_record(running.clone(), &Record::Absent, false, Platform::Linux), (running.clone(), None));
        // The eleventh review: the record beside a run that didn't stop (no
        // wait in its start file) is no wait: running, and said so.
        let (st, line) = with_record(running.clone(), &Record::Present, false, Platform::Linux);
        assert!(st.running && line.as_deref().is_some_and(|l| l.contains("still runs")), "{st:?} {line:?}");
        let (st, _) = with_record(running, &Record::Present, true, Platform::Linux);
        assert!(!st.running && st.state.ends_with("waiting for Start"));
    }

    /// The eleventh review: the Windows service's start with nothing to
    /// run stops clean for the holder's Stop and a folder with no
    /// config.toml; `validator service status` names code 75; an install
    /// refuses a folder it can't read.
    #[test]
    fn the_windows_service_stops_clean_or_says_why() {
        let root = std::env::temp_dir().join(format!("rc11-service-notstarted-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        assert!(not_started(&root).is_some_and(|(w, c)| w.contains("config.toml") && c == 0), "no config.toml");
        std::fs::write(root.join("config.toml"), "").unwrap();
        assert_eq!(not_started(&root), None);
        std::fs::write(root.join(STOPPED_FILE), STOPPED_TEXT).unwrap();
        assert_eq!(not_started(&root), Some((HOLDER_STOPPED_WORDS.to_string(), 0)));
        let _ = std::fs::remove_dir_all(&root);
        let none = std::env::temp_dir().join(format!("rc11-none-{}", std::process::id()));
        let o = Options { data_dir: none.display().to_string(), ..win() };
        let mut fake = with_service(WinService {
            win32_exit: 1066,
            service_exit: 75,
            ..win_service(WinState::Stopped, WinStart::Auto { delayed: true }, "")
        });
        let (st, text) = service_status(&o, &mut fake);
        assert_eq!(st.last_exit, Some(75), "{text}");
        assert!(text.contains("it ended by itself, so Windows starts it again"), "{text}");
        for o in [linux(), mac(), win()] {
            assert!(unreadable_refusal(&o, DirState::Unreadable).is_some_and(|e| e.contains("can't tell")));
            assert_eq!(unreadable_refusal(&o, DirState::Configured), None);
        }
    }

    /// The ninth review: with the Stop on file, the first install's next
    /// steps say the validator stays stopped after `init`.
    #[test]
    fn the_next_steps_under_a_stop_say_it_stays_stopped() {
        let held = Probe { stopped_file: true, ..probe_with(DirState::Empty, true, false) };
        let notes = |s: Vec<Step>| {
            s.into_iter().filter_map(|x| if let Step::Note(n) = x { Some(n) } else { None }).collect::<String>()
        };
        let n = notes(plan_install(&win(), &held).unwrap());
        assert!(n.contains("it stays stopped") && !n.contains("this time it starts"), "{n}");
        let n = notes(plan_install(&win(), &probe_with(DirState::Empty, true, false)).unwrap());
        assert!(n.contains("this time it starts"), "{n}");
    }

    /// Slice 2a: the Mac app's agent keeps the holder's Stop as every
    /// other Stop does, by the intent machine (`validator service
    /// record-stop|clear-stop`): on file, then off it; a Start with no
    /// config.toml refuses and leaves the Stop.
    #[test]
    fn the_mac_agents_stop_is_kept_on_file_by_the_machine() {
        let root = std::env::temp_dir().join(format!("rc11-service-record-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        record_in(&root, true).unwrap();
        assert!(holder_stop_on_file(&root));
        assert!(record_in(&root, false).unwrap_err().contains("isn't set up yet"));
        assert!(holder_stop_on_file(&root), "a Start that can't run leaves the Stop");
        std::fs::write(root.join("config.toml"), "").unwrap();
        std::fs::write(root.join(NEW_FILE), "").unwrap();
        record_in(&root, true).unwrap();
        record_in(&root, false).unwrap();
        assert!(!holder_stop_on_file(&root) && !root.join(NEW_FILE).exists(), "Start takes both off");
        record_in(&root, false).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The twelfth review: a Service Control Manager that couldn't answer
    /// is no "nothing to stop"; the waiting words name the Start that
    /// works; a waiting run is the manager's own process.
    #[test]
    fn the_twelfth_reviews_edges_fail_closed() {
        assert!(!probe(&win(), &mut Fake::default()).service_exists, "Windows says it doesn't exist: not installed");
        let mut sys = Fake { service_error: Some("the Service Control Manager: timed out".into()), ..Fake::default() };
        let p = probe(&win(), &mut sys);
        assert!(p.service_exists, "a manager that didn't answer is no answer");
        let stop = plan_stop(&win(), &p);
        assert!(stop.iter().any(|s| matches!(s, Step::Write { path, .. } if path.ends_with(STOPPED_FILE))), "{stop:?}");
        assert_eq!(holder_stopped_words(true, false), HOLDER_STOPPED_AGENT);
        assert_eq!(holder_stopped_words(false, true), HOLDER_STOPPED_WORDS);
        assert_eq!(holder_stopped_words(false, false), HOLDER_STOPPED_SUDO);
        for w in [HOLDER_STOPPED_AGENT, HOLDER_STOPPED_WORDS, HOLDER_STOPPED_SUDO] {
            assert!(w.starts_with(HOLDER_STOPPED_MARK), "{w}");
        }
        let root = std::env::temp_dir().join(format!("rc11-service-waits-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let data = node_api::DataDir::new(root.clone());
        crate::progress::waiting(&data, HOLDER_STOPPED_SUDO);
        let mine = std::process::id();
        assert!(run_waits(&root, Some(mine)) && run_waits(&root, None));
        assert!(!run_waits(&root, Some(mine + 1)), "another process than the one that waited");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// The twelfth review: one service, two folders. An install with
    /// another data folder while the service runs a set-up one refuses; an
    /// older release's Stop counts only in the folder the service runs.
    #[test]
    fn an_install_never_takes_the_service_off_a_validator_that_runs() {
        let base = std::env::temp_dir().join(format!("rc11-service-two-dirs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (first, second) = (base.join("first"), base.join("second"));
        for d in [&first, &second] {
            std::fs::create_dir_all(d).unwrap();
            std::fs::write(d.join("config.toml"), "").unwrap();
        }
        // The program there, under the test's own folder (a machine running
        // the tests may have the validator installed in Program Files).
        let program = base.join("validator.exe");
        std::fs::write(&program, "").unwrap();
        let probe_for = |here: &Path, runs: &Path, start: WinStart| {
            let o = Options { data_dir: here.display().to_string(), ..win() };
            let line = format!("\"{}\" service run --data-dir \"{}\"", program.display(), runs.display());
            probe(&o, &mut with_service(win_service(WinState::Stopped, start, &line)))
        };
        // The service runs `first`: an install for `second` refuses.
        let p = probe_for(&second, &first, WinStart::Demand);
        assert_eq!(p.moves_from.as_deref(), Some(first.display().to_string().as_str()));
        assert!(!p.set_not_to_start, "set to start by hand there is no Stop here");
        let e = plan_install(&win(), &p).unwrap_err();
        assert!(e.contains("uninstall it first"), "{e}");
        // Set not to start beside the folder it runs: an older Stop, kept.
        let p = probe_for(&first, &first, WinStart::Demand);
        assert!(p.moves_from.is_none() && p.set_not_to_start, "{p:?}");
        // The same folder written another way (case, a trailing separator).
        assert!(same_dir(r"C:\ProgramData\6529-validator\", r"c:\programdata\6529-VALIDATOR", Platform::Windows));
        assert!(!same_dir("/var/lib/a", "/var/lib/A", Platform::Linux));
        // An empty folder the service runs is no validator: the install may
        // move it, and starts this one.
        std::fs::remove_file(second.join("config.toml")).unwrap();
        let p = probe_for(&first, &second, WinStart::Demand);
        assert!(p.moves_from.is_none() && !p.set_not_to_start, "{p:?}");
        // The folder in the three managers' words.
        assert_eq!(
            data_dir_arg("ExecStart=/usr/bin/validator run --data-dir /var/lib/6529-validator --no-browser").as_deref(),
            Some("/var/lib/6529-validator")
        );
        let plist = launchd_plist(&mac());
        assert_eq!(launchd_data_dir(&plist).as_deref(), Some(mac().data_dir.as_str()));
        assert_eq!(data_dir_arg(&systemd_unit(&linux())).as_deref(), Some(linux().data_dir.as_str()));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// rc.27: `validator service firewall` exits 0 whatever comes of it, so
    /// the updater's task always goes on to install-ready; only a missing
    /// --data-dir, which the task always gives, is a usage error. Not run
    /// on Windows, where it would change the test machine's firewall.
    #[cfg(not(windows))]
    #[test]
    fn a_failed_firewall_step_still_exits_0() {
        let code = |args: &[&str]| format!("{:?}", run(&args.iter().map(|a| a.to_string()).collect::<Vec<_>>()));
        let nowhere = std::env::temp_dir().join(format!("validator-firewall-none-{}", std::process::id()));
        let dir = nowhere.display().to_string();
        assert_eq!(code(&["firewall", "--data-dir", dir.as_str()]), format!("{:?}", ExitCode::SUCCESS));
        assert_eq!(code(&["firewall"]), format!("{:?}", ExitCode::from(cli::exit::USAGE)));
        assert!(!nowhere.exists(), "nothing made");
    }

    /// rc.14: the automatic updater's task, as `schtasks /Create /XML`
    /// takes it: SYSTEM, 5 minutes after boot and every 15 minutes, never
    /// two at once, at most 2 hours, on battery too, started late when a
    /// run was missed. It runs the updater's own copy, quoted, with the
    /// data folder the .msi passes.
    #[test]
    fn the_updater_task_is_systems_every_15_minutes_and_at_boot() {
        let exe = r"C:\Program Files\6529 Validator Updater\validator-updater.exe";
        let xml = updater_task_xml(exe, r"C:\Program Data & more\6529-validator");
        assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<Task version=\"1.2\""), "{xml}");
        let has = |want: &str| assert!(xml.contains(want), "{want} in {xml}");
        has("<BootTrigger>\n      <Enabled>true</Enabled>\n      <Delay>PT5M</Delay>\n    </BootTrigger>");
        has("<Repetition>\n        <Interval>PT15M</Interval>\n        <StopAtDurationEnd>false</StopAtDurationEnd>");
        has("<UserId>S-1-5-18</UserId>");
        has("<RunLevel>HighestAvailable</RunLevel>");
        has("<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>");
        has("<ExecutionTimeLimit>PT2H</ExecutionTimeLimit>");
        has("<DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>");
        has("<StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>");
        has("<StartWhenAvailable>true</StartWhenAvailable>");
        // The program quoted: its path has spaces.
        has(r#"<Command>"C:\Program Files\6529 Validator Updater\validator-updater.exe"</Command>"#);
        // The data folder quoted, its "&" escaped: the XML stays whole.
        has("<Arguments>update install-ready --data-dir \"C:\\Program Data &amp; more\\6529-validator\"</Arguments>");
        // rc.27: Settings › Access's rule in Windows Firewall first, by the
        // same program for the same folder (crate::firewall), then the
        // updater. Task Scheduler can stop a task at a failed action: this
        // one can't keep install-ready from running, as it starts the same
        // program (one that won't start fails both) and always exits 0
        // (a_failed_firewall_step_still_exits_0).
        let firewall =
            "<Arguments>service firewall --data-dir \"C:\\Program Data &amp; more\\6529-validator\"</Arguments>";
        let first = xml.find(firewall).expect("the firewall's step");
        assert!(first < xml.find("<Arguments>update install-ready").unwrap(), "{xml}");
        assert_eq!(xml.matches("<Exec>").count(), 2);
        let command = r#"<Command>"C:\Program Files\6529 Validator Updater\validator-updater.exe"</Command>"#;
        assert_eq!(xml.matches(command).count(), 2);
        // A data folder that ends in a backslash stays one argument: the
        // backslash doubled, or it would escape the closing quote.
        let xml = updater_task_xml(exe, r"D:\validator\");
        assert!(xml.contains(r#"--data-dir "D:\validator\\"</Arguments>"#), "{xml}");
        assert_eq!(before_closing_quote(r"C:\"), r"C:\\");
        assert_eq!(before_closing_quote(r"C:\a\\"), r"C:\a\\\\");
        assert_eq!(before_closing_quote(r"C:\a b"), r"C:\a b");
        // UTF-16LE with its byte-order mark, as schtasks reads it.
        assert_eq!(utf16_with_bom("<T>"), [0xFF, 0xFE, b'<', 0, b'T', 0, b'>', 0]);
    }

    /// The updater's setup in the .msi's plan: the outer sequence's steps
    /// and its on_fail, and the inner one's.
    fn updater_setup(steps: &[Step]) -> (&[Step], &[Step], &[Step], &[Step]) {
        let mut found = steps.iter().filter_map(|s| match s {
            Step::Sequence { steps, on_fail, .. } => Some((steps.as_slice(), on_fail.as_slice())),
            _ => None,
        });
        let (outer, outer_fail) = found.next().expect("the updater's setup");
        assert!(found.next().is_none(), "one sequence");
        let Some(Step::Sequence { steps: inner, on_fail: inner_fail, .. }) = outer.get(2) else {
            panic!("the program and task, inside: {outer:?}")
        };
        (outer, outer_fail, inner, inner_fail)
    }

    /// rc.14: the .msi's `validator service install`, as SYSTEM, sets the
    /// updater up: its folder (made with its list in one call, or checked);
    /// then, inside, its own copy of the program in Program Files and the
    /// task, which runs that copy. Only a folder that fails its check
    /// deletes the task, and nothing there touches a path in that folder. A
    /// program the .msi didn't install gets none of it. The uninstall takes
    /// the task off first, then both folders.
    #[test]
    fn the_msi_install_sets_up_the_updater_and_the_uninstall_removes_it() {
        let steps = plan_install(&win(), &probe_with(DirState::Configured, true, false)).unwrap();
        let (outer, outer_fail, inner, inner_fail) = updater_setup(&steps);
        let (dir, program_dir) = (windows_updater_dir(), windows_updater_program_dir());
        assert!(dir.ends_with(r"\6529-validator-updater"), "{dir}");
        assert!(program_dir.ends_with(r"\6529 Validator Updater"), "{program_dir}");
        assert_eq!(windows_updater_exe(), format!(r"{program_dir}\validator-updater.exe"));
        assert_eq!(outer.len(), 3, "{outer:?}");
        assert_eq!(outer[0], Step::MakeUpdaterDir { path: dir.clone() });
        assert_eq!(outer[1], Step::MakeUpdaterProgramDir { path: program_dir.clone() });
        assert_eq!(outer_fail, [delete_updater_task()], "nothing under a refused folder");
        assert_eq!(inner.len(), 4, "{inner:?}");
        // The program that runs (the .msi's validator-setup.exe), never
        // validator.exe by its path, which can still be the old file.
        assert_eq!(inner[0], Step::CopyUpdater { from: SETUP_EXE.into(), dir: program_dir.clone() });
        assert_ne!(SETUP_EXE, win().binary);
        let Step::WriteUtf16 { path, contents } = &inner[1] else { panic!("{:?}", inner[1]) };
        assert_eq!(path, &format!(r"{dir}\task.xml"));
        assert!(
            contents.contains(&format!(r#"<Command>"{program_dir}\validator-updater.exe"</Command>"#)),
            "{contents}"
        );
        assert!(contents.contains(r#"--data-dir "C:\ProgramData\6529-validator""#), "{contents}");
        assert!(!contents.contains("6529-validator-updater"), "never a program in the folder users could make first");
        let Step::Run { argv, .. } = &inner[2] else { panic!("{:?}", inner[2]) };
        assert_eq!(argv.join(" "), format!(r"schtasks /Create /TN \6529 Validator\Update /XML {dir}\task.xml /F"));
        assert_eq!(inner[3], Step::Remove { path: format!(r"{dir}\task.xml") });
        assert_eq!(inner_fail, [Step::Remove { path: format!(r"{dir}\task.xml") }], "the task before stays");
        // Before the closing note, so a dry run still ends with what it did.
        assert!(matches!(steps.last(), Some(Step::Note(_))));
        // A program the .msi didn't install: no updater, and nothing said.
        let by_hand = Options { binary: r"D:\v\validator.exe".into(), ..win() };
        let steps = plan_install(&by_hand, &probe_with(DirState::Configured, true, false)).unwrap();
        assert!(!steps.iter().any(|s| matches!(s, Step::Sequence { .. })), "{steps:?}");
        assert!(!steps.contains(&Step::Note(UPDATER_LEFT.into())));
        // Linux and the Mac: none here (the .deb ships its own units).
        for o in [linux(), mac()] {
            let steps = plan_install(&o, &probe_with(DirState::Configured, true, false)).unwrap();
            assert!(!steps.iter().any(|s| matches!(s, Step::Sequence { .. })), "{:?}", o.platform);
        }
        // The uninstall, and the .msi's RemoveUpdater, take it off: no new
        // run, the run under way ended, the task gone, and only once no run
        // holds the lock, the updater's folder; then its program's.
        let remove = plan_remove_updater();
        let task = |args: &[&str]| {
            let mut argv = vec!["schtasks", args[0], "/TN", UPDATER_TASK];
            argv.extend(&args[1..]);
            Step::Optional(Box::new(run_any(&argv)))
        };
        assert_eq!(
            remove,
            [
                task(&["/Change", "/DISABLE"]),
                task(&["/End"]),
                Step::Optional(Box::new(delete_updater_task())),
                Step::RemoveTaskFolder { folder: UPDATER_TASK_FOLDER.into() },
                Step::Sequence {
                    what: "the removal of the updater's folder".into(),
                    steps: vec![
                        Step::WaitUpdaterEnded { lock: format!(r"{dir}\kept\lock") },
                        Step::RemoveTree { path: dir.clone() },
                    ],
                    on_fail: vec![Step::Note(updater_dir_kept(&dir))],
                },
                Step::Optional(Box::new(Step::RemoveTree { path: program_dir })),
            ]
        );
        // Matched by exit code alone: none of schtasks' words are read.
        for s in &remove[..3] {
            let Step::Optional(inner) = s else { panic!("{s:?}") };
            assert!(matches!(&**inner, Step::Run { ok, .. } if ok.is_empty()), "{s:?}");
        }
        let gone = plan_uninstall(&win(), &probe_with(DirState::Configured, true, true));
        assert!(gone.windows(remove.len()).any(|w| w == remove.as_slice()), "{gone:?}");
        let text =
            dry_run(&win(), "install", &plan_install(&win(), &probe_with(DirState::Configured, true, false)).unwrap());
        assert!(
            text.contains("the automatic updater's setup, in order, stopping at the first step that fails"),
            "{text}"
        );
        assert!(text.contains("If a step fails, then:\n    -  run: schtasks /Delete"), "{text}");
    }

    /// The updater's removal takes its Task Scheduler folder, \6529
    /// Validator, once the task is gone and only when it holds nothing:
    /// `schtasks /Delete` deletes the task and leaves the folder (found on
    /// a box after an uninstall). Asked through Task Scheduler's own
    /// object, never its words; a folder holding a task or a folder of
    /// anyone else is left, and either way the removal says what it did.
    #[test]
    fn the_updater_s_removal_takes_its_empty_task_folder_and_nothing_else() {
        // The folder is the task's own.
        assert_eq!(UPDATER_TASK.rsplit_once('\\').map(|(f, _)| f), Some(UPDATER_TASK_FOLDER));
        let remove = plan_remove_updater();
        let mut fake = Fake {
            answers: vec![(
                "powershell.exe".into(),
                (0, "the task folder \\6529 Validator is removed\n".into(), String::new()),
            )],
            ..Fake::default()
        };
        let mut out = String::new();
        execute(&remove, &mut fake, &mut out).unwrap();
        let runs: Vec<&String> = fake.log.iter().filter(|l| l.starts_with("run ")).collect();
        let delete = runs.iter().position(|l| l.contains(r"schtasks /Delete /TN \6529 Validator\Update /F")).unwrap();
        let folder = runs.iter().position(|l| l.starts_with("run powershell.exe ")).expect("the folder's step runs");
        assert!(delete < folder, "the task first, then its folder: {runs:?}");
        let script = runs[folder];
        for must in [
            "New-Object -ComObject Schedule.Service",
            r"GetFolder('\6529 Validator')",
            "GetTasks(1)",
            "GetFolders(0)",
            r"GetFolder('\').DeleteFolder('6529 Validator', 0)",
        ] {
            assert!(script.contains(must), "{must} in {script}");
        }
        // Only the folder of that name, never the root or anything above.
        assert_eq!(script.matches("DeleteFolder(").count(), 1, "{script}");
        assert!(out.contains(r"the task folder \6529 Validator is removed"), "it says what it did: {out}");
        // A folder that holds anything is left, and that is said too; it
        // never fails the removal.
        let mut fake = Fake {
            answers: vec![(
                "powershell.exe".into(),
                (
                    0,
                    "the task folder \\6529 Validator is kept: it isn't empty (tasks: 1, folders: 0)\n".into(),
                    String::new(),
                ),
            )],
            ..Fake::default()
        };
        let mut out = String::new();
        execute(&remove, &mut fake, &mut out).unwrap();
        assert!(out.contains("is kept: it isn't empty (tasks: 1, folders: 0)"), "{out}");
        assert!(script.contains("is kept: it isn't empty (tasks: $t, folders: $d)"), "the words it prints: {script}");
        let mut fake = Fake {
            answers: vec![("powershell.exe".into(), (1, String::new(), "COM error".into()))],
            ..Fake::default()
        };
        let mut out = String::new();
        assert!(execute(&remove, &mut fake, &mut out).is_ok(), "a failure here stops nothing");
        assert!(out.contains(r"the task folder \6529 Validator is left: PowerShell ended with 1 (COM error)"), "{out}");
        assert!(script.contains("if ($t -or $d)"), "{script}");
    }

    /// The task folder's PowerShell, run for real (it only reads here):
    /// "no such folder" is Windows' 0x80070002 alone; any other error, and
    /// any later one, ends it with 1 before it says anything, so a failure
    /// is never logged as a removal.
    #[cfg(windows)]
    #[test]
    fn the_task_folder_step_says_not_there_only_when_it_isnt() {
        let run = |folder: &str| run_bounded(&task_folder_removal(folder), std::time::Duration::from_secs(60)).unwrap();
        let absent = format!(r"\6529 Validator test {} absent", std::process::id());
        let (code, out, _) = run(&absent);
        assert_eq!((code, out.trim()), (0, format!("there is no task folder {absent}").as_str()));
        // A name Task Scheduler refuses (0x8007007B), not a missing one.
        let (code, out, err) = run(r"\6529 Validator test:bad");
        assert_eq!(code, 1, "{out} {err}");
        assert!(out.trim().is_empty(), "nothing said: {out}");
        let script = task_folder_removal(UPDATER_TASK_FOLDER).join(" ");
        assert!(script.contains("-Command $ErrorActionPreference = 'Stop'; "), "any error ends it: {script}");
    }

    /// rc.14: `validator service install` run by hand, as an administrator
    /// and not as SYSTEM, leaves the automatic updater as it is and says so
    /// in one line: the paths would come from the administrator's own
    /// environment, which their other programs may change. Its probe asks
    /// the token.
    #[test]
    fn only_systems_install_sets_up_the_updater() {
        let by_hand = Probe { system: false, ..probe_with(DirState::Configured, true, true) };
        let steps = plan_install(&win(), &by_hand).unwrap();
        assert!(!steps.iter().any(|s| matches!(s, Step::Sequence { .. })), "{steps:?}");
        assert_eq!(steps.iter().filter(|s| **s == Step::Note(UPDATER_LEFT.into())).count(), 1, "{steps:?}");
        let mut fake = with_service(win_service(WinState::Stopped, WinStart::Demand, ""));
        let mut out = String::new();
        execute(&steps, &mut fake, &mut out).unwrap();
        assert!(out.contains(UPDATER_LEFT), "{out}");
        assert!(!fake.log.iter().any(|l| l.contains("updater") || l.contains("schtasks")), "{:?}", fake.log);
        // The probe: on Windows, the token; elsewhere never.
        let mut fake = Fake { system: true, ..Fake::default() };
        assert!(probe(&win(), &mut fake).system);
        assert!(fake.log.iter().any(|l| l == "ask the token whether this is SYSTEM"));
        assert!(!probe(&win(), &mut Fake::default()).system);
        assert!(!probe(&linux(), &mut Fake { system: true, ..Fake::default() }).system);
    }

    /// An update from 0.1.0-rc.14 while a scanner held validator.exe open
    /// left the old file there until Windows restarted, and the .msi's
    /// `service install`, run from it, copied the old program as the
    /// updater's beside the new release.json. The copy is the program that
    /// runs, and only when the installed release.json lists it. Otherwise
    /// the updater and its task are left as they are, the plan says why in
    /// one line, and the install goes on. Only SYSTEM's run of the .msi's
    /// program looks.
    #[test]
    fn a_program_the_installed_release_json_doesnt_list_leaves_the_updater_as_it_is() {
        let why = r"C:\Program Files\6529 Validator\validator-setup.exe isn't the program C:\Program Files\6529 Validator\release.json lists (its SHA-256 is 01, the list's 02)";
        let refused = Probe { updater_from: Some(Err(why.into())), ..probe_with(DirState::Configured, true, false) };
        let steps = plan_install(&win(), &refused).unwrap();
        assert!(!steps.iter().any(|s| matches!(s, Step::Sequence { .. } | Step::CopyUpdater { .. })), "{steps:?}");
        let note = updater_kept(why);
        assert_eq!(steps.iter().filter(|s| **s == Step::Note(note.clone())).count(), 1, "{steps:?}");
        assert!(note.starts_with(&format!("Automatic updates are left as they are: {why}. ")), "{note}");
        assert!(note.ends_with(" restart Windows, then run the installer again."), "{note}");
        let mut fake = with_service(win_service(WinState::Stopped, WinStart::Demand, ""));
        let mut out = String::new();
        execute(&steps, &mut fake, &mut out).unwrap();
        assert!(out.contains(&note), "{out}");
        assert!(!fake.log.iter().any(|l| l.contains("updater") || l.contains("schtasks")), "{:?}", fake.log);
        assert!(fake.log.iter().any(|l| l == "run sc.exe start 6529-validator"), "it still starts: {:?}", fake.log);
        // Not looked at: the same.
        let steps = plan_install(&win(), &Probe { updater_from: None, ..refused }).unwrap();
        assert!(!steps.iter().any(|s| matches!(s, Step::Sequence { .. })), "{steps:?}");
        let unchecked = updater_kept("this program wasn't checked against release.json");
        assert!(steps.contains(&Step::Note(unchecked)), "{steps:?}");
        // The probe asks for SYSTEM's run of the .msi's program.
        let asked = format!("check this program against the release.json beside {}", win().binary);
        let mut fake = Fake { system: true, not_the_release: Some(why.into()), ..Fake::default() };
        assert_eq!(probe(&win(), &mut fake).updater_from, Some(Err(why.into())));
        assert!(fake.log.contains(&asked), "{:?}", fake.log);
        let mut fake = Fake { system: true, ..Fake::default() };
        assert_eq!(probe(&win(), &mut fake).updater_from, Some(Ok(SETUP_EXE.into())));
        // Never for an administrator's run, a program from an archive, Linux
        // or the Mac.
        let by_hand = Options { binary: r"D:\v\validator.exe".into(), ..win() };
        let system = || Fake { system: true, ..Fake::default() };
        for (o, mut fake) in [(win(), Fake::default()), (by_hand, system()), (linux(), system()), (mac(), system())] {
            assert_eq!(probe(&o, &mut fake).updater_from, None, "{o:?}");
            assert!(!fake.log.iter().any(|l| l.starts_with("check this program")), "{o:?}");
        }
    }

    /// The program to copy as the updater's ([`updater_source_at`]): in the
    /// installed validator.exe's folder, and the one the release.json there
    /// lists, with this build's version.
    #[test]
    fn the_updater_copies_only_the_program_the_installed_release_json_lists() {
        use sha2::Digest;
        let base = std::env::temp_dir().join(format!("validator-updater-source-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let folder = base.join("6529 Validator");
        std::fs::create_dir_all(&folder).unwrap();
        let (installed, setup, manifest) =
            (folder.join("validator.exe"), folder.join("validator-setup.exe"), folder.join("release.json"));
        let target = "x86_64-pc-windows-msvc";
        let (new, old) = (b"MZ this release's program".to_vec(), b"MZ the release before's program".to_vec());
        // validator.exe still the old file (in use through the update).
        std::fs::write(&installed, &old).unwrap();
        std::fs::write(&setup, &new).unwrap();
        let sha = |b: &[u8]| sha2::Sha256::digest(b).iter().map(|b| format!("{b:02x}")).collect::<String>();
        let write = |version: &str, listed: &str| {
            let text = format!(
                r#"{{"format":1,"name":"validator","version":"{version}","targets":{{"{target}":{{"binary":"validator.exe","sha256":"{listed}"}}}}}}"#
            );
            std::fs::write(&manifest, text).unwrap();
        };
        write(node_api::VERSION, &sha(&new));
        assert_eq!(updater_source_at(&setup, &installed, target), Ok(setup.display().to_string()));
        write(node_api::VERSION, &sha(&new).to_uppercase());
        assert_eq!(updater_source_at(&setup, &installed, target), Ok(setup.display().to_string()), "the same hash");
        // The old validator.exe beside the new release.json.
        write(node_api::VERSION, &sha(&new));
        let e = updater_source_at(&installed, &installed, target).unwrap_err();
        let lists = format!("{} isn't the program {} lists", installed.display(), manifest.display());
        assert_eq!(e, format!("{lists} (its SHA-256 is {}, the list's {})", sha(&old), sha(&new)));
        // validator-setup.exe still the release before's, held through this
        // update.
        std::fs::write(&setup, &old).unwrap();
        let e = updater_source_at(&setup, &installed, target).unwrap_err();
        assert!(e.starts_with(&format!("{} isn't the program", setup.display())), "{e}");
        std::fs::write(&setup, &new).unwrap();
        // Another version; no program for this target; not JSON; none.
        write("0.0.9", &sha(&new));
        let e = updater_source_at(&setup, &installed, target).unwrap_err();
        assert!(e.ends_with(&format!(r#"names version "0.0.9", and this program is {}"#, node_api::VERSION)), "{e}");
        write(node_api::VERSION, &sha(&new));
        let e = updater_source_at(&setup, &installed, "aarch64-apple-darwin").unwrap_err();
        assert!(e.ends_with("lists no program for aarch64-apple-darwin"), "{e}");
        std::fs::write(&manifest, "not JSON").unwrap();
        assert!(updater_source_at(&setup, &installed, target).unwrap_err().ends_with("isn't JSON"));
        std::fs::remove_file(&manifest).unwrap();
        let e = updater_source_at(&setup, &installed, target).unwrap_err();
        assert!(e.starts_with(&format!("{} can't be read", manifest.display())), "{e}");
        // A program in another folder, even with the same list beside it: the
        // installed release.json is the one beside validator.exe.
        write(node_api::VERSION, &sha(&new));
        let elsewhere = base.join("elsewhere");
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::write(elsewhere.join("validator.exe"), &new).unwrap();
        std::fs::copy(&manifest, elsewhere.join("release.json")).unwrap();
        let e = updater_source_at(&elsewhere.join("validator.exe"), &installed, target).unwrap_err();
        assert!(e.ends_with(&format!("isn't in {}, beside the installed release.json", folder.display())), "{e}");
        let _ = std::fs::remove_dir_all(&base);
    }

    /// rc.14: a failed step of the program and task stops them and keeps
    /// the task there before, so automatic updates go on with the copy
    /// before: a task that can't be made, or a copy that fails (a full
    /// disk). It never fails the install of the validator.
    #[test]
    fn an_updater_step_that_fails_keeps_the_task_before() {
        let steps = plan_install(&win(), &probe_with(DirState::Configured, true, false)).unwrap();
        let service = || with_service(win_service(WinState::Stopped, WinStart::Demand, ""));
        let mut fake =
            Fake { answers: vec![("schtasks /Create".into(), (1, String::new(), "ERROR".into()))], ..service() };
        let mut out = String::new();
        execute(&steps, &mut fake, &mut out).unwrap();
        assert!(
            out.contains("that didn't work (exit 1: ERROR), so the setup of the updater's program and task stops here"),
            "{out}"
        );
        assert!(!fake.log.iter().any(|l| l.contains("schtasks /Delete")), "the task before stays: {:?}", fake.log);
        assert!(fake.log.iter().any(|l| l.starts_with("remove ") && l.ends_with(r"\task.xml")), "{:?}", fake.log);
        assert!(fake.log.iter().any(|l| l == "run sc.exe start 6529-validator"), "the validator still starts");
        let mut fake = Fake { refuse_copy: true, ..service() };
        let mut out = String::new();
        execute(&steps, &mut fake, &mut out).unwrap();
        assert!(out.contains("that didn't work (no space left on the disk)"), "{out}");
        let log = fake.log.join("\n");
        assert!(!log.contains("schtasks"), "no new task, and the one before stays: {log}");
        assert!(fake.log.iter().any(|l| l == "run sc.exe start 6529-validator"), "the validator still starts");
    }

    /// rc.14: an updater folder that fails its check (another account made
    /// it, in %ProgramData%, where any account may) means no copy and no
    /// task, the task of an earlier install deleted, and nothing touches a
    /// path in that folder: a link in it could point anywhere.
    #[test]
    fn a_squatted_updater_folder_leaves_no_task() {
        let steps = plan_install(&win(), &probe_with(DirState::Configured, true, false)).unwrap();
        let mut fake =
            Fake { refuse_updater_dir: true, ..with_service(win_service(WinState::Stopped, WinStart::Demand, "")) };
        let mut out = String::new();
        execute(&steps, &mut fake, &mut out).unwrap();
        let log = fake.log.join("\n");
        assert!(log.contains("make-updater-dir "), "{log}");
        assert!(!log.contains("copy-updater "), "no copy: {log}");
        assert!(!log.contains("schtasks /Create"), "no task: {log}");
        assert!(!log.contains("task.xml"), "nothing under the refused folder: {log}");
        assert!(log.contains(r"run schtasks /Delete /TN \6529 Validator\Update /F"), "the old task goes: {log}");
        assert!(out.contains("isn't owned by SYSTEM or the administrators"), "{out}");
        assert!(fake.log.iter().any(|l| l == "run sc.exe start 6529-validator"), "the validator still starts");
    }

    /// rc.14: the removal ends a run of the updater before its folder goes,
    /// and a run that holds its lock past the wait leaves the folder, says
    /// so, and still removes the task and the program's folder. Any
    /// account may make the folder again once it is gone, and a run still
    /// under way would work on that one, as SYSTEM.
    #[test]
    fn the_updaters_folder_goes_only_once_no_run_holds_its_lock() {
        let (dir, program_dir) = (windows_updater_dir(), windows_updater_program_dir());
        let lock = updater_lock();
        let at = |log: &[String], line: &str| log.iter().position(|l| l == line).unwrap_or_else(|| panic!("{line}"));
        let mut fake = Fake::default();
        let mut out = String::new();
        execute(&plan_remove_updater(), &mut fake, &mut out).unwrap();
        let end = at(&fake.log, r"run schtasks /End /TN \6529 Validator\Update");
        let delete = at(&fake.log, r"run schtasks /Delete /TN \6529 Validator\Update /F");
        let wait = at(&fake.log, &format!("wait-updater-ended {lock}"));
        let gone = at(&fake.log, &format!("remove-tree {dir}"));
        assert!(at(&fake.log, r"run schtasks /Change /TN \6529 Validator\Update /DISABLE") < end, "{:?}", fake.log);
        assert!(end < delete && delete < wait && wait < gone, "{:?}", fake.log);
        assert!(fake.log.contains(&format!("remove-tree {program_dir}")));
        // A run that doesn't end: its folder stays, and the line says how
        // to remove it once Windows has restarted.
        let mut fake = Fake { updater_runs: true, ..Fake::default() };
        let mut out = String::new();
        execute(&plan_remove_updater(), &mut fake, &mut out).unwrap();
        assert!(!fake.log.contains(&format!("remove-tree {dir}")), "{:?}", fake.log);
        assert!(fake.log.contains(&format!("remove-tree {program_dir}")), "{:?}", fake.log);
        assert!(out.contains("still holds") && out.matches(&updater_dir_kept(&dir)).count() == 1, "{out}");
        assert!(out.contains(&format!(r#"cmd /c rmdir /s /q "{dir}""#)), "{out}");
    }

    /// rc.14: a folder for the updater's program that fails its check is
    /// never the task's program folder: no copy, no task, the task of an
    /// earlier install deleted, and nothing touches a path under either
    /// folder.
    #[test]
    fn a_program_folder_that_fails_its_check_leaves_no_task() {
        let steps = plan_install(&win(), &probe_with(DirState::Configured, true, false)).unwrap();
        let mut fake =
            Fake { refuse_program_dir: true, ..with_service(win_service(WinState::Stopped, WinStart::Demand, "")) };
        let mut out = String::new();
        execute(&steps, &mut fake, &mut out).unwrap();
        let log = fake.log.join("\n");
        assert!(log.contains("make-updater-dir ") && log.contains("make-updater-program-dir "), "{log}");
        assert!(!log.contains("copy-updater "), "no copy: {log}");
        assert!(!log.contains("schtasks /Create"), "no task: {log}");
        assert!(!log.contains("task.xml"), "{log}");
        assert!(log.contains(r"run schtasks /Delete /TN \6529 Validator\Update /F"), "the old task goes: {log}");
        assert!(out.contains("lets accounts other than SYSTEM and the administrators change it"), "{out}");
        assert!(fake.log.iter().any(|l| l == "run sc.exe start 6529-validator"), "the validator still starts");
    }

    /// rc.14: the updater's copy on the real file system: the program and
    /// its release manifest; a copy there before is moved aside and, as
    /// nothing runs it, removed; earlier copies moved aside or staged go
    /// too. A program without a manifest leaves none. A copy that fails
    /// leaves the program there as it was.
    #[test]
    fn the_updaters_copy_replaces_the_one_before() {
        let base = std::env::temp_dir().join(format!("rc14-updater-copy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (prog, bin) = (base.join("6529 Validator"), base.join("6529 Validator Updater"));
        std::fs::create_dir_all(&prog).unwrap();
        std::fs::write(prog.join("validator.exe"), "release 1").unwrap();
        std::fs::write(prog.join("release.json"), "{\"manifest\":1}").unwrap();
        copy_updater_in(&prog.join("validator.exe"), &bin, &|_, _| Ok(())).unwrap();
        assert_eq!(std::fs::read_to_string(bin.join(UPDATER_EXE)).unwrap(), "release 1");
        assert_eq!(std::fs::read_to_string(bin.join("release.json")).unwrap(), "{\"manifest\":1}");
        for left in [format!("{UPDATER_EXE}.old-1-2"), format!("{UPDATER_EXE}.new-1-2"), "release.json.new-1-2".into()]
        {
            std::fs::write(bin.join(left), "left by an earlier run").unwrap();
        }
        std::fs::write(prog.join("validator.exe"), "release 2").unwrap();
        copy_updater_in(&prog.join("validator.exe"), &bin, &|_, _| Ok(())).unwrap();
        assert_eq!(std::fs::read_to_string(bin.join(UPDATER_EXE)).unwrap(), "release 2");
        let names = || {
            let mut left: Vec<String> = std::fs::read_dir(&bin)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .collect();
            left.sort();
            left
        };
        assert_eq!(names(), ["release.json", UPDATER_EXE], "copies moved aside or staged go when nothing runs them");
        // A copy that can't be made (here the program is gone; a full disk
        // ends the same way) changes nothing: the task keeps its program.
        std::fs::remove_file(prog.join("validator.exe")).unwrap();
        assert!(copy_updater_in(&prog.join("validator.exe"), &bin, &|_, _| Ok(())).is_err());
        assert_eq!(std::fs::read_to_string(bin.join(UPDATER_EXE)).unwrap(), "release 2");
        assert_eq!(names(), ["release.json", UPDATER_EXE], "nothing staged is left");
        // A staged copy that fails its check (not this release's program,
        // or not 6529's) takes no name, and the task keeps its program.
        std::fs::write(prog.join("validator.exe"), "someone else's").unwrap();
        let seen = std::cell::RefCell::new(Vec::new());
        let refuse = |p: &Path, m: Option<&Path>| {
            seen.borrow_mut().push((std::fs::read_to_string(p).unwrap(), m.is_some()));
            Err("not this release's program".to_string())
        };
        assert_eq!(
            copy_updater_in(&prog.join("validator.exe"), &bin, &refuse).unwrap_err(),
            "not this release's program"
        );
        assert_eq!(*seen.borrow(), [("someone else's".to_string(), true)], "the staged copy is what is checked");
        assert_eq!(std::fs::read_to_string(bin.join(UPDATER_EXE)).unwrap(), "release 2");
        assert_eq!(names(), ["release.json", UPDATER_EXE], "nothing staged is left");
        // A development build (these tests) checks nothing.
        assert_eq!(staged_updater_check(&prog.join("validator.exe"), None), Ok(()));
        // A program with no manifest beside it: the one before goes.
        std::fs::write(prog.join("validator.exe"), "release 3").unwrap();
        std::fs::remove_file(prog.join("release.json")).unwrap();
        copy_updater_in(&prog.join("validator.exe"), &bin, &|_, _| Ok(())).unwrap();
        assert_eq!(names(), [UPDATER_EXE], "never one release's program beside another's manifest");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn uninstall_keeps_the_data_and_the_account() {
        for o in [linux(), mac(), win()] {
            assert_eq!(plan_uninstall(&o, &probe_with(DirState::Configured, true, false)).len(), 1, "not installed");
            let steps = plan_uninstall(&o, &probe_with(DirState::Configured, true, true));
            let Some(Step::Note(note)) = steps.last() else { panic!() };
            assert!(note.contains("was kept"), "{note}");
            assert!(!runs(&steps).iter().any(|c| c.contains("rm ") || c.contains("userdel") || c.contains("-delete")));
        }
        let r = runs(&plan_uninstall(&linux(), &probe_with(DirState::Configured, true, true)));
        assert_eq!(r[0], "systemctl disable --now 6529-validator");
        let r = runs(&plan_uninstall(&win(), &probe_with(DirState::Configured, true, true)));
        assert_eq!(r, vec!["sc.exe stop 6529-validator", "sc.exe delete 6529-validator"]);
    }

    #[test]
    fn options_take_the_platform_defaults() {
        let o = options(Platform::Linux, None, None, None, "/usr/local/bin/validator").unwrap();
        assert_eq!((o.data_dir.as_str(), o.user.as_str()), ("/var/lib/6529-validator", "validator6529"));
        assert!(options(Platform::Windows, None, Some("bob"), None, "C:\\v\\validator.exe").is_err());
        assert!(options(Platform::Windows, None, None, None, "C:\\v\\validator").is_err(), "not an .exe");
        assert!(options(Platform::Linux, Some("relative"), None, None, "/v").is_err());
        assert_eq!(Platform::Windows.default_data_dir(Some("D:\\PD\\")), "D:\\PD\\6529-validator");
    }

    /// What a failed first install of rc.3 to rc.7 leaves on a Windows in
    /// Spanish (seen on a test machine, 7 Nov, from rc.3 to rc.6): the
    /// service made, stopped, set to start by hand, its program rolled back;
    /// the data folder set up, with no `service-new` (rc.8 to rc.10 leave
    /// it, so their leftover was already started). rc.11 took that for an older release's Stop and left
    /// the new install stopped until Start. Its program is gone, so it is
    /// nobody's Stop: the next install starts it. The same state with the
    /// program there is still a Stop.
    ///
    /// The probe reads a real folder on the machine that runs the test (on
    /// macOS and Linux too); the plan is made for the Windows folder, as the
    /// install makes it there (a folder like /tmp/... is no Windows path).
    #[test]
    fn a_failed_first_installs_leftover_is_no_stop() {
        let root = std::env::temp_dir().join(format!("rc11-service-leftover-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("config.toml"), "").unwrap();
        let o = Options { data_dir: root.display().to_string(), ..win() };
        let w = win();
        let probe_with_program = |program: &str| {
            let line = format!("\"{program}\" service run --data-dir \"{}\"", o.data_dir);
            probe(&o, &mut with_service(win_service(WinState::Stopped, WinStart::Demand, &line)))
        };
        // The program rolled back: no Stop, and the install starts it. (A
        // path under the test's own folder: a machine running the tests may
        // have the validator installed in Program Files.)
        let gone = probe_with_program(&root.join("rolled-back").join("validator.exe").display().to_string());
        assert!(gone.service_exists && !gone.set_not_to_start && !gone.stopped_file, "{gone:?}");
        let steps = plan_install(&w, &gone).unwrap();
        assert!(runs(&steps).iter().any(|r| r == "sc.exe start 6529-validator"), "{steps:?}");
        assert!(!steps.iter().any(|s| matches!(s, Step::Write { path, .. } if path.ends_with(STOPPED_FILE))));
        // The program there: an older release's Stop, kept.
        let program = root.join("validator.exe");
        std::fs::write(&program, "").unwrap();
        let there = probe_with_program(&program.display().to_string());
        assert!(there.set_not_to_start, "{there:?}");
        let steps = plan_install(&w, &there).unwrap();
        assert!(!runs(&steps).iter().any(|r| r == "sc.exe start 6529-validator"));
        assert!(steps.iter().any(|s| matches!(s, Step::Write { path, .. } if path.ends_with(STOPPED_FILE))));
        // As the .msi sees it: by `validator service install`, this
        // package's program is there, so the leftover is told apart before:
        // its ForgetLeftover action (validator.wxs) puts it on file as
        // waiting for its first start, and the install starts it.
        std::fs::write(root.join(NEW_FILE), "").unwrap();
        let msi = probe_with_program(&program.display().to_string());
        assert!(msi.new_file, "{msi:?}");
        let steps = plan_install(&w, &msi).unwrap();
        assert!(runs(&steps).iter().any(|r| r == "sc.exe start 6529-validator"), "{steps:?}");
        assert!(steps.iter().any(|s| matches!(s, Step::Remove { path } if path.ends_with(NEW_FILE))));
        std::fs::remove_file(root.join(NEW_FILE)).unwrap();
        // The program, from the service's command line, quoted or not.
        assert_eq!(
            program_of(r#""C:\Program Files\6529 Validator\validator.exe" service run --data-dir "C:\ProgramData\6529-validator""#)
                .as_deref(),
            Some(r"C:\Program Files\6529 Validator\validator.exe")
        );
        assert_eq!(program_of(r"C:\Windows\System32\spoolsv.exe").as_deref(), Some(r"C:\Windows\System32\spoolsv.exe"));
        assert_eq!(program_of(""), None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn manager_output_is_parsed() {
        let s = parse_systemctl_show(
            "LoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled\nMainPID=4242\nExecMainStatus=0\n",
        );
        assert!(s.installed && s.running);
        assert_eq!((s.enabled, s.pid, s.state.as_str()), (Some(true), Some(4242), "active (running)"));
        let s = parse_systemctl_show(
            "LoadState=loaded\nActiveState=failed\nSubState=failed\nUnitFileState=disabled\nMainPID=0\nExecMainStatus=4\n",
        );
        assert!(s.installed && !s.running);
        assert_eq!((s.enabled, s.pid, s.last_exit), (Some(false), None, Some(4)));
        assert!(!parse_systemctl_show("LoadState=not-found\nActiveState=inactive\n").installed);

        let s = parse_launchctl_print(
            "system/io.6529.validator = {\n\tactive count = 1\n\tstate = running\n\tpid = 501\n\tlast exit code = 4: (unknown)\n}\n",
        );
        assert!(s.running);
        assert_eq!((s.pid, s.last_exit), (Some(501), Some(4)));

        // The Windows service, as the Service Control Manager reports it.
        let stopped =
            WinService { win32_exit: 1066, service_exit: 4, ..win_service(WinState::Stopped, WinStart::Demand, "") };
        let s = service_state_of(&stopped);
        assert!(s.installed && !s.running);
        assert_eq!((s.state.as_str(), s.enabled, s.last_exit), ("STOPPED", Some(false), Some(4)));
        let running =
            WinService { pid: Some(77), ..win_service(WinState::Running, WinStart::Auto { delayed: true }, "") };
        let s = service_state_of(&running);
        assert!(s.running);
        assert_eq!((s.pid, s.enabled), (Some(77), Some(true)));
        // Installed, never started since boot (1077): no exit at all.
        let never = WinService { win32_exit: 1077, ..win_service(WinState::Stopped, WinStart::Demand, "") };
        assert_eq!(service_state_of(&never).last_exit, None);
        let crashed = WinService { win32_exit: 1067, ..win_service(WinState::Stopped, WinStart::Disabled, "") };
        assert_eq!(service_state_of(&crashed).last_exit, Some(1067));
        assert!(service_state_of(&running).delayed, "delayed automatic start");
        assert!(!service_state_of(&stopped).delayed);
        // Status readable, configuration not (this account's rights): the
        // start is unknown, not "set not to start".
        let status_only = WinService { config: None, ..win_service(WinState::Running, WinStart::Demand, "") };
        assert_eq!(service_state_of(&status_only).enabled, None);
        assert!(!set_not_to_start(&win(), &mut with_service(status_only)), "no Stop read from what can't be read");
    }

    /// The service's own SID, as `sc showsid` prints it, so icacls needs no
    /// name Windows translates.
    #[test]
    fn the_services_sid_is_windows_own() {
        assert_eq!(service_sid("TrustedInstaller"), "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464");
        assert_eq!(service_sid("6529-validator"), "S-1-5-80-1668233618-2058000131-3982950193-280992258-1137901743");
        let r = runs(&plan_install(&win(), &probe_with(DirState::Missing, true, false)).unwrap());
        assert!(r
            .iter()
            .any(|c| c.contains("*S-1-5-80-1668233618-2058000131-3982950193-280992258-1137901743:(OI)(CI)(IO)M")));
        assert!(!r.iter().any(|c| c.starts_with("icacls") && c.contains("NT SERVICE")), "{r:?}");
    }

    #[test]
    fn a_free_mac_id_is_below_500_and_unused() {
        let users = "_amavisd 83\n_validator 300\nroot 0\nop 501\n";
        let groups = "_g 301\nstaff 20\n";
        assert_eq!(free_mac_id(users, groups), Some(302));
        let all: String = (300..500).map(|i| format!("u{i} {i}\n")).collect();
        assert_eq!(free_mac_id(&all, ""), None);
    }

    /// A machine that records what it is asked and answers from a script.
    #[derive(Default)]
    struct Fake {
        log: Vec<String>,
        answers: Vec<(String, (i32, String, String))>,
        /// Writes to a path ending so fail (a full disk).
        refuse_write: Option<&'static str>,
        /// The Windows service the Service Control Manager reports; none:
        /// Windows says it doesn't exist.
        service: Option<WinService>,
        /// The Service Control Manager can't be asked (why).
        service_error: Option<String>,
        /// The states it reports first, one per ask, before `service`'s own
        /// (a stop under way).
        states: Vec<WinState>,
        /// Administrator rights (Windows).
        elevated: Option<bool>,
        /// The updater's folder fails its check (another account made it).
        refuse_updater_dir: bool,
        /// The program copy fails (a full disk).
        refuse_copy: bool,
        /// The program's folder fails its check.
        refuse_program_dir: bool,
        /// A run of the updater holds its lock and doesn't end.
        updater_runs: bool,
        /// This process runs as SYSTEM.
        system: bool,
        /// This program isn't the installed release (why); none: it is,
        /// as [`SETUP_EXE`].
        not_the_release: Option<String>,
        /// The Windows data folder as Windows describes it, one answer per
        /// read, the last again after; none: [`good_folder`].
        data_folders: Vec<DataFolder>,
        /// Nothing is at the data folder's path.
        no_data_folder: bool,
        /// Its owner can't be read (why).
        data_folder_error: Option<String>,
    }

    /// The validator's Windows service as the Service Control Manager
    /// reports it: typed, as in every language.
    fn win_service(state: WinState, start: WinStart, command_line: &str) -> WinService {
        WinService {
            state,
            // As Windows reports it: a process exactly while it runs.
            pid: (state == WinState::Running).then_some(4242),
            win32_exit: 0,
            service_exit: 0,
            config: Some(WinConfig { start, command_line: command_line.to_string() }),
        }
    }

    /// A Fake whose Windows service is `service`.
    fn with_service(service: WinService) -> Fake {
        Fake { service: Some(service), ..Fake::default() }
    }

    impl System for Fake {
        fn run(&mut self, argv: &[String]) -> Result<(i32, String, String), String> {
            let cmd = argv.join(" ");
            self.log.push(format!("run {cmd}"));
            Ok(self
                .answers
                .iter()
                .find(|(prefix, _)| cmd.starts_with(prefix.as_str()))
                .map(|(_, a)| a.clone())
                .unwrap_or((0, String::new(), String::new())))
        }
        fn write(&mut self, path: &str, _contents: &str, mode: u32) -> Result<(), String> {
            self.log.push(format!("write {path} {mode:o}"));
            match self.refuse_write {
                Some(end) if path.ends_with(end) => Err("no space left on the disk".into()),
                _ => Ok(()),
            }
        }
        fn remove(&mut self, path: &str) -> Result<(), String> {
            self.log.push(format!("remove {path}"));
            Ok(())
        }
        fn create_dir(&mut self, path: &str) -> Result<(), String> {
            self.log.push(format!("mkdir {path}"));
            Ok(())
        }
        fn sleep_ms(&mut self, _ms: u64) {}

        fn say(&mut self, line: &str) {
            self.log.push(format!("say {line}"));
        }

        fn windows_service(&mut self) -> Result<Option<WinService>, String> {
            self.log.push("ask the service manager".into());
            if let Some(e) = &self.service_error {
                return Err(e.clone());
            }
            let mut service = self.service.clone();
            if !self.states.is_empty() {
                let state = self.states.remove(0);
                if let Some(s) = service.as_mut() {
                    s.state = state;
                    s.pid = (state == WinState::Running).then_some(s.pid.unwrap_or(4242));
                }
            }
            Ok(service)
        }

        fn elevated_admin(&mut self) -> Option<bool> {
            self.elevated
        }

        fn running_as_system(&mut self) -> bool {
            self.log.push("ask the token whether this is SYSTEM".into());
            self.system
        }

        fn updater_source(&mut self, installed: &str) -> Result<String, String> {
            self.log.push(format!("check this program against the release.json beside {installed}"));
            self.not_the_release.clone().map_or_else(|| Ok(SETUP_EXE.into()), Err)
        }

        fn make_data_dir(&mut self, path: &str) -> Result<(), String> {
            self.log.push(format!("make-data-dir {path}"));
            Ok(())
        }

        fn data_folder(&mut self, _path: &str) -> Result<Option<DataFolder>, String> {
            match &self.data_folder_error {
                Some(e) => Err(e.clone()),
                None if self.no_data_folder => Ok(None),
                None if self.data_folders.len() > 1 => Ok(Some(self.data_folders.remove(0))),
                None => Ok(Some(self.data_folders.first().cloned().unwrap_or_else(good_folder))),
            }
        }

        fn copy_updater(&mut self, from: &str, dir: &str) -> Result<(), String> {
            self.log.push(format!("copy-updater {from} {dir}"));
            if self.refuse_copy {
                return Err("no space left on the disk".into());
            }
            Ok(())
        }

        fn make_updater_dir(&mut self, dir: &str) -> Result<(), String> {
            self.log.push(format!("make-updater-dir {dir}"));
            if self.refuse_updater_dir {
                return Err(format!("{dir} isn't owned by SYSTEM or the administrators"));
            }
            Ok(())
        }

        fn make_updater_program_dir(&mut self, dir: &str) -> Result<(), String> {
            self.log.push(format!("make-updater-program-dir {dir}"));
            if self.refuse_program_dir {
                return Err(format!("{dir} lets accounts other than SYSTEM and the administrators change it"));
            }
            Ok(())
        }

        fn write_utf16(&mut self, path: &str, _contents: &str) -> Result<(), String> {
            self.log.push(format!("write-utf16 {path}"));
            Ok(())
        }

        fn remove_tree(&mut self, path: &str) -> Result<(), String> {
            self.log.push(format!("remove-tree {path}"));
            Ok(())
        }

        fn keep_file(&mut self, data_dir: &str, name: &str) -> Result<(), String> {
            self.log.push(format!("keep-file {data_dir}\\{name}"));
            Ok(())
        }

        fn wait_updater_ended(&mut self, lock: &str) -> Result<(), String> {
            self.log.push(format!("wait-updater-ended {lock}"));
            if self.updater_runs {
                return Err(format!("a run of the updater still holds {lock} after 60 seconds"));
            }
            Ok(())
        }
    }

    #[test]
    fn execute_runs_the_steps_in_order_and_stops_at_a_failure() {
        let steps = plan_install(&linux(), &probe_with(DirState::Configured, true, true)).unwrap();
        let mut fake = Fake::default();
        let mut out = String::new();
        execute(&steps, &mut fake, &mut out).unwrap();
        assert_eq!(fake.log[2], "write /etc/systemd/system/6529-validator.service 644");
        assert_eq!(fake.log.last().unwrap(), "run systemctl restart 6529-validator");
        assert!(out.contains("enabled and started"), "{out}");

        let mut fake = Fake {
            answers: vec![("systemctl enable".into(), (1, String::new(), "boom".into()))],
            ..Default::default()
        };
        let mut out = String::new();
        let e = execute(&steps, &mut fake, &mut out).unwrap_err();
        assert!(e.contains("systemctl enable 6529-validator") && e.contains("boom"), "{e}");
        assert!(!fake.log.iter().any(|l| l.contains("restart")), "nothing runs after a failure");
    }

    #[test]
    fn the_mac_account_takes_a_free_id() {
        let mut fake = Fake {
            answers: vec![
                ("dscl . -list /Users".into(), (0, "root 0\n_x 300\n".into(), String::new())),
                ("dscl . -list /Groups".into(), (0, "wheel 0\n".into(), String::new())),
            ],
            ..Default::default()
        };
        create_mac_user(&mut fake, "_validator6529").unwrap();
        assert!(fake.log.contains(&"run dscl . -create /Users/_validator6529 UniqueID 301".to_string()));
        assert!(fake.log.contains(&"run dscl . -create /Groups/_validator6529 PrimaryGroupID 301".to_string()));
        assert!(fake.log.contains(&"run dscl . -create /Users/_validator6529 IsHidden 1".to_string()));
    }

    #[test]
    fn waiting_for_a_windows_service_to_stop() {
        let stopped = win_service(WinState::Stopped, WinStart::Disabled, "");
        wait_stopped(&mut with_service(stopped.clone())).unwrap();
        // A stop under way: it waits until the manager says stopped.
        let mut fake = Fake {
            states: vec![WinState::Running, WinState::StopPending, WinState::StopPending],
            ..with_service(stopped)
        };
        wait_stopped(&mut fake).unwrap();
        assert!(fake.states.is_empty());
        // Gone (deleted while it waited): stopped.
        wait_stopped(&mut Fake::default()).unwrap();
        // Never stops: 60 s, then it says so.
        let mut fake = with_service(win_service(WinState::StopPending, WinStart::Disabled, ""));
        assert!(wait_stopped(&mut fake).unwrap_err().contains("did not stop within 60 s"));
        // A manager that can't be asked: that, not "stopped".
        let mut fake = Fake { service_error: Some("access denied".into()), ..Fake::default() };
        assert!(wait_stopped(&mut fake).is_err());
    }

    /// Administrator rights, as the Service Control Manager answers: no
    /// refuses with the words a holder reads; yes and "can't say" go on
    /// (the steps then fail on their own); only on Windows.
    #[test]
    fn a_windows_command_without_administrator_rights_is_refused_up_front() {
        let mut no = Fake { elevated: Some(false), ..Fake::default() };
        assert_eq!(
            rights_refusal(Platform::Windows, &mut no).as_deref(),
            Some("needs an Administrator PowerShell (or add --dry-run to see the steps)")
        );
        assert_eq!(rights_refusal(Platform::Windows, &mut Fake { elevated: Some(true), ..Fake::default() }), None);
        assert_eq!(rights_refusal(Platform::Windows, &mut Fake::default()), None, "can't say");
        assert_eq!(rights_refusal(Platform::Linux, &mut no), None, "not Windows: root is asked instead");
        // The stop's wait asks the manager: a restart's log shows it
        // between the stop and the start.
        let mut fake = with_service(win_service(WinState::Stopped, WinStart::Disabled, ""));
        execute(
            &plan_restart(&win(), &probe_with(DirState::Configured, true, true)).unwrap(),
            &mut fake,
            &mut String::new(),
        )
        .unwrap();
        let at = |w: &str| fake.log.iter().position(|l| l.starts_with(w)).unwrap();
        assert!(at("run sc.exe stop") < at("ask the service manager"));
        assert!(at("ask the service manager") < at("run sc.exe start"));
    }

    /// The Service Control Manager itself, on the Windows that runs the
    /// tests (CI's runners, in English, and any other): Spooler, a service
    /// every Windows has, read through the API, typed, with no program's
    /// words; one that doesn't exist; and the rights check, which answers.
    #[cfg(windows)]
    #[test]
    fn the_service_control_manager_answers_typed() {
        let spooler = scm::query("Spooler").unwrap().expect("Spooler is a service on every Windows");
        let config = spooler.config.clone().expect("its configuration is readable by every user");
        let program = program_of(&config.command_line).unwrap_or_default();
        assert!(program.to_ascii_lowercase().ends_with("spoolsv.exe"), "{config:?}");
        assert!(matches!(config.start, WinStart::Auto { .. } | WinStart::Demand | WinStart::Disabled), "{config:?}");
        assert_eq!(spooler.pid.is_some(), spooler.state == WinState::Running, "{spooler:?}");
        assert_eq!(scm::query("rc13-no-such-service").unwrap(), None, "1060: none");
        assert!(scm::elevated_admin().is_some(), "the Service Control Manager says whether this may manage services");
    }

    #[test]
    fn a_dry_run_shows_every_step_and_file() {
        let o = linux();
        let steps = plan_install(&o, &probe_with(DirState::Missing, false, false)).unwrap();
        let text = dry_run(&o, "install", &steps);
        assert!(text.starts_with("validator service install --dry-run, systemd on Linux: nothing is changed."));
        assert!(text.contains("1. would run: useradd --system"));
        assert!(text.contains("would write /etc/systemd/system/6529-validator.service (mode 644):"));
        assert!(text
            .contains("    | ExecStart=/usr/local/bin/validator run --data-dir /var/lib/6529-validator --no-browser"));
        assert!(text.contains("    | Environment=MALLOC_ARENA_MAX=2\n"), "{text}");
        let w = dry_run(&win(), "install", &plan_install(&win(), &probe_with(DirState::Missing, true, false)).unwrap());
        assert!(w.contains("binPath= \"\\\"C:\\Program Files\\6529 Validator\\validator.exe\\\" service run"), "{w}");
    }

    /// Round 3's operator: a dry run on a set-up data directory said "would
    /// create the directory" for one that exists, and ended "The service is
    /// enabled and started", which reads as done.
    #[test]
    fn a_dry_run_on_a_set_up_directory_says_what_would_be() {
        let steps = plan_install(&win(), &probe_with(DirState::Configured, true, false)).unwrap();
        assert!(!steps.iter().any(|s| matches!(s, Step::CreateDir { .. })), "{steps:?}");
        for o in [win(), linux()] {
            let steps = plan_install(&o, &probe_with(DirState::Configured, true, false)).unwrap();
            let text = dry_run(&o, "install", &steps);
            assert!(!text.contains("The service is enabled and started"), "{text}");
            assert!(text.contains("Then the service would be enabled and started"), "{text}");
        }
        assert!(running_note(&linux()).contains("One validator runs per data directory"));
    }

    #[test]
    fn the_service_help_names_every_action_and_the_safety_line() {
        for word in ["install", "uninstall", "status", "--data-dir", "--user", "--binary", "--dry-run"] {
            assert!(HELP.contains(word), "{word}");
        }
        assert!(HELP.contains(crate::cli::NEVER_DM), "one seed-phrase line everywhere (B16)");
        for f in cli::SERVICE.valued.iter().chain(cli::SERVICE.switches) {
            assert!(HELP.contains(f), "{f}");
        }
    }
}
