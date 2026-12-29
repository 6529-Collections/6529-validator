//! The mounted validator keeps signing. Only the outer file changes.
//! A future launch must answer as the new release before retiring its backup.
use super::{Downloader, Fetcher, Held, Install, UpdateChecker, UpdateFile, UpdateView};
use crate::updater::{self, Plan};
use node_api::install::{self, Ready};
use node_api::sm::auto::{Gap, HEALTHY_SECS};
use node_api::status::{FetchState, StatusSnapshot, AUTO_BLOCKED, AUTO_READY};
use node_api::types::AlertLevel;
use node_api::DataDir;
use releases::{Feed, Version};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};
use updater_6529::{appimage::AppImage, Artifact};

pub(crate) fn path() -> Option<PathBuf> {
    let outer = updater_6529::appimage::running(Path::new("usr/bin/validator")).ok()?;
    AppImage::inspect(&outer).ok()?;
    Some(outer)
}

pub(super) struct Image {
    outer: PathBuf,
    data: DataDir,
    config: PathBuf,
    started: Instant,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    running: Option<Proof>,
    pending: Option<Proof>,
    previous: Option<Proof>,
    // First and last consecutive good replies from this run.
    answers: Option<(Duration, Duration)>,
    failed: Option<(String, Duration)>,
}

/// Historical lists can establish file identity only. The current list must
/// still name the running software ID, and it alone chooses the next release.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Proof {
    version: String,
    id: [u8; 32],
    file: UpdateFile,
    sequence: u64,
}

impl Proof {
    fn listed(feed: &Feed, version: &str) -> Option<Self> {
        let file = updater::listed_file(feed, Install::AppImage, version)?;
        if file.name != format!("6529-Validator-{version}-x86_64.AppImage") {
            return None;
        }
        let id = feed.releases.iter().find(|r| r.version == version)?.software_id()?;
        Some(Self { version: version.into(), id, file, sequence: feed.sequence })
    }

    fn artifact(&self) -> Artifact<'_> {
        Artifact { size: self.file.size, sha256: &self.file.sha256 }
    }

    fn name(version: &str) -> String {
        format!("appimage-{version}.envelope")
    }

    fn read(c: &UpdateChecker, version: &str) -> Option<Self> {
        Version::parse(version).ok()?;
        let bytes = updater::read_node_file(
            &c.p.dir,
            &c.p.dir.join(Self::name(version)),
            releases::envelope::MAX_ENVELOPE_BYTES as u64,
        )
        .ok()?;
        let (json, sig) = releases::envelope::decode(&bytes).ok()?;
        let h = Held::verify_at(json, sig, c.p.trust, c.p.clock.now()).ok()?;
        Self::listed(&h.feed, version)
    }

    fn matches(&self, feed: &Feed) -> bool {
        let Some(r) = feed.releases.iter().find(|r| r.version == self.version) else { return false };
        if self.sequence > feed.sequence || r.software_id() != Some(self.id) {
            return false;
        }
        // A compact list keeps just SHA256SUMS for older releases. Never
        // substitute old evidence for a changed, malformed or ambiguous entry.
        if r.files.len() == 1 && r.files[0].name == "SHA256SUMS" {
            return self.sequence < feed.sequence;
        }
        Self::listed(feed, &self.version).is_some_and(|p| p.file == self.file)
    }

    fn newer_than(&self, before: &Self) -> bool {
        matches!((Version::parse(&self.version), Version::parse(&before.version)), (Ok(a), Ok(b)) if a > b)
    }
}

impl UpdateChecker {
    pub(crate) fn with_appimage(
        self,
        outer: PathBuf,
        data: DataDir,
        config: PathBuf,
        fetcher: Box<dyn Fetcher + Send + Sync>,
    ) -> Self {
        let mut c = self.with_downloader(Install::AppImage, install::dir(data.root()), fetcher);
        let running = Proof::read(&c, &c.p.version).filter(|p| Some(p.id) == c.p.software_id);
        let image = Image {
            outer,
            data,
            config,
            started: Instant::now(),
            state: Mutex::new(State { running, ..State::default() }),
        };
        if let Some(h) = &c.lock().held {
            image.remember(&c, h);
        }
        let running = image.lock().running.clone();
        if let Some(p) = running {
            image.lock().previous = image.previous(&c, &p);
        }
        // A can finish downloading C after replacing its own file with B.
        // Once B starts that receipt still describes A. Only reuse a ready
        // file if its install kind, predecessor and target all match this run.
        if let Some(dl) = &c.dl {
            if dl.view().is_some_and(|d| d.state == FetchState::Ready) && image.candidate(&c).is_none() {
                dl.cancel();
            }
        }
        c.image = Some(image);
        c
    }
}

/// The status comes directly from the node in this process. A stopped
/// generation cannot supply a reply, even if another node has opened its UI.
pub(super) struct Sample {
    pub(super) safe: bool,
    pub(super) healthy: bool,
}

impl Sample {
    pub(super) fn from_status(c: &UpdateChecker, s: StatusSnapshot) -> Option<Self> {
        let u = s.update.as_ref()?;
        let now = c.p.clock.now();
        if !u.listed || u.current != c.p.version || s.release != c.p.version || s.now_unix.abs_diff(now) > 10 {
            return None;
        }
        let safe = s.restart_gap == Some(Gap::Safe) && install::restart_gap_with(&s, c.too_old_now()) == Gap::Safe;
        let healthy = s.clock.health == "SYNCHRONIZED"
            && !u.release_too_old
            && s.update_by_unix.is_none_or(|h| h > now)
            && !s.alerts.iter().any(|a| {
                a.level == AlertLevel::AL1
                    || matches!(a.code.as_str(), "CHAIN_OFF" | "CHAIN_UNPLANNED" | "CHAIN_KEY_IDLE" | "SIGNER_STATE")
            });
        Some(Self { safe, healthy })
    }
}

#[derive(PartialEq, Eq)]
struct Candidate {
    before: Proof,
    next: Proof,
    plan: Plan,
}

impl Image {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    // Keep the signed record while our own AppImage is still the newest.
    pub(super) fn remember(&self, c: &UpdateChecker, h: &Held) {
        let Some(p) = Proof::listed(&h.feed, &c.p.version) else { return };
        if Some(p.id) != c.p.software_id {
            return;
        }
        let mut state = self.lock();
        if state.running.as_ref().is_some_and(|old| old.file != p.file || old.sequence >= p.sequence) {
            return;
        }
        if (c.save)(&c.p.dir, &Proof::name(&p.version), &h.envelope()).is_ok() {
            state.running = Some(p);
        }
    }

    // One receipt per destination and launch. A failed attempt to install C
    // cannot erase B's way back to A. Only signed lists supply the hashes.
    fn receipt(&self, current: &Proof) -> String {
        let path = Sha256::digest(self.outer.as_os_str().as_encoded_bytes());
        format!("appimage-{path:x}-{}.previous", current.version)
    }

    fn previous(&self, c: &UpdateChecker, current: &Proof) -> Option<Proof> {
        let bytes = updater::read_node_file(&c.p.dir, &c.p.dir.join(self.receipt(current)), 64).ok()?;
        let before = Proof::read(c, std::str::from_utf8(&bytes).ok()?)?;
        if !current.newer_than(&before) {
            return None;
        }
        let app = AppImage::open(&self.outer).ok()?;
        app.can_restore(current.artifact(), before.artifact()).then_some(before)
    }

    pub(super) fn running_file(&self, feed: &Feed) -> Option<UpdateFile> {
        self.lock().running.as_ref().filter(|p| p.matches(feed)).map(|p| p.file.clone())
    }

    fn usable(st: &super::State) -> Option<&Held> {
        if st.save_error.is_some() || st.warning.is_some() || st.ahead.is_some() {
            return None;
        }
        st.held.as_ref()
    }

    pub(super) fn describe(&self, c: &UpdateChecker, st: &super::State, v: &mut UpdateView) {
        let Some(a) = &mut v.auto else { return };
        let state = self.lock();
        // This updater runs in the validator. There is no timer service
        // whose absence would be cured by restarting the computer.
        a.waiting_for = None;
        let feed = Self::usable(st).map(|h| &h.feed);
        let next = feed.and_then(|f| {
            let version = v.latest.as_deref()?;
            let next = Proof::listed(f, version)?;
            (v.newer && c.installable(f, version)).then_some(next)
        });
        let running = state.running.as_ref().filter(|p| v.listed && feed.is_some_and(|f| p.matches(f)));
        let blocked = if let Some(p) = &state.pending {
            if next.as_ref().is_some_and(|n| n.id == p.id && n.file == p.file && n.version == p.version) {
                a.state = AUTO_READY.into();
                a.waiting_for = Some(format!(
                    "{} is ready. Stop the validator when it is safe, then reopen this AppImage.",
                    p.version
                ));
                v.install_file = None;
                v.download = None;
                return;
            }
            if !feed.is_some_and(|f| p.matches(f) && c.installable(f, &p.version)) {
                let line = format!("Do not reopen this AppImage until {} has been replaced.", p.version);
                v.warning = Some(match v.warning.take() {
                    Some(other) => format!("{other} {line}"),
                    None => line,
                });
            }
            if next.as_ref().is_none_or(|n| !n.newer_than(p)) || running.is_none() {
                Some("Check for updates and get the current release from the download page.")
            } else {
                None
            }
        } else if v.newer && (running.is_none() || next.is_none()) {
            Some("The release list cannot verify both AppImages. Get the current release from the download page.")
        } else if state.previous.is_some() && !v.newer && a.on && v.check {
            Some("The validator is checking this AppImage. It keeps the previous copy until the check passes.")
        } else {
            None
        };
        if let Some(line) = blocked {
            a.state = AUTO_BLOCKED.into();
            a.blocked = Some(line.into());
            v.install_file = None;
            v.download = None;
        } else if !a.on || !v.check {
            v.install_file = None;
            v.download = None;
        } else if v.download.as_ref().is_some_and(|d| state.failed.as_ref().is_some_and(|(hash, _)| hash == &d.sha256))
        {
            a.state = AUTO_BLOCKED.into();
            a.blocked = Some(
                "The AppImage could not be replaced. Check the folder permissions and free space. If three older copies remain, keep them and use the download page."
                    .into(),
            );
        } else if a.state == AUTO_READY {
            a.waiting_for = Some("The validator waits for a safe time to replace this AppImage.".into());
        }
    }

    fn enabled(&self, c: &UpdateChecker) -> bool {
        let now = c.p.clock.now();
        let deadline = c.lock().view.deadline_unix;
        c.on.load(Ordering::SeqCst)
            && c.auto.load(Ordering::SeqCst)
            && crate::autodl::hold_end(now, c.overdue(deadline, now)).is_none()
            && node_api::Config::load(&self.config)
                .and_then(|cfg| cfg.validate())
                .is_ok_and(|cfg| cfg.update_check && cfg.update_auto)
    }

    fn candidate(&self, c: &UpdateChecker) -> Option<Candidate> {
        let root = self.data.root();
        let dir = install::dir(root);
        let bytes = updater::read_node_file(root, &dir.join(install::READY_FILE), 65536).ok()?;
        let ready = Ready::parse(&bytes).ok()?;
        let st = c.lock();
        let feed = &Self::usable(&st)?.feed;
        let (from, plan) =
            updater::offered(feed, Install::AppImage, Some(c.p.software_id?), c.p.clock.now(), Some(&ready), &dir)
                .ok()?;
        let next = Proof::listed(feed, &plan.version)?;
        let state = self.lock();
        let running = state.running.as_ref()?;
        let before = state.pending.as_ref().unwrap_or(running);
        if !c.installable(feed, &plan.version)
            || from != c.p.version
            || from != ready.from
            || !running.matches(feed)
            || ready.previous.as_ref() != Some(&running.file)
            || plan.file != next.file
            || !next.newer_than(before)
        {
            return None;
        }
        Some(Candidate { before: before.clone(), next, plan })
    }

    fn record(&self, c: &UpdateChecker, pair: &Candidate) -> std::io::Result<()> {
        let st = c.lock();
        let held = Self::usable(&st)
            .filter(|h| h.feed.sequence == pair.next.sequence)
            .ok_or_else(|| std::io::Error::other("The release list changed"))?;
        (c.save)(&c.p.dir, &Proof::name(&pair.next.version), &held.envelope())?;
        (c.save)(&c.p.dir, &self.receipt(&pair.next), pair.before.version.as_bytes())
    }

    fn confirm(&self, c: &UpdateChecker, previous: &Proof) -> bool {
        let current = {
            let st = c.lock();
            let Some(held) = Self::usable(&st) else { return false };
            let Some(current) = self.lock().running.clone() else { return false };
            if !st.view.listed
                || st.view.current != c.p.version
                || !current.matches(&held.feed)
                || !c.installable(&held.feed, &c.p.version)
                || c.too_old_now()
            {
                return false;
            }
            current
        };
        let Ok(app) = AppImage::open(&self.outer) else { return false };
        if app.confirm(current.artifact(), previous.artifact()).is_err() {
            return false;
        }
        let _ = std::fs::remove_file(c.p.dir.join(self.receipt(&current)));
        true
    }

    pub(super) fn tick(
        &self,
        c: &UpdateChecker,
        dl: &Downloader,
        status: &dyn node_api::StatusApi,
        stop: &std::sync::atomic::AtomicBool,
    ) -> bool {
        self.advance(c, dl, self.started.elapsed(), || {
            let s = status.status();
            if stop.load(Ordering::SeqCst) {
                return None;
            }
            Sample::from_status(c, s)
        })
    }

    // The checker and its status port belong to one run. Startup time,
    // sleep and missing answers never count as a successful health check.
    fn answers(&self, age: Duration, good: bool) -> bool {
        let mut state = self.lock();
        if !good {
            state.answers = None;
            return false;
        }
        let first = state
            .answers
            .filter(|(_, last)| age.saturating_sub(*last) <= 2 * super::AUTO_EVERY)
            .map_or(age, |(first, _)| first);
        state.answers = Some((first, age));
        age.saturating_sub(first) >= Duration::from_secs(HEALTHY_SECS)
    }

    /// True while the next download must wait. No checker or downloader
    /// lock is held while asking for status or copying the programs.
    pub(super) fn advance(
        &self,
        c: &UpdateChecker,
        dl: &Downloader,
        uptime: Duration,
        mut status: impl FnMut() -> Option<Sample>,
    ) -> bool {
        let previous = self.lock().previous.clone();
        if let Some(previous) = previous.filter(|_| !c.lock().view.newer) {
            let good = self.enabled(c) && !c.too_old_now() && status().is_some_and(|s| s.safe && s.healthy);
            if self.answers(uptime, good) && self.enabled(c) && self.confirm(c, &previous) {
                self.lock().previous = None;
            }
            return true;
        }
        // A newer release can supersede a pending or unconfirmed one.
        // In particular, a release too old to follow the chain needs its fix.
        let Some(ready) = dl.view().filter(|d| d.state == FetchState::Ready) else {
            return false;
        };
        // A full recovery folder or a disk error can outlast many checks.
        // Wait between attempts for this file, but accept a newer fix at once.
        if self.lock().failed.as_ref().is_some_and(|(hash, retry_at)| hash == &ready.sha256 && uptime < *retry_at) {
            return true;
        }
        if uptime < Duration::from_secs(HEALTHY_SECS) || !self.enabled(c) || status().is_none_or(|s| !s.safe) {
            return true;
        }
        let Some(pair) = self.candidate(c) else { return false };
        let mut paused = false;
        let result = AppImage::open(&self.outer).and_then(|app| {
            self.record(c, &pair)?;
            app.install_if(&pair.plan.src, pair.before.artifact(), pair.next.artifact(), || {
                paused =
                    status().is_none_or(|s| !s.safe) || !self.enabled(c) || self.candidate(c).as_ref() != Some(&pair);
                !paused
            })?;
            // With the AppImage lock still held, retire only the superseded
            // version's receipt. The new receipt still points back to it.
            let _ = std::fs::remove_file(c.p.dir.join(self.receipt(&pair.before)));
            Ok(())
        });
        match result {
            Ok(()) => {
                let _st = c.lock();
                let mut state = self.lock();
                let consumed = dl.view().is_some_and(|d| {
                    d.state == FetchState::Ready && d.version == pair.next.version && d.sha256 == pair.next.file.sha256
                });
                state.pending = Some(pair.next);
                state.previous = None;
                state.failed = None;
                drop(state);
                if consumed {
                    dl.cancel();
                }
            }
            Err(_) if paused => {}
            Err(e) => {
                tracing::warn!("The AppImage update stopped ({e}).");
                self.lock().failed = Some((pair.next.file.sha256, uptime + Duration::from_secs(crate::autodl::RETRY)));
            }
        }
        true
    }
}
