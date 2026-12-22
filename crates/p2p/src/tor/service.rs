//! An onion service the host listens on, as a handle the transport and a
//! health watcher share: the transport takes its stream requests, the
//! watcher reads its state, probes it from outside and rebuilds it.
//!
//! Arti's onion service can degrade over hours while the process runs (one of
//! 6529's sentries on rc.1: "Too many preemptive onion service circuits
//! failed" 20 times in 14 hours, a descriptor upload and a rendezvous failed, then
//! clients got "Onion Service not found" until the service was restarted,
//! with the same keys). [`OnionService::rebuild`] launches it again on the
//! same Tor client and keys, in place: the address stays, the listener stays
//! open, and connections already up keep their circuits.
//! [`OnionService::probe`] connects to the service's own address through a
//! fresh circuit, the way a peer would: descriptor lookup, introduction,
//! rendezvous.

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use futures::stream::BoxStream;
use futures::StreamExt;
use libp2p::Multiaddr;
use safelog::DisplayRedacted;
use tor_hsservice::status::{Problem, State};
use tor_hsservice::{RunningOnionService, StreamRequest};

use super::storage::chain;
use super::{transport, OnionListen, Tor, TorError};
use crate::onion::onion3_multiaddr;
use crate::provisional;

/// The state of an onion service, as Arti reports it, or `Rebuilding`
/// between two launches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OnionState {
    /// Not running (shut down, or a rebuild that has not launched yet).
    Shutdown,
    /// Being rebuilt by [`OnionService::rebuild`].
    Rebuilding,
    /// Building introduction points and publishing its descriptor.
    Bootstrapping,
    /// Reachable: its introduction points are up and its descriptor
    /// published.
    Running,
    /// Reachable, with fewer good introduction points than it wants.
    DegradedReachable,
    /// Its descriptor did not reach every directory: unlikely to be found.
    DegradedUnreachable,
    /// Recovering from a lost introduction point or a failed upload:
    /// unlikely to be reachable.
    Recovering,
    /// Not working, and Arti has stopped expecting it to recover.
    Broken,
    /// A state this build does not know.
    Unknown,
}

impl OnionState {
    /// The state's name in a status: `RUNNING`, `RECOVERING`, ...
    pub fn as_str(self) -> &'static str {
        match self {
            OnionState::Shutdown => "SHUTDOWN",
            OnionState::Rebuilding => "REBUILDING",
            OnionState::Bootstrapping => "BOOTSTRAPPING",
            OnionState::Running => "RUNNING",
            OnionState::DegradedReachable => "DEGRADED_REACHABLE",
            OnionState::DegradedUnreachable => "DEGRADED_UNREACHABLE",
            OnionState::Recovering => "RECOVERING",
            OnionState::Broken => "BROKEN",
            OnionState::Unknown => "UNKNOWN",
        }
    }

    /// Whether Arti believes peers can reach the service.
    pub fn reachable(self) -> bool {
        matches!(self, OnionState::Running | OnionState::DegradedReachable)
    }
}

impl From<State> for OnionState {
    fn from(s: State) -> Self {
        match s {
            State::Shutdown => OnionState::Shutdown,
            State::Bootstrapping => OnionState::Bootstrapping,
            State::Running => OnionState::Running,
            State::DegradedReachable => OnionState::DegradedReachable,
            State::DegradedUnreachable => OnionState::DegradedUnreachable,
            State::Recovering => OnionState::Recovering,
            State::Broken => OnionState::Broken,
            _ => OnionState::Unknown,
        }
    }
}

/// What Arti says about an onion service now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OnionStatus {
    /// Its state.
    pub state: OnionState,
    /// Its most severe current problem, in words.
    pub problem: Option<String>,
    /// Its descriptor uploads fail (its most severe problem): told apart
    /// from a service that is up and can't be reached.
    pub upload_failing: bool,
}

fn problem_words(p: &Problem) -> String {
    match p {
        Problem::Runtime(e) => format!("the service failed: {e}"),
        Problem::DescriptorUpload(errs) => match errs.first() {
            Some(e) => format!("{} descriptor upload(s) failed: {}", errs.len(), chain(e)),
            None => "a descriptor upload failed".into(),
        },
        Problem::Ipt(errs) => match errs.first() {
            Some(e) => format!("{} introduction point(s) failed: {}", errs.len(), chain(e)),
            None => "an introduction point failed".into(),
        },
        _ => "a problem Arti does not name".into(),
    }
}

/// The running service and its stream of requests; `None` while a rebuild
/// is between the old service and the new one.
struct Launched {
    running: Arc<RunningOnionService>,
    requests: BoxStream<'static, StreamRequest>,
    /// The Tor client it runs on, by [`Tor::restarts`].
    client: u64,
}

struct Slot {
    launched: Option<Launched>,
    /// Launched at least once in this run.
    ever: bool,
    /// The transport's waker, woken when a rebuild hands it a new stream.
    waker: Option<Waker>,
    rebuilds: u32,
    rebuilding: bool,
    closed: bool,
}

struct Inner {
    tor: Tor,
    listen: OnionListen,
    addr: Multiaddr,
    host: String,
    slot: Mutex<Slot>,
    /// One rebuild at a time.
    rebuild: tokio::sync::Mutex<()>,
    /// Rendezvous requests still to drop unanswered (tests).
    drop_rendezvous: Arc<AtomicU32>,
}

/// An onion service of this host: its address, its state, a probe from
/// outside and a rebuild in place. Cheap to clone.
#[derive(Clone)]
pub struct OnionService {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for OnionService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OnionService").field("nickname", &self.inner.listen.nickname).finish_non_exhaustive()
    }
}

fn launch(tor: &Tor, listen: &OnionListen, drop_rendezvous: &Arc<AtomicU32>) -> Result<(Launched, String), TorError> {
    let config = transport::service_config(listen)?;
    // Arti reads the client's saved state when the first use builds its
    // circuit managers: a launch can be that first use (a home Bootstrap's
    // service at start), so an unreadable one is set aside here too, and
    // the client replaced. The service's own records are read next, and
    // set aside on their own (a tester's rc.12 looped on one). Each once a
    // run, so at most twice here.
    // The client and its generation read together: a new proxy replacing
    // the client between the two would leave the service on the old one,
    // marked as on the new. The client goes before a recovery: one set
    // aside must be free to go, with its state lock.
    let try_on = |tor: &Tor| {
        let (on, client) = tor.base();
        (on, client.launch_onion_service(config.clone()))
    };
    let (generation, first) = try_on(tor);
    let (mut on, mut launched) = (generation, first);
    for _ in 0..2 {
        match &launched {
            Err(e) if tor.recover_service_state(&listen.nickname, e) || tor.recover_state(generation, e) => {
                (on, launched) = try_on(tor);
            }
            _ => break,
        }
    }
    // Arti's line leaves out the file it couldn't read: the whole chain.
    let (running, rend_requests) = launched
        .map_err(|e| {
            if super::storage::service_state_held(&e) {
                TorError::OnionServiceHeld(chain(&e))
            } else {
                TorError::OnionService(chain(&e))
            }
        })?
        .ok_or_else(|| TorError::OnionService("service disabled in configuration".into()))?;
    let hsid = running.onion_address().ok_or_else(|| TorError::OnionService("no onion address".into()))?;
    let host = hsid.display_unredacted().to_string();
    // A client's introduction this host drops unanswered never gets its
    // rendezvous: the client waits for it (tests, `drop_next_rendezvous`).
    let drop_rendezvous = drop_rendezvous.clone();
    let rend_requests = rend_requests.filter(move |_| {
        let dropped = drop_rendezvous.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1)).is_ok();
        if dropped {
            tracing::debug!("onion service: a rendezvous request dropped unanswered (test)");
        }
        futures::future::ready(!dropped)
    });
    let requests = tor_hsservice::handle_rend_requests(rend_requests).boxed();
    Ok((Launched { running, requests, client: on }, host))
}

/// The address of the service `listen` names, from its key in Arti's
/// keystore (made there now if it has none), without launching it.
fn address_of(tor: &Tor, listen: &OnionListen) -> Result<String, TorError> {
    let config = transport::service_config(listen)?;
    let arti = tor.settings().arti_config()?;
    let svc = arti_client::TorClient::<super::TorRuntime>::create_onion_service(&arti, config)
        .map_err(|e| TorError::OnionService(chain(&e)))?;
    let hsid = svc
        .generate_identity_key(tor_keymgr::KeystoreSelector::Primary)
        .map_err(|e| TorError::OnionService(chain(&e)))?;
    let host = hsid.display_unredacted().to_string();
    Ok(host)
}

impl OnionService {
    /// Launch the service `listen` describes on `tor`. Its key is kept in
    /// Arti's keystore under `listen.nickname`, so the address survives
    /// restarts and rebuilds.
    ///
    /// The last service under the same name in this process (its host
    /// rebuilt: "without Tor" and back, a chain switch) may still hold its
    /// state: Arti lets go of a closed service's only once its tasks end,
    /// and they wait for Tor's directory first. Then the service starts
    /// down, under the address its key gives, and its watcher launches it
    /// once Tor connects ([`OnionService::stopped`]).
    ///
    /// Before Tor is ready the service starts down too (its key made in the
    /// keystore if it has none), and its watcher launches it at Tor's first
    /// READY: launched on a client that never connects (a network that
    /// needs a proxy), it would hold its state for the rest of the run once
    /// a new proxy replaced the client.
    pub(crate) fn launch(tor: &Tor, listen: &OnionListen) -> Result<Self, TorError> {
        let drop_rendezvous = Arc::new(AtomicU32::new(0));
        let deferred = if tor.is_ready() { None } else { address_of(tor, listen).ok() };
        let tried = match deferred {
            Some(host) => {
                tracing::debug!("onion: Tor is not connected yet; the service is launched once it is");
                Ok((None, host))
            }
            None => launch(tor, listen, &drop_rendezvous).map(|(l, host)| (Some(l), host)),
        };
        let (launched, host) = match tried {
            Ok(up) => up,
            Err(TorError::OnionServiceHeld(why)) => {
                let host = address_of(tor, listen)?;
                tracing::info!(
                    "onion: the last service under this name still holds its state ({why}); it is launched once \
                     Tor lets go of it"
                );
                (None, host)
            }
            Err(e) => return Err(e),
        };
        let addr = onion3_multiaddr(&host, listen.port)
            .ok_or_else(|| TorError::OnionService(format!("unexpected onion address form ({} chars)", host.len())))?;
        Ok(Self {
            inner: Arc::new(Inner {
                tor: tor.clone(),
                listen: listen.clone(),
                addr,
                host,
                slot: Mutex::new(Slot {
                    ever: launched.is_some(),
                    launched,
                    waker: None,
                    rebuilds: 0,
                    rebuilding: false,
                    closed: false,
                }),
                rebuild: tokio::sync::Mutex::new(()),
                drop_rendezvous,
            }),
        })
    }

    /// Drop the next `n` rendezvous requests unanswered, as a service whose
    /// rendezvous circuit cannot be built would (tests: the client's
    /// attempt waits for a rendezvous that never comes).
    #[doc(hidden)]
    pub fn drop_next_rendezvous(&self, n: u32) {
        self.inner.drop_rendezvous.store(n, Ordering::Relaxed);
    }

    fn slot(&self) -> std::sync::MutexGuard<'_, Slot> {
        self.inner.slot.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// The service's address, `/onion3/<address>:<port>`.
    pub fn address(&self) -> &Multiaddr {
        &self.inner.addr
    }

    /// The virtual port peers dial.
    pub fn port(&self) -> u16 {
        self.inner.listen.port
    }

    /// The Tor client it runs on ([`Tor::restart`] replaces the Arti client
    /// under it; [`OnionService::rebuild`] then moves the service there).
    pub fn tor(&self) -> &Tor {
        &self.inner.tor
    }

    /// Times the service was rebuilt since this process started it.
    pub fn rebuilds(&self) -> u32 {
        self.slot().rebuilds
    }

    /// Whether the service is down with nothing under way to bring it back:
    /// it stopped by itself, or a rebuild could not launch it.
    pub fn stopped(&self) -> bool {
        let slot = self.slot();
        slot.ever && slot.launched.is_none() && !slot.rebuilding && !slot.closed
    }

    /// Whether the service waits for its first launch in this run (it
    /// started down: Tor not connected yet, or the last service under the
    /// name still held its state): [`OnionService::rebuild`] launches it.
    pub fn waiting(&self) -> bool {
        let slot = self.slot();
        !slot.ever && slot.launched.is_none() && !slot.rebuilding && !slot.closed
    }

    /// Whether the service was shut down for good, with its host: a
    /// watcher stops, where a stopped one is launched again
    /// ([`OnionService::stopped`]).
    pub fn closed(&self) -> bool {
        self.slot().closed
    }

    /// What Arti says about the service now.
    pub fn status(&self) -> OnionStatus {
        let slot = self.slot();
        match &slot.launched {
            Some(l) => {
                let s = l.running.status();
                let problem = s.current_problem();
                OnionStatus {
                    state: s.state().into(),
                    upload_failing: matches!(problem, Some(Problem::DescriptorUpload(_))),
                    problem: problem.map(problem_words),
                }
            }
            None if slot.rebuilding => {
                OnionStatus { state: OnionState::Rebuilding, problem: None, upload_failing: false }
            }
            None => OnionStatus { state: OnionState::Shutdown, problem: None, upload_failing: false },
        }
    }

    /// Whether the service runs on the Tor client's current Arti client. A
    /// new proxy replaces it ([`Tor::replace`]): the service still runs on
    /// the old one until [`OnionService::rebuild`] launches it on the new
    /// one. True while it is not launched.
    pub fn on_current_client(&self) -> bool {
        self.slot().launched.as_ref().is_none_or(|l| l.client == self.inner.tor.restarts())
    }

    /// Launch the service again, with the same keys, on the Tor client's
    /// current Arti client (a new one after [`Tor::restart`]): the old one
    /// stops publishing and taking introductions, then the new one starts,
    /// once Arti has let go of the old one's state (it does so as the old
    /// one's tasks end). The address and the listener stay; connections
    /// already up keep their circuits.
    ///
    /// # Errors
    ///
    /// The new service could not be launched within
    /// [`provisional::ONION_REBUILD_WAIT`], or came up with another address
    /// (its key was not found). The service is then down: call again.
    pub async fn rebuild(&self) -> Result<(), TorError> {
        let _one = self.inner.rebuild.lock().await;
        let old = {
            let mut slot = self.slot();
            if slot.closed {
                return Err(TorError::OnionService("the service was shut down".into()));
            }
            slot.rebuilding = true;
            slot.launched.take()
        };
        drop(old);
        let started = Instant::now();
        let result = loop {
            match launch(&self.inner.tor, &self.inner.listen, &self.inner.drop_rendezvous) {
                Ok((l, host)) if host == self.inner.host => break Ok(l),
                Ok(_) => break Err(TorError::OnionService("the rebuilt service has another address".into())),
                // Arti lets go of the old service's state directory as its
                // tasks end, in the background.
                // Closed meanwhile (its host stopped): no more launches of a
                // service a new host may be launching.
                Err(_) if self.slot().closed => {
                    break Err(TorError::OnionService("the service was shut down".into()));
                }
                Err(e) if started.elapsed() < provisional::ONION_REBUILD_WAIT => {
                    tracing::debug!("onion service rebuild: {e}; trying again");
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                Err(e) => break Err(e),
            }
        };
        let mut slot = self.slot();
        slot.rebuilding = false;
        let launched = result?;
        if slot.closed {
            return Err(TorError::OnionService("the service was shut down".into()));
        }
        slot.launched = Some(launched);
        // The first launch in this run is no rebuild.
        if std::mem::replace(&mut slot.ever, true) {
            slot.rebuilds += 1;
        }
        if let Some(w) = slot.waker.take() {
            w.wake();
        }
        Ok(())
    }

    /// Connect to the service's own address as a peer would, through a
    /// circuit of its own (descriptor lookup, introduction, rendezvous), on
    /// [`provisional::ONION_PROBE_PORT`], where the transport answers and
    /// hangs up at once. Returns how long it took.
    ///
    /// # Errors
    ///
    /// No connection within `within`, or Arti's error.
    pub async fn probe(&self, within: Duration) -> Result<Duration, TorError> {
        let started = Instant::now();
        let client = self.inner.tor.client();
        let target = (self.inner.host.as_str(), provisional::ONION_PROBE_PORT);
        let prefs = transport::fresh_circuit();
        let connect = client.connect_with_prefs(target, &prefs);
        match tokio::time::timeout(within, connect).await {
            Ok(Ok(stream)) => {
                drop(stream);
                Ok(started.elapsed())
            }
            Ok(Err(e)) => Err(TorError::Arti(e)),
            Err(_) => Err(TorError::OnionService(format!("no connection within {} s", within.as_secs()))),
        }
    }

    /// The next stream request, for the transport. `Pending` (not the end)
    /// while a rebuild is under way.
    pub(crate) fn poll_request(&self, cx: &mut Context<'_>) -> Poll<Option<StreamRequest>> {
        let mut slot = self.slot();
        if slot.closed {
            return Poll::Ready(None);
        }
        slot.waker = Some(cx.waker().clone());
        let Some(l) = slot.launched.as_mut() else { return Poll::Pending };
        match l.requests.poll_next_unpin(cx) {
            Poll::Ready(Some(r)) => Poll::Ready(Some(r)),
            // The stream ended: the service stopped by itself. The watcher
            // rebuilds it; until then nothing comes.
            Poll::Ready(None) => {
                tracing::warn!(nickname = %self.inner.listen.nickname, "the onion service stopped");
                slot.launched = None;
                Poll::Pending
            }
            Poll::Pending => Poll::Pending,
        }
    }

    /// Stop the service for good: the listener ends. Its host does this
    /// when it stops; a host's task ended before it could leaves it to the
    /// caller.
    pub fn close(&self) {
        let mut slot = self.slot();
        slot.closed = true;
        slot.launched = None;
        if let Some(w) = slot.waker.take() {
            w.wake();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::*;
    use crate::tor::{storage, TorSettings};

    const NICK: &str = "validator-p2p";

    fn offline(name: &str) -> (TorSettings, PathBuf) {
        let dir = std::env::temp_dir().join(format!("p2p-onion-state-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let mut s = TorSettings::in_dir(dir.join("tor"));
        // A closed loopback port: nothing leaves this machine.
        s.bridges = vec!["127.0.0.1:1 0123456789ABCDEF0123456789ABCDEF01234567".into()];
        s.trust_all_file_permissions = true;
        (s, dir)
    }

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap()
    }

    fn unreadable_folders(tor: &Path) -> Vec<PathBuf> {
        let mut v: Vec<PathBuf> = std::fs::read_dir(tor)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("state-unreadable-")))
            .collect();
        v.sort();
        v
    }

    /// The service's address, as a first start (offline, before Tor
    /// connects) gives it: from its key, made in the keystore then. Not a
    /// launch: Tor never connects here.
    fn first_launch(s: &TorSettings, listen: &OnionListen) -> String {
        let rt = runtime();
        rt.block_on(async {
            let tor = Tor::new(s).unwrap();
            let first = OnionService::launch(&tor, listen).expect("a first launch makes the key");
            let host = first.inner.host.clone();
            first.close();
            host
        })
    }

    /// One of the service's own records as a power cut can leave it on
    /// Windows: zeros.
    fn damage(s: &TorSettings, file: &str) {
        let records = s.state_dir.join("hss").join(NICK);
        std::fs::create_dir_all(&records).unwrap();
        std::fs::write(records.join(file), [0u8; 512]).unwrap();
    }

    /// A Windows tester on rc.12: one of the onion service's own records
    /// (`hss/<nickname>/ipts.json` or `iptpub.json`, its introduction
    /// points) unreadable. Arti refused the service at every start
    /// ("corrupted data in persistent state: Unable to launch onion
    /// service"); the validator set Tor's guard records aside instead,
    /// replaced the client, failed the same way and stopped: a loop. Now
    /// the service's records are set aside and it starts fresh on the same
    /// client, under the same address; the guard records stay, and the
    /// error names the file.
    #[test]
    fn a_service_whose_own_records_are_unreadable_starts_fresh_under_its_address() {
        for file in ["ipts.json", "iptpub.json"] {
            let (s, dir) = offline(file.trim_end_matches(".json"));
            let listen = OnionListen::open(NICK, 6529);
            let host = first_launch(&s, &listen);
            damage(&s, file);
            let guards = s.state_dir.join("state");
            std::fs::create_dir_all(&guards).unwrap();
            std::fs::write(guards.join("sentinel.json"), "{}").unwrap();

            let rt = runtime();
            rt.block_on(async {
                let tor = Tor::new(&s).unwrap();
                let Err(e) = tor.client().launch_onion_service(transport::service_config(&listen).unwrap()) else {
                    panic!("{file}: Arti launched over the damaged record");
                };
                assert!(e.to_string().contains("corrupted data in persistent state"), "{file}: {e}");
                assert!(storage::service_state_unreadable(&e) && storage::service_failed(&e), "{file}: {e}");
                assert!(!tor.recover_state(0, &e), "{file}: not the guard records' doing");
                let line = storage::chain(&e);
                assert!(line.contains(file) && line.contains(NICK), "{file}: the line names the file: {line}");
                assert_eq!(line.matches("Unable to launch onion service").count(), 1, "{line}");

                // Tor isn't connected: the service starts down, and its
                // watcher's launch (a rebuild) is the one that meets the
                // damaged record.
                let service = OnionService::launch(&tor, &listen).unwrap_or_else(|e| panic!("{file}: {e}"));
                assert!(service.waiting());
                service.rebuild().await.unwrap_or_else(|e| panic!("{file}: {e}"));
                assert_eq!(service.inner.host, host, "{file}: the address stays");
                assert_eq!(tor.restarts(), 0, "{file}: the same client");
                assert!(guards.join("sentinel.json").is_file(), "{file}: the guard records stay");
                let aside = unreadable_folders(&dir.join("tor"));
                assert_eq!(aside.len(), 1, "{file}: {aside:?}");
                let kept = aside[0].join("hss").join(NICK).join(file);
                assert_eq!(std::fs::read(kept).unwrap(), [0u8; 512], "{file}: kept as it was");
                let notice = tor.state_set_aside().expect("the page's notice");
                assert_eq!(notice.folder, aside[0]);
                assert!(notice.files >= 1, "{notice:?}");
                service.close();
                // Once a run: the same error again is returned as it is,
                // and nothing more is moved.
                assert!(!tor.recover_service_state(NICK, &e), "{file}: once a run");
                assert_eq!(unreadable_folders(&dir.join("tor")).len(), 1);
            });
            drop(rt);
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// A closed service lets go of its state only once its tasks end, and
    /// they wait for Tor's directory first: offline, never. A new service
    /// under the same name in the process (a host rebuilt for "without Tor"
    /// and back, a chain switch) then starts down, under the address its
    /// key gives, for its watcher to launch once Tor connects; it never
    /// fails the host's start.
    #[test]
    fn a_service_whose_last_one_holds_its_state_starts_down_under_its_address() {
        let (s, dir) = offline("held");
        let listen = OnionListen::open(NICK, 6529);
        let rt = runtime();
        rt.block_on(async {
            let tor = Tor::new(&s).unwrap();
            // Launched by its watcher (Tor not connected, it starts down).
            let first = OnionService::launch(&tor, &listen).unwrap();
            assert!(first.waiting());
            first.rebuild().await.unwrap();
            assert!(!first.waiting() && !first.stopped());
            first.close();
            // Arti refuses a launch under the name: held, not failed.
            let held = launch(&tor, &listen, &Arc::new(AtomicU32::new(0)));
            assert!(matches!(held, Err(TorError::OnionServiceHeld(_))), "{:?}", held.err());
            let again = OnionService::launch(&tor, &listen).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(again.inner.host, first.inner.host, "the same address, from the key");
            assert!(again.waiting(), "down until Tor lets go of the last one");
            assert_eq!(again.status().state, OnionState::Shutdown);
            again.close();
        });
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Before Tor is ready, a service whose key exists starts down and
    /// leaves Arti alone: a new proxy replacing the client then finds no
    /// service holding its state, and the watcher launches it on the new
    /// client once it connects.
    #[test]
    fn before_tor_connects_a_known_service_starts_down_and_holds_nothing() {
        let (s, dir) = offline("deferred");
        let listen = OnionListen::open(NICK, 6529);
        let host = first_launch(&s, &listen);
        let rt = runtime();
        rt.block_on(async {
            let tor = Tor::new(&s).unwrap();
            assert!(!tor.is_ready());
            let service = OnionService::launch(&tor, &listen).unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(service.inner.host, host, "its address, from its key");
            assert!(service.waiting(), "down until Tor connects");
            let lock = s.state_dir.join("hss").join(format!("{NICK}.lock"));
            let free = || std::fs::OpenOptions::new().write(true).open(&lock).map_or(true, |f| f.try_lock().is_ok());
            assert!(free(), "nothing holds its state");
            // A new proxy: a new client; still nothing held.
            let proxied = TorSettings { outbound_proxy: Some("socks5://127.0.0.1:1".into()), ..tor.settings() };
            tor.replace(&proxied).unwrap();
            assert!(free());
            service.close();
        });
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A fresh install whose first Tor connection needs a new proxy: its
    /// service's key is made without launching it, and the service waits
    /// for Tor, holding nothing a new client would need. Its address stays
    /// the one the key gives at the next start.
    #[test]
    fn a_fresh_install_makes_its_key_and_waits_for_tor() {
        let (s, dir) = offline("fresh");
        let listen = OnionListen::open(NICK, 6529);
        let rt = runtime();
        let host = rt.block_on(async {
            let tor = Tor::new(&s).unwrap();
            let key = s.state_dir.join("keystore").join("hss").join(NICK);
            assert!(!key.exists(), "a fresh install");
            let service = OnionService::launch(&tor, &listen).unwrap_or_else(|e| panic!("{e}"));
            assert!(service.waiting(), "not launched before Tor connects");
            assert!(key.is_dir(), "its key made in the keystore");
            let lock = s.state_dir.join("hss").join(format!("{NICK}.lock"));
            let free = || std::fs::OpenOptions::new().write(true).open(&lock).map_or(true, |f| f.try_lock().is_ok());
            assert!(free());
            let proxied = TorSettings { outbound_proxy: Some("socks5://127.0.0.1:1".into()), ..tor.settings() };
            tor.replace(&proxied).unwrap();
            assert!(free(), "nothing held across the new proxy");
            service.close();
            service.inner.host.clone()
        });
        drop(rt);
        // The next start reads the same key; its watcher launches the
        // service under it (a rebuild does here).
        assert_eq!(first_launch(&s, &listen), host, "the same address at the next start");
        let rt = runtime();
        rt.block_on(async {
            let tor = Tor::new(&s).unwrap();
            let next = OnionService::launch(&tor, &listen).unwrap();
            next.rebuild().await.unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(next.inner.host, host, "launched under the address its key gave");
            next.close();
        });
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A launch that fails on the client's own guard records (the launch is
    /// its first use) still starts a fresh client, and a service record
    /// unreadable as well is set aside next, in the same folder: the
    /// service launches.
    #[test]
    fn a_launch_over_both_unreadable_states_recovers_both_in_one_folder() {
        // With a bridge: Arti takes one only in a client that holds the
        // state lock, which the client set aside held as the fresh one was
        // made.
        let (s, dir) = offline("both");
        let listen = OnionListen::open(NICK, 6529);
        let host = first_launch(&s, &listen);
        damage(&s, "ipts.json");
        let guards = s.state_dir.join("state");
        std::fs::create_dir_all(&guards).unwrap();
        std::fs::write(guards.join("guards.json"), [0u8; 512]).unwrap();
        let rt = runtime();
        rt.block_on(async {
            let tor = Tor::new(&s).unwrap();
            let service = OnionService::launch(&tor, &listen).unwrap_or_else(|e| panic!("{e}"));
            assert!(service.waiting(), "Tor isn't connected: down until its watcher launches it");
            service.rebuild().await.unwrap_or_else(|e| panic!("{e}"));
            assert_eq!(service.inner.host, host, "the address stays");
            assert_eq!(tor.restarts(), 2, "a fresh client for the guard records, then one with the state lock");
            let aside = unreadable_folders(&dir.join("tor"));
            assert_eq!(aside.len(), 1, "{aside:?}");
            assert!(aside[0].join("guards.json").is_file());
            assert!(aside[0].join("hss").join(NICK).join("ipts.json").is_file());
            service.close();
        });
        drop(rt);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
