//! `tor.use`: what Tor is doing for this computer now, one value for every
//! screen and for `validator status` (inventory D3).

use crate::status::TorView;
use serde::{Deserialize, Serialize};

/// What Tor is doing for this computer now.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TorUse {
    /// Tor is off in the settings (or a data-center machine whose Tor
    /// watcher doesn't run): peers and servers see this computer's address.
    Off,
    /// Tor is on, and the holder chose to connect without it on the network
    /// the computer is on now (B119). Never by itself.
    OffHere,
    /// No internet connection: Tor waits for one.
    Offline,
    /// The network wants a browser sign-in first: Tor waits for it.
    Portal,
    /// Tor goes through the holder's proxy (`tor.proxy_url`), and the proxy
    /// refuses the connection or doesn't answer: the program that runs it
    /// may be closed. The holder can act (open it, or stop using it).
    ProxyDown,
    /// Tor didn't connect in time at the start, so peers go through the
    /// relays in `p2p.relays`, which see this computer's address; until it
    /// restarts.
    Relays,
    /// Tor is starting or trying a way in, within its first 90 s.
    Connecting,
    /// No way in has connected for 90 s or more; Tor keeps trying.
    Blocked,
    /// Every way in has failed: a round of the bridge ladder ended (Tor
    /// starts another at `tor.next_try_unix`), or the one way there is, such
    /// as the holder's own bridges, keeps failing. The holder can act.
    Failed,
    /// Tor was connected on this network and stopped carrying traffic.
    Lost,
    /// Tor carries this computer's traffic now (by `tor.via`), or, at home,
    /// peers are connected through it while its way-in check fails
    /// ([`tor_use_with_peers`]).
    Ready,
}

/// The values under which Tor carries traffic now: the only ones where a
/// screen says something goes "through Tor".
pub const CARRIES: [TorUse; 1] = [TorUse::Ready];
/// The values under which Tor is this computer's way out and isn't getting
/// through: what a test of `tor.state == "BLOCKED"` meant before `tor.use`,
/// apart from relay fallback, where the peers do get through.
pub const STUCK: [TorUse; 6] =
    [TorUse::Blocked, TorUse::Failed, TorUse::Lost, TorUse::Offline, TorUse::Portal, TorUse::ProxyDown];
/// The values under which the holder can do something: every way failed,
/// no internet, a sign-in page, or a proxy that doesn't answer.
pub const HOLDER_CAN_ACT: [TorUse; 4] = [TorUse::Failed, TorUse::Offline, TorUse::Portal, TorUse::ProxyDown];

impl TorUse {
    /// Tor carries traffic now ([`CARRIES`]).
    pub fn carries(self) -> bool {
        CARRIES.contains(&self)
    }
    /// Tor is on but not getting through ([`STUCK`]).
    pub fn stuck(self) -> bool {
        STUCK.contains(&self)
    }
    /// The holder can do something about it ([`HOLDER_CAN_ACT`]).
    pub fn holder_can_act(self) -> bool {
        HOLDER_CAN_ACT.contains(&self)
    }
    /// Tor is this computer's way out on this network, connected or not:
    /// words about the setting, never about traffic now. Not while peers go
    /// through the configured relays.
    pub fn is_the_way(self) -> bool {
        !matches!(self, TorUse::Off | TorUse::OffHere | TorUse::Relays)
    }
}

/// `tor.use` from the Tor view and the machine's mode (`home` or `rack`).
/// First match wins; every input gets a value.
pub fn tor_use(t: &TorView, mode: &str) -> TorUse {
    if !t.enabled {
        return TorUse::Off;
    }
    if t.without_tor_here == Some(true) {
        return TorUse::OffHere;
    }
    // A data-center machine may turn Tor on for its Ethereum calls; its
    // peer-to-peer Tor watcher doesn't run there, so the state stays OFF.
    if mode == "rack" && matches!(t.state.as_str(), "OFF" | "") {
        return TorUse::Off;
    }
    // The relays carry the peers for the rest of the run, even if Tor
    // connects later.
    if t.relays_fallback == Some(true) {
        return TorUse::Relays;
    }
    if t.state == "READY" {
        return TorUse::Ready;
    }
    // Through a proxy that doesn't answer, nothing gets out: the first
    // thing to fix (the node checks it only while Tor isn't ready).
    if t.proxy_answers == Some(false) {
        return TorUse::ProxyDown;
    }
    match t.network_state.as_deref() {
        Some("OFFLINE") => return TorUse::Offline,
        Some("PORTAL") => return TorUse::Portal,
        _ => {}
    }
    if t.lost_since_unix.is_some() {
        return TorUse::Lost;
    }
    if t.state == "BLOCKED" {
        let all_failed = !t.attempts.is_empty() && t.attempts.iter().all(|a| a.state == "failed");
        return if all_failed { TorUse::Failed } else { TorUse::Blocked };
    }
    TorUse::Connecting
}

/// `tor.use` as the node serves it ([`super::fill`]): [`tor_use`] on Tor's
/// own state, then the peers. At home every peer connection goes through
/// Tor, so while one is connected Tor carries this computer's traffic, even
/// when the check of the current way in has failed: after a wake, a
/// network change or a new client the check starts again, and the
/// connections opened before keep carrying the votes meanwhile. Three
/// testers saw "Blocked" next to "All good" that way. So at home, with
/// peers connected, `BLOCKED` and `FAILED` read `READY`; a round's first
/// 90 s still read `CONNECTING`. Older nodes served [`tor_use`] alone, the
/// rule the Lean model and the shared vectors check.
pub fn tor_use_with_peers(t: &TorView, mode: &str, peers: u32) -> TorUse {
    let u = tor_use(t, mode);
    if mode == "home" && peers > 0 && matches!(u, TorUse::Blocked | TorUse::Failed) {
        return TorUse::Ready;
    }
    u
}
