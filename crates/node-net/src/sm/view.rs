//! The status fields the connect machine owns, from its state alone: the
//! only writer of `tor.*` and of Tor's entries in `net.warnings`
//! (inventory C1, B140). Nothing is set beside the state, and nothing is
//! parsed back from text.

use serde::{Deserialize, Serialize};

use node_api::status::{TorAttempt, TorState, TOR_TIMEOUT, WAY_RELAYS};

use super::connect::{host_of, Cfg, Connect, Host, Mode, NetFail, Stuck};
use super::ladder::{judge, Phase, RowState, TorS};

/// Tor's warning once every way it tried failed (the ladder); its words
/// live in node-api, where the node reads them back.
pub const LADDER_WARNING: &str = node_api::status::TOR_LADDER_WARNING;
/// Tor's warning while blocked with the holder's own bridges.
pub const PLAIN_WARNING: &str = node_api::status::TOR_PLAIN_WARNING;

/// What the status says of getting connected.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct View {
    /// `tor.state`.
    pub state: TorState,
    /// `tor.progress`: Arti's progress text.
    pub progress: Option<String>,
    /// `tor.since_unix`: when this spell without a connection began.
    pub since_unix: Option<u64>,
    /// `tor.percent`, while not `READY`.
    pub percent: Option<u8>,
    /// `tor.reason`, while `BLOCKED`.
    pub reason: Option<String>,
    /// `tor.detail`: what holds Arti up, while not `READY`.
    pub detail: Option<String>,
    /// `tor.attempts`.
    pub attempts: Vec<TorAttempt>,
    /// `tor.via`, while `READY`.
    pub via: Option<String>,
    /// `tor.network_state`: `OFFLINE` or `PORTAL`.
    pub network_state: Option<String>,
    /// `tor.next_try_unix`.
    pub next_try_unix: Option<u64>,
    /// `tor.without_tor_here`.
    pub without_tor_here: Option<bool>,
    /// `tor.lost_since_unix`.
    pub lost_since_unix: Option<u64>,
    /// `tor.relays_fallback`.
    pub relays_fallback: Option<bool>,
    /// `tor.proxy_url`: the proxy Tor goes through.
    pub proxy: Option<String>,
    /// `tor.proxy_answers`, while Tor goes through a proxy and is not
    /// ready.
    pub proxy_answers: Option<bool>,
    /// Tor's entries in `net.warnings`.
    pub warnings: Vec<String>,
    /// The page offers "Connect without Tor on this network": `BLOCKED`,
    /// and not during a loss after `READY`.
    pub offer: bool,
    /// The command would be accepted now.
    pub accepts: bool,
    /// The host the network should run.
    pub host: Option<Host>,
    /// The network waits for the relay fallback's answer.
    pub fallback_pending: bool,
}

impl Default for View {
    fn default() -> Self {
        View {
            state: TorState::Off,
            progress: None,
            since_unix: None,
            percent: None,
            reason: None,
            detail: None,
            attempts: vec![],
            via: None,
            network_state: None,
            next_try_unix: None,
            without_tor_here: None,
            lost_since_unix: None,
            relays_fallback: None,
            proxy: None,
            proxy_answers: None,
            warnings: vec![],
            offer: false,
            accepts: false,
            host: None,
            fallback_pending: false,
        }
    }
}

/// A loss after `READY` the status shows: under way, not `READY` again.
pub fn lost_shown(t: &TorS) -> Option<u64> {
    t.lost.filter(|_| !matches!(t.round.phase, Phase::Ready { .. }))
}

/// Tor's state as the status says it, while using Tor.
pub fn shown(cfg: &Cfg, t: &TorS, now: u64) -> TorState {
    if matches!(t.round.phase, Phase::Ready { .. }) {
        return TorState::Ready;
    }
    if let Some(l) = lost_shown(t) {
        return if now.saturating_sub(l) < cfg.timers.blocked_after {
            TorState::Bootstrapping
        } else {
            TorState::Blocked
        };
    }
    if t.failed_here {
        TorState::Blocked
    } else {
        TorState::Bootstrapping
    }
}

/// Whether "Connect without Tor on this network" is accepted while using
/// Tor: Arti not ready, and blocked or a loss under way (coordinator, 7
/// November: during a loss the holder's command is honoured at once).
pub fn accepts(cfg: &Cfg, t: &TorS, now: u64) -> bool {
    cfg.book
        && !matches!(t.round.phase, Phase::Ready { .. })
        && (shown(cfg, t, now) == TorState::Blocked || lost_shown(t).is_some())
}

fn stuck_word(s: Stuck) -> &'static str {
    match s {
        Stuck::Offline => "OFFLINE",
        Stuck::Filtering => "FILTERING",
        Stuck::Clock => "CLOCK",
        Stuck::Other => "OTHER",
    }
}

fn net_word(n: NetFail) -> Option<String> {
    match n {
        NetFail::Offline => Some("OFFLINE".into()),
        NetFail::Portal => Some("PORTAL".into()),
        NetFail::TimedOut => None,
    }
}

/// The status of `c` at `now`.
pub fn view(cfg: &Cfg, c: &Connect, now: u64) -> View {
    let unix = |t: u64| c.unix0.saturating_add(t);
    let mut v = View { host: host_of(&c.mode), fallback_pending: c.fallback.is_some(), ..View::default() };
    let saving = matches!(c.mode, Mode::Saving { .. });
    let mut m = &c.mode;
    while let Mode::Saving { back, .. } = m {
        m = back;
    }
    match m {
        Mode::Init | Mode::Off | Mode::Saving { .. } => {}
        Mode::Direct { .. } => v.without_tor_here = cfg.book.then_some(true),
        Mode::Relays { tor, .. } => {
            v.state = TorState::Blocked;
            v.reason = Some(TOR_TIMEOUT.into());
            v.attempts = vec![TorAttempt {
                way: WAY_RELAYS.into(),
                state: RowState::Failed.as_str().into(),
                reason: Some(TOR_TIMEOUT.into()),
                since_unix: Some(unix(tor.since)),
                detail: Some("no connection within the time allowed".into()),
                ..TorAttempt::default()
            }];
            v.without_tor_here = cfg.book.then_some(false);
            v.relays_fallback = Some(true);
            v.warnings = vec![super::connect::relays_warning()];
            v.offer = cfg.book;
            v.accepts = cfg.book && !saving;
        }
        Mode::Tor(t) if !cfg.shows => {
            let _ = t;
        }
        Mode::Tor(t) => tor_view(cfg, t, now, &mut v, unix),
    }
    if saving {
        v.accepts = false;
    }
    if cfg.tor {
        v.proxy = c.proxy.clone();
        // The shell's own rule for checking it (`proxy_to_check`).
        let unready = match m {
            Mode::Relays { tor: t, .. } | Mode::Tor(t) => !matches!(t.round.phase, Phase::Ready { .. }),
            _ => false,
        };
        v.proxy_answers = c.proxy_answers.filter(|_| unready && c.proxy.is_some());
    }
    v
}

fn tor_view(cfg: &Cfg, t: &TorS, now: u64, v: &mut View, unix: impl Fn(u64) -> u64) {
    let state = shown(cfg, t, now);
    let ready = state == TorState::Ready;
    let plain = cfg.ladder.is_none();
    v.state = state;
    v.progress = Some(t.arti.progress.clone());
    v.since_unix = Some(unix(t.since));
    if !ready {
        v.percent = Some(t.arti.pct);
        v.detail = Some(t.arti.blockage.as_ref().map_or_else(|| t.arti.progress.clone(), |b| b.words.clone()));
    }
    if state == TorState::Blocked {
        let first_failed = t.round.rows.iter().find(|r| r.state == RowState::Failed).and_then(|r| r.reason.clone());
        v.reason = Some(if plain || lost_shown(t).is_some() {
            judge(t.arti.blockage.as_ref()).0.to_string()
        } else {
            first_failed.unwrap_or_else(|| TOR_TIMEOUT.into())
        });
    }
    v.attempts = t
        .round
        .rows
        .iter()
        .map(|r| {
            if plain {
                return TorAttempt {
                    way: r.way.clone(),
                    state: r.state.as_str().into(),
                    reason: (r.state == RowState::Failed).then(|| r.reason.clone()).flatten(),
                    since_unix: Some(unix(t.since)),
                    ..TorAttempt::default()
                };
            }
            TorAttempt {
                way: r.way.clone(),
                state: r.state.as_str().into(),
                reason: r.reason.clone(),
                since_unix: r.since.map(&unix),
                ended_unix: r.ended.map(&unix),
                detail: r.detail.clone(),
                remembered: r.remembered,
                tried: r.tried,
                answered: r.answered,
                percent: (r.state != RowState::Waiting).then_some(r.percent),
                stuck: r.stuck.map(|s| stuck_word(s).to_string()),
            }
        })
        .collect();
    if let Phase::Ready { via, .. } = &t.round.phase {
        v.via = Some(via.clone());
    }
    v.network_state = t.round.network.and_then(net_word);
    v.next_try_unix = t.round.next_try.map(&unix);
    v.without_tor_here = cfg.book.then_some(false);
    v.lost_since_unix = lost_shown(t).map(&unix);
    if state == TorState::Blocked {
        if plain {
            v.warnings.push(PLAIN_WARNING.into());
        } else if t.all_failed_here {
            v.warnings.push(LADDER_WARNING.into());
        }
    }
    v.offer = cfg.book && state == TorState::Blocked && lost_shown(t).is_none();
    v.accepts = accepts(cfg, t, now);
}
