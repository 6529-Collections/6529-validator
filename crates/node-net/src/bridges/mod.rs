//! The bridge ladder (B119): when a network blocks Tor's relays, the node
//! tries Tor's bridges by itself, through the lyrebird every release ships,
//! and says how each try went.
//!
//! | Module | Contents |
//! | --- | --- |
//! | here | The built-in bridge list ([`built_in`], `bridges.json`), the plan ([`Plan`]), the Tor client and lyrebird as the ladder uses them ([`TorDoor`]), [`spawn`] |
//! | [`held`] | The holder's own lines (`[tor] bridges`), each checked with Arti's parser: the ones Tor can use here, and the ones left out (B139) |
//! | [`ladder`] | The ladder's ports: the [`Door`] it goes through, its steps and timers; [`ladder::Ladder`] runs the connect machine's round over a door |
//! | [`memory`] | What worked on each network, under a salted hash of the network, on this computer only |
//! | [`moat`] | The Tor Project's bridge service, asked through meek_lite once the built-in bridges failed (D163) |
//!
//! The holder's own bridges (`[tor] bridges`) take precedence: with any
//! that Tor can use ([`held`]), no ladder runs, and Tor uses them as
//! configured (`pluggable_transport`, else the lyrebird beside the
//! validator).
//!
//! The built-in lines are Tor's own (Tor Browser's and the Tor Expert
//! Bundle's: rdsys-admin's `conf/builtin.json` at the commit
//! tor-browser-build pins), refreshed at each release cut
//! (`scripts/refresh_bridges.py`). They are public, so a network can list
//! and block them; the Tor Project's bridge service (Moat) hands out
//! unlisted ones, which the ladder asks for when the built-in ones fail
//! (`[tor] bridge_service`, on by default).

pub mod held;
pub mod ladder;
pub mod memory;
pub mod moat;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use p2p::tor::lyrebird::{BridgeLine, Lyrebird, ProbeFail};
use p2p::tor::{netcheck, Blockage, NetState, Tor, WaysReport};
use serde::Deserialize;

pub use ladder::{Door, Fut, Limits, Steps, Timers};
pub use memory::{network_identity, Memory};
pub use moat::MoatSettings;

/// The built-in list may be this many days old at a release cut
/// (`scripts/refresh_bridges.py` MAX_AGE_DAYS).
pub const MAX_AGE_DAYS: u64 = 30;

/// `bridges.json`, as the release carries it.
#[derive(Clone, Debug, Deserialize)]
pub struct BuiltIn {
    /// 1.
    pub format: u32,
    /// Where the lines come from.
    pub source: Source,
    /// The order: each step's transports, tried at once.
    pub ladder: Vec<Vec<String>>,
    /// The lines of each transport.
    pub bridges: BTreeMap<String, Vec<String>>,
    /// How to reach the Tor Project's bridge service.
    #[serde(default)]
    pub moat: Option<MoatSettings>,
    /// A shorter stall for a transport, seconds ([`Steps::stall_secs`]).
    #[serde(default)]
    pub stall_secs: BTreeMap<String, u64>,
}

/// [`BuiltIn::source`]. The file also names, under `lines`, the
/// repository, path and commit the lines themselves were read at
/// (rdsys-admin's `conf/builtin.json`, at the commit tor-browser-build
/// pins); nothing here reads it.
#[derive(Clone, Debug, Deserialize)]
pub struct Source {
    /// tor-browser-build.
    pub repository: String,
    /// The file read there: `projects/moat-settings/config`, which pins
    /// rdsys-admin's commit (before it, `projects/tor-expert-bundle/pt_config.json`).
    pub path: String,
    /// The commit they were read at.
    pub commit: String,
    /// The day they were read, `YYYY-MM-DD`.
    pub fetched: String,
}

const BUILT_IN: &str = include_str!("../../bridges.json");

/// The release's built-in bridges.
pub fn built_in() -> &'static BuiltIn {
    static B: OnceLock<BuiltIn> = OnceLock::new();
    B.get_or_init(|| {
        serde_json::from_str(BUILT_IN).unwrap_or_else(|e| {
            // The tests parse it; a release cannot carry a broken one.
            tracing::error!("bridges.json: {e}");
            BuiltIn {
                format: 1,
                source: Source {
                    repository: String::new(),
                    path: String::new(),
                    commit: String::new(),
                    fetched: String::new(),
                },
                ladder: vec![],
                bridges: BTreeMap::new(),
                moat: None,
                stall_secs: BTreeMap::new(),
            }
        })
    })
}

/// What [`spawn`] needs.
#[derive(Clone, Debug)]
pub struct Plan {
    /// The lyrebird to run; None: no bridge can be tried.
    pub lyrebird: Option<PathBuf>,
    /// lyrebird's state folder (`<data>/tor/pt-state`).
    pub pt_state: PathBuf,
    /// The memory (`<data>/tor/ways.json`).
    pub memory: PathBuf,
    /// The steps and lines.
    pub steps: Steps,
    /// The timers.
    pub timers: Timers,
    /// The internet check; None skips it (tests).
    pub netcheck: Option<netcheck::Probe>,
    /// A proxy lyrebird goes through (`TOR_PT_PROXY`), as Tor does
    /// ([`p2p::tor::TorSettings::outbound_proxy`]), at the start; the
    /// holder's changes come through [`Door::use_proxy`].
    pub proxy: Option<String>,
    /// Forces the network's identity (tests); None: [`network_identity`].
    pub network: Option<String>,
    /// The Tor Project's bridge service; None: not asked
    /// (`[tor] bridge_service = false`).
    pub moat: Option<MoatSettings>,
    /// The country code the bridge service is told (`[location] country`);
    /// None: the service judges by the request's address.
    pub country: Option<String>,
}

impl Plan {
    /// The release's plan for a node whose data is under `tor_dir`
    /// (`<data>/tor`): the built-in list, the lyrebird beside this program,
    /// the bridge service unless switched off.
    pub fn release(tor_dir: &std::path::Path, always_bridge: bool, bridge_service: bool) -> Self {
        let b = built_in();
        let moat = b.moat.clone().filter(|_| bridge_service);
        Plan {
            lyrebird: p2p::tor::lyrebird::beside_this_program(),
            pt_state: tor_dir.join("pt-state"),
            memory: tor_dir.join("ways.json"),
            steps: Steps {
                ladder: b.ladder.clone(),
                lines: b.bridges.clone(),
                always_bridge,
                moat: moat.is_some(),
                stall_secs: b.stall_secs.clone(),
                marks_blocks: false,
            },
            timers: Timers::default(),
            netcheck: Some(netcheck::system_probe()),
            proxy: None,
            network: None,
            moat,
            country: None,
        }
    }
}

/// The Tor client and lyrebird, as the ladder uses them. lyrebird starts
/// the first time a bridge is needed, and keeps running until the proxy
/// changes.
pub struct TorDoor {
    tor: Tor,
    plan: Plan,
    lyrebird: Mutex<Option<Arc<Lyrebird>>>,
    /// The bootstrap task of the current settings.
    kicked: Mutex<Option<tokio::task::JoinHandle<()>>>,
    /// The proxy Tor and lyrebird go through now.
    proxy: Mutex<Option<String>>,
}

impl TorDoor {
    /// A door over `tor`.
    pub fn new(tor: Tor, plan: Plan) -> Self {
        let proxy = Mutex::new(plan.proxy.clone());
        Self { tor, plan, lyrebird: Mutex::new(None), kicked: Mutex::new(None), proxy }
    }

    fn proxy(&self) -> Option<String> {
        self.proxy.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// lyrebird, while it runs; never starts it.
    fn lyrebird(&self) -> Option<Arc<Lyrebird>> {
        self.lyrebird.lock().unwrap_or_else(|e| e.into_inner()).as_ref().filter(|x| x.running()).cloned()
    }

    /// lyrebird for a probe or the bridge service, from a task: started
    /// again when it stopped mid-round, the runtime told the task blocks
    /// (no lock is held). On a runtime of one thread, only a running one.
    fn lyrebird_again(&self) -> Option<Arc<Lyrebird>> {
        if let Some(l) = self.lyrebird() {
            return Some(l);
        }
        match tokio::runtime::Handle::try_current().map(|h| h.runtime_flavor()) {
            Ok(tokio::runtime::RuntimeFlavor::MultiThread) => tokio::task::block_in_place(|| self.start_lyrebird()),
            _ => None,
        }
    }

    /// lyrebird, started first when it doesn't run: it may take up to a
    /// minute, so only [`Door::has_bridges`] does this (the shell calls it
    /// off its lock), and no lock is held while it starts.
    fn start_lyrebird(&self) -> Option<Arc<Lyrebird>> {
        if let Some(running) = self.lyrebird() {
            return Some(running);
        }
        let path = self.plan.lyrebird.as_ref()?;
        let proxy = self.proxy();
        // Through a proxy, Snowflake needs one that carries UDP (SOCKS5's
        // UDP ASSOCIATE), and lyrebird does not start at all with one that
        // does not: so behind a proxy it runs without Snowflake.
        let transports: Vec<&str> =
            p2p::tor::lyrebird::STARTED.iter().copied().filter(|t| proxy.is_none() || *t != "snowflake").collect();
        let t0 = std::time::Instant::now();
        match Lyrebird::start(path, &self.plan.pt_state, &transports, proxy.as_deref()) {
            Ok(x) => {
                tracing::info!("Tor's bridge program is running ({:.1} s to start)", t0.elapsed().as_secs_f64());
                let x = Arc::new(x);
                let mut l = self.lyrebird.lock().unwrap_or_else(|e| e.into_inner());
                // The holder changed the proxy while it started: this one
                // goes through the old one (dropped, so stopped).
                if self.proxy() != proxy {
                    return None;
                }
                if let Some(other) = l.as_ref().filter(|o| o.running()) {
                    return Some(other.clone());
                }
                *l = Some(x.clone());
                Some(x)
            }
            Err(e) => {
                tracing::warn!("Tor's bridge program: {e}");
                None
            }
        }
    }
}

impl Door for TorDoor {
    fn use_relays(&self) -> Result<(), String> {
        // A stale client first gets a new one (a new way would hide that it
        // is stale): what is given next goes to a client whose readiness is
        // its own.
        self.tor.fresh_if_stale();
        let s = self.tor.settings();
        if s.bridges.is_empty() {
            return Ok(());
        }
        self.tor.reconfigure(&s.with_bridges(vec![], vec![])).map_err(|e| e.to_string())
    }

    fn use_bridge(&self, line: &str) -> Result<(), String> {
        self.tor.fresh_if_stale();
        let l = self.lyrebird().ok_or("the bridge program is not running")?;
        let s = self.tor.settings().with_bridges(vec![line.to_string()], l.proxied());
        self.tor.reconfigure(&s).map_err(|e| e.to_string())
    }

    fn kick(&self) {
        // A ready Tor that carries nothing (the relays' try after a loss):
        // its bootstrap would return at once on Arti's old readiness; a new
        // client tries for real, and its readiness is its own.
        self.tor.fresh_if_stale();
        let mut k = self.kicked.lock().unwrap_or_else(|e| e.into_inner());
        if k.as_ref().is_some_and(|h| !h.is_finished()) {
            return;
        }
        let t = self.tor.clone();
        *k = Some(tokio::spawn(async move {
            if let Err(e) = t.bootstrap().await {
                tracing::debug!("Tor bootstrap: {e}");
            }
        }));
    }

    fn percent(&self) -> u8 {
        self.tor.percent()
    }

    fn ready(&self) -> bool {
        self.tor.is_ready()
    }

    fn carrying(&self) -> p2p::tor::carry::Carrying {
        self.tor.carry_given(true)
    }

    fn unproven(&self) {
        self.tor.carry_unproven();
    }

    fn fresh(&self) -> Result<(), String> {
        self.tor.replace(&self.tor.settings()).map_err(|e| e.to_string())?;
        if let Some(h) = self.kicked.lock().unwrap_or_else(|e| e.into_inner()).take() {
            h.abort();
        }
        self.kick();
        Ok(())
    }

    fn blockage(&self) -> Option<(Blockage, String)> {
        self.tor.blockage()
    }

    fn has_bridges(&self) -> bool {
        self.start_lyrebird().is_some()
    }

    fn probe<'a>(&'a self, line: &'a str, within: Duration) -> Fut<'a, Result<Duration, ProbeFail>> {
        Box::pin(async move {
            let parsed = BridgeLine::parse(line).map_err(ProbeFail::Other)?;
            let l =
                self.lyrebird_again().ok_or_else(|| ProbeFail::Other("the bridge program is not running".into()))?;
            l.probe(&parsed, within).await
        })
    }

    fn netcheck(&self) -> Fut<'_, Result<(), NetState>> {
        Box::pin(async move {
            match &self.plan.netcheck {
                Some(p) => netcheck::check(p, self.plan.timers.netcheck).await,
                None => Ok(()),
            }
        })
    }

    fn network(&self) -> Option<String> {
        let id = self.plan.network.clone().or_else(network_identity)?;
        // What works through a proxy is not what works without it: its own
        // key in ways.json.
        Some(match self.proxy() {
            Some(p) => format!("{id}\nproxy {p}"),
            None => id,
        })
    }

    fn moat(&self) -> Fut<'_, Result<Vec<String>, String>> {
        Box::pin(async move {
            let settings = self.plan.moat.clone().ok_or("the bridge service is off")?;
            let l = self.lyrebird_again().ok_or("the bridge program did not start")?;
            let country = self.plan.country.clone();
            tokio::task::spawn_blocking(move || moat::ask(&l, &settings, country.as_deref(), Duration::from_secs(60)))
                .await
                .map_err(|e| e.to_string())?
        })
    }

    fn report(&self, r: &WaysReport) {
        self.tor.set_ways(r.clone());
    }

    fn transport_alive(&self) -> bool {
        // Only while Tor goes through a bridge of lyrebird's.
        if self.tor.settings().proxied_transports.is_empty() {
            return true;
        }
        self.lyrebird.lock().unwrap_or_else(|e| e.into_inner()).as_ref().is_some_and(|l| l.running())
    }
    fn generation(&self) -> u64 {
        // The onion watch's restarts replace the client (B141: a try of
        // the relays across one is no sign of a block).
        self.tor.restarts()
    }
    fn progress(&self) -> String {
        self.tor.progress()
    }
    fn set_dormant(&self, dormant: bool) {
        self.tor.set_dormant(dormant);
    }
    fn restart(&self, within: Duration) -> Fut<'_, Result<(), String>> {
        Box::pin(async move { self.tor.restart(within).await.map_err(|e| e.to_string()) })
    }
    fn use_proxy(&self, proxy: Option<&str>) -> Result<(), String> {
        // No bridge: the ones Tor was given go through the old lyrebird,
        // which goes through the old proxy. The round gives it its ways.
        replace_for_proxy(&self.tor, &self.kicked, proxy, true)?;
        *self.proxy.lock().unwrap_or_else(|e| e.into_inner()) = proxy.map(str::to_string);
        // lyrebird went through the old proxy: it starts again through
        // this one when a bridge is next needed (dropped with its last
        // user, the probes the next round cancels).
        self.lyrebird.lock().unwrap_or_else(|e| e.into_inner()).take();
        Ok(())
    }
}

/// [`Door::use_proxy`]'s Tor side: a new client through `proxy` at once
/// (Arti takes a proxy only when a client is created), without the bridges
/// it had when `clear_bridges`, and the old client's bootstrap task given
/// up, so the next kick starts the new one's.
pub fn replace_for_proxy(
    tor: &Tor,
    kicked: &Mutex<Option<tokio::task::JoinHandle<()>>>,
    proxy: Option<&str>,
    clear_bridges: bool,
) -> Result<(), String> {
    let now = tor.settings();
    let now = if clear_bridges { now.with_bridges(vec![], vec![]) } else { now };
    let s = p2p::tor::TorSettings { outbound_proxy: proxy.map(str::to_string), ..now };
    tor.replace(&s).map_err(|e| e.to_string())?;
    if let Some(h) = kicked.lock().unwrap_or_else(|e| e.into_inner()).take() {
        h.abort();
    }
    Ok(())
}

/// Runs the ladder for `tor` on the current tokio runtime with no book (the
/// connect machine without "Connect without Tor on this network"; the
/// live tests), for as long as the handle is kept.
pub fn spawn(tor: Tor, plan: Plan) -> crate::connect::ConnectHandle {
    let cfg = crate::sm::connect::Cfg {
        book: false,
        ladder: Some(crate::sm::connect::LadderCfg::of(&plan.steps, &plan.timers)),
        plain_way: ladder::RELAYS.into(),
        proxy: plan.proxy.clone(),
        ..crate::sm::connect::Cfg::default()
    };
    tor.set_ways(WaysReport::default());
    let memory = Memory::at(plan.memory.clone());
    let mut setup = crate::connect::Setup::new(cfg, std::sync::Arc::new(TorDoor::new(tor, plan)), 0);
    setup.memory = Some(memory);
    crate::connect::spawn(setup, &tokio::runtime::Handle::current())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The list parses, every line is a bridge line of its transport that
    /// Arti takes, and the ladder names only transports lyrebird carries.
    #[test]
    fn the_built_in_list_is_well_formed() {
        let b: BuiltIn = serde_json::from_str(BUILT_IN).expect("bridges.json");
        assert_eq!(b.format, 1);
        assert!(b.source.commit.len() == 40 && b.source.commit.chars().all(|c| c.is_ascii_hexdigit()));
        let mut n = 0;
        for (way, lines) in &b.bridges {
            assert!(p2p::tor::lyrebird::TRANSPORTS.contains(&way.as_str()), "{way}");
            for l in lines {
                let parsed = BridgeLine::parse(l).unwrap_or_else(|e| panic!("{e}: {l}"));
                assert_eq!(parsed.transport.as_deref(), Some(way.as_str()));
                assert!(parsed.fingerprint.is_some(), "{l}");
                // Arti takes it, with lyrebird's transport.
                let pt =
                    p2p::tor::ProxiedTransport { protocols: vec![way.clone()], addr: "127.0.0.1:9".parse().unwrap() };
                let s = p2p::tor::TorSettings::in_dir(std::env::temp_dir()).with_bridges(vec![l.clone()], vec![pt]);
                s.check().unwrap_or_else(|e| panic!("{e}: {l}"));
                n += 1;
            }
        }
        assert!(n >= 3, "Tor's list has obfs4 and Snowflake lines");
        for step in &b.ladder {
            for way in step {
                assert!(p2p::tor::lyrebird::TRANSPORTS.contains(&way.as_str()), "the ladder names {way}");
            }
        }
        assert_eq!(built_in().bridges.len(), b.bridges.len());
        // A WebTunnel line as the bridge service gives them (`url=`, `ver=`;
        // the address a documentation placeholder): Arti takes it too.
        let wt = concat!(
            "webtunnel [2001:db8:5c3b:e3e:9f8a:21c2:4b6d:1a07]:443 0123456789ABCDEF0123456789ABCDEF01234567 ",
            "url=https://example.com/abcdefghijklmnop ver=0.0.3"
        );
        let pt =
            p2p::tor::ProxiedTransport { protocols: vec!["webtunnel".into()], addr: "127.0.0.1:9".parse().unwrap() };
        p2p::tor::TorSettings::in_dir(std::env::temp_dir()).with_bridges(vec![wt.into()], vec![pt]).check().unwrap();
        assert_eq!(BridgeLine::parse(wt).unwrap().args.len(), 2);
        let m = b.moat.expect("the bridge service's settings");
        assert!(m.service.starts_with("https://") && m.targets.contains('|'));
        assert!(m.transports.iter().all(|t| p2p::tor::lyrebird::TRANSPORTS.contains(&t.as_str())));
    }

    /// The release policy: the list is refreshed at each cut
    /// (`scripts/refresh_bridges.py`), and a list older than
    /// [`MAX_AGE_DAYS`] fails here.
    #[test]
    fn the_built_in_bridges_are_fresh() {
        let fetched = &built_in().source.fetched;
        let days = days_since_epoch(fetched).expect("source.fetched is YYYY-MM-DD");
        let today = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() / 86_400;
        let age = today.saturating_sub(days);
        assert!(
            age <= MAX_AGE_DAYS,
            "the built-in bridges were taken {age} days ago ({fetched}), more than {MAX_AGE_DAYS}: run \
             python3 -I scripts/refresh_bridges.py"
        );
    }

    /// Days since 1970-01-01 of `YYYY-MM-DD`.
    fn days_since_epoch(d: &str) -> Option<u64> {
        let mut it = d.split('-').map(|x| x.parse::<i64>().ok());
        let (y, m, day) = (it.next()??, it.next()??, it.next()??);
        // Howard Hinnant's days_from_civil.
        let y = if m <= 2 { y - 1 } else { y };
        let era = y.div_euclid(400);
        let yoe = y - era * 400;
        let mp = (m + 9) % 12;
        let doy = (153 * mp + 2) / 5 + day - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        u64::try_from(era * 146_097 + doe - 719_468).ok()
    }

    #[test]
    fn dates_count_from_1970() {
        assert_eq!(days_since_epoch("1970-01-01"), Some(0));
        assert_eq!(days_since_epoch("2026-11-04"), Some(20_761));
    }
}
