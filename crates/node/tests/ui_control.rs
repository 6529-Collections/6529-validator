//! Conformance C15.4 (P53 §15.2): setup in the UI works against the real
//! node, not only the fake one. Through `NodeStatus::control`, the path
//! the page's `POST /api/v1/control` takes, a node with a keystore password
//! makes a key it then holds, and `Configure` writes the Ethereum server
//! choice, the holder's own node and the Tor switch to `config.toml`.

mod common;

use common::*;
use node::{FileStore, KeystoreSigner, Node, NodeParams, Ports};
use node_api::ports::ControlError;
use node_api::ports::TopicKind;
use node_api::status::{ControlCommand, ControlReply};
use node_api::{Clock, Config};
use protocol::ce::TopLevel;
use protocol::messages::{Continent, CycleReport, Infrastructure};
use std::sync::Arc;

const CONFIG: &str = "network = \"devnet\"\nmode = \"home\"\n[devnet]\ngenesis = \"devnet.toml\"\nnode_index = 0\n";

fn configure() -> ControlCommand {
    ControlCommand::Configure {
        mode: None,
        name: None,
        tor_enabled: None,
        tor_ethereum: None,
        bridges: None,
        own_node: None,
        own_node_beacon: None,
        servers: None,
        history_mode: None,
        publish_country: None,
        publish_continent: None,
        country: None,
        outside_lookup: None,
        ui_lan: None,
        update_check: None,
        update_auto: None,
        always_bridge: None,
        hide_block_turns: None,
        bridge_service: None,
        tor_proxy: None,
        local_time: None,
        keep_awake: None,
        remove_bad_bridges: None,
    }
}

#[test]
fn setup_from_the_page_makes_a_key_and_writes_servers_own_node_and_tor() {
    let (specs, ids, keys) = equal(1, 1_000);
    let mut sim = Sim::new("ui-control", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.kill(0);
    // The machine as `validator init` leaves it: config.toml and the
    // keystores' password file.
    let data = sim.dirs[0].clone();
    let mut parsed = Config::parse(CONFIG).unwrap();
    parsed.format = node_api::config::CONFIG_FORMAT;
    std::fs::create_dir_all(data.config().parent().unwrap()).unwrap();
    std::fs::write(data.config(), parsed.to_toml()).unwrap();
    let v = parsed.validate().unwrap();
    let pw = data.password(&v.config.keys.password_file);
    std::fs::create_dir_all(pw.parent().unwrap()).unwrap();
    std::fs::write(&pw, "a password only this test knows\n").unwrap();

    let clock: Arc<dyn Clock> = sim.clock.clone();
    let ports = Ports {
        clock: clock.clone(),
        store: Arc::new(FileStore::open(&data.store()).unwrap()),
        signer: Arc::new(KeystoreSigner::open(&data, &v.config.keys, &sim.net).unwrap()),
        data: SimSource::new(clock.clone(), vec![]),
        compute: SimCompute {
            identities: sim.identities.clone(),
            panic_days: vec![],
            panic_once: None,
            node: 0,
            made: sim.made.clone(),
            delay: std::time::Duration::ZERO,
            chain_header: false,
            records_bytes: 0,
        },
        network: Arc::new(SimNet { i: 0, bus: sim.bus.clone() }),
        comparator: None,
        chain_days: None,
    };
    let node =
        Node::new(NodeParams { network: sim.net.clone(), config: v, data: data.clone(), devnet: None }, ports).unwrap();
    node.start().unwrap();
    node.tick().unwrap();
    let api = node.status_api();
    let before = api.status().keys.len();

    // Key generation: the reply names the key, and the node holds it.
    let made = match api.control(ControlCommand::GenerateKey { label: Some("Closet Pi".into()), account: None }) {
        Ok(ControlReply::Key { key }) => key,
        other => panic!("{other:?}"),
    };
    node.tick().unwrap();
    let after = api.status().keys;
    assert_eq!(after.len(), before + 1);
    assert!(after.iter().any(|k| k.key.key_id == made.key_id), "the new key is this node's");
    assert!(data.keys().join(format!("{}.keystore.json", made.key_id.trim_start_matches("0x"))).is_file());

    // Server choice, the own node (both clients) and the Tor switch.
    let mut c = configure();
    if let ControlCommand::Configure { tor_enabled, servers, own_node, own_node_beacon, .. } = &mut c {
        *tor_enabled = Some(false);
        *servers = Some(vec!["mine=https://rpc.example".into()]);
        *own_node = Some("http://192.0.2.7:8545".into());
        *own_node_beacon = Some("http://192.0.2.7:5052".into());
    }
    match api.control(c) {
        Ok(ControlReply::Configured { warnings, restart: true }) => {
            assert!(warnings.last().unwrap().contains("Restart"), "{warnings:?}");
        }
        other => panic!("{other:?}"),
    }
    let written = Config::load(&data.config()).unwrap();
    assert_eq!(written.tor.enabled, Some(false));
    assert_eq!(written.ethereum.execution, vec!["mine=https://rpc.example".to_string()]);
    let own = written.ethereum.own_node.clone().unwrap();
    assert_eq!((own.execution.as_str(), own.beacon.as_str()), ("http://192.0.2.7:8545", "http://192.0.2.7:5052"));
    let shown = api.setup().unwrap();
    assert!(shown.configurable.iter().any(|f| f == "own_node_beacon"));

    // An own node without its consensus client is refused in plain words,
    // and nothing is written; an empty URL removes it.
    let before = std::fs::read_to_string(data.config()).unwrap();
    let mut c = configure();
    if let ControlCommand::Configure { own_node, own_node_beacon, .. } = &mut c {
        *own_node = Some("http://192.0.2.8:8545".into());
        *own_node_beacon = Some(String::new());
    }
    match api.control(c) {
        Err(ControlError::Invalid(m)) => {
            assert!(m.starts_with("Your own Ethereum node") && m.contains("beacon API"), "{m}")
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(std::fs::read_to_string(data.config()).unwrap(), before, "nothing written");
    let mut c = configure();
    if let ControlCommand::Configure { own_node, .. } = &mut c {
        *own_node = Some(String::new());
    }
    assert!(api.control(c).is_ok());
    assert!(Config::load(&data.config()).unwrap().ethereum.own_node.is_none());
}

/// A node over `data` with config.toml as it is now: what `validator run`
/// does at a start, and so at a restart, once the node before it lets the
/// folder go.
fn node_from_disk(sim: &Sim, data: &node_api::DataDir) -> Node<SimSource, SimCompute> {
    wait_lock_free(data, "the node before");
    let v = Config::load(&data.config()).unwrap().validate().unwrap();
    let clock: Arc<dyn Clock> = sim.clock.clone();
    let ports = Ports {
        clock: clock.clone(),
        store: Arc::new(FileStore::open(&data.store()).unwrap()),
        signer: Arc::new(KeystoreSigner::open(data, &v.config.keys, &sim.net).unwrap()),
        data: SimSource::new(clock.clone(), vec![]),
        compute: SimCompute {
            identities: sim.identities.clone(),
            panic_days: vec![],
            panic_once: None,
            node: 0,
            made: sim.made.clone(),
            delay: std::time::Duration::ZERO,
            chain_header: false,
            records_bytes: 0,
        },
        network: Arc::new(SimNet { i: 0, bus: sim.bus.clone() }),
        comparator: None,
        chain_days: None,
    };
    let node =
        Node::new(NodeParams { network: sim.net.clone(), config: v, data: data.clone(), devnet: None }, ports).unwrap();
    node.start().unwrap();
    node.tick().unwrap();
    node
}

/// Owner, rc.3 (Athens): the page said "Public label: Asia · home ✓ Set",
/// a guess from the computer's time zone, while the reports carried no
/// continent, and nothing on the page could set the country. The country
/// picked in Settings goes to config.toml through `Configure`, and
/// (owner, 14 Nov: no "next start") the running node takes it at once: the
/// status says Europe, the country stays on the machine, nothing waits for
/// a restart, and a restart keeps it. The daily reports carry Europe and no
/// country.
#[test]
fn a_country_picked_in_settings_is_the_reports_continent_at_once() {
    let (specs, ids, keys) = equal(1, 1_000);
    let mut sim = Sim::new("ui-country", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.kill(0);
    let data = sim.dirs[0].clone();
    let mut parsed = Config::parse(CONFIG).unwrap();
    parsed.format = node_api::config::CONFIG_FORMAT;
    std::fs::create_dir_all(data.config().parent().unwrap()).unwrap();
    std::fs::write(data.config(), parsed.to_toml()).unwrap();
    let pw = data.password(&parsed.validate().unwrap().config.keys.password_file);
    std::fs::create_dir_all(pw.parent().unwrap()).unwrap();
    std::fs::write(&pw, "a password only this test knows\n").unwrap();

    let node = node_from_disk(&sim, &data);
    let api = node.status_api();
    // No country: the reports carry the kind of place only.
    let l = api.status().location.unwrap();
    assert_eq!((l.continent.as_deref(), l.infrastructure.as_deref(), l.country), (None, Some("home"), None));

    // A code the node knows no continent of is refused; nothing is written.
    let before = std::fs::read_to_string(data.config()).unwrap();
    let mut c = configure();
    if let ControlCommand::Configure { country, .. } = &mut c {
        *country = Some("ZZ".into());
    }
    match api.control(c) {
        Err(ControlError::Invalid(m)) => assert!(m.starts_with("country"), "{m}"),
        other => panic!("{other:?}"),
    }
    assert_eq!(std::fs::read_to_string(data.config()).unwrap(), before, "nothing written");

    // Greece, as the picker sends it.
    let mut c = configure();
    if let ControlCommand::Configure { country, .. } = &mut c {
        *country = Some("gr".into());
    }
    match api.control(c) {
        Ok(ControlReply::Configured { warnings, restart: false }) => {
            assert!(!warnings.iter().any(|w| w.contains("Restart")), "{warnings:?}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(Config::load(&data.config()).unwrap().location.country.as_deref(), Some("GR"));
    // At once: the reports' continent, and the page reads the country as
    // running, with nothing saved for a restart.
    let l = api.status().location.unwrap();
    assert_eq!((l.continent.as_deref(), l.infrastructure.as_deref()), (Some("EUROPE"), Some("home")));
    assert_eq!((l.country.as_deref(), l.country_source.as_deref()), (Some("GR"), Some("CONFIGURED")));
    assert!(!l.country_published, "the country stays here");
    let setup = api.setup().unwrap();
    assert!(setup.configurable.iter().any(|f| f == "country"));
    assert_eq!(setup.settings.unwrap().country.as_deref(), Some("GR"));
    assert_eq!(setup.settings_saved, None, "nothing waits for a restart");

    // Changes from two pages at once (code review, rc.18): each writes
    // config.toml and applies what it wrote, one at a time, so what runs is
    // always what the file holds.
    let pick = |code: &str| {
        let mut c = configure();
        if let ControlCommand::Configure { country, .. } = &mut c {
            *country = Some(code.into());
        }
        c
    };
    for _ in 0..3 {
        std::thread::scope(|t| {
            for code in ["FR", "DE", "JP", "US", "BR", "AU", "ZA", "CA"] {
                let api = &api;
                t.spawn(move || {
                    assert!(matches!(api.control(pick(code)), Ok(ControlReply::Configured { restart: false, .. })))
                });
            }
        });
        let file = Config::load(&data.config()).unwrap().location.country;
        assert_eq!(api.status().location.unwrap().country, file, "what runs is the file's");
        assert_eq!(api.setup().unwrap().settings_saved, None);
    }
    assert!(matches!(api.control(pick("SPACE")), Ok(ControlReply::Configured { restart: false, .. })));
    assert_eq!(Config::load(&data.config()).unwrap().location.country.as_deref(), Some("SPACE"));
    let space = api.status().location.unwrap();
    assert_eq!(space.country.as_deref(), Some("XS"));
    assert!(space.continent.is_none() && !space.country_published);
    assert!(matches!(api.control(pick("GR")), Ok(ControlReply::Configured { restart: false, .. })));
    assert_eq!(api.status().location.unwrap().country.as_deref(), Some("GR"));

    // The restart.
    drop(api);
    drop(node);
    let node = node_from_disk(&sim, &data);
    let l = node.status_api().status().location.unwrap();
    assert_eq!(l.continent.as_deref(), Some("EUROPE"));
    assert_eq!((l.country.as_deref(), l.country_source.as_deref()), (Some("GR"), Some("CONFIGURED")));
    assert!(!l.country_published, "the country stays here");
    assert_eq!(node.status_api().setup().unwrap().settings_saved, None, "nothing waits for a restart");
    drop(node);

    // The reports of a validator running with that [location]: Europe, and
    // no country.
    let written = std::fs::read_to_string(data.config()).unwrap();
    let location = written.split("\n[").find(|t| t.starts_with("location]")).map(|t| format!("[{t}")).unwrap();
    assert!(location.contains("country = \"GR\"") && location.contains("publish_continent = true"), "{location}");
    assert!(!location.contains("publish_country"), "Show my country unset, so off at home: {location}");
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[0].extra = location;
    let mut sim = Sim::new("ui-country-reports", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    let ours: Vec<CycleReport> = sim
        .published(TopicKind::Reports)
        .into_iter()
        .filter(|(i, _)| *i == 0)
        .filter_map(|(_, ce)| CycleReport::decode(&ce).ok())
        .collect();
    assert!(!ours.is_empty(), "node 0 published its reports");
    for r in &ours {
        assert_eq!(r.body.continent, Some(Continent::Europe), "day {}", r.cycle_day);
        assert_eq!(r.body.country, None, "day {}", r.cycle_day);
    }
    let other: Vec<CycleReport> = sim
        .published(TopicKind::Reports)
        .into_iter()
        .filter(|(i, _)| *i == 1)
        .filter_map(|(_, ce)| CycleReport::decode(&ce).ok())
        .collect();
    assert!(other.iter().all(|r| r.body.continent.is_none()), "no country, no continent");
}

/// Owner, 2026-11-02 (D159): "Show my continent", on by default. Settings
/// turns it off through `Configure`, which writes `[location]
/// publish_continent = false`; at once (owner, 14 Nov), and after a
/// restart, the status still shows this machine's label, Europe and home,
/// says the reports carry neither, and the daily reports carry no
/// continent and no kind of place.
#[test]
fn show_my_continent_off_from_settings_leaves_the_place_out_of_the_reports() {
    let (specs, ids, keys) = equal(1, 1_000);
    let mut sim = Sim::new("ui-continent", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.kill(0);
    let data = sim.dirs[0].clone();
    let mut parsed = Config::parse(&format!("{CONFIG}[location]\ncountry = \"GR\"\n")).unwrap();
    parsed.format = node_api::config::CONFIG_FORMAT;
    std::fs::create_dir_all(data.config().parent().unwrap()).unwrap();
    std::fs::write(data.config(), parsed.to_toml()).unwrap();
    let pw = data.password(&parsed.validate().unwrap().config.keys.password_file);
    std::fs::create_dir_all(pw.parent().unwrap()).unwrap();
    std::fs::write(&pw, "a password only this test knows\n").unwrap();

    let node = node_from_disk(&sim, &data);
    let api = node.status_api();
    let l = api.status().location.unwrap();
    assert_eq!((l.continent.as_deref(), l.infrastructure.as_deref()), (Some("EUROPE"), Some("home")));
    assert!(l.continent_published, "on by default");
    let setup = api.setup().unwrap();
    assert!(setup.configurable.iter().any(|f| f == "publish_continent"));
    assert_eq!(setup.settings.unwrap().publish_continent, Some(true));

    let mut c = configure();
    if let ControlCommand::Configure { publish_continent, .. } = &mut c {
        *publish_continent = Some(false);
    }
    match api.control(c) {
        Ok(ControlReply::Configured { restart: false, .. }) => {}
        other => panic!("{other:?}"),
    }
    assert!(!Config::load(&data.config()).unwrap().location.publish_continent);
    let l = api.status().location.unwrap();
    assert_eq!((l.continent.as_deref(), l.infrastructure.as_deref()), (Some("EUROPE"), Some("home")), "kept here");
    assert!(!l.continent_published && !l.country_published, "at once");
    let setup = api.setup().unwrap();
    assert_eq!(setup.settings.unwrap().publish_continent, Some(false));
    assert_eq!(setup.settings_saved, None, "nothing waits for a restart");
    drop(api);
    drop(node);

    let node = node_from_disk(&sim, &data);
    let l = node.status_api().status().location.unwrap();
    assert_eq!((l.continent.as_deref(), l.infrastructure.as_deref()), (Some("EUROPE"), Some("home")), "kept here");
    assert!(!l.continent_published && !l.country_published);
    drop(node);

    let written = std::fs::read_to_string(data.config()).unwrap();
    let location = written.split("\n[").find(|t| t.starts_with("location]")).map(|t| format!("[{t}")).unwrap();
    assert!(location.contains("publish_continent = false"), "{location}");
    let (mut specs, ids, keys) = equal(4, 1_000);
    specs[0].extra = location;
    let mut sim = Sim::new("ui-continent-reports", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.run_until(after_final(D0), 600);
    let reports = |node: usize| -> Vec<CycleReport> {
        sim.published(TopicKind::Reports)
            .into_iter()
            .filter(|(i, _)| *i == node)
            .filter_map(|(_, ce)| CycleReport::decode(&ce).ok())
            .collect()
    };
    let ours = reports(0);
    assert!(!ours.is_empty(), "node 0 published its reports");
    for r in &ours {
        let b = &r.body;
        assert_eq!((b.continent, b.infrastructure, b.country), (None, None, None), "day {}", r.cycle_day);
    }
    // The others keep the default: the kind of place goes in ("rack", as
    // the simulation runs them).
    let theirs = reports(1);
    assert!(!theirs.is_empty() && theirs.iter().all(|r| r.body.infrastructure == Some(Infrastructure::Rack)));
}

/// The release check as the node reads it (docs/releases-feed.md): a
/// stand-in whose view the test sets, with every call it gets recorded.
#[derive(Default)]
struct Releases {
    view: std::sync::Mutex<node_api::status::UpdateView>,
    calls: std::sync::Mutex<Vec<String>>,
}

impl node_api::ports::Updates for Releases {
    fn view(&self) -> node_api::status::UpdateView {
        self.view.lock().unwrap().clone()
    }
    fn check_now(&self) -> node_api::status::UpdateView {
        self.calls.lock().unwrap().push("check".into());
        let mut v = self.view();
        v.checked_unix = Some(42);
        v
    }
    fn set_check(&self, on: bool) {
        self.calls.lock().unwrap().push(format!("set {on}"));
        self.view.lock().unwrap().check = on;
    }
    fn set_auto(&self, on: bool) {
        self.calls.lock().unwrap().push(format!("auto {on}"));
    }
    fn auto_result_seen(&self, at_unix: u64) -> node_api::status::UpdateView {
        self.calls.lock().unwrap().push(format!("seen {at_unix}"));
        self.view()
    }
}

fn update_codes(api: &dyn node_api::StatusApi) -> Vec<(String, node_api::types::AlertLevel)> {
    let mut v: Vec<_> = api
        .status()
        .alerts
        .into_iter()
        .filter(|a| a.code.contains("UPDATE") || a.code.contains("UNSAFE"))
        .map(|a| (a.code, a.level))
        .collect();
    v.sort();
    v
}

/// The node puts the release check's view in its status, keeps the update
/// alerts in step with it (a new version raised afresh, an urgent or unsafe
/// release at AL1), answers `CheckUpdates`, and turns the check on or off
/// at once from `Configure`, writing `[update] check`.
#[test]
fn the_release_check_reaches_the_status_the_alerts_and_the_page() {
    use node_api::status::UpdateView;
    use node_api::types::AlertLevel;
    let (specs, ids, keys) = equal(1, 1_000);
    let mut sim = Sim::new("ui-updates", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.kill(0);
    let data = sim.dirs[0].clone();
    let mut parsed = Config::parse(CONFIG).unwrap();
    parsed.format = node_api::config::CONFIG_FORMAT;
    std::fs::create_dir_all(data.config().parent().unwrap()).unwrap();
    std::fs::write(data.config(), parsed.to_toml()).unwrap();
    let v = parsed.validate().unwrap();
    assert!(!v.update_check, "off by default on a devnet");
    let pw = data.password(&v.config.keys.password_file);
    std::fs::create_dir_all(pw.parent().unwrap()).unwrap();
    std::fs::write(&pw, "a password only this test knows\n").unwrap();
    let clock: Arc<dyn Clock> = sim.clock.clone();
    let ports = Ports {
        clock: clock.clone(),
        store: Arc::new(FileStore::open(&data.store()).unwrap()),
        signer: Arc::new(KeystoreSigner::open(&data, &v.config.keys, &sim.net).unwrap()),
        data: SimSource::new(clock.clone(), vec![]),
        compute: SimCompute {
            identities: sim.identities.clone(),
            panic_days: vec![],
            panic_once: None,
            node: 0,
            made: sim.made.clone(),
            delay: std::time::Duration::ZERO,
            chain_header: false,
            records_bytes: 0,
        },
        network: Arc::new(SimNet { i: 0, bus: sim.bus.clone() }),
        comparator: None,
        chain_days: None,
    };
    let node =
        Node::new(NodeParams { network: sim.net.clone(), config: v, data: data.clone(), devnet: None }, ports).unwrap();
    let releases = Arc::new(Releases::default());
    *releases.view.lock().unwrap() = UpdateView {
        state: node_api::status::Verdict::Current,
        current: "0.1.0-rc.5".into(),
        latest: Some("0.1.0-rc.5".into()),
        download_url: "https://6529.io/validator".into(),
        ..UpdateView::default()
    };
    node.set_updates(releases.clone());
    node.start().unwrap();
    node.tick().unwrap();
    let api = node.status_api();
    assert_eq!(api.status().update.unwrap().state, node_api::status::Verdict::Current);
    assert!(update_codes(api.as_ref()).is_empty(), "nothing to say");

    // A newer release: a note.
    {
        let mut u = releases.view.lock().unwrap();
        u.state = node_api::status::Verdict::Available;
        u.latest = Some("0.1.1".into());
        u.newer = true;
        u.severity = Some("normal".into());
    }
    node.tick().unwrap();
    assert_eq!(api.status().update.unwrap().latest.as_deref(), Some("0.1.1"));
    assert_eq!(update_codes(api.as_ref()), [("UPDATE_AVAILABLE".to_string(), AlertLevel::AL4)]);
    // Acknowledged, then 0.1.2: raised afresh.
    assert!(api.control(ControlCommand::Acknowledge { id: "UPDATE_AVAILABLE".into(), raised_unix: None }).is_ok());
    node.tick().unwrap();
    assert!(update_codes(api.as_ref()).is_empty(), "acknowledged");
    releases.view.lock().unwrap().latest = Some("0.1.2".into());
    node.tick().unwrap();
    assert_eq!(update_codes(api.as_ref()), [("UPDATE_AVAILABLE".to_string(), AlertLevel::AL4)]);
    // Urgent, and this release listed unsafe: AL1, the note gone.
    {
        let mut u = releases.view.lock().unwrap();
        u.state = node_api::status::Verdict::Urgent;
        u.severity = Some("urgent".into());
        u.reason = Some("it fixes a crash when Tor restarts".into());
        u.unsafe_reason = Some("it can sign the wrong day.".into());
    }
    node.tick().unwrap();
    assert_eq!(
        update_codes(api.as_ref()),
        [("UNSAFE_RELEASE".to_string(), AlertLevel::AL1), ("UPDATE_URGENT".to_string(), AlertLevel::AL1)]
    );
    // A failed check changes nothing and raises nothing new.
    releases.view.lock().unwrap().error = Some("the release list could not be reached".into());
    node.tick().unwrap();
    assert_eq!(update_codes(api.as_ref()).len(), 2);
    // Back to current: every update alert cleared.
    {
        let mut u = releases.view.lock().unwrap();
        *u = UpdateView { state: node_api::status::Verdict::Current, current: "0.1.2".into(), ..UpdateView::default() };
    }
    node.tick().unwrap();
    assert!(update_codes(api.as_ref()).is_empty());

    // "Check now" and the Settings switch.
    match api.control(ControlCommand::CheckUpdates) {
        Ok(ControlReply::Update { update }) => assert_eq!(update.checked_unix, Some(42)),
        other => panic!("{other:?}"),
    }
    let mut c = configure();
    if let ControlCommand::Configure { update_check, .. } = &mut c {
        *update_check = Some(true);
    }
    match api.control(c) {
        Ok(ControlReply::Configured { warnings, restart: false }) => {
            assert!(warnings.iter().all(|w| !w.contains("Restart")), "{warnings:?}")
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(*releases.calls.lock().unwrap(), ["check", "set true"]);
    assert!(api.status().update.unwrap().check, "in effect at once");
    assert_eq!(Config::load(&data.config()).unwrap().update.check, Some(true), "kept in config.toml");
    // Off again is the devnet's default: the section leaves the file.
    let mut c = configure();
    if let ControlCommand::Configure { update_check, .. } = &mut c {
        *update_check = Some(false);
    }
    assert!(api.control(c).is_ok());
    let text = std::fs::read_to_string(data.config()).unwrap();
    assert!(!text.contains("[update]"), "{text}");

    // "Install updates automatically": in effect at once, written only
    // when off, and the closed line reaches the release check.
    releases.calls.lock().unwrap().clear();
    let mut c = configure();
    if let ControlCommand::Configure { update_auto, .. } = &mut c {
        *update_auto = Some(false);
    }
    assert!(matches!(api.control(c), Ok(ControlReply::Configured { restart: false, .. })));
    assert_eq!(Config::load(&data.config()).unwrap().update.auto, Some(false), "kept in config.toml");
    let mut c = configure();
    if let ControlCommand::Configure { update_auto, .. } = &mut c {
        *update_auto = Some(true);
    }
    assert!(api.control(c).is_ok());
    let text = std::fs::read_to_string(data.config()).unwrap();
    assert!(!text.contains("[update]"), "on is the default: {text}");
    assert!(matches!(
        api.control(ControlCommand::AutoResultSeen { at_unix: 1_800_000_000 }),
        Ok(ControlReply::Update { .. })
    ));
    assert_eq!(*releases.calls.lock().unwrap(), ["auto false", "auto true", "seen 1800000000"]);
}

/// rc.13: Tor through this computer's proxy. Settings › Privacy writes the
/// proxy in the one form every release since rc.10 starts with, refuses
/// one Tor can't use without writing anything, and empties it on request.
/// The app's word for Windows shows as `tor.system_proxy`, and nothing
/// uses it by itself.
#[test]
fn a_proxy_for_tor_from_settings_and_the_apps_word_for_windows() {
    let (specs, ids, keys) = equal(1, 1_000);
    let mut sim = Sim::new("ui-proxy", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.kill(0);
    let data = sim.dirs[0].clone();
    let mut parsed = Config::parse(CONFIG).unwrap();
    parsed.format = node_api::config::CONFIG_FORMAT;
    std::fs::create_dir_all(data.config().parent().unwrap()).unwrap();
    std::fs::write(data.config(), parsed.to_toml()).unwrap();
    let pw = data.password(&parsed.validate().unwrap().config.keys.password_file);
    std::fs::create_dir_all(pw.parent().unwrap()).unwrap();
    std::fs::write(&pw, "a password only this test knows\n").unwrap();
    let node = node_from_disk(&sim, &data);
    let api = node.status_api();
    assert!(api.setup().unwrap().configurable.iter().any(|f| f == "tor_proxy"));
    let set = |v: &str| {
        let mut c = configure();
        if let ControlCommand::Configure { tor_proxy, .. } = &mut c {
            *tor_proxy = Some(v.into());
        }
        api.control(c)
    };

    // Written in rc.10's form; this test's network has no Tor of its own,
    // so it takes effect at the next start, and the reply says so.
    match set("localhost:7890") {
        Ok(ControlReply::Configured { restart: true, warnings }) => {
            assert!(warnings.iter().any(|w| w.contains("Restart")), "{warnings:?}")
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(Config::load(&data.config()).unwrap().tor.proxy.as_deref(), Some("http://127.0.0.1:7890"));
    assert!(Config::load(&data.config()).unwrap().validate().is_ok());
    let saved = api.setup().unwrap();
    let shown = saved.settings_saved.or(saved.settings).unwrap();
    assert_eq!(shown.tor_proxy.as_deref(), Some("http://127.0.0.1:7890"));

    // One Tor can't use: refused in words, nothing written.
    let before = std::fs::read_to_string(data.config()).unwrap();
    for (bad, words) in [
        ("http://proxy.example:3128", node_api::proxy::FORM),
        ("socks5://user:pw@127.0.0.1:1080", node_api::proxy::NO_LOGIN),
    ] {
        match set(bad) {
            Err(ControlError::Invalid(m)) => assert_eq!(m, words),
            other => panic!("{bad}: {other:?}"),
        }
    }
    assert_eq!(std::fs::read_to_string(data.config()).unwrap(), before, "nothing written");
    assert!(set("").is_ok());
    assert_eq!(Config::load(&data.config()).unwrap().tor.proxy, None);

    // The app's word: shown while Tor is on, for the holder to choose.
    let ok = api.control(ControlCommand::SystemProxy { proxy_server: Some("127.0.0.1:7890".into()) });
    assert!(matches!(ok, Ok(ControlReply::Ok)), "{ok:?}");
    let tor = api.status().tor;
    assert!(tor.enabled);
    assert_eq!(tor.system_proxy.as_deref(), Some("http://127.0.0.1:7890"));
    assert_eq!(tor.proxy, Some(false), "never used by itself");
    assert!(api.control(ControlCommand::SystemProxy { proxy_server: None }).is_ok());
    assert_eq!(api.status().tor.system_proxy, None);
    // The page's JSON for it.
    let json: ControlCommand =
        serde_json::from_str(r#"{"command":"system_proxy","proxy_server":"127.0.0.1:7890"}"#).unwrap();
    assert_eq!(json, ControlCommand::SystemProxy { proxy_server: Some("127.0.0.1:7890".into()) });
}

/// rc.27: Settings' "Keep this computer awake while plugged in" is saved in
/// effect at once (`validator run` reads config.toml again), so the setup
/// view's switch reads the file and nothing waits for a restart; the
/// status's power view is what `validator run` gives the node.
#[test]
fn keep_awake_from_settings_is_in_effect_at_once_and_the_power_view_reaches_the_page() {
    let (specs, ids, keys) = equal(1, 1_000);
    let mut sim = Sim::new("ui-awake", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    sim.kill(0);
    let data = sim.dirs[0].clone();
    let mut parsed = Config::parse(CONFIG).unwrap();
    parsed.format = node_api::config::CONFIG_FORMAT;
    std::fs::create_dir_all(data.config().parent().unwrap()).unwrap();
    std::fs::write(data.config(), parsed.to_toml()).unwrap();
    let pw = data.password(&parsed.validate().unwrap().config.keys.password_file);
    std::fs::create_dir_all(pw.parent().unwrap()).unwrap();
    std::fs::write(&pw, "a password only this test knows\n").unwrap();
    let node = node_from_disk(&sim, &data);
    let api = node.status_api();
    let before = api.setup().unwrap();
    assert_eq!(before.settings.as_ref().unwrap().keep_awake, Some(false), "a file without it");
    assert_eq!(api.status().power, None, "no keep-awake thread: no power view");
    let mut c = configure();
    if let ControlCommand::Configure { keep_awake, .. } = &mut c {
        *keep_awake = Some(true);
    }
    assert!(matches!(api.control(c), Ok(ControlReply::Configured { restart: false, .. })));
    assert_eq!(Config::load(&data.config()).unwrap().node.keep_awake, Some(true));
    let after = api.setup().unwrap();
    assert_eq!(after.settings.as_ref().unwrap().keep_awake, Some(true), "in effect at once");
    assert_eq!(after.settings_saved, None, "nothing waits for a restart");
    let view = node_api::status::PowerView { kept_awake: true, battery: true, ..Default::default() };
    let given = view.clone();
    node.set_power(Arc::new(move || Some(given.clone())));
    // The status is made again at the next pass, as every second in a run.
    node.tick().unwrap();
    assert_eq!(api.status().power, Some(view));
}

/// Each test folder is new, never one an earlier run left behind, and goes
/// when its owner drops it: a simulation's too, with its nodes' data
/// folders, once its nodes are dropped.
#[test]
fn each_test_folder_is_new_and_goes_when_dropped() {
    let (a, b) = (TempRoot::new("new-folder"), TempRoot::new("new-folder"));
    assert_ne!(a.path(), b.path(), "one tag, two folders");
    assert!(a.is_dir() && b.is_dir());
    std::fs::write(a.join("kept-until-dropped"), b"x").unwrap();
    let (pa, pb) = (a.to_path_buf(), b.to_path_buf());
    drop((a, b));
    assert!(!pa.exists() && !pb.exists(), "{} {}", pa.display(), pb.display());
    let (specs, ids, keys) = equal(1, 1_000);
    let sim = Sim::new("new-folder-sim", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let root = sim.root.to_path_buf();
    assert!(sim.dirs[0].root().starts_with(&root) && sim.dirs[0].lock().is_file());
    drop(sim);
    assert!(!root.exists(), "{}", root.display());
}

/// A test folder whose name is taken already is refused, naming it, and
/// left as it is: never emptied and used, as a folder an earlier run left
/// behind once was.
#[test]
fn a_test_folder_that_is_there_already_is_refused_with_its_path() {
    let held = TempRoot::new("there-already");
    let there = held.join("taken");
    std::fs::create_dir(&there).unwrap();
    std::fs::write(there.join("an-earlier-runs-file"), b"x").unwrap();
    let refused = std::panic::catch_unwind(|| make_new(&there)).expect_err("a folder that is there already");
    let words = refused.downcast_ref::<String>().cloned().unwrap_or_default();
    assert!(words.contains(&there.display().to_string()), "{words}");
    assert!(there.join("an-earlier-runs-file").is_file(), "left as it was");
}

/// A killed node's data folder is free at once, so a node opens there
/// again at once; while a node runs there, it isn't.
#[test]
fn a_killed_nodes_data_folder_opens_again_at_once() {
    let (specs, ids, keys) = equal(1, 1_000);
    let mut sim = Sim::new("open-again", specs, ids.clone(), grants_for(&devnet(), &ids, &keys));
    let data = sim.dirs[0].clone();
    assert!(!lock_free(&data), "its node runs there");
    sim.kill(0);
    assert!(lock_free(&data), "gone with its node");
    sim.start(0);
    assert!(!lock_free(&data), "a node runs there again");
}

/// The lock probe lets the lock go itself: a copy of its descriptor, as a
/// child another thread is spawning keeps until it execs, holds no lock
/// once the probe's file is closed.
#[cfg(unix)]
#[test]
fn the_lock_probe_lets_go_even_while_a_copy_of_its_file_lives() {
    let root = TempRoot::new("probe");
    let path = root.join("node.lock");
    let open = || std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(&path).unwrap();
    let probe = open();
    let copy = probe.try_clone().unwrap();
    assert!(probe_lock(&probe, &path), "free");
    drop(probe);
    assert!(open().try_lock().is_ok(), "the copy holds no lock");
    drop(copy);
}

/// A lock held a moment past a node's drop (as a copy of its descriptor in
/// a child being spawned holds it) is waited for, so the folder is free
/// for the next node opened there.
#[test]
fn a_lock_held_a_moment_longer_is_waited_for() {
    let root = TempRoot::new("held-a-moment");
    let data = node_api::DataDir::new(root.join("node-0"));
    std::fs::create_dir_all(data.root()).unwrap();
    let held =
        std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(data.lock()).unwrap();
    held.try_lock().unwrap();
    assert!(!lock_free(&data));
    let let_go = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(300));
        drop(held);
    });
    wait_lock_free(&data, "the node before");
    assert!(lock_free(&data), "free once its holder let it go");
    let_go.join().unwrap();
}
