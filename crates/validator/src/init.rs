//! `validator init` (ARCHITECTURE.md, "The CLI"): writes `config.toml`
//! (`CONFIG_HEADER`, then `Config::to_toml`), the data directory's layout,
//! and a random keystore password if none exists.

use crate::cli::Parsed;
use crate::common::{self, data_dir_flag, Fail, Res};
use node_api::config::{
    Config, DevnetSection, HistoryChoice, Mode, NetworkChoice, OwnNodeSection, ServerSpec, CONFIG_HEADER,
};
use node_api::DataDir;
use serde_json::json;
use std::path::{Path, PathBuf};

/// What `init` did.
#[derive(Debug)]
pub struct Initialized {
    /// The data directory.
    pub data: DataDir,
    /// The configuration written.
    pub config: Config,
    /// The password file used.
    pub password_file: PathBuf,
    /// Whether this run created it.
    pub password_created: bool,
    /// The configuration's warnings.
    pub warnings: Vec<String>,
    /// Peers added before (`p2p.bootstrap`) that `--force` kept.
    pub kept_peers: usize,
    /// A devnet slot's peer identity: copied from the devnet's own folder
    /// (`Ok(from)`), or not found there (`Err(where it was looked for)`).
    pub devnet_identity: Option<Result<PathBuf, PathBuf>>,
    /// How the mode was chosen.
    pub chosen: Chosen,
}

/// How `init` chose the mode (rc.26).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chosen {
    /// `--mode home` or `--mode datacenter`, or a devnet's default.
    Given,
    /// `--mode auto`, the default on mainnet: data center when the
    /// firmware names a public cloud provider (`Some`, its name; node
    /// api.rs `public_cloud`), home otherwise. Only the firmware decides. A
    /// hosting company's address is also a VPN's exit, whose holder wants
    /// Tor, and OpenStack also runs private clouds: there the page only
    /// offers data center (node api.rs `detect_setup_in`).
    Auto(Option<&'static str>),
    /// No `--mode`, and the config.toml `--force` replaces holds a mode the
    /// holder chose (no record of one chosen by itself): that mode, kept.
    Kept,
}

fn on_off(v: &str, flag: &str) -> Res<bool> {
    match v {
        "on" | "true" | "yes" => Ok(true),
        "off" | "false" | "no" => Ok(false),
        _ => Err(Fail::usage(format!("{flag} {v:?}: on or off"))),
    }
}

fn server_list(v: Option<&str>, flag: &str) -> Res<Vec<String>> {
    let Some(v) = v else { return Ok(vec![]) };
    let entries: Vec<String> = v.split(',').map(str::trim).filter(|e| !e.is_empty()).map(str::to_string).collect();
    if entries.is_empty() {
        return Err(Fail::usage(format!("{flag}: an empty list")));
    }
    ServerSpec::parse_list(&entries).map_err(|e| Fail::usage(format!("{flag}: {e}")))?;
    Ok(entries)
}

/// The configuration the flags describe, and how its mode was chosen.
/// `firmware`: this machine's firmware strings (node api.rs
/// `dmi_strings`), which `--mode auto` reads. `kept`: the mode of the
/// config.toml this replaces, when the holder chose it (see [`init_on`]).
///
/// # Errors
///
/// A flag's value, or a configuration that does not validate.
pub fn config_from_flags(p: &Parsed, firmware: &str, kept: Option<Mode>) -> Res<(Config, Chosen)> {
    // A devnet's nodes are racks on loopback, as `devnet init` makes them:
    // one joined by hand is too unless --mode says otherwise (round 2: it
    // came up at home with Tor on, a new peer ID and no way to its peers).
    let devnet = p.get("--network") == Some("devnet");
    let (mode, chosen) = match (p.get("--mode"), kept) {
        (None, _) if devnet => (Mode::Rack, Chosen::Given),
        // rc.26: `--force` without --mode never undoes a mode the holder
        // chose, such as home on a cloud server.
        (None, Some(m)) => (m, Chosen::Kept),
        // rc.26: a cloud server set up from the .deb ran at home, with Tor
        // and no votes, until its holder knew to run `init --mode
        // datacenter --force`. Without --mode, the firmware decides.
        (None | Some("auto"), _) => {
            let cloud = node::api::public_cloud(firmware);
            (if cloud.is_some() { Mode::Rack } else { Mode::Home }, Chosen::Auto(cloud))
        }
        (Some("home"), _) => (Mode::Home, Chosen::Given),
        // "datacenter", the page's word, which 6529.io's frozen
        // cloud-init-v1.sh uses (tests/cloud_init_v1.rs); "rack" stays for
        // scripts.
        (Some("datacenter" | "rack"), _) => (Mode::Rack, Chosen::Given),
        (Some(m), _) => return Err(Fail::usage(format!("--mode {m:?}: home, datacenter or auto"))),
    };
    let mut c = Config::defaults(mode);
    // node-api's `Config::defaults` takes the derived Default, whose format
    // is 0, which `validate` refuses; this file is format 1.
    c.format = node_api::config::CONFIG_FORMAT;
    match p.get("--network").unwrap_or("mainnet") {
        "mainnet" => {
            if p.get("--devnet-genesis").is_some() || p.get("--node-index").is_some() {
                return Err(Fail::usage("--devnet-genesis and --node-index are for --network devnet"));
            }
        }
        "devnet" => {
            let g = p.get("--devnet-genesis").ok_or_else(|| Fail::usage("--network devnet needs --devnet-genesis"))?;
            let path = Path::new(g);
            let genesis = common::read_genesis(path)?;
            let node_index: u32 = match p.get("--node-index") {
                Some(n) => n.parse().map_err(|_| Fail::usage(format!("--node-index {n:?}")))?,
                None => 0,
            };
            if node_index as usize >= genesis.nodes.len() {
                return Err(Fail::usage(format!(
                    "--node-index {node_index}: the devnet has {} nodes",
                    genesis.nodes.len()
                )));
            }
            let abs = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
            // The slot's page port as the genesis names it, unless --ui-bind
            // says otherwise (round 6's operator: init wrote 127.0.0.1:6529,
            // which another validator held, and `run` died on it).
            c.ui.bind = Some(genesis.nodes[node_index as usize].ui_bind.clone());
            c.network = NetworkChoice::Devnet;
            c.devnet = Some(DevnetSection {
                genesis: strip_verbatim(abs),
                node_index,
                faults: Default::default(),
                // `--history network` on a devnet: the history from its
                // peers, as a late joiner takes it (round 3's operator found
                // the setting only in the source).
                history_from_network: p.get("--history") == Some("network"),
                switch_day: None,
                eth_horizon_ms: None,
                ethereum: None,
            });
        }
        n => return Err(Fail::usage(format!("--network {n:?}: mainnet or devnet"))),
    }
    c.ethereum.execution = server_list(p.get("--execution"), "--execution")?;
    c.ethereum.beacon = server_list(p.get("--beacon"), "--beacon")?;
    c.ethereum.archive = server_list(p.get("--archive"), "--archive")?;
    match (p.get("--own-execution"), p.get("--own-beacon")) {
        (None, None) => {}
        (Some(e), Some(b)) => {
            for (flag, u) in [("--own-execution", e), ("--own-beacon", b)] {
                ServerSpec::parse(u).map_err(|err| Fail::usage(format!("{flag}: {err}")))?;
            }
            c.ethereum.own_node = Some(OwnNodeSection { execution: e.into(), beacon: b.into() });
        }
        _ => return Err(Fail::usage("--own-execution and --own-beacon go together: OWN_NODE needs both clients")),
    }
    if let Some(cp) = p.get("--checkpoint") {
        common::parse_b32(cp, "--checkpoint")?;
        c.ethereum.checkpoint = Some(cp.to_ascii_lowercase());
    }
    if let Some(t) = p.get("--tor") {
        c.tor.enabled = Some(on_off(t, "--tor")?);
    }
    if let Some(h) = p.get("--history") {
        c.ethereum.history.mode = match h {
            "network" => HistoryChoice::Network,
            "full" => HistoryChoice::Full,
            "unchecked" => HistoryChoice::Unchecked,
            _ => return Err(Fail::usage(format!("--history {h:?}: network, full or unchecked"))),
        };
    }
    if let Some(b) = p.get("--ui-bind") {
        // B130: up to rc.7 every validator's page was there, and in a file
        // that address now reads as none given.
        if b.trim() == node_api::config::OLD_DEFAULT_UI_BIND {
            return Err(Fail::usage(format!(
                "--ui-bind {b}: that was every validator's address up to 0.1.0-rc.7, and it now means no address \
                 given. Choose another port, or leave --ui-bind out for a port of this install's own"
            )));
        }
        c.ui.bind = Some(b.to_string());
    }
    if let Some(n) = p.get("--name") {
        c.node.name = Some(n.to_string());
    }
    c.keys.password_file = match p.get("--password-file") {
        Some(f) => PathBuf::from(f),
        // With `/`, which every platform reads, so the file moves between
        // machines (the default's join would write `\` on Windows).
        None => PathBuf::from("secrets/password"),
    };
    if c.network == NetworkChoice::Devnet {
        // A devnet is local: its nodes find each other on loopback.
        c.compare.enabled = false;
    }
    c.validate().map_err(|e| Fail::usage(format!("the configuration does not validate:\n{e}")))?;
    Ok((c, chosen))
}

use crate::common::strip_verbatim;

/// The directories of a data directory: (path, private).
pub fn layout(data: &DataDir) -> Vec<(PathBuf, bool)> {
    let r = data.root();
    vec![
        (r.to_path_buf(), true),
        (data.keys(), true),
        (r.join("secrets"), true),
        (data.signer(), true),
        (data.grants(), false),
        (data.store(), false),
        (data.eth(), false),
        (r.join("tor"), true),
        (r.join("p2p"), true),
        (r.join("compare"), false),
        (data.logs(), false),
        (r.join("run"), true),
    ]
}

/// A new random keystore password: 32 bytes from the operating system,
/// base64.
///
/// # Errors
///
/// The operating system's randomness failed.
pub fn new_password() -> Res<zeroize::Zeroizing<String>> {
    let mut b = zeroize::Zeroizing::new([0u8; 32]);
    getrandom::getrandom(b.as_mut()).map_err(|e| Fail::failed(format!("OS randomness: {e}")))?;
    Ok(zeroize::Zeroizing::new(common::base64(b.as_ref())))
}

/// Runs `init` for `p`.
///
/// # Errors
///
/// See the page.
pub fn init(p: &Parsed) -> Res<Initialized> {
    init_on(p, &node::api::dmi_strings())
}

/// [`init`] on a machine whose firmware strings are `firmware`.
///
/// # Errors
///
/// See the page.
pub fn init_on(p: &Parsed, firmware: &str) -> Res<Initialized> {
    // Windows: the .msi runs init as SYSTEM, in a folder the service's
    // account can change. No link it made is followed (crate::service).
    #[cfg(windows)]
    crate::service::trust_only_admins_links();
    let data = common::data_dir(p);
    let path = data.config();
    // The config.toml `--force` replaces: its peers are kept below, and,
    // without --mode, its mode when the holder chose it (rc.26): always
    // home, and a data center unless the record says it was chosen by
    // itself. A record is only ever of a data center, so one left beside a
    // home config.toml (changed by hand) never undoes that home.
    let old = Config::load(&path).ok();
    let kept = old.as_ref().filter(|o| o.mode != Mode::Rack || !data.mode_auto().exists()).map(|o| o.mode);
    let (config, chosen) = config_from_flags(p, firmware, kept)?;
    if path.exists() && !p.has("--force") {
        // The mode is kept only where --mode names none and no record says
        // it was chosen by itself (rc.26, `kept` above).
        let kept = if p.get("--mode").is_none() && kept.is_some() {
            ", the peers you added and the mode you chose"
        } else {
            " and the peers you added"
        };
        return Err(Fail::usage(format!(
            "{} exists: pass --force to replace it (keys, signer state, the password{kept} are kept)",
            path.display()
        )));
    }
    // Round 2: `init --force` dropped the peers added with `validator peers
    // add`. They are kept, after any the new flags give. 6529.io's frozen
    // cloud-init-v1.sh runs `init --force` over a folder set up before and
    // depends on what it keeps (tests/cloud_init_v1.rs).
    let mut config = config;
    let mut kept_peers = 0;
    if let Some(old) = old {
        for b in old.p2p.bootstrap {
            if !config.p2p.bootstrap.contains(&b) {
                config.p2p.bootstrap.push(b);
                kept_peers += 1;
            }
        }
    }
    // Windows: the .msi runs init as SYSTEM. Never while the service runs
    // in this folder, and never through a link (crate::service).
    #[cfg(windows)]
    {
        let dirs: Vec<PathBuf> = layout(&data).into_iter().map(|(d, _)| d).collect();
        if let Some(why) = crate::service::windows_init_refusal(data.root(), &dirs) {
            return Err(Fail::failed(why));
        }
    }
    for (dir, private) in layout(&data) {
        common::make_dir(&dir, private).map_err(|e| Fail::failed(format!("{}: {e}", dir.display())))?;
    }
    let password_file = data.password(&config.keys.password_file);
    // A password already there is kept, never replaced: the keys are
    // encrypted with it, and 6529.io's frozen cloud-init-v1.sh runs `init
    // --force` again (tests/cloud_init_v1.rs).
    let password_created = if password_file.exists() {
        let text =
            std::fs::read(&password_file).map_err(|e| Fail::failed(format!("{}: {e}", password_file.display())))?;
        if text.iter().all(u8::is_ascii_whitespace) {
            return Err(Fail::failed(format!(
                "{} is empty: remove it, or write a password into it",
                password_file.display()
            )));
        }
        false
    } else {
        let pw = new_password()?;
        common::write_file(&password_file, pw.as_bytes(), true)
            .map_err(|e| Fail::failed(format!("{}: {e}", password_file.display())))?;
        true
    };
    let text = format!("{CONFIG_HEADER}\n{}", config.to_toml());
    // What is written must read back as what was meant.
    let back =
        Config::parse(&text).map_err(|e| Fail::failed(format!("the written configuration does not read back: {e}")))?;
    if back != config {
        return Err(Fail::failed("the written configuration does not read back as the one meant"));
    }
    // rc.26: the record of data-center mode chosen by itself (the page's
    // note and its way back, node api.rs mode_auto_of). One from an earlier
    // init goes first, before config.toml changes, unless this run chose by
    // itself again: a mode the holder named is theirs.
    let record = data.mode_auto();
    let auto_dc = match chosen {
        Chosen::Auto(Some(provider)) if config.mode == Mode::Rack => Some(provider),
        _ => None,
    };
    if auto_dc.is_none() {
        match std::fs::remove_file(&record) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(Fail::failed(format!("{}: {e}", record.display())))
            }
            _ => {}
        }
    }
    common::write_file(&path, text.as_bytes(), false).map_err(|e| Fail::failed(format!("{}: {e}", path.display())))?;
    // Written after config.toml, so a folder never holds the record without
    // it (the installers' check of an unfinished folder, service.rs
    // `unfinished`). The mode is right without it: only the page's note
    // would be missing, so a failure is a warning.
    let mut record_warning = None;
    if let Some(provider) = auto_dc {
        if let Err(e) = common::write_file(&record, format!("{provider}\n").as_bytes(), false) {
            record_warning = Some(format!(
                "{} could not be written ({e}), so the page won't say this mode was chosen by itself",
                record.display()
            ));
        }
    }
    // Windows, as SYSTEM or an administrator: what init made directly in
    // the folder is the administrators', as the service's check of the
    // folder asks. From a prompt an administrator opened, Windows gives it
    // to that administrator's own account: given to the administrators
    // when no other account may change it, as the install gives it, and
    // anything else (found there, another account's) left for the check.
    #[cfg(windows)]
    if crate::service::elevated() {
        let mut made: Vec<PathBuf> = layout(&data).into_iter().map(|(d, _)| d).collect();
        // The record of a mode chosen by itself too, when there is one
        // (adopt_made leaves a path that isn't there).
        made.extend([path.clone(), password_file.clone(), record.clone()]);
        for p in made.iter().filter(|p| p.parent() == Some(data.root())) {
            crate::service::adopt_made(p).map_err(Fail::failed)?;
        }
    }
    let mut warnings = config.validate().map(|v| v.warnings).unwrap_or_default();
    warnings.extend(record_warning);
    // 0.28.1: the folder kept out of backups (crate::backups), as each
    // start does too; a failure is a warning.
    warnings.extend(crate::backups::keep_out(data.root()));
    let devnet_identity = devnet_identity(&config, &data)?;
    Ok(Initialized { data, config, password_file, password_created, warnings, kept_peers, devnet_identity, chosen })
}

/// A devnet node joined by hand takes its slot's peer identity, which the
/// genesis names: `devnet init` left it in the devnet's folder beside the
/// genesis, `<folder>/<node name>/p2p/identity.key`. Copied when this data
/// directory has none yet (round 3: `run` failed with "the identity ... is
/// not the genesis's peer ID" and no hint).
fn devnet_identity(config: &Config, data: &DataDir) -> Res<Option<Result<PathBuf, PathBuf>>> {
    let Some(d) = &config.devnet else { return Ok(None) };
    if data.p2p_identity().exists() {
        return Ok(None);
    }
    let genesis = common::read_genesis(&d.genesis)?;
    let Some(node) = genesis.nodes.get(d.node_index as usize) else { return Ok(None) };
    let folder = d.genesis.parent().map(Path::to_path_buf).unwrap_or_default();
    let from = DataDir::new(folder.join(&node.name)).p2p_identity();
    if !from.exists() {
        return Ok(Some(Err(from)));
    }
    let bytes = std::fs::read(&from).map_err(|e| Fail::failed(format!("{}: {e}", from.display())))?;
    let to = data.p2p_identity();
    if let Some(dir) = to.parent() {
        common::make_dir(dir, true).map_err(|e| Fail::failed(format!("{}: {e}", dir.display())))?;
    }
    common::write_file(&to, &bytes, true).map_err(|e| Fail::failed(format!("{}: {e}", to.display())))?;
    Ok(Some(Ok(from)))
}

/// The next steps, as commands, in the order they work: the node runs
/// first (a grant refers to a block the running node has seen finalized),
/// then the key, then the wallet's grant (round 2: init listed the grant
/// before run, and `grant draft` then failed with "start the node"). On
/// the Linux service's own folder, the service's ([`SERVICE_STEPS`]).
pub fn next_steps(data: &DataDir, name: Option<&str>) -> Vec<(String, &'static str)> {
    steps_for(crate::service::Platform::current(), data, name)
}

/// The next steps where init set up the Linux service's own folder, the
/// .deb's (0.31.1): the service runs the validator, so a restart starts it
/// with this configuration, and `validator open` and `validator status`
/// find the folder by themselves. The terminal's key steps are the guide's
/// ([`SERVICE_GUIDE`]). The .deb's postinst prints the same steps, with
/// one of its own first when the service doesn't run, and without the
/// restart where it started the service itself, as it does once its own
/// init has run. On a .deb, init's list started with `validator run` and
/// the postinst's with the page: two lists for one install.
pub const SERVICE_STEPS: [(&str, &str); 4] = [
    ("sudo validator service restart", "run the service with this configuration"),
    ("validator open", "on its page, make the key and authorize it with your wallet"),
    ("validator open --print", "print the link and the ssh line to open the page from another computer"),
    ("validator status", "see what it is doing"),
];

/// The line under [`SERVICE_STEPS`].
pub const SERVICE_GUIDE: &str = "Without the page, or in a data center: 6529.io/validator";

/// Whether `data` is one of the Linux service's own folders
/// ([`crate::service::service_folders`]) on `platform`, compared as they
/// resolve, as the backups' check compares them.
fn service_folder(platform: Option<crate::service::Platform>, data: &DataDir) -> bool {
    use crate::service::{service_folders, Platform};
    if platform != Some(Platform::Linux) {
        return false;
    }
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let d = real(data.root());
    service_folders(Platform::Linux).iter().any(|s| real(s) == d)
}

/// [`next_steps`] on `platform`.
fn steps_for(
    platform: Option<crate::service::Platform>,
    data: &DataDir,
    name: Option<&str>,
) -> Vec<(String, &'static str)> {
    if service_folder(platform, data) {
        return SERVICE_STEPS.iter().map(|(cmd, what)| (cmd.to_string(), *what)).collect();
    }
    let d = data_dir_flag(data);
    // The key's label is the machine's name when init was given one (round
    // 6's operator: `--name rack-01`, then `--label "this machine"`).
    let label = name.map(|n| n.replace('"', "")).unwrap_or_else(|| "this machine".into());
    vec![
        // One line each (fewer words, docs/ui-words.md); how each works is
        // its manual's (`validator <command> --help`).
        (
            format!("validator run{d}"),
            "start it and leave it running, or install the service (validator service install)",
        ),
        // The page does the next two steps with no terminal (round 6's Pi
        // subject: init's steps never said so).
        (format!("validator open{d}"), "on its page, make the key and authorize it with your wallet"),
        (format!("validator keygen{d} --label \"{label}\""), "or, in another terminal, make the key"),
        (
            format!("validator grant phone{d} --account <your wallet address>"),
            "then authorize it with your phone's wallet (or grant sign-page, in a browser)",
        ),
        (format!("validator status{d}"), "see what it is doing"),
    ]
}

/// The cloud provider `--mode auto` chose data-center mode for (rc.26),
/// as `--json` gives it.
fn mode_auto(done: &Initialized) -> Option<&'static str> {
    match done.chosen {
        Chosen::Auto(provider) if done.config.mode == Mode::Rack => provider,
        _ => None,
    }
}

/// The line after "Wrote ..." when `--mode auto` chose data-center mode
/// (rc.26): that it did, and the way to home mode, `as_account` before
/// the command ([`as_account`]).
fn auto_words(done: &Initialized, as_account: &str) -> Option<String> {
    mode_auto(done).map(|provider| {
        format!(
            "It chose data-center mode by itself, since this is a cloud server ({provider}). For home mode with \
             Tor, run: {as_account}validator init{} --mode home --force",
            data_dir_flag(&done.data)
        )
    })
}

/// What goes before a command to type again (rc.26, the fourth and fifth
/// reviews), as this init ran: `sudo -u <the service's account> ` where it
/// set up the service's own folder, or ran as that account through sudo
/// (`USER` is the account and `SUDO_USER` is set), as on a .deb's server;
/// `sudo ` where it ran as root through sudo into another folder, which is
/// then root's; nothing for the holder's own init, nor on Windows.
fn as_account(
    platform: Option<crate::service::Platform>,
    data: &DataDir,
    user: Option<&str>,
    sudo_user: Option<&str>,
) -> String {
    use crate::service::Platform;
    match platform {
        Some(pl @ (Platform::Linux | Platform::MacOs)) => {
            let account = pl.default_user();
            let service_dir = data.root() == Path::new(&pl.default_data_dir(None));
            if service_dir || (sudo_user.is_some() && user == Some(account)) {
                format!("sudo -u {account} ")
            } else if sudo_user.is_some() && user == Some("root") {
                "sudo ".to_string()
            } else {
                String::new()
            }
        }
        _ => String::new(),
    }
}

/// The line beside the kept peers when `--force` without --mode kept the
/// mode the holder chose (rc.26).
fn kept_words(done: &Initialized) -> Option<String> {
    (done.chosen == Chosen::Kept).then(|| {
        let mode = if done.config.mode == Mode::Home { "home" } else { "data-center" };
        format!("Kept {mode} mode from config.toml.")
    })
}

/// What `init --json` prints.
fn json_of(done: &Initialized, validated: &node_api::Validated) -> serde_json::Value {
    let c = &done.config;
    let network = match c.network {
        NetworkChoice::Mainnet => "mainnet",
        NetworkChoice::Devnet => "devnet",
    };
    let mode = match c.mode {
        Mode::Home => "home",
        Mode::Rack => "rack",
    };
    json!({
        "data_dir": done.data.root(),
        "config": done.data.config(),
        "password_file": done.password_file,
        "password_created": done.password_created,
        "network": network,
        "mode": mode,
        // rc.26: the cloud provider when --mode auto chose a data center,
        // and whether --force kept the mode the holder chose.
        "mode_auto": mode_auto(done),
        "mode_kept": done.chosen == Chosen::Kept,
        "tor": validated.tor,
        "history": format!("{:?}", c.ethereum.history.mode).to_ascii_lowercase(),
        "warnings": done.warnings,
        "next": next_steps(&done.data, c.node.name.as_deref()).iter().map(|(cmd, _)| cmd.clone()).collect::<Vec<_>>(),
    })
}

/// `validator init`.
pub fn run(p: &Parsed) -> Res<()> {
    let done = init(p)?;
    let c = &done.config;
    let validated = c.validate().map_err(Fail::failed)?;
    if p.has("--json") {
        common::print_json(&json_of(&done, &validated));
        return Ok(());
    }
    let place = if c.mode == Mode::Home { "home" } else { "data center" };
    let net = if c.network == NetworkChoice::Mainnet { "the main network" } else { "a test network" };
    println!(
        "Wrote {} for a {place} validator on {net}, with Tor {}.",
        done.data.config().display(),
        if validated.tor { "on" } else { "off" }
    );
    let env = |k: &str| std::env::var(k).ok();
    let sudo = as_account(
        crate::service::Platform::current(),
        &done.data,
        env("USER").as_deref(),
        env("SUDO_USER").as_deref(),
    );
    if let Some(line) = auto_words(&done, &sudo) {
        println!("{line}");
    }
    // Who can read it, as it is (round 6's operator: "only its owner can
    // read it" of a file every user of a Windows machine could read).
    let open = common::readable_by_others(&done.password_file);
    let who = if open { "it is never printed" } else { "only its owner can read it; it is never printed" };
    if done.password_created {
        println!(
            "Wrote a new random keystore password to {} ({who}).",
            common::native_path(&done.password_file).display()
        );
    } else {
        println!("Kept the keystore password in {}.", common::native_path(&done.password_file).display());
    }
    if open {
        println!("Warning: every user of this machine can read the keystore password, which decrypts the keys.");
        if cfg!(windows) {
            println!(
                "  This folder lets them. Keep the data directory in your user profile (the default), install the \
                 service (it locks its folder down), or run:\n  {}",
                common::windows_private_command(done.data.root())
            );
        } else {
            println!("  chmod 700 {}", common::shell_word(&done.data.root().display().to_string()));
        }
    }
    if done.kept_peers > 0 {
        println!("Kept the {} peers you added (validator peers list).", done.kept_peers);
    }
    if let Some(line) = kept_words(&done) {
        println!("{line}");
    }
    match &done.devnet_identity {
        Some(Ok(from)) => println!(
            "Copied this devnet slot's peer identity from {} (the genesis names its peer ID).",
            common::native_path(from).display()
        ),
        Some(Err(from)) => println!(
            "This devnet slot needs its peer identity, which the genesis names: copy {} from the machine that ran \
             `validator devnet init` to {} before `validator run`.",
            common::native_path(from).display(),
            common::native_path(&done.data.p2p_identity()).display()
        ),
        None => {}
    }
    match (&c.network, &c.ethereum.own_node) {
        // A test network computes a practice history, recorded or made up
        // from a seed: no Ethereum server is asked (round 2: init said
        // "public servers" for a devnet; round 5: "recorded" of a made-up
        // one).
        (NetworkChoice::Devnet, _) => {
            println!("A test network reads its practice history, so it asks no Ethereum server.")
        }
        (_, Some(_)) => println!("It reads Ethereum from your own node and checks every answer."),
        (_, None) => println!("It reads Ethereum from public servers and checks every answer."),
    }
    for w in &done.warnings {
        println!("Warning: {w}");
    }
    println!("\nNext:");
    for (i, (cmd, what)) in next_steps(&done.data, c.node.name.as_deref()).iter().enumerate() {
        println!("  {}. {cmd}\n     {what}", i + 1);
    }
    if service_folder(crate::service::Platform::current(), &done.data) {
        println!("  {SERVICE_GUIDE}");
    }
    println!("\n{}", crate::cli::NEVER_DM);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli;

    fn parsed(s: &str) -> Parsed {
        cli::parse(&cli::INIT, &s.split_whitespace().map(str::to_string).collect::<Vec<_>>()).unwrap()
    }

    pub fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("validator-init-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        d
    }

    /// A desktop's firmware strings: `--mode auto` chooses home on it.
    const DESKTOP: &str = "Dell Inc.\nXPS 13 9340\nDell Inc.\n";
    /// An AWS virtual machine's.
    const EC2: &str = "Amazon EC2\nm7g.large\nAmazon EC2\n";

    /// `init` on a desktop, whatever machine runs the tests (CI's are cloud
    /// servers): the firmware is given, never read.
    fn init_at_home(p: &Parsed) -> Res<Initialized> {
        init_on(p, DESKTOP)
    }

    /// The configuration the flags describe on a desktop.
    fn flags(p: &Parsed) -> Res<Config> {
        config_from_flags(p, DESKTOP, None).map(|(c, _)| c)
    }

    /// rc.26: `--mode auto`, and init without --mode on the main network,
    /// choose data center where the firmware names a public cloud provider,
    /// and home elsewhere; a devnet's default stays data center; a mode
    /// named is the one used, whatever the firmware; without --mode, a mode
    /// the holder chose before is kept.
    #[test]
    fn auto_chooses_a_data_center_on_a_cloud_servers_firmware_only() {
        let mode = |s: &str, fw: &str| config_from_flags(&parsed(s), fw, None).map(|(c, how)| (c.mode, how)).unwrap();
        assert_eq!(mode("", EC2), (Mode::Rack, Chosen::Auto(Some("Amazon EC2"))), "the default is auto");
        assert_eq!(mode("--mode auto", EC2), (Mode::Rack, Chosen::Auto(Some("Amazon EC2"))));
        assert_eq!(mode("", DESKTOP), (Mode::Home, Chosen::Auto(None)));
        assert_eq!(mode("--mode auto", ""), (Mode::Home, Chosen::Auto(None)), "no firmware strings (macOS)");
        // A hypervisor on one's own desktop is no cloud server.
        assert_eq!(mode("", "innotek GmbH\nVirtualBox\n"), (Mode::Home, Chosen::Auto(None)));
        // OpenStack also runs private and home-lab clouds: only offered.
        assert_eq!(mode("", "OpenStack Foundation\nOpenStack Nova\n"), (Mode::Home, Chosen::Auto(None)));
        // Named: the firmware is never read for it.
        assert_eq!(mode("--mode home", EC2), (Mode::Home, Chosen::Given));
        assert_eq!(mode("--mode datacenter", DESKTOP), (Mode::Rack, Chosen::Given));
        assert_eq!(mode("--mode rack", DESKTOP), (Mode::Rack, Chosen::Given));
        // Kept without --mode; --mode, auto included, still decides.
        let kept = |s: &str, m: Mode| config_from_flags(&parsed(s), EC2, Some(m)).map(|(c, how)| (c.mode, how));
        assert_eq!(kept("", Mode::Home).unwrap(), (Mode::Home, Chosen::Kept));
        assert_eq!(kept("", Mode::Rack).unwrap(), (Mode::Rack, Chosen::Kept));
        assert_eq!(kept("--mode auto", Mode::Home).unwrap(), (Mode::Rack, Chosen::Auto(Some("Amazon EC2"))));
        assert_eq!(kept("--mode home", Mode::Rack).unwrap(), (Mode::Home, Chosen::Given));
        // Data-center mode's defaults: Tor off, unless asked.
        let (c, _) = config_from_flags(&parsed(""), EC2, None).unwrap();
        assert!(!c.validate().unwrap().tor);
        let (c, _) = config_from_flags(&parsed("--tor on"), EC2, None).unwrap();
        assert!(c.validate().unwrap().tor, "--tor still decides");
        let e = config_from_flags(&parsed("--mode cloud"), EC2, None).unwrap_err();
        assert!(e.code == cli::exit::USAGE && e.msg.contains("home, datacenter or auto"), "{}", e.msg);
    }

    /// rc.26: the record of data-center mode chosen by itself is written
    /// with config.toml, and goes when the holder names a mode, or auto
    /// chooses home; an existing config.toml is never touched without
    /// --force, the record with it. `--force` without --mode keeps a mode
    /// the holder chose, and chooses again only one chosen by itself.
    #[test]
    fn the_record_of_a_mode_chosen_by_itself_is_kept_only_while_it_holds() {
        let d = temp("mode-auto");
        let data = DataDir::new(&d);
        let at = |args: &str| format!("--data-dir {} {args}", d.display());
        let done = init_on(&parsed(&at("")), EC2).unwrap();
        assert_eq!((done.config.mode, done.chosen), (Mode::Rack, Chosen::Auto(Some("Amazon EC2"))));
        assert_eq!(std::fs::read_to_string(data.mode_auto()).unwrap(), "Amazon EC2\n");
        assert_eq!(node::api::mode_auto_of(&data).as_deref(), Some("Amazon EC2"), "as the node reads it");
        assert!(done.warnings.iter().all(|w| !w.contains("mode-auto")), "{:?}", done.warnings);
        // An existing config.toml: refused without --force, nothing changed.
        let before = std::fs::read(data.config()).unwrap();
        let refused = init_on(&parsed(&at("--mode home")), EC2).unwrap_err();
        assert_eq!(refused.code, cli::exit::USAGE);
        assert!(refused.msg.contains("the password and the peers you added are kept)"), "{}", refused.msg);
        // Chosen by itself: --force alone would choose again, so no mode is
        // named as kept (the fourth review).
        let refused = init_on(&parsed(&at("")), EC2).unwrap_err();
        assert!(refused.msg.contains("the password and the peers you added are kept)"), "{}", refused.msg);
        assert_eq!(std::fs::read(data.config()).unwrap(), before);
        assert!(data.mode_auto().exists());
        // --force alone where it chose by itself: it chooses again.
        let done = init_on(&parsed(&at("--force")), EC2).unwrap();
        assert_eq!(done.chosen, Chosen::Auto(Some("Amazon EC2")));
        assert!(data.mode_auto().exists());
        // The holder names a mode: the record goes, even for the same mode.
        init_on(&parsed(&at("--force --mode datacenter")), EC2).unwrap();
        assert_eq!(Config::load(&data.config()).unwrap().mode, Mode::Rack);
        assert!(!data.mode_auto().exists());
        // Chosen by itself again.
        init_on(&parsed(&at("--force --mode auto")), EC2).unwrap();
        assert!(data.mode_auto().exists());
        // Home on a cloud server, chosen by the holder, stays home through
        // --force alone, with no record (the setup lead's review, rc.26).
        init_on(&parsed(&at("--force --mode home")), EC2).unwrap();
        assert_eq!(Config::load(&data.config()).unwrap().mode, Mode::Home);
        assert!(!data.mode_auto().exists());
        let refused = init_on(&parsed(&at("")), EC2).unwrap_err();
        assert!(refused.msg.contains("the peers you added and the mode you chose are kept)"), "{}", refused.msg);
        let done = init_on(&parsed(&at("--force")), EC2).unwrap();
        assert_eq!((done.config.mode, done.chosen), (Mode::Home, Chosen::Kept));
        assert_eq!(Config::load(&data.config()).unwrap().mode, Mode::Home);
        assert!(!data.mode_auto().exists());
        // A record left beside a home config.toml (changed by hand, before
        // a start removed it) never undoes that home (the re-judge, rc.26).
        std::fs::write(data.mode_auto(), "Amazon EC2\n").unwrap();
        let done = init_on(&parsed(&at("--force")), EC2).unwrap();
        assert_eq!((done.config.mode, done.chosen), (Mode::Home, Chosen::Kept));
        assert!(!data.mode_auto().exists(), "the stale record goes");
        // A data center the holder chose stays one on a desktop too.
        init_on(&parsed(&at("--force --mode datacenter")), DESKTOP).unwrap();
        let done = init_on(&parsed(&at("--force")), DESKTOP).unwrap();
        assert_eq!((done.config.mode, done.chosen), (Mode::Rack, Chosen::Kept));
        // Auto at home leaves no record, and removes one left from before.
        init_on(&parsed(&at("--force --mode auto")), EC2).unwrap();
        assert!(data.mode_auto().exists());
        let done = init_on(&parsed(&at("--force")), DESKTOP).unwrap();
        assert_eq!((done.config.mode, done.chosen), (Mode::Home, Chosen::Auto(None)));
        assert!(!data.mode_auto().exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// rc.26: what init prints of the mode, and its --json: a data center
    /// chosen by itself names the provider and the way to home mode; a mode
    /// --force kept says so beside the kept peers; a mode named says
    /// nothing more.
    #[test]
    fn init_says_how_it_chose_the_mode() {
        let d = temp("mode-words");
        let at = |args: &str| format!("--data-dir {} {args}", d.display());
        let json = |done: &Initialized| json_of(done, &done.config.validate().unwrap());
        let done = init_on(&parsed(&at("")), EC2).unwrap();
        assert_eq!(
            auto_words(&done, "").unwrap(),
            format!(
                "It chose data-center mode by itself, since this is a cloud server (Amazon EC2). For home mode with \
                 Tor, run: validator init{} --mode home --force",
                data_dir_flag(&DataDir::new(&d))
            )
        );
        assert!(data_dir_flag(&DataDir::new(&d)).starts_with(" --data-dir "), "the folder it was given");
        assert_eq!(kept_words(&done), None);
        let j = json(&done);
        assert_eq!((j["mode"].as_str(), j["mode_auto"].as_str()), (Some("rack"), Some("Amazon EC2")));
        assert_eq!((j["mode_kept"].as_bool(), j["tor"].as_bool()), (Some(false), Some(false)));
        let done = init_on(&parsed(&at("--force --mode home")), EC2).unwrap();
        assert_eq!((auto_words(&done, ""), kept_words(&done)), (None, None));
        assert!(json(&done)["mode_auto"].is_null());
        let done = init_on(&parsed(&at("--force")), EC2).unwrap();
        assert_eq!(auto_words(&done, ""), None);
        assert_eq!(kept_words(&done).as_deref(), Some("Kept home mode from config.toml."));
        let j = json(&done);
        assert_eq!((j["mode"].as_str(), j["mode_kept"].as_bool()), (Some("home"), Some(true)));
        assert!(j["mode_auto"].is_null());
        let done = init_on(&parsed(&at("--force --mode auto")), DESKTOP).unwrap();
        assert_eq!((auto_words(&done, ""), kept_words(&done)), (None, None), "home chosen by itself says nothing more");
        let done = init_on(&parsed(&at("--force --mode auto")), EC2).unwrap();
        let line = auto_words(&done, "sudo -u validator6529 ").unwrap();
        assert!(line.contains("run: sudo -u validator6529 validator init --data-dir "), "{line}");
        let _ = std::fs::remove_dir_all(&d);
    }

    /// rc.26 (the fourth and fifth reviews): the way to home mode is typed
    /// as the service's account where init set up its folder, or ran as it
    /// through sudo; with sudo where root's sudo made the folder; as the
    /// holder anywhere else.
    #[test]
    fn the_way_to_home_mode_names_the_service_account_where_it_runs_as_one() {
        use crate::service::Platform;
        let service = DataDir::new(Platform::Linux.default_data_dir(None));
        let own = DataDir::new("/home/op/.local/share/6529-validator");
        let sudo = Some("op");
        assert_eq!(as_account(Some(Platform::Linux), &service, Some("root"), None), "sudo -u validator6529 ");
        assert_eq!(as_account(Some(Platform::Linux), &own, Some("validator6529"), sudo), "sudo -u validator6529 ");
        assert_eq!(as_account(Some(Platform::Linux), &own, Some("op"), None), "", "the holder's own folder");
        assert_eq!(as_account(Some(Platform::Linux), &own, Some("root"), sudo), "sudo ", "root's sudo: root's folder");
        assert_eq!(as_account(Some(Platform::Linux), &own, Some("root"), None), "", "root's own shell");
        let mac = DataDir::new(Platform::MacOs.default_data_dir(None));
        assert_eq!(as_account(Some(Platform::MacOs), &mac, Some("root"), sudo), "sudo -u _validator6529 ");
        let win = DataDir::new(Platform::Windows.default_data_dir(None));
        assert_eq!(as_account(Some(Platform::Windows), &win, None, None), "", "an Administrator's PowerShell");
        assert_eq!(as_account(None, &service, None, None), "");
    }

    /// Round 2: init listed the grant before `validator run`, and `grant
    /// draft` then failed with "start the node"; `init --force` dropped the
    /// peers added with `validator peers add`.
    #[test]
    fn the_next_steps_start_the_node_first_and_force_keeps_the_peers() {
        let d = temp("force-peers");
        let data = DataDir::new(&d);
        let steps = next_steps(&data, None);
        assert!(steps[0].0.starts_with("validator run"), "{steps:?}");
        // Round 6: the page does the key and the authorization; init said
        // nothing of it, and labelled the key "this machine" whatever
        // --name said.
        assert!(steps[1].0.starts_with("validator open"), "{steps:?}");
        assert!(steps[2].0.starts_with("validator keygen"), "{steps:?}");
        assert!(steps[2].0.ends_with("--label \"this machine\""), "{steps:?}");
        assert!(steps[3].0.starts_with("validator grant phone"), "{steps:?}");
        assert!(next_steps(&data, Some("rack-01"))[2].0.ends_with("--label \"rack-01\""));
        init_at_home(&parsed(&format!("--data-dir {} --mode rack", d.display()))).unwrap();
        let path = d.join("config.toml");
        let mut c = Config::load(&path).unwrap();
        let peer = "/ip4/192.0.2.7/tcp/4001/p2p/12D3KooWExamplePeerOfAFriend".to_string();
        c.p2p.bootstrap.push(peer.clone());
        std::fs::write(&path, c.to_toml()).unwrap();
        let args = format!("--data-dir {} --force --mode rack --tor off", d.display());
        let again = init_at_home(&parsed(&args)).unwrap();
        assert_eq!(again.kept_peers, 1);
        assert_eq!(Config::load(&path).unwrap().p2p.bootstrap, vec![peer]);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// 0.31.1: on a .deb, init's steps (6529.io's cloud-init line, or by
    /// hand) started with `validator run`, beside the running service, and
    /// the postinst's with the page: two lists for one install. Init on the
    /// Linux service's folder gives the service's steps, and the postinst
    /// prints the same ones, with the same line under them. Must fail: init
    /// on /var/lib/6529-validator listing `validator run`, or a postinst
    /// with a list of its own.
    #[test]
    fn init_on_the_services_folder_gives_the_postinsts_steps() {
        use crate::service::Platform;
        let deb = DataDir::new(Platform::Linux.default_data_dir(None));
        let steps = steps_for(Some(Platform::Linux), &deb, None);
        let cmds: Vec<&str> = steps.iter().map(|(cmd, _)| cmd.as_str()).collect();
        assert_eq!(
            cmds,
            ["sudo validator service restart", "validator open", "validator open --print", "validator status"]
        );
        assert_eq!(steps.iter().map(|(_, what)| *what).collect::<Vec<_>>(), SERVICE_STEPS.map(|(_, w)| w));
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging/deb/postinst");
        let postinst = std::fs::read_to_string(path).unwrap();
        for (cmd, what) in SERVICE_STEPS {
            assert!(postinst.contains(&format!("step \"{cmd}\" \"{what}\"")), "the postinst's steps: {cmd}");
        }
        assert!(postinst.contains(&format!("echo \"    {SERVICE_GUIDE}\"\n")), "the guide, indented as init's");
        assert_eq!(postinst.matches("echo \"  Next:\"").count(), 1, "one list in the postinst");
        // Anywhere else, the holder's own steps, `validator run` first.
        let own = DataDir::new("/home/op/.local/share/6529-validator");
        assert!(steps_for(Some(Platform::Linux), &own, None)[0].0.starts_with("validator run --data-dir"));
        assert!(steps_for(Some(Platform::MacOs), &deb, None)[0].0.starts_with("validator run"), "the .deb is Linux's");
    }

    #[test]
    fn writes_a_config_that_reads_back_and_a_private_password() {
        let d = temp("basic");
        let done = init_at_home(&parsed(&format!("--data-dir {} --name Closet", d.display()))).unwrap();
        assert!(done.password_created);
        let pw = std::fs::read_to_string(d.join("secrets").join("password")).unwrap();
        assert_eq!(pw.len(), 44, "32 bytes in base64");
        let back = Config::load(&d.join("config.toml")).unwrap();
        assert_eq!(back, done.config);
        assert_eq!(back.node.name.as_deref(), Some("Closet"));
        for (dir, _) in layout(&DataDir::new(&d)) {
            assert!(dir.is_dir(), "{}", dir.display());
        }
        #[cfg(unix)]
        assert!(!common::readable_by_others(&d.join("secrets").join("password")));
        // A second init refuses without --force, and --force keeps the password.
        assert_eq!(init_at_home(&parsed(&format!("--data-dir {}", d.display()))).unwrap_err().code, cli::exit::USAGE);
        let again = init_at_home(&parsed(&format!("--data-dir {} --force --mode rack", d.display()))).unwrap();
        assert!(!again.password_created);
        assert_eq!(std::fs::read_to_string(d.join("secrets").join("password")).unwrap(), pw);
        assert_eq!(Config::load(&d.join("config.toml")).unwrap().mode, Mode::Rack);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn flags_become_config_fields() {
        let c = flags(&parsed(
            "--execution own=http://127.0.0.1:18545,https://rpc.example --own-execution http://127.0.0.1:8545 \
             --own-beacon http://127.0.0.1:5052 --history full --tor off --ui-bind 127.0.0.1:7000",
        ))
        .unwrap();
        assert_eq!(c.ethereum.execution.len(), 2);
        assert!(c.ethereum.own_node.is_some());
        assert_eq!(c.ethereum.history.mode, HistoryChoice::Full);
        assert_eq!(c.tor.enabled, Some(false));
        assert_eq!(c.ui.bind.as_deref(), Some("127.0.0.1:7000"));
        let v = c.validate().unwrap();
        assert!(v.warnings.iter().any(|w| w.contains("IP address")), "Tor off at home warns");
    }

    /// Round 2's operator: `init --network devnet` came up at home with Tor
    /// on, unlike `devnet init`'s nodes, and never reached its loopback
    /// peers. A devnet node is a rack unless --mode says otherwise.
    #[test]
    fn a_devnet_node_is_a_rack_by_default() {
        let d = temp("devnet-rack");
        std::fs::create_dir_all(&d).unwrap();
        let g = d.join("devnet.toml");
        std::fs::write(
            &g,
            "format = 1
name = \"t\"
epoch_real_unix_ms = 0
first_day = 20750
last_day = 20760
             cycle_seconds = 720
[bundles]
kind = \"synthetic\"
seed = 1
[[identities]]
             wallets = [\"0x1111111111111111111111111111111111111111\"]
rank = 1
[[nodes]]
name = \"node-0\"
             listen = \"/ip4/127.0.0.1/tcp/47100\"
peer_id = \"x\"
ui_bind = \"127.0.0.1:46100\"
bootstrap = true
",
        )
        .unwrap();
        let c = flags(&parsed(&format!("--network devnet --devnet-genesis {}", g.display()))).unwrap();
        assert_eq!(c.mode, Mode::Rack);
        assert!(!c.validate().unwrap().tor, "a rack has Tor off");
        // Round 6's operator: the slot's page port is the genesis's, not
        // 6529 (which another validator held); --ui-bind still decides.
        assert_eq!(c.ui.bind.as_deref(), Some("127.0.0.1:46100"));
        let c = flags(&parsed(&format!("--network devnet --devnet-genesis {} --ui-bind 127.0.0.1:46999", g.display())))
            .unwrap();
        assert_eq!(c.ui.bind.as_deref(), Some("127.0.0.1:46999"));
        // A genesis that is not there: exit 1, one line (round 6).
        let f = flags(&parsed(&format!("--network devnet --devnet-genesis {}", d.join("gone.toml").display())))
            .unwrap_err();
        assert_eq!(f.code, cli::exit::FAILED);
        let c = flags(&parsed(&format!("--network devnet --devnet-genesis {} --mode home", g.display()))).unwrap();
        assert_eq!(c.mode, Mode::Home, "--mode still decides");
        // rc.27: init writes no keep_awake, whose default is on for the
        // main network on a Mac or a Windows PC, and off for a devnet's node.
        assert!(!c.keeps_awake("macos") && c.node.keep_awake.is_none());
        let main = flags(&parsed("--mode home")).unwrap();
        assert_eq!(main.node.keep_awake, None);
        assert!(main.keeps_awake("macos") && main.keeps_awake("windows") && !main.keeps_awake("linux"));
        assert_eq!(flags(&parsed("")).unwrap().mode, Mode::Home, "mainnet's default, auto, is home on a desktop");
        // rc.26: a devnet's default is a data center on any firmware and
        // over any config.toml, as `devnet init` makes its nodes, never one
        // chosen by itself.
        let devnet = format!("--network devnet --devnet-genesis {}", g.display());
        let (c, how) = config_from_flags(&parsed(&devnet), EC2, Some(Mode::Home)).unwrap();
        assert_eq!((c.mode, how), (Mode::Rack, Chosen::Given));
        // Round 3's operator: no init flag took the history from the
        // network on a devnet; `--history network` does.
        let c =
            flags(&parsed(&format!("--network devnet --devnet-genesis {} --history network", g.display()))).unwrap();
        assert!(c.devnet.as_ref().unwrap().history_from_network);
        assert!(c.validate().is_ok());
        let c = flags(&parsed(&format!("--network devnet --devnet-genesis {}", g.display()))).unwrap();
        assert!(!c.devnet.unwrap().history_from_network, "the recorded history by default");
        // Round 3's operator: a node joined by hand failed at its first run,
        // "the identity ... is not the genesis's peer ID". init takes the
        // slot's identity from the devnet's folder when it is there.
        let node = d.join("joined");
        let c = flags(&parsed(&format!("--network devnet --devnet-genesis {}", g.display()))).unwrap();
        let data = DataDir::new(node.clone());
        let folder = c.devnet.as_ref().unwrap().genesis.parent().unwrap().to_path_buf();
        let slot = DataDir::new(folder.join("node-0")).p2p_identity();
        assert_eq!(devnet_identity(&c, &data).unwrap(), Some(Err(slot.clone())));
        std::fs::create_dir_all(slot.parent().unwrap()).unwrap();
        std::fs::write(&slot, b"the slot's identity").unwrap();
        assert_eq!(devnet_identity(&c, &data).unwrap(), Some(Ok(slot.clone())));
        assert_eq!(std::fs::read(data.p2p_identity()).unwrap(), b"the slot's identity");
        // One already there is kept.
        std::fs::write(&slot, b"another").unwrap();
        assert_eq!(devnet_identity(&c, &data).unwrap(), None);
        assert_eq!(std::fs::read(data.p2p_identity()).unwrap(), b"the slot's identity");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn bad_flags_are_usage_errors() {
        for bad in [
            "--mode cloud",
            "--tor maybe",
            "--history some",
            "--execution ftp://x",
            "--own-execution http://127.0.0.1:8545",
            "--checkpoint 0x12",
            "--ui-bind 0.0.0.0:6529",
            "--ui-bind 127.0.0.1:6529",
            "--network devnet",
            "--node-index 1",
        ] {
            let e = flags(&parsed(bad)).unwrap_err();
            assert_eq!(e.code, cli::exit::USAGE, "{bad}");
        }
    }

    #[test]
    fn an_existing_password_file_is_used_and_never_replaced() {
        let d = temp("pwfile");
        std::fs::create_dir_all(&d).unwrap();
        let pf = d.join("my-password");
        std::fs::write(&pf, "correct horse").unwrap();
        let args = format!("--data-dir {} --password-file {}", d.join("data").display(), pf.display());
        let done = init_at_home(&parsed(&args)).unwrap();
        assert!(!done.password_created);
        assert_eq!(done.password_file, pf);
        assert_eq!(std::fs::read_to_string(&pf).unwrap(), "correct horse");
        let _ = std::fs::remove_dir_all(&d);
    }
}
