//! The 6529 Validator command-line program. See `validator --help` for
//! the installed commands and `validator --version --json` for the source
//! version, TDH rule and build type. The [`cli`] module defines the flags.
//!
//! The `compute` command takes a cycle day or a calendar date.
//! ```text
//! validator compute --day N --out DIR [--store DIR] [--force]
//!     [--rpc LIST] [--beacon LIST] [--history-rpc LIST] [--archive-rpc LIST]
//!     [--checkpoint 0xROOT] [--workers N] [--rpc-rate CALLS] [--code-commit SHA]
//!     [--tor on|off]
//! ```
//!
//! It computes cycle N's TDH v1.4 and roots in the development mode: the
//! history of A_N from `eth_getLogs`, labelled UNCHECKED in every output,
//! until 6529's own Ethereum node serves receipts from genesis (D118, P54).
//! `--date YYYYMMDD` names the cycle by date instead of `--day`.
//!
//! Exit codes: 0 done; 1 failed; 2 usage; 3 waiting (B_N + 1 is not
//! finalized yet: try again later); 4 not yet (a subcommand a lane has not
//! built).

// Denied, and allowed only where a system call has no safe binding: the
// updater's Windows calls in src/updater/windows.rs, module `sys` (the
// token, its folder made with its permissions and their reading, the
// process's policy on links, WinVerifyTrust), Linux's geteuid and
// renameat2 in src/updater/linux.rs, the Mac updater's killpg in
// src/updater/macos.rs, the updater's geteuid and umask in
// src/updater/mod.rs, a test's mkfifo in src/updater/tests.rs, threads'
// priorities in src/priority.rs, and glibc's malloc_trim and mallinfo2 in
// src/memtrim.rs.
#![deny(unsafe_code)]

// A release build carries no test-feed code: neither the test key nor
// the local feed's plain http. Turning on releases' or node-outbound's
// `test-feed` without this crate's own fails here, at compile time.
#[cfg(not(feature = "test-feed"))]
const _: () = assert!(
    !releases::TEST_FEED && !node_outbound::PLAIN_HTTP,
    "a test-feed dependency in a release build: build with --features test-feed, or without it everywhere"
);

mod alert;
mod api_client;
mod autodl;
mod awards;
mod backups;
mod chain;
mod checkpoint;
mod cli;
mod common;
mod compute;
mod config;
#[cfg(test)]
mod crosscheck;
mod devnet;
mod diagnose;
mod download;
mod firewall;
mod grant;
mod grant_phone;
mod id;
mod identity;
mod init;
mod keepawake;
mod keygen;
mod logfile;
mod memtrim;
mod notes;
mod open;
mod output;
mod pause;
mod peers;
mod priority;
mod progress;
mod proxy;
mod run;
mod service;
mod smlog;
mod software;
mod stall;
mod status;
mod torspeed;
mod update;
mod updater;
mod vectors;
mod vectors_embedded;
mod verify;

use config::{Servers, ENV_ARCHIVE, ENV_BEACON, ENV_CHECKPOINT, ENV_HISTORY, ENV_RPC};
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "usage:
  validator compute (--day N | --date YYYYMMDD) --out DIR [options]
  validator --version [--json]

options:
  --store DIR           history store kept between days (default: DIR/../store)
  --rpc LIST            execution JSON-RPC servers for headers      [env VALIDATOR_RPC]
  --beacon LIST         beacon API servers for the light client     [env VALIDATOR_BEACON]
  --history-rpc LIST    eth_getLogs servers for the history          [env VALIDATOR_HISTORY_RPC]
  --archive-rpc LIST    eth_getProof servers for the floors at B_N  [env VALIDATOR_ARCHIVE_RPC]
  --checkpoint 0xROOT   trusted beacon block root                   [env VALIDATOR_CHECKPOINT]
  --workers N           header-walk workers (default 6)
  --rpc-rate CALLS      calls a second to each execution server (default 15)
  --code-commit SHA     the commit this binary was built from      [env VALIDATOR_CODE_COMMIT]
  --tor on|off          every remote server through the built-in Tor client (default off;
                        its state in tor/ beside the store)
  --force               replace an existing run in DIR
  --wallet-list FILE    also write the day's TDH wallet list with its cutoff block, for
                        chain-schedule genesis-release; no day file changes

A LIST is comma-separated `name=url` or `url` entries. Without one, public
servers are used. History is taken from eth_getLogs on trust: every output
is labelled UNCHECKED.

exit codes: 0 done, 1 failed, 2 wrong command, 3 waiting for Ethereum to confirm the day's last block";

/// Command-line flags as `--name value` pairs, and bare switches.
struct Flags {
    values: Vec<(String, String)>,
    switches: Vec<String>,
}

const SWITCHES: [&str; 1] = ["--force"];
const VALUED: [&str; 14] = [
    "--day",
    "--date",
    "--out",
    "--store",
    "--rpc",
    "--beacon",
    "--history-rpc",
    "--archive-rpc",
    "--checkpoint",
    "--workers",
    "--rpc-rate",
    "--code-commit",
    "--tor",
    "--wallet-list",
];

fn parse_flags(args: &[String]) -> Result<Flags, String> {
    let mut f = Flags { values: vec![], switches: vec![] };
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if SWITCHES.contains(&a.as_str()) {
            f.switches.push(a.clone());
            i += 1;
        } else if VALUED.contains(&a.as_str()) {
            let v = args.get(i + 1).ok_or_else(|| format!("{a} needs a value"))?;
            if f.values.iter().any(|(k, _)| k == a) {
                return Err(format!("{a} given twice"));
            }
            f.values.push((a.clone(), v.clone()));
            i += 2;
        } else {
            return Err(format!("unknown argument {a:?}"));
        }
    }
    Ok(f)
}

impl Flags {
    fn get(&self, k: &str) -> Option<&str> {
        self.values.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str())
    }

    fn has(&self, k: &str) -> bool {
        self.switches.iter().any(|s| s == k)
    }
}

fn compute_args(args: &[String]) -> Result<compute::ComputeArgs, String> {
    let f = parse_flags(args)?;
    let day: u64 = match (f.get("--day"), f.get("--date")) {
        (Some(d), None) => d.replace(['_', ','], "").parse().map_err(|_| format!("--day {d:?} is not a day number"))?,
        (None, Some(d)) => tdh_core::cycle::day_number(d)?.try_into().map_err(|_| "--date before 1970".to_string())?,
        _ => return Err("give exactly one of --day and --date".into()),
    };
    let out = PathBuf::from(f.get("--out").ok_or("--out DIR is required")?);
    let store = match f.get("--store") {
        Some(s) => PathBuf::from(s),
        None => out.parent().map(|p| p.join("store")).unwrap_or_else(|| PathBuf::from("store")),
    };
    let d = Servers::public_defaults();
    let servers = Servers {
        rpc: config::resolve(f.get("--rpc"), ENV_RPC, d.rpc)?,
        beacon: config::resolve(f.get("--beacon"), ENV_BEACON, d.beacon)?,
        history: config::resolve(f.get("--history-rpc"), ENV_HISTORY, d.history)?,
        archive: config::resolve(f.get("--archive-rpc"), ENV_ARCHIVE, d.archive)?,
    };
    let checkpoint = match f.get("--checkpoint").map(str::to_string).or_else(|| std::env::var(ENV_CHECKPOINT).ok()) {
        Some(c) => Some(config::parse_root(&c)?),
        None => None,
    };
    let workers = match f.get("--workers") {
        Some(w) => w.parse().map_err(|_| format!("--workers {w:?}"))?,
        None => 6,
    };
    let rpc_rate: f64 = match f.get("--rpc-rate") {
        Some(r) => r.parse().ok().filter(|r: &f64| *r > 0.0).ok_or_else(|| format!("--rpc-rate {r:?}"))?,
        None => 15.0,
    };
    let code_commit = f
        .get("--code-commit")
        .map(str::to_string)
        .or_else(|| std::env::var("VALIDATOR_CODE_COMMIT").ok())
        .or_else(|| option_env!("VALIDATOR_CODE_COMMIT").map(str::to_string))
        .unwrap_or_else(|| "unknown".into());
    let tor = match f.get("--tor") {
        None | Some("off") => false,
        Some("on") => true,
        Some(other) => return Err(format!("--tor {other:?}: on or off")),
    };
    Ok(compute::ComputeArgs {
        tor,
        day,
        out,
        store,
        servers,
        checkpoint,
        workers,
        rpc_rate,
        code_commit,
        force: f.has("--force"),
        wallet_list: f.get("--wallet-list").map(PathBuf::from),
    })
}

/// Print the application release, source revision and TDH rule.
#[cfg(not(feature = "test-feed"))]
fn version() -> String {
    version_line(node_api::RELEASE, software::code_commit())
}

/// A test-feed build's `--version`: the same line, then
/// `releases::TEST_FEED_MARK`, so nobody mistakes it for a release.
#[cfg(feature = "test-feed")]
fn version() -> String {
    format!("{}\n{}", version_line(node_api::RELEASE, software::code_commit()), releases::TEST_FEED_MARK)
}

/// The `--version` line of release `version` built from `commit`: the
/// short commit tells two builds of one release apart, as `--version
/// --json`'s `commit` does in full (language round 3: the page said
/// 0.1.0-rc.5 and `--version` said 0.1.0, with the rule's name twice).
fn version_line(version: &str, commit: &str) -> String {
    let rule = tdh_core::RULE_VERSION;
    let tdh = rule.strip_prefix("tdh-v").unwrap_or(rule);
    let short = commit.get(..7).filter(|_| commit.bytes().all(|b| b.is_ascii_hexdigit()));
    let build = short.map_or_else(|| "commit unknown".to_string(), str::to_string);
    format!("validator {version} ({build}, TDH v{tdh})")
}

/// `validator --version --json`: the same, with the build's commit and target
/// and the softwareId its CycleReports carry: `"build": "release"` when the
/// release manifest beside the executable lists it (software.rs), else
/// `"development"` and why. Installers' checks read it: `version` is
/// Cargo's (the archives' names), `release` the full name. A test-feed
/// build adds `"test_feed": true`; no other build has the field.
/// `chain_genesis` is the 6529 chain's genesis compiled in: the keccak256
/// of its files, the chain's NETWORK_ID and the genesisFilesRoot they
/// build, named as genesis.hashes names them, or `null` for a build that
/// carries none. The release's verify job checks it against genesis.hashes
/// (packaging/scripts/genesis_slot.py carried). `tdh_days_from_ms` is when
/// that chain takes in TDH days (chain-node `tdh_from`, Unix ms), `null`
/// for a chain that takes them at once or never, or no genesis; the ops
/// script that signs a release refuses one less than 24 h ahead.
fn version_json() -> String {
    let (id, kind) = software::software_id();
    let exe =
        std::env::current_exe().and_then(|p| p.canonicalize()).map(|p| common::strip_verbatim(p).display().to_string());
    let mut v = serde_json::json!({
        "version": node_api::VERSION,
        "release": node_api::RELEASE,
        "tdh_rule_version": tdh_core::RULE_VERSION,
        "commit": software::code_commit(),
        "target": software::target(),
        "executable": exe.unwrap_or_default(),
        "software_id": node_api::hex::h32(&id),
        "build": if kind == software::Kind::Release { "release" } else { "development" },
        "chain_genesis": chain_node::genesis::carried().map(|h| {
            let x = node_api::hex::h32;
            serde_json::json!({
                "networkId": x(&h.network_id),
                "roster": x(&h.roster),
                "schedule": x(&h.schedule),
                "leftOut": x(&h.left_out),
                "genesisFilesRoot": x(&h.genesis_files_root),
            })
        }),
        "tdh_days_from_ms": chain_node::genesis::carried().and_then(|h| chain_node::tdh_from::switch_ms(&h.network_id)),
    });
    if let software::Kind::Development(why) = kind {
        v["reason"] = why.into();
    }
    if releases::TEST_FEED {
        v["test_feed"] = true.into();
    }
    serde_json::to_string_pretty(&v).unwrap_or_default()
}

fn compute_main(args: &[String]) -> ExitCode {
    match args.first().map(String::as_str) {
        Some("compute") if args.iter().any(|a| a == "--help" || a == "-h") => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
        Some("compute") => {
            let a = match compute_args(&args[1..]) {
                Ok(a) => a,
                Err(e) => {
                    eprintln!("validator compute: {e}\n\n{USAGE}");
                    return ExitCode::from(2);
                }
            };
            eprintln!(
                "[UNCHECKED] validator compute: cycle {} ({}), out {}, store {}",
                a.day,
                output::date_of_day(a.day),
                a.out.display(),
                a.store.display()
            );
            match compute::run(&a) {
                Ok(s) => {
                    println!(
                        "cycle {} ({}), mode {}",
                        s["day"],
                        s["date"].as_str().unwrap_or(""),
                        s["mode"].as_str().unwrap_or("")
                    );
                    println!(
                        "B_N {} {}; identities {}, wallets {}; total boosted TDH {}",
                        s["cutoff"]["block"],
                        s["cutoff"]["hash"].as_str().unwrap_or(""),
                        s["counts"]["identities"],
                        s["counts"]["wallets"],
                        s["totals"]["boosted_tdh"].as_str().unwrap_or("")
                    );
                    for k in ["cycleRoot", "walletRoot", "tokenRoot", "historyRoot", "logsRoot", "floorsHash"] {
                        println!("{k} {}", s["commitments"][k].as_str().unwrap_or("-"));
                    }
                    println!("total {} s", s["timings_s"]["total"]);
                    ExitCode::SUCCESS
                }
                Err(compute::RunError::Waiting(m)) => {
                    eprintln!("validator compute: WAITING: {m}");
                    ExitCode::from(3)
                }
                Err(compute::RunError::Failed(m)) => {
                    eprintln!("validator compute: FAILED: {m}");
                    ExitCode::from(1)
                }
            }
        }
        _ => {
            eprintln!("{USAGE}");
            ExitCode::from(2)
        }
    }
}

/// The `GOMEMLIMIT` the validator was started with, when main replaced it
/// (empty or malformed): `validator run` says so in its log once logging
/// has started.
static REPLACED_GO_MEMORY_LIMIT: std::sync::OnceLock<std::ffi::OsString> = std::sync::OnceLock::new();

fn main() -> ExitCode {
    // Every Go program the validator starts inherits a Go memory limit:
    // lyrebird from p2p's Lyrebird::start and from Arti (for the holder's
    // own bridge lines), and the holder's own transport program. The
    // validator's own GOMEMLIMIT is kept when Go accepts it; otherwise it is
    // set to 256MiB, by the rule Lyrebird::start also applies. A program
    // the validator only opens, such as the browser when none is running,
    // inherits it too; for a Go program there it means more garbage
    // collection, never a kill.
    //
    // SAFETY: this crate is edition 2021, where set_var is a safe function.
    // Under edition 2024 it is unsafe, because another thread reading or
    // writing the environment at the same time is undefined behaviour. It
    // runs here, first in main, before any thread or async runtime starts,
    // so no other thread exists yet.
    let own = std::env::var_os("GOMEMLIMIT");
    if let Some(limit) = p2p::tor::lyrebird::go_memory_limit_to_set(own.as_deref()) {
        if let Some(own) = own {
            eprintln!("validator: GOMEMLIMIT={own:?} is empty or malformed; using GOMEMLIMIT={limit}");
            let _ = REPLACED_GO_MEMORY_LIMIT.set(own);
        }
        std::env::set_var("GOMEMLIMIT", limit);
    }
    let Ok(args) = command_args(std::env::args_os()) else {
        eprintln!("validator: a command argument is not valid UTF-8");
        return ExitCode::from(2);
    };
    // `validator service` stays on the main thread, where its `run` starts
    // the service manager's dispatcher. The `validator run` that the
    // service starts is a process of its own, and comes through here as
    // every other command does.
    if args.first().map(String::as_str) == Some("service") {
        return service::run(&args[1..]);
    }
    on_command_stack(args, dispatch)
}

// The AppImage runtime can truncate its temporary mount name in the middle
// of a UTF-8 character. Skip the program path before decoding any arguments.
fn command_args(args: impl Iterator<Item = std::ffi::OsString>) -> Result<Vec<String>, std::ffi::OsString> {
    args.skip(1).map(std::ffi::OsString::into_string).collect()
}

/// The stack of the thread every command but `service` runs on: 8 MiB, a
/// Linux or macOS main thread's. Windows gives a program's main thread
/// 1 MiB, and a debug build's `validator run` overflowed it as it started
/// the network.
const COMMAND_STACK: usize = 8 << 20;

/// The exit code of a command that panicked: Rust's for a panic out of
/// `main`.
const PANICKED: u8 = 101;

/// Runs `command` with `args` on a thread of its own with a stack of
/// [`COMMAND_STACK`], and returns its exit code, or [`PANICKED`] if it
/// panicked. When no such thread starts, it runs on this one, and stderr
/// says so.
fn on_command_stack(args: Vec<String>, command: fn(&[String]) -> ExitCode) -> ExitCode {
    let given = args.clone();
    let thread = std::thread::Builder::new().name("validator".into()).stack_size(COMMAND_STACK);
    match thread.spawn(move || command(&given)) {
        Ok(running) => running.join().unwrap_or_else(|_| ExitCode::from(PANICKED)),
        Err(e) => {
            let mib = COMMAND_STACK >> 20;
            eprintln!("validator: no thread with a stack of {mib} MiB ({e}); the command runs on the main thread");
            command(&args)
        }
    }
}

/// Runs the command `args` name, and returns its exit code.
fn dispatch(args: &[String]) -> ExitCode {
    let word = |i: usize| args.get(i).map(String::as_str);
    let rest = |from: usize| args.get(from..).unwrap_or(&[]);
    match (word(0), word(1)) {
        (Some("compute"), _) => compute_main(args),
        (Some("--version" | "version"), Some("--json")) => {
            println!("{}", version_json());
            ExitCode::SUCCESS
        }
        (Some("--version" | "version"), _) => {
            println!("{}", version());
            ExitCode::SUCCESS
        }
        (Some("init"), _) => common::main_of(&cli::INIT, rest(1), init::run),
        (Some("keygen"), _) => common::main_of(&cli::KEYGEN, rest(1), keygen::run),
        (Some("grant"), Some("draft")) => common::main_of(&cli::GRANT_DRAFT, rest(2), grant::run_draft),
        (Some("grant"), Some("import")) => common::main_of(&cli::GRANT_IMPORT, rest(2), grant::run_import),
        (Some("grant"), Some("sign-page")) => common::main_of(&cli::GRANT_SIGN_PAGE, rest(2), grant::run_sign_page),
        (Some("grant"), Some("phone")) => common::main_of(&cli::GRANT_PHONE, rest(2), grant_phone::run),
        (Some("grant"), Some("show")) => common::main_of(&cli::GRANT_SHOW, rest(2), grant::run_show),
        (Some("grant"), _) => {
            eprintln!(
                "usage: validator grant draft|import|sign-page|phone|show [flags] (validator grant draft --help)"
            );
            ExitCode::from(cli::exit::USAGE)
        }
        (Some("run"), _) => run::run(rest(1)),
        (Some("status"), _) => common::main_of(&cli::STATUS, rest(1), status::run),
        (Some("chain"), Some("finalized-record")) => common::main_of(&cli::FINALIZED_RECORD, rest(2), checkpoint::run),
        (Some("chain"), Some("evidence-blocks")) => {
            common::main_of(&cli::EVIDENCE_BLOCKS, rest(2), checkpoint::evidence)
        }
        (Some("chain"), Some("evidence-genesis")) => {
            common::main_of(&cli::EVIDENCE_GENESIS, rest(2), checkpoint::state::genesis)
        }
        (Some("chain"), Some("evidence-state")) => {
            common::main_of(&cli::EVIDENCE_STATE, rest(2), checkpoint::state::run)
        }
        (Some("chain"), Some("history-proof")) => {
            common::main_of(&cli::HISTORY_PROOF, rest(2), checkpoint::history::run)
        }
        (Some("chain"), _) => {
            eprintln!("usage: validator chain finalized-record|evidence-blocks|evidence-genesis|evidence-state|history-proof [flags] (add --help to a command)");
            ExitCode::from(cli::exit::USAGE)
        }
        (Some("awards"), _) => common::main_of(&cli::AWARDS, rest(1), awards::run),
        (Some("diagnose"), Some("tor")) => common::main_of(&cli::DIAGNOSE_TOR, rest(2), diagnose::run_tor),
        (Some("diagnose"), _) => {
            eprintln!("usage: validator diagnose tor [flags] (validator diagnose tor --help)");
            ExitCode::from(cli::exit::USAGE)
        }
        (Some("tor"), Some("proxy")) => common::main_of(&cli::TOR_PROXY, rest(2), proxy::run),
        (Some("tor-speed"), _) => common::main_of(&cli::TOR_SPEED, rest(1), torspeed::run),
        (Some("tor"), _) => {
            eprintln!("usage: validator tor proxy [URL | --system | --off] (validator tor proxy --help)");
            ExitCode::from(cli::exit::USAGE)
        }
        (Some("pause"), _) => common::main_of(&cli::PAUSE, rest(1), pause::run_pause),
        (Some("resume"), _) => common::main_of(&cli::RESUME, rest(1), pause::run_resume),
        (Some("alert"), Some("dismiss")) => common::main_of(&cli::ALERT_DISMISS, rest(2), alert::run_dismiss),
        (Some("alert"), _) => {
            eprintln!("usage: validator alert dismiss CODE|ID [flags] (validator alert dismiss --help)");
            ExitCode::from(cli::exit::USAGE)
        }
        (Some("identity"), Some("show")) => common::main_of(&cli::IDENTITY_SHOW, rest(2), identity::run_show),
        (Some("identity"), None) => common::main_of(&cli::IDENTITY_SHOW, rest(1), identity::run_show),
        (Some("identity"), Some("create")) => common::main_of(&cli::IDENTITY_CREATE, rest(2), identity::run_create),
        (Some("identity"), Some("handle")) => common::main_of(&cli::IDENTITY_HANDLE, rest(2), identity::run_handle),
        (Some("identity"), Some("profile")) => common::main_of(&cli::IDENTITY_PROFILE, rest(2), identity::run_profile),
        (Some("identity"), Some("join")) => common::main_of(&cli::IDENTITY_JOIN, rest(2), identity::run_join),
        (Some("identity"), Some("remove")) => common::main_of(&cli::IDENTITY_REMOVE, rest(2), identity::run_remove),
        (Some("identity"), Some("delegate")) => {
            common::main_of(&cli::IDENTITY_DELEGATE, rest(2), identity::run_delegate)
        }
        (Some("identity"), Some("revoke")) => common::main_of(&cli::IDENTITY_REVOKE, rest(2), identity::run_revoke),
        (Some("identity"), Some("rate")) => common::main_of(&cli::IDENTITY_RATE, rest(2), identity::run_rate),
        (Some("identity"), Some("fund")) => common::main_of(&cli::IDENTITY_FUND, rest(2), identity::run_fund),
        (Some("identity"), Some("submit")) => common::main_of(&cli::IDENTITY_SUBMIT, rest(2), identity::run_submit),
        (Some("identity"), Some("tx")) => common::main_of(&cli::IDENTITY_TX, rest(2), identity::run_tx),
        (Some("identity"), Some("draft")) => common::main_of(&cli::IDENTITY_DRAFT, rest(2), identity::run_draft),
        (Some("identity"), Some("session")) => match word(2) {
            Some("grant") => common::main_of(&cli::IDENTITY_SESSION_GRANT, rest(3), identity::run_session_grant),
            Some("revoke") => common::main_of(&cli::IDENTITY_SESSION_REVOKE, rest(3), identity::run_session_revoke),
            _ => {
                eprintln!(
                    "usage: validator identity session grant|revoke [flags] (validator identity session grant --help)"
                );
                ExitCode::from(cli::exit::USAGE)
            }
        },
        (Some("identity"), _) => {
            eprintln!(
                "usage: validator identity show|create|handle|profile|join|remove|delegate|revoke|rate|session|fund|\
                 submit|tx|draft [flags] (validator identity show --help)"
            );
            ExitCode::from(cli::exit::USAGE)
        }
        (Some("id"), _) => common::main_of(&cli::ID, rest(1), id::run),
        (Some("open"), _) => common::main_of(&cli::OPEN, rest(1), open::run),
        (Some("peers"), Some("list")) => common::main_of(&cli::PEERS_LIST, rest(2), peers::run_list),
        (Some("peers"), Some("add")) => {
            // --operator is --name's old spelling, still taken from scripts
            // and older guides (language round 4 renamed it).
            let args: Vec<String> =
                rest(2).iter().map(|a| if a == "--operator" { "--name".to_string() } else { a.clone() }).collect();
            common::main_of(&cli::PEERS_ADD, &args, peers::run_add)
        }
        (Some("peers"), Some("remove")) => common::main_of(&cli::PEERS_REMOVE, rest(2), peers::run_remove),
        (Some("peers"), None) => common::main_of(&cli::PEERS_LIST, rest(1), peers::run_list),
        (Some("bootstrap"), _) => common::main_of(&cli::BOOTSTRAP, rest(1), peers::run_bootstrap),
        (Some("peers"), _) => {
            eprintln!("usage: validator peers list|add|remove [flags] (validator peers add --help)");
            ExitCode::from(cli::exit::USAGE)
        }
        (Some("update"), Some("check")) => common::main_of(&cli::UPDATE_CHECK, rest(2), update::run_check),
        (Some("update"), Some("notes")) => common::main_of(&cli::UPDATE_NOTES, rest(2), update::run_notes),
        (Some("update"), Some("auto")) => common::main_of(&cli::UPDATE_AUTO, rest(2), update::run_auto),
        (Some("update"), Some("install-ready")) => common::main_of(&cli::UPDATE_INSTALL_READY, rest(2), updater::run),
        (Some("update"), _) => {
            eprintln!("usage: validator update check|notes|auto|install-ready [flags] (validator update check --help)");
            ExitCode::from(cli::exit::USAGE)
        }
        (Some("verify"), Some("cert")) => common::main_of(&cli::VERIFY_CERT, rest(2), verify::run),
        (Some("cert"), Some("export")) => common::main_of(&cli::CERT_EXPORT, rest(2), verify::run_export),
        (Some("cert"), _) => {
            eprintln!("usage: validator cert export DAY [flags] (validator cert export --help)");
            ExitCode::from(cli::exit::USAGE)
        }
        (Some("verify"), _) => {
            eprintln!("usage: validator verify cert FILE [flags] (validator verify cert --help)");
            ExitCode::from(cli::exit::USAGE)
        }
        (Some("vectors"), _) => common::main_of(&cli::VECTORS, rest(1), vectors::run),
        (Some("devnet"), Some("init")) => common::main_of(&cli::DEVNET_INIT, rest(2), devnet::run_init),
        (Some("devnet"), Some("run")) => common::main_of(&cli::DEVNET_RUN, rest(2), devnet::run_run),
        (Some("devnet"), Some("sign")) => common::main_of(&cli::DEVNET_SIGN, rest(2), devnet::run_sign),
        (Some("devnet"), Some("chain")) => common::main_of(&cli::DEVNET_CHAIN, rest(2), devnet::run_chain),
        (Some("devnet"), Some("login")) => common::main_of(&cli::DEVNET_LOGIN, rest(2), devnet::run_login),
        (Some("devnet"), _) => {
            eprintln!("usage: validator devnet init|run|sign|chain|login [flags] (validator devnet init --help)");
            ExitCode::from(cli::exit::USAGE)
        }
        (Some("help" | "--help" | "-h"), _) | (None, _) => {
            if args.iter().any(|a| a == "--all") {
                print!("{}", cli::usage_all());
            } else {
                print!("{}", cli::usage());
            }
            if args.is_empty() {
                ExitCode::from(cli::exit::USAGE)
            } else {
                ExitCode::SUCCESS
            }
        }
        // An unknown word says so (language round 5: it printed the whole
        // usage, as if asked for help).
        (Some(word), _) => {
            eprintln!("{}", unknown_command(word));
            ExitCode::from(cli::exit::USAGE)
        }
    }
}

/// What `validator WORD` says when WORD is no command.
fn unknown_command(word: &str) -> String {
    format!("validator: unknown command \u{201c}{word}\u{201d}. validator --help lists the commands.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn the_command_does_not_decode_the_mount_path() {
        use std::os::unix::ffi::OsStringExt;
        let partial = std::ffi::OsString::from_vec(vec![b'/', 0xce]);
        assert_eq!(command_args([partial.clone(), "status".into()].into_iter()).unwrap(), ["status"]);
        assert!(command_args(["validator".into(), partial].into_iter()).is_err());
    }

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(str::to_string).collect()
    }

    /// D137: a release below 1.0, computing TDH v1.4, by the full name every
    /// screen shows (language round 3): `0.1.0-rc.N` of Cargo's 0.1.0 up to
    /// rc.26, then a plain number that is Cargo's version (0.27.0).
    #[test]
    fn version_names_the_release_and_the_rule() {
        let cargo = env!("CARGO_PKG_VERSION");
        assert!(cargo.starts_with("0."), "the release stays below 1.0");
        let commit = software::code_commit();
        let short = if commit == "unknown" { "commit unknown" } else { &commit[..7] };
        let first = version().lines().next().unwrap_or_default().to_string();
        assert_eq!(first, format!("validator {} ({short}, TDH v1.4)", node_api::RELEASE));
        assert!(version().starts_with(&format!("validator {cargo}")), "the release workflows match its start");
        let v: serde_json::Value = serde_json::from_str(&version_json()).unwrap();
        assert_eq!((v["version"].as_str(), v["release"].as_str()), (Some(cargo), Some(node_api::RELEASE)));
        // A build without the genesis slot carries none; the release's
        // verify job fails such a build (genesis_slot.py carried).
        assert!(v["chain_genesis"].is_null());
        assert!(v["tdh_days_from_ms"].is_null(), "no chain, no switch");
        // The switch's day in the go-back floor is the day of the switch.
        assert_eq!(
            u64::from(releases::TDH_DAYS_FROM_DAY),
            chain_node::tdh_from::MAINNET_FROM_MS / 86_400_000,
            "CHAIN_FLOORS' switch day and chain-node's switch time"
        );
    }

    /// rc.1 and rc.2 both printed "validator 0.1.0 (...)": a tester could
    /// not tell which build ran. The short commit says it, while the version
    /// stays the release's.
    #[test]
    fn version_names_the_build() {
        let full = "9a90067f3c1d2e4b5a6978877665544332211000";
        assert_eq!(version_line("0.1.0-rc.5", full), "validator 0.1.0-rc.5 (9a90067, TDH v1.4)");
        assert_eq!(version_line("0.1.0-rc.5", "9a90067"), version_line("0.1.0-rc.5", full), "an abbreviated commit");
        assert_eq!(
            version_line("0.1.0", "unknown"),
            "validator 0.1.0 (commit unknown, TDH v1.4)",
            "a build from a source archive, without git"
        );
        // The version line and --version --json name one commit.
        let v: serde_json::Value = serde_json::from_str(&version_json()).unwrap();
        let json_commit = v["commit"].as_str().unwrap();
        assert!(version().starts_with(&version_line(node_api::RELEASE, json_commit)));
    }

    /// A build every release ships prints one line and no `test_feed`; a
    /// test-feed build prints the mark under it and `"test_feed": true`.
    #[test]
    fn version_says_test_feed_only_in_a_test_feed_build() {
        let v: serde_json::Value = serde_json::from_str(&version_json()).unwrap();
        let lines: Vec<String> = version().lines().map(str::to_string).collect();
        #[cfg(not(feature = "test-feed"))]
        {
            assert_eq!(lines.len(), 1);
            assert!(v.get("test_feed").is_none());
        }
        #[cfg(feature = "test-feed")]
        {
            assert_eq!(lines.get(1).map(String::as_str), Some(releases::TEST_FEED_MARK));
            assert_eq!(v["test_feed"], serde_json::Value::Bool(true));
        }
        assert!(lines[0].starts_with(&format!("validator {}", env!("CARGO_PKG_VERSION"))));
    }

    /// Language round 5: a made-up word printed the whole usage, as if
    /// asked for help.
    #[test]
    fn an_unknown_command_says_so() {
        assert_eq!(
            unknown_command("frobnicate"),
            "validator: unknown command \u{201c}frobnicate\u{201d}. validator --help lists the commands."
        );
    }

    /// A frame of 16 KiB with `levels` more below it; returns `levels`.
    fn frames(levels: u8) -> u8 {
        let mut page = [1u8; 16 * 1024];
        std::hint::black_box(&mut page);
        match levels {
            0 => 0,
            _ => frames(levels - 1).wrapping_add(page[page.len() - 1]),
        }
    }

    /// `frames(192)`: 193 frames of 16 KiB, a little over 3 MiB of stack,
    /// and 192 as the exit code, when the arguments are `a b`.
    fn three_mib(args: &[String]) -> ExitCode {
        if args != ["a", "b"] {
            return ExitCode::from(2);
        }
        ExitCode::from(frames(192))
    }

    /// A command runs with its arguments on a thread with a stack of 8 MiB:
    /// 3 MiB of frames there return 192. A test's own thread has
    /// 2 MiB, and Windows gives a main thread 1 MiB.
    #[test]
    fn a_command_runs_on_a_stack_of_8_mib() {
        let code = on_command_stack(args("a b"), three_mib);
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(192)));
    }

    /// A command that panics exits 101, as a panic out of `main` does.
    #[test]
    fn a_command_that_panics_exits_101() {
        let code = on_command_stack(args("a b"), |_| panic!("a command's panic"));
        assert_eq!(format!("{code:?}"), format!("{:?}", ExitCode::from(101)));
    }

    #[test]
    fn compute_flags() {
        let a = compute_args(&args("--day 20741 --out /data/daily/20261015/rust --rpc own=https://a.example --force"))
            .unwrap();
        assert_eq!(a.day, 20_741);
        assert_eq!(a.store, PathBuf::from("/data/daily/20261015/store"));
        assert_eq!(a.servers.rpc.len(), 1);
        assert!(!a.servers.history.is_empty(), "the other roles keep their public defaults");
        assert!(a.force);
        assert!(!a.tor, "Tor is off unless asked for");
        assert!(compute_args(&args("--day 1 --out x --tor on")).unwrap().tor);
        assert!(!compute_args(&args("--day 1 --out x --tor off")).unwrap().tor);
        assert_eq!(compute_args(&args("--date 20261015 --out x")).unwrap().day, 20_741);
        for bad in [
            "--out x",
            "--day 1 --date 19700102 --out x",
            "--day x --out x",
            "--day 1",
            "--day 1 --out x --bogus",
            "--day 1 --out x --day 2",
            "--day 1 --out x --rpc ftp://x",
            "--day 1 --out x --checkpoint 0x12",
            "--day 1 --out x --rpc-rate 0",
            "--day 1 --out x --tor yes",
        ] {
            assert!(compute_args(&args(bad)).is_err(), "{bad}");
        }
    }
}
