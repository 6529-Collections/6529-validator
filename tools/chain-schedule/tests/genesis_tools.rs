//! The genesis files' writers from the command line, as a devnet or a
//! release cut runs them. `genesis-schedule` and `genesis-roster` write
//! rule version 1's two files, `genesis-check --first-genesis` passes them
//! on a new devnet ID, `genesis-record` records them, and the anchor builds
//! from them with the root the report gave. A refused authorization or
//! schedule exits 1 and writes nothing; a wallet list whose leaves aren't
//! its walletRoot, an authorizations file for another network and usage
//! errors exit 2. The input files' forms are chain-block's, tested there.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use chain_block::anchor::{self, GenesisFiles};
use chain_block::genesis::forms::{authorizations_json, wallets_json};
use chain_block::genesis::WalletList;
use chain_exec::tdh::TdhLeaf;
use chain_schedule::genesis::{family_domain, KeysBls};
use chain_schedule::networks::BUILT_IN;
use chain_tx::consensus::{AuthKey, Authorization};
use chain_tx::hash::{hex, keccak256, B32};
use chain_tx::testing::Wallet;
use node_api::network::NetworkParams;
use serde_json::Value;

/// A test devnet's chain ID and NETWORK_ID, as the validator gives them.
fn devnet(name: &str) -> (String, B32) {
    let p = NetworkParams::devnet(name).unwrap();
    (p.chain_id, p.network_id)
}

/// An address account's authorization (8.1) by `w` for network `nid` in
/// registry domain `rd`, naming test validator keys `(i, share)` (P61
/// appendix A) with their possession proofs for `pop_for`'s wallet, signed
/// by `w`.
fn auth_in(rd: &B32, nid: &B32, w: &Wallet, named: &[(u32, u16)], pop_for: &Wallet) -> Authorization {
    let keys = named
        .iter()
        .map(|&(i, share)| {
            let sk =
                keys::bls::SecretKey::from_ikm(&keccak256(format!("P61 test validator key {i}").as_bytes())).unwrap();
            let pop = sk.sign_chain_pop(nid, &keys::Address(pop_for.address())).to_bytes();
            AuthKey { pubkey: sk.public_key().to_bytes(), share, pop }
        })
        .collect();
    let mut a = Authorization {
        wallet: w.address(),
        principal: [0; 32],
        auth_version: 1,
        ref_block_number: 24_000_000,
        ref_block_hash: keccak256(b"genesis tools ref block"),
        machine_group: [0; 32],
        keys,
        limited_key: None,
        wallet_signature: [0; 65],
    };
    a.wallet_signature = w.sign(&a.digest(nid, rd));
    a
}

/// `auth_in` in the main family's domain, a network `--devnet` doesn't
/// name.
fn auth_with(nid: &B32, w: &Wallet, named: &[(u32, u16)], pop_for: &Wallet) -> Authorization {
    auth_in(&family_domain(false), nid, w, named, pop_for)
}

fn auth(nid: &B32, w: &Wallet, named: &[(u32, u16)]) -> Authorization {
    auth_with(nid, w, named, w)
}

/// `auth` in the devnet family's domain, for a network `--devnet` names.
fn dev_auth(nid: &B32, w: &Wallet, named: &[(u32, u16)]) -> Authorization {
    auth_in(&family_domain(true), nid, w, named, w)
}

fn alone(w: &Wallet, tdh: u64) -> TdhLeaf {
    TdhLeaf { wallet: w.address(), cid: keccak256(&w.address()), identity_tdh: tdh, wallet_tdh: tdh, wallet_count: 1 }
}

fn wallet(i: u32) -> Wallet {
    Wallet::from_seed(format!("genesis tools wallet {i}").as_bytes())
}

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("chain-schedule-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_chain-schedule")).args(args).output().unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn report(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&o.stderr)))
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn write(d: &Path, name: &str, b: &[u8]) -> String {
    let p = d.join(name);
    std::fs::write(&p, b).unwrap();
    p.display().to_string()
}

fn path(d: &Path, name: &str) -> String {
    d.join(name).display().to_string()
}

#[test]
fn a_devnets_genesis_from_the_command_line() {
    let d = temp("genesis-tools");
    let (chain, nid) = devnet("genesis-tools-test");
    let nid_s = hex(&nid);
    let w: Vec<Wallet> = (0..3).map(wallet).collect();
    // The third wallet signed but has no leaf on the day, so it is left
    // out. A devnet's authorizations are signed in its family's registry
    // domain (8.1, from rc.18), which `--devnet` names.
    let auths =
        [dev_auth(&nid, &w[0], &[(0, 1), (1, 2)]), dev_auth(&nid, &w[1], &[(2, 1)]), dev_auth(&nid, &w[2], &[(3, 1)])];
    let mut leaves = vec![alone(&w[0], 300), alone(&w[1], 100)];
    leaves.sort_by_key(|l| l.wallet);
    let day = WalletList { day: 20_768, leaves };
    let auths_f = write(&d, "auths.json", authorizations_json(&nid, &auths).unwrap().to_string().as_bytes());
    let wallets_f = write(&d, "wallets.json", wallets_json(&day).to_string().as_bytes());
    let (schedule, roster) = (path(&d, "schedule"), path(&d, "roster"));
    let t0 = (20_769u64 * 86_400).to_string();

    let o = cli(&["genesis-schedule", "--network-id", &nid_s, "--t0", &t0, "--out", &schedule]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let s = std::fs::read(&schedule).unwrap();
    assert_eq!(report(&o)["keccak256"], hex(&keccak256(&s)));
    assert_eq!(report(&o)["genesisDay"], 20_769);

    let roster_args = [
        "--network-id",
        nid_s.as_str(),
        "--schedule",
        &schedule,
        "--authorizations",
        &auths_f,
        "--wallets",
        &wallets_f,
        "--devnet",
        &chain,
    ];
    // Without `--devnet` the tool reads them in the main family's domain,
    // where each wallet signature is check 4's refusal.
    let o = cli(&[&["genesis-roster"][..], &roster_args[..8], &["--out", &roster]].concat());
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert_eq!(report(&o)["refusals"][0]["check"].as_u64(), Some(4), "{}", String::from_utf8_lossy(&o.stdout));
    let o = cli(&[&["genesis-roster"][..], &roster_args, &["--out", &roster]].concat());
    assert_eq!(code(&o), 0, "{}{}", String::from_utf8_lossy(&o.stdout), stderr(&o));
    let r = report(&o);
    let file = std::fs::read(&roster).unwrap();
    assert_eq!(r["keccak256"], hex(&keccak256(&file)));
    assert_eq!(r["accounts"].as_array().unwrap().len(), 2);
    assert_eq!(r["leftOut"][0]["wallet"], hex(&w[2].address()));
    assert_eq!(r["leftOut"][0]["why"], "no leaf in the wallet list");
    assert_eq!(r["leftOut"][0]["checked"], false, "a weightless wallet's authorization is not checked");
    assert_eq!(r["walletRoot"], wallets_json(&day)["walletRoot"]);
    assert_eq!((r["tdhDay"].as_u64(), r["genesisDay"].as_u64()), (Some(20_768), Some(20_769)));

    // The files go through the genesis check and record like any genesis.
    let base = ["--network-id", nid_s.as_str(), "--roster", &roster, "--schedule", &schedule];
    let o = cli(&[&["genesis-check"][..], &base, &["--first-genesis"]].concat());
    assert_eq!((code(&o), report(&o)["finding"].as_str()), (0, Some("new")), "{}", String::from_utf8_lossy(&o.stdout));
    let used = write(&d, "used.json", BUILT_IN.as_bytes());
    let note = "A devnet for the genesis tools' test.";
    let o = cli(&[&["genesis-record"][..], &base, &["--used", &used, "--chain-id", &chain, "--note", note]].concat());
    assert_eq!(code(&o), 0, "{}{}", String::from_utf8_lossy(&o.stdout), stderr(&o));
    assert!(std::fs::read_to_string(&used).unwrap().contains(&nid_s[2..]), "the ID is recorded");

    // The anchor a devnet's node builds from the two files, under its
    // family's domain, is the one the report named.
    let files = GenesisFiles { reservations: None, roster: &file, schedule: &s };
    let a = anchor::build(&nid, &family_domain(true), &files, &KeysBls).unwrap();
    let devnet_domain = NetworkParams::devnet("genesis-tools-test").unwrap().registry_domain;
    assert_eq!(family_domain(true), devnet_domain, "the validator's devnet family");
    assert_eq!(r["anchorRoot"], hex(&a.root));
    assert_eq!(r["chainActivationId"], hex(&a.chain_activation_id));
    assert_eq!(r["genesisFilesRoot"], hex(&a.genesis_files_root));
}

#[test]
fn refusals_write_nothing() {
    let d = temp("genesis-tools-refusals");
    let (_, nid) = devnet("genesis-tools-refusals");
    let nid_s = hex(&nid);
    let w: Vec<Wallet> = (0..2).map(wallet).collect();
    let mut leaves = vec![alone(&w[0], 300), alone(&w[1], 100)];
    leaves.sort_by_key(|l| l.wallet);
    let day = WalletList { day: 20_768, leaves };
    let wallets_f = write(&d, "wallets.json", wallets_json(&day).to_string().as_bytes());
    let schedule = path(&d, "schedule");
    let t0 = (20_769u64 * 86_400).to_string();
    assert_eq!(code(&cli(&["genesis-schedule", "--network-id", &nid_s, "--t0", &t0, "--out", &schedule])), 0);

    // A proof made for another wallet: 8.1's check 5 names the wallet,
    // exit 1, no file.
    let bad = [auth(&nid, &w[0], &[(0, 1)]), auth_with(&nid, &w[1], &[(2, 1)], &w[0])];
    let auths_f = write(&d, "bad.json", authorizations_json(&nid, &bad).unwrap().to_string().as_bytes());
    let out = path(&d, "roster");
    let roster = |auths: &str, wallets: &str| {
        cli(&[
            "genesis-roster",
            "--network-id",
            &nid_s,
            "--schedule",
            &schedule,
            "--authorizations",
            auths,
            "--wallets",
            wallets,
            "--out",
            &out,
        ])
    };
    let o = roster(&auths_f, &wallets_f);
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    let words = report(&o)["refusal"].as_str().unwrap().to_string();
    assert!(words.contains(&hex(&w[1].address())) && words.contains("8.1 check 5: 0x2C12 AUTH_POP"), "{words}");
    assert!(!Path::new(&out).exists(), "a refusal writes no file");

    // A refused authorization lists its wallet, check and code, and a
    // stale --out file from an earlier run is removed.
    std::fs::write(&out, b"an earlier run's roster").unwrap();
    let o = roster(&auths_f, &wallets_f);
    assert_eq!(code(&o), 1);
    let r = report(&o);
    assert_eq!(r["refusals"][0]["wallet"], hex(&w[1].address()));
    assert_eq!((r["refusals"][0]["check"].as_u64(), r["refusals"][0]["code"].as_str()), (Some(5), Some("0x2C12")));
    assert_eq!(r["removed"], out.as_str());
    assert!(!Path::new(&out).exists(), "no stale file follows a refusal");

    // A wallet list whose leaves aren't its walletRoot.
    let mut v = wallets_json(&day);
    v["walletRoot"] = Value::String(hex(&[7u8; 32]));
    let forged = write(&d, "forged.json", v.to_string().as_bytes());
    let good = [auth(&nid, &w[0], &[(0, 1)])];
    let good_f = write(&d, "good.json", authorizations_json(&nid, &good).unwrap().to_string().as_bytes());
    let o = roster(&good_f, &forged);
    assert_eq!(code(&o), 2);
    assert!(stderr(&o).contains("not the walletRoot given"), "{}", stderr(&o));
    // Authorizations for another network.
    let (_, other) = devnet("genesis-tools-other");
    let elsewhere = write(&d, "elsewhere.json", authorizations_json(&other, &good).unwrap().to_string().as_bytes());
    let o = roster(&elsewhere, &wallets_f);
    assert_eq!(code(&o), 2);
    assert!(stderr(&o).contains("is for network"), "{}", stderr(&o));
    assert!(!Path::new(&out).exists());
    // A T0 a second past a day start, no whole number of epochs, and a
    // missing --out.
    let o = cli(&[
        "genesis-schedule",
        "--network-id",
        &nid_s,
        "--t0",
        &(20_769u64 * 86_400 + 1).to_string(),
        "--out",
        &out,
    ]);
    assert_eq!(code(&o), 1);
    assert!(report(&o)["refusal"].as_str().unwrap().contains("not a whole number of"));
    assert!(!Path::new(&out).exists());
    assert_eq!(code(&cli(&["genesis-schedule", "--network-id", &nid_s, "--t0", &t0])), 2);
    // The good one writes.
    assert_eq!(code(&roster(&good_f, &wallets_f)), 0);
    assert!(Path::new(&out).exists());
}

#[test]
fn a_wallet_lists_root_is_required_off_devnets() {
    let d = temp("genesis-tools-roots");
    let (chain, nid) = devnet("genesis-tools-roots");
    let nid_s = hex(&nid);
    let w = wallet(0);
    let day = WalletList { day: 20_768, leaves: vec![alone(&w, 50)] };
    let mut rootless = wallets_json(&day);
    rootless.as_object_mut().unwrap().remove("walletRoot");
    let rootless = write(&d, "rootless.json", rootless.to_string().as_bytes());
    let auths = write(
        &d,
        "auths.json",
        authorizations_json(&nid, &[auth(&nid, &w, &[(0, 1)])]).unwrap().to_string().as_bytes(),
    );
    let dev_auths = write(
        &d,
        "dev-auths.json",
        authorizations_json(&nid, &[dev_auth(&nid, &w, &[(0, 1)])]).unwrap().to_string().as_bytes(),
    );
    let schedule = path(&d, "schedule");
    let t0 = (20_769u64 * 86_400).to_string();
    assert_eq!(code(&cli(&["genesis-schedule", "--network-id", &nid_s, "--t0", &t0, "--out", &schedule])), 0);
    let out = path(&d, "roster");
    let run = |extra: &[&str]| {
        let base = ["genesis-roster", "--network-id", &nid_s, "--schedule", &schedule, "--authorizations", &auths];
        cli(&[&base[..], &["--wallets", &rootless, "--out", &out], extra].concat())
    };
    // No root and no devnet named: refused, so the cut can't skip the
    // comparison with the day's certificate.
    let o = run(&[]);
    assert_eq!(code(&o), 2);
    assert!(stderr(&o).contains("gives no walletRoot"), "{}", stderr(&o));
    // The leaves' root by flag passes; another root doesn't.
    let root = wallets_json(&day)["walletRoot"].as_str().unwrap().to_string();
    assert_eq!(code(&run(&["--wallet-root", &root])), 0);
    let o = run(&["--wallet-root", &hex(&[7u8; 32])]);
    assert_eq!(code(&o), 2);
    assert!(stderr(&o).contains("is not the leaves' root"), "{}", stderr(&o));
    // A devnet named by its chain ID may leave the root out; a chain ID
    // whose devnet ID isn't the network's may not. A devnet's
    // authorizations are in its family's domain.
    let dev = |extra: &[&str]| {
        let base = ["genesis-roster", "--network-id", &nid_s, "--schedule", &schedule, "--authorizations", &dev_auths];
        cli(&[&base[..], &["--wallets", &rootless, "--out", &out], extra].concat())
    };
    assert_eq!(code(&dev(&["--devnet", &chain])), 0);
    let o = run(&["--devnet", "6529-validator-devnet-another"]);
    assert_eq!(code(&o), 2);
    assert!(stderr(&o).contains("is not that devnet's NETWORK_ID"), "{}", stderr(&o));
    // A list of the genesis day itself is no finished day before T0:
    // refused.
    let same = WalletList { day: 20_769, leaves: day.leaves.clone() };
    let same = write(&d, "same.json", wallets_json(&same).to_string().as_bytes());
    let base = ["genesis-roster", "--network-id", &nid_s, "--schedule", &schedule, "--authorizations", &auths];
    let o = cli(&[&base[..], &["--wallets", &same, "--out", &out]].concat());
    assert_eq!(code(&o), 1, "{}", stderr(&o));
    assert!(report(&o)["refusal"].as_str().unwrap().contains("is not before the genesis day 20769"));
}
