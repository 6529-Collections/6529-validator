//! `genesis-release` from the command line, as the cut runs it, over test
//! grants: test wallets (`Wallet::from_seed`) sign daily ValidatorGrants
//! naming test validator keys, each key with its daily possession proof,
//! under 6529-validator's registryDomain (P53 3.1), the one every node's
//! anchor checks them under, kept as a node's grants book, sealed with
//! its SHA-256, beside the daily network's roster for cycle tdhDay + 1,
//! sealed the same way. The release writes the five files outside any
//! work tree, and the roster is RosterFile v2 with each validator seated
//! by its grant; `left-out` lists every wallet left out, as the report
//! does; the grants are read at cycle tdhDay + 1's cutoff block and seated
//! only on its daily roster; `--dry-run` writes nothing; an out-dir inside
//! a work tree, relative or absolute, or with a `..`, a book or daily
//! roster without its trailer or with a wrong one, a daily roster or
//! cycle record of another cycle or none, a record whose certificate isn't
//! final or names another roster, a cutoff block not the record's or
//! early, and a list with no root are refused, exit 2; a book whose every wallet is left out is
//! refused, exit 1, an earlier run's files kept byte for byte and named.
//! The files written build the anchor, and grants under a registryDomain
//! the anchor doesn't check them under are refused, exit 1, before any
//! file is written.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use chain_block::genesis::forms::wallet_day_json;
use chain_block::genesis::left_out::{LeftOutFile, Reason};
use chain_block::genesis::{decode_v2, first_chain_network_id, WalletList};
use chain_exec::tdh::TdhLeaf;
use chain_tx::hash::{hex, keccak256, B32};
use chain_tx::testing::Wallet;
use protocol::ce::TopLevel;
use protocol::messages::{Grant, GrantKey, Roster, RosterEntry};
use serde_json::Value;

const N0: u64 = 20_769;
const DAY: u64 = 86_400_000;

/// The registryDomain every node's anchor checks a genesis grant under:
/// 6529-validator's, the core's (P53 3.1).
fn domain() -> B32 {
    chain_tx::consensus::registry_domain()
}

/// A daily grant by the wallet of `seed`, naming test keys `(i, share)`.
fn grant(seed: &str, named: &[(u32, u16)], ref_block: u64) -> Grant {
    grant_under(&domain(), seed, named, ref_block)
}

/// `grant`, its possession proofs and wallet signature under `domain`.
fn grant_under(domain: &B32, seed: &str, named: &[(u32, u16)], ref_block: u64) -> Grant {
    let account = keys::Address(Wallet::from_seed(seed.as_bytes()).address());
    let keys = named
        .iter()
        .map(|&(i, share)| {
            let sk =
                keys::bls::SecretKey::from_ikm(&keccak256(format!("P61 test validator key {i}").as_bytes())).unwrap();
            GrantKey { pubkey: sk.public_key(), share, pop: sk.sign_pop(domain, &account) }
        })
        .collect();
    let mut g = Grant {
        account,
        auth_version: 1,
        ref_block_number: ref_block,
        ref_block_hash: [5; 32],
        keys,
        wallet_signature: [0; 65],
    };
    g.wallet_signature = keys::eip712::sign(&keccak256(seed.as_bytes()), &g.grant_hash(domain)).unwrap();
    g
}

/// A grants book's body (node/books.rs's format).
fn body(grants: &[Grant]) -> Vec<u8> {
    let mut out = vec![1];
    out.extend_from_slice(&(grants.len() as u32).to_be_bytes());
    for g in grants {
        let ce = g.encode().unwrap();
        out.extend_from_slice(&(ce.len() as u32).to_be_bytes());
        out.extend_from_slice(&ce);
    }
    out
}

/// A grants book as a node keeps it, sealed with its SHA-256.
fn book(grants: &[Grant]) -> Vec<u8> {
    chain_node::grant_roster::seal_book(&body(grants))
}

/// The daily network's roster for cycle `cycle` as a node keeps it,
/// sealed with its SHA-256 as node/store.rs seals a book: one key for
/// each seed's identity, the i-th of weight 10 + i.
fn daily_roster_of(cycle: u32, seeds: &[&str]) -> Vec<u8> {
    let mut entries: Vec<RosterEntry> = seeds
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let pk = keys::bls::SecretKey::from_ikm(&keccak256(format!("daily roster key {i}").as_bytes()))
                .unwrap()
                .public_key();
            let cid = cid_of(&address(s));
            RosterEntry { key_id: pk.key_id(), pubkey: pk, cid, weight: 10 + i as u64, grant_hash: [1; 32] }
        })
        .collect();
    entries.sort_by_key(|e| e.key_id);
    let r = Roster { cycle_day: cycle, weight_basis: [2; 32], entries };
    chain_node::grant_roster::seal_book(&r.encode().unwrap())
}

/// `daily_roster_of` for cycle N0, the one the TDH day N0 - 1 weighs.
fn daily_roster(seeds: &[&str]) -> Vec<u8> {
    daily_roster_of(N0 as u32, seeds)
}

/// The rosterRoot of a sealed daily roster, as its certificate names it.
fn root_of(sealed: &[u8]) -> String {
    hex(&Roster::decode(&sealed[..sealed.len() - 32]).unwrap().root().unwrap().0)
}

/// A node's record of cycle `day` (`node/cycles/<N>.json`, format 1) with
/// what the release reads from it: its header's cutoff block and its
/// certificate's rosterRoot, that of the sealed `roster`, the certificate
/// final when `fin`.
fn cycle_record_of(day: u32, cutoff: u64, roster: &[u8], fin: bool) -> Vec<u8> {
    let flags: &[&str] = if fin { &["FINAL"] } else { &[] };
    serde_json::json!({
        "format": 1, "day": day, "state": "CERTIFIED",
        "header": { "cycle_day": day, "cutoff_number": cutoff },
        "certificate": { "cycle_day": day, "level": "STRONG", "roster_root": root_of(roster), "flags": flags },
    })
    .to_string()
    .into_bytes()
}

/// P28 2.4's cid of a cluster of one wallet, as the daily path builds it.
fn cid_of(w: &[u8; 20]) -> B32 {
    commit::tdh::cid(&[tdh_core::types::Address(*w)]).unwrap()
}

fn day(seeds: &[(&str, u64)]) -> WalletList {
    let mut leaves: Vec<TdhLeaf> = seeds
        .iter()
        .map(|(s, t)| {
            let w = Wallet::from_seed(s.as_bytes()).address();
            TdhLeaf { wallet: w, cid: cid_of(&w), identity_tdh: *t, wallet_tdh: *t, wallet_count: 1 }
        })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    WalletList { day: N0 as u32 - 1, leaves }
}

fn address(seed: &str) -> [u8; 20] {
    Wallet::from_seed(seed.as_bytes()).address()
}

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("chain-schedule-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn write(d: &Path, name: &str, b: &[u8]) -> String {
    let p = d.join(name);
    std::fs::write(&p, b).unwrap();
    p.display().to_string()
}

fn cli(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_chain-schedule")).args(args).output().unwrap()
}

/// `cli` run from the folder `cwd`.
fn cli_in(cwd: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_chain-schedule")).current_dir(cwd).args(args).output().unwrap()
}

fn report(o: &Output) -> Value {
    serde_json::from_slice(&o.stdout).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&o.stderr)))
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn the_release_writes_the_four_files_from_the_grants() {
    let d = temp("release");
    let grants = [grant("r a", &[(0, 1), (1, 3)], 100), grant("r b", &[(2, 1)], 100)];
    // Two wallets left out: one of weight 0, one whose grant comes after
    // the cutoff.
    let all = [&grants[..], &[grant("r zero", &[(3, 1)], 100), grant("r late", &[(4, 1)], 900)]].concat();
    let grants_f = write(&d, "grants.bin", &book(&all));
    let wallets = day(&[("r a", 300), ("r b", 70), ("r zero", 0), ("r late", 5)]);
    let wallets_f = write(&d, "wallets.json", wallet_day_json(&wallets, 150).to_string().as_bytes());
    let daily = daily_roster(&["r a", "r b", "r zero", "r late"]);
    let daily_f = write(&d, "daily.ce", &daily);
    let record_f = write(&d, "cycle.json", &cycle_record_of(N0 as u32, 150, &daily, true));
    let out = d.join("genesis");
    let (out_s, t0, dom) = (out.display().to_string(), (N0 * DAY).to_string(), hex(&domain()));
    let base = [
        "genesis-release",
        "--grants",
        &grants_f,
        "--wallets",
        &wallets_f,
        "--t0-ms",
        &t0,
        "--registry-domain",
        &dom,
        "--cutoff-block",
        "150",
        "--daily-roster",
        &daily_f,
        "--cycle-record",
        &record_f,
    ];

    // A dry run writes nothing and reports the same.
    let o = cli(&[&base[..], &["--dry-run"]].concat());
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let dry = report(&o);
    assert!(!out.exists());

    let o = cli(&[&base[..], &["--out-dir", &out_s]].concat());
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let r = report(&o);
    assert_eq!(r["accounts"], dry["accounts"]);
    // The chain's own NETWORK_ID by default (1.1).
    let nid = first_chain_network_id();
    assert_eq!(r["networkId"], hex(&nid));
    assert_eq!(std::fs::read_to_string(out.join("network-id")).unwrap(), format!("{}\n", hex(&nid)));
    assert_eq!(
        (r["genesisDay"].as_u64(), r["tdhDay"].as_u64(), r["cutoffBlock"].as_u64()),
        (Some(N0), Some(N0 - 1), Some(150))
    );
    assert_eq!(r["versionZero"]["count"], 0);
    // The daily roster read: both seated identities' daily weight, and r
    // zero's, whose pick weighs 0 here.
    let daily = &r["dailyRoster"];
    assert_eq!((daily["cycleDay"].as_u64(), daily["identities"].as_u64()), (Some(N0), Some(4)));
    assert_eq!(daily["seated"], serde_json::json!({ "identities": 2, "dailyWeight": "21" }));
    assert_eq!(daily["zeroWeightPicks"], serde_json::json!({ "identities": 1, "dailyWeight": "12" }));
    assert_eq!(daily["w"], "46");
    // The roster is v2, each validator seated by its grant.
    let roster = std::fs::read(out.join("roster")).unwrap();
    let schedule = std::fs::read(out.join("schedule")).unwrap();
    let file = decode_v2(&roster).unwrap();
    assert_eq!(file.accounts.len(), 2);
    for g in &grants {
        let a = file.accounts.iter().find(|a| a.auth.wallet == g.account.0).unwrap();
        assert_eq!(a.auth.wallet_signature, g.wallet_signature);
        assert_eq!(a.auth.keys.len(), g.keys.len());
    }
    // left-out lists the two, as the report's leftOut does.
    let left = std::fs::read(out.join("left-out")).unwrap();
    let file = LeftOutFile::decode(&left).unwrap();
    same_in_the_node(&left, &file);
    assert_eq!(file.tdh_day, N0 as u32 - 1);
    let mut want: Vec<([u8; 20], Reason)> =
        vec![(address("r zero"), Reason::ZeroWeight), (address("r late"), Reason::NoGrant)];
    want.sort();
    assert_eq!(file.wallets, want);
    let listed: Vec<(String, String)> = r["leftOut"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x["wallet"].as_str().unwrap().to_string(), x["reason"].as_str().unwrap().to_string()))
        .collect();
    let from_file: Vec<(String, String)> = file.wallets.iter().map(|(w, r)| (hex(w), r.name().to_string())).collect();
    assert_eq!(listed, from_file, "the report and the file agree");
    assert_eq!(
        (r["leftOutByReason"]["zero_weight"].as_u64(), r["leftOutByReason"]["no_grant"].as_u64()),
        (Some(1), Some(1))
    );
    // genesis.hashes is what the cut commits: each file's keccak256, the
    // genesis files' root and the chain's NETWORK_ID, in the agreed order.
    let root =
        chain_block::anchor::GenesisFiles { reservations: None, roster: &roster, schedule: &schedule }.root().unwrap();
    let want = format!(
        "roster {}\nschedule {}\nleftOut {}\ngenesisFilesRoot {}\nnetworkId {}\n",
        hex(&keccak256(&roster)),
        hex(&keccak256(&schedule)),
        hex(&keccak256(&left)),
        hex(&root),
        hex(&nid)
    );
    let hashes = std::fs::read_to_string(out.join("genesis.hashes")).unwrap();
    assert_eq!(hashes, want);
    assert_eq!(r["genesisFilesRoot"], hex(&root));
    // The files build the anchor every node builds (8.1), the one the
    // report names.
    let files = chain_block::anchor::GenesisFiles { reservations: None, roster: &roster, schedule: &schedule };
    let anchor =
        chain_block::anchor::build(&nid, &domain(), &files, &chain_schedule::genesis::KeysBls).expect("the anchor");
    assert_eq!(anchor.genesis_files_root, root);
    assert_eq!(r["anchorRoot"], hex(&anchor.root));
    assert_eq!(r["chainActivationId"], hex(&anchor.chain_activation_id));
    // The test list's clusters are whole: the counts the cut checks are 0.
    for k in ["clustersShort", "clustersMixedCount", "clustersWrongCid"] {
        assert_eq!(r[k], 0, "{k}");
    }
    assert_eq!(r["clustersMalformed"], serde_json::json!([]));
    // The same day with six more clusters no grant names: one short
    // (walletCount 3, two leaves), two whose leaves carry walletCounts 2
    // and 3, and three under cids that aren't P28's. The counts are 1, 2
    // and 3, each its own kind's, each cluster listed with its reason, and
    // nothing else moves.
    let mut odd = wallets.clone();
    let leaf = |seed: &str, cid: B32, count: u8| TdhLeaf {
        wallet: address(seed),
        cid,
        identity_tdh: 9,
        wallet_tdh: 3,
        wallet_count: count,
    };
    let short = [0x51; 32];
    let mixed = [[0x52; 32], [0x54; 32]];
    let wrong = [[0x53; 32], [0x55; 32], [0x56; 32]];
    odd.leaves.extend([leaf("odd s1", short, 3), leaf("odd s2", short, 3)]);
    for (i, cid) in mixed.iter().enumerate() {
        odd.leaves.extend([leaf(&format!("odd m{i}a"), *cid, 2), leaf(&format!("odd m{i}b"), *cid, 3)]);
    }
    for (i, cid) in wrong.iter().enumerate() {
        odd.leaves.extend([leaf(&format!("odd w{i}a"), *cid, 2), leaf(&format!("odd w{i}b"), *cid, 2)]);
    }
    odd.leaves.sort_by_key(|l| l.wallet);
    let odd_f = write(&d, "wallets-odd.json", wallet_day_json(&odd, 150).to_string().as_bytes());
    let mut args = base.to_vec();
    args[4] = &odd_f;
    let o = cli(&[&args[..], &["--dry-run"]].concat());
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let odd_r = report(&o);
    let counts = ["clustersShort", "clustersMixedCount", "clustersWrongCid"].map(|k| odd_r[k].as_u64());
    assert_eq!(counts, [Some(1), Some(2), Some(3)]);
    let mut listed: Vec<(String, String)> = odd_r["clustersMalformed"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| (x["cid"].as_str().unwrap().to_string(), x["reason"].as_str().unwrap().to_string()))
        .collect();
    listed.sort();
    let mut want = vec![(hex(&short), "short".to_string())];
    want.extend(mixed.iter().map(|c| (hex(c), "mixed_count".to_string())));
    want.extend(wrong.iter().map(|c| (hex(c), "wrong_cid".to_string())));
    want.sort();
    assert_eq!(listed, want);
    assert_eq!(odd_r["accounts"], r["accounts"], "the roster's accounts don't move");
    // Without --registry-domain the release reads the grants under
    // keys::provisional's, which is the anchor's.
    assert_eq!(keys::provisional::registry_domain(), domain());
    // A left-out file with one wallet dropped no longer matches its line.
    let mut fewer = file.clone();
    fewer.wallets.pop();
    let line = format!("leftOut {}\n", hex(&keccak256(&fewer.encode().unwrap())));
    assert!(!hashes.contains(&line));
}

/// The 6529 chain, any launch k, anchors only under the main network's
/// registryDomain (P53 3.1), as every node of it checks: grants read under
/// another, a test domain or a devnet's, are an input error, exit 2,
/// before anything is read or written. An earlier run's file in the folder
/// stays byte for byte.
#[test]
fn the_main_chain_is_read_only_under_the_main_registry_domain() {
    let devnet = node_api::network::NetworkParams::devnet("release-domain").unwrap();
    for (what, dom) in [("test", keccak256(b"genesis release test registry")), ("devnet", devnet.registry_domain)] {
        assert_ne!(dom, domain(), "{what}");
        let d = temp(&format!("release-domain-{what}"));
        let grants = [grant_under(&dom, "x a", &[(0, 1)], 100), grant_under(&dom, "x b", &[(1, 2)], 100)];
        let grants_f = write(&d, "grants.bin", &book(&grants));
        let wallets = day(&[("x a", 30), ("x b", 20)]);
        let wallets_f = write(&d, "wallets.json", wallet_day_json(&wallets, 150).to_string().as_bytes());
        let daily = daily_roster(&["x a", "x b"]);
        let daily_f = write(&d, "daily.ce", &daily);
        let record_f = write(&d, "cycle.json", &cycle_record_of(N0 as u32, 150, &daily, true));
        let out = d.join("genesis");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join("roster"), b"an earlier run's roster").unwrap();
        let (out_s, t0, dom_s) = (out.display().to_string(), (N0 * DAY).to_string(), hex(&dom));
        let o = cli(&[
            "genesis-release",
            "--grants",
            &grants_f,
            "--wallets",
            &wallets_f,
            "--t0-ms",
            &t0,
            "--registry-domain",
            &dom_s,
            "--cutoff-block",
            "150",
            "--daily-roster",
            &daily_f,
            "--cycle-record",
            &record_f,
            "--out-dir",
            &out_s,
        ]);
        assert_eq!(o.status.code(), Some(2), "{what}: {}", stderr(&o));
        let e = stderr(&o);
        assert!(e.contains("the 6529 chain anchors only under the main network's registryDomain"), "{what}: {e}");
        assert!(e.contains(&hex(&domain())) && e.contains(&dom_s), "{what}: {e}");
        assert_eq!(std::fs::read(out.join("roster")).unwrap(), b"an earlier run's roster", "{what}: kept");
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1, "{what}: nothing written");
    }
}

/// A devnet's chain is read under the registryDomain its daily network
/// signs under, the devnet's own, and the release builds the anchor under
/// it, as the devnet's nodes do: the files anchor under that domain and are
/// refused under the main network's, at 8.1's check 4 (0x0201, the wallet's
/// signature, field 9).
#[test]
fn a_devnets_genesis_anchors_under_its_own_registry_domain() {
    let p = node_api::network::NetworkParams::devnet("release-domain").unwrap();
    let dom = p.registry_domain;
    assert_ne!(dom, domain());
    let d = temp("release-devnet-domain");
    let grants = [grant_under(&dom, "y a", &[(0, 1)], 100), grant_under(&dom, "y b", &[(1, 2)], 100)];
    let grants_f = write(&d, "grants.bin", &book(&grants));
    let wallets = day(&[("y a", 30), ("y b", 20)]);
    let wallets_f = write(&d, "wallets.json", wallet_day_json(&wallets, 150).to_string().as_bytes());
    let out = d.join("genesis");
    let (out_s, t0, nid_s, dom_s) = (out.display().to_string(), (N0 * DAY).to_string(), hex(&p.network_id), hex(&dom));
    let o = cli(&[
        "genesis-release",
        "--grants",
        &grants_f,
        "--wallets",
        &wallets_f,
        "--t0-ms",
        &t0,
        "--network-id",
        &nid_s,
        "--devnet",
        &p.chain_id,
        "--registry-domain",
        &dom_s,
        "--out-dir",
        &out_s,
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let r = report(&o);
    assert_eq!(r["registryDomain"], dom_s);
    let roster = std::fs::read(out.join("roster")).unwrap();
    let schedule = std::fs::read(out.join("schedule")).unwrap();
    let files = chain_block::anchor::GenesisFiles { reservations: None, roster: &roster, schedule: &schedule };
    let kb = chain_schedule::genesis::KeysBls;
    let anchor = chain_block::anchor::build(&p.network_id, &dom, &files, &kb).expect("the anchor under its own");
    assert_eq!(r["anchorRoot"], hex(&anchor.root));
    match chain_block::anchor::build(&p.network_id, &domain(), &files, &kb) {
        Err(chain_block::anchor::AnchorFault::Refused(chain_exec::consensus::auth::AnchorRefused::Account {
            reject,
            ..
        })) => assert_eq!(reject, chain_tx::codes::Reject::field(chain_tx::codes::BAD_SIGNATURE, 9, 0)),
        other => panic!("under the main family's: {:?}", other.map(|a| a.root)),
    }
}

#[test]
fn refusals_and_wrong_places() {
    let d = temp("release-refusals");
    let wallets = day(&[("r c", 10), ("r d", 10)]);
    let wallets_f = write(&d, "wallets.json", wallet_day_json(&wallets, 150).to_string().as_bytes());
    let daily = daily_roster(&["r c", "r d"]);
    let daily_f = write(&d, "daily.ce", &daily);
    let record_f = write(&d, "cycle.json", &cycle_record_of(N0 as u32, 150, &daily, true));
    let (t0, dom) = ((N0 * DAY).to_string(), hex(&domain()));
    let run_with = |grants_f: &str, wallets_f: &str, cutoff: &[&str], extra: &[&str]| {
        let base = [
            "genesis-release",
            "--grants",
            grants_f,
            "--wallets",
            wallets_f,
            "--t0-ms",
            &t0,
            "--registry-domain",
            &dom,
            "--daily-roster",
            &daily_f,
            "--cycle-record",
            &record_f,
        ];
        cli(&[&base[..], cutoff, extra].concat())
    };
    let run = |grants_f: &str, wallets_f: &str, extra: &[&str]| {
        run_with(grants_f, wallets_f, &["--cutoff-block", "150"], extra)
    };
    // A key two wallets share pools: both are left out, so no account is
    // left. Exit 1; an earlier run's files kept byte for byte, and named.
    let shared = write(&d, "shared.bin", &book(&[grant("r c", &[(7, 1)], 100), grant("r d", &[(7, 1)], 100)]));
    let out = d.join("genesis");
    std::fs::create_dir_all(&out).unwrap();
    std::fs::write(out.join("roster"), b"an earlier run's roster").unwrap();
    std::fs::write(out.join("left-out"), b"an earlier run's left-out").unwrap();
    let o = run(&shared, &wallets_f, &["--out-dir", &out.display().to_string()]);
    assert_eq!(o.status.code(), Some(1), "{}", stderr(&o));
    let r = report(&o);
    assert_eq!(r["ok"], false);
    assert_eq!(std::fs::read(out.join("roster")).unwrap(), b"an earlier run's roster");
    assert_eq!(std::fs::read(out.join("left-out")).unwrap(), b"an earlier run's left-out");
    assert_eq!(std::fs::read_dir(&out).unwrap().count(), 2, "no file of this run, no temporary file");
    let earlier = r["earlierFiles"].as_str().unwrap_or_default();
    assert!(earlier.starts_with("This run wrote nothing; roster, left-out in "), "{earlier}");
    assert!(r.get("removed").is_none());
    // An out-dir inside a git work tree: refused before anything is read.
    let good = write(&d, "good.bin", &book(&[grant("r c", &[(8, 1)], 100)]));
    let inside = Path::new(env!("CARGO_MANIFEST_DIR")).join("target-genesis-test").display().to_string();
    let o = run(&good, &wallets_f, &["--out-dir", &inside]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("inside the git work tree"), "{}", stderr(&o));
    assert!(!Path::new(&inside).exists());
    // A book as a node keeps it, its trailer wrong or missing: exit 2.
    let mut wrong = book(&[grant("r c", &[(8, 1)], 100)]);
    *wrong.last_mut().unwrap() ^= 1;
    let wrong = write(&d, "wrong.bin", &wrong);
    let o = run(&wrong, &wallets_f, &["--dry-run"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("trailer doesn't match"), "{}", stderr(&o));
    let bare = write(&d, "bare.bin", &body(&[grant("r c", &[(8, 1)], 100)]));
    let o = run(&bare, &wallets_f, &["--dry-run"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("no SHA-256 trailer"), "{}", stderr(&o));
    // No cutoff block, and no walletRoot.
    let mut v = wallet_day_json(&wallets, 150);
    v.as_object_mut().unwrap().remove("cutoffBlock");
    let no_cutoff = write(&d, "no-cutoff.json", v.to_string().as_bytes());
    let o = run_with(&good, &no_cutoff, &[], &["--dry-run"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("cutoff block"), "{}", stderr(&o));
    let mut v = wallet_day_json(&wallets, 150);
    v.as_object_mut().unwrap().remove("walletRoot");
    let no_root = write(&d, "no-root.json", v.to_string().as_bytes());
    let o = run(&good, &no_root, &["--dry-run"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("no walletRoot"), "{}", stderr(&o));
    // Both --out-dir and --dry-run, or neither.
    assert_eq!(run(&good, &wallets_f, &[]).status.code(), Some(2));
}

#[test]
fn only_the_first_chains_network_id_is_written() {
    // The daily network's own ID is refused whatever else is given; another
    // ID is refused unless --devnet names the devnet it is.
    let d = temp("release-ids");
    let grants_f = write(&d, "grants.bin", &book(&[grant("r e", &[(11, 1)], 100)]));
    let wallets_f = write(&d, "wallets.json", wallet_day_json(&day(&[("r e", 10)]), 150).to_string().as_bytes());
    let daily = daily_roster(&["r e"]);
    let daily_f = write(&d, "daily.ce", &daily);
    let record_f = write(&d, "cycle.json", &cycle_record_of(N0 as u32, 150, &daily, true));
    let (t0, dom) = ((N0 * DAY).to_string(), hex(&domain()));
    let run = |extra: &[&str]| {
        let base = [
            "genesis-release",
            "--grants",
            &grants_f,
            "--wallets",
            &wallets_f,
            "--t0-ms",
            &t0,
            "--registry-domain",
            &dom,
        ];
        // A devnet has no daily network; any other chain's run takes its
        // roster and B_N.
        let daily: &[&str] =
            if extra.contains(&"--devnet") { &[] } else { &["--daily-roster", &daily_f, "--cycle-record", &record_f] };
        cli(&[&base[..], &["--dry-run"], daily, extra].concat())
    };
    let daily = hex(&chain_tx::ids::NETWORK_ID_VALIDATOR_2);
    let o = run(&["--network-id", &daily]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("the daily network's NETWORK_ID"), "{}", stderr(&o));
    let p = node_api::network::NetworkParams::devnet("release-ids").unwrap();
    let o = run(&["--network-id", &daily, "--devnet", &p.chain_id]);
    assert_eq!(o.status.code(), Some(2), "the daily ID with a devnet named");
    let other = hex(&p.network_id);
    let o = run(&["--network-id", &other]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("is not 6529-chain-1's NETWORK_ID"), "{}", stderr(&o));
    assert_eq!(run(&["--network-id", &other, "--devnet", &p.chain_id]).status.code(), Some(0), "a named devnet");
    assert_eq!(run(&[]).status.code(), Some(0), "the first chain's by default");
    // A relaunch: --chain-k 2 writes 6529-chain-2's ID; that ID without its
    // k is refused, and k 0 is no launch.
    let two = chain_block::genesis::chain_network_id(2).unwrap();
    let o = run(&["--chain-k", "2"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert_eq!(report(&o)["networkId"], hex(&two));
    assert_ne!(two, first_chain_network_id());
    let o = run(&["--network-id", &hex(&two)]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("is not 6529-chain-1's NETWORK_ID"), "{}", stderr(&o));
    assert_eq!(run(&["--network-id", &hex(&two), "--chain-k", "2"]).status.code(), Some(0));
    assert_eq!(run(&["--chain-k", "0"]).status.code(), Some(2));
    assert_eq!(run(&["--network-id", &daily, "--chain-k", "2"]).status.code(), Some(2), "the daily ID, any k");
}

#[test]
fn an_out_dir_in_a_work_tree_is_refused_however_named() {
    // M1: a relative --out-dir is walked from the folder it names, so a
    // bare name, a nested one and one with `..` from inside a work tree
    // are refused, and nothing is made.
    let d = temp("release-outdir");
    let wallets_f = write(&d, "wallets.json", wallet_day_json(&day(&[("r f", 10)]), 150).to_string().as_bytes());
    let grants_f = write(&d, "grants.bin", &book(&[grant("r f", &[(12, 1)], 100)]));
    let daily = daily_roster(&["r f"]);
    let daily_f = write(&d, "daily.ce", &daily);
    let record_f = write(&d, "cycle.json", &cycle_record_of(N0 as u32, 150, &daily, true));
    let (t0, dom) = ((N0 * DAY).to_string(), hex(&domain()));
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let run = |cwd: &Path, out: &str| {
        let base = [
            "genesis-release",
            "--grants",
            &grants_f,
            "--wallets",
            &wallets_f,
            "--t0-ms",
            &t0,
            "--registry-domain",
            &dom,
            "--cutoff-block",
            "150",
            "--daily-roster",
            &daily_f,
            "--cycle-record",
            &record_f,
            "--out-dir",
            out,
        ];
        cli_in(cwd, &base)
    };
    for out in ["rel-gen", "rel-gen/a/b"] {
        let o = run(repo, out);
        assert_eq!(o.status.code(), Some(2), "{out}");
        assert!(stderr(&o).contains("inside the git work tree"), "{out}: {}", stderr(&o));
        assert!(!repo.join("rel-gen").exists(), "{out}: nothing made");
    }
    // A `..`, even one that leads out of the work tree.
    let o = run(&d, "x/../genesis");
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("`..`"), "{}", stderr(&o));
    assert!(!d.join("genesis").exists() && !d.join("x").exists());
    // A relative name outside every work tree is fine.
    let o = run(&d, "genesis");
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    assert!(d.join("genesis").join("roster").exists());
}

#[test]
fn the_exports_wallet_root_is_chain_execs() {
    // The daily export's walletRoot (commit's leaves and tree) is the root
    // chain-exec computes over the same leaves, which the release checks
    // the wallet list by.
    let leaf = |n: u8, cid: u8, itdh: u64, wtdh: u64, count: u8| commit::tdh::WalletLeaf {
        wallet: tdh_core::types::Address([n; 20]),
        cid: [cid; 32],
        identity_tdh: itdh,
        wallet_tdh: wtdh,
        wallet_count: count,
    };
    let leaves = [leaf(1, 0xA, 200, 150, 2), leaf(2, 0xA, 200, 50, 2), leaf(3, 0xB, 7, 7, 1), leaf(9, 0xC, 0, 0, 1)];
    let hashes: Vec<B32> = leaves.iter().map(commit::tdh::WalletLeaf::hash).collect();
    let export_root = commit::tree::root("6529.TdhWalletRoot.v1", &hashes);
    let as_chain: Vec<TdhLeaf> = leaves
        .iter()
        .map(|l| TdhLeaf {
            wallet: l.wallet.0,
            cid: l.cid,
            identity_tdh: l.identity_tdh,
            wallet_tdh: l.wallet_tdh,
            wallet_count: l.wallet_count,
        })
        .collect();
    assert_eq!(chain_exec::tdh::wallet_root(&as_chain), export_root);
    assert_eq!(chain_exec::tdh::wallet_root(&[]), commit::tree::root("6529.TdhWalletRoot.v1", &[]));
}

#[test]
fn the_grants_are_those_honoured_for_cycle_n() {
    // 8.1 at the cut pin the reference: the TDH day N0 - 1 weighs cycle
    // N0's votes, so the grants are read at B_N0, past the list's own
    // cutoff block, and seated only on Roster_N0. Both come from the
    // node's record of cycle N0, its certificate final: B_N0 its header's
    // cutoff block, and the roster's root the one the certificate names.
    let d = temp("release-cycle");
    let grants = [grant("n a", &[(20, 1)], 100), grant("n late", &[(21, 1)], 900), grant("n off", &[(22, 1)], 100)];
    let grants_f = write(&d, "grants.bin", &book(&grants));
    let wallets = day(&[("n a", 10), ("n late", 10), ("n off", 10)]);
    let wallets_f = write(&d, "wallets.json", wallet_day_json(&wallets, 150).to_string().as_bytes());
    let daily = daily_roster(&["n a", "n late"]);
    let daily_f = write(&d, "daily.ce", &daily);
    let record = |name: &str, day: u32, cutoff: u64, roster: &[u8], fin: bool| {
        write(&d, name, &cycle_record_of(day, cutoff, roster, fin))
    };
    let record_f = record("cycle.json", N0 as u32, 950, &daily, true);
    let (t0, dom) = ((N0 * DAY).to_string(), hex(&domain()));
    let base =
        ["genesis-release", "--grants", &grants_f, "--wallets", &wallets_f, "--t0-ms", &t0, "--registry-domain", &dom];
    let run = |extra: &[&str]| cli(&[&base[..], &["--dry-run"], extra].concat());
    let o = run(&["--daily-roster", &daily_f, "--cycle-record", &record_f]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let r = report(&o);
    let seated: Vec<&str> = r["accounts"].as_array().unwrap().iter().map(|a| a["wallet"].as_str().unwrap()).collect();
    let mut want = vec![hex(&address("n a")), hex(&address("n late"))];
    want.sort();
    assert_eq!(seated, want, "n late's grant is effective at B_N0");
    assert_eq!(
        r["leftOut"],
        serde_json::json!([{ "wallet": hex(&address("n off")), "reason": "not_on_daily_roster" }])
    );
    assert_eq!(r["leftOutByReason"]["not_on_daily_roster"], 1);
    assert_eq!((r["cutoffBlock"].as_u64(), r["listCutoffBlock"].as_u64()), (Some(950), Some(150)));
    assert_eq!(r["dailyRoster"]["rosterRoot"], root_of(&daily));
    assert_eq!(r["dailyRoster"]["seated"], serde_json::json!({ "identities": 2, "dailyWeight": "21" }));
    // A --cutoff-block given must be the record's B_N0.
    let o = run(&["--daily-roster", &daily_f, "--cycle-record", &record_f, "--cutoff-block", "950"]);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    // Refused, exit 2.
    let refused = |extra: &[&str], says: &str| {
        let o = run(extra);
        assert_eq!(o.status.code(), Some(2), "{extra:?}: {}", stderr(&o));
        assert!(stderr(&o).contains(says), "{extra:?}: {}", stderr(&o));
    };
    let needs = "needs --daily-roster and --cycle-record";
    refused(&[], needs);
    refused(&["--daily-roster", &daily_f, "--cutoff-block", "950"], needs);
    refused(&["--cycle-record", &record_f], needs);
    // A --cutoff-block that isn't the record's.
    refused(
        &["--daily-roster", &daily_f, "--cycle-record", &record_f, "--cutoff-block", "951"],
        "is not cycle 20769's cutoff block 950",
    );
    // A record whose certificate names another roster.
    let other = record("other.json", N0 as u32, 950, &daily_roster(&["n a"]), true);
    refused(&["--daily-roster", &daily_f, "--cycle-record", &other], "its certificate names");
    // A record of another cycle, and one whose certificate isn't final.
    let next = record("next.json", N0 as u32 + 1, 950, &daily, true);
    refused(&["--daily-roster", &daily_f, "--cycle-record", &next], "is cycle 20770's");
    let strong = record("strong.json", N0 as u32, 950, &daily, false);
    refused(&["--daily-roster", &daily_f, "--cycle-record", &strong], "not final");
    // A record of day N0 whose header or certificate is another cycle's.
    for at in ["header", "certificate"] {
        let mut v: serde_json::Value = serde_json::from_slice(&cycle_record_of(N0 as u32, 950, &daily, true)).unwrap();
        v[at]["cycle_day"] = serde_json::json!(N0 + 1);
        let f = write(&d, &format!("{at}.json"), v.to_string().as_bytes());
        refused(&["--daily-roster", &daily_f, "--cycle-record", &f], "holds another cycle's header or certificate");
    }
    // A record of another format, or not JSON.
    let mut v: serde_json::Value = serde_json::from_slice(&cycle_record_of(N0 as u32, 950, &daily, true)).unwrap();
    v["format"] = serde_json::json!(2);
    let v2 = write(&d, "v2.json", v.to_string().as_bytes());
    refused(&["--daily-roster", &daily_f, "--cycle-record", &v2], "not a node's format 1");
    refused(&["--daily-roster", &daily_f, "--cycle-record", &daily_f], "not JSON");
    // A daily roster of another cycle, its root the record's.
    let next_roster = daily_roster_of(N0 as u32 + 1, &["n a"]);
    let next_f = write(&d, "next.ce", &next_roster);
    let named = record("named.json", N0 as u32, 950, &next_roster, true);
    refused(&["--daily-roster", &next_f, "--cycle-record", &named], "the daily roster is cycle 20770's");
    // A roster file with a wrong trailer.
    let mut wrong = daily.clone();
    *wrong.last_mut().unwrap() ^= 1;
    let wrong = write(&d, "wrong.ce", &wrong);
    refused(&["--daily-roster", &wrong, "--cycle-record", &record_f], "trailer doesn't match");
    // B_N0 before the list's cutoff block.
    let early = record("early.json", N0 as u32, 149, &daily, true);
    refused(&["--daily-roster", &daily_f, "--cycle-record", &early], "before the wallet list's cutoff block 150");
    // A devnet has no daily network.
    let p = node_api::network::NetworkParams::devnet("release-cycle").unwrap();
    let devnet = ["--network-id", &hex(&p.network_id), "--devnet", &p.chain_id];
    refused(&[&devnet[..], &["--daily-roster", &daily_f]].concat(), "a devnet has no daily network");
    refused(&[&devnet[..], &["--cycle-record", &record_f]].concat(), "a devnet has no daily network");
    // A devnet reads its grants at the list's cutoff block by default.
    let o = run(&devnet);
    assert_eq!(o.status.code(), Some(0), "{}", stderr(&o));
    let r = report(&o);
    assert_eq!((r["cutoffBlock"].as_u64(), r["dailyRoster"].is_null()), (Some(150), true));
    assert_eq!(r["accounts"].as_array().unwrap().len(), 2, "n a and n off; n late's grant comes after 150");
}

/// `bytes`, the release's left-out file, read by the node's own reader
/// (`chain_node::genesis::LeftOutFile`, the one `/chain/authorization`
/// answers from): the same day, the same wallets with the same reasons,
/// and the same bytes back.
fn same_in_the_node(bytes: &[u8], file: &LeftOutFile) {
    let node = chain_node::genesis::LeftOutFile::parse(bytes).unwrap();
    assert_eq!((node.tdh_day, node.len()), (file.tdh_day, file.wallets.len()));
    for (w, why) in &file.wallets {
        let got = node.get(w).unwrap();
        assert_eq!((got.reason.code(), got.reason.name(), got.tdh_day), (*why as u8, why.name(), file.tdh_day));
    }
    assert_eq!(node.encode(), bytes);
}

#[test]
fn the_left_out_file_reads_the_same_in_the_node() {
    // The release writes left-out with chain-block's encoder and a node
    // reads it with chain-node's own reader: every code from 0 to 255
    // names the same reason or none in both, and a file holding all ten
    // reads back entry by entry.
    for code in 0..=u8::MAX {
        let ours = Reason::of(code).map(|r| r.name());
        let node = chain_node::genesis::Reason::from_code(code).map(|r| r.name());
        assert_eq!(ours, node, "code {code}");
    }
    assert_eq!(Reason::ALL.len(), 10);
    let wallets: Vec<([u8; 20], Reason)> = Reason::ALL.iter().map(|r| ([*r as u8; 20], *r)).collect();
    let file = LeftOutFile { tdh_day: N0 as u32 - 1, wallets };
    same_in_the_node(&file.encode().unwrap(), &file);
}
