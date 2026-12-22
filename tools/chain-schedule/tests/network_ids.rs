//! The used NETWORK_IDs and the genesis check: the built-in list gives
//! each ID as the validator computes it; a plain check passes only a
//! genesis the built-in list records, whatever other lists say; a first genesis on a new or held ID passes when asked
//! for; a genesis on a closed ID or one with another genesis is refused,
//! and so is a roster signed for another NETWORK_ID; a record or a close
//! writes only a list that holds the built-in one, and nothing on a
//! refusal. The genesis files are CHAIN-SPEC's: section 5's v1 log anchor
//! (roster and schedule, signed for chain 2), the same roster re-signed
//! by test wallets for a test devnet, and section 4's anchor (with
//! reservations, and a stand-in roster).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use chain_schedule::networks::{
    close, covers, devnet_commitment, files_root, judge_genesis, list_hash, merge, parse_used, record, to_text,
    Genesis, GenesisFiles, UsedList, UsedNetwork, BUILT_IN,
};
use chain_tx::consensus::RosterFile;
use chain_tx::hash::{hex, keccak256, unhex, unhex32, B32};
use chain_tx::ids::{network_id, network_id_p28_devnet, NETWORK_ID_VALIDATOR_2};
use chain_tx::schedule::{decode_schedule_file, encode_schedule_file};
use chain_tx::testing::Wallet;
use node_api::network::NetworkParams;
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates/chain-tx/vectors/spec/chain-spec-vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn b32(v: &Value) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

/// A genesis's files, owned.
#[derive(Clone)]
struct Files {
    roster: Vec<u8>,
    schedule: Vec<u8>,
    reservations: Option<Vec<u8>>,
}

impl Files {
    fn view(&self) -> GenesisFiles<'_> {
        GenesisFiles { roster: &self.roster, schedule: &self.schedule, reservations: self.reservations.as_deref() }
    }

    fn root(&self) -> B32 {
        files_root(&self.view()).unwrap()
    }
}

/// Section 5's v1 log anchor: its network (chain 2's), files and root.
fn v1_log() -> (B32, Files, B32) {
    let v = vectors();
    let a = &v["5"]["v1Log"]["anchor"];
    let g = &a["genesisFiles"];
    let files = Files { roster: bytes(&g["roster"]), schedule: bytes(&g["schedule"]), reservations: None };
    (b32(&a["stateCommitmentFields"]["networkId"]), files, b32(&a["genesisFilesRoot"]))
}

/// The v1 log's roster with each account's wallet a test wallet that
/// signs its authorization for `nid` in the main family's registry
/// domain, and `bump` added to the first account's weight, so one bump
/// gives another genesis of the same network.
fn signed_for(nid: &B32, bump: u64) -> Files {
    signed_in(&chain_schedule::genesis::family_domain(false), nid, bump)
}

/// `signed_for` in registry domain `rd`.
fn signed_in(rd: &B32, nid: &B32, bump: u64) -> Files {
    let (_, f, _) = v1_log();
    let mut r = RosterFile::decode(&f.roster).unwrap();
    for (i, a) in r.accounts.iter_mut().enumerate() {
        let w = Wallet::from_seed(format!("network ids test wallet {i}").as_bytes());
        a.auth.wallet = w.address();
        a.auth.wallet_signature = w.sign(&a.auth.digest(nid, rd));
    }
    r.accounts[0].weight += bump;
    Files { roster: r.encode().unwrap(), ..f }
}

/// From rc.18 a chain authorization's digest binds the network family's
/// registry domain too (8.1). The check binds the NETWORK_ID and takes
/// either family's domain on a devnet: a devnet's roster signed in the
/// devnet family's passes, one signed in a domain of neither family is
/// refused, each account named. A 6529-chain-k launch takes the main
/// family's alone.
#[test]
fn a_roster_in_either_familys_domain_passes() {
    let (_, dev) = devnet("network-ids-domains");
    let on = |files: &Files| judge_genesis(&[], &[], &dev, &files.view(), true);
    let devnet_domain = NetworkParams::devnet("network-ids-domains").unwrap().registry_domain;
    assert_eq!(chain_schedule::genesis::family_domain(true), devnet_domain);
    assert_eq!(finding(&on(&signed_in(&devnet_domain, &dev, 0))), (true, "new"));
    assert_eq!(finding(&on(&signed_for(&dev, 0))), (true, "new"));
    let neither = on(&signed_in(&[0x5a; 32], &dev, 0));
    assert_eq!(neither["ok"], false);
    let accounts = RosterFile::decode(&signed_for(&dev, 0).roster).unwrap().accounts.len();
    let named = refusals(&neither).iter().filter(|w| w.contains("the roster is for another network")).count();
    assert_eq!(named, accounts, "{neither}");
    // A 6529-chain-k launch anchors only under the main family's domain: a
    // roster for chain 1 signed in the devnet family's is refused there.
    let chain1 = chain_block::genesis::chain_network_id(1).unwrap();
    let main_chain = |files: &Files| judge_genesis(&[], &[], &chain1, &files.view(), true);
    assert_eq!(finding(&main_chain(&signed_for(&chain1, 0))), (true, "new"));
    let devnet_signed = main_chain(&signed_in(&devnet_domain, &chain1, 0));
    let named = refusals(&devnet_signed).iter().filter(|w| w.contains("the roster is for another network")).count();
    assert_eq!((devnet_signed["ok"].as_bool(), named), (Some(false), accounts), "{devnet_signed}");
}

/// Section 4's anchor, under rule set L, with three files. Its roster is a
/// stand-in, not a RosterFile.
fn section_4() -> (Files, B32) {
    let v = vectors();
    let a = &v["4"]["anchor"];
    let file = |name: &str| bytes(&a["files"][name]["bytes"]);
    let files = Files { roster: file("roster"), schedule: file("schedule"), reservations: Some(file("reservations")) };
    (files, b32(&a["genesisFilesRoot"]))
}

/// A test devnet's chain ID and NETWORK_ID, as the validator gives them.
fn devnet(name: &str) -> (String, B32) {
    let p = NetworkParams::devnet(name).unwrap();
    (p.chain_id, p.network_id)
}

fn net(id: B32, genesis: Genesis) -> UsedNetwork {
    UsedNetwork { network_id: id, chain_id: "6529-validator-devnet-test".into(), genesis, note: "a test".into() }
}

fn list(networks: Vec<UsedNetwork>) -> UsedList {
    UsedList { about: vec!["a test list".into()], networks }
}

fn finding(r: &Value) -> (bool, &str) {
    (r["ok"].as_bool().unwrap(), r["finding"].as_str().unwrap_or("none"))
}

fn refusals(r: &Value) -> Vec<String> {
    r["refusals"].as_array().unwrap().iter().map(|w| w.as_str().unwrap().to_string()).collect()
}

/// The built-in list is in `to_text`'s form, so a record touches only its
/// own lines, and each ID is the one the validator computes: mainnet's two
/// chains, the specs' example devnet, the shadow network and the sample
/// devnet.
#[test]
fn the_built_in_list_is_the_codes() {
    let l = parse_used(BUILT_IN).unwrap();
    assert_eq!(to_text(&l), BUILT_IN.replace("\r\n", "\n"), "the file is in to_text's form");
    let get = |chain: &str| l.networks.iter().find(|u| u.chain_id == chain).unwrap_or_else(|| panic!("{chain}"));
    let check = |chain: &str, id: B32, g: Genesis| {
        assert_eq!((hex(&get(chain).network_id), get(chain).genesis), (hex(&id), g), "{chain}");
    };
    check("6529-validator-1", commit::network::v1_network_id(), Genesis::Closed);
    check("6529-validator-2", NETWORK_ID_VALIDATOR_2, Genesis::Held);
    assert_eq!(NetworkParams::mainnet_2().network_id, NETWORK_ID_VALIDATOR_2);
    check("6529-devnet-1", network_id_p28_devnet(), Genesis::Closed);
    check("6529-shadow-1", network_id("6529-shadow-1", &keccak256(b"6529-shadow-1 no genesis")), Genesis::Closed);
    check("6529-validator-devnet-local", devnet("local").1, Genesis::Closed);
    assert_eq!(l.networks.len(), 5);
    // The tool's devnet commitment is the validator's.
    let (chain, id) = devnet("network-ids-test");
    assert_eq!(network_id(&chain, &devnet_commitment(&chain)), id);
}

/// The files' root is CHAIN-SPEC's genesisFilesRoot, with and without
/// reservations.
#[test]
fn the_root_is_the_specs() {
    let (_, f, root) = v1_log();
    assert_eq!(f.root(), root);
    let (f, root) = section_4();
    assert_eq!(f.root(), root);
}

/// Each finding. A plain check passes only the recorded genesis; new and
/// held pass as a first genesis; another genesis on a recorded ID and any
/// genesis on a closed ID are refused, naming the network.
#[test]
fn a_used_id_is_refused() {
    let (nid, f, root) = v1_log();
    assert_eq!(nid, NETWORK_ID_VALIDATOR_2, "the v1 log runs on chain 2's ID");
    let other = signed_for(&nid, 1);
    let other_root = other.root();
    assert_ne!(root, other_root);
    // `built_in` is the list the tool was built with; `used` is every list
    // merged, the built-in one among them.
    let judge = |built_in: &[UsedNetwork], used: &[UsedNetwork], files: &Files, first| {
        judge_genesis(built_in, used, &nid, &files.view(), first)
    };

    let r = judge(&[], &[], &f, true);
    assert_eq!(finding(&r), (true, "new"), "{r}");
    assert_eq!(r["genesisFilesRoot"], hex(&root));
    assert_eq!(r["files"], serde_json::json!(["roster", "schedule"]));
    let r = judge(&[], &[], &f, false);
    assert_eq!(finding(&r), (false, "new"), "a plain check passes only a recorded genesis: {r}");
    assert!(refusals(&r)[0].contains("not recorded in the list this tool was built with"), "{r}");

    let built_in = parse_used(BUILT_IN).unwrap().networks;
    let r = judge(&built_in, &built_in, &f, true);
    assert_eq!(finding(&r), (true, "held"), "{r}");
    assert_eq!(r["listed"]["chainId"], "6529-validator-2");
    assert_eq!(finding(&judge(&built_in, &built_in, &f, false)), (false, "held"));

    let recorded = [net(nid, Genesis::Files(root))];
    for first in [false, true] {
        let r = judge(&recorded, &recorded, &f, first);
        assert_eq!((finding(&r), &r["recordedInBuiltIn"]), ((true, "recorded"), &Value::Bool(true)));
        let r = judge(&recorded, &recorded, &other, first);
        assert_eq!(finding(&r), (false, "taken"), "{r}");
        let why = refusals(&r);
        assert_eq!(why.len(), 1, "valid files, refused for the ID alone: {r}");
        assert!(why[0].contains(&hex(&nid)) && why[0].contains(&hex(&root)) && why[0].contains(&hex(&other_root)));
        assert!(why[0].contains("new NETWORK_ID"), "{why:?}");
    }
    // A root that only another list records gives no pass: a plain check
    // still needs the built-in list's record, and only a first-genesis
    // check passes.
    let r = judge(&built_in, &recorded, &f, false);
    assert_eq!((finding(&r), &r["recordedInBuiltIn"]), ((false, "recorded"), &Value::Bool(false)), "{r}");
    assert!(refusals(&r)[0].contains("recorded only in a --used list"), "{r}");
    assert_eq!(finding(&judge(&built_in, &recorded, &f, true)), (true, "recorded"));
    // Another list can still refuse what the built-in list holds.
    assert_eq!(finding(&judge(&built_in, &recorded, &other, true)), (false, "taken"));

    for files in [&f, &other] {
        let r = judge(&[], &[net(nid, Genesis::Closed)], files, true);
        assert_eq!(finding(&r), (false, "closed"), "{r}");
        assert!(refusals(&r)[0].contains("6529-validator-devnet-test"), "{r}");
    }
}

/// A roster signed for one NETWORK_ID is refused on any other: the v1
/// log's (chain 2's) on a devnet and on chain 1, and a devnet's on chain
/// 2. Each account is named.
#[test]
fn a_roster_for_another_network_is_refused() {
    let (nid, f, _) = v1_log();
    let (_, dev) = devnet("network-ids-test");
    let on = |id: &B32, files: &Files| judge_genesis(&[], &[], id, &files.view(), true);
    assert_eq!(finding(&on(&nid, &f)), (true, "new"));
    let accounts = RosterFile::decode(&f.roster).unwrap().accounts.len();
    for id in [dev, commit::network::v1_network_id()] {
        let r = on(&id, &f);
        let why = refusals(&r);
        assert_eq!(r["ok"], false);
        assert_eq!(why.iter().filter(|w| w.contains("the roster is for another network")).count(), accounts, "{r}");
    }
    let for_dev = signed_for(&dev, 0);
    assert_eq!(finding(&on(&dev, &for_dev)), (true, "new"));
    assert_eq!(on(&nid, &for_dev)["ok"], false);
}

/// Files that are no genesis are refused whatever the ID: a schedule file
/// with two entries, a single entry the schedule check refuses, a roster
/// that is no RosterFile, section 4's stand-in roster, and reservations
/// that don't decode.
#[test]
fn files_that_are_no_genesis_are_refused() {
    let (nid, f, _) = v1_log();
    let refused = |files: &Files, what: &str| {
        let r = judge_genesis(&[], &[], &nid, &files.view(), true);
        assert_eq!(r["ok"], false, "{what}: {r}");
        assert!(refusals(&r).iter().any(|w| w.contains(what)), "{what}: {r}");
    };
    let entries = decode_schedule_file(&f.schedule).unwrap();
    let mut second = entries[0].clone();
    second.activation_slot += 10;
    second.activation_time_ms += 86_400_000;
    let two = [entries.clone(), vec![second]].concat();
    refused(&Files { schedule: encode_schedule_file(&two).unwrap(), ..f.clone() }, "entry 0 alone");
    let mut late = entries.clone();
    late[0].activation_time_ms += 1_000;
    refused(&Files { schedule: encode_schedule_file(&late).unwrap(), ..f.clone() }, "the schedule file: ");
    refused(&Files { roster: vec![0x41, 0x16, 0, 9], ..f.clone() }, "RosterFile");
    refused(&section_4().0, "RosterFile");
    refused(&Files { reservations: Some(vec![1, 2, 3]), ..f.clone() }, "reservations");
}

/// Recording: a held entry takes the root and keeps its chain ID; a new ID
/// needs a chain ID that gives it, under the commitment given or a
/// devnet's, and a note; nothing else is recorded over.
#[test]
fn recording_writes_one_genesis() {
    let (nid, _, root) = v1_log();
    let held = list(vec![net(nid, Genesis::Held)]);
    let r = record(&held, &nid, None, None, &root, None).unwrap();
    assert_eq!(r.networks[0].genesis, Genesis::Files(root));
    assert_eq!(r.networks[0].note, "a test");
    assert!(record(&held, &nid, Some("6529-validator-2"), None, &root, None).is_err(), "another chain ID");
    assert!(record(&r, &nid, None, None, &root, None).is_err(), "already recorded");
    assert!(record(&list(vec![net(nid, Genesis::Closed)]), &nid, None, None, &root, None).is_err(), "closed");

    let (chain, dev) = devnet("network-ids-test");
    let empty = list(vec![]);
    assert!(record(&empty, &dev, None, None, &root, Some("n")).is_err(), "no chain ID");
    assert!(record(&empty, &dev, Some(&chain), None, &root, None).is_err(), "no note");
    assert!(record(&empty, &dev, Some("6529-validator-devnet-other"), None, &root, Some("n")).is_err(), "not its ID");
    let added = record(&empty, &dev, Some(&chain), None, &root, Some("n")).unwrap();
    let want =
        UsedNetwork { network_id: dev, chain_id: chain.clone(), genesis: Genesis::Files(root), note: "n".into() };
    assert_eq!(added.networks, vec![want]);
    assert_eq!(parse_used(&to_text(&added)).unwrap(), added, "the text reads back");
    // A chain's own commitment, given.
    let g = keccak256(b"a test genesis commitment");
    let id = network_id("6529-validator-test", &g);
    assert!(record(&empty, &id, Some("6529-validator-test"), None, &root, Some("n")).is_err());
    assert!(record(&empty, &id, Some("6529-validator-test"), Some(&g), &root, Some("n")).is_ok());
}

/// Closing: any listed entry closes when the chain ID given is its own, so
/// a mistyped ID closes nothing; an unlisted one is added when its chain
/// ID gives it; a chain ID and a note are required.
#[test]
fn closing_an_id() {
    let (chain, dev) = devnet("network-ids-test");
    let recorded = list(vec![net(dev, Genesis::Files([1; 32]))]);
    let c = close(&recorded, &dev, "6529-validator-devnet-test", None, "given up").unwrap();
    assert_eq!((c.networks[0].genesis, c.networks[0].note.as_str()), (Genesis::Closed, "given up"));
    assert!(close(&recorded, &dev, "6529-validator-devnet-test", None, "").is_err(), "no note");
    assert!(close(&recorded, &dev, "", None, "x").is_err(), "no chain ID");
    assert!(close(&recorded, &dev, "another", None, "x").is_err(), "another chain ID");
    let built_in = parse_used(BUILT_IN).unwrap();
    assert!(close(&built_in, &NETWORK_ID_VALIDATOR_2, &chain, None, "x").is_err(), "chain 2's ID pasted by mistake");
    let added = close(&list(vec![]), &dev, &chain, None, "spent").unwrap();
    assert_eq!(added.networks[0].genesis, Genesis::Closed);
    assert!(close(&list(vec![]), &dev, "6529-validator-devnet-other", None, "spent").is_err(), "not its ID");
}

/// Merging lists takes the stricter genesis and refuses two roots or two
/// chain IDs for one ID. A written list must cover the built-in one.
#[test]
fn merging_and_covering() {
    let id = [7u8; 32];
    let (a, b) = ([1u8; 32], [2u8; 32]);
    let one = |g| list(vec![net(id, g)]);
    let m = |x: Genesis, y: Genesis| merge(&[&one(x), &one(y)]).map(|v| v[0].genesis);
    assert_eq!(m(Genesis::Held, Genesis::Files(a)), Ok(Genesis::Files(a)));
    assert_eq!(m(Genesis::Files(a), Genesis::Held), Ok(Genesis::Files(a)));
    assert_eq!(m(Genesis::Files(a), Genesis::Files(a)), Ok(Genesis::Files(a)));
    assert_eq!(m(Genesis::Files(a), Genesis::Closed), Ok(Genesis::Closed));
    assert_eq!(m(Genesis::Closed, Genesis::Held), Ok(Genesis::Closed));
    assert_eq!(m(Genesis::Held, Genesis::Held), Ok(Genesis::Held));
    assert!(m(Genesis::Files(a), Genesis::Files(b)).is_err());
    let mut renamed = one(Genesis::Held);
    renamed.networks[0].chain_id = "another".into();
    assert!(merge(&[&one(Genesis::Held), &renamed]).is_err());
    assert_eq!(merge(&[&one(Genesis::Held), &list(vec![net([8; 32], Genesis::Closed)])]).unwrap().len(), 2);

    let c = |t: Genesis, b: Genesis| covers(&one(t), &one(b)).is_ok();
    assert!(c(Genesis::Held, Genesis::Held) && c(Genesis::Files(a), Genesis::Held));
    assert!(c(Genesis::Closed, Genesis::Files(a)) && c(Genesis::Files(a), Genesis::Files(a)));
    assert!(!c(Genesis::Held, Genesis::Files(a)), "a stale copy");
    assert!(!c(Genesis::Files(b), Genesis::Files(a)));
    assert!(!c(Genesis::Files(a), Genesis::Closed));
    assert!(covers(&list(vec![]), &one(Genesis::Held)).is_err(), "a scratch file");
    assert!(covers(&renamed, &one(Genesis::Held)).is_err());
    let built_in = parse_used(BUILT_IN).unwrap();
    assert!(covers(&built_in, &built_in).is_ok());
}

/// The list's form: every field, none other, lower-case hex, an ID once.
#[test]
fn a_bad_list_does_not_read() {
    let id = [0xab; 32];
    let good = to_text(&list(vec![net(id, Genesis::Held)]));
    assert!(parse_used(&good).is_ok());
    let bad = [
        good.replace("\"held\"", "\"open\""),
        good.replace("\"note\"", "\"notes\""),
        good.replace(&hex(&id), &format!("0x{}", "AB".repeat(32))),
        good.replace(&hex(&id), &"ab".repeat(32)),
        good.replace("\"about\"", "\"comment\""),
        good.replace("6529-validator-devnet-test", ""),
    ];
    for (n, text) in bad.iter().enumerate() {
        assert!(parse_used(text).is_err(), "case {n}: {text}");
    }
    let twice = list(vec![net([7; 32], Genesis::Held), net([7; 32], Genesis::Closed)]);
    assert!(parse_used(&to_text(&twice)).unwrap_err().contains("twice"));
    assert_eq!(list_hash(&good), list_hash(&good.replace('\n', "\r\n")), "line ends don't change the hash");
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

fn write(d: &Path, name: &str, b: &[u8]) -> String {
    let p = d.join(name);
    std::fs::write(&p, b).unwrap();
    p.display().to_string()
}

/// The command line, as a release and a devnet use it. A devnet's first
/// genesis is recorded into a copy of the built-in list; a plain check
/// with that copy still refuses it, since only the built-in list's record
/// gives a pass, and a first-genesis check passes. Another genesis on that
/// ID is refused with exit 1, by a check and by a record, which leaves the
/// file as it was. Chain 2's held ID is recorded the same way. A record into a
/// scratch file, a record with a file fault, and a held ID's record under
/// another chain ID write nothing. Chain 1's ID is refused from the
/// built-in list alone. A close closes. Usage errors are 2.
#[test]
fn the_command_line_refuses_a_reused_id() {
    let d = temp("genesis");
    let (chain, dev) = devnet("network-ids-test");
    let (dev_s, chain_s) = (hex(&dev), chain.as_str());
    let f = signed_for(&dev, 0);
    let other = signed_for(&dev, 1);
    let (roster, schedule) = (write(&d, "roster", &f.roster), write(&d, "schedule", &f.schedule));
    let o_roster = write(&d, "o-roster", &other.roster);
    let used = write(&d, "used.json", BUILT_IN.as_bytes());
    let scratch = write(&d, "scratch.json", to_text(&list(vec![])).as_bytes());
    let unchanged = |path: &str, text: &str| assert_eq!(std::fs::read_to_string(path).unwrap(), text, "{path}");

    let base = ["--network-id", dev_s.as_str(), "--roster", &roster, "--schedule", &schedule];
    let check = |extra: &[&str]| cli(&[&["genesis-check"][..], &base, extra].concat());
    let o = check(&[]);
    assert_eq!((code(&o), report(&o)["finding"].as_str()), (1, Some("new")), "a plain check needs a record");
    let o = check(&["--first-genesis"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stdout));
    assert_eq!(report(&o)["lists"][0]["keccak256"], hex(&list_hash(BUILT_IN)));

    let rec = |extra: &[&str]| cli(&[&["genesis-record"][..], &base, extra].concat());
    let note = ["--note", "A devnet for the test."];
    assert_eq!(code(&rec(&[&["--used", &scratch, "--chain-id", chain_s][..], &note].concat())), 2, "a scratch file");
    unchanged(&scratch, &to_text(&list(vec![])));
    assert_eq!(code(&rec(&["--used", &used, "--chain-id", chain_s])), 2, "a new ID needs a note");
    let o = rec(&[&["--used", &used, "--chain-id", "6529-validator-devnet-other"][..], &note].concat());
    assert_eq!(code(&o), 2, "not that chain's ID");
    unchanged(&used, BUILT_IN);
    let o = rec(&[&["--used", &used, "--chain-id", chain_s][..], &note].concat());
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(report(&o)["recorded"], used.as_str());
    let text = std::fs::read_to_string(&used).unwrap();
    let l = parse_used(&text).unwrap();
    assert_eq!(l.networks.len(), 6);
    assert_eq!((l.networks[5].network_id, l.networks[5].genesis), (dev, Genesis::Files(f.root())));
    assert_eq!(report(&o)["lists"][1]["keccak256"], hex(&list_hash(BUILT_IN)), "the list as read");

    // Recorded in a --used list only: a plain check still refuses, and a
    // first-genesis check passes.
    let o = check(&["--used", &used]);
    assert_eq!((code(&o), report(&o)["finding"].as_str()), (1, Some("recorded")), "a --used list gives no pass");
    assert_eq!(report(&o)["recordedInBuiltIn"], false);
    assert_eq!(code(&check(&["--used", &used, "--first-genesis"])), 0);
    let other_base = ["--network-id", dev_s.as_str(), "--roster", &o_roster, "--schedule", &schedule];
    let o = cli(&[&["genesis-check"][..], &other_base, &["--used", &used, "--first-genesis"]].concat());
    assert_eq!((code(&o), report(&o)["finding"].as_str()), (1, Some("taken")));
    let o = cli(&[&["genesis-record"][..], &other_base, &["--used", &used]].concat());
    assert_eq!(code(&o), 1);
    let bad_roster = write(&d, "bad-roster", &[0x41, 0x16, 0, 9]);
    let bad = ["--network-id", dev_s.as_str(), "--roster", &bad_roster, "--schedule", &schedule];
    assert_eq!(code(&cli(&[&["genesis-record"][..], &bad, &["--used", &used]].concat())), 1, "a file fault");
    unchanged(&used, &text);

    // Chain 2's first genesis, held in the built-in list, from the v1 log.
    let (nid, v1, v1_root) = v1_log();
    let (v1_roster, v1_schedule) = (write(&d, "v1-roster", &v1.roster), write(&d, "v1-schedule", &v1.schedule));
    let two = hex(&nid);
    let chain_2 = ["--network-id", two.as_str(), "--roster", &v1_roster, "--schedule", &v1_schedule];
    let o = cli(&[&["genesis-record"][..], &chain_2, &["--used", &used, "--chain-id", "6529-validator-3"]].concat());
    assert_eq!(code(&o), 2, "a held ID keeps its chain ID");
    unchanged(&used, &text);
    let o = cli(&[&["genesis-record"][..], &chain_2, &["--used", &used]].concat());
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let l = parse_used(&std::fs::read_to_string(&used).unwrap()).unwrap();
    let two_entry = l.networks.iter().find(|u| u.network_id == nid).unwrap();
    assert_eq!((two_entry.chain_id.as_str(), two_entry.genesis), ("6529-validator-2", Genesis::Files(v1_root)));
    let mut relaunch = RosterFile::decode(&v1.roster).unwrap();
    relaunch.accounts[0].weight += 1;
    let relaunch = write(&d, "v1-relaunch", &relaunch.encode().unwrap());
    let o_chain_2 = ["--network-id", two.as_str(), "--roster", &relaunch, "--schedule", &v1_schedule];
    let o = cli(&[&["genesis-check"][..], &o_chain_2, &["--used", &used]].concat());
    assert_eq!((code(&o), report(&o)["finding"].as_str()), (1, Some("taken")), "a relaunch on chain 2's ID");
    // The review's sequence: built-in only refuses, a record into a copy
    // passes, and a plain check with that copy still refuses.
    assert_eq!(code(&cli(&[&["genesis-check"][..], &chain_2].concat())), 1);
    assert_eq!(code(&cli(&[&["genesis-check"][..], &chain_2, &["--used", &used]].concat())), 1);
    assert_eq!(code(&cli(&[&["genesis-check"][..], &chain_2, &["--used", &used, "--first-genesis"]].concat())), 0);

    // Chain 1's ID, closed in the built-in list.
    let v1_id = hex(&commit::network::v1_network_id());
    let o = cli(&["genesis-check", "--network-id", &v1_id, "--roster", &v1_roster, "--schedule", &v1_schedule]);
    assert_eq!((code(&o), report(&o)["finding"].as_str()), (1, Some("closed")));

    // Closing: chain 2's ID under the devnet's chain ID closes nothing;
    // the devnet's ID under its own does.
    let before = std::fs::read_to_string(&used).unwrap();
    let o = cli(&["genesis-close", "--network-id", &two, "--chain-id", chain_s, "--used", &used, "--note", "x"]);
    assert_eq!(code(&o), 2, "a mistyped ID");
    unchanged(&used, &before);
    let o =
        cli(&["genesis-close", "--network-id", &dev_s, "--chain-id", chain_s, "--used", &used, "--note", "Stopped."]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let o = check(&["--used", &used, "--first-genesis"]);
    assert_eq!((code(&o), report(&o)["finding"].as_str()), (1, Some("closed")), "a closed ID refuses its own genesis");
    let no_note = ["genesis-close", "--network-id", &dev_s, "--chain-id", chain_s, "--used", &used];
    assert_eq!(code(&cli(&no_note)), 2, "no note");
    assert_eq!(
        code(&cli(&["genesis-close", "--network-id", &dev_s, "--used", &used, "--note", "x"])),
        2,
        "no chain ID"
    );

    for usage in [
        &["genesis-check", "--network-id", dev_s.as_str(), "--roster", &roster][..],
        &[&["genesis-check"][..], &base, &["--note", "x"]].concat(),
        &[&["genesis-check"][..], &base, &["--first-genesis", "--first-genesis"]].concat(),
        &[&["genesis-record"][..], &base].concat(),
        &[&["genesis-record"][..], &base, &["--used", &used, "--first-genesis"]].concat(),
        &["genesis-close", "--network-id", dev_s.as_str(), "--chain-id", chain_s, "--note", "x"],
        &["genesis-close", "--network-id", dev_s.as_str(), "--chain-id", chain_s, "--used", &used, "--roster", &roster],
    ] {
        assert_eq!(code(&cli(usage)), 2, "{usage:?}");
    }
    let _ = std::fs::remove_dir_all(&d);
}
