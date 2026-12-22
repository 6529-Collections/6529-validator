//! `judge` against CHAIN-SPEC's release-list cases (`vectors.json` "3",
//! `releaseList`, as chain-tx's tests copy it): a list passes exactly when
//! a node of every given release takes or carries each entry and the list
//! agrees with the lists before it. Then the rules the vectors don't cover:
//! the release lane's size cap, several releases at once, the entries a
//! release must carry from lists announced before its cut, earlier lists
//! that don't decode or aren't earlier, file reading, and the command line.

use std::path::PathBuf;
use std::process::Command;

use chain_schedule::{entry_from_json, judge, read_list, Input, Release};
use chain_tx::hash::{hex, unhex};
use chain_tx::ids::NETWORK_ID_VALIDATOR_2;
use chain_tx::schedule::{decode_list_schedule, encode_list_schedule, encode_schedule_file, Entry, ListItem};
use serde_json::Value;

fn cases() -> Vec<Value> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates/chain-tx/vectors/spec/chain-spec-vectors.json");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    v["3"]["releaseList"].as_array().unwrap().clone()
}

fn case(name_starts: &str) -> Value {
    cases().into_iter().find(|c| c["name"].as_str().unwrap().starts_with(name_starts)).expect(name_starts)
}

fn bytes(v: &Value) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn entries(v: &Value) -> Vec<Entry> {
    v.as_array().unwrap().iter().map(|e| entry_from_json(e).unwrap()).collect()
}

fn earlier(c: &Value) -> Vec<(u64, Vec<u8>)> {
    c["earlierLists"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| (l["publishedMs"].as_u64().unwrap(), bytes(&l["listSchedule"])))
        .collect()
}

/// The case as one release cut at time 0, so no entry was announced
/// before its cut.
fn input(c: &Value) -> Input {
    Input {
        network_id: NETWORK_ID_VALIDATOR_2,
        list: bytes(&c["listSchedule"]),
        published_ms: c["listPublishedMs"].as_u64().unwrap(),
        earlier: earlier(c),
        releases: vec![Release { name: "r".into(), entries: entries(&c["releaseEntries"]), cut_ms: 0 }],
        max_hex_chars: 1 << 20,
    }
}

/// Every case: `ok` exactly when the reference refuses nothing, and the
/// entries `judge` reports as taken are the reference's.
#[test]
fn the_reference_cases() {
    let cases = cases();
    // 22 at chain-tx's current pin; never fewer than the original 20.
    assert!(cases.len() >= 20, "{} cases", cases.len());
    let mut passed = 0;
    for c in &cases {
        let name = c["name"].as_str().unwrap();
        let rel = entries(&c["releaseEntries"]);
        let leaves: Vec<String> = rel.iter().map(|e| hex(&e.leaf())).collect();
        let want: Vec<String> =
            c["releaseLeaves"].as_array().unwrap().iter().map(|x| x.as_str().unwrap().to_string()).collect();
        assert_eq!(leaves, want, "{name}");
        let report = judge(&input(c));
        let refused_whole = c.get("refusedWhole").is_some();
        let item_faults = c
            .get("itemFailures")
            .map(|f| f.as_array().unwrap().iter().any(|x| !x.as_array().unwrap().is_empty()))
            .unwrap_or(false);
        assert_eq!(report["ok"] == true, !refused_whole && !item_faults, "{name}: {report:#}");
        if !refused_whole {
            let taken: Vec<&str> = report["releases"][0]["items"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|it| it["taken"] == true)
                .map(|it| it["leaf"].as_str().unwrap())
                .collect();
            let want: Vec<&str> = c["takenLeaves"].as_array().unwrap().iter().map(|x| x.as_str().unwrap()).collect();
            assert_eq!(taken, want, "{name}");
        }
        passed += usize::from(report["ok"] == true);
    }
    assert!(passed > 0 && passed < cases.len(), "{passed} of {}", cases.len());
}

/// A passing case that takes one entry, with no earlier list.
fn a_passing_case() -> Value {
    case("larger blocks, announced three days ahead")
}

/// The release lane's cap: one character over refuses the list, and the
/// exact size passes.
#[test]
fn the_size_cap() {
    let mut i = input(&a_passing_case());
    let chars = 2 * i.list.len();
    i.max_hex_chars = chars;
    assert_eq!(judge(&i)["ok"], true);
    i.max_hex_chars = chars - 1;
    let r = judge(&i);
    assert_eq!(r["ok"], false);
    assert!(r["refusals"][0].as_str().unwrap().contains("over the cap"), "{r:#}");
}

/// Pruning holds per release: a list may drop an entry only when every
/// supported release carries it. The release that carries it passes the
/// list; beside one that doesn't, the list is refused.
#[test]
fn a_dropped_entry_must_be_carried_by_every_release() {
    let c = case("a later list drops an entry the node's release carries");
    let mut i = input(&c);
    assert_eq!(judge(&i)["ok"], true, "the case passes with its own release");
    let items = decode_list_schedule(&i.list).unwrap();
    let kept: Vec<_> = items.iter().map(|it| it.entry.leaf()).collect();
    let dropped: Vec<_> = decode_list_schedule(&i.earlier[0].1)
        .unwrap()
        .into_iter()
        .map(|it| it.entry.leaf())
        .filter(|l| !kept.contains(l))
        .collect();
    assert_eq!(dropped.len(), 1);
    let without: Vec<Entry> = i.releases[0].entries.iter().filter(|e| e.leaf() != dropped[0]).cloned().collect();
    i.releases.push(Release { name: "older".into(), entries: without, cut_ms: 0 });
    let r = judge(&i);
    assert_eq!(r["ok"], false, "{r:#}");
    assert!(
        r["releases"][1]["history"].as_array().unwrap().iter().any(|h| h.as_str().unwrap().contains("drops")),
        "{r:#}"
    );
}

/// An entry one release takes and another refuses is refused: here the
/// second release holds a different entry for the item's activation.
#[test]
fn an_entry_one_release_refuses() {
    let c = a_passing_case();
    let mut i = input(&c);
    let item = decode_list_schedule(&i.list).unwrap().remove(0).entry;
    let mut params = item.params.clone();
    params[0].1[3] ^= 1;
    let rival = Entry::new(item.rule_version, params, item.activation_slot, item.activation_time_ms);
    let mut entries = i.releases[0].entries.clone();
    entries.push(rival);
    i.releases.push(Release { name: "rival".into(), entries, cut_ms: 0 });
    let r = judge(&i);
    assert_eq!(r["ok"], false, "{r:#}");
    assert_eq!(r["releases"][0]["items"][0]["taken"], true);
    assert!(!r["releases"][1]["items"][0]["failures"].as_array().unwrap().is_empty(), "{r:#}");
}

/// 3.3: a release's schedule file carries every list entry announced before
/// it was cut. Cut after the announcement and lacking the entry: refused.
/// Cut at it: passes. Carrying it: passes.
#[test]
fn entries_announced_before_a_cut() {
    let c = a_passing_case();
    let announced = c["items"][0]["announcedMs"].as_u64().unwrap();
    let mut i = input(&c);
    i.releases[0].cut_ms = announced + 1;
    let r = judge(&i);
    assert_eq!(r["ok"], false);
    assert_eq!(r["releases"][0]["missingAtCut"].as_array().unwrap().len(), 1, "{r:#}");
    i.releases[0].cut_ms = announced;
    assert_eq!(judge(&i)["ok"], true);
    i.releases[0].cut_ms = announced + 1;
    i.releases[0].entries.push(entry_from_json(&c["items"][0]["entry"]).unwrap());
    let r = judge(&i);
    assert_eq!(r["releases"][0]["missingAtCut"].as_array().unwrap().len(), 0, "{r:#}");
    assert_eq!(r["releases"][0]["items"][0]["carried"], true, "{r:#}");
}

/// An earlier list that doesn't decode, or that isn't earlier, refuses the
/// candidate: otherwise its history would go unchecked.
#[test]
fn earlier_lists_must_decode_and_be_earlier() {
    let c = case("a later list keeps the earlier entry and adds one");
    let mut i = input(&c);
    assert_eq!(judge(&i)["ok"], true);
    let published = i.published_ms;
    let good = i.earlier[0].clone();
    i.earlier.push((published - 1, vec![0xff]));
    let r = judge(&i);
    assert_eq!(r["ok"], false);
    assert!(r["refusals"].to_string().contains("does not decode"), "{r:#}");
    i.earlier = vec![(published, good.1)];
    let r = judge(&i);
    assert_eq!(r["ok"], false);
    assert!(r["refusals"].to_string().contains("not earlier"), "{r:#}");
}

/// A list that doesn't decode is refused, and the report keeps its keys.
#[test]
fn a_list_that_does_not_decode() {
    let mut i = input(&a_passing_case());
    i.list.push(0);
    let r = judge(&i);
    assert_eq!(r["ok"], false);
    assert!(r["refusals"][0].as_str().unwrap().contains("does not decode"), "{r:#}");
    assert!(r["history"].is_array() && r["releases"].is_array(), "{r:#}");
}

/// Files are read as raw bytes or hex: with whitespace, `0x` or `0X`, either
/// case, and a UTF-8 byte order mark. A second `0x` is not hex.
#[test]
fn raw_and_hex_files() {
    let c = a_passing_case();
    let raw = bytes(&c["listSchedule"]);
    let h = c["listSchedule"].as_str().unwrap().to_string();
    assert_eq!(read_list(&raw).unwrap(), raw);
    for text in [
        format!("  {h}\n"),
        h.replacen("0x", "0X", 1),
        h.to_uppercase().replacen("0X", "0x", 1),
        format!("\u{feff}{h}"),
    ] {
        assert_eq!(read_list(text.as_bytes()).unwrap(), raw, "{text:.12}");
    }
    assert!(read_list(format!("0x{h}").as_bytes()).is_err());
    let items: Vec<ListItem> = decode_list_schedule(&raw).unwrap();
    assert_eq!(encode_list_schedule(&items).unwrap(), raw);
}

fn temp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("chain-schedule-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(args: &[&str]) -> i32 {
    Command::new(env!("CARGO_BIN_EXE_chain-schedule")).args(args).output().unwrap().status.code().unwrap()
}

/// The command line: 0 when every rule passes, 1 when one refuses, 2 on a
/// usage error. Times are seconds, multiplied by 1,000 inside, so the
/// spec's backdated list is refused with its times given in seconds, and a
/// time given in milliseconds is refused as a usage error.
#[test]
fn the_command_line() {
    let d = temp("cli");
    let c = a_passing_case();
    let list = d.join("list.hex");
    std::fs::write(&list, c["listSchedule"].as_str().unwrap()).unwrap();
    let sched = d.join("release.sched");
    std::fs::write(&sched, encode_schedule_file(&entries(&c["releaseEntries"])).unwrap()).unwrap();
    let nid = hex(&NETWORK_ID_VALIDATOR_2);
    let published = (c["listPublishedMs"].as_u64().unwrap() / 1_000).to_string();
    let rel = format!("r={}@0", sched.display());
    let (list_s, nid_s) = (list.display().to_string(), nid.as_str());
    let base = ["check", "--network-id", nid_s, "--list", &list_s, "--published", &published, "--release", &rel];
    assert_eq!(run(&base), 0);
    let mut capped = base.to_vec();
    capped.extend(["--max-hex-chars", "1"]);
    assert_eq!(run(&capped), 1);
    // Usage errors.
    assert_eq!(run(&base[2..]), 2, "no command");
    assert_eq!(run(&["check", "--list", &list_s, "--published", &published, "--release", &rel]), 2, "no network ID");
    let in_ms = format!("{published}000");
    let ms = ["check", "--network-id", nid_s, "--list", &list_s, "--published", &in_ms, "--release", &rel];
    assert_eq!(run(&ms), 2, "a time in milliseconds, given for seconds");
    let mut twice = base.to_vec();
    twice.extend(["--list", &list_s]);
    assert_eq!(run(&twice), 2, "--list twice");
    let no_cut = format!("r={}", sched.display());
    assert_eq!(
        run(&["check", "--network-id", nid_s, "--list", &list_s, "--published", &published, "--release", &no_cut]),
        2
    );
    let empty = d.join("empty.sched");
    std::fs::write(&empty, encode_schedule_file(&[]).unwrap()).unwrap();
    let empty_rel = format!("r={}@0", empty.display());
    assert_eq!(
        run(&["check", "--network-id", nid_s, "--list", &list_s, "--published", &published, "--release", &empty_rel]),
        2
    );

    // The backdated case, in seconds: refused.
    let b = case("a backdated entry");
    let blist = d.join("b.hex");
    std::fs::write(&blist, b["listSchedule"].as_str().unwrap()).unwrap();
    let bsched = d.join("b.sched");
    std::fs::write(&bsched, encode_schedule_file(&entries(&b["releaseEntries"])).unwrap()).unwrap();
    let e = &b["earlierLists"][0];
    let elist = d.join("e.hex");
    std::fs::write(&elist, e["listSchedule"].as_str().unwrap()).unwrap();
    let earlier = format!("{}={}", e["publishedMs"].as_u64().unwrap() / 1_000, elist.display());
    let bpub = (b["listPublishedMs"].as_u64().unwrap() / 1_000).to_string();
    let brel = format!("r={}@0", bsched.display());
    let blist_s = blist.display().to_string();
    assert_eq!(
        run(&[
            "check",
            "--network-id",
            nid_s,
            "--list",
            &blist_s,
            "--published",
            &bpub,
            "--release",
            &brel,
            "--earlier",
            &earlier
        ]),
        1
    );
    let _ = std::fs::remove_dir_all(d);
}
