//! Held evidence on disk and its restore (CHAIN-SPEC 6.5's holding, 8.8's
//! restart): the bundle id against 8.9's `transport` vectors, the file
//! round trip and its refusals, and restore with intact and damaged
//! bundles, the cross-fork run's restart figures included.

use std::collections::BTreeSet;

use chain_node::sm::bundles::core::{bundle_chunks, bundle_id, chunk_hash};
use chain_node::sm::bundles::hold::{Cfg, Event, Hold, Pair, Variant};
use chain_node::sm::bundles::store::{decode, encode, restore, Corrupt, MAGIC};
use chain_tx::hash::{keccak256, B32};
use serde_json::Value;

fn vectors() -> Value {
    let path = format!("{}/vectors/spec/p61-bundles.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(v: &Value) -> Vec<u8> {
    let h = v.as_str().unwrap().trim_start_matches("0x");
    (0..h.len() / 2).map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap()).collect()
}

fn b32(v: &Value) -> B32 {
    hex(v).try_into().unwrap()
}

fn named(name: &str) -> B32 {
    let mut out = [0u8; 32];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out
}

fn kk(name: &str) -> B32 {
    keccak256(name.as_bytes())
}

fn pr(x: u8) -> Pair {
    ([x; 32], [x + 1; 32])
}

fn variant(pair: Pair, root: B32, keys: &[(&str, u64)], slot: u64, day: u64) -> Variant {
    Variant {
        pair,
        root,
        weights: keys.iter().map(|(k, w)| (kk(k), *w)).collect(),
        // Each key its own account: a variant marks the keys it proves.
        marks: keys.iter().map(|(k, _)| kk(k)).collect(),
        early_slot: slot,
        early_day: day,
        day,
        bytes: 4_000,
    }
}

/// 6.5's id: an inline bundle's chunkRoot and its one chunk's hash, and a
/// two-chunk bundle's part 0 and chunkRoot, as the vectors give them.
#[test]
fn the_bundle_id() {
    let v = vectors();
    let t = &v["transport"];
    let message = hex(&t["inline"]["message"]);
    assert_eq!(message[0], 0x01, "the inline kind byte");
    let raw = &message[1..];
    assert_eq!(bundle_id(raw), Some(b32(&t["inline"]["bundleId"])));
    assert_eq!(chunk_hash(raw), b32(&t["inline"]["chunkHash"]));
    let big = hex(&t["announce"]["bundle"]);
    let c = bundle_chunks(&big).unwrap();
    assert_eq!((c.chunks.len(), c.hashes.len()), (2, 2));
    assert_eq!(c.chunks[0].len(), 16_384);
    assert_eq!(c.part0, hex(&t["announce"]["part0"]));
    assert_eq!(c.root, b32(&t["announce"]["chunkRoot"]));
}

fn sample() -> Hold {
    let mut h = Hold::new(Cfg::default());
    h.apply(Event::Checked(variant(pr(1), named("r1"), &[("a", 5), ("b", 5)], 10, 3)));
    h.apply(Event::Checked(variant(pr(1), named("r2"), &[("b", 5), ("c", 5)], 9, 3)));
    h.apply(Event::Checked(variant(pr(3), named("r3"), &[("d", 7)], 40, 4)));
    h
}

/// The file reads back to the same unions, records, roots and held
/// bundles.
#[test]
fn the_file_round_trips() {
    let h = sample();
    let file = encode(&h);
    assert_eq!(&file[..8], MAGIC);
    assert_eq!(decode(Cfg::default(), &file), Ok(h.clone()));
    assert_eq!(encode(&decode(Cfg::default(), &file).unwrap()), file, "one form");
    let empty = Hold::new(Cfg::default());
    assert_eq!(decode(Cfg::default(), &encode(&empty)), Ok(empty));
}

/// A body with a fresh checksum, so the structure's own refusals show.
fn sealed(mut body: Vec<u8>) -> Vec<u8> {
    let sum = keccak256(&body);
    body.extend_from_slice(&sum);
    body
}

fn body_of(file: &[u8]) -> Vec<u8> {
    file[..file.len() - 32].to_vec()
}

/// A torn, damaged, out-of-order or overlong file is refused whole.
#[test]
fn the_file_refusals() {
    let file = encode(&sample());
    let cfg = Cfg::default();
    let mut other = file.clone();
    other[0] ^= 1;
    assert_eq!(decode(cfg, &other), Err(Corrupt::Header));
    for version in [1u16, 3] {
        let mut other = body_of(&file);
        other[8..10].copy_from_slice(&version.to_be_bytes());
        assert_eq!(decode(cfg, &sealed(other)), Err(Corrupt::Header), "version {version}");
    }
    for at in [10, file.len() / 2, file.len() - 33, file.len() - 1] {
        let mut flipped = file.clone();
        flipped[at] ^= 0x40;
        assert_eq!(decode(cfg, &flipped), Err(Corrupt::Checksum), "byte {at}");
    }
    assert_eq!(decode(cfg, &file[..file.len() - 1]), Err(Corrupt::Checksum), "torn");
    assert_eq!(decode(cfg, &file[..20]), Err(Corrupt::Truncated), "shorter than its checksum");
    assert_eq!(decode(cfg, &file[..9]), Err(Corrupt::Truncated), "shorter than its header");
    let mut long = body_of(&file);
    long.push(0);
    assert_eq!(decode(cfg, &sealed(long)), Err(Corrupt::Trailing));
    let mut short = body_of(&file);
    short.truncate(short.len() - 5);
    assert_eq!(decode(cfg, &sealed(short)), Err(Corrupt::Truncated));
    // Days out of order: two unions, the second day's bytes swapped in.
    let mut h = Hold::new(cfg);
    h.apply(Event::Checked(variant(pr(1), named("x"), &[("a", 1)], 1, 1)));
    h.apply(Event::Checked(variant(pr(3), named("y"), &[("b", 1)], 1, 2)));
    let mut body = body_of(&encode(&h));
    // Header 10, count 4, then day 1 (8), its keys (4 + 32), then day 2.
    let second = 10 + 4 + 8 + 4 + 32;
    body[second..second + 8].copy_from_slice(&1u64.to_be_bytes());
    assert_eq!(decode(cfg, &sealed(body)), Err(Corrupt::Order));
    // A count past what is left.
    let mut huge = body_of(&encode(&Hold::new(cfg)));
    huge[10..14].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(decode(cfg, &sealed(huge)), Err(Corrupt::Truncated));
}

/// 8.8's restart with every stored bundle intact: every day's union comes
/// back at once, as written, each held bundle is rechecked in the inbound
/// queue, the earlier vote first, and nothing is damaged.
#[test]
fn a_restart_with_every_bundle_intact() {
    let h = sample();
    let intact: BTreeSet<B32> = [named("r1"), named("r2"), named("r3")].into();
    let (back, out) = restore(Cfg::default(), &encode(&h), &intact).unwrap();
    assert_eq!(back, h);
    assert!(out.damaged.is_empty());
    assert_eq!(&out.unions, h.marks());
    assert_eq!(out.unions[&3], [kk("a"), kk("b"), kk("c")].into());
    assert_eq!(out.rechecks, vec![named("r1"), named("r2"), named("r3")], "pair 1's earlier vote, slot 9, first");
    assert!(out.refetch.is_empty());
}

/// 6.5: a stored bundle whose bytes give another root is damage. Its bytes
/// go and its record is fetched again, from every root it keeps, the
/// damaged one included, whose announcers hold the right bytes. Its keys
/// stay in the union, so fork choice's marks come back whole.
#[test]
fn a_damaged_bundle_is_dropped_and_fetched_again() {
    let v = vectors();
    let raw = hex(&v["transport"]["inline"]["message"])[1..].to_vec();
    let root = bundle_id(&raw).unwrap();
    let mut h = Hold::new(Cfg::default());
    h.apply(Event::Checked(variant(pr(1), root, &[("a", 5), ("b", 5)], 10, 3)));
    h.apply(Event::Checked(variant(pr(3), named("r2"), &[("c", 5)], 10, 3)));
    // The shell's side: each held root against its stored bytes.
    let mut flipped = raw.clone();
    flipped[100] ^= 1;
    assert_ne!(bundle_id(&flipped), Some(root), "one flipped byte gives another root");
    let intact: BTreeSet<B32> = [named("r2")].into();
    let (back, out) = restore(Cfg::default(), &encode(&h), &intact).unwrap();
    assert_eq!(out.damaged, vec![root]);
    assert_eq!(out.unions[&3], [kk("a"), kk("b"), kk("c")].into(), "the union keeps a and b");
    assert_eq!(out.rechecks, vec![named("r2")]);
    assert_eq!(out.refetch, vec![(pr(1), vec![root])]);
    assert!(back.record(&pr(1)).unwrap().held.is_empty());
    // The same bytes unflipped are intact: rechecked, not fetched.
    assert_eq!(bundle_id(&raw), Some(root));
    let intact: BTreeSet<B32> = [root, named("r2")].into();
    let (_, out) = restore(Cfg::default(), &encode(&h), &intact).unwrap();
    assert!(out.damaged.is_empty() && out.refetch.is_empty());
    assert_eq!(out.rechecks.len(), 2);
}

/// 6.5: the union comes back as written, with the keys of records let go
/// for room and of a proven record, which hold no bytes.
#[test]
fn unions_come_back_as_written() {
    let mut h = Hold::new(Cfg { max_bundles: 1, ..Cfg::default() });
    h.apply(Event::Checked(variant(pr(1), named("light"), &[("a", 1)], 1, 0)));
    h.apply(Event::Checked(variant(pr(3), named("heavy"), &[("b", 9)], 1, 0)));
    h.apply(Event::Checked(variant(pr(5), named("proven"), &[("c", 2)], 1, 0)));
    h.apply(Event::Head { first_day: 0, proven: vec![pr(5)] });
    assert_eq!(h.bundles(), 1);
    let intact: BTreeSet<B32> = [named("heavy")].into();
    let (_, out) = restore(Cfg { max_bundles: 1, ..Cfg::default() }, &encode(&h), &intact).unwrap();
    assert!(out.damaged.is_empty());
    assert_eq!(out.unions[&0], [kk("a"), kk("b"), kk("c")].into());
    assert!(out.refetch.is_empty(), "no room");
}

/// 8.9's `crossForkClassS` restart: the day union, every record and the
/// held bundles come back from the file; the records without bundles are
/// fetched again, the heaviest first, as room allows. With one record's
/// only bundle damaged, that bundle goes and its record stays.
#[test]
fn the_cross_fork_restart() {
    let v = vectors();
    let c = &v["crossForkClassS"]["restart"];
    let pc = |i: u8| -> Pair {
        let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
        (a[0], a[1], b[0], b[1]) = (200, i, 201, i);
        (a, b)
    };
    let mut h = Hold::new(Cfg::default());
    for i in 0..64u8 {
        let names: Vec<String> = (0..6).map(|j| format!("c{i}.{j}")).collect();
        let ks: Vec<(&str, u64)> = names.iter().map(|n| (n.as_str(), 10)).collect();
        h.apply(Event::Checked(variant(pc(i), named(&format!("h{i:02}")), &ks[..3], 1, 0)));
        h.apply(Event::Checked(variant(pc(i), named(&format!("w{i:02}")), &ks, 1, 0)));
    }
    let intact: BTreeSet<B32> = h.records().flat_map(|(_, r)| r.held.keys().copied()).collect();
    let (back, out) = restore(Cfg::default(), &encode(&h), &intact).unwrap();
    assert_eq!(back, h);
    assert_eq!(back.proven(0).len() as u64, c["marked"].as_u64().unwrap());
    assert_eq!(back.records().count() as u64, c["records"].as_u64().unwrap());
    assert_eq!(back.bundles() as u64, c["bundles"].as_u64().unwrap());
    let without = back.records().filter(|(_, r)| r.held.is_empty()).count() as u64;
    assert_eq!(without, c["withoutBundles"].as_u64().unwrap());
    assert_eq!(out.rechecks.len() as u64, c["bundles"].as_u64().unwrap());
    assert_eq!(out.refetch.len(), 1, "room for one");
    assert_eq!(out.refetch[0].0, back.refetch_order()[0].0);
    // A damaged store changed the bytes of the first record's only bundle:
    // they go, the record stays to be fetched again, and the union keeps
    // every mark.
    let (pair, lost) =
        h.records().find(|(_, r)| r.held.len() == 1).map(|(p, r)| (*p, *r.held.keys().next().unwrap())).unwrap();
    let intact: BTreeSet<B32> = intact.into_iter().filter(|r| *r != lost).collect();
    let (dmg, out) = restore(Cfg::default(), &encode(&h), &intact).unwrap();
    let d = &c["damaged"];
    assert_eq!(out.damaged, vec![lost]);
    assert!(dmg.record(&pair).unwrap().held.is_empty());
    assert_eq!(dmg.proven(0).len() as u64, d["marked"].as_u64().unwrap());
    assert_eq!(dmg.records().count() as u64, d["records"].as_u64().unwrap());
    assert_eq!(dmg.bundles() as u64, d["bundles"].as_u64().unwrap());
    let without = dmg.records().filter(|(_, r)| r.held.is_empty()).count() as u64;
    assert_eq!(without, d["withoutBundles"].as_u64().unwrap());
}

/// A restart gives fork choice the marked sets, the proven keys expanded
/// to their accounts', not the proven unions alone: key b, of key a's
/// account, stays marked, as the running store had it (8.8 with fix8c's
/// U1). Version 1 of the file, which had no marked sets, is refused.
#[test]
fn a_restart_restores_the_marked_sets() {
    let mut h = Hold::new(Cfg::default());
    let v = Variant { marks: [kk("a"), kk("b")].into(), ..variant(pr(1), named("r1"), &[("a", 5)], 1, 3) };
    h.apply(Event::Checked(v));
    let again = Variant { marks: [kk("a"), kk("c")].into(), ..variant(pr(3), named("r2"), &[("a", 5)], 1, 3) };
    h.apply(Event::Checked(again));
    let file = encode(&h);
    assert_eq!(decode(Cfg::default(), &file).as_ref(), Ok(&h));
    let intact: BTreeSet<B32> = [named("r1")].into();
    let (_, out) = restore(Cfg::default(), &file, &intact).unwrap();
    assert_eq!(out.unions[&3], [kk("a"), kk("b"), kk("c")].into());
    assert_eq!(h.days()[&3], [kk("a")].into(), "the proven union alone");
}
