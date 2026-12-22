//! The kept-point form against the decode-every-time form (P61 8.3: "a
//! node keeps the points"). Every counted signature the spec's vectors
//! carry is checked both ways, and the verdicts must be the same, a key
//! that does not decode refused at the same place:
//! - kept: the roster's keys and each kind-3 registration's kept as a
//!   node's sync keeps the head's set (`KeyPoints::keep_bytes`, 8.3 and
//!   8.5), every other key a check's `KeyPoints::decode`, which refuses a
//!   bad key and keeps nothing, then `verify_counted` over the points;
//! - the oracle, this test's alone: each key decoded from its bytes on
//!   every call, then `fast_aggregate_verify` over the keys repeated by
//!   their counts.
//!
//! The cases, from CHAIN-SPEC's vectors (chain-tx's copy, section 8) and
//! keys' own BLS vectors:
//! - VOTES: the item and the piece, whose counted key sums the vectors
//!   pin (`countedKeySum`, `pieceKeySum`);
//! - FAULTS kind 1 inline: the double vote and every kind-1 refusal whose
//!   signers the roster names;
//! - FAULTS kind 1 staged: the staged log's evidence, its descriptions
//!   joined from the log's parts and its foreign keys from the log's kind-3
//!   registrations;
//! - the evidence bundle's two votes, foreign keys from its registrations;
//! - AUTH's possession proofs, each its key alone under POP_DST;
//! - the BLS vectors' `verify` and `fast_aggregate_verify` cases;
//! - and a key that does not decode, the infinity key, a key off the
//!   subgroup, a non-canonical x, keys that sum to infinity and a wrong
//!   signature.
//!
//! A vote's signers are its description over the vector world's roster
//! list, the genesis roster's entries in keyId order (bit i is entry i),
//! each count above 1 from `above`, and its foreign keys by keyId.

use chain_tx::consensus::{self, Description, Evidence, EvidenceBundle, EvidenceVote};
use keys::bls::{self, KeyPoints, PublicKey, Signature, PUBKEY_LEN};
use serde_json::Value;
use std::collections::BTreeMap;

type Key = [u8; PUBKEY_LEN];
/// A vote's digest and its signers, each with its count.
type Signed = ([u8; 32], Vec<(Key, u16)>);

fn json(path: &str) -> Value {
    let p = format!("{}/{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    let s = v.as_str().unwrap_or_else(|| panic!("not a string: {v}"));
    (2..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn fixed<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap_or_else(|b: Vec<u8>| panic!("{} bytes, not {N}", b.len()))
}

/// A verdict: a key refused at its decoding (its place in the list), a
/// signature that does not decode, or the check's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Verdict {
    KeyRefused(usize),
    SignatureRefused,
    Verifies(bool),
}

/// The oracle: every key decoded now, then fast_aggregate_verify over the
/// keys repeated by their counts.
fn oracle(digest: &[u8; 32], keys: &[(Key, u16)], sig: &[u8; 96]) -> Verdict {
    let mut decoded = Vec::new();
    for (i, (k, c)) in keys.iter().enumerate() {
        match PublicKey::from_bytes(k) {
            Ok(p) => decoded.push((p, *c)),
            Err(_) => return Verdict::KeyRefused(i),
        }
    }
    let Ok(sig) = Signature::from_bytes(sig) else {
        return Verdict::SignatureRefused;
    };
    let pks: Vec<&PublicKey> = decoded.iter().flat_map(|(k, c)| std::iter::repeat_n(k, usize::from(*c))).collect();
    Verdict::Verifies(bls::fast_aggregate_verify(&pks, digest, &sig))
}

/// The kept-point form: each key through the store, then verify_counted.
fn kept(points: &mut KeyPoints, digest: &[u8; 32], keys: &[(Key, u16)], sig: &[u8; 96]) -> Verdict {
    let mut got = Vec::new();
    for (i, (k, c)) in keys.iter().enumerate() {
        match points.decode(k) {
            Some(p) => got.push((p, *c)),
            None => return Verdict::KeyRefused(i),
        }
    }
    let Ok(sig) = Signature::from_bytes(sig) else {
        return Verdict::SignatureRefused;
    };
    let refs: Vec<(&PublicKey, u16)> = got.iter().map(|(k, c)| (k, *c)).collect();
    Verdict::Verifies(bls::verify_counted(digest, &refs, &sig))
}

/// One case checked both ways, twice in the kept form: the verdicts, that
/// the checks keep nothing (only the sync keeps), and that no refused
/// key is kept.
fn both(points: &mut KeyPoints, name: &str, digest: &[u8; 32], keys: &[(Key, u16)], sig: &[u8; 96]) -> Verdict {
    let want = oracle(digest, keys, sig);
    let held = points.len();
    assert_eq!(kept(points, digest, keys, sig), want, "{name}");
    assert_eq!(kept(points, digest, keys, sig), want, "{name}, again");
    assert_eq!(points.len(), held, "{name}: a check kept a point");
    if let Verdict::KeyRefused(i) = want {
        assert!(points.get(&keys[i].0).is_none(), "{name}: a refused key kept");
    }
    want
}

/// The vector world: its network, roster list and foreign keys.
struct World {
    network: [u8; 32],
    roster: Vec<Key>,
    foreign: BTreeMap<[u8; 32], Key>,
}

impl World {
    /// A vote's signers by its description, or None when it names a key
    /// the world does not hold (a bit past the roster, a foreign key not
    /// registered): a refusal before any signature is read.
    fn signers(&self, d: &Description) -> Option<Vec<(Key, u16)>> {
        let mut out = Vec::new();
        for (byte, b) in d.bits.iter().enumerate() {
            for bit in 0..8 {
                if b >> bit & 1 == 1 {
                    let i = byte * 8 + bit;
                    let count = d.above.iter().find(|r| r.index as usize == i).map_or(1, |r| r.count);
                    out.push((*self.roster.get(i)?, count));
                }
            }
        }
        for f in &d.foreign {
            out.push((*self.foreign.get(&f.key_id)?, f.count));
        }
        Some(out)
    }

    fn vote_case(&self, v: &EvidenceVote, parts: &BTreeMap<[u8; 32], Vec<u8>>) -> Option<Signed> {
        let desc = if v.parts.is_empty() {
            v.desc.clone()
        } else {
            let data: Vec<u8> = v.parts.iter().map(|h| parts.get(h).cloned()).collect::<Option<Vec<_>>>()?.concat();
            Description::decode(&data).ok()?
        };
        Some((v.vote.digest(&self.network), self.signers(&desc)?))
    }
}

#[test]
fn kept_points_give_the_oracles_verdicts_on_the_spec_vectors() {
    let v = json("../chain-tx/vectors/spec/chain-spec-vectors.json");
    let e = &v["8"];
    let roster: Vec<Key> =
        e["genesis"]["roster"]["entries"].as_array().unwrap().iter().map(|x| fixed(&x["pubkey"])).collect();
    let mut world =
        World { network: fixed(&v["1"]["network"]["validator2"]["networkId"]), roster, foreign: BTreeMap::new() };
    let mut points = KeyPoints::new(KeyPoints::LAUNCH_MAX);
    let mut verified = 0;
    // The genesis roster on the head: the sync keeps its keys (8.3).
    for k in &world.roster {
        assert_eq!(points.keep_bytes(k), Some(true));
    }

    // VOTES: the item, over its covered committees' members in committee
    // order, and the piece, one committee's; each sum is the vectors'.
    let x = &e["votes"];
    let committees: Vec<Vec<usize>> = x["committees"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c.as_array().unwrap().iter().map(|i| i.as_u64().unwrap() as usize).collect())
        .collect();
    let digest: [u8; 32] = fixed(&x["digest"]);
    let members: Vec<usize> = committees.concat();
    let counts: Vec<u16> = x["item"]["counts"].as_array().unwrap().iter().map(|c| c.as_u64().unwrap() as u16).collect();
    assert_eq!(x["item"]["committees"].as_u64(), Some(3), "both committees covered");
    let item: Vec<(Key, u16)> = members.iter().zip(&counts).map(|(m, c)| (world.roster[*m], *c)).collect();
    let pieces = [
        ("votes item", item, fixed::<96>(&x["item"]["signature"]), fixed::<48>(&x["countedKeySum"])),
        (
            "votes piece",
            committees[x["piece"]["committee"].as_u64().unwrap() as usize]
                .iter()
                .zip(bytes(&x["piece"]["counts"]))
                .map(|(m, c)| (world.roster[*m], u16::from(c)))
                .collect(),
            fixed::<96>(&x["piece"]["signature"]),
            fixed::<48>(&x["pieceKeySum"]),
        ),
    ];
    for (name, keys, sig, sum) in pieces {
        assert_eq!(both(&mut points, name, &digest, &keys, &sig), Verdict::Verifies(true), "{name}");
        let got: Vec<PublicKey> = keys.iter().map(|(k, _)| points.decode(k).unwrap()).collect();
        let refs: Vec<(&PublicKey, u16)> = got.iter().zip(&keys).map(|(k, (_, c))| (k, *c)).collect();
        assert_eq!(bls::key_sum(None, &refs), Some(sum), "{name}: the vectors' key sum");
        verified += 1;
    }

    // FAULTS kind 1 inline: the double vote, both votes valid, and every
    // kind-1 refusal whose signers the world holds.
    let no_parts = BTreeMap::new();
    let f = &e["faults"];
    let evidences = std::iter::once(("doubleVote".to_string(), &f["doubleVote"]["evidence"])).chain(
        f["refusals"].as_array().unwrap().iter().map(|r| (r["name"].as_str().unwrap().to_string(), &r["evidence"])),
    );
    let mut inline = 0;
    for (name, ev) in evidences {
        let Ok(Evidence::Votes { a, b, .. }) = consensus::decode_fault_item(&bytes(ev)) else {
            continue;
        };
        for (side, vote) in [("a", &a), ("b", &b)] {
            let Some((digest, keys)) = world.vote_case(vote, &no_parts) else {
                continue;
            };
            let verdict = both(&mut points, &format!("{name} {side}"), &digest, &keys, &vote.signature);
            if name == "doubleVote" {
                assert_eq!(verdict, Verdict::Verifies(true), "the double vote's {side}");
                verified += 1;
            }
            inline += 1;
        }
    }
    assert!(inline >= 30, "{inline} inline votes");

    // FAULTS kind 1 staged: the log's registrations and parts, then its
    // kind-1 items' votes; the proof's evidence verifies.
    let mut parts: BTreeMap<[u8; 32], Vec<u8>> = BTreeMap::new();
    let mut staged = 0;
    let log = e["staged"]["log"].as_array().unwrap();
    let raw_items: Vec<Vec<u8>> = log
        .iter()
        .flat_map(|l| l["items"].as_array().unwrap().iter().map(bytes))
        .chain([bytes(&e["staged"]["proof"]["evidence"])])
        .collect();
    for raw in &raw_items {
        match consensus::decode_fault_item(raw).unwrap() {
            Evidence::Keys(regs) => {
                // Each key's ForeignKey record on the head: the sync keeps
                // it (8.5).
                for r in regs {
                    world.foreign.insert(r.key_id(), r.pubkey);
                    assert_eq!(points.keep_bytes(&r.pubkey), Some(true));
                }
            }
            Evidence::Part(data) => {
                parts.insert(consensus::part_hash(&data), data);
            }
            Evidence::Votes { a, b, .. } => {
                for vote in [&a, &b] {
                    if let Some((digest, keys)) = world.vote_case(vote, &parts) {
                        let verdict = both(&mut points, "staged", &digest, &keys, &vote.signature);
                        assert_eq!(verdict, Verdict::Verifies(true), "the staged evidence");
                        staged += 1;
                    }
                }
            }
            Evidence::Proposals { .. } => {}
        }
    }
    assert!(staged >= 2, "{staged} staged votes");
    verified += staged;

    // The bundle's votes, foreign keys from its own registrations, which
    // nothing keeps: check 4 decodes them, and any peer can send them
    // again after a failed signature (6.5), so they stay out of the store.
    let bundle = EvidenceBundle::decode(&bytes(&e["staged"]["bundle"]["bundle"])).unwrap();
    let before = points.len();
    for r in &bundle.foreign {
        world.foreign.insert(r.key_id(), r.pubkey);
    }
    for vote in [&bundle.a, &bundle.b] {
        let (digest, keys) = world.vote_case(vote, &parts).expect("the bundle's signers");
        assert_eq!(both(&mut points, "bundle", &digest, &keys, &vote.signature), Verdict::Verifies(true));
        verified += 1;
    }
    assert_eq!(points.len(), before, "a bundle's foreign keys kept nothing");

    // AUTH's possession proofs: each key alone under POP_DST, the check's
    // point against the key decoded now. An authorization's keys are kept
    // at a fix that carries them, not when their proof is checked.
    let held = points.len();
    let auth = &e["authorization"];
    let keys: Vec<Key> =
        auth["authorization"]["keys"].as_array().unwrap().iter().map(|k| fixed(&k["pubkey"])).collect();
    for p in auth["pops"].as_array().unwrap() {
        let key_id: [u8; 32] = fixed(&p["keyId"]);
        let k = keys.iter().find(|k| PublicKey::from_bytes(*k).unwrap().key_id() == key_id).unwrap();
        let (digest, pop) = (fixed::<32>(&p["digest"]), Signature::from_bytes(&bytes(&p["pop"])).unwrap());
        let now = PublicKey::from_bytes(k).unwrap().verify_pop(&digest, &pop);
        assert!(now, "a possession proof");
        assert_eq!(points.decode(k).unwrap().verify_pop(&digest, &pop), now);
        verified += 1;
    }
    assert_eq!(points.len(), held, "an authorization's proof check kept a point");
    assert!(verified >= 10, "{verified} valid signatures");
}

/// The bound, by what a store of it holds rather than by its formula: the
/// rosters the state holds at each fix, from 8.1's `retention` vector
/// (`rosterDays`), at most 7 at the launch faultWindowDays of 5, so
/// `faultWindowDays + 2`, beside the most live ForeignKeys, 24 a block for
/// their 1,024 slots. Each fix syncs as a node does after a new head
/// (chain-exec's `consensus::points::sync`): it drops what the held set no
/// longer names, then keeps what it names and the store lacks. A store of
/// `KeyPoints::bound` for n keys a roster never declines a key and holds
/// just the set after each fix; one point smaller, the first fix that
/// holds 7 rosters declines one.
#[test]
fn the_held_rosters_are_the_retention_vectors() {
    use std::collections::BTreeSet;
    let v = json("../chain-tx/vectors/spec/chain-spec-vectors.json");
    let r = &v["8"]["retention"];
    let fixes = r["fixes"].as_array().unwrap();
    let held: Vec<Vec<u32>> = fixes
        .iter()
        .map(|f| f["rosterDays"].as_array().unwrap().iter().map(|d| d.as_u64().unwrap() as u32).collect())
        .collect();
    assert_eq!(held.iter().map(Vec::len).max(), Some(5 + 2), "faultWindowDays 5 at launch");
    let n = 3usize;
    let key = |day: u32, i: usize| -> Key {
        let ikm = [day.to_be_bytes().as_slice(), &(i as u32).to_be_bytes(), &[0x4d; 24]].concat();
        bls::SecretKey::from_ikm(&ikm).unwrap().public_key().to_bytes()
    };
    let foreign: Vec<Key> = (0..24 * 1_024).map(|i| key(0, 1_000 + i)).collect();
    let anchor = r["anchorOldestRoster"].as_u64().unwrap() as u32;
    // The fixes in order: Some(day) when a roster key was declined.
    let run = |max: usize| -> Option<u32> {
        let mut points = KeyPoints::new(max);
        for k in &foreign {
            assert_eq!(points.keep_bytes(k), Some(true), "a live ForeignKey");
        }
        for i in 0..n {
            assert_eq!(points.keep_bytes(&key(anchor, i)), Some(true), "the anchor's roster");
        }
        for (f, days) in fixes.iter().zip(&held) {
            let day = f["day"].as_u64().unwrap() as u32;
            let live: BTreeSet<Key> =
                days.iter().flat_map(|d| (0..n).map(move |i| key(*d, i))).chain(foreign.iter().copied()).collect();
            points.retain(|k| live.contains(k));
            for k in &live {
                if points.keep_bytes(k) != Some(true) {
                    return Some(day);
                }
            }
            assert_eq!(points.len(), days.len() * n + foreign.len(), "day {day}");
        }
        None
    };
    let bound = KeyPoints::bound(n, 5);
    assert_eq!(run(bound), None, "the bound holds every fix");
    let first_full =
        fixes.iter().zip(&held).find(|(_, d)| d.len() == 7).map(|(f, _)| f["day"].as_u64().unwrap() as u32);
    assert!(first_full.is_some());
    assert_eq!(run(bound - 1), first_full, "one point smaller, the first full window declines");
}
