//! 8.5's staged evidence records in execution (CHAIN-SPEC 8.5, the network
//! draft A): `consensus::staged`, their life, their writes with the expiry
//! queue's entries, and the deletion at the end of FAULTS.
//!
//! - The life: a record at its last live slot and the first past it,
//!   through both readers, and an absent record, which never reads live.
//! - The queue: the entries of both kinds in write order, `next` on.
//! - The walk: it stops at a live entry and at 48, keeps a record written
//!   again while its old entry goes, takes an absent record's entry, and
//!   writes nothing when nothing moved; on a witness, every record it reads
//!   is needed.
//! - `staged.life`: the log's staged writes (blocks 4 to 8), the deletion at
//!   slots 1,027 and 1,028, the re-sent part pinned at 1,028, and the
//!   deletion at 1,032.
//! - `gapRecovery.launchGapBlock.otherParts.stagedDeletion`: the deletion's
//!   figure, 48 entries, each entry and its record read and deleted, the
//!   stopping entry and its record read, StagedScan read and written, at
//!   rule version 1's prices and rule set L's; the walk's own reads and
//!   writes within it.
//!
//! The checks and the work are FAULTS': 8.staged's log, refusals, bundle
//! and proof, and 8.spreadFault, are its tests.

mod common;

use std::collections::BTreeSet;

use chain_exec::consensus::staged::{self, DELETE_PER_BLOCK, LIFE_SLOTS};
use chain_exec::typed::{self, BlsKey, EvidencePart, ForeignKey, StagedAt, StagedScan};
use chain_exec::ExecError;
use chain_state::records::AccessError;
use chain_state::state::{Diff, StateView};
use chain_state::{keys, records, Overlay, Recorder, State};
use chain_tx::hash::{keccak256, unhex, unhex32, Abi, B32};
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&common::exact(&std::fs::read_to_string(path).unwrap())).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn n(v: &Json) -> u64 {
    common::int(v) as u64
}

fn scan(s: &State) -> StagedScan {
    typed::get(s, &keys::staged_scan()).unwrap()
}

fn entry(s: &State, seq: u32) -> Option<StagedAt> {
    let k = keys::staged_at(seq);
    records::exists(s, &k).unwrap().then(|| typed::get(s, &k).unwrap())
}

fn id(i: u32) -> B32 {
    let mut b = [0xEE; 32];
    b[28..].copy_from_slice(&i.to_be_bytes());
    b
}

/// `expire` through an overlay: its count and its writes.
fn expire_diff(s: &State, slot: u64) -> (u32, Diff) {
    let mut o = Overlay::new(s);
    let done = staged::expire(&mut o, slot).unwrap();
    (done, o.into_diff())
}

#[test]
fn a_record_lives_1024_slots_through_both_readers() {
    let mut s = State::new();
    let (k, p) = (id(1), id(2));
    staged::put_foreign_key(&mut s, &k, &[7; 48], 100).unwrap();
    staged::put_part(&mut s, &p, b"part", 100).unwrap();
    let last = 100 + LIFE_SLOTS - 1;
    assert_eq!(
        staged::foreign_key(&s, &k, last).unwrap(),
        Some(ForeignKey { pubkey: BlsKey([7; 48]), slot: 100 }),
        "live through slot 1,123"
    );
    assert_eq!(staged::part(&s, &p, last).unwrap(), Some(EvidencePart { slot: 100, data: b"part".to_vec() }));
    assert_eq!(staged::foreign_key(&s, &k, last + 1).unwrap(), None, "absent from slot 1,124");
    assert_eq!(staged::part(&s, &p, last + 1).unwrap(), None);
    // Still stored: past its life it reads as absent, whether or not the
    // deletion has reached it.
    assert!(
        records::exists(&s, &keys::foreign_key(&k)).unwrap() && records::exists(&s, &keys::evidence_part(&p)).unwrap()
    );
    // An absent record is never live, though an all-zero one would be at
    // every slot below 1,024.
    for slot in [0, 5, LIFE_SLOTS - 1] {
        assert_eq!(staged::foreign_key(&s, &id(9), slot).unwrap(), None, "{slot}");
        assert_eq!(staged::part(&s, &id(9), slot).unwrap(), None, "{slot}");
    }
    // Written again past its life, it lives from its new slot.
    staged::put_part(&mut s, &p, b"again", last + 1).unwrap();
    assert_eq!(staged::part(&s, &p, last + 1).unwrap().map(|r| r.slot), Some(last + 1));
}

#[test]
fn the_queue_appends_in_order_across_both_kinds() {
    let mut s = State::new();
    assert_eq!((scan(&s), records::exists(&s, &keys::staged_scan()).unwrap()), (StagedScan::default(), false));
    staged::put_foreign_key(&mut s, &id(1), &[1; 48], 7).unwrap();
    staged::put_part(&mut s, &id(2), &[2], 7).unwrap();
    staged::put_foreign_key(&mut s, &id(3), &[3; 48], 8).unwrap();
    let want = [
        StagedAt { what: StagedAt::FOREIGN_KEY, id: id(1), slot: 7 },
        StagedAt { what: StagedAt::PART, id: id(2), slot: 7 },
        StagedAt { what: StagedAt::FOREIGN_KEY, id: id(3), slot: 8 },
    ];
    for (seq, w) in want.iter().enumerate() {
        assert_eq!(entry(&s, seq as u32).as_ref(), Some(w), "{seq}");
    }
    assert_eq!(entry(&s, 3), None);
    assert_eq!(scan(&s), StagedScan { next: 3, oldest: 0 });
}

#[test]
fn the_walk_stops_at_a_live_entry() {
    let mut s = State::new();
    staged::put_part(&mut s, &id(1), &[1], 10).unwrap();
    staged::put_foreign_key(&mut s, &id(2), &[2; 48], 10).unwrap();
    staged::put_part(&mut s, &id(3), &[3], 20).unwrap();
    // Block 10's two are past their life at 1,034; block 20's is live.
    assert_eq!(staged::expire(&mut s, 10 + LIFE_SLOTS).unwrap(), 2);
    assert_eq!(scan(&s), StagedScan { next: 3, oldest: 2 });
    assert!(!records::exists(&s, &keys::evidence_part(&id(1))).unwrap());
    assert!(!records::exists(&s, &keys::foreign_key(&id(2))).unwrap());
    assert_eq!((entry(&s, 0), entry(&s, 1)), (None, None));
    assert_eq!(staged::part(&s, &id(3), 20 + LIFE_SLOTS - 1).unwrap().map(|r| r.slot), Some(20));
    // Its last live slot deletes nothing; the first past it, the entry
    // and its record.
    assert_eq!(staged::expire(&mut s, 20 + LIFE_SLOTS - 1).unwrap(), 0);
    assert_eq!(staged::expire(&mut s, 20 + LIFE_SLOTS).unwrap(), 1);
    assert_eq!(scan(&s), StagedScan { next: 3, oldest: 3 });
    assert!(!records::exists(&s, &keys::evidence_part(&id(3))).unwrap() && entry(&s, 2).is_none());
}

#[test]
fn the_walk_takes_at_most_48_a_block() {
    let mut s = State::new();
    for i in 0..60 {
        staged::put_part(&mut s, &id(i), &[1], 1).unwrap();
    }
    assert_eq!(staged::expire(&mut s, 5_000).unwrap(), DELETE_PER_BLOCK);
    assert_eq!(scan(&s), StagedScan { next: 60, oldest: 48 });
    assert!(!records::exists(&s, &keys::evidence_part(&id(47))).unwrap());
    assert!(records::exists(&s, &keys::evidence_part(&id(48))).unwrap() && entry(&s, 48).is_some());
    assert_eq!(staged::expire(&mut s, 5_001).unwrap(), 12);
    assert_eq!(staged::expire(&mut s, 5_002).unwrap(), 0);
    assert_eq!(scan(&s), StagedScan { next: 60, oldest: 60 });
}

#[test]
fn a_record_written_again_stays_while_its_old_entry_goes() {
    let mut s = State::new();
    let p = id(1);
    staged::put_part(&mut s, &p, b"old", 4).unwrap();
    let past = 4 + LIFE_SLOTS;
    staged::put_part(&mut s, &p, b"new", past).unwrap();
    assert_eq!(scan(&s), StagedScan { next: 2, oldest: 0 });
    // Entry 0 goes, slot 4's; the record, now slot 1,028's, stays, and
    // entry 1, live, stops the walk.
    assert_eq!(staged::expire(&mut s, past).unwrap(), 1);
    assert_eq!(staged::part(&s, &p, past).unwrap(), Some(EvidencePart { slot: past, data: b"new".to_vec() }));
    assert_eq!((entry(&s, 0), entry(&s, 1).map(|e| e.slot)), (None, Some(past)));
    // Its own entry deletes it in its turn.
    assert_eq!(staged::expire(&mut s, past + LIFE_SLOTS).unwrap(), 1);
    assert!(!records::exists(&s, &keys::evidence_part(&p)).unwrap());
    // The same for a key.
    let k = id(2);
    staged::put_foreign_key(&mut s, &k, &[1; 48], 4).unwrap();
    staged::put_foreign_key(&mut s, &k, &[1; 48], past).unwrap();
    assert_eq!(staged::expire(&mut s, past).unwrap(), 1);
    assert_eq!(staged::foreign_key(&s, &k, past).unwrap().map(|r| r.slot), Some(past));
}

#[test]
fn an_absent_records_entry_goes() {
    let mut s = State::new();
    staged::put_foreign_key(&mut s, &id(1), &[1; 48], 3).unwrap();
    staged::put_part(&mut s, &id(2), &[2], 3).unwrap();
    records::remove(&mut s, &keys::foreign_key(&id(1))).unwrap();
    records::remove(&mut s, &keys::evidence_part(&id(2))).unwrap();
    assert_eq!(staged::expire(&mut s, 3 + LIFE_SLOTS).unwrap(), 2);
    assert_eq!((entry(&s, 0), entry(&s, 1)), (None, None));
    assert_eq!(scan(&s), StagedScan { next: 2, oldest: 2 });
}

#[test]
fn nothing_moved_writes_nothing() {
    // No queue: no StagedScan written, not even (0, 0).
    let empty = State::new();
    assert_eq!(expire_diff(&empty, 9_000), (0, Diff::new()));
    // A live entry first: nothing moves, StagedScan stays as it was.
    let mut s = State::new();
    staged::put_part(&mut s, &id(1), &[1], 50).unwrap();
    assert_eq!(expire_diff(&s, 50 + LIFE_SLOTS - 1), (0, Diff::new()));
    // An empty queue whose entries all went: the same.
    staged::expire(&mut s, 50 + LIFE_SLOTS).unwrap();
    assert_eq!(scan(&s), StagedScan { next: 1, oldest: 1 });
    assert_eq!(expire_diff(&s, 60_000), (0, Diff::new()));
}

#[test]
fn the_walk_on_a_witness() {
    // Three expired entries (a key, a part, a part written again since)
    // and a live one: every record the walk reads is needed, and a witness
    // without one stops the block instead of taking it for absent.
    let mut full = State::new();
    staged::put_foreign_key(&mut full, &id(1), &[1; 48], 2).unwrap();
    staged::put_part(&mut full, &id(2), &[2], 2).unwrap();
    staged::put_part(&mut full, &id(3), &[3], 2).unwrap();
    staged::put_part(&mut full, &id(3), &[4], 2 + LIFE_SLOTS).unwrap();
    let slot = 2 + LIFE_SLOTS;
    let step = |v: &dyn StateView| -> Result<(u32, Diff), ExecError> {
        let mut o = Overlay::new(v);
        let done = staged::expire(&mut o, slot)?;
        Ok((done, o.into_diff()))
    };
    let rec = Recorder::new(&full);
    let did = step(&rec).unwrap();
    assert_eq!(did.0, 3);
    let read = rec.keys();
    let mut touched = read.clone();
    touched.extend(did.1.keys().cloned());
    let w = full.witness(&touched);
    assert_eq!(step(&w), Ok(did.clone()), "the witness gives the same writes");
    let needed = common::leave_one_out(&full, &read, &touched, &did, "the staged walk", |wit| match step(wit) {
        Err(ExecError::State(AccessError::State(x))) => {
            assert!(x.stops_block(), "{x}");
            None
        }
        Ok(d) => Some(d),
        Err(x) => panic!("{x}"),
    });
    assert_eq!(needed, read.len(), "every record read is needed");
}

/// A kind-3 or kind-4 item's staged writes, from the item's bytes as the
/// log gives them: `uint16 kind`, then kind 3's `list<ForeignKeyReg>`
/// (`uint32 count`, then each `bytes48 pubkey, address wallet, bytes96
/// pop`) or kind 4's `bytes data` (`uint32 length`, then the data). The
/// applied result's ids are checked against the bytes: a key's keyId, P53
/// 5.1's, and a part's hash, `H("6529.EvidencePart.v1", keccak256(data))`.
enum Write {
    Key(B32, [u8; 48]),
    Part(B32, Vec<u8>),
}

fn part_hash(data: &[u8]) -> B32 {
    Abi::tagged("6529.EvidencePart.v1").bytes32(&keccak256(data)).hash()
}

fn writes(item: &[u8], applied: &Json) -> Vec<Write> {
    let kind = u16::from_be_bytes([item[0], item[1]]);
    let len = u32::from_be_bytes(item[2..6].try_into().unwrap()) as usize;
    match kind {
        3 => {
            let ids = applied["keyIds"].as_array().unwrap();
            assert_eq!((ids.len(), item.len()), (len, 6 + len * 164), "a kind-3 item");
            (0..len)
                .map(|j| {
                    let pubkey: [u8; 48] = item[6 + j * 164..6 + j * 164 + 48].try_into().unwrap();
                    let kid = chain_tx::consensus::validator_key_id(&pubkey);
                    assert_eq!(kid, b32(&ids[j]), "key {j}'s keyId");
                    Write::Key(kid, pubkey)
                })
                .collect()
        }
        4 => {
            let data = item[6..].to_vec();
            assert_eq!(data.len(), len, "a kind-4 item");
            assert_eq!(part_hash(&data), b32(&applied["partHash"]), "the part's hash");
            vec![Write::Part(part_hash(&data), data)]
        }
        _ => vec![],
    }
}

/// The log's blocks through their staged writes, each block's deletion at
/// its end: blocks 4 to 8 write 14 entries, and block 9's kind-1 item none.
fn log_state(log: &Json) -> (State, Vec<B32>) {
    let mut s = State::new();
    let mut parts = Vec::new();
    for b in log.as_array().unwrap() {
        let slot = n(&b["slot"]);
        let (items, applied) = (b["items"].as_array().unwrap(), b["applied"].as_array().unwrap());
        assert_eq!(items.len(), applied.len(), "slot {slot}");
        for (item, a) in items.iter().zip(applied) {
            for w in writes(&unhex(item.as_str().unwrap()).unwrap(), a) {
                match w {
                    Write::Key(kid, pubkey) => staged::put_foreign_key(&mut s, &kid, &pubkey, slot).unwrap(),
                    Write::Part(h, data) => {
                        staged::put_part(&mut s, &h, &data, slot).unwrap();
                        parts.push(h);
                    }
                }
            }
        }
        assert_eq!(staged::expire(&mut s, slot).unwrap(), 0, "slot {slot}: nothing expired yet");
    }
    (s, parts)
}

#[test]
fn the_staged_life() {
    let x = vectors()["8"]["staged"].clone();
    assert_eq!(n(&x["rules"]["lifeSlots"]), LIFE_SLOTS);
    let (w, parts) = log_state(&x["log"]);
    assert_eq!(scan(&w), StagedScan { next: 14, oldest: 0 }, "two parts, 4 keys, a part, 4 and 3 keys");
    let life = &x["life"];
    // Block 4's records live through slot 1,027 and go at 1,028, both.
    let mut wl = w.copy_full();
    assert_eq!(u64::from(staged::expire(&mut wl, 3 + LIFE_SLOTS).unwrap()), n(&life["deletedAt1027"]));
    assert_eq!(u64::from(staged::expire(&mut wl, 4 + LIFE_SLOTS).unwrap()), n(&life["deletedAt1028"]));
    assert!(!records::exists(&wl, &keys::evidence_part(&parts[0])).unwrap());
    // The pin: before any deletion, block 4's first part sent again at
    // 1,028, past its life, is taken; the block's deletion still takes
    // both of block 4's entries, keeps the re-sent record and deletes the
    // junk part.
    let pin = &life["pin"];
    let at = n(&pin["atSlot"]);
    assert_eq!(at, 4 + LIFE_SLOTS);
    let resent = &pin["resent"];
    assert_eq!((n(&resent["kind"]), b32(&resent["partHash"])), (4, parts[0]));
    let kept = &pin["kept"];
    let data = unhex(kept["data"].as_str().unwrap()).unwrap();
    assert_eq!(part_hash(&data), parts[0]);
    let mut wp = w.copy_full();
    assert_eq!(staged::part(&wp, &parts[0], at).unwrap(), None, "past its life");
    staged::put_part(&mut wp, &parts[0], &data, at).unwrap();
    assert_eq!(u64::from(staged::expire(&mut wp, at).unwrap()), n(&pin["deleted"]));
    assert_eq!(staged::part(&wp, &parts[0], at).unwrap(), Some(EvidencePart { slot: n(&kept["slot"]), data }));
    assert!(!records::exists(&wp, &keys::evidence_part(&parts[1])).unwrap(), "the junk part");
    assert_eq!(scan(&wp), StagedScan { next: 15, oldest: 2 });
    // The next blocks delete on, every entry through block 8's: 12.
    assert_eq!(u64::from(staged::expire(&mut wp, 8 + LIFE_SLOTS).unwrap()), n(&pin["deletedAt1032"]));
    assert_eq!(scan(&wp), StagedScan { next: 15, oldest: 14 }, "the re-sent part's entry, live");
}

#[test]
fn the_gap_blocks_deletion() {
    let v = vectors();
    let figure = n(&v["8"]["gapRecovery"]["launchGapBlock"]["otherParts"]["stagedDeletion"]);
    let fw = &v["8"]["faultWork"];
    // 8.5's count: 48 entries, each entry's StagedAt and record read and
    // both deleted; the live entry that stops the walk read with its
    // record; StagedScan read and written. 99 reads and 97 writes, at rule
    // version 1's 3,700 and 6,900 (1,035,600, draft A's 5.4 write price)
    // and rule set L's 500 and 6,400 (670,300).
    let deleted = u64::from(DELETE_PER_BLOCK);
    let (reads, writes) = (1 + 2 * deleted + 2, 2 * deleted + 1);
    assert_eq!((reads, writes), (99, 97));
    for (ru, name) in [(&fw["ru"], "rule version 1"), (&fw["ruL"], "rule set L")] {
        assert_eq!(reads * n(&ru["read"]) + writes * n(&ru["write"]), n(&ru["expiry"]), "{name}");
    }
    assert_eq!(n(&fw["ru"]["expiry"]), figure);
    assert_eq!(figure, 1_035_600);
    // chain-tx's price of the walk, FAULTS' to count, at this count.
    let faults = *chain_tx::rules::Rules::v1([0; 32]).prices().faults();
    assert_eq!(chain_tx::work::faults_expiry_work_at(&faults, deleted), figure);
    // The walk itself, at its most: 49 entries past their life, each with
    // its record, of both kinds. It reads StagedScan, 48 entries and their
    // records, 97 keys within the 99 priced, and writes 97: 96 deletions
    // and StagedScan.
    let mut s = State::new();
    for i in 0..49 {
        if i % 2 == 0 {
            staged::put_foreign_key(&mut s, &id(i), &[1; 48], 1).unwrap();
        } else {
            staged::put_part(&mut s, &id(i), &[0xAB; 4_080], 1).unwrap();
        }
    }
    let rec = Recorder::new(&s);
    let mut o = Overlay::new(&rec);
    assert_eq!(staged::expire(&mut o, 2_000).unwrap(), DELETE_PER_BLOCK);
    let diff = o.into_diff();
    let read: BTreeSet<Vec<u8>> = rec.keys();
    assert_eq!((read.len() as u64, diff.len() as u64), (97, writes));
    assert!(read.len() as u64 <= reads);
    assert_eq!(diff.values().filter(|v| v.is_none()).count() as u64, 2 * deleted, "96 deletions");
    assert!(diff.get(&keys::staged_scan()).cloned().flatten().is_some(), "StagedScan written");
    // FAULTS carries the walk's work at its end: at the bound, faultWork's
    // expiry figures under rule version 1 and rule set L.
    for (params, ru, name) in [
        (chain_exec::Params::v1(), &fw["ru"], "rule version 1"),
        (chain_exec::Params::with_later_ops(), &fw["ruL"], "rule set L"),
    ] {
        let sched = params.lone_schedule();
        let cx = chain_exec::consensus::Cx8::bare(&sched, 2_000);
        let mut o = Overlay::new(&s);
        let section = chain_exec::consensus::faults::apply(&mut o, &cx, &[]).unwrap().unwrap();
        assert_eq!((section.expired, section.expiry_work), (DELETE_PER_BLOCK, n(&ru["expiry"])), "{name}");
    }
    // A walk stopped by a live entry reads it, and stays within the count.
    let mut t = State::new();
    for i in 0..10 {
        staged::put_part(&mut t, &id(i), &[1], 1).unwrap();
    }
    staged::put_part(&mut t, &id(10), &[1], 1_500).unwrap();
    let rec = Recorder::new(&t);
    let mut o = Overlay::new(&rec);
    assert_eq!(staged::expire(&mut o, 2_000).unwrap(), 10);
    assert_eq!(rec.keys().len(), 1 + 2 * 10 + 1, "StagedScan, ten entries and records, the live entry");
    // Its work: chain-tx's figure at ten, the live entry read with its
    // record.
    let params = chain_exec::Params::v1();
    let sched = params.lone_schedule();
    let mut o = Overlay::new(&t);
    let section = chain_exec::consensus::faults::apply(&mut o, &chain_exec::consensus::Cx8::bare(&sched, 2_000), &[])
        .unwrap()
        .unwrap();
    assert_eq!((section.expired, section.expiry_work), (10, chain_tx::work::faults_expiry_work_at(&faults, 10)));
}

#[test]
fn a_bundle_checks_pieces_are_6_5s() {
    // the reference 6.5's node rule (faultWork.bundleNodeRule.yields):
    // a piece that decodes its keys takes at most 256, 256 x (24,500 +
    // 218 + 6,976) RU, 8.3's signer and count-above-1 prices with a key's
    // decoding; one of keys already decoded 512, which the check never
    // holds, since `Bls::key_sum` decodes; the pairing is 8.3's vote price
    // and stays whole.
    use chain_exec::consensus::bundle::PIECE_KEYS;
    let v = vectors();
    let y = &v["8"]["faultWork"]["bundleNodeRule"]["yields"];
    let p = *chain_tx::rules::Rules::v1([0; 32]).prices().faults();
    let per_key = p.signer() + p.above();
    assert_eq!(PIECE_KEYS as u64, n(&y["decodingPieceKeys"]));
    assert_eq!(PIECE_KEYS as u64 * (24_500 + per_key), n(&y["decodingPieceRu"]));
    assert_eq!(n(&y["pieceKeys"]) * per_key, n(&y["pieceRu"]));
    assert_eq!(p.vote(), n(&y["pairingRu"]));
}
