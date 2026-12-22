//! The Lean model's proposer from rule version 3 (P61 8.2, D180), replayed
//! through chain-exec's own draw.
//!
//! **The file** is the repository's own `vectors/sm/proposer/proposer.json`,
//! read in place, which CI checks is what the Lean model writes; its
//! SHA-256 is pinned here (`PROPOSER`), the bytes of the reference
//! draft A (`SOURCE`). It
//! is written by `lean/validator/Validator/Chain/Proposer.lean` (rule
//! chain-proposer-liveness, whose row in `lean/MANIFEST.toml` pins
//! the reference, as) and read back by `Oracle.Proposer`.
//! The format and the replay are in that commit's
//! `vectors/sm/proposer/README.md`. Its 11
//! cases cover the edges the spec's `8.proposerLiveness` leaves out, which
//! `spec_proposer.rs` replays:
//! - the keyId mapping across a day boundary;
//! - the half floor at 2V = W and 2V = W + 1;
//! - the window's first epoch one below `oldestEpoch` and at it, after a
//!   raise of P or of I;
//! - roster slots walked by account and then keyId, with a W of 3 and a W
//!   and V above 2^63;
//! - an empty eligible set, and P 0.
//!
//! **The header** gives NETWORK_ID (1.1's DAILY_NETWORK_ID, the spec's
//! vectors' network), the two hashes' exact inputs with a worked example,
//! c, the golden step, the cadence of 4 and the launch clock. The header
//! test checks each against chain-exec's own (`the_header`). The first two
//! of c, the golden step and the cadence are above 2^53 and are read as
//! u64s, never through an f64 (`common::exact`).
//!
//! **Each case** runs on the launch clock under rule version 1 from T0,
//! rule version 2 from N0 + 1 and rule version 3's entry (I 2, P 4) from
//! N0 + 2, with an entry at N0 + 3 for a case whose epochs there hold other
//! values (`raiseP`, `raiseI`, `pZero`). For each epoch, in a state of its
//! own:
//! 1. each slot's two hashes, recomputed by chain-exec's `proposer_hash`
//!    from the header's NETWORK_ID, the slot and the epoch's `seedMix`, and
//!    the roster slots' tag with the slot, must be the file's;
//! 2. the roster lists, the Participation records and Finality's
//!    oldestEpoch are written;
//! 3. `seedMix` is written as RandaoMix[e - 2], with RandaoState's
//!    lastEpoch e - 2 and its mix another word, and `committees::seed_mix`
//!    must give it;
//! 4. the epoch's day, I and P must be the schedule's at its first slot;
//! 5. `committees::eligibility` and `committees::draw` must give every
//!    field the file does: the window, the seen keyIds, the eligible
//!    indices, V, W and the rule; and each slot's roster slot flag, point,
//!    hash, r, index, keyId, offset, V and W.
//!
//! Each slot is also tied to its inputs from the file alone, as the Lean
//! side ties it, so a draw cannot agree with a file that disagrees with
//! itself. The flag, the point and r come from the header's c, golden
//! step, cadence and slots an epoch, and from the epoch's `day`.
//!
//! No case is skipped. The counts are asserted: 11 cases, 49 epochs, 146
//! slots, 37 of them roster slots, and 43 epochs on the eligible draw.
//!
//! **The mutants** are planted one at a time in chain-exec's
//! `consensus/committees.rs`. Each one fails `the_proposer_cases` at the
//! cases named, out of the 11. The seven cases with a roster slot are
//! dayBoundary, halfExact, halfPlusOne, raiseI, rosterSlotsByAccount,
//! smallW and largeW. Every case but pZero has a window in some epoch.
//! - The golden step one off (`ROSTER_GOLDEN`): the seven with a roster
//!   slot. `the_header` fails too.
//! - c read little-endian (`roster_slot_offset`): the same seven, and
//!   `the_header`.
//! - A roster slot every second epoch, not every fourth (`draw`):
//!   dayBoundary and raiseP, at 1,082.
//! - h mod W over the whole roster where the eligible draw takes h mod V
//!   (`draw`): dayBoundary, halfPlusOne, raiseP, raiseI,
//!   rosterSlotsByAccount, largeW.
//! - The half floor at 2V >= W: halfExact. At 2V > W + 1: halfPlusOne.
//!   No half floor: halfExact.
//! - 2V in u64, wrapping: largeW.
//! - No fallback to the whole roster when no eligible entry is seen:
//!   emptyWindow, seenOffRoster.
//! - The window one epoch later; its first epoch one later; its last one
//!   earlier: all ten cases with a window.
//! - A first epoch one below oldestEpoch kept: raiseP, raiseI. One at it
//!   not kept: all ten.
//! - A window day's bits read against e's roster (`eligibility_in`):
//!   dayBoundary, seenOffRoster.
//! - No roster slot; a roster slot drawn from the proposer hash (seeded),
//!   or from the slot's own hash (hashed); the walk with each word read
//!   little-endian: the seven with a roster slot.
//! - A roster slot walked by keyId, not by account: dayBoundary,
//!   rosterSlotsByAccount.
//! - A roster slot at P 0: pZero.
//! - `roster_slot_r` in f64, not the 128-bit product: largeW.
//! - The proposer hash with seedMix before the slot: all 11, at step 1,
//!   and `the_header`.
//!
//! - `seed_mix` reading RandaoState's mix for every epoch, or for e - 2
//!   at its lastEpoch too (`e >= last_epoch`): all 11.
//! - RETENTION_V1's twin, rule version 1's floor c - max(I - 1, 1) in
//!   `ffg::retention_floor`'s P > 0 branch: the ten cases with a window,
//!   whose windows are then not kept.
//!
//! Dropping the retention floor from `window`, keeping `first >= oldest`
//! alone, is an equivalent mutant for every input. The window's first epoch
//! and the floor are both e - (I + P + 1), so the check against the floor
//! always holds. spec_proposer's `the_window_starts_at_the_retention_floor`
//! ties the two instead.

mod common;

use std::collections::BTreeMap;

use chain_exec::consensus::ffg::Finality;
use chain_exec::consensus::{committees, randao};
use chain_exec::consensus::{Cx8, NoBls, RosterEntry, RosterLists};
use chain_exec::typed::{self, Participation, RandaoMix, RandaoState};
use chain_exec::ExecError;
use chain_state::keys;
use chain_state::State;
use chain_tx::hash::{keccak256, tag, unhex, unhex32, Abi, B32};
use chain_tx::ids::DAILY_NETWORK_ID;
use chain_tx::params::Param;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{rule_entry, Entry, Schedule};
use serde_json::Value as Json;

/// The SHA-256 of the repository's `vectors/sm/proposer/proposer.json`
/// this replay was checked against: the reference's. When
/// the Lean model writes the file anew, check the replay and update this,
/// `SOURCE` and the counts.
const PROPOSER: &str = "c2a5a2233c72afebb87e2d7a7260b90db2579c5793e0c7709d58e46e3f94bdc5";
/// The Lean lane's commit whose file this replay was checked against.
const SOURCE: &str = "2f0e20464eadd302a12ae75f5c00f96cd4a59e6e";

fn file() -> Json {
    use sha2::{Digest, Sha256};
    let path = format!("{}/../../vectors/sm/proposer/proposer.json", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(path).unwrap();
    let sha: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(sha, PROPOSER, "vectors/sm/proposer/proposer.json is the Lean lane's file at {SOURCE}, byte for byte");
    serde_json::from_str(&common::exact(std::str::from_utf8(&bytes).unwrap())).unwrap()
}

fn num(v: &Json) -> u64 {
    u64::try_from(common::int(v)).unwrap()
}

/// A word as the file writes it: `0x` and 64 lower-case hex digits.
fn word(v: &Json) -> B32 {
    let s = v.as_str().unwrap_or_else(|| panic!("not a word: {v}"));
    assert!(s.len() == 66 && !s.chars().any(|c| c.is_ascii_uppercase()), "a word: {s}");
    unhex32(s).unwrap()
}

fn arr(v: &Json) -> &Vec<Json> {
    v.as_array().unwrap_or_else(|| panic!("not a list: {v}"))
}

fn opt<T>(v: &Json, f: impl Fn(&Json) -> T) -> Option<T> {
    (!v.is_null()).then(|| f(v))
}

/// The point of a roster slot, as `Draw::h` holds it: big-endian in the low
/// 8 bytes.
fn point_of(h: &B32) -> u64 {
    assert_eq!(h[..24], [0; 24], "a roster slot's point fills the low 8 bytes alone");
    u64::from_be_bytes(h[24..].try_into().unwrap())
}

/// `uint256(h) mod m`, without chain-exec's `hash_mod`.
fn mod_of(h: &B32, m: u64) -> u64 {
    let mut r = 0u128;
    for b in h {
        r = ((r << 8) | u128::from(*b)) % u128::from(m);
    }
    r as u64
}

/// The header's constants, read as the Lean side's tie reads them.
struct Header {
    nid: B32,
    c: u64,
    golden: u64,
    cadence: u64,
    slots_per_epoch: u64,
}

impl Header {
    fn of(f: &Json) -> Header {
        Header {
            nid: word(&f["networkId"]),
            c: num(&f["rosterSlotOffset"]),
            golden: num(&f["rosterSlotGolden"]),
            cadence: num(&f["rosterSlotEpochs"]),
            slots_per_epoch: num(&f["clock"]["slotsPerEpoch"]),
        }
    }
}

/// A case's clock and schedule: rule version 1 from T0, 2 from N0 + 1, rule
/// version 3's entry from N0 + 2, then `later`: (day offset, params), a
/// rule version 3 entry each.
struct World {
    n0: u32,
    sched: Schedule,
}

impl World {
    fn new(nid: B32, later: &[(u64, Vec<Param>)]) -> World {
        let v1 = Rules::v1(nid);
        let n0 = v1.issuance_start_day;
        let t0 = u64::from(n0) * DAY_MS;
        let spd = DAY_MS / u64::from(v1.slot_ms);
        let mut es = vec![Entry::new(1, v1.params(), 0, t0)];
        for (rv, day) in [(2, n0 + 1), (3, n0 + 2)] {
            let e = rule_entry(&Schedule::new(es.clone(), nid), rv, Some(day)).unwrap();
            es.push(e);
        }
        for (d, params) in later {
            es.push(Entry::new(3, params.clone(), d * spd, t0 + d * DAY_MS));
        }
        let sched = Schedule::new(es, nid);
        assert_eq!(sched.check(), Vec::<String>::new(), "the case's schedule passes 3.2");
        World { n0, sched }
    }

    /// The world a case's epochs need: an entry at each day past N0 + 2
    /// whose I or P differs from rule version 3's entry's.
    fn of(nid: B32, c: &Json) -> World {
        let base = World::new(nid, &[]);
        let r3 = base.rules(720);
        let mut days: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
        for x in arr(&c["epochs"]) {
            let d = num(&x["day"]) - u64::from(base.n0);
            let ip = (num(&x["voteInclusionEpochs"]), num(&x["proposerWindowEpochs"]));
            if let Some(was) = days.insert(d, ip) {
                assert_eq!(was, ip, "day N0 + {d}: one I and P");
            }
        }
        let mut later = Vec::new();
        for (d, (i, p)) in days {
            let mut params: Vec<Param> = Vec::new();
            if i != u64::from(r3.vote_inclusion_epochs) {
                params.push((0x0404, u16::try_from(i).unwrap().to_be_bytes().to_vec()));
            }
            if p != u64::from(r3.proposer_window()) {
                params.push((0x040C, u16::try_from(p).unwrap().to_be_bytes().to_vec()));
            }
            if !params.is_empty() {
                assert!(d > 2, "day N0 + {d}: a change after rule version 3's entry");
                later.push((d, params));
            }
        }
        World::new(nid, &later)
    }

    fn first(&self, e: u64) -> u64 {
        self.sched.epoch_first_slot(e).unwrap()
    }

    fn day(&self, slot: u64) -> u32 {
        self.sched.cycle_day(slot).unwrap() as u32
    }

    fn rules(&self, e: u64) -> &Rules {
        self.sched.rules_at(self.first(e)).unwrap()
    }

    fn cx<'a>(&'a self, slot: u64, lists: &'a Lists) -> Cx8<'a> {
        Cx8 {
            slot,
            parent_slot: slot.saturating_sub(1),
            parent_root: [0; 32],
            sched: &self.sched,
            names: &chain_exec::settle::EveryHolder,
            bls: &NoBls,
            rosters: lists,
        }
    }
}

/// A case's roster lists, by day, each ascending by keyId.
struct Lists(BTreeMap<u32, Vec<RosterEntry>>);

impl Lists {
    fn of(rosters: &Json) -> Lists {
        let mut days = BTreeMap::new();
        for r in arr(rosters) {
            let day = u32::try_from(num(&r["day"])).unwrap();
            let list: Vec<RosterEntry> = arr(&r["entries"])
                .iter()
                .map(|e| RosterEntry {
                    key_id: word(&e["keyId"]),
                    pubkey: [0; 48],
                    account: word(&e["account"]),
                    weight: num(&e["weight"]),
                    first: false,
                    active: true,
                })
                .collect();
            assert!(list.windows(2).all(|p| p[0].key_id < p[1].key_id), "day {day}: ascending by keyId");
            assert!(days.insert(day, list).is_none(), "day {day}: one list");
        }
        Lists(days)
    }

    fn list(&self, day: u32) -> &[RosterEntry] {
        &self.0[&day]
    }
}

impl RosterLists for Lists {
    fn len(&self, day: u32) -> Result<u32, ExecError> {
        self.0.get(&day).map(|l| l.len() as u32).ok_or(ExecError::Invariant("no list of the day"))
    }
    fn entry(&self, day: u32, i: u32) -> Result<RosterEntry, ExecError> {
        self.0.get(&day).and_then(|l| l.get(i as usize)).copied().ok_or(ExecError::Invariant("no entry"))
    }
}

/// Epoch `x`'s state: the case's Participation records, its seed mix as
/// RandaoMix[e - 2] with RandaoState's lastEpoch e - 2, and Finality's
/// oldestEpoch.
fn state(c: &Json, x: &Json) -> State {
    let mut s = State::new();
    for p in arr(&c["participation"]) {
        let bits = unhex(p["bits"].as_str().unwrap()).unwrap();
        typed::put(&mut s, &keys::participation(num(&p["epoch"])), &Participation { bits }).unwrap();
    }
    let (e, mix) = (num(&x["epoch"]), word(&x["seedMix"]));
    typed::put(&mut s, &keys::randao_mix(e - 2), &RandaoMix { mix }).unwrap();
    // RandaoState's own mix is another word, so a draw that read it rather
    // than RandaoMix[e - 2] would differ.
    let st = RandaoState { mix: [0xDD; 32], last_epoch: e - 2, oldest_epoch: 0, genesis_mix: [0xEE; 32] };
    typed::put(&mut s, &keys::randao_state(), &st).unwrap();
    let f = Finality { oldest_epoch: num(&x["oldestEpoch"]), ..Finality::default() };
    typed::put(&mut s, &keys::finality(), &f).unwrap();
    s
}

/// The hash a hashed roster slot would read: `H("6529.ChainRosterSlot.v1",
/// bytes32 NETWORK_ID, uint64 s)`. No chain-exec draw reads it.
fn slot_hash(nid: &B32, slot: u64) -> B32 {
    Abi::tagged("6529.ChainRosterSlot.v1").bytes32(nid).uint(slot.into()).hash()
}

/// A slot's draw: (slot, roster slot, point, hash off a roster slot, r,
/// index, keyId, offset, V, W).
type SlotDraw = (u64, bool, Option<u64>, Option<B32>, u64, u64, B32, u64, Option<u64>, u64);

/// An epoch's draw: (window, seen, eligible, V, W, rule, slots).
type EpochDraw = (Option<(u64, u64)>, Option<Vec<B32>>, Option<Vec<u64>>, Option<u64>, u64, String, Vec<SlotDraw>);

/// A case's run: chain-exec's draw of each epoch, the file's, the slots
/// drawn and the roster slots among them.
type Run = (Vec<(u64, EpochDraw)>, Vec<(u64, EpochDraw)>, usize, usize);

/// The file's draw of epoch `x`.
fn want(x: &Json) -> EpochDraw {
    let ex = &x["expect"];
    let v = opt(&ex["V"], num);
    let slots = arr(&x["slots"])
        .iter()
        .zip(arr(&ex["slots"]))
        .map(|(sl, d)| {
            let roster_slot = d["rosterSlot"].as_bool().unwrap();
            (
                num(&d["slot"]),
                roster_slot,
                opt(&d["point"], num),
                (!roster_slot).then(|| word(&sl["proposerHash"])),
                num(&d["r"]),
                num(&d["index"]),
                word(&d["keyId"]),
                num(&d["offset"]),
                if roster_slot { None } else { v },
                num(&ex["W"]),
            )
        })
        .collect();
    (
        opt(&ex["window"], |w| (num(&w["first"]), num(&w["last"]))),
        opt(&ex["seen"], |s| arr(s).iter().map(word).collect()),
        opt(&ex["eligible"], |s| arr(s).iter().map(num).collect()),
        v,
        num(&ex["W"]),
        ex["rule"].as_str().unwrap().to_string(),
        slots,
    )
}

/// Chain-exec's draw of epoch `x`, after steps 1 to 4 of the replay.
fn got(at: &str, h: &Header, c: &Json, x: &Json, w: &World, l: &Lists) -> EpochDraw {
    let e = num(&x["epoch"]);
    let first = w.first(e);
    assert_eq!(first, e * h.slots_per_epoch, "{at}: the header's slots an epoch");
    assert_eq!(u64::from(w.day(first)), num(&x["day"]), "{at}: the epoch's day");
    let r = w.rules(e);
    assert_eq!(
        (u64::from(r.vote_inclusion_epochs), u64::from(r.proposer_window())),
        (num(&x["voteInclusionEpochs"]), num(&x["proposerWindowEpochs"])),
        "{at}: I and P at its first slot"
    );
    let s = state(c, x);
    let mix = word(&x["seedMix"]);
    assert_eq!(committees::seed_mix(&s, e).unwrap(), mix, "{at}: seedMix");
    let el = committees::eligibility(&s, &w.cx(first, l), first).unwrap();
    let roster = l.list(w.day(first));
    let wd: u64 = roster.iter().map(|x| x.weight).sum();
    let mut slots = Vec::new();
    for sl in arr(&x["slots"]) {
        let slot = num(&sl["slot"]);
        assert_eq!(w.sched.epoch(slot).unwrap(), e, "{at} slot {slot}: in the epoch");
        // Step 1: the two hashes, from the header's NETWORK_ID.
        assert_eq!(
            committees::proposer_hash(&h.nid, slot, &mix),
            word(&sl["proposerHash"]),
            "{at} slot {slot}: proposerHash"
        );
        assert_eq!(slot_hash(&h.nid, slot), word(&sl["rosterSlotHash"]), "{at} slot {slot}: rosterSlotHash");
        let d = committees::draw(&s, &w.cx(slot, l), slot).unwrap();
        assert_eq!(roster[d.index as usize], d.entry, "{at} slot {slot}: the entry at its index");
        slots.push((
            slot,
            d.roster_slot,
            d.roster_slot.then(|| point_of(&d.h)),
            (!d.roster_slot).then_some(d.h),
            d.r,
            u64::from(d.index),
            d.entry.key_id,
            d.offset,
            d.v,
            d.w,
        ));
    }
    (
        el.window,
        el.seen,
        el.eligible.as_ref().map(|(idx, _)| idx.iter().map(|&i| u64::from(i)).collect()),
        el.eligible.as_ref().map(|(_, v)| *v),
        wd,
        if el.eligible.is_some() { "eligible" } else { "roster" }.to_string(),
        slots,
    )
}

/// Each slot of the file tied to its inputs from the file alone: the
/// header's c, golden step, cadence and slots an epoch, the epoch's P, its
/// roster and its hashes.
fn tie(at: &str, h: &Header, x: &Json, l: &Lists, want: &EpochDraw) {
    let e = num(&x["epoch"]);
    let roster = l.list(u32::try_from(num(&x["day"])).unwrap());
    let (_, _, eligible, v, wd, rule, slots) = want;
    assert_eq!(*wd, roster.iter().map(|x| x.weight).sum::<u64>(), "{at}: W");
    if let Some(idx) = eligible {
        assert_eq!(*v, Some(idx.iter().map(|&i| roster[i as usize].weight).sum()), "{at}: V");
    }
    assert_eq!(rule == "eligible", eligible.is_some(), "{at}: the rule");
    let p = num(&x["proposerWindowEpochs"]);
    for (sl, s) in arr(&x["slots"]).iter().zip(slots) {
        let (slot, roster_slot, point, _, r, index, key_id, offset, _, _) = *s;
        let flag = p > 0 && e.is_multiple_of(h.cadence) && slot == e * h.slots_per_epoch;
        assert_eq!(roster_slot, flag, "{at} slot {slot}: the roster slot flag");
        let r_is = if roster_slot {
            let x = (e / h.cadence).wrapping_mul(h.golden).wrapping_add(h.c);
            assert_eq!(point, Some(x), "{at} slot {slot}: the point");
            ((u128::from(*wd) * u128::from(x)) >> 64) as u64
        } else {
            assert_eq!(point, None, "{at} slot {slot}: no point");
            mod_of(&word(&sl["proposerHash"]), v.unwrap_or(*wd))
        };
        assert_eq!(r, r_is, "{at} slot {slot}: r");
        assert_eq!(roster[index as usize].key_id, key_id, "{at} slot {slot}: the keyId at the index");
        assert!(offset < roster[index as usize].weight, "{at} slot {slot}: the offset inside the entry");
    }
}

/// A case's epochs: chain-exec's draw of each and the file's, and the
/// epochs and slots drawn.
fn run(h: &Header, c: &Json) -> Run {
    let id = c["id"].as_str().unwrap();
    let w = World::of(h.nid, c);
    let l = Lists::of(&c["rosters"]);
    let (mut gots, mut wants, mut slots, mut roster_slots) = (Vec::new(), Vec::new(), 0, 0);
    for x in arr(&c["epochs"]) {
        let e = num(&x["epoch"]);
        let at = format!("{id} epoch {e}");
        assert_eq!(arr(&x["slots"]).len(), arr(&x["expect"]["slots"]).len(), "{at}: a draw a slot");
        let want = want(x);
        tie(&at, h, x, &l, &want);
        slots += want.6.len();
        roster_slots += want.6.iter().filter(|s| s.1).count();
        gots.push((e, got(&at, h, c, x, &w, &l)));
        wants.push((e, want));
    }
    (gots, wants, slots, roster_slots)
}

#[test]
fn the_header() {
    let f = file();
    assert_eq!(
        (f["format"].as_str(), f["machine"].as_str(), num(&f["version"])),
        (Some("6529-sm-vectors/1"), Some("proposer"), 1)
    );
    let h = Header::of(&f);
    // NETWORK_ID is 1.1's DAILY_NETWORK_ID, the spec's vectors' network.
    assert_eq!(h.nid, DAILY_NETWORK_ID);
    // c, the golden step and the cadence, the first two above 2^53.
    assert_eq!(h.c, committees::roster_slot_offset(&h.nid));
    assert_eq!(h.golden, 0x9E37_79B9_7F4A_7C15);
    assert_eq!(h.golden, committees::ROSTER_GOLDEN);
    assert_eq!(h.cadence, committees::ROSTER_SLOT_EPOCHS);
    assert!(h.c > 1 << 53 && h.golden > 1 << 53);
    // The launch clock: 8 slots an epoch, 360 epochs a day, epoch 0 on day
    // N0.
    let r = Rules::v1(h.nid);
    let clock = &f["clock"];
    assert_eq!(h.slots_per_epoch, u64::from(r.slots_per_epoch));
    assert_eq!(num(&clock["epochsPerDay"]), DAY_MS / u64::from(r.slot_ms) / h.slots_per_epoch);
    assert_eq!(num(&clock["firstDay"]), u64::from(r.issuance_start_day));
    // The two tags and the worked example, each input's bytes and hash.
    let hash = &f["hash"];
    for name in ["6529.ChainProposer.v1", "6529.ChainRosterSlot.v1"] {
        assert_eq!(word(&hash["tags"][name]), tag(name), "{name}");
    }
    let ex = &hash["example"];
    let (slot, mix) = (num(&ex["slot"]), word(&ex["seedMix"]));
    let bytes = |k: &str| unhex(ex[k].as_str().unwrap()).unwrap();
    let words = |ws: &[&[u8]]| ws.concat();
    let s = chain_tx::hash::uint_word(slot.into());
    let tp = tag("6529.ChainProposer.v1");
    let tr = tag("6529.ChainRosterSlot.v1");
    assert_eq!(bytes("proposerInput"), words(&[&tp, &h.nid, &s, &mix]));
    assert_eq!(bytes("rosterSlotInput"), words(&[&tr, &h.nid, &s]));
    assert_eq!(bytes("offsetInput"), words(&[&tr, &h.nid]));
    assert_eq!(keccak256(&bytes("proposerInput")), word(&ex["proposerHash"]));
    assert_eq!(committees::proposer_hash(&h.nid, slot, &mix), word(&ex["proposerHash"]));
    assert_eq!(keccak256(&bytes("rosterSlotInput")), word(&ex["rosterSlotHash"]));
    assert_eq!(slot_hash(&h.nid, slot), word(&ex["rosterSlotHash"]));
    assert_eq!(u64::from_be_bytes(keccak256(&bytes("offsetInput"))[..8].try_into().unwrap()), h.c);
}

#[test]
fn the_proposer_cases() {
    let f = file();
    let h = Header::of(&f);
    let cases = arr(&f["cases"]);
    let (mut epochs, mut slots, mut roster_slots, mut eligible) = (0, 0, 0, 0);
    let mut ids = Vec::new();
    let mut differ = Vec::new();
    for c in cases {
        let id = c["id"].as_str().unwrap();
        ids.push(id);
        // A refusal or a failed check fails its case, and the rest still run.
        match std::panic::catch_unwind(|| run(&h, c)) {
            Ok((gots, wants, n, rn)) => {
                epochs += wants.len();
                slots += n;
                roster_slots += rn;
                eligible += wants.iter().filter(|(_, w)| w.5 == "eligible").count();
                for ((e, g), (_, w)) in gots.iter().zip(&wants) {
                    if g != w {
                        differ.push(format!("{id}: epoch {e}: chain-exec {g:?}, the model {w:?}"));
                    }
                }
            }
            Err(p) => {
                let why = p.downcast_ref::<String>().map(String::as_str).or(p.downcast_ref::<&str>().copied());
                differ.push(format!("{id}: chain-exec panicked: {}", why.unwrap_or("?")));
            }
        }
    }
    assert!(differ.is_empty(), "{} differ:\n{}", differ.len(), differ.join("\n"));
    assert_eq!(
        ids,
        [
            "dayBoundary",
            "halfExact",
            "halfPlusOne",
            "raiseP",
            "raiseI",
            "rosterSlotsByAccount",
            "smallW",
            "largeW",
            "emptyWindow",
            "seenOffRoster",
            "pZero"
        ]
    );
    assert_eq!((epochs, slots, roster_slots, eligible), (49, 146, 37, 43));
}

// ------------------------------------------------------------ the backup

/// The SHA-256 of the repository's `vectors/sm/proposer_backup/backup.json`
/// this replay was checked against: the reference's, the
/// model of rule chain-proposer-backup.
const BACKUP: &str = "ddc828098b5ee6f477c6559e968bcc0f1ac9caba46a6117e45f5ee7b4366d78d";
/// The Lean lane's commit whose backup file this replay was checked against.
const BACKUP_SOURCE: &str = "c45193b68";

fn backup_file() -> Json {
    use sha2::{Digest, Sha256};
    let path = format!("{}/../../vectors/sm/proposer_backup/backup.json", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(path).unwrap();
    let sha: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        sha, BACKUP,
        "vectors/sm/proposer_backup/backup.json is the Lean lane's file at {BACKUP_SOURCE}, byte for byte"
    );
    serde_json::from_str(&common::exact(std::str::from_utf8(&bytes).unwrap())).unwrap()
}

impl World {
    /// A backup case's world: rule version 3's entry from N0 + 2 as
    /// [`World::new`] gives it, then an entry at each later day the case's
    /// epochs need one: rule version 4 with its `backupDelayMs` where the
    /// epochs give one, else rule version 3, with I or P where they differ
    /// from rule version 3's entry's.
    fn of_backup(nid: B32, c: &Json) -> World {
        let base = World::new(nid, &[]);
        let r3 = base.rules(720).clone();
        let mut days: BTreeMap<u64, (u64, u64, Option<u64>)> = BTreeMap::new();
        for x in arr(&c["epochs"]) {
            let d = num(&x["day"]) - u64::from(base.n0);
            let v = (num(&x["voteInclusionEpochs"]), num(&x["proposerWindowEpochs"]), opt(&x["backupDelayMs"], num));
            if let Some(was) = days.insert(d, v) {
                assert_eq!(was, v, "day N0 + {d}: one rule set");
            }
        }
        let spd = DAY_MS / u64::from(r3.slot_ms);
        let t0 = u64::from(base.n0) * DAY_MS;
        let mut es = base.sched.entries().to_vec();
        for (d, (i, p, delay)) in days {
            let mut params: Vec<Param> = Vec::new();
            if let Some(ms) = delay {
                params.push((chain_tx::params::BACKUP_DELAY_MS, u32::try_from(ms).unwrap().to_be_bytes().to_vec()));
            }
            if i != u64::from(r3.vote_inclusion_epochs) {
                params.push((0x0404, u16::try_from(i).unwrap().to_be_bytes().to_vec()));
            }
            if p != u64::from(r3.proposer_window()) {
                params.push((0x040C, u16::try_from(p).unwrap().to_be_bytes().to_vec()));
            }
            if params.is_empty() {
                continue;
            }
            assert!(d > 2, "day N0 + {d}: a change after rule version 3's entry");
            let version = if delay.is_some() { 4 } else { 3 };
            es.push(Entry::new(version, params, d * spd, t0 + d * DAY_MS));
        }
        let sched = Schedule::new(es, nid);
        assert_eq!(sched.check(), Vec::<String>::new(), "the case's schedule passes 3.2");
        World { n0: base.n0, sched }
    }
}

/// One epoch of a backup case against chain-exec: the rule set in force,
/// each slot's two hashes, then its roster slot, proposer, backup set and
/// V_b, the backup's r, entry and offset, and field 6 for the proposer
/// (rank 0), the backup (rank 1) and the refused key (0x2C0B, field 6).
/// The set is computed here from the window's seen keys apart from the
/// draw. Returns (slots, slots with a backup).
fn backup_epoch(at: &str, h: &Header, c: &Json, x: &Json, w: &World, l: &Lists) -> (usize, usize) {
    let e = num(&x["epoch"]);
    let first = w.first(e);
    let r = w.rules(e);
    let delay = (r.version >= chain_tx::rules::BACKUP_RULE_VERSION).then(|| u64::from(r.backup_delay()));
    assert_eq!(
        (u64::from(r.vote_inclusion_epochs), u64::from(r.proposer_window()), delay),
        (num(&x["voteInclusionEpochs"]), num(&x["proposerWindowEpochs"]), opt(&x["backupDelayMs"], num)),
        "{at}: I, P and backupDelayMs"
    );
    let s = state(c, x);
    let mix = word(&x["seedMix"]);
    let roster = l.list(w.day(first));
    let el = committees::eligibility(&s, &w.cx(first, l), first).unwrap();
    let seen = el.seen.clone().unwrap_or_default();
    let (slots, expect) = (arr(&x["slots"]), arr(&x["expect"]));
    assert_eq!(slots.len(), expect.len(), "{at}: an expect a slot");
    assert_eq!(slots.len() as u64, h.slots_per_epoch, "{at}: every slot");
    let mut backups = 0;
    for (j, (sl, ex)) in slots.iter().zip(expect).enumerate() {
        let slot = num(&sl["slot"]);
        let at = format!("{at} slot {slot}");
        assert_eq!((slot, num(&ex["slot"])), (first + j as u64, slot), "{at}: in order");
        assert_eq!(word(&sl["proposerHash"]), committees::proposer_hash(&h.nid, slot, &mix), "{at}: proposerHash");
        assert_eq!(word(&sl["backupHash"]), committees::backup_hash(&h.nid, slot, &mix), "{at}: backupHash");
        let cx = w.cx(slot, l);
        let d = committees::draw(&s, &cx, slot).unwrap();
        assert_eq!(d.roster_slot, ex["rosterSlot"].as_bool().unwrap(), "{at}: rosterSlot");
        let p = &ex["proposer"];
        assert_eq!((u64::from(d.index), d.entry.key_id), (num(&p["index"]), word(&p["keyId"])), "{at}: proposer");
        // The backup's set and V_b, while the slot has a backup time.
        let timed = committees::backup_delay_at(r, first, slot) > 0;
        let set = timed.then(|| {
            let voted: Vec<usize> = (0..roster.len()).filter(|&i| seen.contains(&roster[i].key_id)).collect();
            let base = if voted.is_empty() { (0..roster.len()).collect() } else { voted };
            base.into_iter().filter(|&i| roster[i].account != d.entry.account).collect::<Vec<usize>>()
        });
        let want_set = opt(&ex["backupSet"], |v| arr(v).iter().map(|i| num(i) as usize).collect::<Vec<usize>>());
        assert_eq!(set, want_set, "{at}: backupSet");
        let v_b = set.as_ref().map(|s| s.iter().map(|&i| roster[i].weight).sum::<u64>());
        assert_eq!(v_b, opt(&ex["V"], num), "{at}: V");
        let got = d.backup.as_ref().map(|b| (b.r, u64::from(b.index), b.entry.key_id, b.offset));
        let want = opt(&ex["backup"], |b| (num(&b["r"]), num(&b["index"]), word(&b["keyId"]), num(&b["offset"])));
        assert_eq!(got, want, "{at}: the backup's (r, index, keyId, offset)");
        if let Some(b) = &d.backup {
            assert_eq!(Some(b.v), v_b, "{at}: the draw's V_b");
            assert_eq!(b.r, mod_of(&word(&sl["backupHash"]), b.v), "{at}: r is backupHash mod V_b");
            backups += 1;
        }
        // Field 6: the proposer at rank 0, tried first, the backup at rank
        // 1, and the refused key refused with 0x2C0B on field 6.
        let maker = |k: &B32| randao::maker(&s, &cx, slot, k).unwrap();
        assert_eq!(maker(&d.entry.key_id), Some((d.entry, randao::RANK_PROPOSER)), "{at}: field 6, the proposer");
        if let Some(b) = &d.backup {
            assert_eq!(maker(&b.entry.key_id), Some((b.entry, randao::RANK_BACKUP)), "{at}: field 6, the backup");
        }
        if let Some(rf) = opt(&ex["refused"], |v| v.clone()) {
            let k = word(&rf["keyId"]);
            assert_eq!(maker(&k), None, "{at}: field 6 refuses");
            let got = randao::check_header(&s, &cx, &k, &[0; 96]).unwrap();
            assert_eq!(got, Err(randao::Invalid::NotProposer), "{at}");
            let reject = randao::Invalid::NotProposer.reject().unwrap();
            assert_eq!(
                (u64::from(reject.code), u64::from(reject.detail)),
                (num(&rf["code"]), num(&rf["detail"])),
                "{at}: 0x2C0B on field 6"
            );
        }
    }
    (slots.len(), backups)
}

#[test]
fn the_backup_header() {
    let f = backup_file();
    assert_eq!(
        (f["format"].as_str(), f["machine"].as_str(), num(&f["version"])),
        (Some("6529-sm-vectors/1"), Some("proposer_backup"), 1)
    );
    let h = Header::of(&f);
    assert_eq!(h.nid, DAILY_NETWORK_ID);
    assert_eq!(
        (h.c, h.golden, h.cadence),
        (committees::roster_slot_offset(&h.nid), committees::ROSTER_GOLDEN, committees::ROSTER_SLOT_EPOCHS)
    );
    // The backup hash: its tag, and the worked example's bytes and hash.
    let hash = &f["hash"];
    assert_eq!(word(&hash["tag"]), tag("6529.ChainBackupProposer.v1"));
    let ex = &hash["example"];
    let (slot, mix) = (num(&ex["slot"]), word(&ex["seedMix"]));
    let input = unhex(ex["backupInput"].as_str().unwrap()).unwrap();
    let s = chain_tx::hash::uint_word(slot.into());
    let tb = tag("6529.ChainBackupProposer.v1");
    let parts: [&[u8]; 4] = [&tb, &h.nid, &s, &mix];
    assert_eq!(input, parts.concat());
    assert_eq!(keccak256(&input), word(&ex["backupHash"]));
    assert_eq!(committees::backup_hash(&h.nid, slot, &mix), word(&ex["backupHash"]));
}

#[test]
fn the_backup_cases() {
    // vectors/sm/proposer_backup (rule chain-proposer-backup): every
    // case's epochs through chain-exec's draw and field 6's check.
    let f = backup_file();
    let h = Header::of(&f);
    let (mut ids, mut slots, mut backups) = (Vec::new(), 0, 0);
    for c in arr(&f["cases"]) {
        let id = c["id"].as_str().unwrap();
        ids.push(id);
        let w = World::of_backup(h.nid, c);
        let l = Lists::of(&c["rosters"]);
        for x in arr(&c["epochs"]) {
            let at = format!("{id} epoch {}", num(&x["epoch"]));
            let (n, b) = backup_epoch(&at, &h, c, x, &w, &l);
            slots += n;
            backups += b;
        }
    }
    assert_eq!(ids.len(), 16);
    assert!(ids.contains(&"switchDay") && ids.contains(&"delayZero") && ids.contains(&"oneAccount"), "{ids:?}");
    assert_eq!((slots, backups), (424, 330), "slots, slots with a backup");
}
