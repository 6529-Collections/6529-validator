//! Section 8's vectors (`vectors.json` "8") through
//! `chain_exec::consensus`: the committees' seeds, shuffles, committees a
//! slot and members (`committees`); epoch processing (`epochProcessing`)
//! and gapLog's checkpoints and epochs; VOTES (`votes`) and ffgLog's blocks
//! 2 to 6, their signatures through real BLS (`common::bls`); and the
//! exclusion's moves with a merge's and an unbinding's wallet
//! (`exclusionMoves`).

mod common;

use chain_exec::consensus::committees;
use chain_exec::tdh::HeldLists;
use chain_tx::hash::{unhex32, B32};
use serde_json::Value as Json;

fn vectors() -> Json {
    let path = format!("{}/../chain-tx/vectors/spec/chain-spec-vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn n(v: &Json) -> u64 {
    common::int(v) as u64
}

fn list(v: &Json) -> Vec<u32> {
    v.as_array().unwrap().iter().map(|x| n(x) as u32).collect()
}

#[test]
fn the_committees_vectors() {
    // 8.2: each case's epochs on the vectors' network: `log` under the
    // section's log rules (two slots an epoch, committeeCap 3,
    // maxCommitteesPerSlot 4), `launch` and `fewKeys` under rule version
    // 1's (eight slots an epoch, 200 and 16).
    let v = vectors();
    let nid = b32(&v["1"]["network"]["validator2"]["networkId"]);
    let r = &v["8"]["logRules"];
    let logged = (n(&r["slotsPerEpoch"]) as u16, n(&r["committeeCap"]) as u16, n(&r["maxCommitteesPerSlot"]) as u16);
    let v1 = chain_tx::rules::Rules::with_later_ops(nid);
    let launch = (v1.slots_per_epoch, v1.committee_cap, v1.max_committees_per_slot);
    let c = &v["8"]["committees"];
    let mut slots = 0;
    for name in ["launch", "log", "fewKeys"] {
        let case = &c[name];
        let (spe, cap, max) = if name == "log" { logged } else { launch };
        let keys = n(&case["keys"]) as u32;
        let mut mixes = std::collections::BTreeMap::new();
        for e in case["epochs"].as_array().unwrap() {
            let epoch = n(&e["epoch"]);
            let mix = b32(&e["seedMix"]);
            mixes.insert(epoch, mix);
            let seed = committees::seed(&nid, epoch, &mix);
            assert_eq!(seed, b32(&e["seed"]), "{name} epoch {epoch}: seed");
            let perm = committees::shuffle(&seed, keys);
            assert_eq!(perm, list(&e["permutation"]), "{name} epoch {epoch}: permutation");
            let k = committees::per_slot(keys, spe, cap, max);
            assert_eq!(u64::from(k), n(&e["committeesPerSlot"]), "{name} epoch {epoch}: k");
            for s in e["slots"].as_array().unwrap() {
                let slot = n(&s["slot"]);
                let j = (slot - epoch * u64::from(spe)) as u32;
                let want: Vec<Vec<u32>> = s["committees"].as_array().unwrap().iter().map(list).collect();
                assert_eq!(committees::slot_committees(&perm, k, spe, j), want, "{name} slot {slot}");
                slots += 1;
            }
        }
        // The proposers' `draw` is what is left of the draw within the
        // chosen entry, which needs the roster's weights; the vectors give
        // its index alone, so the proposer is a unit test's
        // (`consensus::committees`).
        let _ = mixes;
    }
    assert!(slots >= 20, "{slots} slots");
    for s in c["shuffle"].as_array().unwrap() {
        let k = n(&s["n"]) as u32;
        assert_eq!(committees::shuffle(&b32(&s["seed"]), k), list(&s["permutation"]), "shuffle of {k}");
    }
}

fn cp(v: &Json) -> chain_exec::consensus::ffg::ChainCheckpoint {
    chain_exec::consensus::ffg::ChainCheckpoint { epoch: n(&v["epoch"]), root: b32(&v["root"]) }
}

fn finality(v: &Json) -> chain_exec::consensus::ffg::Finality {
    chain_exec::consensus::ffg::Finality {
        bits: n(&v["bits"]) as u8,
        prev_justified: cp(&v["prevJustified"]),
        curr_justified: cp(&v["currJustified"]),
        finalized: cp(&v["finalized"]),
        prev_target_weight: n(&v["prevTargetWeight"]),
        curr_target_weight: n(&v["currTargetWeight"]),
        oldest_epoch: n(&v["oldestEpoch"]),
    }
}

#[test]
fn the_epoch_processing_vectors() {
    // 8.4: each case's epoch processing at the first slot of epoch c, for
    // E = c - 1: the shift, the justifications under the two epochs'
    // rosters (two epochs a day, day N0 = 20,769 holding epochs 0 and 1),
    // the four finality rules, the weights moving on, and step 3's
    // retention floor under voteInclusionEpochs 2.
    use chain_exec::consensus::ffg::{self, Weights};
    let v = vectors();
    let rules = chain_tx::rules::Rules::with_later_ops([0; 32]);
    let cases = v["8"]["epochProcessing"].as_array().unwrap();
    assert_eq!(cases.len(), 7);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let (cc, before) = (n(&c["c"]), finality(&c["before"]));
        let e = cc - 1;
        let day = |epoch: u64| 20_769 + epoch / 2;
        let rosters: std::collections::BTreeMap<u64, Weights> = c["rosters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (n(&r["day"]), Weights { w: n(&r["W"]), x: n(&r["X"]), f: r.get("F").map_or(0, n) }))
            .collect();
        let cps: std::collections::BTreeMap<u64, B32> =
            c["checkpoints"].as_array().unwrap().iter().map(|x| (n(&x["epoch"]), b32(&x["root"]))).collect();
        let got = ffg::step(before, e, (cps[&(e - 1)], cps[&e]), (rosters[&day(e - 1)], rosters[&day(e)]), &rules);
        let floor = cc - (u64::from(rules.vote_inclusion_epochs) - 1).max(1);
        let got = ffg::Finality { oldest_epoch: got.oldest_epoch.max(floor), ..got };
        assert_eq!(got, finality(&c["after"]), "{name}");
        let j = &c["justification"];
        assert_eq!(
            (u64::from(got.bits), got.curr_justified, got.finalized),
            (n(&j["bits"]), cp(&j["currJustified"]), cp(&j["finalized"])),
            "{name}"
        );
    }
}

#[test]
fn the_gap_logs_checkpoints_and_epochs() {
    // 8.4: each block of gapLog writes the checkpoints of the epochs whose
    // first slot lies from its parent's slot up to its own, above the
    // retention floor (block 12 after block 5 writes Checkpoint[5] alone),
    // and runs the epoch processing of each epoch whose first slot it
    // passes. The log's clock: 6-hour slots, two to an epoch.
    use chain_exec::consensus::{ffg, Cx8, NoBls, NoRosters};
    use chain_tx::schedule::{Entry, Schedule};
    let v = vectors();
    let g = &v["8"]["gapLog"];
    let r = &v["8"]["logRules"];
    let mut rules = chain_tx::rules::Rules::with_later_ops([0; 32]);
    rules.slot_ms = n(&r["slotMs"]) as u32;
    rules.slots_per_epoch = n(&r["slotsPerEpoch"]) as u16;
    rules.committee_cap = n(&r["committeeCap"]) as u16;
    rules.max_committees_per_slot = n(&r["maxCommitteesPerSlot"]) as u16;
    rules.roster_fix_ms = n(&r["rosterFixMs"]) as u32;
    let entries = g["schedule"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let mut x = rules.clone();
            if let Some(k) = e.get("maxRosterKeys") {
                x.max_roster_keys = n(k) as u16;
            }
            if let Some(m) = e.get("minVoteWeight") {
                x.min_vote_weight = n(m);
            }
            Entry::new(1, x.params(), n(&e["activationSlot"]), n(&e["activationTimeMs"]))
        })
        .collect();
    let sched = Schedule::new_l(entries, [0; 32]);
    let mut parent = 0;
    let mut blocks = 0;
    // Every entry is a block, the first at slot 1 after the anchor.
    for e in g["log"].as_array().unwrap() {
        let slot = n(&e["slot"]);
        let cx = Cx8 {
            slot,
            parent_slot: parent,
            parent_root: [0; 32],
            sched: &sched,
            names: &chain_exec::settle::EveryHolder,
            bls: &NoBls,
            rosters: &NoRosters,
        };
        let ffg::SlotEpochs { written, processed } = ffg::slot_epochs(&cx).unwrap();
        let want: Vec<u64> = e["checkpoints"].as_array().unwrap().iter().map(n).collect();
        assert_eq!(written, want, "slot {slot}: checkpoints");
        let epochs: Vec<u64> = e["epochs"].as_array().unwrap().iter().map(|x| n(&x["epoch"])).collect();
        assert_eq!(processed.iter().map(|x| x.0).collect::<Vec<_>>(), epochs, "slot {slot}: epoch processing");
        parent = slot;
        blocks += 1;
    }
    assert!(blocks >= 5);
}

fn bytes(v: &Json) -> Vec<u8> {
    chain_tx::hash::unhex(v.as_str().unwrap()).unwrap()
}

/// The section's log rules on the vectors' network (8.8): 6-hour slots,
/// two to an epoch, committees of 3 up to 4 a slot, 24 roster keys, the
/// fix at 12:00.
fn log_rules(v: &Json) -> chain_tx::rules::Rules {
    let r = &v["8"]["logRules"];
    let mut rules = chain_tx::rules::Rules::with_later_ops(b32(&v["1"]["network"]["validator2"]["networkId"]));
    rules.slot_ms = n(&r["slotMs"]) as u32;
    rules.slots_per_epoch = n(&r["slotsPerEpoch"]) as u16;
    rules.committee_cap = n(&r["committeeCap"]) as u16;
    rules.max_committees_per_slot = n(&r["maxCommitteesPerSlot"]) as u16;
    rules.max_roster_keys = n(&r["maxRosterKeys"]) as u16;
    rules.roster_fix_ms = n(&r["rosterFixMs"]) as u32;
    rules
}

/// The logs' one schedule entry, from slot 0 at T0, the start of day N0.
fn log_sched(v: &Json) -> chain_tx::schedule::Schedule {
    use chain_tx::schedule::{Entry, Schedule};
    let rules = log_rules(v);
    let t0 = n(&v["8"]["gapLog"]["schedule"][0]["activationTimeMs"]);
    Schedule::new_l(vec![Entry::new(1, rules.params(), 0, t0)], rules.network_id)
}

const N0: u32 = 20_769;

/// The roster lists of ffgLog's days, entries ascending by keyId.
struct Lists(std::collections::BTreeMap<u32, Vec<chain_exec::consensus::RosterEntry>>);

impl Lists {
    fn of(rosters: &Json) -> Lists {
        let entry = |e: &Json| chain_exec::consensus::RosterEntry {
            key_id: b32(&e["keyId"]),
            pubkey: bytes(&e["pubkey"]).try_into().unwrap(),
            account: b32(&e["account"]),
            weight: n(&e["weight"]),
            first: e.get("first").is_some_and(|f| n(f) == 1),
            active: e.get("active").is_some_and(|f| n(f) == 1),
        };
        Lists(
            rosters
                .as_object()
                .unwrap()
                .iter()
                .map(|(d, r)| (d.parse().unwrap(), r["entries"].as_array().unwrap().iter().map(entry).collect()))
                .collect(),
        )
    }
}

impl chain_exec::consensus::RosterLists for Lists {
    fn len(&self, day: u32) -> Result<u32, chain_exec::ExecError> {
        self.0.get(&day).map(|l| l.len() as u32).ok_or(chain_exec::ExecError::Invariant("no list of the day"))
    }
    fn entry(&self, day: u32, i: u32) -> Result<chain_exec::consensus::RosterEntry, chain_exec::ExecError> {
        self.0.get(&day).and_then(|l| l.get(i as usize)).copied().ok_or(chain_exec::ExecError::Invariant("no entry"))
    }
}

fn cx<'a>(
    slot: u64,
    parent: (u64, B32),
    sched: &'a chain_tx::schedule::Schedule,
    lists: &'a Lists,
) -> chain_exec::consensus::Cx8<'a> {
    chain_exec::consensus::Cx8 {
        slot,
        parent_slot: parent.0,
        parent_root: parent.1,
        sched,
        names: &chain_exec::settle::EveryHolder,
        bls: &common::bls::KeysBls,
        rosters: lists,
    }
}

/// The log chain after its block 1, which the votes vector's blocks and
/// ffgLog's block 2 build on: the anchor's registration records
/// (`genesis`), block 1's slot processing, which records the anchor's
/// root as Checkpoint[0], and block 1's mix. Epoch 0 has no other block,
/// so its mix ends epoch 0 and is the one the certificate vector proves as
/// seedMix(2); the draws of epochs 0 to 2 read it from RandaoMix[0].
fn after_b1(v: &Json, sched: &chain_tx::schedule::Schedule, lists: &Lists) -> chain_state::State {
    use chain_exec::typed::{self, RandaoMix, RandaoState};
    use chain_state::keys;
    use chain_state::state::StateWrite;
    let mut s = chain_state::State::new();
    for r in v["8"]["genesis"]["registrationRecords"].as_array().unwrap() {
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    let anchor = b32(&v["8"]["votes"]["vote"]["target"]["root"]);
    let b1 = cx(1, (0, anchor), sched, lists);
    assert_eq!(chain_exec::consensus::ffg::checkpoints(&mut s, &b1).unwrap(), vec![0]);
    // Block 1's mix is the running one and RandaoMix[0]'s; genesisMix stays
    // the anchor's, which epochs 0 and 1 draw from (8.2, 4.5).
    let mix = b32(&v["8"]["certificate"]["certificate"]["seedMix"]);
    let st = typed::get::<RandaoState, _>(&s, &keys::randao_state()).unwrap();
    typed::put(&mut s, &keys::randao_mix(0), &RandaoMix { mix }).unwrap();
    typed::put(&mut s, &keys::randao_state(), &RandaoState { mix, last_epoch: 0, oldest_epoch: 0, ..st }).unwrap();
    s
}

fn roster_of(r: &Json) -> chain_exec::typed::Roster {
    chain_exec::typed::Roster {
        roster_root: b32(&r["rosterRoot"]),
        top: b32(&r["top"]),
        keys: n(&r["keys"]) as u32,
        accounts: n(&r["accounts"]) as u32,
        w: n(&r["W"]),
        x: n(&r["X"]),
        f: r.get("F").map_or(0, n),
        flags: n(&r["flags"]) as u8,
    }
}

#[test]
fn the_past_the_seed_vector() {
    // 8.7 (stopFollowing, pastTheSeed): a view at lastEpoch 7 holds the
    // committees of epochs up to 8 for good. The vector's two items vote for
    // epoch 9's target, past that: as pieces they are not counted, with no
    // code, before a committee is read, and the outcome is no stop.
    use chain_exec::consensus::votes::{self, NotCounted};
    use chain_exec::typed::{self, RandaoState};
    use chain_state::keys;
    use chain_tx::consensus::{CommitteeAggregate, VoteItem};
    let v = vectors();
    let x = &v["8"]["stopFollowing"]["pastTheSeed"];
    let sched = log_sched(&v);
    let lists = Lists::of(&v["8"]["ffgLog"]["rosters"]);
    let mut s = after_b1(&v, &sched, &lists);
    let last = n(&x["lastEpoch"]);
    let st = typed::get::<RandaoState, _>(&s, &keys::randao_state()).unwrap();
    typed::put(&mut s, &keys::randao_state(), &RandaoState { last_epoch: last, ..st }).unwrap();
    let at = sched.slot_at_ms(sched.slot_start_ms(0).unwrap() + (last + 1) * 2 * 21_600_000).unwrap();
    let c = cx(at, (at - 1, [0; 32]), &sched, &lists);
    let items: Vec<VoteItem> =
        x["items"].as_array().unwrap().iter().map(|i| VoteItem::decode(&bytes(i)).unwrap()).collect();
    assert_eq!(items.len(), 2);
    for it in &items {
        assert_eq!(it.vote.target.epoch, n(&x["target"]["epoch"]));
        assert_eq!(sched.epoch(it.vote.slot), Some(last + 2));
        assert_eq!(votes::lookahead(&s, &c, it.vote.slot), Ok(false));
        let piece = CommitteeAggregate { vote: it.vote, committee: 0, counts: vec![1], signature: it.signature };
        assert_eq!(votes::check_piece(&s, &c, &piece).unwrap(), Err(NotCounted::PastTheSeed));
    }
    assert_eq!(x["stop"], false);
    // Epoch 8, lastEpoch + 1, is within it.
    assert_eq!(votes::lookahead(&s, &c, items[0].vote.slot - 2), Ok(true));
}

#[test]
fn the_piece_vectors_check_alike_at_target() {
    // 8.8: `check_piece_at_target` is `check_piece`
    // but for 8.7's bound on the epoch, which only the targetState case
    // reaches (spec_worlds, the_target_state_vector). On every other piece
    // case the two agree: stopFollowing's four pieces, a committee each of
    // slots 2 and 3, each counted with its members; and each refusal of
    // `votes` that covers one committee, as a piece, refused alike.
    // pastTheSeed's are the bound's own, counted by neither as the head
    // sees them (the_past_the_seed_vector).
    use chain_exec::consensus::votes::{self, NotCounted};
    use chain_tx::consensus::{CommitteeAggregate, VoteItem};
    let v = vectors();
    let sched = log_sched(&v);
    let lists = Lists::of(&v["8"]["ffgLog"]["rosters"]);
    let s = after_b1(&v, &sched, &lists);
    let b1 = (1, b32(&v["8"]["ffgLog"]["log"][0]["root"]));
    let c = cx(4, b1, &sched, &lists);
    let as_piece = |it: &VoteItem| {
        assert_eq!(it.committees.count_ones(), 1, "one committee");
        CommitteeAggregate {
            vote: it.vote,
            committee: it.committees.trailing_zeros() as u16,
            counts: it.counts.iter().map(|&n| n as u8).collect(),
            signature: it.signature,
        }
    };
    let decode = |x: &Json| -> Vec<VoteItem> {
        x.as_array().unwrap().iter().map(|i| VoteItem::decode(&bytes(i)).unwrap()).collect()
    };
    let pieces = decode(&v["8"]["stopFollowing"]["pieces"]["items"]);
    assert_eq!(pieces.len(), 4);
    for it in &pieces {
        let piece = as_piece(it);
        let members = committees::of_slot(&s, &c, it.vote.slot).unwrap().members[usize::from(piece.committee)].clone();
        let head = votes::check_piece(&s, &c, &piece).unwrap();
        assert_eq!(head, Ok(members.into_iter().zip(piece.counts.iter().copied()).collect()));
        assert_eq!(votes::check_piece_at_target(&s, &c, &piece).unwrap(), head, "slot {}", it.vote.slot);
    }
    let mut refused = 0;
    for r in v["8"]["votes"]["refusals"].as_array().unwrap() {
        let it = decode(&r["items"]).pop().unwrap();
        if it.committees.count_ones() != 1 {
            continue;
        }
        let piece = as_piece(&it);
        let at = cx(n(&r["atSlot"]), b1, &sched, &lists);
        let head = votes::check_piece(&s, &at, &piece);
        let name = r["name"].as_str().unwrap();
        if votes::lookahead(&s, &at, it.vote.slot) == Ok(true) {
            assert_eq!(votes::check_piece_at_target(&s, &at, &piece), head, "{name}");
            refused += usize::from(matches!(head, Ok(Err(NotCounted::Refused(_)))));
        } else {
            assert_eq!(head, Ok(Err(NotCounted::PastTheSeed)), "{name}");
        }
    }
    assert_eq!(refused, 4, "the one-committee refusals, each refused alike");
}

/// Each VOTES item as fork choice reads it (`VotesRan.items`), against
/// the block's items: its vote, and the members of its covered committees
/// with a positive count, by keyId, in the order of its counts. Their
/// counted key sum, each key times its count, verifies the item's
/// signature through real BLS (keys::bls). Returns each item's sum.
fn ran_items_eq(
    s: &chain_state::State,
    c: &chain_exec::consensus::Cx8<'_>,
    lists: &Lists,
    items: &[chain_tx::consensus::VoteItem],
    ran: &chain_exec::consensus::votes::VotesRan,
    at: &str,
) -> Vec<[u8; 48]> {
    use ::keys::bls::{self, PublicKey, Signature};
    use chain_exec::consensus::{votes::RanItem, RosterLists};
    assert_eq!(ran.items.len(), items.len(), "{at}: the items");
    let mut sums = Vec::with_capacity(items.len());
    for (k, (it, got)) in items.iter().zip(&ran.items).enumerate() {
        let day = c.sched.cycle_day(it.vote.slot).unwrap() as u32;
        let members: Vec<u32> = committees::of_slot(s, c, it.vote.slot)
            .unwrap()
            .members
            .into_iter()
            .enumerate()
            .filter(|(j, _)| (it.committees >> j) & 1 == 1)
            .flat_map(|(_, m)| m)
            .collect();
        let signers: Vec<(u32, u16)> = members.into_iter().zip(it.counts.iter().copied()).filter(|x| x.1 > 0).collect();
        let keys = signers.iter().map(|x| lists.entry(day, x.0).unwrap().key_id).collect();
        assert_eq!(got, &RanItem { vote: it.vote, keys }, "{at}: item {k}");
        let points: Vec<PublicKey> = got
            .keys
            .iter()
            .map(|id| PublicKey::from_bytes(&lists.find(day, id).unwrap().unwrap().pubkey).unwrap())
            .collect();
        let counted: Vec<(&PublicKey, u16)> = points.iter().zip(signers.iter().map(|x| x.1)).collect();
        let sum = bls::key_sum(None, &counted).unwrap();
        let digest = it.vote.digest(&c.sched.rules_at(c.slot).unwrap().network_id);
        let sig = Signature::from_bytes(&it.signature).unwrap();
        assert!(bls::verify_sum(&digest, &sum, &sig), "{at}: item {k}, its signers' counted key sum");
        sums.push(sum);
    }
    sums
}

#[test]
fn the_votes_vectors() {
    // 8.3 on the log chain after block 1, signatures through real BLS
    // (keys::bls): the vote's 152 bytes and digest; slot 1's committees;
    // the block item over both, counts of 3 and 2 among them, and the
    // piece of committee 0, each verifying under the vector's counted key
    // sum and through execution's check; the 14 refusals; and lowBits'
    // Participation record. A vote for slot 0 is refused first, 0x0414
    // (draft A).
    use ::keys::bls::{PublicKey, Signature};
    use chain_exec::consensus::{committees, votes, RosterLists};
    use chain_exec::typed::{self, SettleCursorRecord};
    use chain_state::keys;
    use chain_tx::codes;
    use chain_tx::consensus::{CommitteeAggregate, VoteItem};
    let v = vectors();
    let x = &v["8"]["votes"];
    let sched = log_sched(&v);
    let lists = Lists::of(&v["8"]["ffgLog"]["rosters"]);
    let s0 = after_b1(&v, &sched, &lists);
    let nid = log_rules(&v).network_id;
    let b1 = (1, b32(&v["8"]["ffgLog"]["log"][0]["root"]));
    let at = |slot: u64| cx(slot, b1, &sched, &lists);

    let item = VoteItem::decode(&bytes(&x["itemBytes"])).unwrap();
    assert_eq!(item.vote.encode(), bytes(&x["voteBytes"]));
    let digest = item.vote.digest(&nid);
    assert_eq!(digest, b32(&x["digest"]));
    assert_eq!(item.counts, x["item"]["counts"].as_array().unwrap().iter().map(|c| n(c) as u16).collect::<Vec<_>>());
    let c = committees::of_slot(&s0, &at(2), 1).unwrap();
    let want: Vec<Vec<u32>> = x["committees"].as_array().unwrap().iter().map(list).collect();
    assert_eq!(c.members, want, "slot 1's committees on block 1's mix");

    // The counted key sums: each signature verifies under the vector's
    // sum, as keys::bls verifies one key.
    let sig = |b: &[u8; 96]| Signature::from_bytes(b).unwrap();
    let sum = PublicKey::from_bytes(&bytes(&x["countedKeySum"])).unwrap();
    assert!(sum.verify(&digest, &sig(&item.signature)));
    let piece = CommitteeAggregate::decode(&bytes(&x["pieceBytes"])).unwrap();
    assert_eq!(piece.encode().unwrap(), bytes(&x["pieceBytes"]));
    let psum = PublicKey::from_bytes(&bytes(&x["pieceKeySum"])).unwrap();
    assert!(psum.verify(&digest, &sig(&piece.signature)));
    assert!(!psum.verify(&digest, &sig(&item.signature)));

    // The piece through execution: committee 0's members and counts; on
    // its target's checkpoint state (8.8) alike, its epoch within the
    // lookahead.
    let got = votes::check_piece(&s0, &at(2), &piece).unwrap().unwrap();
    assert_eq!(got, c.members[0].iter().copied().zip(piece.counts.iter().copied()).collect::<Vec<_>>());
    assert_eq!(votes::check_piece_at_target(&s0, &at(2), &piece).unwrap(), Ok(got));

    // The item at slot 2: every member first included once, at its roster
    // weight (its target is Checkpoint[0]), for the previous target, its
    // source being prevJustified (0, zero).
    let mut s = s0.copy_full();
    let ran = votes::apply(&mut s, &at(2), std::slice::from_ref(&item), &mut Default::default()).unwrap().unwrap();
    let sums = ran_items_eq(&s0, &at(2), &lists, std::slice::from_ref(&item), &ran, "the item");
    assert_eq!(sums, vec![sum.to_bytes()], "the item's signers give the vector's counted key sum");
    let entries: Vec<_> = c.members.concat().iter().map(|&i| lists.entry(N0, i).unwrap()).collect();
    assert_eq!(
        ran.first.iter().map(|f| (f.slot, f.key_id, f.w)).collect::<Vec<_>>(),
        entries.iter().map(|e| (1, e.key_id, e.weight)).collect::<Vec<_>>()
    );
    assert!(ran.ffg.iter().all(|f| f.target == votes::Target::Previous));
    assert_eq!(ran.ffg.iter().map(|f| f.weight).sum::<u64>(), 561);

    // The refusals, each the block's first failing item.
    // draft B's fifteenth: a counted key sum at infinity, a key and its
    // negation in one committee with counts of 1 (0x2C0A, field 4).
    let refusals = x["refusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 15);
    for r in refusals {
        let name = r["name"].as_str().unwrap();
        let items: Vec<VoteItem> =
            r["items"].as_array().unwrap().iter().map(|i| VoteItem::decode(&bytes(i)).unwrap()).collect();
        let mut st = s0.copy_full();
        if name == "a vote for a day whose settle has started" {
            let k = keys::settle_cursor();
            let c = typed::get::<SettleCursorRecord, _>(&st, &k).unwrap();
            typed::put(&mut st, &k, &SettleCursorRecord { finished_day: N0, ..c }).unwrap();
        }
        let got = votes::apply(&mut st, &at(n(&r["atSlot"])), &items, &mut Default::default()).unwrap().unwrap_err();
        let code = n(&r["refusal"]["code"]) as u16;
        if name == "a vote for slot 0" {
            assert_eq!(code, codes::VOTE_SLOT_ZERO);
        }
        assert_eq!((got.reject.code, u64::from(got.reject.detail)), (code, n(&r["refusal"]["detail"])), "{name}");
        assert_eq!(usize::from(got.item), items.len() - 1, "{name}");
    }

    // lowBits: signers below roster index 8 alone still write
    // ceil(12 / 8) = 2 bytes, the second 0.
    let low = &x["lowBits"];
    let it = VoteItem::decode(&bytes(&low["item"])).unwrap();
    let mut st = s0.copy_full();
    let ran = votes::apply(&mut st, &at(2), std::slice::from_ref(&it), &mut Default::default()).unwrap().unwrap();
    // Its item names those four signers and no member counted 0.
    assert!(it.counts.contains(&0), "lowBits counts members 0");
    ran_items_eq(&s0, &at(2), &lists, std::slice::from_ref(&it), &ran, "lowBits");
    let mut named: Vec<u64> = ran.items[0]
        .keys
        .iter()
        .map(|k| u64::from((0..12).find(|&i| lists.entry(N0, i).unwrap().key_id == *k).unwrap()))
        .collect();
    named.sort_unstable();
    assert_eq!(named, low["signers"].as_array().unwrap().iter().map(n).collect::<Vec<_>>());
    let k = bytes(&low["stateKey"]);
    assert_eq!(k, keys::participation(0));
    assert_eq!(chain_state::state::StateView::get(&st, &k).unwrap(), Some(bytes(&low["valueBytes"])));
}

#[test]
fn the_ffg_log_to_block_6() {
    // 8.3 and 8.4 over ffgLog's blocks 2 to 6, each with every key's vote
    // for the slot before, through real BLS: each block's slot processing
    // (checkpoints, epoch processing, the fixes due, slot weights), then
    // its VOTES' first inclusions, FFG counts and Finality. The rosters are
    // the log's (their fixes are a later step). Every vote of these blocks is of
    // epochs 0 to 2, whose draws read RandaoMix[0], block 1's mix; from
    // block 7 the draws read the mixes of block reveals the log does not
    // give.
    use chain_exec::consensus::{ffg, slot, votes, RosterLists};
    use chain_exec::typed;
    use chain_state::keys;
    use chain_tx::consensus::VoteItem;
    let v = vectors();
    let f = &v["8"]["ffgLog"];
    let sched = log_sched(&v);
    let lists = Lists::of(&f["rosters"]);
    let mut s = after_b1(&v, &sched, &lists);
    let genesis = start_check(&v).seats;
    let log = f["log"].as_array().unwrap();
    let mut parent = (1, b32(&log[0]["root"]));
    let mut votes_seen = 0;
    let mut fixed = 0;
    for b in &log[1..=5] {
        let (slot, label) = (n(&b["slot"]), b["label"].as_str().unwrap());
        let c = cx(slot, parent, &sched, &lists);
        let before = typed::get::<ffg::Finality, _>(&s, &keys::finality()).unwrap();
        let prev = s.copy_full();
        let store = common::OneFork::new(&lists, &prev);
        let committed = slot::Committed::new(&prev, &store);
        // No entry of the log's schedule changes the currency: the height
        // names no switch.
        let sp =
            slot::run_with(&mut s, &c, &committed, &HeldLists::new(), &genesis, &[], slot::Later::FAST, slot).unwrap();
        let want: Vec<u64> = b["checkpoints"].as_array().unwrap().iter().map(n).collect();
        assert_eq!(sp.checkpoints, want, "{label}: checkpoints");
        let epochs = b["epochs"].as_array().unwrap();
        assert_eq!(sp.epochs.len(), epochs.len(), "{label}");
        for ((e, after), want) in sp.epochs.iter().zip(epochs) {
            assert_eq!(*e, n(&want["epoch"]), "{label}");
            if let Some(j) = want.get("justification") {
                assert_eq!(
                    (u64::from(after.bits), after.curr_justified, after.finalized),
                    (n(&j["bits"]), cp(&j["currJustified"]), cp(&j["finalized"])),
                    "{label}: epoch {e}"
                );
                // The weights the rule read, before step 2 moves them on:
                // one epoch processing a block here.
                let weights: Vec<u64> = j["weights"].as_array().unwrap().iter().map(n).collect();
                assert_eq!(weights, [before.prev_target_weight, before.curr_target_weight], "{label}: epoch {e}");
            }
        }
        // Each fix's record, list and work: the lists the replay reads are
        // the log's, so they must be the fixes'.
        let fixes = b.get("fixes").and_then(Json::as_array).cloned().unwrap_or_default();
        assert_eq!(sp.fixes.len(), fixes.len(), "{label}: fixes");
        for (got, want) in sp.fixes.iter().zip(&fixes) {
            let day = n(&want["day"]);
            assert_eq!(u64::from(got.day), day, "{label}");
            assert_eq!(got.record, roster_of(&want["record"]), "{label}: the roster of {day}");
            assert_eq!(got.work, n(&want["work"]), "{label}: the fix's work");
            let entries: Vec<_> =
                (0..lists.len(day as u32).unwrap()).map(|i| lists.entry(day as u32, i).unwrap()).collect();
            assert_eq!(got.entries, entries, "{label}: the list of {day}");
            fixed += 1;
        }
        let weights: Vec<(u64, u64)> =
            b["slotWeights"].as_array().unwrap().iter().map(|w| (n(&w[0]), n(&w[1]))).collect();
        // Slot 6's draw reads RandaoMix[1], a reveal's mix the log does
        // not give.
        if slot <= 5 {
            assert_eq!(sp.weights, weights, "{label}: slot weights");
        }
        let items: Vec<VoteItem> =
            b["items"].as_array().unwrap().iter().map(|i| VoteItem::decode(&bytes(i)).unwrap()).collect();
        let ran = votes::apply(&mut s, &c, &items, &mut Default::default()).unwrap().unwrap();
        ran_items_eq(&s, &c, &lists, &items, &ran, label);
        let first: Vec<(u64, B32, u64)> = b["firstIncluded"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (n(&x["slot"]), b32(&x["keyId"]), n(&x["w"])))
            .collect();
        assert_eq!(ran.first.iter().map(|f| (f.slot, f.key_id, f.w)).collect::<Vec<_>>(), first, "{label}");
        let ffgs: Vec<(String, B32, u64)> = b["ffgCounted"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (x[0].as_str().unwrap().to_string(), b32(&x[1]), n(&x[2])))
            .collect();
        let target = |t: votes::Target| match t {
            votes::Target::Current => "current",
            votes::Target::Previous => "previous",
        };
        assert_eq!(
            ran.ffg.iter().map(|x| (target(x.target).to_string(), x.key_id, x.weight)).collect::<Vec<_>>(),
            ffgs,
            "{label}"
        );
        assert_eq!(typed::get::<ffg::Finality, _>(&s, &keys::finality()).unwrap(), finality(&b["finality"]), "{label}");
        votes_seen += ran.first.len();
        parent = (slot, b32(&b["root"]));
    }
    assert_eq!(votes_seen, 30, "blocks 2 to 6 first include six keys each");
    assert_eq!(fixed, 2, "the fixes of N0 + 1 at block 2 and N0 + 2 at block 6");
}

#[test]
fn the_exclusion_moves() {
    // 8.5 and 5.7 (draft A's `exclusionMoves`): the exclusion follows the
    // wallets. A merge's wallet carries q's incident state to p: p takes
    // q's period, the later excludedUntilDay and the two latest incident
    // days of both. An unbinding carries the principal's to the wallet's
    // address account. Each giver keeps its own. The binding case, whose
    // incident is a fault's, waits for FAULTS.
    use chain_exec::bindings;
    use chain_exec::params::Block;
    use chain_exec::typed::{self, Incident, Principal};
    use chain_state::keys;
    let v = vectors();
    let x = &v["8"]["exclusionMoves"];
    let inc = |v: &Json| Incident {
        from_day: n(&v["fromDay"]) as u32,
        to_day: n(&v["toDay"]) as u32,
        step: n(&v["step"]) as u8,
        excluded_until_day: n(&v["excludedUntilDay"]) as u32,
        last_incident_day: n(&v["lastIncidentDay"]) as u32,
        prev_incident_day: n(&v["prevIncidentDay"]) as u32,
    };
    let get = |s: &chain_state::State, a: &B32| typed::get::<Incident, _>(s, &keys::incident(a)).unwrap();
    let person = |s: &mut chain_state::State, p: &B32| {
        let pr = Principal { kind: Principal::PERSON, status: Principal::ACTIVE, ..Principal::default() };
        typed::put(s, &keys::principal(p), &pr).unwrap();
    };
    let m = &x["merge"];
    let (p, q) = (b32(&m["p"]), b32(&m["q"]));
    let mut s = chain_state::State::new();
    person(&mut s, &p);
    person(&mut s, &q);
    bindings::bind(&mut s, &q, &[0x71; 20], 1, [0; 32], 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
    typed::put(&mut s, &keys::incident(&q), &inc(&m["qIncident"])).unwrap();
    typed::put(&mut s, &keys::incident(&p), &inc(&m["pBefore"])).unwrap();
    bindings::rule::start_merge(
        &mut s,
        &p,
        &q,
        20_770,
        Block { height: 2, time_ms: 0 },
        &chain_tx::ids::asset_fake6529(),
    )
    .unwrap();
    assert_eq!(get(&s, &p), inc(&m["pAfter"]), "p after the merge's start");
    assert_eq!(get(&s, &q), inc(&m["qIncident"]), "q keeps its own");
    let u = &x["unbinding"];
    let (p, a) = (b32(&u["principal"]), b32(&u["addressAccount"]));
    let w: [u8; 20] = bytes(&u["wallet"]).try_into().unwrap();
    assert_eq!(a, chain_tx::hash::address_word(&w));
    let mut s = chain_state::State::new();
    person(&mut s, &p);
    bindings::bind(&mut s, &p, &w, 1, [0; 32], 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
    bindings::bind(&mut s, &p, &[0x72; 20], 2, [0; 32], 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
    typed::put(&mut s, &keys::incident(&p), &inc(&u["incident"])).unwrap();
    bindings::unbind(&mut s, &p, &w, 0, &chain_exec::tdh::HeldLists::new()).unwrap();
    assert_eq!(get(&s, &a), inc(&u["incident"]), "the address account after the unbinding");
    assert_eq!(get(&s, &p), inc(&u["incident"]), "the principal keeps its own");
}

/// The genesis records alone: the anchor's state (`genesis`).
fn genesis_state(v: &Json) -> chain_state::State {
    use chain_state::state::StateWrite;
    let mut s = chain_state::State::new();
    for r in v["8"]["genesis"]["registrationRecords"].as_array().unwrap() {
        s.set(&bytes(&r["stateKey"]), bytes(&r["valueBytes"])).unwrap();
    }
    s
}

/// The anchor's roster list, day N0's.
fn genesis_lists(v: &Json) -> Lists {
    let entries = v["8"]["genesis"]["roster"]["entries"].clone();
    Lists::of(&serde_json::json!({ N0.to_string(): { "entries": entries } }))
}

/// Account `i` of the genesis file, an address account.
fn genesis_account(v: &Json, i: usize) -> B32 {
    let mut a = [0u8; 32];
    a[12..].copy_from_slice(&bytes(&v["8"]["genesis"]["accounts"][i]["wallet"]));
    a
}

fn exclude(s: &mut chain_state::State, a: &B32, until: u32) {
    use chain_exec::typed::{self, Incident};
    let k = chain_state::keys::incident(a);
    let rec = typed::get::<Incident, _>(&*s, &k).unwrap();
    typed::put(s, &k, &Incident { excluded_until_day: until, ..rec }).unwrap();
    // The hooks' stand-in (the reference's `refresh`).
    chain_exec::consensus::entries::refresh(s, &[*a]).unwrap();
}

#[test]
fn the_cap_vector() {
    // 8.1 step 3: an account's group is the first listing one of its
    // wallets, its flag the strongest there (cut over full over exempt);
    // eight parties under rule version 1's 19.99% from six parties; D97's
    // split inside a group, its unit left over to the lower account; the
    // exempt group counted in full; and a cluster's one seat (`cluster`).
    use chain_exec::consensus::cap::{self, Flag, Group};
    let v = vectors();
    let c = &v["8"]["cap"];
    let flag = |f: &Json| match f.as_str().unwrap() {
        "full" => Flag::Full,
        "cut" => Flag::Cut,
        "exempt" => Flag::Exempt,
        x => panic!("{x}"),
    };
    let addr = |w: &Json| -> [u8; 20] { bytes(w).try_into().unwrap() };
    let groups: Vec<Group> = c["groups"]
        .as_array()
        .unwrap()
        .iter()
        .map(|g| Group {
            name: g["name"].as_str().unwrap().to_string(),
            wallets: g["wallets"].as_array().unwrap().iter().map(|w| (addr(&w["wallet"]), flag(&w["flag"]))).collect(),
        })
        .collect();
    let accounts: Vec<(B32, u64, Vec<[u8; 20]>)> = c["accounts"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (b32(&a["account"]), n(&a["weight"]), a["wallets"].as_array().unwrap().iter().map(addr).collect()))
        .collect();
    let r = chain_tx::rules::Rules::with_later_ops([0; 32]);
    let (counted, inactive) = cap::cap_accounts(&accounts, &groups, r.cap_bps, r.cap_min_parties, &|a| *a);
    assert_eq!(inactive, c["capInactive"].as_bool().unwrap());
    for (a, want) in accounts.iter().zip(c["accounts"].as_array().unwrap()) {
        let g = cap::account_group(&a.2, &groups);
        let want_g =
            (!want["group"].is_null()).then(|| (n(&want["group"]["index"]) as usize, flag(&want["group"]["flag"])));
        assert_eq!(g, want_g, "the group of {:?}", want["account"]);
        assert_eq!(counted[&a.0], n(&want["counted"]), "the counted weight of {:?}", want["account"]);
    }
    // `cluster` (draft B's L2, at identity weight): six accounts of 100
    // with no leaf, each its own party, and the two address accounts k1
    // and k2 of one cluster of 201 (their own TDH 100 and 101), both
    // authorized, k2 later. Each stores the cluster's 201 (8.1's weight,
    // `weight::address_weight`); step 3's seat rule (`roster::cid_seats`)
    // counts the seat, k2, the latest authorization, at min(201, its
    // leaf's 201), and k1 0, left out. The cluster is one party, capped as
    // one; counted both, one party of 402, the cap holds the cluster to the
    // same total, split between the two.
    use chain_exec::consensus::roster::{cid_seats, Place, SeatIn};
    use chain_exec::tdh::{Lists, TdhLeaf};
    let cl = &c["cluster"];
    let cid = b32(&cl["cid"]);
    assert_eq!(cid, chain_tx::hash::keccak256(b"cap test cluster"));
    let rows = cl["accounts"].as_array().unwrap();
    let (solo, pair): (Vec<&Json>, Vec<&Json>) = rows.iter().partition(|a| a.get("authorizedMs").is_none());
    assert_eq!((solo.len(), pair.len()), (6, 2), "six accounts alone, a cluster of two");
    let wallet = |a: &Json| -> [u8; 20] { b32(&a["account"])[12..].try_into().unwrap() };
    let (k1, k2) = (b32(&pair[0]["account"]), b32(&pair[1]["account"]));
    let mut leaves: Vec<TdhLeaf> = [(pair[0], 100), (pair[1], 101)]
        .iter()
        .map(|(a, own)| TdhLeaf { wallet: wallet(a), cid, identity_tdh: 201, wallet_tdh: *own, wallet_count: 2 })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    let mut held = HeldLists::new();
    let day = held.insert_lists(N0, Lists { leaves, changes: vec![], pairs: vec![], actors: vec![] }).unwrap();
    let stored = |a: &Json| chain_exec::consensus::weight::address_weight(&held, &day, &wallet(a)).unwrap();
    let mut admitted: Vec<SeatIn> = solo
        .iter()
        .map(|a| SeatIn { account: b32(&a["account"]), weight: 100, authorized_ms: 0, place: Place::Identity })
        .collect();
    admitted.extend(pair.iter().map(|a| SeatIn {
        account: b32(&a["account"]),
        weight: stored(a),
        authorized_ms: n(&a["authorizedMs"]),
        place: Place::Cluster(cid, 201),
    }));
    let seat = cid_seats(&admitted);
    let party = |a: &B32| if *a == k1 || *a == k2 { cid } else { *a };
    let seated: Vec<(B32, u64, Vec<[u8; 20]>)> = seat.iter().map(|(a, x)| (*a, *x, Vec::new())).collect();
    let (counted, inactive) = cap::cap_accounts(&seated, &[], r.cap_bps, r.cap_min_parties, &party);
    let both_in: Vec<(B32, u64, Vec<[u8; 20]>)> = admitted.iter().map(|x| (x.account, x.weight, Vec::new())).collect();
    let (both, _) = cap::cap_accounts(&both_in, &[], r.cap_bps, r.cap_min_parties, &party);
    assert!(!inactive);
    for want in rows {
        let a = b32(&want["account"]);
        let x = admitted.iter().find(|x| x.account == a).unwrap();
        assert_eq!(
            (x.weight, party(&a), seat.get(&a).copied().unwrap_or(0), counted.get(&a).copied().unwrap_or(0)),
            (n(&want["stored"]), b32(&want["party"]), n(&want["seat"]), n(&want["counted"])),
            "{:?}: stored, party, seat and counted",
            want["account"]
        );
        if let Some(w) = want.get("countedWithBoth") {
            assert_eq!(both[&a], n(w), "{:?}: counted with both", want["account"]);
        }
    }
    assert_eq!((seat.get(&k1), seat.get(&k2)), (None, Some(&201)), "k2 the seat, the latest; k1 left out");
    assert!(counted[&k2] < 201 && both[&k1] + both[&k2] == counted[&k2], "the cluster capped as one party");
}

#[test]
fn the_kept_roster() {
    // 8.1 step 6: with every genesis account excluded, the fix of N0 + 1
    // keeps day N0's roster in force, its X, and flags KEPT.
    use chain_exec::consensus::roster;
    let v = vectors();
    let sched = log_sched(&v);
    let lists = genesis_lists(&v);
    let mut s = genesis_state(&v);
    for i in 0..7 {
        exclude(&mut s, &genesis_account(&v, i), N0 + 5);
    }
    let c = cx(2, (1, [0; 32]), &sched, &lists);
    let at = roster::FixAt::alone(&sched, N0 + 1, 2).unwrap();
    let got = roster::fix(&mut s, &c, &HeldLists::new(), at, &[]).unwrap();
    let k = &v["8"]["keptRoster"];
    assert_eq!(at.lease_ms, n(&k["leaseAtMs"]), "a fix outside a block leases at its own time");
    assert_eq!(got.record, roster_of(&k["record"]));
    assert_eq!(n(&k["sameEntriesAs"]), u64::from(N0));
    assert_eq!(got.entries, lists.0[&N0]);
}

#[test]
fn the_roster_retention() {
    // 8.1: the fixes of days N0 + 1 to N0 + 9 on the genesis roster, each at
    // 12:00 of the day before, with no vote. g6 and g7 are excluded from
    // the fix of N0 + 5 on: five parties, the cap inactive. Every lease
    // ends before the fix of N0 + 8, so it and the next keep the roster in
    // force, CAP_INACTIVE kept with KEPT. From the fix of N0 + 7 each fix
    // deletes the Roster records below D - faultWindowDays - 1.
    use chain_exec::consensus::roster;
    use chain_exec::typed::{self, RosterScan};
    let v = vectors();
    let rt = &v["8"]["retention"];
    let sched = log_sched(&v);
    let mut lists = genesis_lists(&v);
    let mut s = genesis_state(&v);
    let scan = |s: &chain_state::State| typed::get::<RosterScan, _>(s, &chain_state::keys::roster_scan()).unwrap();
    assert_eq!(u64::from(scan(&s).oldest_roster), n(&rt["anchorOldestRoster"]));
    let mut fixes = 0;
    for f in rt["fixes"].as_array().unwrap() {
        let (day, slot) = (n(&f["day"]) as u32, n(&f["atSlot"]));
        if day == N0 + 5 {
            for i in [5, 6] {
                exclude(&mut s, &genesis_account(&v, i), N0 + 30);
            }
        }
        let at = roster::FixAt::alone(&sched, day, slot).unwrap();
        assert_eq!(at.lease_ms, n(&f["leaseAtMs"]), "the fix of {day}: its lease time");
        let got = {
            let c = cx(slot, (slot - 1, [0; 32]), &sched, &lists);
            roster::fix(&mut s, &c, &HeldLists::new(), at, &[]).unwrap()
        };
        assert_eq!(got.record, roster_of(&f["record"]), "the fix of {day}");
        let sc = scan(&s);
        assert_eq!(
            (u64::from(sc.candidates), u64::from(sc.oldest_roster)),
            (n(&f["candidates"]), n(&f["oldestRoster"])),
            "the fix of {day}"
        );
        let held: Vec<u64> = (N0..=day)
            .filter(|d| chain_state::records::exists(&s, &chain_state::keys::roster(*d)).unwrap())
            .map(u64::from)
            .collect();
        let want: Vec<u64> = f["rosterDays"].as_array().unwrap().iter().map(n).collect();
        assert_eq!(held, want, "the fix of {day}: the Roster records kept");
        for d in &got.dropped {
            lists.0.remove(d);
        }
        lists.0.insert(day, got.entries);
        fixes += 1;
    }
    assert_eq!(fixes, 9);
}

/// An authorization as the vectors give it.
fn authorization(v: &Json) -> chain_tx::consensus::Authorization {
    chain_tx::consensus::decode_auth_item(&bytes(v)).unwrap()
}

/// TDH day N0 applied with `weights`, each wallet a cluster of its own.
fn tdh_day(s: &mut chain_state::State, weights: &[([u8; 20], u64)]) -> chain_exec::tdh::HeldLists {
    use chain_exec::tdh::{Lists, TdhLeaf};
    use chain_exec::typed::{self, Meta};
    let mut leaves: Vec<TdhLeaf> = weights
        .iter()
        .map(|(w, x)| {
            let mut c = b"cid".to_vec();
            c.extend_from_slice(w);
            TdhLeaf {
                wallet: *w,
                cid: chain_tx::hash::keccak256(&c),
                identity_tdh: *x,
                wallet_tdh: *x,
                wallet_count: 1,
            }
        })
        .collect();
    leaves.sort_by_key(|l| l.wallet);
    let mut held = HeldLists::new();
    let d = held.insert_lists(N0, Lists { leaves, changes: vec![], pairs: vec![], actors: vec![] }).unwrap();
    typed::put(s, &chain_state::keys::tdh_day(N0), &d.tdh_day()).unwrap();
    typed::put(s, &chain_state::keys::meta(), &Meta { tdh_cycle_current: N0 }).unwrap();
    held
}

/// The start check's token for the vectors' chain
/// (`auth::verify_genesis_grants`, its maker): a release whose genesis
/// files are 8.genesis's roster file alone, pinned by their root, under
/// the main family's registry domain, on the log chain's NETWORK_ID.
fn start_token(v: &Json) -> chain_exec::consensus::auth::VerifiedRegistryDomain {
    start_check(v).domain
}

/// `start_token`'s whole start check: the token and the genesis seats,
/// which slot processing takes.
fn start_check(v: &Json) -> chain_exec::consensus::auth::VerifiedGenesis {
    use chain_exec::consensus::auth;
    let roster = bytes(&v["8"]["genesis"]["rosterFile"]);
    let files = [("roster", &roster[..])];
    let pin = auth::GenesisPin::FilesRoot(chain_state::anchor::genesis_files_root(&files).unwrap());
    let main = chain_tx::consensus::registry_domain();
    auth::verify_genesis_grants(&files, &log_rules(v).network_id, &main, pin).unwrap()
}

#[test]
fn the_authorization_vector() {
    // 8.1 at the log chain's slot 1 on the genesis state with TDH day N0
    // applied: the authorization's item bytes, digest and possession
    // digests; applied, its account and weight, the keys it names, the
    // wallet's Receivable, and the registration records it writes, byte
    // for byte. Then each refusal that reads no state (checks 1 to 5),
    // signatures and proofs through real secp256k1 and BLS.
    use chain_exec::consensus::auth;
    use chain_exec::params::{Block, Env, Params};
    use chain_state::state::StateView;
    use chain_tx::consensus::{decode_auth_item, encode_auth_item, pop_digest, validator_key_id};
    let v = vectors();
    let x = &v["8"]["authorization"];
    let sched = log_sched(&v);
    let lists = genesis_lists(&v);
    let nid = log_rules(&v).network_id;
    let it = authorization(&x["itemBytes"]);
    let rd = start_token(&v);
    assert_eq!(encode_auth_item(&it).unwrap(), bytes(&x["itemBytes"]));
    assert_eq!(it.digest(&nid, rd.domain()), b32(&x["digest"]));
    for (k, p) in it.keys.iter().zip(x["pops"].as_array().unwrap()) {
        let kid = validator_key_id(&k.pubkey);
        assert_eq!(kid, b32(&p["keyId"]));
        assert_eq!(pop_digest(&nid, &kid, &it.wallet), b32(&p["digest"]));
    }
    let mut s0 = genesis_state(&v);
    let held = tdh_day(&mut s0, &[(it.wallet, 50)]);
    // The block's rule values are the log schedule's at slot 1.
    let params = Params::new(sched.rules_at(1).unwrap().clone());
    let env = Env {
        block: Block { height: 1, time_ms: sched.slot_start_ms(1).unwrap() },
        params: &params,
        tdh: &held,
        entry_ordinal: &chain_exec::EntryOrdinal::new(),
    };
    let c = cx(1, (0, [0; 32]), &sched, &lists);
    let mut o = chain_state::Overlay::new(&s0);
    let applied =
        auth::apply(&mut o, &c, &env, &rd, std::slice::from_ref(&it), &mut Default::default()).unwrap().unwrap();
    let a = &x["applied"];
    let list = |v: &Json| v.as_array().unwrap().iter().map(b32).collect::<Vec<_>>();
    assert_eq!(applied.len(), 1);
    let got = &applied[0];
    assert_eq!((got.account, got.weight), (b32(&a["account"]), n(&a["weight"])));
    assert_eq!(
        (got.named.clone(), got.dropped.clone(), got.deleted.clone()),
        (list(&a["named"]), list(&a["dropped"]), list(&a["deleted"]))
    );
    assert!(got.moved.is_empty() && a["moved"].as_array().unwrap().is_empty());
    assert_eq!(got.receivable.map(|w| w.to_vec()), Some(bytes(&a["receivable"])));
    // AUTH's state work (8.1): each record read and written once, the cap's
    // wallets, within the item's bound.
    let w = &a["work"];
    assert_eq!(
        (got.work.reads, got.work.writes, got.work.cap_wallets, got.work.ru),
        (n(&w["reads"]), n(&w["writes"]), n(&w["capWallets"]), n(&w["ru"])),
        "AUTH's work"
    );
    assert!(got.work.ru <= n(&w["bound"]));
    let written: std::collections::BTreeMap<Vec<u8>, Vec<u8>> =
        x["written"].as_array().unwrap().iter().map(|w| (bytes(&w["stateKey"]), bytes(&w["valueBytes"]))).collect();
    let changed: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = o
        .diff()
        .iter()
        .filter(|(k, _)| k[0] == 0x0C)
        .filter(|(k, v)| s0.get(k).unwrap() != **v)
        .map(|(k, v)| (k.clone(), v.clone().expect("no registration record deleted")))
        .collect();
    assert_eq!(changed, written, "the registration records written");
    // The refusals that read no state. Every refusal, those that read
    // state among them, runs in its world in spec_worlds.rs.
    let mut stateless = 0;
    for r in x["refusals"].as_array().unwrap() {
        let name = r["name"].as_str().unwrap();
        let want = &r["refusal"];
        if want.is_null()
            || !(0x0100..0x0300).contains(&n(&want["code"])) && !(0x2C10..=0x2C12).contains(&n(&want["code"]))
        {
            continue;
        }
        let item = bytes(&r["item"]);
        // No keys with no ValidatorAuth to revoke is check 7's 0x2C11, which
        // reads state: the stateful cases come later.
        if n(&want["code"]) == 0x2C11 && decode_auth_item(&item).is_ok_and(|it| it.keys.is_empty()) {
            continue;
        }
        let got = match decode_auth_item(&item) {
            Err(e) => e,
            Ok(it) => {
                let mut o = chain_state::Overlay::new(&s0);
                auth::apply(&mut o, &c, &env, &rd, &[it], &mut Default::default()).unwrap().unwrap_err().reject
            }
        };
        assert_eq!((u64::from(got.code), u64::from(got.detail)), (n(&want["code"]), n(&want["detail"])), "{name}");
        stateless += 1;
    }
    assert_eq!(stateless, 12, "the refusals of checks 1 to 5 and the kind");

    // P's authorization enrolling a limited key: the grant CAPABILITY_GRANT
    // writes under grantId H("6529.AuthGrant.v1", digest), its session key,
    // and AuthGrantSeen.
    use chain_exec::typed::{self, Capability, Principal, SessionKey};
    let lk = &x["limitedKey"];
    let itp = authorization(&lk["itemBytes"]);
    let p = itp.principal;
    let mut s = genesis_state(&v);
    let held = tdh_day(&mut s, &[(itp.wallet, 50)]);
    let pr =
        Principal { kind: Principal::PERSON, status: Principal::ACTIVE, created_height: 1, ..Principal::default() };
    typed::put(&mut s, &chain_state::keys::principal(&p), &pr).unwrap();
    chain_exec::bindings::bind(&mut s, &p, &itp.wallet, 1, [0; 32], 0, 1, &chain_tx::ids::asset_fake6529()).unwrap();
    let env = Env {
        block: Block { height: 1, time_ms: sched.slot_start_ms(1).unwrap() },
        params: &params,
        tdh: &held,
        entry_ordinal: &chain_exec::EntryOrdinal::new(),
    };
    let got = auth::apply(&mut s, &c, &env, &rd, std::slice::from_ref(&itp), &mut Default::default()).unwrap().unwrap();
    let gid = b32(&lk["grantId"]);
    assert_eq!((got[0].account, got[0].grant_id), (p, Some(gid)));
    assert_eq!(auth::grant_id(&itp.digest(&nid, rd.domain())), gid);
    let cap = typed::get::<Capability, _>(&s, &chain_state::keys::capability(&gid)).unwrap();
    let want = &lk["capability"];
    assert_eq!(
        (cap.version, cap.grantor, cap.grantee_kind, cap.grantee, cap.ops.clone()),
        (
            n(&want["version"]) as u32,
            b32(&want["grantor"]),
            n(&want["granteeKind"]) as u8,
            b32(&want["grantee"]),
            vec![258, 1793]
        )
    );
    assert_eq!(
        (cap.not_before, cap.expires_at, cap.accept_mode, cap.status, cap.created_height),
        (
            n(&want["notBefore"]),
            n(&want["expiresAt"]),
            n(&want["acceptMode"]) as u8,
            n(&want["status"]) as u8,
            n(&want["createdHeight"])
        )
    );
    assert_eq!(
        cap.budgets.iter().map(|b| (b.kind, b.limit, b.spent)).collect::<Vec<_>>(),
        vec![(1, 1_000, 0), (4, 10u128.pow(19), 0)]
    );
    let g = itp.limited_key.as_ref().unwrap();
    let sk = typed::get::<SessionKey, _>(&s, &chain_state::keys::session_key(&p, &g.grantee)).unwrap();
    let want = &lk["sessionKey"];
    assert_eq!(
        (sk.key_type, sk.public_key.clone(), sk.grant_id, sk.status, sk.added_height),
        (n(&want["keyType"]) as u8, bytes(&want["publicKey"]), gid, n(&want["status"]) as u8, n(&want["addedHeight"]))
    );
    assert!(chain_state::records::exists(&s, &chain_state::keys::auth_grant_seen(&gid)).unwrap());
}

fn validator_auth_of(v: &Json) -> chain_exec::typed::ValidatorAuth {
    chain_exec::typed::ValidatorAuth {
        auth_version: n(&v["authVersion"]),
        auth_day: n(&v["authDay"]) as u32,
        wallet: bytes(&v["wallet"]).try_into().unwrap(),
        machine_group: b32(&v["machineGroup"]),
        keys: n(&v["keys"]) as u8,
        listed: n(&v["listed"]) as u8,
        candidate_at: n(&v["candidateAt"]) as u32,
        weight: n(&v["weight"]),
        weight_day: n(&v["weightDay"]) as u32,
        authorized_ms: n(&v["authorizedMs"]),
        last_vote_ms: n(&v["lastVoteMs"]),
    }
}

fn key_auth_of(v: &Json) -> chain_exec::typed::KeyAuth {
    chain_exec::typed::KeyAuth {
        account: b32(&v["account"]),
        pubkey: chain_exec::typed::BlsKey(bytes(&v["pubkey"]).try_into().unwrap()),
        share: n(&v["share"]) as u16,
        status: n(&v["status"]) as u8,
        changed_day: n(&v["changedDay"]) as u32,
        index: n(&v["index"]) as u8,
    }
}

#[test]
fn the_merge_ends_the_authorization() {
    // 8.1, 5.7 (`mergeEnds`): a merge's step 3 ends the merged account's
    // authorization. Each key it names becomes DROPPED on the block's day,
    // and it leaves the candidate list, its ValidatorAuth staying. The
    // account is the list's last of eight here.
    use chain_exec::consensus::auth;
    use chain_exec::typed::{self, CandidateAt, KeyAuth, KeyAuthAt, RosterScan};
    use chain_state::keys;
    let v = vectors();
    let m = &v["8"]["mergeEnds"];
    let p = b32(&m["account"]);
    let before = validator_auth_of(&m["before"]["validatorAuth"]);
    let n_before = n(&m["before"]["candidates"]) as u32;
    let mut s = chain_state::State::new();
    for i in 0..n_before - 1 {
        let a = [i as u8 + 1; 32];
        typed::put(&mut s, &keys::candidate_at(i), &CandidateAt { account: a, ..Default::default() }).unwrap();
        let va = typed::ValidatorAuth { keys: 1, candidate_at: i + 1, ..Default::default() };
        typed::put(&mut s, &keys::validator_auth(&a), &va).unwrap();
    }
    typed::put(&mut s, &keys::candidate_at(n_before - 1), &CandidateAt { account: p, ..Default::default() }).unwrap();
    typed::put(&mut s, &keys::validator_auth(&p), &before).unwrap();
    typed::put(&mut s, &keys::roster_scan(), &RosterScan { candidates: n_before, ..Default::default() }).unwrap();
    let after: Vec<KeyAuth> = m["after"]["keyAuth"].as_array().unwrap().iter().map(key_auth_of).collect();
    for (i, k) in after.iter().enumerate() {
        let kid = chain_tx::consensus::validator_key_id(&k.pubkey.0);
        typed::put(&mut s, &keys::key_auth_at(&p, i as u8), &KeyAuthAt { key_id: kid }).unwrap();
        let named = KeyAuth { status: KeyAuth::NAMED, changed_day: before.auth_day, ..k.clone() };
        typed::put(&mut s, &keys::key_auth(&kid), &named).unwrap();
    }
    // The hooks' stand-in for the records written above: p's entry and
    // AccountKeys from their inputs (the reference's `refresh`).
    chain_exec::consensus::entries::refresh(&mut s, &[p]).unwrap();
    let dropped = auth::end_authorization(&mut s, &p, N0 + 1).unwrap();
    // 8.1's hook: p names no key now, so its AccountKeys goes.
    assert!(!chain_state::records::exists(&s, &keys::account_keys(&p)).unwrap());
    let mut want: Vec<B32> = m["dropped"].as_array().unwrap().iter().map(b32).collect();
    let mut got = dropped.clone();
    want.sort();
    got.sort();
    assert_eq!(got, want);
    assert_eq!(
        typed::get::<typed::ValidatorAuth, _>(&s, &keys::validator_auth(&p)).unwrap(),
        validator_auth_of(&m["after"]["validatorAuth"])
    );
    for k in &after {
        let kid = chain_tx::consensus::validator_key_id(&k.pubkey.0);
        assert_eq!(&typed::get::<KeyAuth, _>(&s, &keys::key_auth(&kid)).unwrap(), k);
    }
    let sc = typed::get::<RosterScan, _>(&s, &keys::roster_scan()).unwrap();
    assert_eq!(u64::from(sc.candidates), n(&m["after"]["candidates"]));
}

fn incident_of(v: &Json) -> chain_exec::typed::Incident {
    chain_exec::typed::Incident {
        from_day: n(&v["fromDay"]) as u32,
        to_day: n(&v["toDay"]) as u32,
        step: n(&v["step"]) as u8,
        excluded_until_day: n(&v["excludedUntilDay"]) as u32,
        last_incident_day: n(&v["lastIncidentDay"]) as u32,
        prev_incident_day: n(&v["prevIncidentDay"]) as u32,
    }
}

/// The log chain the fault vectors build on: block 1's state, and the
/// roster of N0 + 1 its block 2 fixes (the log's).
fn fault_state(v: &Json) -> (chain_state::State, chain_tx::schedule::Schedule, Lists) {
    use chain_exec::typed;
    let sched = log_sched(v);
    let lists = Lists::of(&v["8"]["ffgLog"]["rosters"]);
    let mut s = after_b1(v, &sched, &lists);
    let r = &v["8"]["ffgLog"]["rosters"]["20770"]["record"];
    typed::put(&mut s, &chain_state::keys::roster(N0 + 1), &roster_of(r)).unwrap();
    (s, sched, lists)
}

/// A block at `slot` after one at `slot - 1`.
fn at<'a>(slot: u64, sc: &'a chain_tx::schedule::Schedule, lists: &'a Lists) -> chain_exec::consensus::Cx8<'a> {
    cx(slot, (slot - 1, [0; 32]), sc, lists)
}

/// The log schedule with `faultExclusionFrom` set.
fn sched_c11(v: &Json, from: u8) -> chain_tx::schedule::Schedule {
    use chain_tx::schedule::{Entry, Schedule};
    let mut rules = log_rules(v);
    rules.fault_exclusion_from = from;
    let t0 = n(&v["8"]["gapLog"]["schedule"][0]["activationTimeMs"]);
    Schedule::new_l(vec![Entry::new(1, rules.params(), 0, t0)], rules.network_id)
}

fn done_json(d: &chain_exec::consensus::faults::IncidentDone) -> (B32, u64, bool, u64, u64) {
    (d.account, u64::from(d.step), d.excludes, u64::from(d.from_day), u64::from(d.to_day))
}

fn done_want(v: &Json) -> (B32, u64, bool, u64, u64) {
    (b32(&v["account"]), n(&v["step"]), v["excludes"].as_bool().unwrap_or(true), n(&v["fromDay"]), n(&v["toDay"]))
}

#[test]
fn the_fault_vectors() {
    // 8.5 on the log chain at block 4 (day N0 + 1): a double proposal and
    // the 29 refusals of kinds 1, 2 and 5, signatures through real BLS; the
    // double vote's records are `the_double_vote_vectors`'.
    use chain_exec::consensus::faults;
    use chain_tx::consensus::decode_fault_item;
    let v = vectors();
    let f = &v["8"]["faults"];
    let (s0, sched, lists) = fault_state(&v);
    // A double proposal.
    let dp = &f["doubleProposal"];
    let pe = decode_fault_item(&bytes(&dp["evidence"])).unwrap();
    let mut s = s0.copy_full();
    let got = faults::apply(&mut s, &at(4, &sched, &lists), std::slice::from_ref(&pe)).unwrap().unwrap().faults();
    let a = &dp["applied"];
    assert_eq!(
        (got[0].key_id, got[0].slots.clone()),
        (b32(&a["keyId"]), a["slots"].as_array().unwrap().iter().map(n).collect::<Vec<_>>())
    );
    assert_eq!(
        got[0].incidents.iter().map(done_json).collect::<Vec<_>>(),
        a["incidents"].as_array().unwrap().iter().map(done_want).collect::<Vec<_>>()
    );
    assert_eq!(got[0].work, n(&a["work"]), "the double proposal's work");
    assert!(got[0].fault_days.is_empty(), "a proposal fault weighs nothing");
    // The refusals, 29: the descriptions' (0x2C08 with the
    // entry's place), a foreign key no kind 3 registered among them. F3's
    // [15] and F2's [16] first register a roster key of the vote's day by
    // their kind-3 item (`registration`) at slot 4, then name it as foreign
    // at slot 5 (`the_roster_keys_named_as_foreign`).
    let refusals = f["refusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 29);
    let mut registered = Vec::new();
    for (i, r) in refusals.iter().enumerate() {
        let name = r["name"].as_str().unwrap();
        let raw = bytes(&r["evidence"]);
        let got = match decode_fault_item(&raw) {
            Err(e) => e,
            Ok(e) => {
                let mut s = s0.copy_full();
                if let Some(reg) = r.get("registration") {
                    let reg = decode_fault_item(&bytes(reg)).unwrap();
                    faults::apply(&mut s, &at(4, &sched, &lists), &[reg]).unwrap().unwrap();
                    registered.push(i);
                }
                faults::apply(&mut s, &at(n(&r["atSlot"]), &sched, &lists), &[e]).unwrap().unwrap_err().reject
            }
        };
        assert_eq!(
            (u64::from(got.code), u64::from(got.detail)),
            (n(&r["refusal"]["code"]), n(&r["refusal"]["detail"])),
            "{name}"
        );
    }
    assert_eq!(registered, [15, 16], "the two cases with a registration");
}

#[test]
fn the_roster_keys_named_as_foreign() {
    // F3 and F2 (the reference, 8.5's check 2): refusals [15] and
    // [16], each a roster key of the vote's day that a kind-3 item at slot
    // 4 registers (`registration`) and a's description names as foreign at
    // slot 5. Each fails 0x2C08 at its place (`the_fault_vectors`). Here,
    // what that check alone stops, the reference's FOREIGN_OFF_ROSTER
    // mutation: a's signature is bls-signatures.json's aggregate of its
    // vote's digest over the keys its description counts, the roster key
    // among them as foreign, and verifies under them through real BLS, so
    // without the check the evidence proves K. In [16] the key is K, by
    // its bit and as foreign: it counts 2 and takes two of a slot's seats.
    use chain_exec::consensus::{Bls, Counted, RosterLists};
    use chain_tx::consensus::{decode_fault_item, participates, validator_key_id, Evidence};
    use std::collections::BTreeMap;
    let v = vectors();
    let path = format!("{}/../chain-tx/vectors/spec/bls-signatures.json", env!("CARGO_MANIFEST_DIR"));
    let bls: Json = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let test_key = |i: &Json| -> [u8; 48] { bytes(&bls["keys"][n(i) as usize]["pubkey"]).try_into().unwrap() };
    let (_, sched, lists) = fault_state(&v);
    let nid = log_rules(&v).network_id;
    let refusals = v["8"]["faults"]["refusals"].as_array().unwrap();
    let cases = [
        (15, "a roster key named as foreign", false),
        (16, "one roster key described twice, by its bit and as foreign", true),
    ];
    for (place, name, twice) in cases {
        let r = &refusals[place];
        assert_eq!(r["name"].as_str(), Some(name));
        assert_eq!(
            (n(&r["atSlot"]), n(&r["refusal"]["code"]), n(&r["refusal"]["detail"])),
            (5, 0x2C08, 0x0002_0001),
            "{name}: 0x2C08, field 2, place 1"
        );
        assert_eq!(r["mutation"]["switch"].as_str(), Some("FOREIGN_OFF_ROSTER"), "{name}");
        let Ok(Evidence::Votes { key_id, a, .. }) = decode_fault_item(&bytes(&r["evidence"])) else {
            panic!("{name}: kind 1")
        };
        let Ok(Evidence::Keys(reg)) = decode_fault_item(&bytes(&r["registration"])) else { panic!("{name}: kind 3") };
        let [reg] = &reg[..] else { panic!("{name}: one key registered") };
        // The key registered is on the roster list of the vote's day, and
        // a's description names it as foreign, alone.
        let day = sched.cycle_day(a.vote.slot).unwrap() as u32;
        let kid = validator_key_id(&reg.pubkey);
        let entry = lists.find(day, &kid).unwrap().unwrap_or_else(|| panic!("{name}: a roster key of the vote's day"));
        assert_eq!(entry.pubkey, reg.pubkey, "{name}");
        assert_eq!(a.desc.foreign.iter().map(|x| (x.key_id, x.count)).collect::<Vec<_>>(), [(kid, 1)], "{name}");
        assert_eq!(key_id == kid, twice, "{name}: K itself in [16] alone");
        // The keys as 8.5's check 5 would count them: the bits' (and
        // above's) by index on that list, then the foreign one.
        let nk = lists.len(day).unwrap();
        let bits: Vec<u32> = (0..nk).filter(|i| participates(&a.desc.bits, *i)).collect();
        let count = |i: u32| a.desc.above.iter().find(|x| x.index == i).map_or(1, |x| x.count);
        let mut keys: Vec<([u8; 48], u16)> =
            bits.iter().map(|i| (lists.entry(day, *i).unwrap().pubkey, count(*i))).collect();
        keys.push((reg.pubkey, 1));
        let refs: Vec<(&[u8; 48], u16)> = keys.iter().map(|(k, c)| (k, *c)).collect();
        let digest = a.vote.digest(&nid);
        assert_eq!(common::bls::KeysBls.verify_counted(&digest, &refs, &a.signature), Counted::Verifies, "{name}");
        // ...the BLS file's aggregate over the same keys and counts.
        let agg = bls["aggregate"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| bytes(&g["signature"]) == a.signature)
            .unwrap_or_else(|| panic!("{name}: a's signature in bls-signatures.json"));
        assert_eq!(b32(&agg["digest"]), digest, "{name}");
        let summed = |pairs: &mut dyn Iterator<Item = ([u8; 48], u16)>| {
            let mut m: BTreeMap<[u8; 48], u16> = BTreeMap::new();
            for (k, c) in pairs {
                *m.entry(k).or_default() += c;
            }
            m
        };
        let file = summed(&mut agg["counts"].as_array().unwrap().iter().map(|c| (test_key(&c[0]), n(&c[1]) as u16)));
        let counted = summed(&mut keys.iter().copied());
        assert_eq!(file, counted, "{name}: the aggregate's keys, the description's");
        if twice {
            // F2's mutation figures: two seats, K's count 2.
            assert_eq!((bits.len() + a.desc.foreign.len(), counted[&reg.pubkey]), (2, 2), "{name}");
            assert_eq!((n(&r["mutation"]["seats"]), n(&r["mutation"]["countOfK"])), (2, 2), "{name}");
        }
    }
}

#[test]
fn the_double_vote_vectors() {
    // 8.5's double vote: its records, the same evidence again (0x2C03), the
    // ladder's steps from an account's history, and C11's options (b) and
    // (c), its evidence draft D's kind 1 with inline descriptions.
    use chain_exec::consensus::faults;
    use chain_exec::typed::{self, FaultDay, Incident, KeyAuth};
    use chain_state::keys;
    use chain_tx::consensus::decode_fault_item;
    let v = vectors();
    let f = &v["8"]["faults"];
    let (s0, sched, lists) = fault_state(&v);
    let acct = b32(&f["account"]);
    let ev = decode_fault_item(&bytes(&f["doubleVote"]["evidence"])).unwrap();
    let mut s = s0.copy_full();
    let got = faults::apply(&mut s, &at(4, &sched, &lists), std::slice::from_ref(&ev)).unwrap().unwrap().faults();
    let a = &f["doubleVote"]["applied"];
    assert_eq!(got[0].key_id, b32(&a["keyId"]));
    assert_eq!(got[0].slots, a["slots"].as_array().unwrap().iter().map(n).collect::<Vec<_>>());
    assert_eq!(
        got[0].incidents.iter().map(done_json).collect::<Vec<_>>(),
        a["incidents"].as_array().unwrap().iter().map(done_want).collect::<Vec<_>>()
    );
    assert_eq!(got[0].work, n(&a["work"]), "the double vote's work");
    assert_eq!(
        got[0].fault_days.iter().map(|d| u64::from(*d)).collect::<Vec<_>>(),
        a["faultDays"].as_array().unwrap().iter().map(n).collect::<Vec<_>>()
    );
    assert_eq!(
        typed::get::<Incident, _>(&s, &keys::incident(&acct)).unwrap(),
        incident_of(&f["doubleVote"]["incident"])
    );
    let fd = &f["doubleVote"]["faultDay"];
    let want = FaultDay { weight: n(&fd["weight"]), safety: n(&fd["safety"]) as u8, bits: bytes(&fd["bits"]) };
    assert_eq!(typed::get::<FaultDay, _>(&s, &keys::fault_day(N0)).unwrap(), want);
    // The same evidence again joins the incident.
    let again =
        faults::apply(&mut s.copy_full(), &at(5, &sched, &lists), std::slice::from_ref(&ev)).unwrap().unwrap_err();
    assert_eq!(u64::from(again.reject.code), n(&f["again"]["code"]));
    // A proposer trying it in a later block (`faults::try_item`) gets the
    // same refusal, and its block is left as it was.
    let c5 = at(5, &sched, &lists);
    let mut o = chain_state::Overlay::new(&s);
    let mut block = faults::FaultsBlock::new(&c5).unwrap();
    let refused = faults::try_item(&mut o, &c5, &mut block, &ev).unwrap().unwrap_err();
    assert_eq!(u64::from(refused.code), n(&f["again"]["code"]));
    assert!(o.diff().is_empty() && !block.staged_cited());
    // The ladder.
    let mut ladder = 0;
    for (name, c) in f["ladder"].as_object().unwrap() {
        let mut s = s0.copy_full();
        let (last, prev) = (n(&c["lastIncidentDay"]) as u32, n(&c["prevIncidentDay"]) as u32);
        let rec = Incident {
            from_day: last,
            to_day: last + 29,
            step: 1,
            excluded_until_day: last + 29,
            last_incident_day: last,
            prev_incident_day: prev,
        };
        typed::put(&mut s, &keys::incident(&acct), &rec).unwrap();
        let got = faults::apply(&mut s, &at(4, &sched, &lists), std::slice::from_ref(&ev)).unwrap().unwrap().faults();
        assert_eq!(done_json(&got[0].incidents[0]), done_want(&c["incident"]), "{name}");
        assert_eq!(typed::get::<Incident, _>(&s, &keys::incident(&acct)).unwrap(), incident_of(&c["record"]), "{name}");
        ladder += 1;
    }
    assert_eq!(ladder, 5);
    // C11's options (b) and (c).
    for (opt, from) in [("b", 0u8), ("c", 2)] {
        let c = &f["c11"][opt];
        assert_eq!(n(&c["faultExclusionFrom"]) as u8, from);
        let sc = sched_c11(&v, from);
        let mut s = s0.copy_full();
        let got = faults::apply(&mut s, &at(4, &sc, &lists), std::slice::from_ref(&ev)).unwrap().unwrap().faults();
        let a = &c["applied"];
        assert_eq!(
            got[0].incidents.iter().map(done_json).collect::<Vec<_>>(),
            a["incidents"].as_array().unwrap().iter().map(done_want).collect::<Vec<_>>(),
            "option {opt}"
        );
        assert_eq!(got[0].work, n(&a["work"]), "option {opt}: work");
        assert_eq!(got[0].barred, a.get("barred").and_then(Json::as_bool).unwrap_or(false), "option {opt}");
        assert_eq!(
            typed::get::<Incident, _>(&s, &keys::incident(&acct)).unwrap(),
            incident_of(&c["incident"]),
            "option {opt}"
        );
        let k = &c["keyAuth"];
        let want = KeyAuth {
            account: b32(&k["account"]),
            pubkey: typed::BlsKey(bytes(&k["pubkey"]).try_into().unwrap()),
            share: n(&k["share"]) as u16,
            status: n(&k["status"]) as u8,
            changed_day: n(&k["changedDay"]) as u32,
            index: n(&k["index"]) as u8,
        };
        assert_eq!(
            typed::get::<KeyAuth, _>(&s, &keys::key_auth(&got[0].key_id)).unwrap(),
            want,
            "option {opt}: KeyAuth"
        );
        let again =
            faults::apply(&mut s.copy_full(), &at(5, &sc, &lists), std::slice::from_ref(&ev)).unwrap().unwrap_err();
        assert_eq!(u64::from(again.reject.code), n(&c["again"]["code"]), "option {opt}: again");
    }
}

#[test]
fn block_headers_and_their_roots() {
    // 2.2, 2.3: section 2's blocks' headers decode through chain-tx's codec,
    // which FAULTS' proposal evidence reads, and their headerFieldsHash,
    // blockRoot and proposalDigest are the vectors'.
    use chain_tx::block::{proposal_digest, SignedBlockHeader as Header};
    let v = vectors();
    for name in ["block1", "block2", "block3"] {
        let b = &v["2"][name];
        let raw = bytes(&b["headerCe"]);
        let h = Header::decode(&raw).unwrap();
        assert_eq!(h.encode(), raw, "{name}");
        assert_eq!(h.slot, n(&b["header"]["slot"]), "{name}");
        assert_eq!(h.fields_hash(), b32(&b["headerFieldsHash"]), "{name}");
        assert_eq!(h.block_root(), b32(&b["blockRoot"]), "{name}");
        assert_eq!(proposal_digest(&h.network_id, h.slot, &h.block_root()), b32(&b["proposalDigest"]), "{name}");
        let mut longer = raw.clone();
        longer.push(0);
        assert!(Header::decode(&longer).is_err(), "{name}: a byte after it");
        assert!(Header::decode(&raw[..raw.len() - 1]).is_err(), "{name}: one short");
    }
}

#[test]
fn the_genesis_vector() {
    // 8.1, 4.7: the anchor applies the genesis file's authorizations,
    // signatures and proofs through real secp256k1 and BLS, with the file's
    // weights, then fixes the activation day's roster: its record and
    // list, and every registration record the anchor's tree holds, byte
    // for byte, and its root. The anchor's RANDAO records come first (4.5).
    use chain_exec::consensus::auth;
    use chain_exec::params::{Block, Env, Params};
    use chain_state::state::{StateView, StateWrite};
    let v = vectors();
    let g = &v["8"]["genesis"];
    let raw = bytes(&g["rosterFile"]);
    assert_eq!(chain_tx::hash::keccak256(&raw), b32(&g["rosterFileHash"]));
    let file = chain_tx::consensus::RosterFile::decode(&raw).unwrap();
    assert_eq!(file.encode().unwrap(), raw);
    let sched = log_sched(&v);
    let lists = Lists(std::collections::BTreeMap::new());
    let mut s = chain_state::State::new();
    for r in g["registrationRecords"].as_array().unwrap() {
        let k = bytes(&r["stateKey"]);
        if k[..2] == [0x0C, 0x10] || k[..2] == [0x0C, 0x11] {
            s.set(&k, bytes(&r["valueBytes"])).unwrap();
        }
    }
    let params = Params::with_later_ops();
    let held = chain_exec::tdh::HeldLists::new();
    let env = Env {
        block: Block { height: 0, time_ms: sched.slot_start_ms(0).unwrap() },
        params: &params,
        tdh: &held,
        entry_ordinal: &chain_exec::EntryOrdinal::new(),
    };
    let c = chain_exec::consensus::Cx8 {
        slot: 0,
        parent_slot: 0,
        parent_root: [0; 32],
        sched: &sched,
        names: &chain_exec::settle::EveryHolder,
        bls: &common::bls::KeysBls,
        rosters: &lists,
    };
    let main = chain_tx::consensus::registry_domain();
    let fixed = auth::anchor(&mut s, &c, &env, &file, &[], &main).unwrap().unwrap();
    let r = &g["roster"];
    assert_eq!(u64::from(fixed.day), n(&r["day"]));
    assert_eq!(fixed.record, roster_of(&r["record"]));
    assert_eq!(
        fixed.entries,
        Lists::of(&serde_json::json!({ N0.to_string(): { "entries": r["entries"].clone() } })).0[&N0]
    );
    let want: std::collections::BTreeMap<Vec<u8>, Vec<u8>> = g["registrationRecords"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (bytes(&r["stateKey"]), bytes(&r["valueBytes"])))
        .collect();
    for (k, val) in &want {
        assert_eq!(s.get(k).unwrap().as_ref(), Some(val), "the record at {}", chain_tx::hash::hex(k));
    }
    assert_eq!(s.len().1, want.len() as u64, "the registration tree holds only these");
    assert_eq!(s.roots().1, b32(&g["registrationRoot"]));
    for w in g["receivables"].as_array().unwrap() {
        let a: [u8; 20] = bytes(w).try_into().unwrap();
        assert!(chain_state::records::exists(&s, &chain_state::keys::receivable(&a)).unwrap());
    }
    // A file that breaks its rules, and an account whose proof fails.
    let mut twice = file.clone();
    twice.accounts.swap(0, 1);
    let mut s2 = chain_state::State::new();
    assert_eq!(
        auth::anchor(&mut s2, &c, &env, &twice, &[], &main).unwrap(),
        Err(auth::AnchorRefused::File { index: 1 })
    );
    let mut bad = file.clone();
    bad.accounts[2].auth.keys[0].pop[5] ^= 1;
    let got = auth::anchor(&mut chain_state::State::new(), &c, &env, &bad, &[], &main).unwrap();
    assert_eq!(
        got,
        Err(auth::AnchorRefused::Account {
            index: 2,
            reject: chain_tx::codes::Reject::field(chain_tx::codes::AUTH_POP, 7, 1)
        })
    );
}

#[test]
fn the_anchor_activity_vector() {
    // 8.1 (`anchorActivity`, draft E): a genesis account's ValidatorAuth has
    // lastVoteMs T0. Block 1 brings a joiner, first-day on N0 + 1, and an
    // identity Y that continues genesis account g7's address account. The
    // fix of N0 + 1 counts every anchor account active, X = W - F; the fix
    // of N0 + 2, with no vote between, counts none: X is 0, F 0.
    use chain_exec::consensus::roster;
    use chain_exec::typed::{self, ValidatorAuth};
    let v = vectors();
    let x = &v["8"]["anchorActivity"];
    let mut lists = genesis_lists(&v);
    let s = genesis_state(&v);
    let va = &x["genesisValidatorAuth"];
    let mut a = [0u8; 32];
    a[12..].copy_from_slice(&bytes(&va["wallet"]));
    assert_eq!(
        typed::get::<ValidatorAuth, _>(&s, &chain_state::keys::validator_auth(&a)).unwrap(),
        validator_auth_of(va)
    );
    // Block 1's AUTH items (a joiner, and an identity Y listing a genesis
    // account's key from the binding) are given by their outcome alone: the
    // fixes are checked from their lists. Each entry's `first` is the
    // first-day rule over the day before's list, and the record is its
    // list's: W the sum, F the first-day part, the root over both.
    for f in x["fixes"].as_array().unwrap() {
        let day = n(&f["day"]) as u32;
        let entries =
            Lists::of(&serde_json::json!({ day.to_string(): { "entries": f["entries"].clone() } })).0[&day].clone();
        let before: std::collections::BTreeSet<B32> = lists.0[&(day - 1)].iter().map(|e| e.account).collect();
        let joiner = b32(&x["block1"]["auth"][0]["account"]);
        for e in &entries {
            let carried = before.contains(&e.account);
            // Y continues g7's address account, active at the fix (8.1).
            let continues = !carried && e.account != joiner;
            assert_eq!(
                e.first,
                !carried && !continues,
                "{day}: the first-day flag of {}",
                chain_tx::hash::hex(&e.account)
            );
        }
        let leaves: Vec<(B32, u64)> = entries.iter().map(roster::leaf).collect();
        let (top, w) = roster::sum_top(&leaves).unwrap();
        let want = roster_of(&f["record"]);
        let fsum: u64 = entries.iter().filter(|e| e.first).map(|e| e.weight).sum();
        assert_eq!((w, fsum, top), (want.w, want.f, want.top), "the fix of {day}");
        assert_eq!(roster::root(day, entries.len() as u32, &top, w, want.x, want.f), want.roster_root, "{day}");
        lists.0.insert(day, entries);
    }
}

#[test]
fn the_unrealized_vector() {
    // 8.8: a block's unrealized pair is 8.4's epoch
    // processing step 1 as if the block's epoch E ended at its post-state,
    // each target weighed under its own epoch's day's roster, with the rule
    // values in force at E + 1's first slot. Its five cases: across a day
    // boundary, the same weights under one day's roster, across a schedule
    // entry that raises finality to 3/4 from day N0 + 2 and the same block
    // under one entry, and below epoch 2, the post-state's own pair.
    use chain_exec::consensus::{ffg, Cx8, NoBls, NoRosters};
    use chain_exec::typed::{self, Checkpoint, Roster};
    use chain_state::keys;
    use chain_tx::schedule::{Entry, Schedule};
    let v = vectors();
    let path = format!("{}/vectors/fork-choice/unrealized.json", env!("CARGO_MANIFEST_DIR"));
    let u: Json = serde_json::from_str(&common::exact(&std::fs::read_to_string(&path).unwrap())).unwrap();
    let one = log_sched(&v);
    let two = {
        let rules = log_rules(&v);
        let later = chain_tx::rules::Rules { finality_num: 3, finality_den: 4, ..rules.clone() };
        let t0 = n(&v["8"]["gapLog"]["schedule"][0]["activationTimeMs"]);
        let day_slots = 86_400_000 / u64::from(rules.slot_ms);
        Schedule::new_l(
            vec![
                Entry::new(1, rules.params(), 0, t0),
                Entry::new(1, later.params(), 2 * day_slots, t0 + 2 * 86_400_000),
            ],
            rules.network_id,
        )
    };
    let cases = u["unrealized"].as_array().unwrap();
    assert_eq!(cases.len(), 5);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let sched = match c["schedule"].as_str().unwrap() {
            "one entry" => &one,
            "finalityNum 3 and finalityDen 4 from day N0 + 2" => &two,
            other => panic!("a schedule the test lacks: {other}"),
        };
        let slot = n(&c["slot"]);
        assert_eq!(sched.epoch(slot), Some(n(&c["epoch"])), "{name}");
        let mut s = chain_state::State::new();
        typed::put(&mut s, &keys::finality(), &finality(&c["finality"])).unwrap();
        for x in c["checkpoints"].as_array().unwrap() {
            typed::put(&mut s, &keys::checkpoint(n(&x["epoch"])), &Checkpoint { root: b32(&x["root"]) }).unwrap();
        }
        for r in c["rosters"].as_array().unwrap() {
            // Assumption: F is 0 in every case, as draft A's Roster has no
            // F; fix8b's W - F replaces this.
            assert_eq!(n(&r["F"]), 0, "{name}");
            let rec = Roster { w: n(&r["W"]), x: n(&r["X"]), keys: 12, accounts: 7, ..Roster::default() };
            typed::put(&mut s, &keys::roster(n(&r["day"]) as u32), &rec).unwrap();
        }
        let cx = Cx8 {
            slot,
            parent_slot: slot - 1,
            parent_root: [0; 32],
            sched,
            names: &chain_exec::settle::EveryHolder,
            bls: &NoBls,
            rosters: &NoRosters,
        };
        let (j, f) = ffg::unrealized(&s, &cx, &b32(&c["blockRoot"])).unwrap();
        assert_eq!((j, f), (cp(&c["unrealizedJustified"]), cp(&c["unrealizedFinalized"])), "{name}");
    }
}

#[test]
fn a_signature_decodes_without_state() {
    // 1.2, for 2.8's copy check of a block's field 14: a vote vector's real
    // aggregate decodes; 96 bytes with the infinity flag and other bits
    // set, and 96 zero bytes, which lack the compression flag, do not.
    use chain_exec::consensus::Bls;
    let v = vectors();
    let item = v["8"]["votes"]["item"]["signature"].clone();
    let sig: [u8; 96] = bytes(&item).try_into().unwrap();
    let k = common::bls::KeysBls;
    assert!(k.decodes_signature(&sig));
    assert!(!k.decodes_signature(&[0xFF; 96]));
    assert!(!k.decodes_signature(&[0; 96]));
}

#[test]
fn the_boundaries_and_first_day_vectors() {
    // 8.1 (`boundaries`): step 5's activity test on both sides of the
    // window's edge, and with lastVoteMs 0 at a fix's time within the
    // window; the fix's record from its list, the leaf binding `first` and
    // the root F. (`firstDay`): an account back after a day off is
    // first-day, its weight F; a roster of first-day accounts alone has W -
    // F = 0, so no weight counts and nothing is justified.
    use chain_exec::consensus::{ffg, roster};
    let v = vectors();
    let b = &v["8"]["boundaries"];
    let window = n(&b["activeWindowMs"]);
    for t in b["xTest"].as_array().unwrap() {
        let got = roster::active(n(&t["lastVoteMs"]), n(&t["fixMs"]), window);
        assert_eq!(got, t["active"].as_bool().unwrap(), "{t}");
    }
    let day = N0 + 1;
    let list = Lists::of(&serde_json::json!({ day.to_string(): { "entries": b["entries"].clone() } })).0[&day].clone();
    let leaves: Vec<(B32, u64)> = list.iter().map(roster::leaf).collect();
    let (top, w) = roster::sum_top(&leaves).unwrap();
    let r = roster_of(&b["record"]);
    assert_eq!((top, w, r.f), (r.top, r.w, 0));
    assert_eq!(roster::root(day, list.len() as u32, &top, w, r.x, r.f), r.roster_root);
    let f = v["8"]["firstDay"].as_array().unwrap();
    let back = f.iter().find(|c| c["name"] == "an account back after a day off").unwrap();
    let d = n(&back["day"]) as u32;
    let entries =
        Lists::of(&serde_json::json!({ d.to_string(): { "entries": back["entries"].clone() } })).0[&d].clone();
    assert!(entries.iter().all(|e| e.first));
    assert_eq!(entries.iter().map(|e| e.weight).sum::<u64>(), n(&back["F"]));
    let only = f.iter().find(|c| c["name"] == "a roster of first-day accounts only").unwrap();
    let r = roster_of(&only["record"]);
    let wts = ffg::Weights { w: r.w, x: r.x, f: r.f };
    assert_eq!((wts.counted(), n(&only["countableWeight"])), (0, 0));
    let rules = log_rules(&v);
    assert_eq!(ffg::justified(0, wts, &rules), only["justifies"].as_bool().unwrap());
}

#[test]
fn the_period_writes_of_a_fault() {
    // 7.2's period writes (vector `periodWrites`), 8.5's part:
    // an incident a fault opens and a class-S raise, with o and u from the
    // case's SettleCursor (`faults::open_incident`, as FAULTS runs it). An
    // open period that still covers u joins the new one, gap and all; one
    // that ended before u is replaced; a raise runs from the later of o and
    // the last incident day; under option (c) with safetyExclusion 0, a
    // class-S fault opens at step 3 and excludes.
    use chain_exec::consensus::faults;
    use chain_exec::typed::{self, Incident, SettleCursorRecord};
    use chain_state::keys;
    let v = vectors();
    let cases = v["7"]["periodWrites"]["cases"].as_array().unwrap();
    let account = [0x42; 32];
    let mut ran = 0;
    for c in cases {
        let at = c["name"].as_str().unwrap();
        if !matches!(c["caller"].as_str(), Some("incident" | "raise")) {
            continue;
        }
        let b = &c["block"];
        let mut s = chain_state::State::new();
        let sc = &c["settleCursor"];
        let cur = SettleCursorRecord {
            finished_day: n(&sc["finishedDay"]) as u32,
            day: n(&sc["day"]) as u32,
            ..SettleCursorRecord::default()
        };
        typed::put(&mut s, &keys::settle_cursor(), &cur).unwrap();
        typed::put(&mut s, &keys::incident(&account), &incident_of(&c["before"])).unwrap();
        let rules = chain_tx::rules::Rules {
            fault_exclusion_from: n(&b["faultExclusionFrom"]) as u8,
            safety_exclusion: n(&b["safetyExclusion"]) as u8,
            ..chain_tx::rules::Rules::with_later_ops([0; 32])
        };
        let class_s = b["classS"].as_bool().unwrap();
        let done = faults::open_incident(
            &mut s,
            &rules,
            n(&b["day"]) as u32,
            &account,
            n(&b["latestMessageDay"]) as u32,
            class_s,
        )
        .unwrap();
        assert!(done.is_some(), "{at}: a write");
        assert_eq!(typed::get::<Incident, _>(&s, &keys::incident(&account)).unwrap(), incident_of(&c["after"]), "{at}");
        ran += 1;
    }
    assert_eq!(ran, 5);
}

#[test]
fn the_proposer_check_vector() {
    // 8.2, 2.8 step 2 (`proposerCheck`) at slot 1 on the genesis state,
    // through real BLS: the slot's proposer; header field 6 naming another
    // key, 0x2C0B; the proposer's reveal over epoch 0's RANDAO digest,
    // which verifies; and a reveal for the next epoch, one by another key
    // and one at infinity, each 0x2C0C RANDAO_REVEAL, detail header field 7.
    use chain_exec::consensus::{committees, randao};
    let v = vectors();
    let x = &v["8"]["proposerCheck"];
    let sched = log_sched(&v);
    let lists = genesis_lists(&v);
    let s = genesis_state(&v);
    let slot = n(&x["slot"]);
    let c = cx(slot, (0, [0; 32]), &sched, &lists);
    let p = committees::proposer(&s, &c, slot).unwrap();
    assert_eq!(p.key_id, b32(&x["proposer"]));
    let reveal = |v: &Json| -> [u8; 96] { bytes(v).try_into().unwrap() };
    let wrong = randao::check_header(&s, &c, &b32(&x["wrongKey"]), &reveal(&x["reveal"])).unwrap().unwrap_err();
    let code = |r: chain_tx::codes::Reject| (u64::from(r.code), u64::from(r.detail));
    let want = |r: &Json| (n(&r["code"]), n(&r["detail"]));
    assert_eq!(code(wrong.reject().unwrap()), want(&x["refusal"]));
    let got = randao::check_header(&s, &c, &p.key_id, &reveal(&x["reveal"])).unwrap().unwrap();
    assert_eq!(got.proposer, p);
    assert_eq!(randao::digest(&log_rules(&v).network_id, 0), b32(&x["revealDigest"]));
    let refusals = x["refusals"].as_array().unwrap();
    assert_eq!(refusals.len(), 3);
    for r in refusals {
        let name = r["name"].as_str().unwrap();
        let got = randao::check_header(&s, &c, &p.key_id, &reveal(&r["randaoReveal"])).unwrap().unwrap_err();
        assert_eq!(code(got.reject().unwrap()), want(&r["refusal"]), "{name}");
    }
}

/// The anchor of `file` at slot 0 of `sched` on a fresh state, with real
/// secp256k1 and BLS: its roster or its refusal, and the state it leaves.
fn anchor_fresh(
    sched: &chain_tx::schedule::Schedule,
    file: &chain_tx::consensus::RosterFile,
) -> (Result<chain_exec::consensus::roster::Fixed, chain_exec::consensus::auth::AnchorRefused>, chain_state::State) {
    use chain_exec::params::{Block, Env, Params};
    let lists = Lists(std::collections::BTreeMap::new());
    let params = Params::with_later_ops();
    let held = HeldLists::new();
    let env = Env {
        block: Block { height: 0, time_ms: sched.slot_start_ms(0).unwrap() },
        params: &params,
        tdh: &held,
        entry_ordinal: &chain_exec::EntryOrdinal::new(),
    };
    let c = chain_exec::consensus::Cx8 {
        slot: 0,
        parent_slot: 0,
        parent_root: [0; 32],
        sched,
        names: &chain_exec::settle::EveryHolder,
        bls: &common::bls::KeysBls,
        rosters: &lists,
    };
    let mut s = chain_state::State::new();
    let main = chain_tx::consensus::registry_domain();
    let got = chain_exec::consensus::auth::anchor(&mut s, &c, &env, file, &[], &main).unwrap();
    (got, s)
}

#[test]
fn the_genesis_grant_roster_vector() {
    // 8.1's RosterFile v2 (`genesisGrantRoster`): three
    // accounts, each its daily grant (P53 5.2) with daily pops (5.1), one
    // with two keys, through the anchor with real secp256k1 and BLS. Each
    // ValidatorAuth and KeyAuth record and the roster are the vector's.
    // Every refusal the tooling names, the anchor refuses too, at the
    // account the vector places it: by the file's own rules, check 1, the
    // keys' checks, check 4 or check 5. The mutation, the genuine file read
    // under the chain's digests (v1), fails at check 4.
    use chain_exec::consensus::auth::AnchorRefused;
    use chain_exec::typed::{self, KeyAuth, ValidatorAuth};
    use chain_state::keys;
    use chain_tx::codes::{self, Reject};
    use chain_tx::consensus::{RosterFile, ROSTER_AUTHORIZATIONS};
    let v = vectors();
    let g = &v["8"]["genesisGrantRoster"];
    let raw = bytes(&g["file"]);
    assert_eq!(raw[..4], [0x41, 0x16, 0, 2], "RosterFile v2");
    let file = RosterFile::decode(&raw).unwrap();
    assert_eq!(file.encode().unwrap(), raw);
    assert!(file.by_grants());
    assert_eq!(u64::from(file.tdh_day), n(&g["tdhDay"]));
    assert_eq!(file.tdh_day, N0 - 1);
    let accounts = g["accounts"].as_array().unwrap();
    assert_eq!(file.accounts.len(), accounts.len());
    for (ga, a) in file.accounts.iter().zip(accounts) {
        assert_eq!(ga.auth.wallet.to_vec(), bytes(&a["wallet"]));
        assert_eq!(ga.weight, n(&a["weight"]));
        let shares: Vec<u64> = a["keys"].as_array().unwrap().iter().map(|k| n(&k[1])).collect();
        assert_eq!(ga.auth.keys.iter().map(|k| u64::from(k.share)).collect::<Vec<_>>(), shares);
        assert_eq!(
            ga.auth.grant_digest(&chain_tx::consensus::registry_domain()),
            Ok(b32(&a["grantHash"])),
            "the account's grantHash"
        );
    }
    // The anchor, record by record.
    let sched = log_sched(&v);
    assert_eq!(sched.cycle_day(0), Some(u64::from(N0)));
    let (fixed, s) = anchor_fresh(&sched, &file);
    let fixed = fixed.expect("the genuine file seats every account");
    let x = &g["anchor"];
    assert_eq!(fixed.record, roster_of(&x["roster"]));
    assert_eq!(fixed.record.roster_root, b32(&x["rosterRoot"]));
    for r in x["validatorAuth"].as_array().unwrap() {
        let (a, w) = (b32(&r["account"]), &r["record"]);
        let want = ValidatorAuth {
            auth_version: n(&w["authVersion"]),
            auth_day: n(&w["authDay"]) as u32,
            wallet: bytes(&w["wallet"]).try_into().unwrap(),
            machine_group: b32(&w["machineGroup"]),
            keys: n(&w["keys"]) as u8,
            listed: n(&w["listed"]) as u8,
            candidate_at: n(&w["candidateAt"]) as u32,
            weight: n(&w["weight"]),
            weight_day: n(&w["weightDay"]) as u32,
            authorized_ms: n(&w["authorizedMs"]),
            last_vote_ms: n(&w["lastVoteMs"]),
        };
        let got = typed::get::<ValidatorAuth, _>(&s, &keys::validator_auth(&a)).unwrap();
        assert_eq!(got, want, "ValidatorAuth of {}", chain_tx::hash::hex(&a));
    }
    let key_auths = x["keyAuth"].as_array().unwrap();
    assert_eq!(key_auths.len(), 4);
    for r in key_auths {
        let (kid, w) = (b32(&r["keyId"]), &r["record"]);
        let want = KeyAuth {
            account: b32(&w["account"]),
            pubkey: typed::BlsKey(bytes(&w["pubkey"]).try_into().unwrap()),
            share: n(&w["share"]) as u16,
            status: n(&w["status"]) as u8,
            changed_day: n(&w["changedDay"]) as u32,
            index: n(&w["index"]) as u8,
        };
        let got = typed::get::<KeyAuth, _>(&s, &keys::key_auth(&kid)).unwrap();
        assert_eq!(got, want, "KeyAuth of {}", chain_tx::hash::hex(&kid));
    }
    // Every refusal the tooling names, by the anchor: our refusal, at the
    // account the vector places it (from 1).
    let file_rule = |index: usize| AnchorRefused::File { index };
    let account = |index: usize, code: u16, field: u32, item: u32| AnchorRefused::Account {
        index,
        reject: Reject::field(code, field, item),
    };
    let ours: Vec<(&str, AnchorRefused)> = vec![
        ("principal not zero", file_rule(1)),
        ("no keys", file_rule(1)),
        ("a limited key", file_rule(1)),
        ("machineGroup not zero", account(1, codes::FIELD_RULE, 6, 0)),
        ("accounts not ascending", file_rule(1)),
        ("weight 0", file_rule(1)),
        ("a key twice in an account", account(0, codes::AUTH_KEYS, 7, 2)),
        ("a key in two accounts", account(1, codes::KEY_NAMED, 7, 2)),
        ("a share outside 1 to 10,000", account(1, codes::AUTH_KEYS, 7, 1)),
        ("more keys than maxValidatorKeysPerAccount", account(0, codes::AUTH_KEYS, 7, 0)),
        ("a bad pubkey", account(1, codes::AUTH_KEYS, 7, 1)),
        ("a bad signature", account(1, codes::BAD_SIGNATURE, 9, 0)),
        ("a bad pop", account(1, codes::AUTH_POP, 7, 1)),
        ("a chain signature in a v2 file", account(1, codes::BAD_SIGNATURE, 9, 0)),
        ("a chain pop in a v2 file", account(1, codes::AUTH_POP, 7, 1)),
    ];
    let cases = g["refusals"].as_array().unwrap();
    assert_eq!(cases.len(), ours.len(), "15 named refusals");
    let mut differ = Vec::new();
    for (c, (name, want)) in cases.iter().zip(&ours) {
        assert_eq!(c["name"].as_str(), Some(*name));
        let f = RosterFile::decode(&bytes(&c["file"])).unwrap();
        assert!(f.by_grants(), "{name}");
        let place = n(&c["places"][0]);
        let sched = if c["refusal"] == "more keys than maxValidatorKeysPerAccount" {
            let mut r = log_rules(&v);
            r.max_validator_keys_per_account = 1;
            let t0 = sched.slot_start_ms(0).unwrap();
            chain_tx::schedule::Schedule::new_l(
                vec![chain_tx::schedule::Entry::new(1, r.params(), 0, t0)],
                r.network_id,
            )
        } else {
            log_sched(&v)
        };
        let got = anchor_fresh(&sched, &f).0.err();
        let index = match got {
            Some(AnchorRefused::File { index } | AnchorRefused::Account { index, .. }) => Some(index as u64 + 1),
            _ => None,
        };
        if got.as_ref() != Some(want) || index != Some(place) {
            differ.push(format!("{name}: got {got:?}, want {want:?} at place {place}"));
        }
    }
    assert!(differ.is_empty(), "{}", differ.join("\n"));
    // The mutation: the genuine file under the chain's digests.
    let as_v1 = RosterFile { version: ROSTER_AUTHORIZATIONS, ..file.clone() };
    assert_eq!(anchor_fresh(&sched, &as_v1).0.err(), Some(account(0, codes::BAD_SIGNATURE, 9, 0)));
    let m = &g["mutation"];
    assert_eq!((m["findings"][0][0].as_str(), n(&m["findings"][0][1])), (Some("a bad signature"), 1));
}
