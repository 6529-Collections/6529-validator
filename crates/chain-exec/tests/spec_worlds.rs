//! Section 8's outcome vectors (`vectors.json` "8"):
//! the vectors the spec makes by running a chain and giving what came
//! out. Each runs here on the same chain, built from the same inputs
//! through chain-exec's entry points (`common::world`, the reference's
//! `World` and `Fork`), and its outcome is compared with the vector's.
//! That the worlds are the spec's is checked on the way: the genesis
//! world's registration records byte for byte, each ffgLog block's root
//! and registration root, and every item and evidence the tests build,
//! byte for byte where the vector gives it.
//! - `earlyEpochs`, `closedDay`, `source` (both parts), `sharedBudget`;
//! - `privateFork`'s three coalitions and `probation`'s four cases, each
//!   fork's blocks, finalizations, justified epochs, rosters and Finality;
//! - `surround`, `crossFork` (both), `faultLag`, `keyDropLog` and the five
//!   `safety` logs, each fault's records and every raise unit;
//! - `keptNaming`, `scanClamp` and `firstDay` through roster::fix;
//! - `authorization`: all 35 refusals and acceptances in their worlds, the
//!   checks that read state among them, `listOrder`, and `authWork`'s
//!   eight worst shapes, each within 8.1's bound (`auth_work_bound_in`).
//!
//! An ignored test measures a 30-day gap in release (L3).

mod common;
#[path = "common/sweep.rs"]
mod sweep;
#[path = "common/world.rs"]
mod world;

use std::collections::BTreeMap;

use chain_tx::hash::{unhex32, B32};
use serde_json::Value as Json;
use sweep::{listed, sweep_rules, sweep_setup, sweep_to_end};
use world::*;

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

fn nid(v: &Json) -> B32 {
    b32(&v["1"]["network"]["validator2"]["networkId"])
}

/// The reference's account lists: (wallet label, keys, weight).
type Accounts = Vec<(String, Vec<(usize, u16)>, u64)>;

fn borrowed(a: &Accounts) -> Vec<GenesisAt<'_>> {
    a.iter().map(|(l, k, w)| (l.as_str(), k.clone(), *w)).collect()
}

fn firsts(b: &BlockOut) -> Vec<(u64, B32, u64)> {
    b.first.iter().map(|f| (f.slot, f.key_id, f.w)).collect()
}

fn want_firsts(v: &Json) -> Vec<(u64, B32, u64)> {
    v.as_array().unwrap().iter().map(|f| (n(&f["slot"]), b32(&f["keyId"]), n(&f["w"]))).collect()
}

/// The genesis world: GENESIS's seven accounts at the anchor, on the
/// logs' clock.
fn genesis() -> Accounts {
    vec![
        ("g1".into(), vec![(0, 1), (1, 1), (2, 2)], 1_000),
        ("g2".into(), vec![(3, 1), (4, 1)], 200),
        ("g3".into(), vec![(5, 1), (6, 3)], 150),
        ("g4".into(), vec![(7, 1)], 150),
        ("g5".into(), vec![(8, 1), (9, 1)], 100),
        ("g6".into(), vec![(10, 1)], 100),
        ("g7".into(), vec![(11, 1)], 100),
    ]
}

#[test]
fn the_world_is_the_vectors() {
    // The harness's anchor is the spec's: the genesis world's
    // registration records, byte for byte, and its roster.
    let v = vectors();
    let w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    let g = &v["8"]["genesis"];
    use chain_state::state::StateView;
    for r in g["registrationRecords"].as_array().unwrap() {
        let k = chain_tx::hash::unhex(r["stateKey"].as_str().unwrap()).unwrap();
        let want = chain_tx::hash::unhex(r["valueBytes"].as_str().unwrap()).unwrap();
        assert_eq!(w.s.get(&k).unwrap(), Some(want), "{}", r["stateKey"]);
    }
    let entries: Vec<B32> = g["roster"]["entries"].as_array().unwrap().iter().map(|e| b32(&e["keyId"])).collect();
    assert_eq!(w.rosters.0[&N0].iter().map(|e| e.key_id).collect::<Vec<_>>(), entries);
    assert_eq!(T0, n(&v["8"]["gapLog"]["schedule"][0]["activationTimeMs"]));
}

#[test]
fn the_target_state_vector() {
    // 8.8's network vote (the draft rules lines 52810-52820
    // at draft A), vector `targetState`, on the genesis world rebuilt: block 1
    // at 06:00 on N0 is epoch 2's checkpoint, no block at slots 2 to 4. Its
    // post-state advanced to slot 4, epoch 2's first, holds N0 + 1's roster
    // from the 12:00 fix. Slot 4's vote and item are the vector's. As one
    // piece a committee, signed by the test keys, `check_piece_at_target`
    // counts each on that checkpoint state, six signers in all, where
    // `check_piece` refuses them past the seed: the state's lastEpoch is 0 and
    // the vote's epoch 2 (8.7, lines 52456-52464). Against block
    // 1's own post-state the vote fails check 4, 0x2C07 VOTE_ROSTER. A seed
    // older than the mixes kept still does not count at the target.
    use chain_exec::consensus::votes::{self, NotCounted};
    use chain_exec::settle::EveryHolder;
    use chain_exec::typed::{self, RandaoState};
    use chain_tx::consensus::{ChainCheckpoint, CommitteeAggregate};
    let v = vectors();
    let x = &v["8"]["targetState"];
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    w.block(1, &[], &[], &[], "b1");
    let b1 = w.head.1;
    assert_eq!((w.head.0, b1), (n(&x["targetBlock"]["slot"]), b32(&x["targetBlock"]["root"])));
    let own = w.clone();
    let mut cs = w.clone();
    cs.advance(4);
    let days = |w: &World| w.rosters.0.keys().copied().map(u64::from).collect::<Vec<_>>();
    let want = |k: &str| x[k].as_array().unwrap().iter().map(n).collect::<Vec<_>>();
    assert_eq!((days(&cs), days(&own)), (want("checkpointStateRosters"), want("blockStateRosters")));
    let vote = cs.vote(4, b1, ChainCheckpoint { epoch: 0, root: [0; 32] }, b1);
    let vx = &x["vote"];
    assert_eq!(
        (vote.slot, vote.head, vote.target.epoch, vote.target.root, vote.roster_root),
        (
            n(&vx["slot"]),
            b32(&vx["head"]),
            n(&vx["target"]["epoch"]),
            b32(&vx["target"]["root"]),
            b32(&vx["rosterRoot"])
        )
    );
    let sc = cs.committees(4);
    let all: BTreeMap<u32, u16> = sc.members.concat().into_iter().map(|r| (r, 1)).collect();
    let item = cs.item(vote, &all, None);
    let ix = &x["item"];
    assert_eq!(item.committees, n(&ix["committees"]) as u16);
    assert_eq!(item.signature.to_vec(), chain_tx::hash::unhex(ix["signature"].as_str().unwrap()).unwrap());
    let digest = vote.digest(&cs.nid);
    let roster = &cs.rosters.0[&(N0 + 1)];
    let piece = |q: usize| {
        let sigs: Vec<blst::min_pk::Signature> =
            sc.members[q].iter().map(|r| cs.keys[cs.tk(&roster[*r as usize].key_id)].sign(&digest)).collect();
        let refs: Vec<&blst::min_pk::Signature> = sigs.iter().collect();
        let signature = blst::min_pk::AggregateSignature::aggregate(&refs, false).unwrap().to_signature().compress();
        CommitteeAggregate { vote, committee: q as u16, counts: vec![1; sc.members[q].len()], signature }
    };
    let c = cs.cx(4, &cs.rosters, &EveryHolder);
    let mut signers = 0;
    for q in 0..sc.members.len() {
        let p = piece(q);
        assert_eq!(votes::check_piece(&cs.s, &c, &p).unwrap(), Err(NotCounted::PastTheSeed), "committee {q}");
        let got = votes::check_piece_at_target(&cs.s, &c, &p).unwrap().unwrap();
        assert_eq!(got, sc.members[q].iter().map(|r| (*r, 1)).collect::<Vec<_>>(), "committee {q}");
        signers += got.len();
    }
    let cp = &x["checkpointState"];
    assert_eq!((cp["accepted"].as_bool(), 2, signers as u64), (Some(true), n(&cp["epoch"]), n(&cp["signers"])));
    // Block 1's own post-state: check 4, the vote's field.
    let o = own.cx(4, &own.rosters, &EveryHolder);
    let refused = votes::check_piece_at_target(&own.s, &o, &piece(0)).unwrap().unwrap_err();
    let NotCounted::Refused(r) = refused else { panic!("{refused:?}") };
    let bx = &x["blockState"];
    assert_eq!((u64::from(r.code), u64::from(r.detail)), (n(&bx["code"]), n(&bx["detail"])));
    // A seed older than the mixes the state keeps: RandaoMix[0] below an
    // oldestEpoch of 1.
    let mut old = cs.s.copy_full();
    let st = typed::get::<RandaoState, _>(&old, &chain_state::keys::randao_state()).unwrap();
    typed::put(&mut old, &chain_state::keys::randao_state(), &RandaoState { oldest_epoch: 1, ..st }).unwrap();
    assert_eq!(votes::check_piece_at_target(&old, &c, &piece(0)).unwrap(), Err(NotCounted::SeedNotKept));
}

#[test]
fn the_early_epochs_vector() {
    // 8.2: twelve accounts of one key, weights 100 + 7i; blocks 1 to 5,
    // each with every key's vote for the slots before. Slots 1 to 3's
    // W_s, from genesisMix, equal the weight of their votes.
    let v = vectors();
    let x = &v["8"]["earlyEpochs"];
    let acc: Accounts = (0..12).map(|i| (format!("ee{i}"), vec![(i, 1)], 100 + 7 * i as u64)).collect();
    let w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&acc));
    let st = chain_exec::typed::get::<chain_exec::typed::RandaoState, _>(&w.s, &chain_state::keys::randao_state());
    assert_eq!(st.unwrap().genesis_mix, b32(&x["genesisMix"]));
    let mut f = Fork::new(w, "ee-");
    f.run(1..6, None, None, &BTreeMap::new());
    for c in x["slots"].as_array().unwrap() {
        let s = n(&c["slot"]);
        let ws = f.blocks[&s].weights.iter().find(|w| w.0 == s).unwrap().1;
        let voted: u64 = f.blocks[&(s + 1)].first.iter().filter(|f| f.slot == s).map(|f| f.w).sum();
        assert_eq!((ws, voted), (n(&c["slotWeight"]), n(&c["votesWeight"])), "slot {s}");
    }
}

#[test]
fn the_closed_day_vector() {
    // 7.3, 0x0413: on the genesis world, blocks 1 to 3 with no votes; a
    // vote for slot 3 by every key of its committees in block 4 is
    // first-included, and refused once day N0's settle has started.
    let v = vectors();
    let x = &v["8"]["closedDay"];
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    w.block(1, &[], &[], &[], "c1");
    w.block(2, &[], &[], &[], "c2");
    let b3 = w.block(3, &[], &[], &[], "c3");
    let vote = w.vote(3, b3.root, chain_tx::consensus::ChainCheckpoint::default(), root("c2"));
    let all: BTreeMap<u32, u16> = {
        let cx = w.cx(4, &w.rosters, &chain_exec::settle::EveryHolder);
        let c = chain_exec::consensus::committees::of_slot(&w.s, &cx, 3).unwrap();
        c.members.concat().into_iter().map(|r| (r, 1)).collect()
    };
    let item = w.item(vote, &all, None);
    assert_eq!(chain_tx::hash::hex(&item.encode().unwrap()), x["item"].as_str().unwrap());
    let mut ok = w.clone();
    let b4 = ok.block(4, std::slice::from_ref(&item), &[], &[], "c4");
    assert_eq!(firsts(&b4), want_firsts(&x["accepted"]["firstIncluded"]));
    let mut closed = w.clone();
    let k = chain_state::keys::settle_cursor();
    let c = chain_exec::typed::get::<chain_exec::typed::SettleCursorRecord, _>(&closed.s, &k).unwrap();
    chain_exec::typed::put(&mut closed.s, &k, &chain_exec::typed::SettleCursorRecord { day: N0, ..c }).unwrap();
    let r = closed.try_block(4, &[item], &[], &[], "c4").unwrap_err().reject;
    assert_eq!((r.code, u64::from(r.detail)), (n(&x["closed"]["code"]) as u16, n(&x["closed"]["detail"])));
}

fn items_of(v: &Json) -> Vec<chain_tx::consensus::VoteItem> {
    v.as_array().unwrap().iter().map(|i| chain_tx::consensus::VoteItem::decode(&bytes(i)).unwrap()).collect()
}

fn bytes(v: &Json) -> Vec<u8> {
    chain_tx::hash::unhex(v.as_str().unwrap()).unwrap()
}

fn ffg_counts(b: &BlockOut) -> Vec<(String, B32, u64)> {
    use chain_exec::consensus::votes::Target;
    b.ffg
        .iter()
        .map(|c| ((if c.target == Target::Current { "current" } else { "previous" }).to_string(), c.key_id, c.weight))
        .collect()
}

fn want_ffg(v: &Json) -> Vec<(String, B32, u64)> {
    v.as_array().unwrap().iter().map(|c| (c[0].as_str().unwrap().to_string(), b32(&c[1]), n(&c[2]))).collect()
}

/// The FFG log's world (`ffgLog`): the genesis world and its twelve
/// blocks, each with the log's items. Each block's root and registration
/// root are the log's.
fn ffg_world(v: &Json) -> (World, BTreeMap<u64, BlockOut>) {
    let mut w = anchor_world(&log_rules(nid(v)), test_keys(), &borrowed(&genesis()));
    let mut heads = BTreeMap::new();
    for e in v["8"]["ffgLog"]["log"].as_array().unwrap() {
        let (slot, label) = (n(&e["slot"]), e["label"].as_str().unwrap());
        let b = w.block(slot, &items_of(&e["items"]), &[], &[], label);
        assert_eq!(b.root, b32(&e["root"]), "{label}");
        assert_eq!(w.s.roots().1, b32(&e["registrationRoot"]), "{label}: the registration root");
        assert_eq!(firsts(&b), want_firsts(&e["firstIncluded"]), "{label}");
        heads.insert(slot, b);
    }
    (w, heads)
}

#[test]
fn the_source_vectors() {
    // 8.3's source rule. In the FFG log's world, block 13 carries a key's
    // votes for slot 12: a stale source then the right one, the right one
    // alone, and another target. Then on 1-hour slots with
    // voteInclusionEpochs 3, a vote of epoch 1 included in epoch 3.
    use chain_exec::typed::{self, Participation, ValidatorAuth};
    use chain_state::keys;
    let v = vectors();
    let x = &v["8"]["source"]["sourceAndTarget"];
    let (w, heads) = ffg_world(&v);
    let fin = heads[&12].finality;
    assert_eq!((fin.curr_justified.epoch, fin.curr_justified.root), (3, b32(&x["justified"]["root"])));
    let r = n(&x["rosterIndex"]) as u32;
    let acct = w.rosters.0[&w.day(12)][r as usize].account;
    let last = |w: &World| typed::get::<ValidatorAuth, _>(&w.s, &keys::validator_auth(&acct)).unwrap().last_vote_ms;
    assert_eq!(last(&w), n(&x["lastVoteMsBefore"]));
    for c in x["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let mut wc = w.clone();
        let b = wc.block(13, &items_of(&c["items"]), &[], &[], "src13");
        assert_eq!(firsts(&b), want_firsts(&c["firstIncluded"]), "{name}");
        assert_eq!(ffg_counts(&b), want_ffg(&c["ffgCounted"]), "{name}");
        assert_eq!(last(&wc), n(&c["lastVoteMs"]), "{name}");
        let bits = typed::get::<Participation, _>(&wc.s, &keys::participation(6)).unwrap().bits;
        let bit = (bits[(r / 8) as usize] >> (r % 8)) & 1;
        assert_eq!(u64::from(bit), n(&c["participationBit"]), "{name}");
    }
    // The older epoch.
    let o = &v["8"]["source"]["olderEpoch"];
    let mut rules = hour_rules(nid(&v));
    rules.vote_inclusion_epochs = n(&o["voteInclusionEpochs"]) as u16;
    let acc: Accounts = (0..6).map(|i| (format!("os{i}"), vec![(i, 1)], 100)).collect();
    let mut f = Fork::new(anchor_world(&rules, test_keys(), &borrowed(&acc)), "os-");
    f.run(1..3, None, None, &BTreeMap::new());
    let kept = f.items(3, None);
    let b3 = f.w.block(3, &[], &[], &[], "os3");
    f.blocks.insert(3, b3);
    f.run(4..6, None, None, &BTreeMap::new());
    let late = f.w.block(6, &kept, &[], &[], "os6");
    let enc: Vec<String> = kept.iter().map(|i| chain_tx::hash::hex(&i.encode().unwrap())).collect();
    let want: Vec<String> = o["items"].as_array().unwrap().iter().map(|i| i.as_str().unwrap().to_string()).collect();
    assert_eq!(enc, want, "the kept votes");
    assert_eq!(firsts(&late), want_firsts(&o["firstIncluded"]));
    assert!(late.ffg.is_empty());
}

#[test]
fn the_shared_budget_vector() {
    // 5.1's one system budget: on the genesis world with every key
    // voting, TDH day N0 + 1 applied before block 6, which starts day N0's
    // settle. Its chunks and the roster scan share the settle's work and
    // 8,000 RU more: the scan reads two accounts at 4,000 each.
    let v = vectors();
    let x = &v["8"]["sharedBudget"];
    let mut f = Fork::new(anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis())), "sb-");
    f.run(1..6, None, None, &BTreeMap::new());
    let tdh: Vec<([u8; 20], u64)> = genesis().iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    f.w.tdh_day(N0 + 1, &tdh);
    let items = f.items(6, None);
    let mut probe = f.w.clone();
    probe.budget = Some(1_000_000_000);
    let p = probe.block(6, &items, &[], &[], "sb6");
    assert_eq!(p.system.roster.accounts.len(), 7);
    let settle = p.system.settle.chunks.work;
    let mut b = f.w.clone();
    b.budget = Some(settle + 8_000);
    let got = b.block(6, &items, &[], &[], "sb6");
    let w = &x["systemWork"];
    assert_eq!(settle + 8_000, n(&x["budget"]));
    assert_eq!(u64::from(got.system.settle.chunks.units), n(&x["settleUnits"]));
    assert_eq!(
        (
            got.system.sweep.work,
            got.system.settle.chunks.work,
            got.system.raise_work,
            got.system.bindings,
            got.system.merge,
            got.system.off_roster,
            got.system.roster.work
        ),
        (
            n(&w["sweep"]),
            n(&w["settle"]),
            n(&w["raise"]),
            n(&w["binding"]),
            n(&w["merge"]),
            n(&w["offRoster"]),
            n(&w["scan"])
        ),
        "the block's system work, step by step"
    );
    let want: Vec<(B32, u64, u64)> = x["rosterScan"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (b32(&a["account"]), n(&a["weight"]), n(&a["work"])))
        .collect();
    assert_eq!(got.system.roster.accounts, want);
}

fn summary_eq(got: &Summary, want: &Json, at: &str) {
    let blocks: Vec<u64> = want["blocks"].as_array().unwrap().iter().map(n).collect();
    assert_eq!(got.blocks, blocks, "{at}: the blocks made");
    let fin: Vec<(u64, u64)> = want["finalizedAt"].as_array().unwrap().iter().map(|p| (n(&p[0]), n(&p[1]))).collect();
    assert_eq!(got.finalized_at, fin, "{at}: finalizedAt");
    let just: Vec<u64> = want["justifiedEpochs"].as_array().unwrap().iter().map(n).collect();
    assert_eq!(got.justified, just, "{at}: the justified epochs");
    for (d, r) in want["rosters"].as_object().unwrap() {
        let d: u32 = d.parse().unwrap();
        let r = (n(&r["W"]), n(&r["X"]), n(&r["F"]), n(&r["flags"]) as u8);
        assert_eq!(got.rosters.get(&d), Some(&r), "{at}: {d}");
    }
    let f = &want["finality"];
    let cp = |c: &Json| (n(&c["epoch"]), b32(&c["root"]));
    let g = &got.finality;
    assert_eq!(
        (
            u64::from(g.bits),
            (g.prev_justified.epoch, g.prev_justified.root),
            (g.curr_justified.epoch, g.curr_justified.root),
            (g.finalized.epoch, g.finalized.root),
            g.prev_target_weight,
            g.curr_target_weight,
            g.oldest_epoch,
        ),
        (
            n(&f["bits"]),
            cp(&f["prevJustified"]),
            cp(&f["currJustified"]),
            cp(&f["finalized"]),
            n(&f["prevTargetWeight"]),
            n(&f["currTargetWeight"]),
            n(&f["oldestEpoch"]),
        ),
        "{at}: the finality"
    );
}

#[test]
fn the_private_fork_vector() {
    // 8.1, 8.4: a coalition builds a fork from the anchor with blocks only
    // at its own proposers' slots and votes only on it, on 1-hour slots:
    // four capped accounts and two to slot 72, and two after a gap to slot
    // 96 (fix8c: no entry is active on N0 + 2 after the gap, so the
    // coalition finalizes from N0 + 3).
    let v = vectors();
    let x = &v["8"]["privateFork"];
    let mut acc: Accounts = (0..4).map(|i| (format!("pf big {i}"), vec![(i, 1)], 1_000)).collect();
    acc.extend((0..6).map(|i| (format!("pf small {i}"), vec![(4 + i, 1)], 100)));
    let keys = test_keys();
    for c in x["cases"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let coalition: std::collections::BTreeSet<B32> = c["coalition"].as_array().unwrap().iter().map(b32).collect();
        let (first, end) = if name.ends_with("after a gap") { (37, 96) } else { (1, 72) };
        let w = anchor_world(&hour_rules(nid(&v)), keys.clone(), &borrowed(&acc));
        let mut f = Fork::new(w, &format!("pf{}.{first}-", coalition.len()));
        f.run(first..end, Some(&coalition), Some(&coalition), &BTreeMap::new());
        summary_eq(&f.summary(N0..N0 + 4), c, name);
    }
}

/// L3's measurement, run in release: a block after a 30-day gap on the
/// launch clock (30-second slots, eight an epoch), 10,800 epochs, on the
/// genesis world. Only the gap's first and last epochs draw committees.
#[test]
#[ignore]
fn measure_a_30_day_gap() {
    let v = vectors();
    let mut w = anchor_world(&launch_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    w.block(1, &[], &[], &[], "gap1");
    let at = 1 + 30 * 2_880;
    let t = std::time::Instant::now();
    let b = w.block(at, &[], &[], &[], "gap2");
    let took = t.elapsed();
    eprintln!(
        "a 30-day gap: {took:?}, {} epochs processed, {} whole, {} slots drawn, {} fixes",
        b.epochs.len(),
        b.whole.len(),
        b.weights.len(),
        b.fixes.len()
    );
}

fn labels(a: &Accounts) -> Vec<&str> {
    a.iter().map(|(l, _, _)| l.as_str()).collect()
}

/// How a joiner case runs besides its fork (the reference's
/// `_joiner_case` options): `silent` joiners cast no vote on the common
/// chain; with `branch` (slot, end) the joiners also fork off the honest
/// fork at that slot, to that end; `tag` names the blocks.
struct JoinerRun<'a> {
    silent: bool,
    branch: Option<(u64, u64)>,
    tag: &'a str,
}

const JOINERS: JoinerRun<'static> = JoinerRun { silent: false, branch: None, tag: "j" };

/// The reference's `_joiner_case`: a common chain with every key voting,
/// `joiners` authorizing at `join_slot`, then from `split` an honest fork
/// (the anchor's accounts' slots and votes) and the joiners' fork
/// (theirs), to `end`; and the third fork `run.branch` asks for.
#[allow(clippy::too_many_arguments)]
fn joiner_case(
    v: &Json,
    keys: &std::rc::Rc<Vec<TestKey>>,
    anchor: &Accounts,
    joiners: &Accounts,
    join_slot: u64,
    tdh_day: u32,
    split: u64,
    end: u64,
    run: &JoinerRun<'_>,
) -> (Fork, Fork, Option<Fork>) {
    let w = anchor_world(&hour_rules(nid(v)), keys.clone(), &borrowed(anchor));
    let hon = accounts(&labels(anchor));
    let atk = accounts(&labels(joiners));
    let tag = run.tag;
    let mut common = Fork::new(w, &format!("{tag}-"));
    let pre: Vec<u64> = (1..split).filter(|s| *s < join_slot).collect();
    common.run(pre, None, None, &BTreeMap::new());
    let tdh: Vec<([u8; 20], u64)> = anchor.iter().chain(joiners).map(|(l, _, x)| (wallet(l), *x)).collect();
    common.w.tdh_day(tdh_day, &tdh);
    let auths: Vec<_> = joiners.iter().map(|(l, ks, _)| common.w.auth(l, ks, ZERO, 1)).collect();
    let voters = if run.silent { Some(&hon) } else { None };
    common.run(join_slot..split, voters, None, &BTreeMap::from([(join_slot, auths)]));
    let mut honest = common.copy(&format!("{tag}h-"));
    let mut third = None;
    match run.branch {
        Some((at, until)) => {
            honest.run(split..at, Some(&hon), Some(&hon), &BTreeMap::new());
            let mut b = honest.copy(&format!("{tag}b-"));
            b.run(at..until, Some(&atk), Some(&atk), &BTreeMap::new());
            third = Some(b);
            honest.run(at..end, Some(&hon), Some(&hon), &BTreeMap::new());
        }
        None => {
            honest.run(split..end, Some(&hon), Some(&hon), &BTreeMap::new());
        }
    }
    let mut fork = common.copy(&format!("{tag}a-"));
    fork.run(split..end, Some(&atk), Some(&atk), &BTreeMap::new());
    (honest, fork, third)
}

const ZERO: B32 = [0; 32];

fn small(prefix: &str, first: usize, count: usize, weight: u64) -> Accounts {
    (0..count).map(|i| (format!("{prefix}{i}"), vec![(first + i, 1)], weight)).collect()
}

fn auth_eq(got: &chain_exec::typed::ValidatorAuth, want: &Json, at: &str) {
    assert_eq!(
        (
            got.auth_version,
            got.auth_day,
            got.wallet,
            got.machine_group,
            got.keys,
            got.listed,
            got.candidate_at,
            got.weight,
            got.weight_day,
            got.authorized_ms,
            got.last_vote_ms,
        ),
        (
            n(&want["authVersion"]),
            n(&want["authDay"]) as u32,
            bytes(&want["wallet"]).try_into().unwrap(),
            b32(&want["machineGroup"]),
            n(&want["keys"]) as u8,
            n(&want["listed"]) as u8,
            n(&want["candidateAt"]) as u32,
            n(&want["weight"]),
            n(&want["weightDay"]) as u32,
            n(&want["authorizedMs"]),
            n(&want["lastVoteMs"]),
        ),
        "{at}"
    );
}

fn roster_eq(got: &chain_exec::typed::Roster, want: &Json, at: &str) {
    assert_eq!(
        (got.roster_root, got.top, got.keys, got.accounts, got.w, got.x, got.f, got.flags),
        (
            b32(&want["rosterRoot"]),
            b32(&want["top"]),
            n(&want["keys"]) as u32,
            n(&want["accounts"]) as u32,
            n(&want["W"]),
            n(&want["X"]),
            n(&want["F"]),
            n(&want["flags"]) as u8,
        ),
        "{at}: the Roster record"
    );
}

fn entries_eq(got: &[chain_exec::consensus::RosterEntry], want: &Json, at: &str) {
    type Entry = (B32, Vec<u8>, B32, u64, bool, bool);
    let flag = |e: &Json, k: &str| n(&e[k]) == 1;
    let w: Vec<Entry> = want
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            (
                b32(&e["keyId"]),
                bytes(&e["pubkey"]),
                b32(&e["account"]),
                n(&e["weight"]),
                flag(e, "first"),
                flag(e, "active"),
            )
        })
        .collect();
    let g: Vec<Entry> =
        got.iter().map(|e| (e.key_id, e.pubkey.to_vec(), e.account, e.weight, e.first, e.active)).collect();
    assert_eq!(g, w, "{at}: the roster list");
}

#[test]
fn the_probation_vectors() {
    // 8.1's first-day rule and 8.4's W - F, on 1-hour slots: joiners on
    // their first roster day hold no FFG weight, so they cannot finalize a
    // fork that day (leanCounterexample, reviewProbe, laterDay); and the
    // binding path, whose identities continue their address accounts'
    // lastVoteMs and are not first-day (binding).
    let v = vectors();
    let x = &v["8"]["probation"];
    let keys = test_keys();
    let mut lean_anchor = small("lc big ", 0, 4, 598);
    lean_anchor.extend(small("lc small ", 4, 6, 100));
    let lean_join = small("lc join ", 10, 4, 500);
    let branch = JoinerRun { branch: Some((96, 120)), ..JOINERS };
    let silent = JoinerRun { silent: true, tag: "sj", ..JOINERS };
    let cases = [
        ("leanCounterexample", lean_anchor.clone(), lean_join.clone(), N0, N0..N0 + 3, 48, &JOINERS),
        ("reviewProbe", small("h", 0, 6, 100), small("a", 6, 4, 101), N0, N0..N0 + 3, 48, &JOINERS),
        // laterDay's `branch`: the joiners fork off the honest fork at N0 +
        // 4's midnight, under its roster of W 1,004 and X 600, they outside
        // X, and justify nothing of N0 + 4.
        ("laterDay", small("ld h", 0, 6, 100), small("ld a", 6, 4, 101), N0 + 2, N0 + 2..N0 + 6, 168, &branch),
        // silentJoiners: leanCounterexample's joiners cast no vote on their
        // first roster day and fork at N0 + 2's midnight; both forks hold N0
        // + 2's roster, W 4,992, X 2,992, F 0, and the joiners justify
        // nothing of N0 + 2.
        ("silentJoiners", lean_anchor.clone(), lean_join.clone(), N0, N0..N0 + 3, 72, &silent),
    ];
    for (name, anchor, joiners, tdh_day, days, end, run) in cases {
        let c = &x[name];
        let (join, split) = (n(&c["joinSlot"]), n(&c["split"]));
        let (h, f, third) = joiner_case(&v, &keys, &anchor, &joiners, join, tdh_day, split, end, run);
        summary_eq(&h.summary(days.clone()), &c["honest"], &format!("{name}: honest"));
        summary_eq(&f.summary(days.clone()), &c["joiners"], &format!("{name}: joiners"));
        if let Some(b) = third {
            let want = &c["branch"];
            assert_eq!(n(&want["atSlot"]), run.branch.unwrap().0, "{name}: the branch's slot");
            summary_eq(&b.summary(days.clone()), want, &format!("{name}: branch"));
            let r4 = &b.fixed[&(N0 + 4)];
            assert_eq!((r4.w, r4.x, r4.f), (1_004, 600, 0), "{name}: the branch's N0 + 4");
        }
        if name == "silentJoiners" {
            for side in [&h, &f] {
                let r2 = &side.fixed[&(N0 + 2)];
                assert_eq!((r2.w, r2.x, r2.f), (4_992, 2_992, 0), "{name}: N0 + 2's roster");
            }
        }
    }
    // dormant: 2,000 of the anchor's 4,992 never vote and authorize again
    // at 03:00 on N0 + 1, which keeps the lease and is no activity. N0 + 2's
    // roster carries them, neither first-day nor active; from its midnight
    // their fork justifies nothing, and N0 + 3's fix on it counts them in
    // X.
    let d = &x["dormant"];
    let everyone: Accounts = lean_anchor.iter().chain(&lean_join).cloned().collect();
    let w = anchor_world(&hour_rules(nid(&v)), keys.clone(), &borrowed(&everyone));
    let hon = accounts(&labels(&lean_anchor));
    let dor = accounts(&labels(&lean_join));
    let mut common = Fork::new(w, "dm-");
    common.run(1..27, Some(&hon), None, &BTreeMap::new());
    let tdh: Vec<([u8; 20], u64)> = everyone.iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    common.w.tdh_day(N0, &tdh);
    let again: Vec<_> = lean_join.iter().map(|(l, ks, _)| common.w.auth(l, ks, ZERO, 2)).collect();
    assert_eq!(n(&d["authorizedAgainAt"]), 27);
    common.run(27..48, Some(&hon), None, &BTreeMap::from([(27, again)]));
    assert_eq!(n(&d["split"]), 48);
    let mut honest = common.copy("dmh-");
    honest.run(48..72, Some(&hon), Some(&hon), &BTreeMap::new());
    let mut fork = common.copy("dma-");
    fork.run(48..72, Some(&dor), Some(&dor), &BTreeMap::new());
    summary_eq(&honest.summary(N0..N0 + 4), &d["honest"], "dormant: honest");
    summary_eq(&fork.summary(N0..N0 + 4), &d["joiners"], "dormant: their fork");
    let late: Vec<_> = fork.w.rosters.0[&(N0 + 2)].iter().filter(|e| dor.contains(&e.account)).copied().collect();
    assert!(!late.is_empty() && late.iter().all(|e| !e.first && !e.active), "dormant on N0 + 2");
    assert!(fork.w.rosters.0[&(N0 + 3)].iter().filter(|e| dor.contains(&e.account)).all(|e| e.active));
    assert_eq!(fork.fixed[&(N0 + 3)].x, 4_992, "their votes put them in N0 + 3's X");
    // The binding path.
    let b = &x["binding"];
    let hon = small("bx h", 0, 4, 1_000);
    let atk = small("bx a", 4, 2, 1_010);
    let all: Accounts = hon.iter().chain(&atk).cloned().collect();
    let mut w = anchor_world(&hour_rules(nid(&v)), keys.clone(), &borrowed(&all));
    let tdh: Vec<([u8; 20], u64)> = all.iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    w.tdh_day(N0, &tdh);
    let mut common = Fork::new(w, "bx-");
    common.run(1..3, None, None, &BTreeMap::new());
    let mut pids = BTreeMap::new();
    let mut auths = Vec::new();
    for (lab, ks, _) in &hon[..3] {
        let p = common.w.principal(&format!("bx {lab}"), &[wallet(lab)], 1, ZERO);
        auths.push(common.w.auth(lab, ks, p, 1));
        pids.insert(lab.clone(), p);
    }
    common.run(3..24, None, None, &BTreeMap::from([(3, auths)]));
    use chain_exec::typed::{self, ValidatorAuth};
    for (lab, p) in &pids {
        assert_eq!(*p, b32(&b["identities"][lab.as_str()]), "{lab}");
        let va = |a: &B32| typed::get::<ValidatorAuth, _>(&common.w.s, &chain_state::keys::validator_auth(a)).unwrap();
        auth_eq(&va(p), &b["identityAuth"][lab.as_str()], &format!("{lab}'s identity"));
        auth_eq(&va(&account(lab)), &b["addressAccountAuth"][lab.as_str()], &format!("{lab}'s address account"));
    }
    roster_eq(&common.fixed[&(N0 + 1)], &b["roster"]["record"], "binding");
    entries_eq(&common.w.rosters.0[&(N0 + 1)], &b["roster"]["entries"], "binding");
    let a_acc = accounts(&labels(&atk));
    let mut h_acc: std::collections::BTreeSet<B32> = pids.values().copied().collect();
    h_acc.insert(account("bx h3"));
    let mut ha = common.copy("bxh-");
    ha.run(24..48, Some(&h_acc), Some(&h_acc), &BTreeMap::new());
    let mut aa = common.copy("bxa-");
    aa.run(24..48, Some(&a_acc), Some(&a_acc), &BTreeMap::new());
    summary_eq(&ha.summary(N0..N0 + 3), &b["honest"], "binding: honest");
    summary_eq(&aa.summary(N0..N0 + 3), &b["attackers"], "binding: attackers");
}

use chain_exec::consensus::faults::{Faulted, IncidentDone, RaiseUnit};
use chain_exec::settle::Unit;
use chain_tx::consensus::{decode_fault_item, encode_fault_item, ChainCheckpoint, Evidence};

fn done(d: &IncidentDone) -> (B32, u64, bool, bool, u64, u64) {
    (d.account, u64::from(d.step), d.excludes, d.raised, u64::from(d.from_day), u64::from(d.to_day))
}

fn done_want(v: &Json) -> (B32, u64, bool, bool, u64, u64) {
    let flag = |k: &str, or: bool| v.get(k).and_then(Json::as_bool).unwrap_or(or);
    (
        b32(&v["account"]),
        n(&v["step"]),
        flag("excludes", false),
        flag("raised", false),
        n(&v["fromDay"]),
        n(&v["toDay"]),
    )
}

fn faulted_eq(got: &Faulted, want: &Json, at: &str) {
    let flag = |k: &str| want.get(k).and_then(Json::as_bool).unwrap_or(false);
    assert_eq!(got.key_id, b32(&want["keyId"]), "{at}: keyId");
    assert_eq!(got.slots, want["slots"].as_array().unwrap().iter().map(n).collect::<Vec<_>>(), "{at}: slots");
    assert_eq!(
        got.incidents.iter().map(done).collect::<Vec<_>>(),
        want["incidents"].as_array().unwrap().iter().map(done_want).collect::<Vec<_>>(),
        "{at}: incidents"
    );
    assert_eq!(got.work, n(&want["work"]), "{at}: work");
    let days: Vec<u32> =
        want.get("faultDays").map_or(vec![], |d| d.as_array().unwrap().iter().map(|x| n(x) as u32).collect());
    assert_eq!(got.fault_days, days, "{at}: faultDays");
    assert_eq!((got.class_s, got.barred), (flag("classS"), flag("barred")), "{at}: class S and bar");
}

fn raise_eq(got: &[RaiseUnit], want: &Json, at: &str) {
    let w = want.as_array().unwrap();
    assert_eq!(got.len(), w.len(), "{at}: raise units");
    for (g, x) in got.iter().zip(w) {
        let flag = x.get("barred").and_then(Json::as_bool).unwrap_or(false);
        assert_eq!(
            (g.day, g.index, g.key_id, g.work, g.barred),
            (n(&x["day"]) as u32, n(&x["index"]) as u32, b32(&x["keyId"]), n(&x["work"]), flag),
            "{at}: a raise unit"
        );
        // A raise unit's incident names no `excludes`: the raise writes
        // the class-S period whatever C11's option.
        let strip = |d: (B32, u64, bool, bool, u64, u64)| (d.0, d.1, d.3, d.4, d.5);
        assert_eq!(
            g.incidents.iter().map(|d| strip(done(d))).collect::<Vec<_>>(),
            x["incidents"].as_array().unwrap().iter().map(|d| strip(done_want(d))).collect::<Vec<_>>(),
            "{at}: a raise unit's incidents"
        );
    }
}

fn fault_day_eq(s: &chain_state::State, day: u32, want: &Json, at: &str) {
    let fd = chain_exec::typed::get::<chain_exec::typed::FaultDay, _>(s, &chain_state::keys::fault_day(day)).unwrap();
    assert_eq!(
        (fd.weight, fd.safety, fd.bits),
        (n(&want["weight"]), n(&want["safety"]) as u8, bytes(&want["bits"])),
        "{at}: FaultDay"
    );
}

fn incident_of(s: &chain_state::State, a: &B32) -> chain_exec::typed::Incident {
    chain_exec::typed::get::<chain_exec::typed::Incident, _>(s, &chain_state::keys::incident(a)).unwrap()
}

fn incident_eq(got: &chain_exec::typed::Incident, want: &Json, at: &str) {
    assert_eq!(
        (got.from_day, got.to_day, got.step, got.excluded_until_day, got.last_incident_day, got.prev_incident_day),
        (
            n(&want["fromDay"]) as u32,
            n(&want["toDay"]) as u32,
            n(&want["step"]) as u8,
            n(&want["excludedUntilDay"]) as u32,
            n(&want["lastIncidentDay"]) as u32,
            n(&want["prevIncidentDay"]) as u32,
        ),
        "{at}: Incident"
    );
}

/// A double vote's evidence as the world builds it is the vector's, byte
/// for byte: draft C's kind 1, its votes' descriptions inline.
fn evidence_eq(ours: &[u8], theirs: &Json, at: &str) {
    assert_eq!(chain_tx::hash::hex(ours), chain_tx::hash::hex(&bytes(theirs)), "{at}: the evidence");
    assert!(decode_fault_item(ours).is_ok(), "{at}");
}

fn evidence(key_id: B32, a: chain_tx::consensus::EvidenceVote, b: chain_tx::consensus::EvidenceVote) -> Vec<u8> {
    encode_fault_item(&Evidence::Votes { key_id, a: Box::new(a), b: Box::new(b) }).unwrap()
}

fn applied_auth_eq(
    got: &chain_exec::consensus::auth::Applied,
    it: &chain_tx::consensus::Authorization,
    want: &Json,
    at: &str,
) {
    let list = |k: &str| want[k].as_array().unwrap().iter().map(b32).collect::<Vec<_>>();
    assert_eq!((got.account, got.weight), (b32(&want["account"]), n(&want["weight"])), "{at}");
    assert_eq!(
        (got.named.clone(), got.dropped.clone(), got.deleted.clone()),
        (list("named"), list("dropped"), list("deleted")),
        "{at}"
    );
    let moved: Vec<B32> = got.moved.iter().map(|m| m.0).collect();
    let key_of = |m: &Json| -> B32 {
        b32(if m.is_array() {
            &m[0]
        } else if m.is_object() {
            &m["keyId"]
        } else {
            m
        })
    };
    let want_moved: Vec<B32> = want["moved"].as_array().unwrap().iter().map(key_of).collect();
    assert_eq!(moved, want_moved, "{at}: moved");
    // draft C's form names the account each key moved from.
    for (g, m) in got.moved.iter().zip(want["moved"].as_array().unwrap()) {
        if m.is_object() {
            assert_eq!(g.1, b32(&m["from"]), "{at}: moved from");
        }
    }
    let rec = want.get("receivable").filter(|r| !r.is_null()).map(|r| <[u8; 20]>::try_from(bytes(r)).unwrap());
    assert_eq!(got.receivable, rec, "{at}: receivable");
    let w = &want["work"];
    assert_eq!(
        (got.work.reads, got.work.writes, got.work.cap_wallets, got.work.ru),
        (n(&w["reads"]), n(&w["writes"]), n(&w["capWallets"]), n(&w["ru"])),
        "{at}: work"
    );
    // 8.1's bound on the item's work.
    // The vectors' rule set, L's (`log_rules`).
    let rules = log_rules([0; 32]);
    assert!(rules.rule_set.is_l());
    let bound = chain_tx::work::auth_work_bound_in(
        got.work.cap_wallets,
        it.keys.len() as u64,
        n(&want["taken"]),
        n(&want["listedBefore"]),
        it.limited_key.is_some(),
        &rules,
    );
    assert_eq!(bound, n(&w["bound"]), "{at}: the bound");
    assert!(got.work.ru <= bound, "{at}: within its bound");
}

/// The reference's `auth_world`: genesis, TDH day N0 applied, a principal
/// P bound to wallets p1 and p2, a HELD one, a merged one.
fn auth_world(v: &Json) -> (World, B32) {
    let mut w = anchor_world(&log_rules(nid(v)), test_keys(), &borrowed(&genesis()));
    let mut tdh: Vec<([u8; 20], u64)> = genesis().iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    for l in ["p1", "p2", "h1", "m1", "n1", "a1"] {
        tdh.push((wallet(l), 50));
    }
    tdh.push((wallet("t0"), 0));
    w.tdh_day(N0, &tdh);
    let p = w.principal("P", &[wallet("p1"), wallet("p2")], 1, ZERO);
    w.principal("held", &[wallet("h1")], 2, ZERO);
    w.principal("merged", &[wallet("m1")], 4, p);
    (w, p)
}

fn auth_tdh(v: &Json) -> Vec<([u8; 20], u64)> {
    let _ = v;
    let mut tdh: Vec<([u8; 20], u64)> = genesis().iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    for l in ["p1", "p2", "h1", "m1", "n1", "a1"] {
        tdh.push((wallet(l), 50));
    }
    tdh.push((wallet("t0"), 0));
    tdh
}

#[test]
fn the_surround_vector() {
    // 8.5: a surround vote in the FFG log's world, (0, 3) around (1, 2),
    // by test key 8, proven in block 13.
    let v = vectors();
    let x = &v["8"]["surround"];
    let (w, heads) = ffg_world(&v);
    let key = 8;
    let (sa, sb) = (w.slot_of(3, key).unwrap(), w.slot_of(2, key).unwrap());
    let a = w.double_votes(sa, key, &["outer"], None, Some(heads[&6].root)).remove(0);
    let src = ChainCheckpoint { epoch: 1, root: heads[&2].root };
    let b = w.double_votes(sb, key, &["inner"], Some(src), Some(heads[&4].root)).remove(0);
    let ev = evidence(w.keys[key].key_id, a, b);
    evidence_eq(&ev, &x["evidence"], "surround");
    let mut wc = w.clone();
    let got = wc.block(13, &[], &[], &[decode_fault_item(&ev).unwrap()], "b13");
    faulted_eq(&got.faults[0], &x["applied"], "surround");
}

#[test]
fn the_cross_fork_vectors() {
    // 8.5's evidence across forks, on 1-hour slots: sameRoster, two forks
    // whose epoch-17 committees differ, each vote proven on both chains;
    // otherRoster, forks whose N0 + 2 rosters differ, each vote naming its
    // own roster root, proven on both.
    let v = vectors();
    let x = &v["8"]["crossFork"];
    let acc = small("xf", 0, 8, 100);
    let mut w = anchor_world(&hour_rules(nid(&v)), test_keys(), &borrowed(&acc));
    let tdh: Vec<([u8; 20], u64)> = acc.iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    w.tdh_day(N0, &tdh);
    let mut common = Fork::new(w, "xf-");
    common.run(1..24, None, None, &BTreeMap::new());
    let mut fa = common.copy("xfa-");
    fa.run(24..40, None, None, &BTreeMap::new());
    let mut fb = common.copy("xfb-");
    fb.run(25..40, None, None, &BTreeMap::new());
    let same = &x["sameRoster"];
    let r = n(&same["rosterIndex"]) as u32;
    let kid = b32(&same["keyId"]);
    let carried = |f: &Fork, s: u64| {
        let next = *f.blocks.keys().find(|b| **b > s).unwrap();
        f.items_at[&next].iter().find(|it| it.vote.slot == s).unwrap().clone()
    };
    let (sa, sb) = (n(&same["slots"]["A"]), n(&same["slots"]["B"]));
    assert_eq!(fa.w.rosters.0[&fa.w.day(sa)][r as usize].key_id, kid);
    let ia = fa.w.evidence_vote(&carried(&fa, sa));
    let ib = fb.w.evidence_vote(&carried(&fb, sb));
    let ev = evidence(kid, ia, ib);
    evidence_eq(&ev, &same["evidence"], "sameRoster");
    for (tag, f) in [("A", &fa), ("B", &fb)] {
        let mut c = f.copy(&format!("xf{}40-", tag.to_lowercase()));
        let got = c.w.block(40, &[], &[], &[decode_fault_item(&ev).unwrap()], &format!("xf{}40", tag.to_lowercase()));
        faulted_eq(&got.faults[0], &same[format!("applied{tag}").as_str()], &format!("sameRoster {tag}"));
    }
    // otherRoster: each fork's block at slot 30 adds a key only
    // it carries, key 9 to x6 on A and key 8 to x7 on B, so N0 + 2's
    // rosters hold nine keys each under two roots.
    let other = &x["otherRoster"];
    let add_a = common.w.auth("xf6", &[(6, 1), (9, 1)], ZERO, 2);
    let mut xa = common.copy("xoa-");
    xa.run(24..50, None, None, &BTreeMap::from([(30, vec![add_a.clone()])]));
    let add_b = common.w.auth("xf7", &[(7, 1), (8, 1)], ZERO, 2);
    let mut xb = common.copy("xob-");
    xb.run(24..50, None, None, &BTreeMap::from([(30, vec![add_b.clone()])]));
    let d2 = N0 + 2;
    let (ra, rb) = (&xa.fixed[&d2], &xb.fixed[&d2]);
    assert_eq!((ra.keys, rb.keys), (9, 9));
    assert_eq!((ra.roster_root, rb.roster_root), (b32(&other["roots"]["A"]), b32(&other["roots"]["B"])));
    let (key, e2) = (2usize, 24u64);
    let kid2 = xa.w.keys[key].key_id;
    let mut votes = Vec::new();
    for f in [&xa, &xb] {
        let s = f.w.slot_of(e2, key).unwrap();
        let vote = f.w.vote(s, f.root_at(s), f.w.finality().curr_justified, f.root_at(f.w.epoch_first_slot(e2)));
        let i = f.w.index_of(s, key);
        votes.push((vote, f.w.item(vote, &BTreeMap::from([(i, 1)]), None)));
    }
    assert_ne!(votes[0].0.roster_root, votes[1].0.roster_root);
    for (tag, f) in [("A", &xa), ("B", &xb)] {
        let i = f.w.rosters.0[&d2].iter().position(|e| e.key_id == kid2).unwrap() as u32;
        let evs: Vec<_> = votes
            .iter()
            .map(|(vote, it)| chain_tx::consensus::EvidenceVote {
                vote: *vote,
                signature: it.signature,
                parts: Vec::new(),
                desc: chain_tx::consensus::Description::of(f.w.rosters.0[&d2].len() as u32, &[(i, 1)], &[]).unwrap(),
            })
            .collect();
        let raw = evidence(kid2, evs[0].clone(), evs[1].clone());
        evidence_eq(&raw, &other[format!("evidence{tag}").as_str()], &format!("otherRoster {tag}"));
        let mut c = f.copy(&format!("xo{}50-", tag.to_lowercase()));
        let got = c.w.block(50, &[], &[], &[decode_fault_item(&raw).unwrap()], &format!("xo{}50", tag.to_lowercase()));
        faulted_eq(&got.faults[0], &other[format!("applied{tag}").as_str()], &format!("otherRoster {tag}"));
    }
    // twoDays (the review's M1), on fork B, whose N0 + 2 roster adds key 8
    // to x7: a key whose keyId is above key 8's sits one index higher on
    // N0 + 2 than on N0 + 1. A surround vote, (13, 24) of N0 + 2 around
    // (14, 20) of N0 + 1, signed by that key, key 7 and key 0 in each
    // list, the evidence naming the shifted key: check 3 reads each list
    // in its own vote's day's roster.
    let two = &x["twoDays"];
    let w = &xb.w;
    let (d1, d2) = (N0 + 1, N0 + 2);
    let kid8 = w.keys[8].key_id;
    let shifted: Vec<usize> =
        w.rosters.0[&d1].iter().filter(|e| e.key_id > kid8).map(|e| w.tk(&e.key_id)).filter(|k| *k != 7).collect();
    let moved = shifted.first().copied().unwrap_or(6);
    let mut picks = vec![moved, 7, if moved != 0 { 0 } else { 1 }];
    picks.sort_unstable();
    picks.dedup();
    assert_eq!(picks.len(), 3);
    let ev = |day: u32, slot: u64, src: u64, tgt: u64| {
        use chain_exec::typed::{self, Roster};
        let roster_root = typed::get::<Roster, _>(&w.s, &chain_state::keys::roster(day)).unwrap().roster_root;
        let vote = chain_tx::consensus::ChainVote {
            slot,
            head: root(&format!("two days {slot}")),
            source: ChainCheckpoint { epoch: src, root: root(&format!("src {src}")) },
            target: ChainCheckpoint { epoch: tgt, root: root(&format!("tgt {tgt}")) },
            roster_root,
        };
        let digest = vote.digest(&w.nid);
        let sigs: Vec<blst::min_pk::Signature> = picks.iter().map(|k| w.keys[*k].sign(&digest)).collect();
        let refs: Vec<&blst::min_pk::Signature> = sigs.iter().collect();
        let signature = blst::min_pk::AggregateSignature::aggregate(&refs, false).unwrap().to_signature().compress();
        let roster = &w.rosters.0[&day];
        let idx: Vec<u32> =
            (0..roster.len()).filter(|j| picks.contains(&w.tk(&roster[*j].key_id))).map(|j| j as u32).collect();
        let signers: Vec<(u32, u16)> = idx.iter().map(|j| (*j, 1)).collect();
        let desc = chain_tx::consensus::Description::of(roster.len() as u32, &signers, &[]).unwrap();
        (chain_tx::consensus::EvidenceVote { vote, signature, parts: Vec::new(), desc }, idx)
    };
    let (ea, ia) = ev(d2, w.epoch_first_slot(24), 13, 24);
    let (eb, ib) = ev(d1, w.epoch_first_slot(20), 14, 20);
    let kid = w.keys[moved].key_id;
    assert_eq!(kid, b32(&two["keyId"]));
    let want = |k: &str| two["indices"][k].as_array().unwrap().iter().map(|x| n(x) as u32).collect::<Vec<_>>();
    assert_eq!((ia.clone(), ib.clone()), (want("a"), want("b")), "twoDays: each list's indices");
    assert_ne!(ia, ib, "the two lists' indices differ");
    let raw = evidence(kid, ea, eb);
    evidence_eq(&raw, &two["evidence"], "twoDays");
    let mut c = xb.copy("x2d50-");
    marks_eq(&c.w, 50, &raw, &two["marks"], "twoDays");
    // The same two votes as a bundle (6.5), each of its own day: it passes
    // on fork B with one item, inline, its days a's and b's, and its
    // intersection not `own`, since the votes are of two days.
    {
        let Evidence::Votes { a, b, .. } = decode_fault_item(&raw).unwrap() else { panic!("twoDays: kind 1") };
        let cx = c.w.cx(50, &c.w.rosters, &chain_exec::settle::EveryHolder);
        let built = chain_exec::consensus::bundle::build_bundle(&c.w.s, &cx, &a, &b, &[]).unwrap().unwrap();
        let bd = chain_tx::consensus::EvidenceBundle::decode(&built).unwrap();
        // keyId the lowest key both votes carry, the first of the marks.
        assert_eq!(bd.key_id, b32(&two["marks"][0]), "twoDays: the bundle's key");
        let mut calls = 0;
        match chain_exec::consensus::bundle::bundle_verdict(&c.w.s, &cx, &built, None, &mut || calls += 1).unwrap() {
            chain_exec::consensus::bundle::Verdict::Keep(p) => {
                let days = [c.w.day(bd.a.vote.slot), c.w.day(bd.b.vote.slot)];
                assert_ne!(days[0], days[1], "twoDays: two days");
                assert_eq!(
                    (p.items.len(), p.items[0].kind, p.items[0].days, p.own),
                    (1, 1, Some(days), false),
                    "twoDays: its item"
                );
                assert_eq!(calls, hook_calls(&built), "twoDays: the hook before each piece and pairing");
                assert!(p.keys.iter().any(|(k, _)| *k == kid), "twoDays: the moved key both votes carry");
            }
            got => panic!("twoDays as a bundle: {got:?}"),
        }
    }
    let got = c.w.block(50, &[], &[], &[decode_fault_item(&raw).unwrap()], "x2d50");
    faulted_eq(&got.faults[0], &two["applied"], "twoDays");
    // foreignSigner (8.5's foreign keys): key 2 signs epoch 24's vote on
    // each fork only aggregated with a key the other fork's roster lacks,
    // key 9 on A and key 8 on B. Each chain first registers the other
    // fork's key by a kind-3 item, its pubkey, wallet and proof copied
    // from that fork's AUTH item: the proof verifies under this chain's
    // popDigest, which binds no fork. The next block's kind-1 item proves
    // key 2: its own vote by its roster's bitmap, the other's with key 2's
    // bit and the registered key cited by its keyId. Then a registration
    // whose proof is another key's, refused 0x2C12.
    let fs = &x["foreignSigner"];
    let fkey = |auth: &chain_tx::consensus::Authorization, i: usize| {
        let k = auth.keys.iter().find(|k| k.pubkey == xa.w.keys[i].pubkey).unwrap();
        chain_tx::consensus::ForeignKeyReg { pubkey: k.pubkey, wallet: auth.wallet, pop: k.pop }
    };
    let index =
        |f: &Fork, i: usize| f.w.rosters.0[&d2].iter().position(|e| e.key_id == f.w.keys[i].key_id).unwrap() as u32;
    let aggregate = |f: &Fork, partner: usize| {
        let s = f.w.slot_of(e2, key).unwrap();
        let vote = f.w.vote(s, f.root_at(s), f.w.finality().curr_justified, f.root_at(f.w.epoch_first_slot(e2)));
        let digest = vote.digest(&f.w.nid);
        let sigs: Vec<blst::min_pk::Signature> = [key, partner].iter().map(|k| f.w.keys[*k].sign(&digest)).collect();
        let refs: Vec<&blst::min_pk::Signature> = sigs.iter().collect();
        (vote, blst::min_pk::AggregateSignature::aggregate(&refs, false).unwrap().to_signature().compress())
    };
    let (va, sa) = aggregate(&xa, 9);
    let (vb, sb) = aggregate(&xb, 8);
    for (t, sig) in [("A", sa), ("B", sb)] {
        assert_eq!(chain_tx::hash::hex(&sig), fs["aggregates"][t]["signature"].as_str().unwrap(), "{t}'s aggregate");
    }
    let foreign_a = fkey(&add_b, 8);
    let foreign_b = fkey(&add_a, 9);
    for (tag, f, partner, foreign, mine_v, mine_s, theirs_v, theirs_s) in
        [("A", &xa, 9, &foreign_a, va, sa, vb, sb), ("B", &xb, 8, &foreign_b, vb, sb, va, sa)]
    {
        let at = format!("foreignSigner {tag}");
        let nk = f.w.rosters.0[&d2].len() as u32;
        let reg = encode_fault_item(&Evidence::Keys(vec![foreign.clone()])).unwrap();
        let rw = &fs[format!("registration{tag}").as_str()];
        evidence_eq(&reg, &rw["item"], &format!("{at}: the registration"));
        let mut fc = f.copy(&format!("xg{}50-", tag.to_lowercase()));
        let b50 = fc.w.block(50, &[], &[], &[decode_fault_item(&reg).unwrap()], &format!("xg{tag}50"));
        let chain_exec::consensus::faults::Done::Keys { key_ids, work } = &b50.section.items[0] else {
            panic!("{at}: a kind-3 item")
        };
        let want = &rw["applied"][0];
        assert_eq!(
            (key_ids.clone(), *work),
            (want["keyIds"].as_array().unwrap().iter().map(b32).collect(), n(&want["work"])),
            "{at}"
        );
        let reff = key_ids[0];
        let mine = chain_tx::consensus::EvidenceVote {
            vote: mine_v,
            signature: mine_s,
            parts: Vec::new(),
            desc: chain_tx::consensus::Description::of(nk, &[(index(f, key), 1), (index(f, partner), 1)], &[]).unwrap(),
        };
        let theirs = chain_tx::consensus::EvidenceVote {
            vote: theirs_v,
            signature: theirs_s,
            parts: Vec::new(),
            desc: chain_tx::consensus::Description::of(nk, &[(index(f, key), 1)], &[(reff, 1)]).unwrap(),
        };
        let raw = evidence(kid2, mine, theirs);
        evidence_eq(&raw, &fs[format!("evidence{tag}").as_str()], &at);
        marks_eq(&fc.w, 51, &raw, &fs[format!("marks{tag}").as_str()], &at);
        let b51 = fc.w.block(51, &[], &[], &[decode_fault_item(&raw).unwrap()], &format!("xg{tag}51"));
        faulted_eq(&b51.faults[0], &fs[format!("applied{tag}").as_str()], &at);
    }
    let bad = chain_tx::consensus::ForeignKeyReg { pop: foreign_b.pop, ..foreign_a.clone() };
    let raw = encode_fault_item(&Evidence::Keys(vec![bad])).unwrap();
    let r = &fs["refusals"][0];
    evidence_eq(&raw, &r["item"], "foreignSigner: a proof of another key");
    let mut fc = xa.copy("xgr50-");
    let refused = fc.w.try_block(n(&r["atSlot"]), &[], &[], &[decode_fault_item(&raw).unwrap()], "xgr50").unwrap_err();
    assert_eq!(
        (u64::from(refused.reject.code), u64::from(refused.reject.detail)),
        (n(&r["refusal"]["code"]), n(&r["refusal"]["detail"])),
        "foreignSigner: a proof of another key"
    );
}

/// A staged item's outcome as the vectors write it: kind 3's keyIds, kind
/// 4's partHash, each with its work, or a fault.
/// 8.8's marks of a kind-1 item `raw` at the block of `slot` on `w`
/// (`faults::evidence_marks`), against the vector's.
fn marks_eq(w: &World, slot: u64, raw: &[u8], want: &Json, at: &str) {
    let cx = w.cx(slot, &w.rosters, &chain_exec::settle::EveryHolder);
    let got = chain_exec::consensus::faults::evidence_marks(&w.s, &cx, &decode_fault_item(raw).unwrap()).unwrap();
    assert_eq!(got, want.as_array().unwrap().iter().map(b32).collect::<Vec<_>>(), "{at}: the marks");
}

fn done_eq(got: &chain_exec::consensus::faults::Done, want: &Json, at: &str) {
    use chain_exec::consensus::faults::Done;
    match got {
        Done::Keys { key_ids, work } => {
            assert_eq!(n(&want["kind"]), 3, "{at}: kind 3");
            let ids: Vec<B32> = want["keyIds"].as_array().unwrap().iter().map(b32).collect();
            assert_eq!((key_ids.clone(), *work), (ids, n(&want["work"])), "{at}: kind 3's keys and work");
        }
        Done::Part { part_hash, work } => {
            assert_eq!(n(&want["kind"]), 4, "{at}: kind 4");
            assert_eq!((*part_hash, *work), (b32(&want["partHash"]), n(&want["work"])), "{at}: kind 4's part and work");
        }
        Done::Fault(f) => faulted_eq(f, want, at),
    }
}

#[test]
fn the_staged_vectors() {
    // 8.5's staged evidence under a vector-only rule set: the logs' clock
    // and the genesis roster, FAULTS at 700 bytes, so kind 3 holds 4 keys,
    // a part 694 bytes and a description at most 12 signers, a slot's. Key
    // K's double vote at slot 1: vote a inline, vote b aggregated with 11
    // keys the roster does not carry, its description staged as two
    // parts. The log, in any order: b's second part and a junk part, the
    // keys in three items, the first part, then the proof. Every refusal
    // on the way is replayed on the world as it stood at its slot, from
    // the vector's item bytes, and at slot 6 oneBlock's three orders of
    // the same items in one block (`one_block_eq`).
    let v = vectors();
    let x = &v["8"]["staged"];
    let mut w = staged_world(&v);
    let (rules, rr) = (w.rules_at(1), &x["rules"]);
    assert_eq!(
        (rules.faults_bytes(), rules.max_registrations(), rules.part_bytes(), rules.seats()),
        (n(&rr["faultsMaxBytes"]), n(&rr["registrationsPerItem"]), n(&rr["partBytes"]), n(&rr["maxSigners"]))
    );
    let items = |e: &Json| -> Vec<Evidence> {
        e.as_array().unwrap().iter().map(|r| decode_fault_item(&bytes(r)).unwrap()).collect()
    };
    let refusals = x["refusals"].as_array().unwrap();
    let mut checked = 0;
    // The L1 refusal runs under a schedule raising maxRosterKeys to 26 at
    // slot 9, so the block's rules seat 13; it is replayed below.
    let l1 = "13 signers, the block's rules allowing 13 (L1)";
    let refuse_at = |w: &World, slot: u64, checked: &mut usize| {
        for r in refusals.iter().filter(|r| n(&r["atSlot"]) == slot && r["name"] != l1) {
            let name = r["name"].as_str().unwrap();
            let mut c = w.clone();
            let got = c.try_block(slot, &[], &[], &items(&r["items"]), "sgr").unwrap_err().reject;
            assert_eq!(
                (u64::from(got.code), u64::from(got.detail)),
                (n(&r["refusal"]["code"]), n(&r["refusal"]["detail"])),
                "{name}"
            );
            *checked += 1;
        }
    };
    let log = x["log"].as_array().unwrap();
    for e in log {
        let slot = n(&e["slot"]);
        refuse_at(&w, slot, &mut checked);
        if slot == 9 {
            // The edges at slot 9: a part of 694 bytes passes.
            let edge = &x["proof"]["edges"]["694 bytes"];
            let mut c = w.clone();
            let part = encode_fault_item(&Evidence::Part(vec![0; 694])).unwrap();
            let b = c.block(9, &[], &[], &[decode_fault_item(&part).unwrap()], "sge");
            done_eq(&b.section.items[0], edge, "a part of 694 bytes");
            // L1: the block's rules seat 13, the vote's slot's 12.
            let r = refusals.iter().find(|r| r["name"] == l1).unwrap();
            let mut c = w.clone();
            let base = c.rules_at(0).clone();
            let wide = chain_tx::rules::Rules { max_roster_keys: 26, ..base.clone() };
            let slot_ms = u64::from(base.slot_ms);
            let t0 = c.sched.slot_start_ms(0).unwrap();
            c.sched = std::rc::Rc::new(chain_tx::schedule::Schedule::new_l(
                vec![
                    chain_tx::schedule::Entry::new(1, base.params(), 0, t0),
                    chain_tx::schedule::Entry::new(1, wide.params(), 9, t0 + 9 * slot_ms),
                ],
                nid(&v),
            ));
            assert_eq!((c.rules_at(1).seats(), c.rules_at(9).seats()), (12, 13));
            let got = c.try_block(9, &[], &[], &items(&r["items"]), "sgl1").unwrap_err().reject;
            assert_eq!(
                (u64::from(got.code), u64::from(got.detail)),
                (n(&r["refusal"]["code"]), n(&r["refusal"]["detail"])),
                "{l1}"
            );
            checked += 1;
        }
        if slot == n(&x["proof"]["slot"]) {
            marks_eq(&w, slot, &bytes(&x["proof"]["evidence"]), &x["proof"]["marks"], "the staged proof");
        }
        if slot == n(&x["oneBlock"]["atSlot"]) {
            one_block_eq(&w, &v, &x["oneBlock"]);
        }
        let b = w.block(slot, &[], &[], &items(&e["items"]), &format!("sg{slot}"));
        let applied = e["applied"].as_array().unwrap();
        assert_eq!(b.section.items.len(), applied.len(), "slot {slot}: the items");
        for (g, want) in b.section.items.iter().zip(applied) {
            done_eq(g, want, &format!("slot {slot}"));
        }
    }
    assert_eq!(checked, refusals.len(), "every refusal replayed");
    // The proof: block 9's kind-1 item, b citing its two parts.
    let pr = &x["proof"];
    assert_eq!(n(&pr["slot"]), 9);
    assert_eq!(
        chain_tx::hash::hex(&bytes(&log[log.len() - 1]["items"][0])),
        pr["evidence"].as_str().unwrap(),
        "the proof's item"
    );
    let Evidence::Votes { key_id, b: staged_b, .. } = decode_fault_item(&bytes(&pr["evidence"])).unwrap() else {
        panic!("a kind-1 proof")
    };
    assert_eq!(key_id, b32(&x["keyId"]));
    assert_eq!(staged_b.parts.len(), 2, "b cites its two parts");
}

use chain_exec::consensus::bundle::{self, BundlePassed, Item, Rechecked, Verdict};
use chain_exec::settle::EveryHolder;
use chain_tx::consensus::{EvidenceBundle, ForeignKeyReg};

/// The world of 8.staged before its log: the logs' clock, the genesis
/// roster, FAULTS at 700 bytes, blocks 1 to 3.
fn staged_world(v: &Json) -> World {
    staged_world_with(v, std::rc::Rc::new(common::bls::KeysBls))
}

/// `staged_world` checking with `bls` from the anchor on.
fn staged_world_with(v: &Json, bls: std::rc::Rc<dyn chain_exec::consensus::Bls>) -> World {
    let mut rules = log_rules(nid(v));
    rules.section_caps[4] = chain_tx::rules::SectionCap { max_items: 4, max_bytes: 700, max_ru: 0 };
    let mut w = anchor_world_with(&rules, test_keys(), &borrowed(&genesis()), bls);
    for s in 1..4 {
        w.block(s, &[], &[], &[], &format!("sg{s}"));
    }
    w
}

/// A bundle's verdict at `slot` after `w`'s head, run with a hook that does
/// nothing and with one that counts its calls: the same verdict both ways,
/// since the hook only yields; and the count.
fn verdict(w: &World, slot: u64, raw: &[u8], announced: Option<(u64, u64)>) -> (Verdict, u32) {
    let cx = w.cx(slot, &w.rosters, &EveryHolder);
    let quiet = bundle::bundle_verdict(&w.s, &cx, raw, announced, &mut || {}).unwrap();
    let mut calls = 0;
    let counted = bundle::bundle_verdict(&w.s, &cx, raw, announced, &mut || calls += 1).unwrap();
    assert_eq!(quiet, counted, "the hook changes no verdict");
    (counted, calls)
}

/// The hook's calls a passing bundle makes (6.5): before each piece of
/// check 4's decoding of its foreign keys and of a signature's keys, at
/// most `PIECE_KEYS` each, before each signature's pairing, and before
/// each key's proof.
fn hook_calls(raw: &[u8]) -> u32 {
    let bd = EvidenceBundle::decode(raw).unwrap();
    let piece = bundle::PIECE_KEYS as u32;
    let signature = |it: &chain_tx::consensus::EvidenceVote| {
        let n = it.desc.bits.iter().map(|b| b.count_ones()).sum::<u32>() + it.desc.foreign.len() as u32;
        n.div_ceil(piece) + 1
    };
    let f = bd.foreign.len() as u32;
    f.div_ceil(piece) + signature(&bd.a) + signature(&bd.b) + f
}

/// A bundle that passes at `slot`, its hook called before each piece,
/// pairing and proof.
fn kept(w: &World, slot: u64, raw: &[u8], at: &str) -> BundlePassed {
    match verdict(w, slot, raw, None) {
        (Verdict::Keep(p), calls) => {
            assert_eq!(calls, hook_calls(raw), "{at}: the hook before each piece, pairing and proof");
            p
        }
        (got, _) => panic!("{at}: {got:?}"),
    }
}

/// A refused bundle's verdict at `slot`: its kind and its refusal.
fn refused(w: &World, slot: u64, raw: &[u8], announced: Option<(u64, u64)>) -> (&'static str, u16, u32) {
    match verdict(w, slot, raw, announced).0 {
        Verdict::Bar(r) => ("bar", r.code, r.detail),
        Verdict::Drop(r) => ("drop", r.code, r.detail),
        Verdict::Keep(_) => ("keep", 0, 0),
    }
}

/// A bundle's staging items against the vector's item bytes, and what a
/// proposer's pick reads of each, from the bytes decoded here: its kind,
/// whether it cites staged parts, the records it writes, a kind-1 item's
/// key and its votes' days.
fn items_eq(w: &World, got: &[Item], want: &Json, at: &str) {
    use chain_tx::consensus::part_hash;
    let want: Vec<Vec<u8>> = want.as_array().unwrap().iter().map(bytes).collect();
    assert_eq!(got.iter().map(|i| i.bytes.clone()).collect::<Vec<_>>(), want, "{at}: the staging items");
    for (i, (g, raw)) in got.iter().zip(&want).enumerate() {
        let e = decode_fault_item(raw).unwrap();
        let kind = u16::from_be_bytes([raw[0], raw[1]]);
        let (staged, writes, key_id, days) = match &e {
            Evidence::Votes { key_id, a, b } => {
                (a.is_staged() || b.is_staged(), vec![], Some(*key_id), Some([w.day(a.vote.slot), w.day(b.vote.slot)]))
            }
            Evidence::Keys(ks) => (false, ks.iter().map(|k| k.key_id()).collect(), None, None),
            Evidence::Part(d) => (false, vec![part_hash(d)], None, None),
            Evidence::Proposals { .. } => panic!("{at}: a proposal item"),
        };
        assert_eq!(
            (&g.evidence, g.kind, g.staged, &g.writes, g.key_id, g.days),
            (&e, kind, staged, &writes, key_id, days),
            "{at}: item {i}"
        );
    }
}

/// 8.staged.oneBlock (the reference 8.5): FAULTS' items apply in
/// order, each against what the items before it wrote. Under the launch
/// cap, 4 items and 4,096 bytes, one block at slot 6 registers the last 7
/// keys, stores the first part and proves K; the same items with the
/// kind-1 item before the part refuse it, 0x2C25, and with it after the
/// part but before the keys, 0x2C08 for a key not held. A refused item
/// writes nothing and the items after it still apply, as a proposer builds
/// the section item by item.
fn one_block_eq(w: &World, v: &Json, ob: &Json) {
    use chain_exec::consensus::faults;
    use chain_tx::consensus::decode_fault_item;
    let slot = n(&ob["atSlot"]);
    let cap = chain_tx::rules::SectionCap {
        max_items: n(&ob["cap"]["maxItems"]) as u16,
        max_bytes: n(&ob["cap"]["maxBytes"]) as u32,
        max_ru: 0,
    };
    // The cap, from `slot` on: a schedule entry of its own.
    let mut c = w.clone();
    let base = c.rules_at(0).clone();
    let mut wide = base.clone();
    wide.section_caps[4] = cap;
    let t0 = c.sched.slot_start_ms(0).unwrap();
    c.sched = std::rc::Rc::new(chain_tx::schedule::Schedule::new_l(
        vec![
            chain_tx::schedule::Entry::new(1, base.params(), 0, t0),
            chain_tx::schedule::Entry::new(1, wide.params(), slot, t0 + slot * u64::from(base.slot_ms)),
        ],
        nid(v),
    ));
    assert_eq!(c.rules_at(slot).section_caps[4], cap);
    let mut cases = 0;
    for case in ["inOrder", "partAfter", "keysAfter"] {
        let raws: Vec<Vec<u8>> = ob[case]["items"].as_array().unwrap().iter().map(bytes).collect();
        let want = ob[case]["results"].as_array().unwrap();
        assert!(raws.len() <= usize::from(cap.max_items), "{case}: within the cap's items");
        assert!(raws.iter().map(Vec::len).sum::<usize>() as u64 <= u64::from(cap.max_bytes), "{case}: its bytes");
        let mut s = c.s.copy_full();
        let cx = c.cx(slot, &c.rosters, &EveryHolder);
        let mut got = Vec::new();
        for raw in &raws {
            let ev = decode_fault_item(raw).unwrap();
            let mut o = chain_state::Overlay::new(&s);
            match faults::apply(&mut o, &cx, std::slice::from_ref(&ev)).unwrap() {
                Ok(_) => {
                    let d = o.into_diff();
                    s.apply(&d).unwrap();
                    got.push(None);
                }
                Err(r) => got.push(Some((u64::from(r.reject.code), u64::from(r.reject.detail)))),
            }
        }
        let want: Vec<Option<(u64, u64)>> =
            want.iter().map(|r| (r != "applied").then(|| (n(&r["code"]), n(&r["detail"])))).collect();
        assert_eq!(got, want, "oneBlock {case}");
        cases += 1;
    }
    assert_eq!(cases, 3);
}

#[test]
fn the_staged_bundle_vectors() {
    // 6.5's bundle (M2) on 8.staged's world: the whole proof, checked at
    // slot 4 before any staging item lands, gives the items; applied one a
    // block from slot 4, they prove K. Before each later item the same
    // bundle passes again with the items left, and a proposer's recheck,
    // state reads alone, gives them too, with its reads. Then each refusal
    // with its kind, bar or drop, which 6.5's table gives by its code and
    // field alone (draft D, U5); the bundle a node builds from the two
    // votes, of two registrations for a key the lowest wallet's (U4); the
    // widest bundle under these rules; each passing bundle's vote pair and
    // weights; and the two verdicts a relay's senders meet.
    // Every verdict runs with a hook that does nothing and with a counting
    // one, the same verdict both ways.
    let v = vectors();
    let x = &v["8"]["staged"]["bundle"];
    let network = nid(&v);
    let w = staged_world(&v);
    let raw = bytes(&x["bundle"]);
    let bd = EvidenceBundle::decode(&raw).unwrap();
    let p = kept(&w, 4, &raw, "the bundle");
    items_eq(&w, &p.items, &x["items"], "the bundle");
    assert_eq!(p.vote_digests, [bd.a.vote.digest(&network), bd.b.vote.digest(&network)]);
    assert!(p.own, "both votes of one day, under the list the node holds");
    let mut wb = w.clone();
    let applied = x["applied"].as_array().unwrap();
    let rechecks = x["rechecks"].as_array().unwrap();
    assert_eq!((applied.len(), rechecks.len()), (p.items.len(), p.items.len() - 1));
    for (i, it) in p.items.iter().enumerate() {
        let slot = 4 + i as u64;
        if i > 0 {
            let at = format!("slot {slot}");
            assert_eq!(kept(&wb, slot, &raw, &at).items, p.items[i..], "{at}: the items left");
            let rc = &rechecks[i - 1];
            let cx = wb.cx(slot, &wb.rosters, &EveryHolder);
            let (got, reads) = bundle::bundle_recheck(&wb.s, &cx, &raw, &p.roster_roots).unwrap();
            assert_eq!(got, Rechecked::Keep(p.items[i..].to_vec()), "{at}: the recheck");
            assert_eq!(
                (slot, (p.items.len() - i) as u64, reads),
                (n(&rc["atSlot"]), n(&rc["items"]), n(&rc["recheckReads"])),
                "{at}: the recheck's items and reads"
            );
        }
        let b = wb.block(slot, &[], &[], std::slice::from_ref(&it.evidence), &format!("sb{slot}"));
        done_eq(&b.section.items[0], &applied[i], &format!("slot {slot}"));
    }
    // A recheck under another list drops the bundle (E3): its signatures
    // were checked against the one it names.
    let other: BTreeMap<u32, B32> = p.roster_roots.keys().map(|d| (*d, [7; 32])).collect();
    let cx = w.cx(5, &w.rosters, &EveryHolder);
    let (got, _) = bundle::bundle_recheck(&w.s, &cx, &raw, &other).unwrap();
    assert_eq!(got, Rechecked::Drop(chain_tx::codes::Reject::field(chain_tx::codes::VOTE_ROSTER, 2, 0)));

    let refusals = x["refusals"].as_array().unwrap();
    let refusal = |name: &str| refusals.iter().find(|r| r["name"] == name).unwrap();
    let fuller = bytes(&refusal("an announcement's key count other than the bundle's")["bundle"]);
    let held = x["heldByVotePair"].as_array().unwrap();
    let fuller_weight: u64 = held[1]["weights"].as_array().unwrap().iter().map(|e| n(&e[1])).sum();
    // The node's lists held under another root than the votes name, as
    // across two days: the refusal that reads them.
    let mut wo = w.clone();
    for d in [w.day(bd.a.vote.slot), w.day(bd.b.vote.slot)] {
        let k = chain_state::keys::roster(d);
        let mut rec: chain_exec::typed::Roster = chain_exec::typed::get(&wo.s, &k).unwrap();
        rec.roster_root = [0; 32];
        chain_exec::typed::put(&mut wo.s, &k, &rec).unwrap();
    }
    // 6.5's table is the vector's, row for row.
    let kinds: Vec<((u16, u32), bundle::Kind)> = x["kinds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| {
            let kind = if k["kind"] == "bar" { bundle::Kind::Bar } else { bundle::Kind::Drop };
            ((n(&k["code"]) as u16, n(&k["field"]) as u32), kind)
        })
        .collect();
    let mut table = bundle::BUNDLE_KINDS.to_vec();
    table.sort_by_key(|(p, _)| *p);
    assert_eq!(table, kinds, "6.5's table");
    for r in refusals {
        let name = r["name"].as_str().unwrap();
        let raw = match r.get("bundle") {
            Some(b) => bytes(b),
            None => {
                // A bundle past the largest valid one: each key of
                // `foreign` twice.
                let mut over = bd.clone();
                over.foreign = bd.foreign.iter().flat_map(|k| [k.clone(), k.clone()]).collect();
                let over = over.encode().unwrap();
                assert_eq!(over.len() as u64, n(&r["bundleBytes"]), "{name}");
                assert!(over.starts_with(&bytes(&r["bundleStart"])), "{name}");
                over
            }
        };
        let announced = match name {
            "an announcement's key count other than the bundle's" => Some((5, fuller_weight)),
            "an announcement's weight other than the bundle's" => Some((2, fuller_weight + 1)),
            _ => None,
        };
        let world = if name.ends_with("under a list held by another root") { &wo } else { &w };
        let (got, kind) = match verdict(world, 4, &raw, announced).0 {
            Verdict::Bar(r) => (r, "bar"),
            Verdict::Drop(r) => (r, "drop"),
            Verdict::Keep(_) => panic!("{name}: kept"),
        };
        assert_eq!(
            (kind, u64::from(got.code), u64::from(got.detail)),
            (r["verdict"].as_str().unwrap(), n(&r["refusal"]["code"]), n(&r["refusal"]["detail"])),
            "{name}"
        );
        let by_table = if bundle::kind_of(&got) == Some(bundle::Kind::Bar) { "bar" } else { "drop" };
        assert_eq!(by_table, kind, "{name}: its kind by its code and field");
    }
    assert_eq!(refusals.len(), 13);

    // M2: built from b first, with an unnamed key's registration among
    // the 12 the node holds.
    let unnamed = EvidenceBundle::decode(&bytes(&refusal("a key no description names")["bundle"])).unwrap();
    let mut regs: Vec<ForeignKeyReg> = bd.foreign.clone();
    regs.extend(unnamed.foreign.iter().filter(|k| !bd.foreign.contains(k)).cloned());
    regs.reverse();
    assert_eq!(regs.len(), 12, "{}", x["built"]["from"]);
    let cx = w.cx(4, &w.rosters, &EveryHolder);
    let built = bundle::build_bundle(&w.s, &cx, &bd.b, &bd.a, &regs).unwrap().unwrap();
    assert_eq!(chain_tx::hash::hex(&built), x["built"]["bundle"].as_str().unwrap(), "the built bundle");
    // U4: a second valid registration of the first foreign key, key 12,
    // under another wallet. Builders take the lowest wallet, whatever order
    // they hold them in: with the other wallet above, the bundle above;
    // with it below, a bundle naming it, the same bytes for every builder.
    let second = &x["built"]["secondRegistration"];
    let keys = test_keys();
    let k12 = &keys[12];
    let regw = bd.foreign.iter().find(|k| k.key_id() == k12.key_id).expect("key 12 a foreign key").wallet;
    let reg = |label: &Json| {
        let wl = wallet(label.as_str().unwrap());
        ForeignKeyReg {
            pubkey: k12.pubkey,
            wallet: wl,
            pop: k12.sign_pop(&chain_tx::consensus::pop_digest(&network, &k12.key_id, &wl)),
        }
    };
    let (hi, lo) = (reg(&second["walletAbove"]), reg(&second["walletBelow"]));
    assert!(hi.wallet > regw && lo.wallet < regw, "one wallet above the bundle's, one below");
    let forward: Vec<ForeignKeyReg> = regs.iter().rev().cloned().collect();
    let build = |other: &ForeignKeyReg, first: bool| {
        let rs = if first {
            [vec![other.clone()], forward.clone()].concat()
        } else {
            [regs.clone(), vec![other.clone()]].concat()
        };
        bundle::build_bundle(&w.s, &cx, &bd.b, &bd.a, &rs).unwrap().unwrap()
    };
    assert_eq!((build(&hi, true), build(&hi, false)), (built.clone(), built.clone()), "the wallet above: the bundle");
    let below = bytes(&second["bundleBelow"]);
    assert_eq!((build(&lo, true), build(&lo, false)), (below.clone(), below.clone()), "the wallet below");
    assert_ne!(below, built);
    assert_eq!(kept(&w, 4, &below, "the bundle naming the wallet below").items.len(), p.items.len());

    let widest = bytes(&x["widest"]["bundle"]);
    items_eq(&w, &kept(&w, 4, &widest, "the widest").items, &x["widest"]["items"], "the widest");

    // Each passing bundle's vote pair and weights (the node's holding,
    // `held`, is the node's): K's own two votes, the whole bundle of K
    // and K2, K's again, and the bundle at slot 5 without the keys block 4
    // made live, which gives the items left.
    let mut w5 = w.clone();
    w5.block(4, &[], &[], &[p.items[0].evidence.clone()], "sb4");
    let Evidence::Keys(live) = &p.items[0].evidence else { panic!("kind 3 first") };
    let mut trimmed = bd.clone();
    trimmed.foreign.retain(|k| !live.contains(k));
    let trimmed = trimmed.encode().unwrap();
    let t = kept(&w5, 5, &trimmed, "without its live keys");
    assert_eq!(t.items, p.items[1..], "without its live keys: the items left");
    let passed =
        [(&p, &raw), (&kept(&w, 4, &fuller, "the whole bundle of K and K2"), &fuller), (&p, &raw), (&t, &trimmed)];
    assert_eq!(held.len(), passed.len());
    for (h, (got, raw)) in held.iter().zip(passed) {
        let at = h["name"].as_str().unwrap();
        let digests: Vec<B32> = h["voteDigests"].as_array().unwrap().iter().map(b32).collect();
        let weights: Vec<(B32, u64)> =
            h["weights"].as_array().unwrap().iter().map(|e| (b32(&e[0]), n(&e[1]))).collect();
        assert_eq!((got.vote_digests.to_vec(), got.keys.clone()), (digests, weights), "{at}");
        assert_eq!(chain_tx::consensus::bundle_id(raw), Some(b32(&h["chunkRoot"])), "{at}: its chunkRoot");
    }

    // The relay's two verdicts: at a head six days on, the bundle is out
    // of the window, of the second kind; the junk bundle's last proof is
    // another key's, of the first.
    let relay = &x["relay"];
    for (case, raw) in [("stale", raw.clone()), ("junk", bytes(&relay["junk"]["bundle"]))] {
        let r = &relay[case];
        let (got, kind) = match verdict(&w, n(&r["atSlot"]), &raw, None).0 {
            Verdict::Bar(r) => (r, "bar"),
            Verdict::Drop(r) => (r, "drop"),
            Verdict::Keep(_) => panic!("{case}: kept"),
        };
        assert_eq!(
            (kind, u64::from(got.code), u64::from(got.detail)),
            (r["verdict"].as_str().unwrap(), n(&r["refusal"]["code"]), n(&r["refusal"]["detail"])),
            "the relay's {case} bundle"
        );
    }
}

#[test]
fn the_bundle_checks_the_vectors_leave_out() {
    // 6.5's checks no vector of 8.staged.bundle reaches, each on its
    // bundle with one thing changed, refused with its kind: a version
    // other than 1, past 64 chunks, a key twice, keyId no signer of both,
    // two votes that don't conflict, a foreign key that isn't a BLS key, a
    // signature that doesn't verify; and the intersection under a list
    // held by another root, where keyId's rule is of the second kind and
    // the announcement's figures are hints. The hook runs before each
    // proof the check reaches.
    use chain_tx::codes::{self, Reject};
    let v = vectors();
    let x = &v["8"]["staged"]["bundle"];
    let network = nid(&v);
    let w = staged_world(&v);
    let raw = bytes(&x["bundle"]);
    let bd = EvidenceBundle::decode(&raw).unwrap();
    let field = |code: u16, f: u32, place: u32| Reject::field(code, f, place).detail;
    let mut v2 = raw.clone();
    v2[3] = 2;
    assert_eq!(refused(&w, 4, &v2, None), ("bar", codes::STAGED_FORM, 0), "version 2");
    assert_eq!(refused(&w, 4, &[], None), ("bar", codes::STAGED_FORM, 0), "no bytes");
    let mut long = raw.clone();
    long.resize(64 * 16_384 + 1, 0);
    assert_eq!(refused(&w, 4, &long, None), ("bar", codes::STAGED_FORM, 0), "past 64 chunks");
    let mut twice = bd.clone();
    twice.foreign = [&bd.foreign[..1], &bd.foreign[..10]].concat();
    let twice = twice.encode().unwrap();
    assert_eq!(twice.len(), raw.len(), "within the size bound");
    assert_eq!(
        refused(&w, 4, &twice, None),
        ("bar", codes::STAGED_HELD, field(codes::STAGED_HELD, 4, 2)),
        "a key twice"
    );
    // keyId a roster key that signs neither vote.
    let other = w.rosters.0[&w.day(1)].iter().map(|e| e.key_id).find(|k| *k != bd.key_id).unwrap();
    let mut off = bd.clone();
    off.key_id = other;
    assert_eq!(
        refused(&w, 4, &off.encode().unwrap(), None),
        ("drop", codes::NOT_IN_ROSTER, field(codes::NOT_IN_ROSTER, 1, 0)),
        "keyId no signer of both"
    );
    // b at slot 2, epoch 1, source 0: neither a double vote nor a surround.
    let mut apart = bd.clone();
    apart.b.vote.slot = 2;
    apart.b.vote.target.epoch = 1;
    if apart.b.vote.digest(&network) < apart.a.vote.digest(&network) {
        std::mem::swap(&mut apart.a, &mut apart.b);
    }
    assert_eq!(refused(&w, 4, &apart.encode().unwrap(), None), ("bar", codes::NOT_CONFLICTING, 0), "no conflict");
    // A foreign key that isn't a BLS key, named in b's description in its
    // place by keyId.
    let mut junk = bd.clone();
    let old = junk.foreign[3].key_id();
    junk.foreign[3].pubkey = [0xff; 48];
    let new = junk.foreign[3].key_id();
    for fc in junk.b.desc.foreign.iter_mut().filter(|fc| fc.key_id == old) {
        fc.key_id = new;
    }
    junk.b.desc.foreign.sort_by_key(|fc| fc.key_id);
    junk.foreign.sort_by_key(|k| k.key_id());
    let place = junk.foreign.iter().position(|k| k.key_id() == new).unwrap() as u32 + 1;
    assert_eq!(
        refused(&w, 4, &junk.encode().unwrap(), None),
        ("bar", codes::AUTH_POP, field(codes::AUTH_POP, 4, place)),
        "a foreign key that isn't a BLS key"
    );
    // a's signature b's: it decodes and doesn't verify, of the second kind.
    let mut sig = bd.clone();
    sig.a.signature = bd.b.signature;
    let sig = sig.encode().unwrap();
    assert_eq!(
        refused(&w, 4, &sig, None),
        ("drop", codes::VOTE_SIGNATURE, field(codes::VOTE_SIGNATURE, 2, 0)),
        "a signature that doesn't verify"
    );
    // Check 4's pieces of the foreign keys' decoding come first.
    let check4 =
        |raw: &[u8]| (EvidenceBundle::decode(raw).unwrap().foreign.len() as u32).div_ceil(bundle::PIECE_KEYS as u32);
    assert_eq!(
        verdict(&w, 4, &sig, None).1,
        check4(&sig) + 2,
        "the hook before check 4's piece, a's one piece and its pairing alone"
    );
    // A proof that fails at its place: the hook before both signatures and
    // each proof up to it.
    let refusals = x["refusals"].as_array().unwrap();
    let r = refusals.iter().find(|r| r["name"] == "a key whose proof is another key's").unwrap();
    let place = n(&r["refusal"]["detail"]) as u32 & 0xffff;
    let proof = bytes(&r["bundle"]);
    assert_eq!(
        verdict(&w, 4, &proof, None).1,
        check4(&proof) + 4 + place,
        "check 4's piece, both signatures' piece and pairing"
    );
    // Q1b: the day's list held under another root. keyId's rule reads the
    // lists the node holds then, 0x2C01 field 1, place 1, of the second
    // kind (the reference, U5), and the announcement's figures are
    // hints, so the fuller bundle passes whatever they say.
    let mut wo = w.clone();
    let day = w.day(1);
    let k = chain_state::keys::roster(day);
    let mut rec: chain_exec::typed::Roster = chain_exec::typed::get(&wo.s, &k).unwrap();
    rec.roster_root = [0; 32];
    chain_exec::typed::put(&mut wo.s, &k, &rec).unwrap();
    let by = |name: &str| bytes(&refusals.iter().find(|r| r["name"] == name).unwrap()["bundle"]);
    assert_eq!(
        refused(&wo, 4, &by("keyId not the lowest key both votes carry"), None),
        ("drop", codes::NOT_IN_ROSTER, field(codes::NOT_IN_ROSTER, 1, 1)),
        "keyId's rule under another root"
    );
    let fuller = by("an announcement's key count other than the bundle's");
    match verdict(&wo, 4, &fuller, Some((5, 1))).0 {
        Verdict::Keep(p) => assert!(!p.own, "under another root"),
        got => panic!("the fuller bundle under another root: {got:?}"),
    }
    // A state read that fails is the node's, never the bundle's: the check
    // and the recheck return it as an error, and the node keeps the bundle.
    let roster = chain_state::keys::roster(day);
    let failing = Failing { s: &w.s, key: roster.clone() };
    let cx = w.cx(4, &w.rosters, &EveryHolder);
    assert!(bundle::bundle_verdict(&failing, &cx, &raw, None, &mut || {}).is_err(), "the check: a read refused");
    assert!(
        bundle::bundle_recheck(&failing, &cx, &raw, &kept(&w, 4, &raw, "the bundle").roster_roots).is_err(),
        "the recheck: a read refused"
    );
    // E3's recheck drops what the check would, each of 6.5's second kind:
    // keyId not the lowest key both votes carry, by the lists the node
    // holds, a foreign key missing, keyId no signer of both, a vote out of
    // the window.
    let roots = kept(&w, 4, &raw, "the bundle").roster_roots;
    let recheck = |slot: u64, raw: &[u8]| {
        let cx = w.cx(slot, &w.rosters, &EveryHolder);
        match bundle::bundle_recheck(&w.s, &cx, raw, &roots).unwrap().0 {
            Rechecked::Drop(r) => (r.code, r.detail),
            Rechecked::Keep(_) => (0, 0),
        }
    };
    let missing = by("a foreign key missing");
    let detail =
        n(&refusals.iter().find(|r| r["name"] == "a foreign key missing").unwrap()["refusal"]["detail"]) as u32;
    for (at, slot, raw, want) in [
        (
            "keyId not the lowest",
            4,
            by("keyId not the lowest key both votes carry"),
            (codes::NOT_IN_ROSTER, field(codes::NOT_IN_ROSTER, 1, 1)),
        ),
        ("a foreign key missing", 4, missing, (codes::VOTE_COUNTS, detail)),
        (
            "keyId no signer of both",
            4,
            off.encode().unwrap(),
            (codes::NOT_IN_ROSTER, field(codes::NOT_IN_ROSTER, 1, 0)),
        ),
        ("out of the window", 28, raw.clone(), (codes::EVIDENCE_TOO_OLD, field(codes::EVIDENCE_TOO_OLD, 2, 0))),
    ] {
        assert_eq!(recheck(slot, &raw), want, "the recheck: {at}");
        let r = Reject { code: want.0, detail: want.1 };
        assert_eq!(bundle::kind_of(&r), Some(bundle::Kind::Drop), "the recheck's {at}: a drop");
    }
}

#[test]
fn a_key_sum_in_pieces_checks_as_the_counted_sum() {
    // Bls's running sum (6.5's pieces) on a real vote: 8.staged's vote b,
    // K and 11 foreign keys, summed in pieces of 5 and 7, then counted 2
    // each, verifies as verify_counted does; a key out of the list, another
    // digest or the sum of no key fails, and a key that isn't one stops
    // the sum.
    use chain_exec::consensus::{Bls, Counted};
    let bls = common::bls::KeysBls;
    let v = vectors();
    let w = staged_world(&v);
    let bd = EvidenceBundle::decode(&bytes(&v["8"]["staged"]["bundle"]["bundle"])).unwrap();
    let k = w.rosters.0[&w.day(1)].iter().find(|e| e.key_id == bd.key_id).unwrap().pubkey;
    let mut keys: Vec<[u8; 48]> = vec![k];
    keys.extend(bd.foreign.iter().map(|r| r.pubkey));
    let digest = bd.b.vote.digest(&nid(&v));
    let ones: Vec<(&[u8; 48], u16)> = keys.iter().map(|k| (k, 1)).collect();
    assert_eq!(bls.verify_counted(&digest, &ones, &bd.b.signature), Counted::Verifies);
    let first = bls.key_sum(None, &ones[..5]).unwrap();
    let sum = bls.key_sum(Some(first), &ones[5..]).unwrap();
    assert_eq!(bls.key_sum(None, &ones), Some(sum), "the pieces sum as one");
    assert_eq!(bls.verify_sum(&digest, &sum, &bd.b.signature), Counted::Verifies);
    assert_eq!(bls.verify_sum(&[9; 32], &sum, &bd.b.signature), Counted::Fails, "another digest");
    let less = bls.key_sum(None, &ones[1..]).unwrap();
    assert_eq!(bls.verify_sum(&digest, &less, &bd.b.signature), Counted::Fails, "a key out of the sum");
    let none = bls.key_sum(None, &[]).unwrap();
    assert_eq!(bls.verify_sum(&digest, &none, &bd.b.signature), Counted::Fails, "the sum of no key");
    assert_eq!(bls.key_sum(Some(first), &[(&[0xff; 48], 1)]), None, "a key that isn't one");
    let mut bad = bd.b.signature;
    bad[0] = 0;
    assert_eq!(bls.verify_sum(&digest, &sum, &bad), Counted::Undecodable);
    let twos: Vec<(&[u8; 48], u16)> = keys.iter().map(|k| (k, 2)).collect();
    assert_eq!(bls.key_sum(None, &twos), bls.key_sum(Some(sum), &ones), "a count of 2, the key twice");
}

#[test]
fn a_node_that_keeps_the_points_decodes_each_key_once() {
    // 8.3's pricing ("a node keeps the points"), pinned with a BLS that
    // keeps them as a node does (`KeptBls`). At the anchor, AUTH's checks
    // decode each key without keeping it (its key check and its proof),
    // and the fix names the roster's keys and keeps none; the sync at the
    // head keeps them, one decode each. Then blocks whose VOTES carry
    // every key's votes, and a FAULTS item proving a key's double vote,
    // decode no key again, however many checks read it.
    let v = vectors();
    let acc = small("kp", 0, 8, 100);
    let kept = std::rc::Rc::new(common::bls::KeptBls::new());
    let mut w = anchor_world_with(&hour_rules(nid(&v)), test_keys(), &borrowed(&acc), kept.clone());
    assert_eq!((kept.0.borrow().len(), kept.1.borrow().len()), (0, 8), "the fix queues its keys and keeps none");
    let synced = kept.sync(&w.s, &w.rosters, &w.sched, w.head.0);
    assert_eq!((synced.held, synced.added, synced.declined), (8, 8, 0));
    assert!(kept.1.borrow().is_empty(), "the sync drops the queue");
    let at_anchor = (kept.0.borrow().len(), kept.0.borrow().decoded());
    assert_eq!(at_anchor, (8, 3 * 8), "two check decodes and the sync's keep for each key");
    let tdh: Vec<([u8; 20], u64)> = acc.iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    w.tdh_day(N0, &tdh);
    let mut f = Fork::new(w, "kp-");
    f.run(1..12, None, None, &BTreeMap::new());
    let votes: usize = f.items_at.values().map(Vec::len).sum();
    assert!(votes > 0, "VOTES carried votes");
    let key = 2usize;
    let s = f.w.slot_of(f.w.epoch(11), key).unwrap();
    let ev = f.w.double_votes(s, key, &["kp a", "kp b"], None, None);
    let raw = evidence(f.w.keys[key].key_id, ev[0].clone(), ev[1].clone());
    let out = f.w.block(12, &[], &[], &[decode_fault_item(&raw).unwrap()], "kp12");
    assert_eq!(out.faults.len(), 1, "the double vote proven");
    assert_eq!((kept.0.borrow().len(), kept.0.borrow().decoded()), at_anchor, "the checks decoded no kept key again");
    let synced = kept.sync(&f.w.s, &f.w.rosters, &f.w.sched, f.w.head.0);
    assert_eq!((synced.held, synced.added), (8, 0), "the later fixes' rosters hold the same keys");
    assert_eq!(kept.0.borrow().decoded(), at_anchor.1);
}

#[test]
fn the_fault_key_move_vector() {
    // 8.5: a fault of a key that moved account the same day. Address
    // account X (wallet x2) lists key 19 in slot 1, and N0 + 1's roster
    // carries it under X. x2 binds to P from N0 + 1 at slot 5 and P lists
    // the key. The key signs twice in epoch 2; the evidence in block 6
    // names both X, through the day's roster, and P, through KeyAuth, and
    // opens both incidents.
    let v = vectors();
    let x = &v["8"]["faultKeyMove"];
    let (mut w, p) = auth_world(&v);
    let mut leaves: Vec<chain_exec::tdh::TdhLeaf> = auth_tdh(&v)
        .into_iter()
        .map(|(wa, t)| chain_exec::tdh::TdhLeaf {
            wallet: wa,
            cid: cid_of(&wa),
            identity_tdh: t,
            wallet_tdh: t,
            wallet_count: 1,
        })
        .collect();
    leaves.push(leaf("x2", b"cidx2", 80));
    leaves.sort_by_key(|l| l.wallet);
    w.tdh_leaves(N0, leaves);
    let (key, xa) = (19usize, account("x2"));
    let kid = w.keys[key].key_id;
    let it = w.auth("x2", &[(key, 1)], ZERO, 1);
    w.apply_auth(1, &it).unwrap();
    for s in 1..6 {
        w.block(s, &[], &[], &[], &format!("m{s}"));
    }
    chain_exec::bindings::bind(
        &mut w.s,
        &p,
        &wallet("x2"),
        2,
        chain_tx::hash::keccak256(b"cidp1"),
        N0 + 1,
        5,
        &chain_tx::ids::asset_fake6529(),
    )
    .unwrap();
    let it = w.auth("x2", &[(key, 1)], p, 1);
    w.apply_auth(5, &it).unwrap();
    let s = w.slot_of(2, key).unwrap();
    let mut d = w.double_votes(s, key, &["h1", "h2"], None, Some(root("m4")));
    let ev = evidence(kid, d.remove(0), d.remove(0));
    evidence_eq(&ev, &x["evidence"], "faultKeyMove");
    let got = w.block(6, &[], &[], &[decode_fault_item(&ev).unwrap()], "m6");
    faulted_eq(&got.faults[0], &x["applied"], "faultKeyMove");
    let mut accts: Vec<B32> = got.faults[0].incidents.iter().map(|i| i.account).collect();
    accts.sort_unstable();
    let mut want = vec![b32(&x["accounts"]["X"]), b32(&x["accounts"]["P"])];
    want.sort_unstable();
    assert_eq!((accts, (xa, p)), (want, (b32(&x["accounts"]["X"]), b32(&x["accounts"]["P"]))));
}

/// faultMerged's world (8.5, a merge after the fault, review 13's M8):
/// identity Q names key 21 on day N0, and N0 + 1's roster carries it; the
/// key signs twice on N0 + 1; then Q merges into P (5.7's step 1, as the
/// reference's `IS.start_merge` writes it between blocks). Returns the
/// world, P, Q, the fault's slot and its evidence.
fn fault_merged_world(v: &Json) -> (World, B32, B32, u64, Vec<u8>) {
    use chain_exec::typed::{self, Principal};
    let x = &v["8"]["faultMerged"];
    let (mut w, p) = auth_world(v);
    let q = w.principal("Q merge", &[wallet("q7")], 1, ZERO);
    let mut leaves: Vec<chain_exec::tdh::TdhLeaf> = auth_tdh(v)
        .into_iter()
        .map(|(wa, t)| chain_exec::tdh::TdhLeaf {
            wallet: wa,
            cid: cid_of(&wa),
            identity_tdh: t,
            wallet_tdh: t,
            wallet_count: 1,
        })
        .collect();
    leaves.push(leaf("q7", b"cidq7", 60));
    leaves.sort_by_key(|l| l.wallet);
    w.tdh_leaves(N0, leaves);
    assert_eq!((q, p), (b32(&x["accounts"]["Q"]), b32(&x["accounts"]["P"])));
    let key = 21usize;
    let kid = w.keys[key].key_id;
    assert_eq!(kid, b32(&x["keyId"]));
    let it = w.auth("q7", &[(key, 1)], q, 1);
    w.block(1, &[], std::slice::from_ref(&it), &[], "q1");
    for s in 2..4 {
        w.block(s, &[], &[], &[], &format!("q{s}"));
    }
    assert_eq!(w.roster_account(N0 + 1, &kid), Some(q));
    let s = w.slot_of(2, key).unwrap();
    assert_eq!(s, n(&x["faultSlot"]));
    for t in 4..=s {
        w.block(t, &[], &[], &[], &format!("q{t}"));
    }
    let mut d = w.double_votes(s, key, &["h1", "h2"], None, Some(root("q4")));
    let ev = evidence(kid, d.remove(0), d.remove(0));
    evidence_eq(&ev, &x["evidence"], "faultMerged");
    let block = chain_exec::params::Block { height: w.height, time_ms: w.sched.slot_start_ms(w.head.0).unwrap() };
    chain_exec::bindings::rule::start_merge(&mut w.s, &p, &q, N0 + 1, block, &chain_tx::ids::asset_fake6529()).unwrap();
    let merged = typed::get::<Principal, _>(&w.s, &chain_state::keys::principal(&q)).unwrap();
    assert_eq!(
        (merged.merged_into, u64::from(merged.status)),
        (b32(&x["mergedInto"]), n(&x["status"])),
        "faultMerged: Q merging into P"
    );
    (w, p, q, s, ev)
}

#[test]
fn the_fault_merged_vector() {
    // 8.5, a merge after the fault: the evidence names Q and, through Q's
    // mergedInto, P, and both open incidents. The reference model
    // follows section 5.1 and processes MERGE_WORK before FAULTS.
    // As in a block on the chain, MERGE_WORK's step 3
    // ends Q's authorization, so Q is off the candidate list when the
    // evidence lands. Its incident's hook reads its ValidatorAuth alone and
    // writes no entry, hook (1, 0), and the item's work is 25,200.
    use chain_exec::typed::{self, ValidatorAuth};
    let v = vectors();
    let x = &v["8"]["faultMerged"];
    let (mut w, p, q, s, ev) = fault_merged_world(&v);
    let got = w.block(s + 1, &[], &[], &[decode_fault_item(&ev).unwrap()], &format!("q{}", s + 1));
    let va = typed::get::<ValidatorAuth, _>(&w.s, &chain_state::keys::validator_auth(&q)).unwrap();
    assert_eq!((va.keys, va.candidate_at), (0, 0), "MERGE_WORK's step 3 ended Q's authorization before FAULTS");
    faulted_eq(&got.faults[0], &x["applied"], "faultMerged");
    assert_eq!(got.faults[0].work, 25_200);
    let want = &x["applied"]["incidents"];
    let qi = want.as_array().unwrap().iter().position(|i| b32(&i["account"]) == q).unwrap();
    assert_eq!((n(&want[qi]["hookReads"]), n(&want[qi]["hookWrites"])), (1, 0), "Q's hook: off the list");
    incident_eq(&incident_of(&w.s, &q), &x["incidents"]["Q"], "faultMerged: Q");
    incident_eq(&incident_of(&w.s, &p), &x["incidents"]["P"], "faultMerged: P");
}

#[test]
fn the_exclusion_moves_binding_vector() {
    // 5.7 and 8.5, the exclusion follows the wallet: address account g4 is
    // excluded by its key's double vote; the same day its wallet binds to
    // a new identity Y, which takes g4's incident. Y lists the key that
    // day (check 10 lets it), and the next fix leaves Y off the roster.
    let v = vectors();
    let x = &v["8"]["exclusionMoves"]["binding"];
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    let (lab, key) = ("g4", 7usize);
    let kid = w.keys[key].key_id;
    let xa = account(lab);
    for s in 1..4 {
        w.block(s, &[], &[], &[], &format!("xm{s}"));
    }
    let s = w.slot_of(1, key).unwrap();
    let mut d = w.double_votes(s, key, &["h1", "h2"], None, Some(root("xm2")));
    let ev = evidence(kid, d.remove(0), d.remove(0));
    evidence_eq(&ev, &x["evidence"], "exclusionMoves.binding");
    let got = w.block(4, &[], &[], &[decode_fault_item(&ev).unwrap()], "xm4");
    faulted_eq(&got.faults[0], &x["applied"], "exclusionMoves.binding");
    incident_eq(&incident_of(&w.s, &xa), &x["accountIncident"], "the address account's incident");
    let y = w.principal("Y moves", &[wallet(lab)], 1, ZERO);
    assert_eq!((xa, y, kid), (b32(&x["account"]), b32(&x["identity"]), b32(&x["keyId"])));
    incident_eq(&incident_of(&w.s, &y), &x["identityIncident"], "the identity's incident, taken");
    let tdh: Vec<([u8; 20], u64)> = genesis().iter().map(|(l, _, t)| (wallet(l), *t)).collect();
    w.tdh_day(N0, &tdh);
    let it = w.auth(lab, &[(key, 1)], y, 1);
    let listed = w.apply_auth(5, &it).unwrap();
    applied_auth_eq(&listed, &it, &x["listed"], "exclusionMoves.binding: listed");
    for t in 5..7 {
        w.block(t, &[], &[], &[], &format!("xm{t}"));
    }
    let after = &x["rosterAfter"];
    let day = n(&after["day"]) as u32;
    assert_eq!(day, N0 + 2);
    assert_eq!(w.roster_account(day, &kid), None, "Y off N0 + 2's roster");
    let keys: Vec<B32> = w.rosters.0[&day].iter().map(|e| e.key_id).collect();
    assert_eq!(keys, after["keys"].as_array().unwrap().iter().map(b32).collect::<Vec<_>>());
    assert!(w.rosters.0[&day].iter().all(|e| e.account != y));
}

#[test]
fn the_safety_vectors() {
    // 8.5's class S under C11's options: day N0's keys sign twice, the
    // heaviest first, one item a block from slot 4, until the one after
    // the item that passes a third of W; then the raise, one key a unit
    // at a budget of one unit a block, until FaultRaise is gone.
    let v = vectors();
    for (name, c) in v["8"]["safety"].as_object().unwrap() {
        // `raiseMoves`, a second day crossing while the first's raise
        // runs, has its own test.
        if name == "raiseMoves" {
            continue;
        }
        // `raiseRetention` has its own test.
        if name == "raiseRetention" {
            continue;
        }
        let mut rules = log_rules(nid(&v));
        rules.fault_exclusion_from = n(&c["faultExclusionFrom"]) as u8;
        rules.safety_exclusion = n(&c["safetyExclusion"]) as u8;
        let mut w = anchor_world(&rules, test_keys(), &borrowed(&genesis()));
        for s in 1..4 {
            w.block(s, &[], &[], &[], &format!("sv{s}"));
        }
        let mut order = w.rosters.0[&N0].clone();
        order.sort_by(|a, b| b.weight.cmp(&a.weight).then(a.key_id.cmp(&b.key_id)));
        let log = c["log"].as_array().unwrap();
        for (slot, (i, e)) in (4u64..).zip(log.iter().enumerate()) {
            let at = format!("{name}: slot {slot}");
            assert_eq!(n(&e["slot"]), slot, "{at}");
            let mut faults = Vec::new();
            if e.get("keyId").is_some() {
                let ent = order[i];
                assert_eq!(ent.key_id, b32(&e["keyId"]), "{at}: the order");
                let key = w.tk(&ent.key_id);
                let s = w.slot_of(1, key).unwrap();
                let mut d = w.double_votes(s, key, &["sa", "sb"], None, Some(root("sv2")));
                let (a, b) = (d.remove(0), d.remove(0));
                faults.push(decode_fault_item(&evidence(ent.key_id, a, b)).unwrap());
            }
            w.budget = Some(1);
            let b = w.block(slot, &[], &[], &faults, &format!("sv{slot}"));
            if let Some(a) = e.get("applied") {
                faulted_eq(&b.faults[0], a, &at);
                fault_day_eq(&w.s, N0, &e["faultDay"], &at);
            }
            raise_eq(&b.system.raise, &e["safetyRaise"], &at);
        }
        assert!(!chain_state::records::exists(&w.s, &chain_state::keys::fault_raise()).unwrap(), "{name}: raised");
        fault_day_eq(&w.s, N0, &c["faultDay"], name);
        for (a, want) in c["incidents"].as_object().unwrap() {
            let a = b32(&Json::String(format!("0x{a}")));
            incident_eq(&incident_of(&w.s, &a), want, name);
        }
    }
}

#[test]
fn the_kept_naming_vector() {
    // 7.2's naming under a KEPT roster for a key another account took.
    use chain_exec::typed::{self, KeyAuth};
    let v = vectors();
    let x = &v["8"]["keptNaming"];
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    let leases: Vec<u64> = x["leaseAtMs"].as_array().unwrap().iter().map(n).collect();
    assert_eq!(leases, [w.lease_at(2), w.lease_at(6)], "keptNaming's fixes lease at their own times");
    let kid = w.keys[7].key_id;
    let g4 = account("g4");
    w.fix_roster(2, N0 + 1);
    let drop = w.auth("g4", &[], ZERO, 2);
    w.apply_auth(3, &drop).unwrap();
    for (l, _, _) in genesis() {
        let a = account(&l);
        let i = incident_of(&w.s, &a);
        typed::put(&mut w.s, &chain_state::keys::incident(&a), &typed::Incident { excluded_until_day: N0 + 5, ..i })
            .unwrap();
        w.refresh(&[a]);
    }
    let fix = w.fix_roster(6, N0 + 2);
    roster_eq(&fix.record, &x["keptRoster"], "keptNaming");
    let mut tdh: Vec<([u8; 20], u64)> = genesis().iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    tdh.push((wallet("kn"), 120));
    w.tdh_day(N0 + 1, &tdh);
    let it = w.auth("kn", &[(7, 1)], ZERO, 1);
    let took = w.apply_auth(8, &it).unwrap();
    applied_auth_eq(&took, &it, &x["taken"], "keptNaming: taken");
    let rec = typed::get::<KeyAuth, _>(&w.s, &chain_state::keys::key_auth(&kid)).unwrap();
    let k = &x["keyAuth"];
    assert_eq!(
        (rec.account, rec.pubkey.0.to_vec(), rec.share, rec.status, rec.changed_day, rec.index),
        (
            b32(&k["account"]),
            bytes(&k["pubkey"]),
            n(&k["share"]) as u16,
            n(&k["status"]) as u8,
            n(&k["changedDay"]) as u32,
            n(&k["index"]) as u8
        )
    );
    assert_eq!(w.roster_account(N0 + 2, &kid), Some(b32(&x["rosterAccount"])));
    assert_eq!(b32(&x["rosterAccount"]), g4);
    assert_eq!(w.naming_account(N0 + 2, &kid), None);
    assert!(x["namedBy"].is_null());
}

#[test]
fn the_scan_clamp_vector() {
    // 8.1's scan: a step at 4,000 RU reads the last of the seven genesis
    // candidates; the accounts at indices 0 and 1 then leave the list;
    // the next scan reads the five left.
    use chain_exec::typed::{self, CandidateAt, RosterScan};
    let v = vectors();
    let x = &v["8"]["scanClamp"];
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    let tdh: Vec<([u8; 20], u64)> = genesis().iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    w.tdh_day(N0, &tdh);
    let state_eq = |w: &World, want: &Json, at: &str| {
        let sc = typed::get::<RosterScan, _>(&w.s, &chain_state::keys::roster_scan()).unwrap();
        let r = &want["rosterScan"];
        assert_eq!(
            (sc.scan_day, sc.next, sc.finished_day, sc.candidates, sc.oldest_roster),
            (
                n(&r["scanDay"]) as u32,
                n(&r["next"]) as u32,
                n(&r["finishedDay"]) as u32,
                n(&r["candidates"]) as u32,
                n(&r["oldestRoster"]) as u32
            ),
            "{at}: RosterScan"
        );
        let list: Vec<B32> = (0..sc.candidates)
            .map(|i| typed::get::<CandidateAt, _>(&w.s, &chain_state::keys::candidate_at(i)).unwrap().account)
            .collect();
        assert_eq!(list, want["list"].as_array().unwrap().iter().map(b32).collect::<Vec<_>>(), "{at}: the list");
    };
    let scanned_eq = |got: &chain_exec::consensus::roster::Scanned, want: &Json, at: &str| {
        assert_eq!(got.work, n(&want["work"]), "{at}: work");
        let accts: Vec<(B32, u64, u64)> = want["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| (b32(&a["account"]), n(&a["weight"]), n(&a["work"])))
            .collect();
        assert_eq!(got.accounts, accts, "{at}: accounts");
    };
    let first = w.roster_scan(n(&x["first"]["budget"]));
    scanned_eq(&first, &x["first"], "first");
    state_eq(&w, &x["first"]["after"], "first");
    let label: BTreeMap<B32, String> = genesis().iter().map(|(l, _, _)| (account(l), l.clone())).collect();
    for (i, l) in x["leave"].as_array().unwrap().iter().enumerate() {
        let a = typed::get::<CandidateAt, _>(&w.s, &chain_state::keys::candidate_at(i as u32)).unwrap().account;
        assert_eq!(a, b32(&l["account"]));
        let it = w.auth(&label[&a], &[], ZERO, 2);
        assert_eq!(
            chain_tx::hash::hex(&chain_tx::consensus::encode_auth_item(&it).unwrap()),
            l["itemBytes"].as_str().unwrap()
        );
        w.apply_auth(1, &it).unwrap();
        state_eq(&w, &l["after"], &format!("leave {i}"));
    }
    let rest = w.roster_scan(n(&x["rest"]["budget"]));
    scanned_eq(&rest, &x["rest"], "rest");
    state_eq(&w, &x["rest"]["after"], "rest");
}

fn folds(b: &BlockOut) -> Vec<(B32, B32, B32, B32, u128, u128, u128)> {
    b.system
        .settle
        .chunks
        .ran
        .iter()
        .flat_map(|r| &r.units)
        .filter_map(|u| match u {
            Unit::Folded { account, key_id, to, to_key, forfeited, unvested, fees } => {
                Some((*account, *key_id, *to, *to_key, *forfeited, *unvested, *fees))
            }
            _ => None,
        })
        .collect()
}

/// The settle's forfeits in a block, the walk's then the best-effort
/// walk's: the reference World's `settleForfeits` (7.4, draft E).
fn forfeits(b: &BlockOut) -> Vec<(B32, B32, u128)> {
    b.system
        .settle
        .chunks
        .ran
        .iter()
        .flat_map(|r| &r.units)
        .chain(b.off_roster.iter().filter_map(|o| o.detail.as_ref().map(|(u, _)| u)))
        .filter_map(|u| match u {
            Unit::Settled { account, key_id, forfeited, .. } if *forfeited > 0 => Some((*account, *key_id, *forfeited)),
            _ => None,
        })
        .collect()
}

fn start_eq(b: &BlockOut, want: Option<&Json>, at: &str) {
    match (&b.system.settle.start, want) {
        (Some(st), Some(x)) => assert_eq!(
            (st.day, st.issuance, st.forfeit_pool, st.returned, st.slots, st.vote_total, st.keys, st.work),
            (
                n(&x["day"]) as u32,
                common::int(&x["issuance"]),
                common::int(&x["forfeitPool"]),
                common::int(&x["returned"]),
                common::int(&x["slots"]),
                common::int(&x["voteTotal"]),
                n(&x["keys"]) as u32,
                n(&x["work"]),
            ),
            "{at}: the settle's start"
        ),
        (None, None) => {}
        (got, want) => panic!("{at}: the settle's start {got:?}, the log's {want:?}"),
    }
}

#[test]
fn the_key_drop_log() {
    // The evasion 8.5 closes: address account A names key 20 on N0 and
    // drops it after it signs twice on N0 + 1; the settle folds (A, key)
    // into A's own bucket; identity Q lists the key on N0 + 3; the
    // evidence on N0 + 4 opens both incidents at step 2, and N0 + 4's
    // settle forfeits both own buckets.
    use chain_exec::typed;
    use chain_state::keys::HolderKind;
    let v = vectors();
    let x = &v["8"]["keyDropLog"];
    let (mut w, _p) = auth_world(&v);
    let mut tdh = auth_tdh(&v);
    tdh.push((wallet("x3"), 70));
    tdh.push((wallet("q1"), 60));
    w.tdh_day(N0, &tdh);
    let a = account("x3");
    let q = w.principal("Q", &[wallet("q1")], 1, ZERO);
    assert_eq!((a, q), (b32(&x["accounts"]["A"]), b32(&x["accounts"]["Q"])));
    let key = 20;
    let kid = w.keys[key].key_id;
    let e = 10u128.pow(18);
    let fake = chain_tx::ids::asset_fake6529();
    let log = x["log"].as_array().unwrap();
    let mut at = 0;
    let mut check = |b: &BlockOut, items: &[chain_tx::consensus::Authorization]| {
        let want = &log[at];
        assert_eq!(b.slot, n(&want["slot"]), "the log's entry {at}");
        let what = want["what"].as_str().unwrap();
        if let Some(au) = want.get("auth") {
            for ((g, it), wa) in b.auth.iter().zip(items).zip(au.as_array().unwrap()) {
                applied_auth_eq(g, it, wa, what);
            }
        }
        if let Some(f) = want.get("faults") {
            faulted_eq(&b.faults[0], &f[0], what);
        }
        let want_folds: Vec<_> = want.get("settleFolds").map_or(vec![], |f| {
            f.as_array()
                .unwrap()
                .iter()
                .map(|f| {
                    (
                        b32(&f["account"]),
                        b32(&f["bucketKeyId"]),
                        b32(&f["to"]),
                        b32(&f["keyId"]),
                        common::int(&f["forfeited"]),
                        common::int(&f["unvested"]),
                        common::int(&f["fees"]),
                    )
                })
                .collect()
        });
        assert_eq!(folds(b), want_folds, "{what}: folds");
        let want_lost: Vec<_> = want.get("settleForfeits").map_or(vec![], |f| {
            f.as_array()
                .unwrap()
                .iter()
                .map(|f| (b32(&f["account"]), b32(&f["keyId"]), common::int(&f["forfeited"])))
                .collect()
        });
        assert_eq!(forfeits(b), want_lost, "{what}: forfeits");
        start_eq(b, want.get("settleStart"), what);
        at += 1;
    };
    let it = w.auth("x3", &[(key, 1)], ZERO, 1);
    let b = w.block(1, &[], std::slice::from_ref(&it), &[], "d1");
    check(&b, &[it]);
    chain_exec::awards::enroll(&mut w.s, &a, &kid, N0, N0).unwrap();
    chain_exec::money::credit(
        &mut w.s,
        HolderKind::Unvested,
        &chain_exec::awards::holder(&a, &kid),
        &chain_tx::ids::asset_fake6529(),
        40 * e,
    )
    .unwrap();
    w.add_issued(40 * e);
    for s in 2..5 {
        w.block(s, &[], &[], &[], &format!("d{s}"));
    }
    assert_eq!(w.roster_account(N0 + 1, &kid), Some(a));
    let it = w.auth("x3", &[], ZERO, 2);
    let b = w.block(5, &[], std::slice::from_ref(&it), &[], "d5");
    check(&b, &[it]);
    let fault_slot = w.slot_of(2, key).or_else(|| w.slot_of(3, key)).unwrap();
    assert_eq!(fault_slot, n(&x["faultSlot"]));
    let mut d = w.double_votes(fault_slot, key, &["h1", "h2"], None, Some(root("d4")));
    let ev = evidence(kid, d.remove(0), d.remove(0));
    evidence_eq(&ev, &x["evidence"], "keyDropLog");
    for s in 6..12 {
        let b = w.block(s, &[], &[], &[], &format!("d{s}"));
        if folds(&b).iter().any(|f| f.0 == a && f.1 == kid) {
            check(&b, &[]);
        }
    }
    let it = w.auth("q1", &[(key, 1)], q, 1);
    let b = w.block(12, &[], std::slice::from_ref(&it), &[], "d12");
    check(&b, &[it]);
    for s in 13..17 {
        w.block(s, &[], &[], &[], &format!("d{s}"));
    }
    assert_eq!(w.roster_account(N0 + 4, &kid), Some(q));
    chain_exec::money::credit(&mut w.s, HolderKind::Unvested, &q, &chain_tx::ids::asset_fake6529(), 20 * e).unwrap();
    w.add_issued(20 * e);
    chain_exec::awards::list_account(&mut w.s, &q).unwrap();
    for acct in [a, q] {
        let inc = typed::Incident {
            from_day: N0 - 100,
            to_day: N0 - 71,
            step: 1,
            excluded_until_day: N0 - 71,
            last_incident_day: N0 - 100,
            prev_incident_day: 0,
        };
        typed::put(&mut w.s, &chain_state::keys::incident(&acct), &inc).unwrap();
        w.refresh(&[acct]);
    }
    let own = |w: &World, acct: &B32| {
        chain_exec::money::balance(&w.s, HolderKind::Unvested, acct, &chain_tx::ids::asset_fake6529()).unwrap()
    };
    assert_eq!((own(&w, &a), own(&w, &q)), (common::int(&x["before"]["ownA"]), common::int(&x["before"]["ownQ"])));
    let b = w.block(17, &[], &[], &[decode_fault_item(&ev).unwrap()], "d17");
    check(&b, &[]);
    let mut lost = BTreeMap::new();
    for s in 18..24 {
        let b = w.block(s, &[], &[], &[], &format!("d{s}"));
        for (acct, k, f) in forfeits(&b) {
            if k == ZERO && (acct == a || acct == q) {
                lost.insert(acct, f);
            }
        }
        if !forfeits(&b).is_empty() {
            check(&b, &[]);
        }
    }
    assert_eq!((lost[&a], lost[&q]), (common::int(&x["forfeited"]["A"]), common::int(&x["forfeited"]["Q"])));
    assert_eq!(at, log.len(), "every entry of the log");
    let _ = fake;
}

#[test]
fn the_fault_lag_vector() {
    // 8.5 under a settle lag: thirty address accounts, listed first, each
    // hold a bucket of a key none names, so day N0's settle runs for days
    // at one unit a block. Slot 1's proposer key K earns for its account A
    // on N0, and A drops every key the next block. P lists K; N0 + 3's
    // roster carries it under P. K signs twice on N0 + 3; the evidence on
    // N0 + 4 names A through KeyDay[(N0, K)], and P. `beyondTheWindow`
    // (draft E's naming windows, move 4's X4): the same chain later, the
    // settle still on N0, K signs twice on N0 + 7, and the evidence on
    // N0 + 8 reads the KeyDays from N0 + 3. KeyDay[(N0, K)], which still
    // names A, is before that window, so A is not named and P is. The
    // buckets enroll on N0, as the reference's `_enroll(.., N0)` does, so
    // day N0's settle walks each and the thirty accounts stay listed.
    use chain_exec::typed::{self, KeyDay, SettleCursorRecord};
    use chain_state::keys::HolderKind;
    let v = vectors();
    let x = &v["8"]["faultLag"];
    let (mut w, p) = auth_world(&v);
    let e = 10u128.pow(18);
    for i in 0..30 {
        let fa = account(&format!("lag {i}"));
        chain_state::records::write(&mut w.s, &chain_state::keys::receivable(&wallet(&format!("lag {i}"))), vec![])
            .unwrap();
        let fk = id(&format!("lag key {i}"));
        chain_exec::awards::enroll(&mut w.s, &fa, &fk, N0, N0 - 1).unwrap();
        chain_exec::money::credit(
            &mut w.s,
            HolderKind::Unvested,
            &chain_exec::awards::holder(&fa, &fk),
            &chain_tx::ids::asset_fake6529(),
            e,
        )
        .unwrap();
    }
    w.add_issued(30 * e);
    let pr = {
        let (sched, lists) = (w.sched.clone(), w.rosters.clone());
        let cx = world::ctx(1, w.head, &sched, &lists, &chain_exec::settle::EveryHolder);
        chain_exec::consensus::committees::proposer(&w.s, &cx, 1).unwrap()
    };
    let (kid, a) = (pr.key_id, pr.account);
    assert_eq!((kid, a, p), (b32(&x["keyId"]), b32(&x["accounts"]["A"]), b32(&x["accounts"]["P"])));
    let lab = genesis().into_iter().find(|(l, _, _)| account(l) == a).unwrap().0;
    let key = w.tk(&kid);
    let blk = |w: &mut World, s: u64, auths: &[chain_tx::consensus::Authorization], faults: &[Evidence]| {
        w.budget = Some(1);
        w.block(s, &[], auths, faults, &format!("lg{s}"))
    };
    blk(&mut w, 1, &[], &[]);
    assert_eq!(typed::get::<KeyDay, _>(&w.s, &chain_state::keys::key_day(N0, &kid)).unwrap().account, a);
    let drop = w.auth(&lab, &[], ZERO, 2);
    blk(&mut w, 2, &[drop], &[]);
    for s in 3..8 {
        blk(&mut w, s, &[], &[]);
    }
    let list = w.auth("p1", &[(key, 1)], p, 1);
    blk(&mut w, 8, &[list], &[]);
    for s in 9..12 {
        blk(&mut w, s, &[], &[]);
    }
    assert_eq!(w.roster_account(N0 + 3, &kid), Some(p));
    let s = w.slot_of(6, key).unwrap();
    assert_eq!(s, n(&x["faultSlot"]));
    for t in 12..17 {
        blk(&mut w, t, &[], &[]);
    }
    let tgt = root(&format!("lg{}", w.epoch_first_slot(6)));
    let mut d = w.double_votes(s, key, &["h1", "h2"], None, Some(tgt));
    let ev = evidence(kid, d.remove(0), d.remove(0));
    evidence_eq(&ev, &x["evidence"], "faultLag");
    let cur = typed::get::<SettleCursorRecord, _>(&w.s, &chain_state::keys::settle_cursor()).unwrap();
    let c = &x["settleCursor"];
    assert_eq!(
        (cur.finished_day, cur.day, cur.accounts, cur.next, cur.buckets_left),
        (
            n(&c["finishedDay"]) as u32,
            n(&c["day"]) as u32,
            n(&c["accounts"]) as u32,
            n(&c["next"]) as u32,
            n(&c["bucketsLeft"]) as u32
        )
    );
    let kd = typed::get::<KeyDay, _>(&w.s, &chain_state::keys::key_day(N0, &kid)).unwrap();
    assert_eq!(
        (kd.account, kd.blocks, kd.votes, kd.index),
        (
            b32(&x["keyDay"]["account"]),
            n(&x["keyDay"]["blocks"]) as u32,
            common::int(&x["keyDay"]["votes"]),
            n(&x["keyDay"]["index"]) as u32
        )
    );
    let held: Vec<u64> =
        w.rosters.0.keys().filter(|d| w.roster_account(**d, &kid) == Some(a)).map(|d| u64::from(*d)).collect();
    assert_eq!(held, x["rostersWithA"].as_array().unwrap().iter().map(n).collect::<Vec<_>>());
    let mut late = w.clone();
    let b = blk(&mut w, 17, &[], &[decode_fault_item(&ev).unwrap()]);
    faulted_eq(&b.faults[0], &x["applied"], "faultLag");
    // Beyond the window.
    let y = &x["beyondTheWindow"];
    let lblk = |w: &mut World, s: u64, faults: &[Evidence]| {
        w.budget = Some(1);
        w.block(s, &[], &[], faults, &format!("lgl{s}"))
    };
    for t in 17..30 {
        lblk(&mut late, t, &[]);
    }
    let s2 = late.slot_of(14, key).unwrap();
    assert_eq!(s2, n(&y["faultSlot"]));
    let tgt = root(&format!("lgl{}", late.epoch_first_slot(14)));
    let mut d = late.double_votes(s2, key, &["lla", "llb"], None, Some(tgt));
    let ev2 = evidence(kid, d.remove(0), d.remove(0));
    evidence_eq(&ev2, &y["evidence"], "faultLag: beyond the window");
    let cur = typed::get::<SettleCursorRecord, _>(&late.s, &chain_state::keys::settle_cursor()).unwrap();
    let c = &y["settleCursor"];
    assert_eq!(
        (cur.finished_day, cur.day, cur.accounts, cur.next, cur.buckets_left),
        (
            n(&c["finishedDay"]) as u32,
            n(&c["day"]) as u32,
            n(&c["accounts"]) as u32,
            n(&c["next"]) as u32,
            n(&c["bucketsLeft"]) as u32
        ),
        "beyond the window: the settle still on N0"
    );
    let kd = typed::get::<KeyDay, _>(&late.s, &chain_state::keys::key_day(N0, &kid)).unwrap();
    assert_eq!(kd.account, b32(&y["keyDay"]["account"]), "KeyDay[(N0, K)] still names A");
    assert_eq!(n(&y["block"]), 32);
    let rules = late.rules_at(32);
    assert!(late.day(32) - u32::from(rules.fault_window_days) > N0, "N0 is before the block's window");
    let b2 = lblk(&mut late, 32, &[decode_fault_item(&ev2).unwrap()]);
    faulted_eq(&b2.faults[0], &y["applied"], "faultLag: beyond the window");
    let named: Vec<B32> = b2.faults[0].incidents.iter().map(|i| i.account).collect();
    assert!(!named.contains(&a) && named.contains(&p), "A is not named, and P is");
}

/// A wallet's TDH leaf with its own cid, as the reference's worlds add
/// one beside a day's (`w.leaves[wallet] = ...`).
fn leaf(label: &str, cid: &[u8], tdh: u64) -> chain_exec::tdh::TdhLeaf {
    chain_exec::tdh::TdhLeaf {
        wallet: wallet(label),
        cid: chain_tx::hash::keccak256(cid),
        identity_tdh: tdh,
        wallet_tdh: tdh,
        wallet_count: 1,
    }
}

/// The reference's `_limited`: a limited key for 0x0102 and 0x0701.
fn limited(label: &str, ops: &[u16]) -> chain_tx::ops::CapabilityGrant {
    use chain_tx::ops::{BudgetLimit, CapabilityGrant};
    let k = chain_tx::testing::SessionKey::from_secret(chain_tx::hash::keccak256(
        format!("P61 consensus limited key {label}").as_bytes(),
    ));
    let mut ops = ops.to_vec();
    ops.sort_unstable();
    CapabilityGrant {
        grantee_kind: 1,
        grantee: k.key_id(),
        grantee_key_type: 2,
        grantee_public_key: k.public_key().to_vec(),
        ops,
        flags: 0,
        scopes: vec![],
        budgets: vec![
            BudgetLimit { kind: 1, asset_id: ZERO, limit: 1_000 },
            BudgetLimit { kind: 4, asset_id: chain_tx::ids::asset_fake6529(), limit: 10u128.pow(19) },
        ],
        not_before: 0,
        expires_at: T0 + 90 * DAY,
        accept_mode: 1,
    }
}

/// One of 8.1's authorization cases (`authorization.refusals`) in the
/// world the reference checks it in, at its slot, ready to apply: its name,
/// item bytes and vector entry.
struct AuthCase {
    name: String,
    w: World,
    at: u64,
    item: Vec<u8>,
    case: Json,
}

/// 8.1's authorization cases, each in its world: the auth world (genesis,
/// TDH day N0, P bound to p1 and p2, a HELD and a merged identity) and the
/// worlds the reference builds from it for the checks that read state,
/// checks 6 to 10 and the grant's. A case whose world needs a record its
/// own item names (a grant id seen before) has it.
fn auth_cases(v: &Json) -> Vec<AuthCase> {
    use chain_exec::typed::{self, KeyAuth, Principal};
    use chain_state::keys;
    use chain_tx::consensus::decode_auth_item;
    let x = &v["8"]["authorization"];
    let (w0, p) = auth_world(v);
    let applied = |w: &mut World, it: chain_tx::consensus::Authorization| {
        w.apply_auth(1, &it).unwrap();
    };
    let mut w2 = w0.clone();
    let it = w2.auth("a1", &[(12, 1)], ZERO, 5);
    applied(&mut w2, it);
    let mut w8 = w0.clone();
    let inc = typed::Incident {
        from_day: N0 - 100,
        to_day: N0 - 71,
        step: 1,
        excluded_until_day: N0 - 71,
        last_incident_day: N0 - 100,
        prev_incident_day: 0,
    };
    typed::put(&mut w8.s, &keys::incident(&p), &inc).unwrap();
    w8.refresh(&[p]);
    let mut w9 = w0.clone();
    let it = w9.auth("p1", &[(14, 1)], p, 1);
    applied(&mut w9, it);
    let bound_n1 = |w: &mut World| {
        let it = w.auth("n1", &[(17, 1)], ZERO, 1);
        applied(w, it);
        chain_exec::bindings::bind(
            &mut w.s,
            &p,
            &wallet("n1"),
            2,
            chain_tx::hash::keccak256(b"cidp1"),
            N0,
            2,
            &chain_tx::ids::asset_fake6529(),
        )
        .unwrap();
    };
    let mut w10 = w0.clone();
    bound_n1(&mut w10);
    let mut w11 = w9.clone();
    let tdh: Vec<([u8; 20], u64)> = genesis().iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    w11.tdh_day(N0 + 1, &tdh);
    let mut w7 = w0.clone();
    let k23 = &w7.keys[23];
    let barred = KeyAuth {
        account: account("g7"),
        pubkey: typed::BlsKey(k23.pubkey),
        share: 1,
        status: KeyAuth::BARRED,
        changed_day: N0,
        index: 0,
    };
    let kid23 = k23.key_id;
    typed::put(&mut w7.s, &keys::key_auth(&kid23), &barred).unwrap();
    let mut w4 = w0.clone();
    let it = w4.auth("a1", &[(20, 1)], ZERO, 3);
    applied(&mut w4, it);
    let it = w4.auth("a1", &[], ZERO, 4);
    applied(&mut w4, it);
    w4.principal("Q", &[wallet("q1")], 1, ZERO);
    {
        let mut leaves: Vec<chain_exec::tdh::TdhLeaf> = auth_tdh(v)
            .iter()
            .map(|(w, x)| chain_exec::tdh::TdhLeaf {
                wallet: *w,
                cid: cid_of(w),
                identity_tdh: *x,
                wallet_tdh: *x,
                wallet_count: 1,
            })
            .collect();
        leaves.push(leaf("q1", b"cidq1", 60));
        leaves.sort_by_key(|l| l.wallet);
        w4.tdh_leaves(N0, leaves);
    }
    let mut w5 = w0.clone();
    let pr = typed::get::<Principal, _>(&w5.s, &keys::principal(&p)).unwrap();
    let max = w5.rules_at(1).max_grants;
    typed::put(&mut w5.s, &keys::principal(&p), &Principal { grants: max, ..pr }).unwrap();
    let mut out = Vec::new();
    for c in x["refusals"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let item = bytes(&c["item"]);
        let (world, at): (&World, u64) = match name {
            "authVersion not above the last" | "a second authorization the same day" => (&w2, 1),
            "the first authorization of an identity with an incident record: accepted" => (&w8, 1),
            "no keys from P after it named a key: accepted" | "a limited key with no keys the day P named a key" => {
                (&w9, 1)
            }
            "no keys from a bound wallet's address account that named a key before the binding: accepted" => (&w10, 1),
            "a limited key with no keys and no TDH" => (&w11, 5),
            "a barred key" => (&w7, 1),
            "a key dropped less than two days ago" => (&w4, 1),
            "the same key, two days after the drop: accepted" => (&w4, 9),
            "a limited key over maxGrants" => (&w5, 1),
            _ => (&w0, 1),
        };
        let mut w = world.clone();
        if name == "P lists the key of its wallet's address account the day it binds: accepted" {
            bound_n1(&mut w);
        }
        if name == "a grant id created before" {
            let it = decode_auth_item(&item).unwrap();
            let gid = chain_exec::consensus::auth::grant_id(&it.digest(&w.nid, &w.registry_domain));
            chain_state::records::write(&mut w.s, &keys::auth_grant_seen(&gid), vec![]).unwrap();
        }
        out.push(AuthCase { name: name.to_string(), w, at, item, case: c.clone() });
    }
    out
}

#[test]
fn the_authorization_vectors_in_their_worlds() {
    // 8.1's authorization refusals, each in its world (`auth_cases`); then
    // listOrder's three authorizations of a1, and the work of the worst
    // shapes at 1 to 4 keys, each within 8.1's bound.
    use chain_exec::typed::{self, KeyAuth, KeyAuthAt, ValidatorAuth};
    use chain_state::keys;
    use chain_tx::consensus::decode_auth_item;
    let v = vectors();
    let x = &v["8"]["authorization"];
    let (w0, _) = auth_world(&v);
    let mut accepted = 0;
    for AuthCase { name, mut w, at, item, case: c } in auth_cases(&v) {
        let name = name.as_str();
        let got = match decode_auth_item(&item) {
            Err(r) => Err(r),
            Ok(it) => w.apply_auth(at, &it),
        };
        match (&got, c["refusal"].is_null()) {
            (Ok(a), true) => {
                accepted += 1;
                assert_eq!(a.account, b32(&c["account"]), "{name}");
                let va = typed::get::<ValidatorAuth, _>(&w.s, &keys::validator_auth(&a.account)).unwrap();
                auth_eq(&va, &c["validatorAuth"], name);
            }
            (Err(r), false) => {
                let want = &c["refusal"];
                assert_eq!((u64::from(r.code), u64::from(r.detail)), (n(&want["code"]), n(&want["detail"])), "{name}");
            }
            (got, _) => panic!("{name}: {got:?}, the vector's {}", c["refusal"]),
        }
    }
    // draft B's 36th: no keys from P once it names none (L1, check 7).
    assert_eq!((x["refusals"].as_array().unwrap().len(), accepted), (36, 5));
    // listOrder.
    let lo = &x["listOrder"];
    let mut w = w0.clone();
    let a1 = account("a1");
    assert_eq!(a1, b32(&lo["account"]));
    for (step, (at, version, ks)) in lo["steps"].as_array().unwrap().iter().zip([
        (1u64, 2u64, vec![(12usize, 1u16), (13, 1), (14, 1)]),
        (5, 3, vec![(15, 1)]),
        (13, 4, vec![(15, 1), (16, 1)]),
    ]) {
        assert_eq!(n(&step["atSlot"]), at);
        let it = w.auth("a1", &ks, ZERO, version);
        assert_eq!(
            chain_tx::hash::hex(&chain_tx::consensus::encode_auth_item(&it).unwrap()),
            step["itemBytes"].as_str().unwrap()
        );
        let r = w.apply_auth(at, &it).unwrap();
        let list = |k: &str| step[k].as_array().unwrap().iter().map(b32).collect::<Vec<_>>();
        assert_eq!((r.named, r.dropped, r.deleted), (list("named"), list("dropped"), list("deleted")), "step {at}");
        let va = typed::get::<ValidatorAuth, _>(&w.s, &keys::validator_auth(&a1)).unwrap();
        let after = &step["after"];
        assert_eq!((u64::from(va.keys), u64::from(va.listed)), (n(&after["keys"]), n(&after["listed"])));
        for (i, e) in after["list"].as_array().unwrap().iter().enumerate() {
            let kid = typed::get::<KeyAuthAt, _>(&w.s, &keys::key_auth_at(&a1, i as u8)).unwrap().key_id;
            let rec = typed::get::<KeyAuth, _>(&w.s, &keys::key_auth(&kid)).unwrap();
            assert_eq!(
                (kid, w.tk(&kid) as u64, u64::from(rec.status), u64::from(rec.changed_day), u64::from(rec.index)),
                (b32(&e["keyId"]), n(&e["testKey"]), n(&e["status"]), n(&e["changedDay"]), n(&e["index"])),
                "step {at}: entry {i}"
            );
        }
    }
    // The work of the worst shapes.
    for c in x["work"].as_array().unwrap() {
        let (k, lim) = (n(&c["keys"]) as usize, c["limitedKey"].as_bool().unwrap());
        let mut w = World::new(&log_rules(nid(&v)), test_keys());
        typed::put(&mut w.s, &keys::meta(), &typed::Meta { tdh_cycle_current: N0 }).unwrap();
        let movers: Vec<String> = (0..k).map(|i| format!("aw{i}")).collect();
        let mut leaves = vec![leaf("awq", &[b"cid".as_slice(), &wallet("awq")].concat(), 100)];
        leaves.extend(movers.iter().map(|m| leaf(m, &[b"cid".as_slice(), &wallet(m)].concat(), 10)));
        leaves.sort_by_key(|l| l.wallet);
        w.tdh_leaves(N0, leaves);
        for (i, m) in movers.iter().enumerate() {
            let it = w.auth(m, &[(3 * k + i, 1)], ZERO, 1);
            w.apply_auth(1, &it).unwrap();
        }
        let q = w.principal("AWQ", &[wallet("awq")], 1, ZERO);
        for (d, (slot, ver)) in [(1u64, 1u64), (5, 2), (9, 3)].into_iter().enumerate() {
            let ks: Vec<(usize, u16)> = (0..k).map(|i| (d * k + i, 1)).collect();
            let it = w.auth("awq", &ks, q, ver);
            w.apply_auth(slot, &it).unwrap();
        }
        for m in &movers {
            let cid = chain_tx::hash::keccak256(&[b"cid".as_slice(), &wallet(m)].concat());
            chain_exec::bindings::bind(&mut w.s, &q, &wallet(m), 2, cid, N0, 2, &chain_tx::ids::asset_fake6529())
                .unwrap();
        }
        let ks: Vec<(usize, u16)> = (0..k).map(|i| (3 * k + i, 1)).collect();
        let mut it = w.auth("awq", &ks, q, 4);
        if lim {
            it.limited_key = Some(limited("limited", &[0x0102, 0x0701]));
            it.wallet_signature = wallet_key("awq").sign(&it.digest(&w.nid, &w.registry_domain));
        }
        assert_eq!(chain_tx::consensus::encode_auth_item(&it).unwrap().len() as u64, n(&c["itemBytes"]), "{k} {lim}");
        let r = w.apply_auth(17, &it).unwrap();
        assert_eq!((r.dropped.len(), r.deleted.len()), (k, 2 * k), "{k} {lim}");
        let w8 = &c["work"];
        assert_eq!(
            (r.work.reads, r.work.writes, r.work.cap_wallets, r.work.ru),
            (n(&w8["reads"]), n(&w8["writes"]), n(&w8["capWallets"]), n(&w8["ru"])),
            "work: {k} keys, limited {lim}"
        );
        let bound = chain_tx::work::auth_work_bound_in(
            r.work.cap_wallets,
            k as u64,
            n(&c["taken"]),
            3 * k as u64,
            lim,
            &log_rules([0; 32]),
        );
        assert_eq!(bound, n(&w8["bound"]), "the bound: {k} keys, limited {lim}");
        assert!(r.work.ru <= bound, "within its bound: {k} keys, limited {lim}");
        assert_eq!(r.moved.len(), k, "{k} {lim}: taken");
    }
}

#[test]
fn check_account_is_auths_checks_6_to_10() {
    // rc.16 M1, a pool's first check (`auth::check_account`): check 1,
    // check 2's count and checks 6 to 10, before any key is decoded or
    // signature checked. On every authorization case in its world: where
    // checks 1 to 5 refuse, apply gives their refusal, and check_account,
    // where it refuses, gives that same refusal (check 1, check 2's
    // count); where they pass, check_account's refusal is apply's, and
    // where it passes too, apply passes or refuses at check 11.
    // check_account writes nothing: the state's roots stay as they were.
    // Rule values not in force at the slot are an ExecError.
    use chain_tx::consensus::decode_auth_item;
    let v = vectors();
    let (mut by_6_to_10, mut later, mut early_and_account) = (Vec::new(), Vec::new(), Vec::new());
    let mut n = 0;
    for AuthCase { name, mut w, at, item, .. } in auth_cases(&v) {
        let Ok(it) = decode_auth_item(&item) else { continue };
        let (account, unchanged) = w.check_account(at, &it);
        assert!(unchanged, "{name}: check_account wrote");
        let sigs = w.check_signatures(at, &it, None);
        let applied = w.apply_auth(at, &it).map(|_| ());
        match (sigs, account) {
            (Err(r), account) => {
                assert_eq!(applied, Err(r), "{name}: checks 1 to 5 first");
                if let Err(a) = account {
                    assert_eq!(Err(a), applied, "{name}: check_account's refusal before the signatures is apply's");
                    early_and_account.push((name.clone(), a.code, a.detail));
                }
            }
            (Ok(()), Err(r)) => {
                assert_eq!(applied, Err(r), "{name}: check_account's refusal is apply's");
                by_6_to_10.push(name.clone());
            }
            (Ok(()), Ok(())) => {
                if let Err(r) = applied {
                    later.push((name.clone(), r.code));
                }
            }
        }
        n += 1;
    }
    assert_eq!(n, 35, "every case whose item decodes");
    assert_eq!(by_6_to_10, CHECKS_6_TO_10, "the cases checks 6 to 10 refuse");
    let later: Vec<(&str, u16)> = later.iter().map(|(n, c)| (n.as_str(), *c)).collect();
    assert_eq!(later, CHECKS_11_AND_12, "the cases apply refuses after check 10");
    let early: Vec<(&str, u16, u32)> = early_and_account.iter().map(|(n, c, d)| (n.as_str(), *c, *d)).collect();
    assert_eq!(early, EARLY_AND_ACCOUNT, "checks 1 to 5's cases check_account also refuses");
    // Rule values not in force at the slot: the caller's error.
    let (c, it) = auth_cases(&v).into_iter().find_map(|c| decode_auth_item(&c.item).ok().map(|it| (c, it))).unwrap();
    let mut params = c.w.params(c.at);
    params.rules.vote_deadline_ms += 1;
    let env = chain_exec::params::Env {
        block: chain_exec::params::Block { height: c.w.height + 1, time_ms: c.w.sched.slot_start_ms(c.at).unwrap() },
        params: &params,
        tdh: &c.w.held,
        entry_ordinal: &chain_exec::EntryOrdinal::new(),
    };
    let cx = c.w.cx(c.at, &c.w.rosters, &chain_exec::settle::EveryHolder);
    assert!(chain_exec::consensus::auth::check_account(&c.w.s, &cx, &env, &it).is_err(), "rule values not in force");
}

#[test]
fn check_signatures_memo_is_the_block_paths_checks_1_to_5() {
    // rc.16 M1, a pool's signature checks (`auth::check_signatures_memo`):
    // on every authorization case, through no memo, an empty memo, and one
    // filled by a pass over every case, checks 1 to 5 give the block
    // path's verdict (`auth::check_signatures`, `stateless`). The filled
    // memo computes nothing: every answer is kept. A memo that answers
    // every recovery with the item's wallet and every proof with true
    // still keeps keyType 1's form: each case refused for a high s or a v
    // outside {27, 28} (0x0201) keeps its refusal.
    use chain_exec::consensus::auth::{KeptSigs, NoMemo, SigMemo};
    use chain_tx::consensus::{decode_auth_item, Authorization};
    use chain_tx::sig::SigError;
    struct Liar([u8; 20]);
    impl SigMemo for Liar {
        fn wallet(&mut self, _: &B32, _: &[u8; 65]) -> Option<Result<[u8; 20], SigError>> {
            Some(Ok(self.0))
        }
        fn keep_wallet(&mut self, _: &B32, _: &[u8; 65], _: Result<[u8; 20], SigError>) {}
        fn pop(&mut self, _: &B32, _: &[u8; 48], _: &[u8; 96]) -> Option<bool> {
            Some(true)
        }
        fn keep_pop(&mut self, _: &B32, _: &[u8; 48], _: &[u8; 96], _: bool) {}
    }
    let v = vectors();
    let cases: Vec<(String, World, u64, Authorization)> = auth_cases(&v)
        .into_iter()
        .filter_map(|c| decode_auth_item(&c.item).ok().map(|it| (c.name, c.w, c.at, it)))
        .collect();
    assert_eq!(cases.len(), 35);
    let mut filled = KeptSigs::new(1 << 16);
    let mut block = Vec::new();
    for (name, w, at, it) in &cases {
        let want = w.check_signatures(*at, it, None);
        assert_eq!(w.check_signatures(*at, it, Some(&mut NoMemo)), want, "{name}: no memo");
        assert_eq!(w.check_signatures(*at, it, Some(&mut KeptSigs::new(64))), want, "{name}: an empty memo");
        assert_eq!(w.check_signatures(*at, it, Some(&mut filled)), want, "{name}: the memo filling");
        block.push(want);
    }
    let computed = filled.computed;
    assert!(computed > 0 && !filled.is_empty());
    for ((name, w, at, it), want) in cases.iter().zip(&block) {
        assert_eq!(&w.check_signatures(*at, it, Some(&mut filled)), want, "{name}: the memo filled");
    }
    assert_eq!(filled.computed, computed, "the filled memo computes nothing");
    // A case's wallet signature kept under another authVersion: another
    // digest, so the filled memo misses, recovers another wallet, and the
    // item is refused as the block path refuses it (check 4, 0x0201).
    let mut resigned = 0;
    for ((name, w, at, it), want) in cases.iter().zip(&block) {
        if want.is_err() {
            continue;
        }
        let moved = Authorization { auth_version: it.auth_version + 1, ..it.clone() };
        let bad = w.check_signatures(*at, &moved, None);
        assert_eq!(bad, Err(chain_tx::codes::Reject::field(chain_tx::codes::BAD_SIGNATURE, 9, 0)), "{name}");
        assert_eq!(w.check_signatures(*at, &moved, Some(&mut filled)), bad, "{name}: through the filled memo");
        resigned += 1;
    }
    assert!(resigned >= 5, "{resigned} cases kept under another authVersion");
    let mut form = Vec::new();
    for ((name, w, at, it), want) in cases.iter().zip(&block) {
        if want.as_ref().is_err_and(|r| r.code == chain_tx::codes::NONCANONICAL_SIGNATURE) {
            assert_eq!(&w.check_signatures(*at, it, Some(&mut Liar(it.wallet))), want, "{name}: the form first");
            form.push(name.as_str());
        }
    }
    assert_eq!(form, ["a high-s signature"], "the cases keyType 1's form refuses");
}

/// The authorization cases checks 6 to 10 refuse (`auth::check_account`).
const CHECKS_6_TO_10: [&str; 17] = [
    "principal zero from a wallet bound to P",
    "a principal the wallet is not bound to",
    "a HELD identity",
    "a merged identity",
    "authVersion not above the last",
    "a second authorization the same day",
    "authVersion 0 from an account with no ValidatorAuth",
    "no keys from a wallet with no TDH and no ValidatorAuth",
    "no keys from a wallet bound to P, for its address account, which has no ValidatorAuth",
    "no keys from P, which has no ValidatorAuth",
    "no keys from P once it names none",
    "a limited key with no keys the day P named a key",
    "a limited key with no keys and no TDH",
    "no TDH on the day in force",
    "a key another account names",
    "a barred key",
    "a key dropped less than two days ago",
];
/// The cases apply refuses after check 10, with their codes: check 11's
/// grant, over maxGrants in CAPABILITY_GRANT's handler and its id seen.
const CHECKS_11_AND_12: [(&str, u16); 2] =
    [("a limited key over maxGrants", 0x2302), ("a grant id created before", 0x2C19)];
/// The cases checks 1 to 5 refuse that check_account also refuses, with
/// its refusal, apply's: check 1 and check 2's count.
const EARLY_AND_ACCOUNT: [(&str, u16, u32); 2] =
    [("a machine group", 0x010D, 0x0006_0000), ("17 keys, above maxValidatorKeysPerAccount", 0x2C11, 0x0007_0000)];

#[test]
fn the_first_day_vectors_through_the_fix() {
    // 8.1's first roster day at the genesis roster's fixes, run through
    // roster::fix: a new key of an existing account; an account's weight
    // that grows; an account back after a day off; and a roster of
    // first-day accounts only, whose W - F of 0 justifies nothing.
    use chain_exec::consensus::ffg::{self, Weights};
    use chain_exec::typed;
    let v = vectors();
    let x = v["8"]["firstDay"].as_array().unwrap();
    let exclude = |w: &mut World, a: &B32, until: u32| {
        let i = incident_of(&w.s, a);
        typed::put(&mut w.s, &chain_state::keys::incident(a), &typed::Incident { excluded_until_day: until, ..i })
            .unwrap();
        w.refresh(&[*a]);
    };
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    let mut tdh: Vec<([u8; 20], u64)> = genesis().iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    tdh.iter_mut().find(|t| t.0 == wallet("g4")).unwrap().1 = 300;
    w.tdh_day(N0, &tdh);
    w.roster_scan(1_000_000_000);
    exclude(&mut w, &account("g6"), N0 + 1);
    let f1 = w.fix_roster(2, N0 + 1);
    let it = w.auth("g2", &[(3, 1), (4, 1), (12, 1)], ZERO, 2);
    w.apply_auth(4, &it).unwrap();
    let f2 = w.fix_roster(6, N0 + 2);
    // Each case's fix runs outside a block, its lease time its own.
    let lease = |d: u32| if d == f1.day { w.lease_at(2) } else { w.lease_at(6) };
    for c in x {
        assert_eq!(lease(n(&c["day"]) as u32), n(&c["leaseAtMs"]), "{}: the lease time", c["name"]);
    }
    let e = |v: &Json| {
        let flag = |k: &str| n(&v[k]) == 1;
        (b32(&v["keyId"]), bytes(&v["pubkey"]), b32(&v["account"]), n(&v["weight"]), flag("first"), flag("active"))
    };
    let g =
        |r: &chain_exec::consensus::RosterEntry| (r.key_id, r.pubkey.to_vec(), r.account, r.weight, r.first, r.active);
    // A new key of an existing account.
    let c = &x[0];
    let k12 = w.keys[12].key_id;
    assert_eq!((n(&c["day"]) as u32, b32(&c["keyId"])), (f2.day, k12));
    assert_eq!(g(f2.entries.iter().find(|r| r.key_id == k12).unwrap()), e(&c["entry"]), "the new key");
    let g2: Vec<u64> = f2.entries.iter().filter(|r| r.account == account("g2")).map(|r| u64::from(r.first)).collect();
    assert_eq!(g2, c["g2First"].as_array().unwrap().iter().map(n).collect::<Vec<_>>());
    // An existing account's weight that grows.
    let c = &x[1];
    let g4 = account("g4");
    let sum =
        |l: &[chain_exec::consensus::RosterEntry]| l.iter().filter(|r| r.account == g4).map(|r| r.weight).sum::<u64>();
    assert_eq!((b32(&c["account"]), n(&c["day"]) as u32), (g4, f1.day));
    assert_eq!((sum(&w.rosters.0[&N0]), sum(&f1.entries)), (n(&c["weightBefore"]), n(&c["weightAfter"])));
    let first: Vec<u64> = f1.entries.iter().filter(|r| r.account == g4).map(|r| u64::from(r.first)).collect();
    assert_eq!(first, c["first"].as_array().unwrap().iter().map(n).collect::<Vec<_>>());
    // An account back after a day off.
    let c = &x[2];
    let g6 = account("g6");
    assert_eq!(b32(&c["account"]), g6);
    assert_eq!(f1.entries.iter().any(|r| r.account == g6), c["onDayBefore"].as_bool().unwrap());
    let back: Vec<_> = f2.entries.iter().filter(|r| r.account == g6).map(g).collect();
    assert_eq!(back, c["entries"].as_array().unwrap().iter().map(e).collect::<Vec<_>>());
    assert_eq!(f2.record.f, n(&c["F"]));
    // A roster of first-day accounts only.
    let c = &x[3];
    let mut wn = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    let new = small("fd n", 12, 3, 200);
    let tdh: Vec<([u8; 20], u64)> = genesis().iter().chain(&new).map(|(l, _, x)| (wallet(l), *x)).collect();
    wn.tdh_day(N0, &tdh);
    for (l, ks, _) in &new {
        let it = wn.auth(l, ks, ZERO, 1);
        wn.apply_auth(1, &it).unwrap();
    }
    for (l, _, _) in genesis() {
        exclude(&mut wn, &account(&l), N0 + 1);
    }
    let f = wn.fix_roster(2, N0 + 1);
    roster_eq(&f.record, &c["record"], "first-day accounts only");
    let day = Weights { w: f.record.w, x: f.record.x, f: f.record.f };
    let rules = wn.rules_at(2);
    assert_eq!(day.counted(), n(&c["countableWeight"]));
    assert_eq!(ffg::justified(day.counted(), day, &rules), c["justifies"].as_bool().unwrap());
    let required = (u128::from(day.x) * u128::from(rules.floor_den))
        .max(u128::from(day.counted()) * u128::from(rules.floor_num))
        / u128::from(rules.floor_den);
    assert_eq!(required, u128::from(n(&c["required"])));
}

#[test]
fn a_class_s_raise_past_the_fault_window_runs() {
    // 8.1 keeps a RAISING day's Roster record past the fault window, and
    // the raise reads that day's list. Every key of day N0 signs twice,
    // proven in blocks 4 to 6, and N0 turns class S. The raise then runs
    // one key a unit, at one unit a block, with a block a day: it crosses
    // the window's edge, the blocks of days N0 + 8 on reading N0's kept
    // list, and finishes. Under option (c) each unit bars its key, whose
    // newest roster is then the kept day: its account is excluded from
    // N0 + 2's fix on. The items barred every key already, so one key's
    // KeyAuth is taken away before the first block past the edge: its
    // unit bars it again from the newest roster that carries it, N0's kept
    // one.
    use chain_exec::consensus::faults::SAFETY_RAISED;
    use chain_exec::typed::{self, FaultDay, FaultRaise, KeyAuth};
    use chain_state::keys;
    let v = vectors();
    for fx in [1u8, 2] {
        let mut rules = log_rules(nid(&v));
        rules.fault_exclusion_from = fx;
        let window = u64::from(rules.fault_window_days);
        let mut w = anchor_world(&rules, test_keys(), &borrowed(&genesis()));
        for s in 1..4 {
            w.block(s, &[], &[], &[], &format!("rw{s}"));
        }
        let entries = w.rosters.0[&N0].clone();
        let mut evidence_of = Vec::new();
        for e in &entries {
            let key = w.tk(&e.key_id);
            let s = w.slot_of(1, key).unwrap();
            let mut d = w.double_votes(s, key, &["ra", "rb"], None, Some(root("rw2")));
            let raw = evidence(e.key_id, d.remove(0), d.remove(0));
            evidence_of.push(decode_fault_item(&raw).unwrap());
        }
        for (slot, chunk) in (4u64..).zip(evidence_of.chunks(4)) {
            w.budget = Some(1);
            w.block(slot, &[], &[], chunk, &format!("rw{slot}"));
        }
        let fd = |w: &World| typed::get::<FaultDay, _>(&w.s, &keys::fault_day(N0)).unwrap();
        assert!(chain_state::records::exists(&w.s, &keys::fault_raise()).unwrap(), "fx {fx}: the raise is pending");
        // A block a day from N0 + 2: each runs one raise unit of day N0.
        let mut day = 2u64;
        let mut past = 0;
        while chain_state::records::exists(&w.s, &keys::fault_raise()).unwrap() {
            let slot = day * 4;
            let next = typed::get::<FaultRaise, _>(&w.s, &keys::fault_raise()).unwrap();
            assert_eq!(next.day, N0);
            assert!(chain_state::records::exists(&w.s, &keys::roster(N0)).unwrap(), "N0's record is kept");
            let doctored = (fx == 2 && day == window + 3).then(|| {
                let e = entries[next.next as usize];
                chain_state::records::remove(&mut w.s, &keys::key_auth(&e.key_id)).unwrap();
                e
            });
            w.budget = Some(1);
            let b = w.try_block(slot, &[], &[], &[], &format!("rw{slot}")).unwrap();
            if let Some(u) = b.system.raise.first() {
                assert_eq!(u.day, N0, "fx {fx}: a unit of N0");
                assert_eq!(u.barred, doctored.is_some(), "fx {fx}: day {day}");
                if let Some(e) = doctored {
                    assert_eq!(u.key_id, e.key_id);
                    let ka = typed::get::<KeyAuth, _>(&w.s, &keys::key_auth(&e.key_id)).unwrap();
                    assert_eq!((ka.status, ka.account), (KeyAuth::BARRED, e.account), "barred from N0's kept roster");
                }
                if day >= window + 3 {
                    past += 1;
                }
            }
            day += 1;
            assert!(day < 40, "the raise finishes");
        }
        assert!(past >= 1, "fx {fx}: a unit ran past the window's edge");
        assert_eq!(fd(&w).safety, SAFETY_RAISED);
        for e in &entries {
            let ka = typed::get::<KeyAuth, _>(&w.s, &keys::key_auth(&e.key_id)).unwrap();
            assert_eq!(ka.status == KeyAuth::BARRED, fx == 2, "fx {fx}");
        }
    }
}

/// L3's other measurement, run in release: one roster fix at the roster
/// limit, 863 address accounts of 16 keys each, 13,796 of the 13,808
/// admitted, on the launch clock. A 30-day gap runs 30 of them.
#[test]
#[ignore]
fn measure_a_roster_fix_at_the_limit() {
    use chain_exec::consensus::{roster, RosterEntry};
    use chain_exec::typed::{self, CandidateAt, KeyAuth, KeyAuthAt, RosterScan, ValidatorAuth};
    use chain_state::keys;
    let v = vectors();
    let rules = launch_rules(nid(&v));
    let mut w = World::new(&rules, test_keys());
    let accounts = 863u32;
    let mut before = Vec::new();
    for i in 0..accounts {
        let mut wallet = [0u8; 20];
        wallet[..4].copy_from_slice(&(i + 1).to_be_bytes());
        let a = chain_tx::hash::address_word(&wallet);
        typed::put(&mut w.s, &keys::candidate_at(i), &CandidateAt { account: a, ..CandidateAt::default() }).unwrap();
        let va = ValidatorAuth {
            auth_version: 1,
            auth_day: N0,
            wallet,
            keys: 16,
            listed: 16,
            candidate_at: i + 1,
            weight: 1_000 + u64::from(i),
            weight_day: N0,
            authorized_ms: T0,
            last_vote_ms: T0,
            ..ValidatorAuth::default()
        };
        typed::put(&mut w.s, &keys::validator_auth(&a), &va).unwrap();
        for j in 0..16u8 {
            // A key of its own: its pubkey from (i, j), its keyId the
            // pubkey's (8.1's invariant).
            let mut pk = [0u8; 48];
            pk[..4].copy_from_slice(&i.to_be_bytes());
            pk[4] = j;
            let kid = chain_tx::consensus::validator_key_id(&pk);
            typed::put(&mut w.s, &keys::key_auth_at(&a, j), &KeyAuthAt { key_id: kid }).unwrap();
            let ka = KeyAuth {
                account: a,
                pubkey: typed::BlsKey(pk),
                share: 1,
                status: KeyAuth::NAMED,
                changed_day: N0,
                index: j,
            };
            typed::put(&mut w.s, &keys::key_auth(&kid), &ka).unwrap();
            before.push(RosterEntry { key_id: kid, pubkey: pk, account: a, weight: 1, first: false, active: true });
        }
    }
    let sc = RosterScan { candidates: accounts, oldest_roster: N0, ..RosterScan::default() };
    typed::put(&mut w.s, &keys::roster_scan(), &sc).unwrap();
    let all: Vec<B32> = (0..accounts)
        .map(|i| {
            let mut wallet = [0u8; 20];
            wallet[..4].copy_from_slice(&(i + 1).to_be_bytes());
            chain_tx::hash::address_word(&wallet)
        })
        .collect();
    chain_exec::consensus::entries::refresh(&mut w.s, &all).unwrap();
    before.sort_by_key(|e| e.key_id);
    let slot = u64::from(rules.roster_fix_ms) / u64::from(rules.slot_ms);
    let limit = usize::from(rules.max_roster_keys);
    assert_eq!((before.len(), limit), (13_808, 13_796));
    // All candidates may name keys. The preceding roster cannot admit them all.
    {
        let mut full = w.clone();
        full.rosters.0.insert(N0, before.clone());
        let (sched, lists) = (full.sched.clone(), full.rosters.clone());
        let cx = world::ctx(slot, (slot - 1, ZERO), &sched, &lists, &chain_exec::settle::EveryHolder);
        let fix = roster::FixAt::alone(&sched, N0 + 1, slot).unwrap();
        assert!(matches!(
            roster::fix(&mut full.s, &cx, &full.held, fix, &[]),
            Err(chain_exec::error::ExecError::Invariant("the day before's entries pass maxRosterKeys"))
        ));
    }
    // Build a full previous roster by the usual admission and tie-break.
    // The lightest account had enough weight for four of its sixteen
    // named keys. Today all sixteen qualify, but only four can carry.
    let mut prior = w.clone();
    let key = keys::validator_auth(&all[0]);
    let auth = typed::get::<ValidatorAuth, _>(&prior.s, &key).unwrap();
    typed::put(&mut prior.s, &key, &ValidatorAuth { weight: 4, ..auth }).unwrap();
    chain_exec::consensus::entries::refresh(&mut prior.s, &all).unwrap();
    prior.rosters.0.insert(N0, Vec::new());
    let cx = world::ctx(slot, (slot - 1, ZERO), &prior.sched, &prior.rosters, &chain_exec::settle::EveryHolder);
    let fix = roster::FixAt::alone(&prior.sched, N0 + 1, slot).unwrap();
    let earlier = roster::fix(&mut prior.s, &cx, &prior.held, fix, &[]).unwrap();
    assert_eq!(earlier.entries.len(), limit);
    assert_eq!(earlier.record.accounts, 863);
    let expected: Vec<_> = before.iter().filter(|e| e.account == all[0]).take(4).map(|e| e.key_id).collect();
    let lowest =
        |entries: &[RosterEntry]| entries.iter().filter(|e| e.account == all[0]).map(|e| e.key_id).collect::<Vec<_>>();
    assert_eq!(lowest(&earlier.entries), expected);
    w.rosters.0.insert(N0, earlier.entries);
    let (sched, lists) = (w.sched.clone(), w.rosters.clone());
    let cx = world::ctx(slot, (slot - 1, ZERO), &sched, &lists, &chain_exec::settle::EveryHolder);
    let t = std::time::Instant::now();
    let f = roster::fix(&mut w.s, &cx, &w.held, roster::FixAt::alone(&sched, N0 + 1, slot).unwrap(), &[]).unwrap();
    let took = t.elapsed();
    assert_eq!(f.entries.len(), limit);
    assert_eq!(f.record.accounts, 863);
    assert_eq!(lowest(&f.entries), expected);
    eprintln!(
        "one roster fix at {} keys, {} accounts: {took:?}; 30 of them: {:?}",
        f.entries.len(),
        f.record.accounts,
        took * 30
    );
}

#[test]
fn the_boundaries_vector_through_the_fix() {
    // 8.1's exact edges at the fix of N0 + 1 at slot 2, the last block
    // before it at slot 1: g1's lastVoteMs is the fix's time less
    // activeWindowMs exactly (active), g2's a millisecond less (not); g4's
    // lease ends at slot 1's time exactly, the lease time (it leaves the
    // candidates), g5's a millisecond after (it stays). So X is g1's
    // weight alone. Against the fix's own time g5's lease would end too.
    use chain_exec::typed::{self, ValidatorAuth};
    let v = vectors();
    let b = &v["8"]["boundaries"];
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    assert_eq!((w.lease_at(2), w.lease_at(1)), (n(&b["fixMs"]), n(&b["leaseAtMs"])));
    for (lab, _, _) in genesis() {
        let k = chain_state::keys::validator_auth(&account(&lab));
        let va = typed::get::<ValidatorAuth, _>(&w.s, &k).unwrap();
        let set = &b["validatorAuth"][lab.as_str()];
        let (am, lv) = if set.is_null() { (T0, 0) } else { (n(&set["authorizedMs"]), n(&set["lastVoteMs"])) };
        typed::put(&mut w.s, &k, &ValidatorAuth { authorized_ms: am, last_vote_ms: lv, ..va }).unwrap();
        w.refresh(&[account(&lab)]);
    }
    let mut own = w.clone();
    let f = w.fix_roster_leased(2, N0 + 1, n(&b["leaseAtMs"]));
    roster_eq(&f.record, &b["record"], "boundaries");
    entries_eq(&f.entries, &b["entries"], "boundaries");
    let on = |f: &chain_exec::consensus::roster::Fixed, lab: &str| f.entries.iter().any(|e| e.account == account(lab));
    assert!(!on(&f, "g4") && on(&f, "g5"), "the lease's edge");
    let at_own = own.fix_roster(2, N0 + 1);
    assert!(!on(&at_own, "g5"), "at the fix's own time g5's lease has ended");
}

#[test]
fn the_admission_vectors() {
    // draft B 8.1 step 2, admission by seats, from the genesis roster's 12
    // entries. pushOff, maxRosterKeys 12: g1 lists two more keys on N0 + 1;
    // the fix of N0 + 2 gives it back its 3 seats of N0 + 1, its new keys
    // compete for none left, and every other account stays. zeroSlices,
    // maxRosterKeys 16, at the fix of N0 + 1: zs, weight 3 with ten keys,
    // has 3 seats, one a unit of weight, so r of weight 2 joins too.
    let v = vectors();
    for (name, limit) in [("pushOff", 12u16), ("zeroSlices", 16)] {
        let x = &v["8"]["admission"][name];
        assert_eq!(n(&x["maxRosterKeys"]), u64::from(limit), "{name}");
        let mut rules = log_rules(nid(&v));
        rules.max_roster_keys = limit;
        let mut w = anchor_world(&rules, test_keys(), &borrowed(&genesis()));
        let mut tdh: Vec<([u8; 20], u64)> = genesis().iter().map(|(l, _, x)| (wallet(l), *x)).collect();
        if name == "zeroSlices" {
            tdh.extend([(wallet("zs"), 3), (wallet("r"), 2)]);
        }
        w.tdh_day(N0, &tdh);
        let (items, fix_slot, mut leases) = if name == "pushOff" {
            w.fix_roster(2, N0 + 1);
            (vec![(4, w.auth("g1", &[(0, 1), (1, 1), (2, 2), (12, 1), (13, 1)], ZERO, 2))], 6, vec![w.lease_at(2)])
        } else {
            let zs: Vec<(usize, u16)> = (14..24).map(|i| (i, 1)).collect();
            (vec![(1, w.auth("zs", &zs, ZERO, 1)), (1, w.auth("r", &[(12, 1)], ZERO, 1))], 2, Vec::new())
        };
        let want = x["authorizations"].as_array().unwrap();
        assert_eq!(want.len(), items.len(), "{name}");
        for ((slot, it), want) in items.iter().zip(want) {
            let got = w.apply_auth(*slot, it).unwrap();
            applied_auth_eq(&got, it, want, &format!("{name}: an authorization"));
        }
        let f = w.fix_roster(fix_slot, w.day(fix_slot) + 1);
        leases.push(w.lease_at(fix_slot));
        assert_eq!(leases, x["leaseAtMs"].as_array().unwrap().iter().map(n).collect::<Vec<_>>(), "{name}");
        roster_eq(&f.record, &x["record"], name);
        entries_eq(&f.entries, &x["entries"], name);
        let per = |lab: &str| f.entries.iter().filter(|e| e.account == account(lab)).count();
        if name == "pushOff" {
            assert_eq!((per("g1"), f.entries.len()), (3, 12), "g1 keeps its 3 seats");
            assert!(genesis().iter().all(|(l, _, _)| per(l) > 0), "every other account stays");
        } else {
            assert_eq!((per("zs"), per("r"), f.entries.len()), (3, 1, 16));
        }
    }
}

/// A state whose read of one key fails, as a witness without it would.
struct Failing<'a> {
    s: &'a chain_state::State,
    key: Vec<u8>,
}

impl chain_state::state::StateView for Failing<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, chain_state::StateError> {
        if key == self.key {
            return Err(chain_state::StateError::RangeOnWitness);
        }
        self.s.get(key)
    }
    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<chain_state::Entries, chain_state::StateError> {
        self.s.range_counted(prefix, count)
    }
}

/// A state that counts the records read, by family name, each key once:
/// the fix's reads, as the vectors list them.
struct Counting<'a> {
    s: &'a mut chain_state::State,
    read: std::cell::RefCell<std::collections::BTreeSet<Vec<u8>>>,
}

impl chain_state::state::StateView for Counting<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, chain_state::StateError> {
        self.read.borrow_mut().insert(key.to_vec());
        self.s.get(key)
    }
    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<chain_state::Entries, chain_state::StateError> {
        let out = self.s.range_counted(prefix, count)?;
        self.read.borrow_mut().extend(out.iter().map(|(k, _)| k.clone()));
        Ok(out)
    }
}

impl chain_state::state::StateWrite for Counting<'_> {
    fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), chain_state::StateError> {
        self.s.set(key, value)
    }
    fn delete(&mut self, key: &[u8]) -> Result<(), chain_state::StateError> {
        self.s.delete(key)
    }
}

impl Counting<'_> {
    /// The records read of each family in `names`, by its name.
    fn by_family(&self, names: &[(&'static str, u16)]) -> BTreeMap<&'static str, u64> {
        let mut out = BTreeMap::new();
        for k in self.read.borrow().iter() {
            let id = u16::from_be_bytes([k[0], k[1]]);
            if let Some((name, _)) = names.iter().find(|(_, f)| *f == id) {
                *out.entry(*name).or_insert(0) += 1;
            }
        }
        out
    }
}

/// The families a candidate's fix may read beside the lists' own.
fn candidate_families() -> Vec<(&'static str, u16)> {
    use chain_state::keys::family as f;
    vec![
        ("AccountKeys", f::ACCOUNT_KEYS),
        ("AddressBinding", f::ADDRESS_BINDING),
        ("CandidateAt", f::CANDIDATE_AT),
        ("Incident", f::INCIDENT),
        ("KeyAuth", f::KEY_AUTH),
        ("KeyAuthAt", f::KEY_AUTH_AT),
        ("LapseSweep", f::LAPSE_SWEEP),
        ("Principal", f::PRINCIPAL),
        ("RosterScan", f::ROSTER_SCAN),
        ("ValidatorAuth", f::VALIDATOR_AUTH),
    ]
}

#[test]
fn the_fix_work_vector() {
    // draft F 8.1's fix by entries: g1 names keys 0 and 12 on N0 + 1, so
    // its keys 1 and 2 are DROPPED and still listed; the fix of N0 + 2
    // reads the day before's 12 entries, 7 candidates' entries, 7 admitted
    // accounts' AccountKeys with their 11 NAMED keys, and 7 address
    // accounts' leaves for their parties: no ValidatorAuth, KeyAuth,
    // Incident or binding record. The fix by records, its oracle, reads
    // those and gives the same fix. Then 8.1's figures at both rule sets'
    // rows, from the same prices.
    use chain_exec::consensus::roster;
    use chain_exec::prices::Prices;
    let v = vectors();
    let x = &v["8"]["fixWork"];
    let g = &x["genesis"];
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    let tdh: Vec<([u8; 20], u64)> = genesis().iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    w.tdh_day(N0, &tdh);
    w.fix_roster(2, N0 + 1);
    let it = w.auth("g1", &[(0, 1), (12, 1)], ZERO, 2);
    w.apply_auth(4, &it).unwrap();
    let slot = n(&g["atSlot"]);
    let day = n(&g["day"]) as u32;
    assert_eq!(w.lease_at(slot), n(&g["leaseAtMs"]));
    let (sched, lists) = (w.sched.clone(), w.rosters.clone());
    let cx = world::ctx(slot, w.head, &sched, &lists, &chain_exec::settle::EveryHolder);
    let at = roster::FixAt::alone(&sched, day, slot).unwrap();
    let mut oracle = w.s.copy_full();
    let mut c = Counting { s: &mut oracle, read: Default::default() };
    let old = roster::fix_by_records(&mut c, &cx, &w.held, at, &[]).unwrap();
    let by_records = c.by_family(&candidate_families());
    let mut c = Counting { s: &mut w.s, read: Default::default() };
    let f = roster::fix(&mut c, &cx, &w.held, at, &[]).unwrap();
    let by_entries = c.by_family(&candidate_families());
    let want = |v: &Json| -> BTreeMap<&'static str, u64> {
        candidate_families().iter().filter_map(|(k, _)| v.get(*k).map(|x| (*k, n(x)))).collect()
    };
    assert_eq!(by_entries, want(&g["recordsRead"]), "the fix by entries' records");
    assert_eq!(by_records, want(&g["byRecordsRead"]), "the fix by records' records");
    assert_eq!((f.record.clone(), f.entries.clone()), (old.record.clone(), old.entries.clone()), "the oracle's fix");
    assert_eq!(w.s.roots(), oracle.roots(), "and its state");
    let r = &g["reads"];
    let (prev, cands, accts, named, parties) = (12, 7, 7, 11, 7);
    assert_eq!(
        (n(&r["previousEntries"]), n(&r["candidates"]), n(&r["accountKeys"]), n(&r["namedKeys"]), n(&r["leaves"])),
        (prev, cands, accts, named, parties),
        "the fix's reads"
    );
    assert_eq!((n(&r["lapsed"]), n(&r["lapseChunks"]), n(&r["keyIds"])), (0, 0, named));
    // The logs' rules list no group, so the genesis fix reads no group leaf;
    // at rule version 1 the seat reads no AuthSource (the reference 8.1
    // step 3, lines 49564-49569), and no ValidatorAuth, as the fix by
    // entries' records above show.
    assert_eq!(n(&r["groupLeaves"]), 0);
    assert_eq!(n(&r["seatSources"]), 0);
    assert_eq!(by_entries.get("ValidatorAuth").copied().unwrap_or(0), 0);
    let p = Prices::table(chain_tx::rules::RuleSetKind::L).fix();
    let parts = [
        ("previous", p.previous() * prev),
        ("candidates", p.candidate() * cands),
        ("accounts", p.account() * accts),
        ("named", p.key() * named),
        ("parties", p.party() * parties),
    ];
    for (k, x) in parts {
        assert_eq!(x, n(&g["parts"][k]), "the part {k}");
    }
    assert_eq!(f.work, parts.iter().map(|x| x.1).sum::<u64>());
    assert_eq!(f.work, n(&g["work"]));
    // The launch figures, from each rule set's rows: a day of 13,796
    // one-key accounts, and the bound of 308,484 candidates and 13,796
    // admitted accounts of 16 NAMED keys, each an address account, with
    // a lapse pass under way, its 10 LapseBits records read.
    let l = &x["launch"];
    let rules = launch_rules(nid(&v));
    let lim = u64::from(rules.max_roster_keys);
    let per = u64::from(rules.max_validator_keys_per_account);
    let cands = n(&l["candidatesBound"]);
    assert_eq!(cands, rules.max_candidates());
    assert_eq!(n(&l["listedBound"]), 3 * per);
    for (set, prices) in [
        ("ruleVersion1", Prices::table(chain_tx::rules::RuleSetKind::V1)),
        ("ruleSetL", Prices::table(chain_tx::rules::RuleSetKind::L)),
    ] {
        let (p, at) = (prices.fix(), &l[set]);
        let rows = &at["rows"];
        assert_eq!(
            (p.previous(), p.candidate(), p.account(), p.key(), p.party(), prices.fix_chunk()),
            (
                n(&rows["previousEntry"]),
                n(&rows["candidate"]),
                n(&rows["accountKeys"]),
                n(&rows["namedKey"]),
                n(&rows["partyLeaf"]),
                n(&rows["lapseChunk"])
            ),
            "{set}'s rows"
        );
        let chunks = u64::from(chain_exec::consensus::lapse::chunks(&rules));
        assert_eq!(chunks, n(&at["lapseChunks"]));
        // Each fix reads the group table's distinct listed wallets' leaves
        // at the party row (the reference 8.1): 17 at launch.
        let listed = chain_exec::consensus::cap::listed_wallets(&chain_exec::consensus::cap::groups_v1());
        assert_eq!(listed, n(&at["groupLeaves"]), "{set}: the group table's leaves");
        let account = p.account() + p.key() * per + p.party();
        let day = lim * (p.previous() + p.candidate() + p.account() + p.key() + p.party()) + listed * p.party();
        let bound = p.previous() * lim
            + p.candidate() * cands
            + account * lim
            + prices.fix_chunk() * chunks
            + listed * p.party();
        assert_eq!((account, day, bound), (n(&at["perAccountBound"]), n(&at["oneKeyDay"]), n(&at["bound"])), "{set}");
    }
    assert_eq!(n(&l["ruleVersion1"]["bound"]), 1_559_236_300);
    assert_eq!((n(&l["ruleSetL"]["oneKeyDay"]), n(&l["ruleSetL"]["bound"])), (41_396_500, 439_559_500));
}

/// A vote raising `a`'s lastVoteMs to `t`, as 8.3 writes it with 8.1's
/// hook (the reference's `raise_last_vote`), `a` itself the account.
fn raise_last_vote(w: &mut World, a: &B32, t: u64) {
    chain_exec::consensus::votes::raise_last_vote(&mut w.s, a, t, false, &mut Default::default()).unwrap();
}

#[test]
fn the_lapse_sweep_vector() {
    // draft E 8.1's fix-fed lapse sweep at its cap, and maxCandidates, on
    // the logs' clock with AUTH's maxItems 2, maxRosterKeys 1 and leaseMs 30
    // hours: maxCandidates is 22, a day's joins 8, the sweep's cap 3. Genesis
    // lists g1; j0 to j20 list keys 1 to 21 in slot 1, so the list is at its
    // bound, and j0 to j9's leases end at block 2's fix, of N0 + 1.
    // `fullRate`: the fix removes none and marks j0 to j9; the sweep, first
    // in the block, reaches only the marks and removes the cap's three, each
    // swap's hole at its cursor, and jx1 and jx2 then join; blocks 3 to 5
    // remove the rest, three a block, and the pass ends. `starved`: with no
    // budget the sweep's first step alone runs, one mark a block; j0 votes
    // after the fix, which clears its mark (8.1's renewal rule); jx2 is
    // refused with 0x2C1B; the fix of N0 + 2 finds the pass under way and
    // marks the four still lapsed; from block 7 the sweep removes them at
    // the cap, keeps j0, ends the pass, and jx2 joins. The cases of 5.1's
    // order and the renewal rule (sweepOrder, hookAfterRemoval,
    // renewalClears) are in tests/m4_lapse.rs.
    use chain_exec::consensus::{invariant, lapse};
    use chain_exec::typed::{self, CandidateAt, LapseBits, LapseSweep, RosterScan};
    use chain_state::keys;
    let v = vectors();
    let x = &v["8"]["lapseSweep"];
    let rules = sweep_rules(&v);
    let bound = rules.max_candidates();
    let joins = u64::from(rules.section_cap(4).max_items) * (chain_tx::rules::DAY_MS / u64::from(rules.slot_ms));
    assert_eq!((bound, joins), (n(&x["maxCandidates"]), n(&x["joinsADay"])));
    assert_eq!(u64::from(lapse::cap(&rules)), n(&x["sweepCap"]));
    // The reference's world here holds jx1's and jx2's TDH on N0 too.
    let (mut w, lapsed) = sweep_setup(&v, None, &["jx1", "jx2"]);
    let candidates = |w: &World| typed::get::<RosterScan, _>(&w.s, &keys::roster_scan()).unwrap().candidates;
    assert_eq!(u64::from(candidates(&w)), n(&x["listed"]));
    let want: Vec<B32> = x["lapsed"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(lapsed, want);
    let (jx1, jx2) = (w.auth("jx1", &[(22, 1)], ZERO, 1), w.auth("jx2", &[(23, 1)], ZERO, 1));
    let join = |w: &mut World, slot: u64, it: &chain_tx::consensus::Authorization| -> Json {
        match w.apply_auth(slot, it) {
            Ok(_) => Json::Null,
            Err(r) => Json::from(r.code),
        }
    };
    let accounts = |v: &Json| -> Vec<B32> { v.as_array().unwrap().iter().map(b32).collect() };
    let marks = |w: &World| typed::get::<LapseBits, _>(&w.s, &keys::lapse_bits(0)).unwrap().bits;
    let sweep_of = |w: &World| -> Option<LapseSweep> {
        let k = keys::lapse_sweep();
        chain_state::records::exists(&w.s, &k).unwrap().then(|| typed::get::<LapseSweep, _>(&w.s, &k).unwrap())
    };
    let sweep_eq = |got: Option<LapseSweep>, want: &Json, at: &str| match got {
        None => assert!(want.is_null(), "{at}: no LapseSweep"),
        Some(sw) => assert_eq!(
            (sw.lease_at_ms, u64::from(sw.next)),
            (n(&want["leaseAtMs"]), n(&want["next"])),
            "{at}: LapseSweep"
        ),
    };
    // The full rate: the cap's three a block, first in the block.
    let fr = &x["fullRate"];
    let mut wf = w.clone();
    let bf = wf.block(2, &[], &[], &[], "ls2");
    assert_eq!(bf.system.sweep.removed, accounts(&fr["removed"]), "fullRate: removed");
    // Its work at rule set L's prices: chunk 0 read once, and each of the
    // cap's three marks reached and removed.
    let l = chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::L);
    assert_eq!(bf.system.sweep.work, l.sweep_chunk() + 3 * (l.sweep_entry() + l.sweep_removal()));
    let hole = typed::get::<CandidateAt, _>(&wf.s, &keys::candidate_at(10)).unwrap().account;
    assert_eq!(hole, b32(&fr["holeAt10"]));
    assert!(!lapsed.contains(&hole), "the hole's entry is no lapsed one");
    let refusals = [join(&mut wf, 2, &jx1), join(&mut wf, 2, &jx2)];
    assert_eq!(Json::from(refusals.to_vec()), fr["refusals"]);
    assert_eq!(u64::from(candidates(&wf)), n(&fr["listAfter"]));
    sweep_eq(sweep_of(&wf), &fr["lapseSweep"], "fullRate");
    for later in fr["laterBlocks"].as_array().unwrap() {
        let t = n(&later["slot"]);
        let bt = wf.block(t, &[], &[], &[], &format!("ls{t}"));
        assert_eq!(bt.system.sweep.removed, accounts(&later["removed"]), "fullRate: block {t}");
        assert_eq!(u64::from(candidates(&wf)), n(&later["listAfter"]), "fullRate: block {t}'s list");
    }
    sweep_eq(sweep_of(&wf), &fr["lapseSweepAfter"], "fullRate: the pass ended");
    // Starved: the first step alone, then the next fix, then the budget.
    let st = &x["starved"];
    let mut planted = w.clone();
    w.budget = Some(0);
    let b2 = w.block(2, &[], &[], &[], "ls2");
    assert_eq!(b2.system.sweep.removed, accounts(&st["removedInBlock2"]));
    assert_eq!(b2.system.sweep.work, l.sweep_chunk() + l.sweep_entry() + l.sweep_removal(), "the first step alone");
    assert_eq!(marks(&w), bytes(&x["marksAfterBlock2"]));
    let t2 = w.lease_at(2);
    raise_last_vote(&mut w, &lapsed[0], t2);
    assert_eq!(b32(&x["renewed"]), lapsed[0]);
    let refusals = [join(&mut w, 2, &jx1), join(&mut w, 2, &jx2)];
    assert_eq!(Json::from(refusals.to_vec()), st["refusals"]);
    for t in 3..=5u64 {
        w.budget = Some(0);
        let bt = w.block(t, &[], &[], &[], &format!("ls{t}"));
        assert_eq!(bt.system.sweep.removed, accounts(&st["removedByBlock"][t.to_string()]), "block {t}");
    }
    w.budget = Some(0);
    let b6 = w.block(6, &[], &[], &[], "ls6");
    let f6 = &st["fixOfN0Plus2"];
    sweep_eq(sweep_of(&w), &f6["lapseSweep"], "block 6's fix");
    assert_eq!(marks(&w), bytes(&f6["marks"]));
    assert_eq!(b6.system.sweep.removed, accounts(&st["removedInBlock6"]));
    let b7 = w.block(7, &[], &[], &[], "ls7");
    assert_eq!(b7.system.sweep.removed, accounts(&st["removedInBlock7"]));
    for (i, want) in st["removedLater"].as_array().unwrap().iter().enumerate() {
        let t = 8 + i as u64;
        let bt = w.block(t, &[], &[], &[], &format!("ls{t}"));
        assert_eq!(bt.system.sweep.removed, accounts(want), "block {t}");
    }
    assert!(sweep_of(&w).is_none(), "the pass ended");
    assert!(listed(&w).contains(&lapsed[0]), "j0, renewed, is kept");
    assert_eq!(join(&mut w, 7, &jx2), st["joinAfter"]);
    assert_eq!(u64::from(candidates(&w)), n(&st["listAfter"]));
    // Two of the four mutations, on the states they leave: a join past the
    // bound fails the list-bound check, and a reached mark left set fails
    // 8.1's invariant. The other two are tests/m4_lapse.rs's.
    let m = x["mutations"].as_array().unwrap();
    let mut full = planted.clone();
    let sc = typed::get::<RosterScan, _>(&full.s, &keys::roster_scan()).unwrap();
    typed::put(&mut full.s, &keys::roster_scan(), &RosterScan { candidates: sc.candidates + 1, ..sc }).unwrap();
    let why = invariant::check_list_bound(&full.s, &rules).unwrap_err();
    assert_eq!(why, chain_exec::error::ExecError::Invariant("the candidate list passes maxCandidates"));
    assert_eq!(m[2]["caughtBy"], "the candidate list passes maxCandidates");
    planted.budget = Some(0);
    planted.block(2, &[], &[], &[], "ls2");
    let mut bits = marks(&planted);
    // Index 10, the mark block 2's step cleared.
    bits[1] |= 1 << 2;
    typed::put(&mut planted.s, &keys::lapse_bits(0), &LapseBits { bits }).unwrap();
    let why = invariant::check(&planted.s).unwrap_err();
    assert_eq!(
        why,
        chain_exec::error::ExecError::Invariant("8.1's invariant: a lapse mark at or above the sweep's cursor")
    );
    assert_eq!(m[3]["caughtBy"], "a lapse mark at or above the sweep's cursor");
    // The catch-up at the launch values: first in every block, the cap's
    // nine a block, 25,920 a day against 23,040 joins; a block's work at
    // the cap with every chunk read, and the day's with a chunk read in
    // each block and every chunk again for each of two passes.
    let c = &x["catchUp"];
    let r1 = chain_tx::rules::Rules::v1(nid(&v));
    let p = chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::V1);
    let blocks = chain_tx::rules::DAY_MS / u64::from(r1.slot_ms);
    let cap = u64::from(lapse::cap(&r1));
    let chunks = u64::from(lapse::chunks(&r1));
    let step = p.sweep_entry() + p.sweep_removal();
    let per_day = blocks * cap;
    let joins1 = u64::from(r1.section_cap(4).max_items) * blocks;
    let block_work = cap * step + chunks * p.sweep_chunk();
    let day_work = blocks * (cap * step + p.sweep_chunk()) + 2 * chunks * p.sweep_chunk();
    assert_eq!(
        (cap, block_work, day_work, r1.max_candidates(), joins1, per_day),
        (
            n(&c["sweepCap"]),
            n(&c["blockWorkRu"]),
            n(&c["dayWorkRu"]),
            n(&c["maxCandidates"]),
            n(&c["joinsADay"]),
            n(&c["removalsADay"])
        )
    );
    assert_eq!((block_work, day_work), (170_200, 394_346_000), "8.1's figures");
    let nr = &c["noRefusal"];
    let items = u64::from(r1.section_cap(4).max_items);
    let worst = joins1 + u64::from(r1.max_roster_keys);
    assert_eq!(
        (items, cap, items as i64 - cap as i64, worst, worst.div_ceil(cap)),
        (
            n(&nr["joinsABlock"]),
            n(&nr["removalsABlock"]),
            nr["listChangeABlockAtMost"].as_i64().unwrap(),
            n(&nr["worstMarksAFix"]),
            n(&nr["worstPassBlocks"])
        )
    );
    for k in ["lapsed", "wholeList"] {
        let mut left = n(&c[k]["lapses"]);
        let mut days = vec![];
        while left > 0 {
            let took = left.min(per_day);
            days.push(took);
            left -= took;
        }
        let want: Vec<u64> = c[k]["removedByDay"].as_array().unwrap().iter().map(n).collect();
        assert_eq!((days.clone(), days.len() as u64), (want, n(&c[k]["passEndsOnDay"])), "{k}");
    }
    assert_eq!(chunks, 10);
}

/// `a`'s CandidateAt entry, `a` listed.
fn entry_of(w: &World, a: &B32) -> chain_exec::typed::CandidateAt {
    use chain_exec::typed::{self, CandidateAt, ValidatorAuth};
    let va = typed::get::<ValidatorAuth, _>(&w.s, &chain_state::keys::validator_auth(a)).unwrap();
    typed::get::<CandidateAt, _>(&w.s, &chain_state::keys::candidate_at(va.candidate_at - 1)).unwrap()
}

fn auth_of(w: &World, a: &B32) -> chain_exec::typed::ValidatorAuth {
    chain_exec::typed::get(&w.s, &chain_state::keys::validator_auth(a)).unwrap()
}

#[test]
fn the_unbinding_weight_vector() {
    // [L] 8.1's rewrite at an unbinding: P binds p1 and p2, 50 TDH each,
    // and names key 14 with weight 100. p2 leaves P: the unbinding
    // rewrites P's stored weight to 50, the cap over p1 alone, and 8.1's
    // hook P's entry with it, at a scan step's work, 4,000 RU in rule set
    // L. p2's address account then names key 15 with weight 50.
    let v = vectors();
    let x = &v["8"]["unbindingWeight"];
    let (mut w, p) = auth_world(&v);
    assert_eq!(p, b32(&x["principal"]));
    let it = w.auth("p1", &[(14, 1)], p, 1);
    w.apply_auth(1, &it).unwrap();
    auth_eq(&auth_of(&w, &p), &x["before"], "before");
    let leaving = wallet("p2");
    assert_eq!(leaving.to_vec(), bytes(&x["leaving"]));
    let now = w.lease_at(2);
    let held = w.held.clone();
    chain_exec::bindings::unbind(&mut w.s, &p, &leaving, now, &held).unwrap();
    auth_eq(&auth_of(&w, &p), &x["after"], "after");
    assert_eq!(entry_of(&w, &p).weight, 50, "the hook's entry");
    chain_exec::consensus::invariant::check(&w.s).unwrap();
    let wallets = chain_exec::bindings::bound_wallets(&w.s, &p).unwrap().len() as u64;
    let l = chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::L);
    assert_eq!(l.scan_account() + l.scan_wallet() * wallets, n(&x["rewriteWork"]));
    let it = w.auth("p2", &[(15, 1)], ZERO, 1);
    let own = w.apply_auth(2, &it).unwrap();
    assert_eq!(own.weight, n(&x["addressAccountWeight"]));
    chain_exec::consensus::invariant::check(&w.s).unwrap();
}

#[test]
fn the_merge_weight_vector() {
    // [L] 8.1's rewrite at a merge's step 1: P, bound to p1 and p2, lists
    // key 21 with weight 100. Step 1 of P's merge into Q moves both wallets
    // to Q and rewrites P's stored weight to 0, the cap over none. The fix
    // of N0 + 1, between steps 1 and 3, gives P no seat. Step 3 ends P's
    // authorization: key 21 is DROPPED and P leaves the candidate list.
    use chain_exec::typed::{self, KeyAuth, MergeWork};
    let v = vectors();
    let x = &v["8"]["mergeWeight"];
    let (mut w, p) = auth_world(&v);
    assert_eq!(p, b32(&x["identity"]));
    let it = w.auth("p1", &[(21, 1)], p, 1);
    w.apply_auth(1, &it).unwrap();
    assert_eq!(auth_of(&w, &p).weight, n(&x["weightBefore"]));
    let q = w.principal("Q into", &[wallet("q9")], 1, ZERO);
    assert_eq!(q, b32(&x["into"]));
    let block = chain_exec::params::Block { height: w.height, time_ms: w.lease_at(2) };
    chain_exec::bindings::rule::start_merge(&mut w.s, &q, &p, N0, block, &chain_tx::ids::asset_fake6529()).unwrap();
    chain_exec::consensus::invariant::check(&w.s).unwrap();
    assert_eq!(auth_of(&w, &p).weight, n(&x["weightAfterStep1"]));
    assert_eq!(entry_of(&w, &p).weight, 0, "the hook's entry");
    let fix = w.fix_roster(2, N0 + 1);
    let fb = &x["fixBetween"];
    let seated = fix.entries.iter().filter(|e| e.account == p).count() as u64;
    assert_eq!(
        (u64::from(fix.day), fix.record.roster_root, seated),
        (n(&fb["day"]), b32(&fb["rosterRoot"]), n(&fb["seatsOfP"]))
    );
    let (now, height, cooldown) = (w.lease_at(3), w.height, w.rules_at(3).handle_cooldown_ms);
    let stage = |w: &World| {
        let k = chain_state::keys::merge_work();
        chain_state::records::exists(&w.s, &k).unwrap().then(|| typed::get::<MergeWork, _>(&w.s, &k).unwrap().stage)
    };
    while stage(&w).is_some_and(|s| s <= 3) {
        let room = chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::L).binding().min_room();
        chain_exec::bindings::merge::step(
            &mut w.s,
            1_000_000_000,
            1_000_000_000,
            room,
            now,
            height,
            cooldown,
            &mut vec![],
            &chain_tx::ids::asset_fake6529(),
            false,
        )
        .unwrap();
    }
    chain_exec::consensus::invariant::check(&w.s).unwrap();
    let after = &x["afterStep3"];
    auth_eq(&auth_of(&w, &p), &after["validatorAuth"], "after step 3");
    let kid = w.keys[21].key_id;
    let key = typed::get::<KeyAuth, _>(&w.s, &chain_state::keys::key_auth(&kid)).unwrap();
    assert_eq!(
        (key.account, key.status, u64::from(key.changed_day), u64::from(key.index)),
        (
            b32(&after["keyAuth"]["account"]),
            n(&after["keyAuth"]["status"]) as u8,
            n(&after["keyAuth"]["changedDay"]),
            n(&after["keyAuth"]["index"])
        )
    );
}

#[test]
fn the_principal_word_vector() {
    // [L] 8.1's principal hook: a Principal record written under g7's
    // account word, as SHARED_CREATE would write a SHARED account whose id
    // had 12 zero bytes first. g7 then reads as no address account: its
    // entry's flags go to 0, and the fix after it agrees with the fix by
    // records (the world's guard).
    use chain_exec::typed::{self, Principal};
    let v = vectors();
    let x = &v["8"]["fixEntries"]["principalWord"];
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    let g7 = account("g7");
    assert_eq!(g7, b32(&x["account"]));
    let before = entry_of(&w, &g7).flags;
    let pr =
        Principal { kind: Principal::SHARED, status: Principal::ACTIVE, created_height: 1, ..Principal::default() };
    typed::put(&mut w.s, &chain_state::keys::principal(&g7), &pr).unwrap();
    // The handler's hook, `handlers::policy::shared_create`'s, for an id
    // that reads as an address account's word.
    chain_exec::consensus::entries::binding_moved(&mut w.s, &[g7]).unwrap();
    chain_exec::consensus::invariant::check(&w.s).unwrap();
    let after = entry_of(&w, &g7).flags;
    assert_eq!((u64::from(before), u64::from(after)), (n(&x["flagsBefore"]), n(&x["flagsAfter"])));
    let fix = w.fix_roster(2, N0 + 1);
    assert_eq!(fix.record.roster_root, b32(&x["fixRoot"]));
}

#[test]
fn the_take_activity_vector() {
    // [L] 8.1's AUTH hook for a listed account's lastVoteMs: identity Y,
    // with its own wallet y1, lists key 21 on day N0 and votes in slot 1.
    // g7's address account, listed with key 11, votes in slot 5, later,
    // and its wallet binds to Y. In slot 5 Y lists keys 21 and 11, taking
    // g7's (check 10): Y's entry, listed throughout, takes g7's later
    // lastVoteMs.
    let v = vectors();
    let x = &v["8"]["fixEntries"]["takeActivity"];
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    let mut tdh: Vec<([u8; 20], u64)> = genesis().iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    tdh.push((wallet("y1"), 80));
    w.tdh_day(N0, &tdh);
    let y = w.principal("Y takes", &[wallet("y1")], 1, ZERO);
    assert_eq!(y, b32(&x["identity"]));
    let it = w.auth("y1", &[(21, 1)], y, 1);
    w.apply_auth(1, &it).unwrap();
    let (t0, t1) = (w.lease_at(1), w.lease_at(5));
    raise_last_vote(&mut w, &y, t0);
    let g7 = account("g7");
    assert_eq!(g7, b32(&x["addressAccount"]));
    raise_last_vote(&mut w, &g7, t1);
    let height = w.height;
    chain_exec::bindings::bind(
        &mut w.s,
        &y,
        &wallet("g7"),
        2,
        chain_tx::hash::keccak256(b"cid g7"),
        N0,
        height,
        &chain_tx::ids::asset_fake6529(),
    )
    .unwrap();
    chain_exec::consensus::invariant::check(&w.s).unwrap();
    let before = auth_of(&w, &y);
    let it = w.auth("y1", &[(11, 1), (21, 1)], y, 2);
    w.apply_auth(5, &it).unwrap();
    chain_exec::consensus::invariant::check(&w.s).unwrap();
    let e = entry_of(&w, &y);
    assert!(before.candidate_at != 0);
    assert_eq!((before.last_vote_ms, e.last_vote_ms), (n(&x["lastVoteMsBefore"]), n(&x["takenLastVoteMs"])));
    let want = &x["entry"];
    assert_eq!(
        (
            e.account,
            e.weight,
            u64::from(e.keys),
            u64::from(e.flags),
            e.authorized_ms,
            e.last_vote_ms,
            u64::from(e.excluded_until_day)
        ),
        (
            b32(&want["account"]),
            n(&want["weight"]),
            n(&want["keys"]),
            n(&want["flags"]),
            n(&want["authorizedMs"]),
            n(&want["lastVoteMs"]),
            n(&want["excludedUntilDay"])
        )
    );
}

#[test]
fn a_pass_under_way_survives_the_list_shrinking_below_its_cursor() {
    // [L] draft G 8.1's sweep, the review's M2: the lapseSweep world, its
    // fix of N0 + 1 marking j0 to j9 and block 2's first step removing j9.
    // Then AUTH revokes j10 to j20 and g1 in block 2, the last of them
    // moving j8, marked at index 9, into g1's unmarked hole at 0: the list
    // is 9 long, below the sweep's cursor at 10. Block 3's step reaches the
    // mark at 9, past the list's end, and clears it, removing nothing;
    // blocks 4 and 5 remove j7 and j6. j8 stays listed, unmarked, for the
    // next fix's marks, and 8.1's invariant holds after every block.
    use chain_exec::typed::{self, CandidateAt, LapseBits, RosterScan, ValidatorAuth};
    use chain_state::keys;
    let v = vectors();
    let mut rules = log_rules(nid(&v));
    rules.max_roster_keys = 1;
    rules.lease_ms = 30 * 3_600_000;
    rules.section_caps[3].max_items = 2;
    let mut w = anchor_world(&rules, test_keys(), &[("g1", vec![(0, 1)], 500)]);
    let joiners: Vec<(String, usize)> = (0..21).map(|i| (format!("j{i}"), i + 1)).collect();
    let mut tdh = vec![(wallet("g1"), 500)];
    tdh.extend(joiners.iter().map(|(l, _)| (wallet(l), 50)));
    w.tdh_day(N0, &tdh);
    w.block(1, &[], &[], &[], "sw1");
    for (lab, k) in &joiners {
        let it = w.auth(lab, &[(*k, 1)], ZERO, 1);
        w.apply_auth(1, &it).unwrap();
    }
    let t1 = w.lease_at(1);
    for (lab, _) in &joiners[..10] {
        let a = account(lab);
        let k = keys::validator_auth(&a);
        let va = typed::get::<ValidatorAuth, _>(&w.s, &k).unwrap();
        typed::put(&mut w.s, &k, &ValidatorAuth { authorized_ms: t1 - rules.lease_ms, ..va }).unwrap();
        w.refresh(&[a]);
    }
    raise_last_vote(&mut w, &account("g1"), t1);
    w.budget = Some(0);
    let b2 = w.block(2, &[], &[], &[], "sw2");
    assert_eq!(b2.system.sweep.removed, vec![account("j9")]);
    let revoke = |w: &mut World, lab: &str, version: u64| {
        let it = w.auth(lab, &[], ZERO, version);
        w.apply_auth(2, &it).unwrap();
    };
    for (lab, _) in &joiners[10..] {
        revoke(&mut w, lab, 2);
    }
    revoke(&mut w, "g1", 2);
    let candidates = |w: &World| typed::get::<RosterScan, _>(&w.s, &keys::roster_scan()).unwrap().candidates;
    let at = |w: &World, i: u32| typed::get::<CandidateAt, _>(&w.s, &keys::candidate_at(i)).unwrap().account;
    let sweep = || typed::get::<chain_exec::typed::LapseSweep, _>(&w.s, &keys::lapse_sweep()).unwrap();
    assert_eq!((candidates(&w), sweep().next), (9, 10), "the list below the sweep's cursor");
    assert_eq!(at(&w, 0), account("j8"), "j8 moved into g1's hole");
    chain_exec::consensus::invariant::check(&w.s).unwrap();
    let mut removed = Vec::new();
    for t in 3..=5u64 {
        w.budget = Some(0);
        let b = w.block(t, &[], &[], &[], &format!("sw{t}"));
        removed.push(b.system.sweep.removed);
    }
    assert_eq!(removed, vec![vec![], vec![account("j7")], vec![account("j6")]]);
    let bits = typed::get::<LapseBits, _>(&w.s, &keys::lapse_bits(0)).unwrap().bits;
    assert_eq!(bits, vec![0b0111_1110], "j0 to j5 marked at 1 to 6; index 0 and the cleared ones not");
    assert_eq!(at(&w, 0), account("j8"), "j8 kept");
    chain_exec::consensus::invariant::check(&w.s).unwrap();
}

#[test]
fn check_12_counts_the_takes_that_leave() {
    // [L] draft G check 12: the list at its bound of 22 (the lapseSweep
    // vector's rules), identity Y, its wallet y1 and j20's bound to it, lists
    // key 21, j20's only key. The take leaves j20's address account with no
    // NAMED key, so it leaves the list in the same item: the join is
    // within the bound, 22 less the one take that leaves, and the list stays
    // at 22. An account off the list joining with a key of its own is
    // refused with 0x2C1B.
    use chain_exec::typed::{self, RosterScan};
    let v = vectors();
    let mut rules = log_rules(nid(&v));
    rules.max_roster_keys = 1;
    rules.lease_ms = 30 * 3_600_000;
    rules.section_caps[3].max_items = 2;
    let bound = rules.max_candidates();
    let mut w = anchor_world(&rules, test_keys(), &[("g1", vec![(0, 1)], 500)]);
    let joiners: Vec<(String, usize)> = (0..21).map(|i| (format!("j{i}"), i + 1)).collect();
    let mut tdh = vec![(wallet("g1"), 500), (wallet("y1"), 50), (wallet("jx"), 50)];
    tdh.extend(joiners.iter().map(|(l, _)| (wallet(l), 50)));
    w.tdh_day(N0, &tdh);
    w.block(1, &[], &[], &[], "ck1");
    for (lab, k) in &joiners {
        let it = w.auth(lab, &[(*k, 1)], ZERO, 1);
        w.apply_auth(1, &it).unwrap();
    }
    let candidates =
        |w: &World| u64::from(typed::get::<RosterScan, _>(&w.s, &chain_state::keys::roster_scan()).unwrap().candidates);
    assert_eq!(candidates(&w), bound);
    let y = w.principal("Y check 12", &[wallet("y1")], 1, ZERO);
    let height = w.height;
    chain_exec::bindings::bind(
        &mut w.s,
        &y,
        &wallet("j20"),
        2,
        chain_tx::hash::keccak256(b"cid j20"),
        N0,
        height,
        &chain_tx::ids::asset_fake6529(),
    )
    .unwrap();
    chain_exec::consensus::invariant::check(&w.s).unwrap();
    // Another account's join at the bound: refused.
    let it = w.auth("jx", &[(22, 1)], ZERO, 1);
    assert_eq!(w.apply_auth(1, &it).unwrap_err().code, chain_tx::codes::AUTH_LIST_FULL);
    // A listed account's renewal at the bound, the next day (check 8),
    // joins no list: check 12 reads only an account off it (the review's
    // M1).
    let it = w.auth("j5", &[(6, 1)], ZERO, 2);
    w.apply_auth(4, &it).expect("a listed account renews at the bound");
    assert_eq!(candidates(&w), bound);
    // Y's take of all of j20's keys: within the bound.
    let it = w.auth("y1", &[(21, 1)], y, 2);
    let got = w.apply_auth(1, &it).unwrap();
    assert_eq!(got.moved.len(), 1, "the take");
    let a = account("j20");
    let va = typed::get::<chain_exec::typed::ValidatorAuth, _>(&w.s, &chain_state::keys::validator_auth(&a)).unwrap();
    assert_eq!((va.keys, va.candidate_at), (0, 0), "j20's account leaves the list");
    assert_eq!(candidates(&w), bound, "and the list stays at its bound");
    chain_exec::consensus::invariant::check(&w.s).unwrap();
    chain_exec::consensus::invariant::check_list_bound(&w.s, &rules).unwrap();
}

#[test]
fn the_weight_zero_vector() {
    // 8.1 step 1: a candidate whose weight is 0 stays listed and off the
    // roster. g7's TDH on N0 is 0, the scan writes its weight 0, and the
    // fix of N0 + 1 leaves it off and keeps it a candidate.
    use chain_exec::typed::{self, CandidateAt, RosterScan, ValidatorAuth};
    let v = vectors();
    let x = &v["8"]["weightZero"];
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    let mut tdh: Vec<([u8; 20], u64)> = genesis().iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    tdh.iter_mut().find(|t| t.0 == wallet("g7")).unwrap().1 = 0;
    w.tdh_day(N0, &tdh);
    let scanned = w.roster_scan(1_000_000_000);
    let want: Vec<(B32, u64, u64)> =
        x["scan"].as_array().unwrap().iter().map(|s| (b32(&s["account"]), n(&s["weight"]), n(&s["work"]))).collect();
    assert_eq!(scanned.accounts, want, "the scan");
    let f = w.fix_roster(2, N0 + 1);
    let fx = &x["fix"];
    assert_eq!((f.day, w.lease_at(2)), (n(&fx["day"]) as u32, n(&fx["leaseAtMs"])));
    roster_eq(&f.record, &fx["record"], "weightZero");
    entries_eq(&f.entries, &fx["entries"], "weightZero");
    let g7 = account("g7");
    let va = typed::get::<ValidatorAuth, _>(&w.s, &chain_state::keys::validator_auth(&g7)).unwrap();
    auth_eq(&va, &x["validatorAuth"], "g7");
    assert!(f.entries.iter().all(|e| e.account != g7), "off the roster");
    let at = typed::get::<CandidateAt, _>(&w.s, &chain_state::keys::candidate_at(va.candidate_at - 1)).unwrap();
    assert_eq!(at.account, g7, "and a candidate still");
    let sc = typed::get::<RosterScan, _>(&w.s, &chain_state::keys::roster_scan()).unwrap();
    assert_eq!(u64::from(sc.candidates), n(&x["candidates"]));
}

#[test]
fn the_raise_retention_vector() {
    // draft B 8.1's retention while a class-S raise is pending: the block
    // of slot 4 proves N0's heaviest keys signing twice in epoch 1 until
    // they pass a third of W - F, so N0 turns class S, FaultRaise (N0, 0),
    // its raise one unit a block. The next block, at slot 32 on N0 + 8
    // after a gap, runs the fixes of N0 + 2 to N0 + 8; each would delete
    // N0's roster, below D - faultWindowDays - 1, and keeps it, since its
    // raise is pending, and the block's raise unit reads N0's list. The
    // raise ends at slot 35; the fix in the block of slot 38 deletes N0's
    // Roster and FaultDay. Under the whole system budget, the block of
    // slot 5 runs every unit of N0's raise.
    use chain_exec::typed::{self, FaultDay, FaultRaise, Roster, RosterScan};
    use chain_state::keys;
    let v = vectors();
    let x = &v["8"]["safety"]["raiseRetention"];
    let rules = log_rules(nid(&v));
    assert_eq!(u64::from(rules.fault_window_days), n(&x["faultWindowDays"]));
    let mut w = anchor_world(&rules, test_keys(), &borrowed(&genesis()));
    for s in 1..4 {
        w.block(s, &[], &[], &[], &format!("rr{s}"));
    }
    let r0 = typed::get::<Roster, _>(&w.s, &keys::roster(N0)).unwrap();
    let mut order = w.rosters.0[&N0].clone();
    order.sort_by(|a, b| b.weight.cmp(&a.weight).then(a.key_id.cmp(&b.key_id)));
    let (mut total, mut faults) = (0u64, Vec::new());
    for ent in &order {
        let key = w.tk(&ent.key_id);
        let slot = w.slot_of(1, key).unwrap();
        let mut d = w.double_votes(slot, key, &["ra", "rb"], None, Some(root("rm2")));
        let (a, b) = (d.remove(0), d.remove(0));
        faults.push(decode_fault_item(&evidence(ent.key_id, a, b)).unwrap());
        total += ent.weight;
        if 3 * total > r0.w - r0.f {
            break;
        }
    }
    let raise = |w: &World| {
        let k = keys::fault_raise();
        chain_state::records::exists(&w.s, &k)
            .unwrap()
            .then(|| typed::get::<FaultRaise, _>(&w.s, &k).unwrap())
            .map(|r| (u64::from(r.day), u64::from(r.next)))
    };
    let want_raise =
        |e: &Json| (!e["faultRaise"].is_null()).then(|| (n(&e["faultRaise"]["day"]), n(&e["faultRaise"]["next"])));
    let oldest = |w: &World| u64::from(typed::get::<RosterScan, _>(&w.s, &keys::roster_scan()).unwrap().oldest_roster);
    let log = x["log"].as_array().unwrap();
    assert_eq!(faults.len() as u64, n(&log[0]["faults"]), "the items that turn N0 class S");
    w.budget = Some(1);
    w.block(4, &[], &[], &faults, "rr4");
    assert_eq!((raise(&w), oldest(&w)), (want_raise(&log[0]), n(&log[0]["oldestRoster"])), "slot 4");
    // The whole system budget: one block runs every unit.
    let mut many = w.clone();
    let b5 = many.block(5, &[], &[], &[], "rr5all");
    let units: Vec<(u64, u64)> = b5.system.raise.iter().map(|u| (u64::from(u.index), u.work)).collect();
    let want: Vec<(u64, u64)> =
        x["oneBlockUnits"].as_array().unwrap().iter().map(|u| (n(&u["index"]), n(&u["work"]))).collect();
    assert_eq!(units, want, "every unit in one block");
    for e in &log[1..] {
        let slot = n(&e["slot"]);
        let at = format!("slot {slot}");
        w.budget = Some(1);
        let b = w.block(slot, &[], &[], &[], &format!("rr{slot}"));
        assert_eq!(u64::from(w.day(slot)), n(&e["day"]), "{at}");
        let fixes: Vec<u64> = b.fixes.iter().map(|f| u64::from(f.day)).collect();
        assert_eq!(fixes, e["fixes"].as_array().unwrap().iter().map(n).collect::<Vec<_>>(), "{at}: the fixes");
        let units: Vec<(u64, u64)> = b.system.raise.iter().map(|u| (u64::from(u.day), u64::from(u.index))).collect();
        let want: Vec<(u64, u64)> =
            e["safetyRaise"].as_array().unwrap().iter().map(|u| (n(&u["day"]), n(&u["index"]))).collect();
        assert_eq!(units, want, "{at}: the raise units");
        let held = chain_state::records::exists(&w.s, &keys::roster(N0)).unwrap();
        assert_eq!(held, e["rosterN0Held"].as_bool().unwrap(), "{at}: N0's roster");
        assert!(!held || w.rosters.0.contains_key(&N0), "{at}: a held roster keeps its list");
        let fd = chain_state::records::exists(&w.s, &keys::fault_day(N0))
            .unwrap()
            .then(|| u64::from(typed::get::<FaultDay, _>(&w.s, &keys::fault_day(N0)).unwrap().safety));
        let want_fd = (!e["faultDayN0"].is_null()).then(|| n(&e["faultDayN0"]));
        assert_eq!(fd, want_fd, "{at}: FaultDay[N0].safety");
        assert_eq!((raise(&w), oldest(&w)), (want_raise(e), n(&e["oldestRoster"])), "{at}");
        // A fix's retention drops the lists of the days it deletes.
        for f in &b.fixes {
            for d in &f.dropped {
                w.rosters.0.remove(d);
            }
        }
    }
    let ended = log.iter().find(|e| e["faultDayN0"] == 2).map(|e| n(&e["slot"]));
    let gone = log.iter().find(|e| e["rosterN0Held"] == false).map(|e| n(&e["slot"]));
    assert_eq!((ended, gone), (Some(n(&x["raisedAt"])), Some(n(&x["deletedAt"]))));
}

#[test]
fn the_roster_vector() {
    // 8.1 through a scan and two fixes, maxRosterKeys 14, a designated
    // group of g2 (cut) and g3 (full): r0 to r3 list a key before the fix
    // of N0 + 1 and r4 after it; TDH day N0 + 1 raises g1 to 1,500, a scan
    // in two blocks under 25,000 RU each writes it; g7's lease ends before
    // the fix of N0 + 2 and g6 is excluded. The admission takes the
    // accounts N0 + 1's roster carried first, g5 at 100 ahead of the three
    // r accounts at 120 it left out, two of which join, first-day; the
    // third ends it. g1 and g2 voted in the window, so X is their weight.
    use chain_exec::consensus::cap::{Flag, Group};
    use chain_exec::typed::{self, Incident, RosterScan, ValidatorAuth};
    use chain_state::keys;
    let v = vectors();
    let x = &v["8"]["roster"];
    let mut rules = log_rules(nid(&v));
    rules.max_roster_keys = n(&x["rules"]["maxRosterKeys"]) as u16;
    let mut w = anchor_world(&rules, test_keys(), &borrowed(&genesis()));
    let groups = vec![Group {
        name: "Test Holdings".into(),
        wallets: vec![(wallet("g2"), Flag::Cut), (wallet("g3"), Flag::Full)],
    }];
    let g = &x["rules"]["groups"][0];
    let want: Vec<([u8; 20], String)> = g["wallets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| (bytes(&w["wallet"]).try_into().unwrap(), w["flag"].as_str().unwrap().to_string()))
        .collect();
    let mut have: Vec<([u8; 20], String)> = vec![(wallet("g2"), "cut".into()), (wallet("g3"), "full".into())];
    have.sort();
    assert_eq!((g["name"].as_str().unwrap(), have), ("Test Holdings", want), "the group");
    let mut weights: Vec<([u8; 20], u64)> = genesis().iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    weights.extend((0..5).map(|i| (wallet(&format!("r{i}")), 120)));
    w.tdh_day(N0, &weights);
    for i in 0..4usize {
        let it = w.auth(&format!("r{i}"), &[(12 + i, 1)], ZERO, 1);
        w.apply_auth(1, &it).unwrap();
    }
    let fb = &x["fixBefore"];
    w.fix_roster_grouped(2, N0 + 1, &groups);
    assert_eq!((n(&fb["day"]) as u32, w.lease_at(2), w.lease_at(2)), (N0 + 1, n(&fb["atMs"]), n(&fb["leaseAtMs"])));
    let it = w.auth("r4", &[(16, 1)], ZERO, 1);
    w.apply_auth(3, &it).unwrap();
    weights.iter_mut().find(|t| t.0 == wallet("g1")).unwrap().1 = 1_500;
    let mut sorted = weights.clone();
    sorted.sort();
    let tdh: Vec<([u8; 20], u64)> = x["tdh"]["weights"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| (bytes(&t["wallet"]).try_into().unwrap(), n(&t["tdh"])))
        .collect();
    assert_eq!((n(&x["tdh"]["day"]) as u32, sorted), (N0 + 1, tdh), "TDH day N0 + 1");
    w.tdh_day(N0 + 1, &weights);
    let k6 = keys::incident(&account("g6"));
    let i6 = typed::get::<Incident, _>(&w.s, &k6).unwrap();
    typed::put(&mut w.s, &k6, &Incident { excluded_until_day: N0 + 30, ..i6 }).unwrap();
    w.refresh(&[account("g6")]);
    for (lab, _, _) in genesis() {
        let k = keys::validator_auth(&account(&lab));
        let va = typed::get::<ValidatorAuth, _>(&w.s, &k).unwrap();
        let (am, lv) = match lab.as_str() {
            "g7" => (T0 - 7 * chain_tx::rules::DAY_MS + 3_600_000, 0),
            "g1" | "g2" => (T0, T0 + 30 * 3_600_000),
            _ => (T0, T0 + 7 * 3_600_000),
        };
        typed::put(&mut w.s, &k, &ValidatorAuth { authorized_ms: am, last_vote_ms: lv, ..va }).unwrap();
        w.refresh(&[account(&lab)]);
    }
    for sc in x["scan"].as_array().unwrap() {
        let got = w.roster_scan(25_000);
        let want: Vec<(B32, u64, u64)> = sc["accounts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|a| (b32(&a["account"]), n(&a["weight"]), n(&a["work"])))
            .collect();
        assert_eq!((got.work, got.accounts), (n(&sc["work"]), want), "the scan at slot {}", sc["slot"]);
    }
    let scan = typed::get::<RosterScan, _>(&w.s, &keys::roster_scan()).unwrap();
    assert_eq!(scan.finished_day, N0 + 1);
    let fx = &x["fix"];
    let f = w.fix_roster_grouped(6, N0 + 2, &groups);
    assert_eq!((f.day, w.lease_at(6), w.lease_at(6)), (n(&fx["day"]) as u32, n(&fx["atMs"]), n(&fx["leaseAtMs"])));
    roster_eq(&f.record, &fx["record"], "roster");
    entries_eq(&f.entries, &fx["entries"], "roster");
    assert_eq!(f.work, n(&fx["work"]), "the fix's work");
    let scan = typed::get::<RosterScan, _>(&w.s, &keys::roster_scan()).unwrap();
    assert_eq!(u64::from(scan.candidates), n(&x["candidatesAfter"]));
}

#[test]
fn the_tip_at_binding_vector() {
    // [L] 5.1 step 3, 6.4 and 7.3: the names are read once a block, after
    // FAULTS. Slot 1's proposer key K is named by address account X. In
    // block 1's TXS a tip is paid, X's wallet binds to a new identity Y
    // (IDENTITY_CREATE's writes), and a second tip is paid. Both go to
    // (X, K), and the block's own weight goes to day N0's KeyDay under X.
    // The block also takes a base fee, so slot 1's share opens with it.
    // From block 2, Y names K: K's vote for slot 1 is paid its fee share
    // in (Y, K), and its weight joins X's KeyDay.
    use chain_exec::awards::holder;
    use chain_exec::typed::{self, KeyDay, Principal};
    use chain_state::keys::{self, HolderKind};
    use chain_tx::hash::ZERO32;
    let v = vectors();
    let x = &v["8"]["tipAtBinding"];
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    let (xa, kid) = (b32(&x["accounts"]["X"]), b32(&x["keyId"]));
    let lab = genesis().into_iter().map(|a| a.0).find(|l| account(l) == xa).unwrap();
    let e = 10u128.pow(18);
    let payer = w.principal("tip payer", &[wallet("tp1")], Principal::ACTIVE, ZERO32);
    chain_exec::money::credit(&mut w.s, HolderKind::Principal, &payer, &chain_tx::ids::asset_fake6529(), 10 * e)
        .unwrap();
    w.add_issued(10 * e);
    let txs = x["txs"].as_array().unwrap();
    assert_eq!(n(&x["bindingSlot"]), 1);
    assert_eq!(n(&x["voteSlot"]), 1, "the vote's slot is block 1's, which takes the base fee");
    let (first, second, base) =
        (common::int(&txs[0]["tip"]), common::int(&txs[2]["tip"]), common::int(&txs[3]["baseFee"]));
    let mut seen = None;
    w.block_with(1, &[], &[], &[], "tb1", &mut |w, proposer, day| {
        let pay = |w: &mut World, t: u128| {
            chain_exec::money::debit(&mut w.s, HolderKind::Principal, &payer, &chain_tx::ids::asset_fake6529(), t)
                .unwrap();
            chain_exec::awards::credit_tip(
                &mut w.s,
                &proposer.0,
                &proposer.1,
                &chain_tx::ids::asset_fake6529(),
                t,
                day,
            )
            .unwrap();
        };
        pay(w, first);
        let y = w.principal("tip Y", &[wallet(&lab)], Principal::ACTIVE, ZERO32);
        let now = w.naming_account(day, &kid);
        pay(w, second);
        chain_exec::money::debit(&mut w.s, HolderKind::Principal, &payer, &chain_tx::ids::asset_fake6529(), base)
            .unwrap();
        chain_exec::fees::pool_add(&mut w.s, &chain_tx::ids::asset_fake6529(), base).unwrap();
        seen = Some((proposer, y, now));
    });
    let (proposer, y, now) = seen.unwrap();
    assert_eq!(y, b32(&x["accounts"]["Y"]));
    for t in [&txs[0], &txs[2]] {
        assert_eq!(proposer, (b32(&t["to"]["account"]), b32(&t["to"]["keyId"])), "a tip's bucket");
    }
    let bound = &txs[1]["binding"];
    assert_eq!((wallet(&lab).to_vec(), y), (bytes(&bound["address"]), b32(&bound["principalId"])));
    assert_eq!(now, Some(b32(&txs[1]["namesNowRead"])), "the naming as the state now reads it");
    let fees = |w: &World, a: &B32| {
        chain_exec::money::balance(&w.s, HolderKind::FeeAccrual, &holder(a, &kid), &chain_tx::ids::asset_fake6529())
            .unwrap()
    };
    let key_day = |w: &World| {
        let d = typed::get::<KeyDay, _>(&w.s, &keys::key_day(N0, &kid)).unwrap();
        (d.account, u64::from(d.blocks), d.votes, u64::from(d.index))
    };
    let want_day = |d: &Json| (b32(&d["account"]), n(&d["blocks"]), common::int(&d["votes"]), n(&d["index"]));
    let after = &x["after"];
    assert_eq!((fees(&w, &xa), fees(&w, &y)), (common::int(&after["bucketXFees"]), common::int(&after["bucketYFees"])));
    assert_eq!(key_day(&w), want_day(&after["keyDay"]), "N0's KeyDay after block 1");
    assert_eq!(w.naming_account(w.day(2), &kid), Some(b32(&after["namedBy"])));
    // Block 2 carries K's vote for slot 1.
    let vb = &x["voteBlock"];
    let item = chain_tx::consensus::VoteItem::decode(&bytes(&vb["item"])).unwrap();
    let b2 = w.block(n(&vb["slot"]), &[item], &[], &[], "tb2");
    assert_eq!(firsts(&b2), want_firsts(&vb["firstIncluded"]));
    let credits: Vec<(B32, u128)> =
        vb["feeCredits"].as_array().unwrap().iter().map(|c| (b32(&c["keyId"]), common::int(&c["amount"]))).collect();
    assert_eq!(b2.credits, credits, "the vote's fee share");
    assert_eq!(fees(&w, &y), common::int(&vb["bucketYFees"]), "paid in (Y, K)");
    assert_eq!(fees(&w, &xa), common::int(&after["bucketXFees"]), "X's tips stay in (X, K)");
    assert_eq!(key_day(&w), want_day(&vb["keyDay"]), "the vote's weight under X's KeyDay");
}

#[test]
fn the_placed_check_vector() {
    // draft H 8.1's fifth list rule, Placed (8.9 `placedCheck`): on the
    // genesis state, a crafted KeyAuth of key 13, NAMED, under g1 at index
    // 5, in no list (g1 lists 3 keys). 8.1's invariant refuses it, the
    // other four rules holding. The vector's mutation drops the Placed
    // check, and the state passes.
    use chain_exec::consensus::invariant;
    use chain_exec::typed::{self, BlsKey, KeyAuth, ValidatorAuth};
    use chain_state::keys;
    let v = vectors();
    let x = &v["8"]["placedCheck"];
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    let g1 = account("g1");
    assert_eq!(g1, b32(&x["account"]));
    let (pubkey, kid) = (w.keys[13].pubkey, w.keys[13].key_id);
    assert_eq!(kid, b32(&x["keyId"]));
    let va = typed::get::<ValidatorAuth, _>(&w.s, &keys::validator_auth(&g1)).unwrap();
    assert_eq!(u64::from(va.listed), n(&x["listed"]));
    assert!(!chain_state::records::exists(&w.s, &keys::key_auth(&kid)).unwrap(), "key 13 is in no list");
    invariant::check(&w.s).unwrap();
    let index = n(&x["index"]) as u8;
    let crafted =
        KeyAuth { account: g1, pubkey: BlsKey(pubkey), share: 1, status: KeyAuth::NAMED, changed_day: N0, index };
    typed::put(&mut w.s, &keys::key_auth(&kid), &crafted).unwrap();
    let why = invariant::check(&w.s).unwrap_err();
    assert_eq!(why, chain_exec::error::ExecError::Invariant("8.1's invariant: a KeyAuth off its account's list"));
    assert_eq!(x["refusedBy"], "a KeyAuth off its account's list");
}

#[test]
fn the_lapse_sweep_renewed_before_the_sweep_vector() {
    // draft E 8.1's renewal rule and the sweep's re-check
    // (`lapseSweep.renewedBeforeSweep`): block 2's fix marks j0 to j9, and
    // its starved sweep removes j9, block 3's j8. Before the sweep reaches
    // them, j0 votes in slot 2 and j1 authorizes again on N0 + 1: each
    // renewal clears its own mark. Then j5 leaves the list by an
    // authorization with no keys, and j20, the list's last, moves into j5's
    // marked place. From block 4 the sweep, at its cap, removes j2 to j4, j6
    // and j7, re-checks the mark at j5's place and keeps j20, whose lease
    // runs, and never reaches j0 or j1. Its mutation, SWEEP_RECHECK, removes
    // a marked entry with no re-check, and so removes j20.
    use chain_exec::typed::{self, ValidatorAuth};
    let v = vectors();
    let x = &v["8"]["lapseSweep"]["renewedBeforeSweep"];
    let (mut w, lapsed) = sweep_setup(&v, None, &[]);
    w.budget = Some(0);
    w.block(2, &[], &[], &[], "lr2");
    let (j0, j1, j5) = (lapsed[0], lapsed[1], lapsed[5]);
    assert_eq!((j0, j1), (b32(&x["renewedByVote"]), b32(&x["renewedByAuth"])));
    let t2 = w.sched.slot_start_ms(2).unwrap();
    raise_last_vote(&mut w, &j0, t2);
    w.budget = Some(0);
    w.block(3, &[], &[], &[], "lr3");
    let again = w.auth("j1", &[(2, 1)], ZERO, 2);
    w.apply_auth(4, &again).unwrap();
    let leaves = w.auth("j5", &[], ZERO, 2);
    w.apply_auth(4, &leaves).unwrap();
    assert!(!listed(&w).contains(&j5), "j5 left the list");
    let j20 = account("j20");
    let va = |w: &World, a: &B32| typed::get::<ValidatorAuth, _>(&w.s, &chain_state::keys::validator_auth(a)).unwrap();
    let moved = &x["movedIntoMarkedPlace"];
    assert_eq!((j20, u64::from(va(&w, &j20).candidate_at)), (b32(&moved["account"]), n(&moved["place"])));
    let removed = sweep_to_end(&mut w, 4, "lr");
    let want: Vec<B32> = x["removedFromBlock4"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(removed, want, "from block 4: j2 to j4, j6 and j7");
    let now = listed(&w);
    let kept: Vec<B32> = lapsed.iter().filter(|a| now.contains(a)).copied().collect();
    let want: Vec<B32> = x["kept"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(kept, want, "a renewed entry is kept");
    assert!(now.contains(&j20) && !removed.contains(&j20), "j20, moved into a marked place, is kept");
    assert_eq!(x["mutation"]["switch"], "SWEEP_RECHECK");
}

#[test]
fn the_lapse_sweep_across_an_activation_vector() {
    // draft E 8.1's sweep across an activation
    // (`lapseSweep.acrossActivation`): an entry at N0 + 1, slot 4, raises
    // leaseMs from 30 to 40 hours, between block 2's fix and the sweep that
    // reaches its marks. Blocks 4 and 5, before the next fix, at the cap's
    // three, judge each mark by the leaseMs in force at leaseAtMs's slot, 30
    // hours, and remove six of j0 to j7, whose leases would run at the fix's
    // time under 40; the pass then removes the other two. Its mutation,
    // SWEEP_LEASE_AT_BLOCK, judges by the block's leaseMs and keeps them.
    use chain_tx::schedule::{Entry, Schedule};
    let v = vectors();
    let x = &v["8"]["lapseSweep"]["acrossActivation"];
    let base = sweep_rules(&v);
    let forty = chain_tx::rules::Rules { lease_ms: 40 * 3_600_000, ..base.clone() };
    let at = n(&x["activationSlot"]);
    let slot_ms = u64::from(base.slot_ms);
    let sched = Schedule::new_l(
        vec![Entry::new(1, base.params(), 0, T0), Entry::new(1, forty.params(), at, T0 + at * slot_ms)],
        nid(&v),
    );
    assert_eq!(T0 + at * slot_ms, T0 + chain_tx::rules::DAY_MS, "the entry activates at N0 + 1's start");
    let (mut w, lapsed) = sweep_setup(&v, Some(sched), &[]);
    assert_eq!((w.rules_at(1).lease_ms, w.rules_at(at).lease_ms), (n(&x["leaseMsBefore"]), n(&x["leaseMsAfter"])));
    w.budget = Some(0);
    w.block(2, &[], &[], &[], "la2");
    w.budget = Some(0);
    w.block(3, &[], &[], &[], "la3");
    let mut early = vec![];
    for t in [at, at + 1] {
        early.extend(w.block(t, &[], &[], &[], &format!("la{t}")).system.sweep.removed);
    }
    let want: Vec<B32> = x["removedInBlocks4And5"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(early, want, "blocks 4 and 5 judge by the 30 hours at leaseAtMs's slot");
    let mut removed = early;
    removed.extend(sweep_to_end(&mut w, at + 2, "la"));
    let want: Vec<B32> = x["removedFromBlock4"].as_array().unwrap().iter().map(b32).collect();
    assert_eq!(removed, want);
    let now = listed(&w);
    assert!(lapsed.iter().all(|a| !now.contains(a)), "none of j0 to j9 is left");
    assert_eq!(x["mutation"]["switch"], "SWEEP_LEASE_AT_BLOCK");
}

/// FAULTS items proving `day`'s heaviest keys signing twice in `epoch`,
/// until their weight passes a third of W - F: the reference's
/// `_crossing_items`.
fn crossing_items(w: &World, day: u32, epoch: u64) -> Vec<Evidence> {
    use chain_exec::typed::{self, Roster};
    let mut roster = w.rosters.0[&day].clone();
    roster.sort_by(|a, b| b.weight.cmp(&a.weight).then(a.key_id.cmp(&b.key_id)));
    let r = typed::get::<Roster, _>(&w.s, &chain_state::keys::roster(day)).unwrap();
    let ffg = u128::from(r.w - r.f);
    let (mut total, mut out) = (0u128, Vec::new());
    for ent in roster {
        let key = w.tk(&ent.key_id);
        let mut d = w.double_votes(w.slot_of(epoch, key).unwrap(), key, &["ra", "rb"], None, Some(root("rm2")));
        out.push(decode_fault_item(&evidence(ent.key_id, d.remove(0), d.remove(0))).unwrap());
        total += u128::from(ent.weight);
        if 3 * total > ffg {
            break;
        }
    }
    out
}

#[test]
fn the_raise_moves_vector() {
    // 8.5's FaultRaise with two class-S days: block 4 proves N0's heaviest
    // keys signing twice until N0 passes a third of W - F, FaultRaise (N0,
    // 0); block 6 does the same for N0 + 1, and FaultRaise stays on N0, the
    // raise one unit a block. When N0's bits are done FaultRaise moves to
    // N0 + 1, the lowest held day still pending, and when that one's are,
    // it goes.
    use chain_exec::typed::{self, FaultDay, FaultRaise};
    use chain_state::keys;
    let v = vectors();
    let x = &v["8"]["safety"]["raiseMoves"];
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    for s in 1..4 {
        w.block(s, &[], &[], &[], &format!("rm{s}"));
    }
    let fr = |w: &World| -> Json {
        if !chain_state::records::exists(&w.s, &keys::fault_raise()).unwrap() {
            return Json::Null;
        }
        let r = typed::get::<FaultRaise, _>(&w.s, &keys::fault_raise()).unwrap();
        serde_json::json!({"day": r.day, "next": r.next})
    };
    let raise_of = |e: &Json| e.get("safetyRaise").cloned().unwrap_or(Json::Array(vec![]));
    let log = x["log"].as_array().unwrap();
    let mut moved = None;
    for e in log {
        let slot = n(&e["slot"]);
        let at = format!("raiseMoves: slot {slot}");
        let faults = match slot {
            4 => crossing_items(&w, N0, 1),
            6 => crossing_items(&w, N0 + 1, 2),
            _ => vec![],
        };
        if let Some(k) = e.get("faults") {
            assert_eq!(faults.len() as u64, n(k), "{at}: the items");
        }
        w.budget = Some(1);
        let b = w.block(slot, &[], &[], &faults, &format!("rm{slot}"));
        raise_eq(&b.system.raise, &raise_of(e), &at);
        assert_eq!(fr(&w), e["faultRaise"], "{at}: FaultRaise");
        if let Some(fd) = e.get("faultDays") {
            for (d, want) in fd.as_object().unwrap() {
                let got = typed::get::<FaultDay, _>(&w.s, &keys::fault_day(d.parse().unwrap())).unwrap().safety;
                assert_eq!(u64::from(got), n(want), "{at}: FaultDay[{d}]");
            }
        }
        if moved.is_none() && e["faultRaise"]["day"] == serde_json::json!(N0 + 1) {
            moved = Some(slot);
        }
    }
    assert_eq!(moved, Some(n(&x["movedAtSlot"])));
    assert_eq!(n(&log[log.len() - 1]["slot"]), n(&x["raisedBy"]));
}

#[test]
fn the_spread_fault_vector() {
    // 8.5's class S over every key both descriptions name (the A
    // recheck's L2): two keys of different accounts in one committee of
    // slot 1 sign two blocks there. Their evidence, naming the first key,
    // gives day N0's FaultDay both keys' bits and their weights, and the
    // incident to the named key's account alone.
    use chain_exec::typed::{self, FaultDay};
    let v = vectors();
    let x = &v["8"]["spreadFault"];
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &borrowed(&genesis()));
    for s in 1..4 {
        w.block(s, &[], &[], &[], &format!("sp{s}"));
    }
    let roster = w.rosters.0[&N0].clone();
    let c = w.committees(1);
    let (mut q, mut rs) = (None, Vec::new());
    for (j, m) in c.members.iter().enumerate() {
        let mut by: BTreeMap<B32, u32> = BTreeMap::new();
        let mut sorted = m.clone();
        sorted.sort_unstable();
        for r in sorted {
            by.entry(roster[r as usize].account).or_insert(r);
        }
        if by.len() >= 2 {
            let mut firsts: Vec<u32> = by.values().copied().collect();
            firsts.sort_unstable();
            q = Some(j as u32);
            rs = firsts[..2].to_vec();
            break;
        }
    }
    let q = q.expect("a committee of slot 1 with two accounts");
    let signers: BTreeMap<u32, u16> = rs.iter().map(|r| (*r, 1)).collect();
    let evs: Vec<_> = ["sp h1", "sp h2"]
        .iter()
        .map(|h| {
            let vote = w.vote(1, root(h), ChainCheckpoint::default(), root("anchor"));
            w.evidence_vote(&w.item(vote, &signers, Some(&[q])))
        })
        .collect();
    let kid = roster[rs[0] as usize].key_id;
    let ids: Vec<B32> = rs.iter().map(|r| roster[*r as usize].key_id).collect();
    assert_eq!(ids, x["keyIds"].as_array().unwrap().iter().map(b32).collect::<Vec<_>>());
    let ev = evidence(kid, evs[0].clone(), evs[1].clone());
    evidence_eq(&ev, &x["evidence"], "spreadFault");
    let got = w.block(4, &[], &[], &[decode_fault_item(&ev).unwrap()], "sp4");
    faulted_eq(&got.faults[0], &x["applied"], "spreadFault");
    let fd = typed::get::<FaultDay, _>(&w.s, &chain_state::keys::fault_day(N0)).unwrap();
    let want = &x["faultDay"];
    assert_eq!(
        (fd.bits.clone(), fd.weight, u64::from(fd.safety)),
        (bytes(&want["bits"]), n(&want["weight"]), n(&want["safety"])),
        "spreadFault: FaultDay"
    );
    let bits: Vec<u32> = (0..roster.len() as u32).filter(|i| chain_tx::consensus::participates(&fd.bits, *i)).collect();
    assert_eq!(bits, rs, "both keys' bits");
    let accts: Vec<B32> = got.faults[0].incidents.iter().map(|i| i.account).collect();
    assert_eq!(accts, vec![roster[rs[0] as usize].account], "the named key's account alone");
}

#[test]
fn a_bundles_foreign_keys_keep_no_point() {
    // A node keeps the head's set, by a sync after each new head (8.3,
    // 8.5; move 2's chain-tx re-checks, N1 and L1). A bundle's foreign
    // keys, decoded at check 4 before any signature, keep none, whether
    // the bundle passes or a failed signature drops it, however often a
    // peer sends it (6.5); a kind-3 item whose possession proof fails
    // keeps none; the block that registers keys keeps none either, until
    // a sync finds them on the head; and a sync against a head without
    // that block, as when its fork loses, drops them again.
    let v = vectors();
    let x = &v["8"]["staged"]["bundle"];
    let kept = std::rc::Rc::new(common::bls::KeptBls::new());
    let w = staged_world_with(&v, kept.clone());
    let roster = chain_exec::consensus::RosterLists::len(&w.rosters, w.day(3)).unwrap() as usize;
    let len = || kept.0.borrow().len();
    let decoded = || kept.0.borrow().decoded();
    assert_eq!(len(), 0, "the blocks kept nothing");
    let head = kept.sync(&w.s, &w.rosters, &w.sched, w.head.0);
    assert_eq!((head.held, head.declined), (len(), 0));
    assert!(head.held >= roster, "the head's rosters, the day's among them");
    let raw = bytes(&x["bundle"]);
    let bd = EvidenceBundle::decode(&raw).unwrap();
    assert!(!bd.foreign.is_empty());
    let on_roster = |k: &[u8; 48]| kept.0.borrow().get(k).is_some();
    assert!(bd.foreign.iter().all(|f| !on_roster(&f.pubkey)), "foreign keys unrelated to the roster");
    let mut dropped = bd.clone();
    dropped.a.signature = bd.b.signature;
    let dropped = dropped.encode().unwrap();
    let before = decoded();
    let mut items = None;
    for round in 0..3 {
        match verdict(&w, 4, &raw, None).0 {
            Verdict::Keep(p) => items = Some(p.items),
            got => panic!("round {round}: {got:?}"),
        }
        assert!(matches!(verdict(&w, 4, &dropped, None).0, Verdict::Drop(_)), "a failed signature drops");
        assert_eq!(len(), head.held, "round {round}: a bundle's foreign keys kept no point");
    }
    assert!(decoded() >= before + 6 * bd.foreign.len() as u64, "decoded on every check, none kept");
    // A kind-3 item whose possession proof fails keeps nothing.
    let items = items.unwrap();
    let Evidence::Keys(regs) = &items[0].evidence else { panic!("kind 3 first") };
    let mut bad = regs.clone();
    bad[0].pop = bad[bad.len() - 1].pop;
    let mut wb = w.clone();
    let Err(refused) = wb.try_block(4, &[], &[], &[Evidence::Keys(bad)], "nb4") else {
        panic!("a failed proof refuses")
    };
    assert_eq!(refused.reject.code, chain_tx::codes::AUTH_POP);
    assert_eq!(len(), head.held, "a kind-3 item refused at its proof keeps no point");
    assert!(kept.1.borrow().is_empty(), "and names no key");
    // The block that writes the ForeignKey records names its keys and
    // keeps none; the sync at its head keeps exactly them.
    let mut w4 = w.clone();
    w4.block(4, &[], &[], &[items[0].evidence.clone()], "kb4");
    assert_eq!(len(), head.held, "a block that executed kept nothing");
    // Named once by each run of FAULTS over the item, the world's
    // overlays among them, as a node names them for each block it runs.
    let named: std::collections::BTreeSet<[u8; 48]> = regs.iter().map(|r| r.pubkey).collect();
    assert_eq!(
        kept.1.borrow().iter().copied().collect::<std::collections::BTreeSet<_>>(),
        named,
        "kind 3 named its keys"
    );
    let at4 = kept.sync(&w4.s, &w4.rosters, &w4.sched, w4.head.0);
    assert_eq!((at4.held, at4.added, at4.declined), (head.held + regs.len(), regs.len(), 0));
    assert!(regs.iter().all(|r| on_roster(&r.pubkey)));
    // Its fork loses: the sync at the other head drops them.
    let back = kept.sync(&w.s, &w.rosters, &w.sched, w.head.0);
    assert_eq!((back.held, back.added, len()), (head.held, 0, head.held));
    assert!(regs.iter().all(|r| !on_roster(&r.pubkey)), "a lost fork's keys dropped");
}

// ------------------------------------------------------------ 8.1's seats

/// The seats' worlds (the reference's `_seat_world`): an anchor of g1
/// alone, 500, under `rules`.
fn seat_world(rules: &chain_tx::rules::Rules) -> World {
    anchor_world(rules, test_keys(), &[("g1", vec![(0, 1)], 500)])
}

/// A seats world's cluster: its cid label, its identityTDH and its
/// wallets, (label, walletTDH).
type Cluster<'a> = (&'a str, u64, &'a [(&'a str, u64)]);

/// TDH day `day` from `clusters`, each wallet's leaf in its cluster
/// (`_cluster_day`).
fn cluster_day(w: &mut World, day: u32, clusters: &[Cluster<'_>]) {
    let mut leaves: Vec<chain_exec::tdh::TdhLeaf> = Vec::new();
    for (cl, ident, ws) in clusters {
        let cid = id(&format!("seat cid {cl}"));
        for (lab, t) in *ws {
            leaves.push(chain_exec::tdh::TdhLeaf {
                wallet: wallet(lab),
                cid,
                identity_tdh: *ident,
                wallet_tdh: *t,
                wallet_count: ws.len() as u8,
            });
        }
    }
    leaves.sort_by_key(|l| l.wallet);
    w.tdh_leaves(day, leaves);
}

/// An authorization of `lab`'s key at `slot` (`_seat_auth`): g1's key 0,
/// j<n>'s key n + 1.
fn seat_auth(w: &mut World, slot: u64, lab: &str) {
    let key = if lab == "g1" { 0 } else { lab[1..].parse::<usize>().unwrap() + 1 };
    let it = w.auth(lab, &[(key, 1)], ZERO, 1);
    w.apply_auth(slot, &it).unwrap();
}

/// Day `day`'s roster by account, its entries' weights summed (`_on_roster`).
fn on_roster(w: &World, day: u32) -> BTreeMap<B32, u64> {
    let mut out = BTreeMap::new();
    for e in &w.rosters.0[&day] {
        *out.entry(e.account).or_default() += e.weight;
    }
    out
}

fn rows_eq(on: &BTreeMap<B32, u64>, want: &Json, at: &str) {
    let w: Vec<(B32, u64)> = want.as_array().unwrap().iter().map(|r| (b32(&r["account"]), n(&r["weight"]))).collect();
    assert_eq!(on.iter().map(|(a, x)| (*a, *x)).collect::<Vec<_>>(), w, "{at}: the roster by account");
}

/// The pair of one cluster, j4 and j5, by their accounts: (lower, higher).
fn seat_pair() -> (&'static str, &'static str) {
    if account("j4") < account("j5") {
        ("j4", "j5")
    } else {
        ("j5", "j4")
    }
}

/// A stored ValidatorAuth weight.
fn stored(w: &World, lab: &str) -> u64 {
    use chain_exec::typed::{self, ValidatorAuth};
    typed::get::<ValidatorAuth, _>(&w.s, &chain_state::keys::validator_auth(&account(lab))).unwrap().weight
}

/// The two probes' world (`_probe_world`): j0 to j7, each a one-wallet
/// cluster of 100 + n on N0, authorized in block 1's slot, 828 in all;
/// N0 + 1's fix seats each at its own identityTDH.
fn probe_world(rules: &chain_tx::rules::Rules) -> (World, Vec<String>) {
    let labs: Vec<String> = (0..8).map(|i| format!("j{i}")).collect();
    let mut w = seat_world(rules);
    let names: Vec<String> = labs.iter().map(|x| format!("P{x}")).collect();
    let rows: Vec<Vec<(&str, u64)>> =
        labs.iter().enumerate().map(|(i, x)| vec![(x.as_str(), 100 + i as u64)]).collect();
    let mut clusters: Vec<Cluster<'_>> = vec![("g", 500, &[("g1", 500)])];
    for (i, r) in rows.iter().enumerate() {
        clusters.push((names[i].as_str(), 100 + i as u64, r.as_slice()));
    }
    cluster_day(&mut w, N0, &clusters);
    for x in &labs {
        seat_auth(&mut w, 1, x);
    }
    w.fix_roster(2, N0 + 1);
    let first = on_roster(&w, N0 + 1);
    assert_eq!(labs.iter().map(|x| first.get(&account(x)).copied().unwrap_or(0)).sum::<u64>(), 828);
    (w, labs)
}

/// TDH day N0 + 1 for the probes (`_probe_day`): g1's leaf and `leaves`,
/// (wallet label, cid label, walletCount, identityTDH, walletTDH).
fn probe_day(w: &mut World, leaves: &[(&str, &str, u8, u64, u64)]) {
    let mut ls = vec![chain_exec::tdh::TdhLeaf {
        wallet: wallet("g1"),
        cid: id("seat cid g"),
        identity_tdh: 500,
        wallet_tdh: 500,
        wallet_count: 1,
    }];
    ls.extend(leaves.iter().map(|(lab, cl, count, ident, t)| chain_exec::tdh::TdhLeaf {
        wallet: wallet(lab),
        cid: id(&format!("seat cid {cl}")),
        identity_tdh: *ident,
        wallet_tdh: *t,
        wallet_count: *count,
    }));
    ls.sort_by_key(|l| l.wallet);
    w.tdh_leaves(N0 + 1, ls);
}

/// The group cases' world (`_group_world`): g1 at 500 and four single
/// wallets j9 to j12 of 100 each, `clusters` beside them on N0, the group
/// table `groups`, and j9 to j12 and `authorized` authorizing in block 1's
/// slot; N0 + 1's fix at slot 2 under the table.
fn group_world(
    rules: &chain_tx::rules::Rules,
    groups: &[chain_exec::consensus::cap::Group],
    clusters: &[Cluster<'_>],
    authorized: &[&str],
) -> (World, chain_exec::consensus::roster::Fixed, BTreeMap<B32, u64>) {
    let mut w = seat_world(rules);
    let singles: Vec<(String, String)> = (9..13).map(|i| (format!("S{i}"), format!("j{i}"))).collect();
    let rows: Vec<[(&str, u64); 1]> = singles.iter().map(|(_, j)| [(j.as_str(), 100)]).collect();
    let mut all: Vec<Cluster<'_>> = vec![("g", 500, &[("g1", 500)])];
    all.extend(singles.iter().zip(&rows).map(|((name, _), r)| (name.as_str(), 100, &r[..])));
    all.extend_from_slice(clusters);
    cluster_day(&mut w, N0, &all);
    for (_, j) in &singles {
        seat_auth(&mut w, 1, j);
    }
    for x in authorized {
        seat_auth(&mut w, 1, x);
    }
    let fix = w.fix_roster_grouped(2, N0 + 1, groups);
    let on = on_roster(&w, N0 + 1);
    (w, fix, on)
}

/// grantJoin's schedule (`vectors_grantjoin.gj_sched`) on `rules`: entry 0
/// at rule version 1, entry 1 at rule version 2 from N0 + 1's first slot,
/// and with `switch_day` entry 2 at rule version 3 on $6529, the switch,
/// from that day's first slot.
fn gj_sched(rules: &chain_tx::rules::Rules, switch_day: Option<u32>) -> chain_tx::schedule::Schedule {
    use chain_tx::schedule::{Entry, Schedule};
    let spd = DAY / u64::from(rules.slot_ms);
    use chain_tx::rules::{GRANT_JOIN_SWITCH_RULE_VERSION as SWITCH, JOIN_RULE_VERSION as JOIN};
    // Rule version 2 changes no value (`params_of({})`), minTxRuleVersion 1
    // with it.
    let r2 = chain_tx::rules::Rules { version: JOIN, ..rules.clone() };
    let mut es = vec![Entry::new(1, rules.params(), 0, T0), Entry::new(JOIN, r2.params(), spd, T0 + DAY)];
    if let Some(d) = switch_day {
        let k = u64::from(d - N0);
        let r3 = chain_tx::rules::Rules {
            version: SWITCH,
            min_tx_rule_version: SWITCH,
            issuance_start_day: d,
            currency_asset: chain_tx::ids::asset_6529(),
            ..rules.clone()
        };
        es.push(Entry::new(SWITCH, r3.params(), k * spd, T0 + k * DAY));
    }
    Schedule::new_l(es, rules.network_id)
}

/// A fix of `day` at `slot` as `World::fix_roster` runs it, by entries or,
/// with `by_records`, by records, and how many records of family `fam` it
/// read (`World::fix_counting_reads`).
fn fix_counting_reads(
    w: &mut World,
    slot: u64,
    day: u32,
    by_records: bool,
    fam: u16,
) -> (chain_exec::consensus::roster::Fixed, u64) {
    let sched = w.sched.clone();
    let at = chain_exec::consensus::roster::FixAt::alone(&sched, day, slot).unwrap();
    w.fix_counting_reads(at, by_records, fam)
}

/// A group table from a vector's `groups`.
fn groups_of(v: &Json) -> Vec<chain_exec::consensus::cap::Group> {
    use chain_exec::consensus::cap::{Flag, Group};
    let flag = |f: &Json| match f.as_str().unwrap() {
        "full" => Flag::Full,
        "cut" => Flag::Cut,
        "exempt" => Flag::Exempt,
        x => panic!("{x}"),
    };
    v.as_array()
        .unwrap()
        .iter()
        .map(|g| Group {
            name: g["name"].as_str().unwrap().to_string(),
            wallets: g["wallets"]
                .as_array()
                .unwrap()
                .iter()
                .map(|x| {
                    (
                        chain_tx::hash::unhex(x["wallet"].as_str().unwrap()).unwrap().try_into().unwrap(),
                        flag(&x["flag"]),
                    )
                })
                .collect(),
        })
        .collect()
}

#[test]
fn the_seat_vectors() {
    // 8.1 step 3's one seat a cluster (vector `seats`), each case in its
    // world as the reference builds it, on the logs' clock: the seat by the
    // latest authorization and the tie to the lower account (`order`); a
    // split in scan lag bounded by the fix day's identityTDH (`split`);
    // the crowding at the roster's bound, maxRosterKeys 4 (`crowding`); a
    // lapsed seat-holder's place to the cluster's next account
    // (`lapsedSeat`); the reviewer's two probes, a leaf above 16 wallets
    // counting at most its walletTDH (`wideCluster`) and a wallet with no
    // leaf on the fix's day counting 0 (`lostLeaves`); the fix's work for
    // the accounts step 3 leaves out (`work`); and the group following the
    // cluster (H1): an unlisted hot wallet's seat in its cluster's cut
    // group (`cutGroup`) and exempt group (`exemptGroup`); the 16-wallet
    // edge, one cluster and one seat (`sixteenWallets`); and rule version
    // 1's order by authorizedMs alone, whatever the authVersions
    // (`ruleVersion1Order`). Every case and mutation the vector lists is
    // one this replay knows.
    let v = vectors();
    let x = &v["8"]["seats"];
    let rules = log_rules(nid(&v));
    let (lo, hi) = seat_pair();
    // order.
    for (name, slots) in [("byAuthorizedMs", (1u64, 2u64)), ("tie", (1, 1))] {
        let c = &x["order"][name];
        let mut w = seat_world(&rules);
        cluster_day(&mut w, N0, &[("g", 500, &[("g1", 500)]), ("X", 300, &[(lo, 200), (hi, 100)])]);
        seat_auth(&mut w, slots.0, lo);
        seat_auth(&mut w, slots.1, hi);
        let fix = w.fix_roster(2, N0 + 1);
        let on = on_roster(&w, N0 + 1);
        let (seat, other) = if slots.0 != slots.1 { (hi, lo) } else { (lo, hi) };
        assert_eq!((n(&c["authorizedAt"][lo]), n(&c["authorizedAt"][hi])), slots, "{name}");
        assert_eq!((stored(&w, lo), stored(&w, hi)), (n(&c["stored"][lo]), n(&c["stored"][hi])), "{name}");
        assert_eq!((account(seat), account(other)), (b32(&c["seat"]), b32(&c["leftOut"])), "{name}");
        assert_eq!(on.get(&account(seat)), Some(&300), "{name}: the seat counts the cluster's 300");
        assert!(!on.contains_key(&account(other)), "{name}: one seat a cluster");
        roster_eq(&fix.record, &c["roster"], name);
        rows_eq(&on, &c["onRoster"], name);
    }
    // split.
    let c = &x["split"];
    let mut w = seat_world(&rules);
    cluster_day(&mut w, N0, &[("g", 500, &[("g1", 500)]), ("X", 300, &[(lo, 200), (hi, 100)])]);
    seat_auth(&mut w, 1, lo);
    seat_auth(&mut w, 2, hi);
    w.fix_roster(2, N0 + 1);
    rows_eq(&on_roster(&w, N0 + 1), &c["before"], "split: before");
    cluster_day(&mut w, N0 + 1, &[("g", 500, &[("g1", 500)]), ("XA", 200, &[(lo, 200)]), ("XB", 100, &[(hi, 100)])]);
    assert_eq!((stored(&w, lo), stored(&w, hi)), (n(&c["storedAfterSplit"][lo]), n(&c["storedAfterSplit"][hi])));
    let fix = w.fix_roster(6, N0 + 2);
    let on = on_roster(&w, N0 + 2);
    let pair = (on.get(&account(lo)).copied().unwrap_or(0), on.get(&account(hi)).copied().unwrap_or(0));
    assert_eq!(pair, (n(&c["counted"][lo]), n(&c["counted"][hi])), "split: each at min(300, its identityTDH)");
    roster_eq(&fix.record, &c["roster"], "split");
    rows_eq(&on, &c["onRoster"], "split");
    // crowding.
    let c = &x["crowding"];
    let crowd = chain_tx::rules::Rules { max_roster_keys: n(&c["maxRosterKeys"]) as _, ..rules.clone() };
    let mut w = seat_world(&crowd);
    cluster_day(
        &mut w,
        N0,
        &[("g", 500, &[("g1", 500)]), ("C", 300, &[("j0", 100), ("j1", 100), ("j2", 100)]), ("Y", 100, &[("j3", 100)])],
    );
    for lab in ["j0", "j1", "j2", "j3"] {
        seat_auth(&mut w, 1, lab);
    }
    let fix = w.fix_roster(2, N0 + 1);
    let on = on_roster(&w, N0 + 1);
    let seated: Vec<B32> = ["j0", "j1", "j2"].iter().map(|l| account(l)).filter(|a| on.contains_key(a)).collect();
    assert_eq!(w.rosters.0[&(N0 + 1)].len() as u64, n(&c["keys"]), "crowding: two keys, the non-seats' seats unused");
    assert!(!on.contains_key(&account("j3")) && account("j3") == b32(&c["crowdedOut"]), "crowding: j3 crowded out");
    assert_eq!(seated, [b32(&c["seat"])], "crowding: the cluster's one seat");
    roster_eq(&fix.record, &c["roster"], "crowding");
    rows_eq(&on, &c["onRoster"], "crowding");
    // lapsedSeat.
    let c = &x["lapsedSeat"];
    let lapse = chain_tx::rules::Rules { lease_ms: n(&c["leaseMs"]) as _, ..rules.clone() };
    let mut w = seat_world(&lapse);
    cluster_day(&mut w, N0, &[("g", 500, &[("g1", 500)]), ("X", 300, &[(lo, 200), (hi, 100)])]);
    seat_auth(&mut w, 1, lo);
    seat_auth(&mut w, 2, hi);
    let mut seats = Vec::new();
    for (day, slot, votes) in [(N0 + 1, 2u64, &[][..]), (N0 + 2, 6, &[5u64][..]), (N0 + 3, 10, &[9][..])] {
        for s in votes {
            let t = w.sched.slot_start_ms(*s).unwrap();
            for a in [account(lo), account("g1")] {
                sweep::vote_at(&mut w, &a, t);
            }
        }
        w.fix_roster(slot, day);
        let on = on_roster(&w, day);
        let s: Vec<&str> = [lo, hi].into_iter().filter(|l| on.contains_key(&account(l))).collect();
        assert_eq!(s.len(), 1, "day {day}: one seat");
        seats.push((u64::from(day), account(s[0])));
    }
    let want: Vec<(u64, B32)> =
        c["seatByDay"].as_array().unwrap().iter().map(|d| (n(&d["day"]), b32(&d["seat"]))).collect();
    assert_eq!(seats, want, "lapsedSeat: the later is the seat, its lease ends, the earlier takes it");
    assert_eq!(seats.iter().map(|s| s.1).collect::<Vec<_>>(), [account(hi), account(hi), account(lo)]);
    // wideCluster, the first probe.
    let c = &x["wideCluster"];
    let (mut w, labs) = probe_world(&rules);
    let wide: Vec<(&str, &str, u8, u64, u64)> = labs.iter().map(|l| (l.as_str(), "wide", 17, 100, 1)).collect();
    probe_day(&mut w, &wide);
    let fix = w.fix_roster(6, N0 + 2);
    let on = on_roster(&w, N0 + 2);
    let got: u64 = labs.iter().map(|l| on.get(&account(l)).copied().unwrap_or(0)).sum();
    assert_eq!(
        (got, n(&c["counted"]), n(&c["walletCount"]), n(&c["walletTDH"])),
        (8, 8, 17, 1),
        "wideCluster: a leaf above 16 wallets counts at most its walletTDH"
    );
    roster_eq(&fix.record, &c["roster"], "wideCluster");
    // lostLeaves, the second probe.
    let c = &x["lostLeaves"];
    let (mut w, labs) = probe_world(&rules);
    probe_day(&mut w, &[("j0", "j0", 1, 100, 100)]);
    let fix = w.fix_roster(6, N0 + 2);
    let on = on_roster(&w, N0 + 2);
    let got: u64 = labs.iter().map(|l| on.get(&account(l)).copied().unwrap_or(0)).sum();
    assert_eq!((got, n(&c["counted"])), (100, 100), "lostLeaves: a wallet with no leaf counts 0");
    assert!(on.contains_key(&account("j0")) && account("j0") == b32(&c["withLeaf"]));
    roster_eq(&fix.record, &c["roster"], "lostLeaves");
    // work.
    let c = &x["work"];
    let (mut w, labs) = probe_world(&rules);
    probe_day(&mut w, &[("j0", "j0j1", 2, 100, 50), ("j1", "j0j1", 2, 100, 50)]);
    let fix = w.fix_roster(6, N0 + 2);
    let on = on_roster(&w, N0 + 2);
    let kept: Vec<B32> = labs.iter().map(|l| account(l)).filter(|a| on.contains_key(a)).collect();
    assert_eq!(kept, [b32(&c["seat"])], "work: one of j0 and j1 the seat, the rest left out");
    assert_eq!(fix.work, n(&c["work"]), "work: the fix's work");
    // cutGroup: G lists j7 cut and j8 full. j7's cluster X (400) has a hot
    // wallet j6 of no TDH of its own, unlisted; j6 and j8 authorize, j7
    // does not. j6 is X's seat and belongs to G by its cluster, cut: the
    // cap holds G to g1's level, j8 its full 100 and j6 the rest.
    let c = &x["cutGroup"];
    let groups = groups_of(&c["groups"]);
    assert_eq!(n(&c["groupLeaves"]), chain_exec::consensus::cap::listed_wallets(&groups), "cutGroup: groupLeaves");
    let (w, fix, on) = group_world(
        &rules,
        &groups,
        &[("X", 400, &[("j6", 0), ("j7", 400)]), ("F", 100, &[("j8", 100)])],
        &["j6", "j8"],
    );
    assert_eq!((account("j6"), stored(&w, "j6")), (b32(&c["seat"]), n(&c["seatStored"])), "cutGroup: the seat");
    for lab in ["j6", "j8", "g1"] {
        assert_eq!(on.get(&account(lab)).copied().unwrap_or(0), n(&c["counted"][lab]), "cutGroup: {lab}");
    }
    assert_eq!(on[&account("j6")] + on[&account("j8")], on[&account("g1")], "cutGroup: G held to g1's level");
    roster_eq(&fix.record, &c["roster"], "cutGroup");
    // exemptGroup: E lists j13 exempt. j13's cluster Y (300) has a hot
    // wallet j14, unlisted, which authorizes and is Y's seat: in E by its
    // cluster, an exempt party, it counts its 300 above the cap's level.
    let c = &x["exemptGroup"];
    let groups = groups_of(&c["groups"]);
    assert_eq!(n(&c["groupLeaves"]), chain_exec::consensus::cap::listed_wallets(&groups), "exemptGroup: groupLeaves");
    let (_, fix, on) = group_world(
        &rules,
        &groups,
        &[("Y", 300, &[("j13", 300), ("j14", 0)]), ("F", 100, &[("j8", 100)])],
        &["j14", "j8"],
    );
    assert_eq!(account("j14"), b32(&c["seat"]), "exemptGroup: the seat");
    for lab in ["j14", "g1"] {
        assert_eq!(on.get(&account(lab)).copied().unwrap_or(0), n(&c["counted"][lab]), "exemptGroup: {lab}");
    }
    assert!(on[&account("j14")] > on[&account("g1")], "exemptGroup: the exempt seat above the cap's level");
    roster_eq(&fix.record, &c["roster"], "exemptGroup");
    // sixteenWallets (the reference; 5.2, 8.1 step 3, the draft rules
    // lines 49546-49550): the pair are two wallets of a cluster
    // of 16, identityTDH 300, each authorized. A cluster of 16 is still
    // one cluster, so the fix counts one seat, the later authorization, at
    // 300, beside wideCluster's 17.
    let c = &x["sixteenWallets"];
    let mut w = seat_world(&rules);
    let cid = id("seat cid sixteen");
    let leaf = |lab: &str, cid: B32, identity_tdh: u64, wallet_tdh: u64, wallet_count: u8| chain_exec::tdh::TdhLeaf {
        wallet: wallet(lab),
        cid,
        identity_tdh,
        wallet_tdh,
        wallet_count,
    };
    let mut leaves =
        vec![leaf("g1", id("seat cid g"), 500, 500, 1), leaf(lo, cid, 300, 200, 16), leaf(hi, cid, 300, 100, 16)];
    leaves.sort_by_key(|l| l.wallet);
    w.tdh_leaves(N0, leaves);
    seat_auth(&mut w, 1, lo);
    seat_auth(&mut w, 2, hi);
    let fix = w.fix_roster(2, N0 + 1);
    let on = on_roster(&w, N0 + 1);
    assert_eq!(n(&c["walletCount"]), 16, "sixteenWallets");
    assert_eq!(account(hi), b32(&c["seat"]), "sixteenWallets: the later authorization is the seat");
    assert_eq!(on.get(&account(hi)), Some(&300), "sixteenWallets: the seat counts the cluster's 300");
    assert!(!on.contains_key(&account(lo)), "sixteenWallets: 16 wallets are one cluster, one seat");
    roster_eq(&fix.record, &c["roster"], "sixteenWallets");
    rows_eq(&on, &c["onRoster"], "sixteenWallets");
    // ruleVersion1Order (the reference, 8.1 step 3, lines 49548-49549
    // and 49564-49565): rule version 1 orders the seat by
    // authorizedMs alone. The lower account authorizes first at
    // authVersion 2, the higher later at 1, and the later is the seat. The
    // fix reads no seat record (`seatSourcesRead` 0), counted through a
    // view that counts every read of that family; the fix by records, which
    // reads one an admitted account, shows the count sees them. Rule
    // version 2's join rules would seat the higher authVersion (grantJoin's
    // seatOrder).
    let c = &x["ruleVersion1Order"];
    let v1_order = |rules: &chain_tx::rules::Rules| {
        let mut w = seat_world(rules);
        cluster_day(&mut w, N0, &[("g", 500, &[("g1", 500)]), ("X", 300, &[(lo, 200), (hi, 100)])]);
        let it = w.auth(lo, &[(lo[1..].parse::<usize>().unwrap() + 1, 1)], ZERO, 2);
        w.apply_auth(1, &it).unwrap();
        seat_auth(&mut w, 2, hi);
        w
    };
    use chain_state::keys::family::{AUTH_SOURCE, VALIDATOR_AUTH};
    let mut w = v1_order(&rules);
    let (fix, sources) = fix_counting_reads(&mut w, 2, N0 + 1, false, AUTH_SOURCE);
    let on = on_roster(&w, N0 + 1);
    let (_, auths) = fix_counting_reads(&mut v1_order(&rules), 2, N0 + 1, false, VALIDATOR_AUTH);
    // The counts see their reads: the fix by records, the oracle, reads a
    // ValidatorAuth for each admitted account; and the same world's fix at
    // rule version 2 (grantJoin's schedule, N0 + 2's fix at slot 6) reads
    // the cluster's two AuthSources, and still no ValidatorAuth for the seat.
    let (_, by_records) = fix_counting_reads(&mut v1_order(&rules), 2, N0 + 1, true, VALIDATOR_AUTH);
    assert!(by_records >= 3, "ruleVersion1Order: the fix by records reads ValidatorAuth, {by_records}");
    let mut w2 = v1_order(&rules);
    w2.sched = std::rc::Rc::new(gj_sched(&rules, None));
    w2.fix_roster(2, N0 + 1);
    assert_eq!(w2.rules_at(6).version, 2);
    let (_, v2_sources) = fix_counting_reads(&mut w2.clone(), 6, N0 + 2, false, AUTH_SOURCE);
    let (_, v2_auths) = fix_counting_reads(&mut w2, 6, N0 + 2, false, VALIDATOR_AUTH);
    assert_eq!((v2_sources, v2_auths), (2, 0), "rule version 2: the cluster's two AuthSources, no ValidatorAuth");
    assert_eq!(
        (sources, auths),
        (n(&c["seatSourcesRead"]), 0),
        "ruleVersion1Order: the fix reads no seat record, AuthSource or ValidatorAuth"
    );
    assert_eq!((n(&c["authVersion"][lo]), n(&c["authVersion"][hi])), (2, 1), "ruleVersion1Order");
    assert_eq!((n(&c["authorizedAt"][lo]), n(&c["authorizedAt"][hi])), (1, 2), "ruleVersion1Order");
    assert_eq!(account(hi), b32(&c["seat"]), "ruleVersion1Order: the later authorizedMs is the seat");
    assert_eq!(on.get(&account(hi)), Some(&300), "ruleVersion1Order: the seat counts the cluster's 300");
    assert!(!on.contains_key(&account(lo)), "ruleVersion1Order: the higher authVersion is left out");
    roster_eq(&fix.record, &c["roster"], "ruleVersion1Order");
    // Every case and mutation the vector lists, so one added upstream
    // fails here until it is replayed.
    let cases: Vec<&str> = x.as_object().unwrap().keys().map(|k| k.as_str()).filter(|k| *k != "mutations").collect();
    assert_eq!(
        cases,
        [
            "crowding",
            "cutGroup",
            "exemptGroup",
            "lapsedSeat",
            "lostLeaves",
            "order",
            "ruleVersion1Order",
            "sixteenWallets",
            "split",
            "wideCluster",
            "work"
        ]
    );
    let muts: Vec<(&str, &str)> = x["mutations"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| (m["switch"].as_str().unwrap(), m["case"].as_str().unwrap()))
        .collect();
    assert_eq!(
        muts,
        [
            ("SEAT_ALL", "seat_order_case"),
            ("SEAT_NO_MIN", "seat_split_case"),
            ("SEAT_BY_LOWEST", "seat_order_case"),
            ("FIX_NO_DAY_MIN", "seat_wide_case"),
            ("FIX_NO_DAY_MIN", "seat_lost_leaf_case"),
            ("GROUP_BY_OWN_WALLET", "seat_cut_group_case"),
            ("GROUP_BY_OWN_WALLET", "seat_exempt_group_case"),
            ("CLUSTER_EDGE", "seat_sixteen_case"),
            ("CLUSTER_EDGE", "seat_wide_case"),
        ]
    );
}
