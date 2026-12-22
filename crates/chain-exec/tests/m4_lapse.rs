//! Move 4's lapse sweep cases (CHAIN-SPEC 5.1 and 8.1,
//! `vectors.json` "8" lapseSweep), on the reference's lapseSweep world
//! (common/sweep.rs):
//! - `sweepOrder`: the sweep is system work's first step, so a block whose
//!   settle would otherwise take the budget still removes the cap's three;
//! - `hookAfterRemoval`: a class-S incident for an account the sweep has
//!   removed leaves the state the old order (the incident's hook, then the
//!   removal) leaves;
//! - `renewalClears`: a renewal clears its own mark, so the sweep reaches
//!   only lapsed entries and a join fits.
//!
//! The other lapseSweep cases are spec_worlds' the_lapse_sweep_vector,
//! renewedBeforeSweep and acrossActivation.

mod common;
#[path = "common/sweep.rs"]
mod sweep;
#[path = "common/world.rs"]
mod world;

use chain_tx::hash::{unhex32, B32};
use serde_json::Value as Json;
use sweep::*;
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

fn accounts(v: &Json) -> Vec<B32> {
    v.as_array().unwrap().iter().map(b32).collect()
}

fn hex_bytes(v: &Json) -> Vec<u8> {
    let s = v.as_str().unwrap().trim_start_matches("0x");
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

/// lapse_sweep_vectors' own world: sweep_setup with jx1's and jx2's TDH.
fn world_with_joiners(v: &Json) -> (World, Vec<B32>) {
    sweep_setup(v, None, &["jx1", "jx2"])
}

#[test]
fn the_sweep_runs_first_in_a_block_whose_settle_would_take_the_budget() {
    // `sweepOrder`: block 6, from block 1, runs N0 + 1's fix, which marks j0
    // to j9, and starts day N0's settle, under a budget of the cap's three
    // steps alone. First in the block, the sweep removes three; the settle's
    // first unit still runs. Its mutation, the sweep after the settle and
    // the raise, has room for its first step alone and removes one.
    let v = vectors();
    let x = &v["8"]["lapseSweep"]["sweepOrder"];
    let (mut w, lapsed) = world_with_joiners(&v);
    let rules = sweep_rules(&v);
    let l = chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::L);
    let cap = u64::from(chain_exec::consensus::lapse::cap(&rules));
    let budget = cap * (l.sweep_chunk() + l.sweep_entry() + l.sweep_removal());
    assert_eq!(budget, n(&x["budget"]));
    w.budget = Some(budget);
    let b = w.block(6, &[], &[], &[], "ls6o");
    let first = &x["sweepFirst"];
    assert_eq!(b.system.sweep.removed, accounts(&first["removed"]));
    assert!(b.system.sweep.removed.iter().all(|a| lapsed.contains(a)));
    let sw = &first["systemWork"];
    assert_eq!(
        (
            b.system.sweep.work,
            b.system.settle.chunks.work,
            b.system.raise_work,
            b.system.bindings,
            b.system.merge,
            b.system.off_roster,
            b.system.roster.work
        ),
        (
            n(&sw["sweep"]),
            n(&sw["settle"]),
            n(&sw["raise"]),
            n(&sw["binding"]),
            n(&sw["merge"]),
            n(&sw["offRoster"]),
            n(&sw["scan"])
        ),
        "the block's system work, step by step"
    );
    let m = &x["mutationAfterTheRaise"];
    assert_eq!(accounts(&m["removed"]).len(), 1, "the mutation's sweep: its first step alone");
    assert_eq!(
        v["8"]["lapseSweep"]["mutations"][1]["caughtBy"],
        "a block whose settle and raise take the budget removes 1, under the cap of 3"
    );
}

#[test]
fn a_class_s_incident_after_the_sweeps_removal_leaves_the_same_state() {
    // `hookAfterRemoval`: 8.1's hook after the sweep's removal. A class-S
    // incident for j9, which the sweep removed earlier in the block, finds
    // no entry to write; the state is the one the old order leaves, the
    // incident's hook first, then the removal.
    use chain_exec::consensus::{faults, roster};
    use chain_exec::typed::{self, Incident, ValidatorAuth};
    let v = vectors();
    let x = &v["8"]["lapseSweep"]["hookAfterRemoval"];
    let (w, lapsed) = world_with_joiners(&v);
    let gone = lapsed[9];
    let rules = w.rules_at(2);
    let day = (w.sched.slot_start_ms(2).unwrap() / DAY) as u32;
    // The registration root is the vector's. The test world's app tree
    // holds its own stand-ins (its TDH days), so the two orders' app roots
    // are held to each other, not to the reference's.
    let mut apps = vec![];
    for (name, hook_first) in [("removedFirst", false), ("hookFirst", true)] {
        let mut x2 = w.clone();
        if hook_first {
            faults::open_incident(&mut x2.s, &rules, day, &gone, N0, true).unwrap();
            roster::candidate_remove(&mut x2.s, &gone).unwrap();
        } else {
            roster::candidate_remove(&mut x2.s, &gone).unwrap();
            faults::open_incident(&mut x2.s, &rules, day, &gone, N0, true).unwrap();
        }
        let want = &x[name];
        let (app, reg) = x2.s.roots();
        assert_eq!(reg, b32(&want["registryRoot"]), "{name}: the registration root");
        apps.push(app);
        let inc = typed::get::<Incident, _>(&x2.s, &chain_state::keys::incident(&gone)).unwrap();
        let wi = &want["incident"];
        assert_eq!(
            (inc.from_day, inc.to_day, inc.step, inc.excluded_until_day, inc.last_incident_day, inc.prev_incident_day),
            (
                n(&wi["fromDay"]) as u32,
                n(&wi["toDay"]) as u32,
                n(&wi["step"]) as u8,
                n(&wi["excludedUntilDay"]) as u32,
                n(&wi["lastIncidentDay"]) as u32,
                n(&wi["prevIncidentDay"]) as u32
            ),
            "{name}: the incident"
        );
        let va = typed::get::<ValidatorAuth, _>(&x2.s, &chain_state::keys::validator_auth(&gone)).unwrap();
        assert_eq!(va.candidate_at, 0, "{name}: off the list");
        assert_eq!(u64::from(va.candidate_at), n(&want["validatorAuth"]["candidateAt"]));
        chain_exec::consensus::invariant::check(&x2.s).unwrap();
    }
    assert_eq!(apps[0], apps[1], "both orders leave one app state");
    assert_eq!(x["removedFirst"]["appStateRoot"], x["hookFirst"]["appStateRoot"]);
}

#[test]
fn a_renewal_clears_its_own_mark_so_a_join_fits() {
    // `renewalClears`: block 2, with no budget, runs the sweep's first step
    // alone and removes j9; jx1 joins, so the list is at its bound again.
    // Then j6, j7 and j8, the next marks, vote, so their leases run again,
    // and each clears its own mark. Block 3's sweep, with its budget, reaches
    // j5, j4 and j3, all lapsed, and removes them, so jx2 joins. Its
    // mutation, renewals leaving their marks, has block 3's sweep reach the
    // three renewed and remove none, and jx2 is refused with 0x2C1B.
    use chain_exec::typed::{self, LapseBits, RosterScan};
    let v = vectors();
    let x = &v["8"]["lapseSweep"]["renewalClears"];
    let (mut w, lapsed) = world_with_joiners(&v);
    let (jx1, jx2) = (w.auth("jx1", &[(22, 1)], [0; 32], 1), w.auth("jx2", &[(23, 1)], [0; 32], 1));
    w.budget = Some(0);
    let b2 = w.block(2, &[], &[], &[], "ls2");
    assert_eq!(b2.system.sweep.removed, accounts(&x["removedInBlock2"]));
    let joins2 = vec![join(&mut w, 2, &jx1)];
    assert_eq!(Json::from(joins2), x["joinsInBlock2"]);
    let renewed = lapsed[6..9].to_vec();
    assert_eq!(renewed, accounts(&x["renewed"]));
    let t2 = w.sched.slot_start_ms(2).unwrap();
    for a in &renewed {
        vote_at(&mut w, a, t2);
    }
    let marks = typed::get::<LapseBits, _>(&w.s, &chain_state::keys::lapse_bits(0)).unwrap().bits;
    assert_eq!(marks, hex_bytes(&x["marksAfterRenewals"]), "each renewal cleared its own mark");
    let list = |w: &World| typed::get::<RosterScan, _>(&w.s, &chain_state::keys::roster_scan()).unwrap().candidates;
    assert_eq!(u64::from(list(&w)), n(&x["listAfterBlock2"]));
    let b3 = w.block(3, &[], &[], &[], "ls3");
    assert_eq!(b3.system.sweep.removed, accounts(&x["removedInBlock3"]));
    assert!(b3.system.sweep.removed.iter().all(|a| !renewed.contains(a)), "no renewed entry reached");
    let joins3 = vec![join(&mut w, 3, &jx2)];
    assert_eq!(Json::from(joins3), x["joinsInBlock3"]);
    assert_eq!(u64::from(list(&w)), n(&x["listAfter"]));
    assert!(listed(&w).iter().filter(|a| renewed.contains(a)).count() == 3, "the renewed three are kept");
    assert_eq!(
        v["8"]["lapseSweep"]["mutations"][0]["caughtBy"],
        "block 3's join refused with 0x2C1B, the sweep reaching three renewed marks"
    );
}

#[test]
fn an_auth_items_work_leaves_out_its_renewal_reads() {
    // The spec lane's ruling on draft A's renewal reads (the network
    // draft B): a renewal's LapseSweep and LapseBits reads are the block's
    // state work, and its chunk write sits outside RU, so an AUTH item's own
    // work is the same with a pass under way as with none. Block 4, on
    // N0 + 1 after the starved blocks 2 and 3, carries two renewals: j5,
    // still marked, which clears its mark, and j15,
    // listed and unmarked. With the pass, the block's meter holds LapseSweep
    // and chunk 0, both first read by AUTH, and one chunk written; with no
    // pass, LapseSweep alone.
    use chain_exec::consensus::lapse::{RenewalRecord, Renewer};
    let v = vectors();
    let (mut w, lapsed) = sweep_setup(&v, None, &[]);
    for t in [2, 3] {
        w.budget = Some(0);
        w.block(t, &[], &[], &[], &format!("rw{t}"));
    }
    let items = [w.auth("j5", &[(6, 1)], [0; 32], 2), w.auth("j15", &[(16, 1)], [0; 32], 2)];
    let mut none = w.clone();
    chain_state::records::remove(&mut none.s, &chain_state::keys::lapse_sweep()).unwrap();
    chain_state::records::remove(&mut none.s, &chain_state::keys::lapse_bits(0)).unwrap();
    w.budget = Some(0);
    let with_pass = w.block(4, &[], &items, &[], "rw4");
    none.budget = Some(0);
    let without = none.block(4, &[], &items, &[], "rw4");
    let work = |b: &BlockOut| b.auth.iter().map(|a| a.work).collect::<Vec<_>>();
    assert_eq!(work(&with_pass), work(&without), "an item's work is unchanged by the clear");
    assert_eq!(
        with_pass.renewals.read(),
        &[(RenewalRecord::LapseSweep, Renewer::Auth), (RenewalRecord::LapseBits(0), Renewer::Auth)]
    );
    assert_eq!(with_pass.renewals.chunks_written(), 1, "j5's mark cleared");
    assert_eq!(without.renewals.read(), &[(RenewalRecord::LapseSweep, Renewer::Auth)]);
    assert_eq!(without.renewals.chunks_written(), 0);
    let marks = chain_exec::typed::get::<chain_exec::typed::LapseBits, _>(&w.s, &chain_state::keys::lapse_bits(0))
        .unwrap()
        .bits;
    let j5 = chain_exec::typed::get::<chain_exec::typed::ValidatorAuth, _>(
        &w.s,
        &chain_state::keys::validator_auth(&lapsed[5]),
    )
    .unwrap()
    .candidate_at
        - 1;
    assert!(marks.get((j5 / 8) as usize).is_none_or(|x| (x >> (j5 % 8)) & 1 == 0), "j5's mark is gone");
}

/// The genesis world's seven accounts (spec_worlds' `genesis`).
fn genesis() -> Vec<GenesisAt<'static>> {
    vec![
        ("g1", vec![(0, 1), (1, 1), (2, 2)], 1_000),
        ("g2", vec![(3, 1), (4, 1)], 200),
        ("g3", vec![(5, 1), (6, 3)], 150),
        ("g4", vec![(7, 1)], 150),
        ("g5", vec![(8, 1), (9, 1)], 100),
        ("g6", vec![(10, 1)], 100),
        ("g7", vec![(11, 1)], 100),
    ]
}

/// The reference's `_honest_item`: the vote for the slot before `slot`, as
/// honest voters cast it from that slot's head, only `accounts`' keys
/// signing; None when none sits in the slot.
fn honest_item(
    w: &World,
    heads: &std::collections::BTreeMap<u64, BlockOut>,
    slot: u64,
    accounts: &[B32],
) -> Option<chain_tx::consensus::VoteItem> {
    let prev = slot.checked_sub(1).filter(|p| *p >= 1)?;
    let ps = &heads[&prev];
    let e_prev = w.epoch(prev);
    let tgt = if e_prev == 0 { root("anchor") } else { heads[&w.epoch_first_slot(e_prev)].root };
    let vote = w.vote(prev, ps.root, ps.finality.curr_justified, tgt);
    let c = w.committees(prev);
    let roster = &w.rosters.0[&w.day(prev)];
    let signers: std::collections::BTreeMap<u32, u16> = c
        .members
        .iter()
        .flatten()
        .filter(|r| accounts.contains(&roster[**r as usize].account))
        .map(|r| (*r, 1))
        .collect();
    (!signers.is_empty()).then(|| w.item(vote, &signers, None))
}

/// renewalBlock's run (the reference's `_renewal_block`): the genesis
/// world, g3 to g7 lapsed at block 2's fix; blocks 2 and 3 with no budget
/// remove one mark each. Block 4, with no budget, carries two AUTH items:
/// the higher of the two still marked, which clears its mark, and g1,
/// renewing with no mark; with `vote`, also a vote by the lower one, which
/// raises its lastVoteMs and clears its mark, VOTES running before AUTH.
/// With `pass` false, the lapse pass's records go before block 4, so no
/// renewal finds a mark: the items' work with nothing cleared. Returns block
/// 4, the world after it, the marks before it, and the lower and the higher
/// still marked.
fn renewal_block(v: &Json, pass: bool, vote: bool) -> (BlockOut, World, Vec<u8>, B32, B32) {
    use chain_exec::typed::{self, LapseBits, ValidatorAuth};
    let gen = genesis();
    let mut w = anchor_world(&log_rules(nid(v)), test_keys(), &gen);
    let tdh: Vec<([u8; 20], u64)> = gen.iter().map(|(l, _, x)| (wallet(l), *x)).collect();
    w.tdh_day(N0, &tdh);
    let mut heads = std::collections::BTreeMap::new();
    heads.insert(1, w.block(1, &[], &[], &[], "rb1"));
    let t1 = w.lease_at(1);
    let lease = w.rules_at(1).lease_ms;
    let lapsed: Vec<B32> = gen[2..].iter().map(|(l, _, _)| account(l)).collect();
    for a in &lapsed {
        let k = chain_state::keys::validator_auth(a);
        let va = typed::get::<ValidatorAuth, _>(&w.s, &k).unwrap();
        typed::put(&mut w.s, &k, &ValidatorAuth { authorized_ms: t1 - lease, last_vote_ms: t1 - lease, ..va }).unwrap();
        w.refresh(&[*a]);
    }
    for t in [2, 3] {
        w.budget = Some(0);
        let b = w.block(t, &[], &[], &[], &format!("rb{t}"));
        heads.insert(t, b);
    }
    let marks = typed::get::<LapseBits, _>(&w.s, &chain_state::keys::lapse_bits(0)).unwrap().bits;
    let at = |w: &World, a: &B32| {
        typed::get::<ValidatorAuth, _>(&w.s, &chain_state::keys::validator_auth(a)).unwrap().candidate_at
    };
    let mut marked: Vec<(u32, B32)> = lapsed
        .iter()
        .filter(|a| at(&w, a) != 0)
        .map(|a| (at(&w, a) - 1, *a))
        .filter(|(i, _)| marks.get((i / 8) as usize).is_some_and(|b| (b >> (i % 8)) & 1 == 1))
        .collect();
    marked.sort();
    assert_eq!(marked.len(), 3, "block 4's first step takes the top");
    let (voter, renewer) = (marked[0].1, marked[1].1);
    let items = if vote {
        vec![honest_item(&w, &heads, 4, &[voter]).or_else(|| honest_item(&w, &heads, 3, &[voter])).unwrap()]
    } else {
        vec![]
    };
    let (rl, rk, _) = gen.iter().find(|(l, _, _)| account(l) == renewer).unwrap();
    let auths = [w.auth(rl, rk, [0; 32], 2), w.auth("g1", &gen[0].1, [0; 32], 2)];
    if !pass {
        chain_state::records::remove(&mut w.s, &chain_state::keys::lapse_sweep()).unwrap();
        chain_state::records::remove(&mut w.s, &chain_state::keys::lapse_bits(0)).unwrap();
    }
    w.budget = Some(0);
    let b4 = w.block(4, &items, &auths, &[], "rb4");
    (b4, w, marks, voter, renewer)
}

/// A renewal meter's records as the vector names them, each with its first
/// reader.
fn noted(m: &chain_exec::consensus::lapse::Renewals) -> Vec<(String, String)> {
    use chain_exec::consensus::lapse::{RenewalRecord, Renewer};
    m.read()
        .iter()
        .map(|(r, by)| {
            let r = match r {
                RenewalRecord::LapseSweep => "LapseSweep".to_string(),
                RenewalRecord::LapseBits(c) => format!("LapseBits[{c}]"),
            };
            (r, if *by == Renewer::Vote { "vote" } else { "auth" }.to_string())
        })
        .collect()
}

fn noted_want(v: &Json) -> Vec<(String, String)> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|r| (r["record"].as_str().unwrap().to_string(), r["firstBy"].as_str().unwrap().to_string()))
        .collect()
}

fn lapse_bits_0(w: &World) -> Vec<u8> {
    let k0 = chain_state::keys::lapse_bits(0);
    if chain_state::records::exists(&w.s, &k0).unwrap() {
        chain_exec::typed::get::<chain_exec::typed::LapseBits, _>(&w.s, &k0).unwrap().bits
    } else {
        vec![]
    }
}

#[test]
fn the_renewal_block_vector() {
    // the reference's `renewalBlock` (8.1's renewal rule: the reads
    // are the block's state work, VOTES' and AUTH's together, not an
    // item's). Block 4 runs twice. With a vote, the vote clears its mark
    // first, reading LapseSweep and chunk 0; the AUTH item that clears its
    // mark and g1's renewal read them again in the same block, which counts
    // them once. With no vote (`noVote`), the AUTH item reads them first.
    // Either way the block's renewal work is two reads, 1,000 RU at rule set
    // L's prices and 7,400 at rule version 1's, and one chunk is written;
    // each AUTH item's own work is the vector's and the one it has with no
    // pass under way. `twoChunks` counts each chunk as its own record. Its
    // mutations, each a planted mutant of chain-exec's code: an item paying
    // its clear's reads (RENEW_PER_ITEM), a vote's clear reads left out of
    // the block's meter (VOTE_RENEW_DROPPED), an AUTH item's left out
    // (AUTH_RENEW_DROPPED).
    let v = vectors();
    let x = &v["8"]["renewalBlock"];
    let l = chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::L);
    let v1 = chain_exec::prices::Prices::table(chain_tx::rules::RuleSetKind::V1);
    let works = |b: &BlockOut| -> Vec<(u64, u64, u64, u64)> {
        b.auth.iter().map(|a| (a.work.reads, a.work.writes, a.work.cap_wallets, a.work.ru)).collect()
    };
    let works_want = |w: &Json| -> Vec<(u64, u64, u64, u64)> {
        w.as_array()
            .unwrap()
            .iter()
            .map(|w| (n(&w["reads"]), n(&w["writes"]), n(&w["capWallets"]), n(&w["ru"])))
            .collect()
    };
    for vote in [true, false] {
        let y = if vote { x } else { &x["noVote"] };
        let at = if vote { "with a vote" } else { "with no vote" };
        let (b4, w, marks, voter, renewer) = renewal_block(&v, true, vote);
        if vote {
            assert_eq!(marks, hex_bytes(&x["marksBeforeBlock4"]));
            assert_eq!((voter, renewer), (b32(&x["voter"]), b32(&x["renewer"])));
            assert!(b4.first.iter().any(|f| f.account == voter && f.w > 0), "the voter's vote counts and renews");
        }
        assert_eq!(works(&b4), works_want(&y["itemWork"]), "{at}: each item's work");
        let (base, _, _, _, _) = renewal_block(&v, false, vote);
        assert_eq!(works(&b4), works(&base), "{at}: an item's work is unchanged by the clear");
        assert_eq!(noted(&b4.renewals), noted_want(&y["renewalReads"]), "{at}: who reads first, once a block");
        let ru = &y["renewalRu"];
        assert_eq!(
            (b4.renewals.work(&l), b4.renewals.work(&v1)),
            (n(&ru["ruleSetL"]), n(&ru["ruleVersion1"])),
            "{at}: the block's renewal work"
        );
        assert_eq!(b4.renewals.chunks_written(), n(&y["chunksWritten"]), "{at}: chunks written");
        assert_eq!(lapse_bits_0(&w), hex_bytes(&y["marksAfter"]), "{at}: the marks after");
    }
    // twoChunks: g1 and g2 at indices 5 and 32,005, each marked, in chunks 0
    // and 1, LapseSweep's next above both, on crafted state. g1's AUTH
    // renewal and g2's vote clear both marks: the meter holds LapseSweep
    // and both chunks, three records, and writes both. It takes launch's
    // bound, 11 records, since the genesis world's list fits one chunk.
    use chain_exec::consensus::lapse::{self, Renewals, Renewer};
    use chain_exec::typed::{self, LapseBits, LapseSweep, ValidatorAuth};
    let t = &x["twoChunks"];
    let gen = genesis();
    let mut w = anchor_world(&log_rules(nid(&v)), test_keys(), &gen);
    let at: Vec<u32> = t["indices"].as_array().unwrap().iter().map(|i| n(i) as u32).collect();
    let accts = [account("g1"), account("g2")];
    for (a, i) in accts.iter().zip(&at) {
        let k = chain_state::keys::validator_auth(a);
        let va = typed::get::<ValidatorAuth, _>(&w.s, &k).unwrap();
        typed::put(&mut w.s, &k, &ValidatorAuth { candidate_at: i + 1, ..va }).unwrap();
        let (c, b) = (i / lapse::CHUNK, i % lapse::CHUNK);
        let mut bits = vec![0u8; (b / 8) as usize];
        bits.push(1 << (b % 8));
        typed::put(&mut w.s, &chain_state::keys::lapse_bits(c), &LapseBits { bits }).unwrap();
    }
    let next = n(&t["next"]) as u32;
    assert_eq!(next, at[1] + 1);
    let sw = LapseSweep { lease_at_ms: w.lease_at(1), next };
    typed::put(&mut w.s, &chain_state::keys::lapse_sweep(), &sw).unwrap();
    let mut m = Renewals::for_block(&chain_tx::rules::Rules::v1([0; 32]));
    lapse::clear_own(&mut w.s, &accts[0], Renewer::Auth, &mut m).unwrap();
    lapse::clear_own(&mut w.s, &accts[1], Renewer::Vote, &mut m).unwrap();
    assert_eq!(noted(&m), noted_want(&t["noted"]), "each chunk is a record of its own");
    assert_eq!((m.work(&v1), m.chunks_written()), (n(&t["renewalRuV1"]), n(&t["chunksWritten"])));
    for c in [0, 1] {
        assert!(!chain_state::records::exists(&w.s, &chain_state::keys::lapse_bits(c)).unwrap(), "chunk {c} cleared");
    }
    let names: Vec<&str> = x["mutations"].as_array().unwrap().iter().map(|m| m["switch"].as_str().unwrap()).collect();
    assert_eq!(names, ["RENEW_PER_ITEM", "VOTE_RENEW_DROPPED", "AUTH_RENEW_DROPPED"]);
}
