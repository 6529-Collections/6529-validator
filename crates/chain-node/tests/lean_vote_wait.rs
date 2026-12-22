//! The voter's timing (P61 8.3) against the Lean
//! model's vectors (rule chain-vote-wait, `vectors/sm/vote_wait`, read in
//! place from the repository's `vectors/sm`, each file's SHA-256 pinned
//! here). The model follows `driver/voter.rs`: its pure functions
//! [`early`], [`slot_block`], [`proposer_valid`] and [`at_deadline`] by
//! their own inputs, and `Voter::vote`'s control flow as [`look`], which
//! `Voter::vote` calls. The six files:
//! - `early.json`, `slot_block.json`, `proposer_valid.json` and
//!   `at_deadline.json`: each function on every case's input;
//! - `vote.json`: one look, its calls in order with their answers, and
//!   [`look`]'s decision;
//! - `runs.json`: a slot's passes, each a look with the voter's own
//!   `waited`: `Pass` changes nothing, `Wait` at or after the deadline
//!   sets `waited`, and any other decision is the vote, named by root.
//!
//! A copy's stage maps to `unjudged` as the model's README gives it, as
//! `Chain::waits_maker` reads the engine: a copy past the copy check with
//! no verdict, executed and waiting for its TDH day (`tdh_wait`) or held
//! in the pool for a TDH day after its copy check (`pool_tdh`), counts;
//! `checked`, the engine's checked map, executed and valid, has its
//! verdict and doesn't; nor do `inbox` and `parent_wait`, never checked.

use chain_node::driver::voter::{
    at_deadline, early, late_vote_open, look, proposer_valid, slot_block, step, AtDeadline, Look,
};
use chain_tx::hash::{unhex32, B32};
use serde_json::Value as Json;

/// Each file and the SHA-256 this replay was checked against:
/// the reference's (fork A round 3, draft A) for early,
/// slot_block, proposer_valid and at_deadline; vote.json and runs.json
/// fork A's draft B, the model of 8.3, its late
/// vote included, a checked copy holding no voter and the pool's TDH wait
/// after a copy check its own stage.
const FILES: [(&str, &str); 6] = [
    ("early", "061862bb5686004f6bc97d57b7576c95c947e7dec8b78da931cbe25fcf76a5cc"),
    ("slot_block", "edafad940b6dcc6361f06d6f7562c0eb2739a382dce8c914339b93d5addd3d97"),
    ("proposer_valid", "78599bd6d6caff71de95d2ee2716471a96437772fa9b645d669a2c63779748c8"),
    ("at_deadline", "5192c64673af6e8b9c06d189d8d3e364336842c5c61ff8cbc43a2618d24ced79"),
    ("vote", "44fb904c0bb048c8d751e9a16f003075f7694d6c9258bafffef722ca6682366f"),
    ("runs", "32e17719a11c03547abfcec17285238036a34cfbd864e71894d1095f768965c5"),
];

/// File `name`'s cases, its SHA-256 and envelope checked.
fn cases(name: &str) -> Vec<Json> {
    use sha2::{Digest, Sha256};
    let want = FILES.iter().find(|(n, _)| *n == name).map(|(_, s)| *s).unwrap();
    let path = format!("{}/../../vectors/sm/vote_wait/{name}.json", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    let sha: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(sha, want, "vectors/sm/vote_wait/{name}.json is the file this replay was checked against");
    let f: Json = serde_json::from_slice(&bytes).unwrap();
    assert_eq!((f["format"].as_str(), f["machine"].as_str()), (Some("6529-sm-vectors/1"), Some("vote_wait")));
    f["cases"].as_array().unwrap().clone()
}

fn flag(v: &Json) -> bool {
    v.as_bool().unwrap_or_else(|| panic!("not a bool: {v}"))
}

fn ms(v: &Json) -> u64 {
    v.as_u64().unwrap_or_else(|| panic!("not a u64: {v}"))
}

fn root(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap_or_else(|| panic!("not a root: {v}"))).unwrap()
}

fn opt_root(v: &Json) -> Option<B32> {
    (!v.is_null()).then(|| root(v))
}

/// `{root, rank}` as fork choice's boost or a block with its rank.
fn ranked(v: &Json) -> (B32, u8) {
    (root(&v["root"]), u8::try_from(ms(&v["rank"])).unwrap())
}

fn opt_ranked(v: &Json) -> Option<(B32, u8)> {
    (!v.is_null()).then(|| ranked(v))
}

/// An `AtDeadline` as the files write it.
fn decision(v: &Json) -> AtDeadline {
    match v {
        Json::String(s) => match s.as_str() {
            "Pass" => AtDeadline::Pass,
            "Wait" => AtDeadline::Wait,
            "Head" => AtDeadline::Head,
            other => panic!("not an AtDeadline: {other}"),
        },
        _ => AtDeadline::Proposer(root(&v["Proposer"])),
    }
}

/// A look's answer as the files write it: an `AtDeadline`, or `None` for
/// "Unvoted", the slot ended and gets no vote.
fn answer_of(v: &Json) -> Option<AtDeadline> {
    (v != "Unvoted").then(|| decision(v))
}

/// The voter's answer at a look: from the slot's end, `None` when a run no
/// longer votes the slot ([`late_vote_open`], which `Voter::run`'s
/// `late_slots` reads), else [`look`]'s.
fn answer(slot: &Json, x: &Json, l: &Look) -> Option<AtDeadline> {
    let open = late_vote_open(
        l.backup_rules,
        ms(&slot["slot_epoch"]),
        ms(&x["now_epoch"]),
        ms(&slot["vote_inclusion_epochs"]),
    );
    (l.now_ms < l.slot_end_ms || open).then(|| look(l))
}

/// `proposer_valid` on `[{root, held}]` in the tree's order.
fn valid_of(blocks: &Json) -> Option<B32> {
    let bs = blocks.as_array().unwrap();
    let roots: Vec<B32> = bs.iter().map(|b| root(&b["root"])).collect();
    let held = |r: &B32| bs.iter().any(|b| root(&b["root"]) == *r && flag(&b["held"]));
    proposer_valid(roots, held)
}

/// Whether the copies' stages hold one past the copy check with no verdict.
fn unjudged_of(copies: &Json) -> bool {
    copies.as_array().unwrap().iter().any(|c| match c.as_str().unwrap() {
        "tdh_wait" | "pool_tdh" => true,
        "checked" | "inbox" | "parent_wait" => false,
        other => panic!("a copy's stage: {other}"),
    })
}

/// A look's inputs: `x` the pass (or the case's input), with the slot's
/// rules and clock from `slot`, and the voter's own `waited`.
fn look_of(slot: &Json, x: &Json, waited: bool) -> Look {
    let backup_rules = flag(&slot["backup_rules"]);
    let own = opt_ranked(&x["own"]);
    let on_chain = opt_ranked(&x["on_chain"]);
    let block = slot_block(backup_rules, own.map(|o| o.0), on_chain.map(|o| o.0));
    // The chosen block's rank: its own block's or the head chain's.
    let rank = |b: B32| [own, on_chain].into_iter().flatten().find(|o| o.0 == b).map_or(0, |o| o.1);
    Look {
        backup_rules,
        deadline_ms: ms(&slot["deadline_ms"]),
        slot_end_ms: ms(&slot["slot_end_ms"]),
        now_ms: ms(&x["now_ms"]),
        waited,
        block: block.map(|b| (b, rank(b))),
        boost: ranked(&x["boost"]),
        judged: flag(&x["judged"]),
        unjudged: unjudged_of(&x["copies"]),
        valid: valid_of(&x["proposer_blocks"]),
    }
}

#[test]
fn the_early_cases() {
    let cs = cases("early");
    assert_eq!(cs.len(), 30);
    for c in &cs {
        let x = &c["input"];
        let got = early(flag(&x["backup_rules"]), opt_root(&x["block"]), ranked(&x["boost"]));
        assert_eq!(got, flag(&c["expect"]), "{}", c["id"]);
    }
}

#[test]
fn the_slot_block_cases() {
    let cs = cases("slot_block");
    assert_eq!(cs.len(), 18);
    for c in &cs {
        let x = &c["input"];
        let got = slot_block(flag(&x["backup_rules"]), opt_root(&x["own"]), opt_root(&x["on_chain"]));
        assert_eq!(got, opt_root(&c["expect"]), "{}", c["id"]);
    }
}

#[test]
fn the_proposer_valid_cases() {
    let cs = cases("proposer_valid");
    assert_eq!(cs.len(), 8);
    for c in &cs {
        assert_eq!(valid_of(&c["input"]["blocks"]), opt_root(&c["expect"]), "{}", c["id"]);
    }
}

#[test]
fn the_at_deadline_cases() {
    let cs = cases("at_deadline");
    assert_eq!(cs.len(), 64);
    for c in &cs {
        let x = &c["input"];
        let got = at_deadline(
            flag(&x["waited"]),
            flag(&x["backup_head"]),
            flag(&x["judged"]),
            flag(&x["unjudged"]),
            opt_root(&x["valid"]),
            flag(&x["before_end"]),
        );
        assert_eq!(got, decision(&c["expect"]), "{}", c["id"]);
    }
}

#[test]
fn the_looks() {
    // vote.json: each look's calls, in order, each function on its own
    // inputs, and each input the look's own; then `look`, `Voter::vote`'s
    // decision, on the look's inputs.
    let cs = cases("vote");
    assert_eq!(cs.len(), 204);
    for c in &cs {
        let id = &c["id"];
        let x = &c["input"];
        let l = look_of(x, x, flag(&x["waited"]));
        for call in c["calls"].as_array().unwrap() {
            let i = &call["input"];
            match call["fn"].as_str().unwrap() {
                "slot_block" => {
                    let got = slot_block(flag(&i["backup_rules"]), opt_root(&i["own"]), opt_root(&i["on_chain"]));
                    assert_eq!(got, opt_root(&call["expect"]), "{id}: slot_block");
                    assert_eq!(got, l.block.map(|b| b.0), "{id}: the look's block");
                    assert_eq!(flag(&i["backup_rules"]), l.backup_rules, "{id}: slot_block's rules");
                    assert_eq!(opt_root(&i["own"]), opt_ranked(&x["own"]).map(|o| o.0), "{id}: slot_block's own");
                    let on_chain = opt_ranked(&x["on_chain"]).map(|o| o.0);
                    assert_eq!(opt_root(&i["on_chain"]), on_chain, "{id}: slot_block's on_chain");
                }
                "early" => {
                    let got = early(flag(&i["backup_rules"]), opt_root(&i["block"]), ranked(&i["boost"]));
                    assert_eq!(got, flag(&call["expect"]), "{id}: early");
                    assert_eq!(
                        (flag(&i["backup_rules"]), opt_root(&i["block"]), ranked(&i["boost"])),
                        (l.backup_rules, l.block.map(|b| b.0), l.boost),
                        "{id}: early's inputs are the look's"
                    );
                }
                "proposer_valid" => {
                    let got = valid_of(&i["blocks"]);
                    assert_eq!(got, opt_root(&call["expect"]), "{id}: proposer_valid");
                    assert_eq!(got, l.valid, "{id}: the look's valid");
                    assert_eq!(i["blocks"], x["proposer_blocks"], "{id}: proposer_valid's blocks are the look's");
                }
                "at_deadline" => {
                    let got = at_deadline(
                        flag(&i["waited"]),
                        flag(&i["backup_head"]),
                        flag(&i["judged"]),
                        flag(&i["unjudged"]),
                        opt_root(&i["valid"]),
                        flag(&i["before_end"]),
                    );
                    assert_eq!(got, decision(&call["expect"]), "{id}: at_deadline");
                    let backup_head = l.block.is_some_and(|b| b.1 == 1);
                    assert_eq!(
                        (
                            flag(&i["waited"]),
                            flag(&i["backup_head"]),
                            flag(&i["judged"]),
                            flag(&i["unjudged"]),
                            opt_root(&i["valid"]),
                            flag(&i["before_end"])
                        ),
                        (l.waited, backup_head, l.judged, l.unjudged, l.valid, l.now_ms < l.slot_end_ms),
                        "{id}: at_deadline's inputs are the look's (unjudged from the copies' stages)"
                    );
                }
                other => panic!("{id}: a call to {other}"),
            }
        }
        assert_eq!(answer(x, x, &l), answer_of(&c["expect"]), "{id}: the look");
    }
}

#[test]
fn the_runs() {
    // runs.json: a slot's passes. Once voted, a pass changes nothing;
    // `Pass` changes nothing; `Wait` at or after the deadline sets
    // `waited`; any other decision votes, naming the proposer's block, the
    // slot's block, or with none on the head's chain the head's ancestor.
    let cs = cases("runs");
    assert_eq!(cs.len(), 26);
    for c in &cs {
        let id = &c["id"];
        let (mut waited, mut vote): (bool, Option<(Option<AtDeadline>, Json)>) = (false, None);
        for (k, s) in c["steps"].as_array().unwrap().iter().enumerate() {
            let p = &s["pass"];
            let l = look_of(c, p, waited);
            if vote.is_none() && answer(c, p, &l).is_none() {
                // Ended, and no longer voted: unvoted for good.
                vote = Some((None, Json::Null));
            }
            if vote.is_none() {
                // `step`, the pass `Voter::vote` takes: its waited, its due
                // time while it votes nothing, and its vote.
                let st = step(&l);
                waited = st.waited;
                assert_eq!(st.due_at.is_some(), st.vote.is_none(), "{id} step {k}: due again only while unvoted");
                if let Some(named) = st.vote {
                    let (d, root) = match named {
                        Some(r) => (AtDeadline::Proposer(r), Json::from(chain_tx::hash::hex(&r))),
                        None => (
                            AtDeadline::Head,
                            l.block.map_or(Json::from("ancestor"), |b| Json::from(chain_tx::hash::hex(&b.0))),
                        ),
                    };
                    vote = Some((Some(d), root));
                }
            }
            let e = &s["expect"];
            assert_eq!(waited, flag(&e["waited"]), "{id} step {k}: waited");
            let want = (!e["vote"].is_null()).then(|| (answer_of(&e["vote"]), e["vote_root"].clone()));
            assert_eq!(vote, want, "{id} step {k}: the vote");
        }
    }
}
