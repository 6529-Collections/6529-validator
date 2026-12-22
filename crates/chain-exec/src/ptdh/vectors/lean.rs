//! A cross-check of the Lean models' pTDH vectors (`vectors/sm/ptdh`,
//! written by `lake exe sm-vectors` from `lean/validator`; their README
//! says how each value maps to the reference's log) against this replay.
//! Each case runs the reference's own log, and every field under `expect`
//! is read from the validator's state at the point the README names, or
//! from the reference's CREDIT steps, which the replay has matched the
//! validator's credits to.
//!
//! Where the Lean files are in the tree it is a gate: a file or a case
//! missing, renamed or added, a field this check doesn't read or a field it
//! expects and doesn't find, fails. Only a tree with neither the folder nor
//! the generator that writes it passes over it, and says so on stderr.
//! `the_check_on_the_references_own_fields` runs the same check on every
//! tree, over cases built from the reference's own fields and their faults.

use std::collections::BTreeSet;
use std::ops::Range;
use std::path::{Path, PathBuf};

use chain_state::keys;
use chain_state::records;
use chain_tx::hash::B32;
use serde_json::Value as Json;

use super::{b32, file, s, step, World};
use crate::ptdh::holder;
use crate::typed::{self, PtdhGrant, PtdhGrantAt, PtdhHolder};

/// The Lean files and the cases each holds, as the Lean README lists them.
const CASES: [(&str, &[&str]); 2] = [
    (
        "cuts.json",
        &[
            "ptdhCuts/ownersCase",
            "ptdhCuts/deepest",
            "ptdhCuts/unlimited",
            "ptdhCuts/daily",
            "ptdhCuts/budgets",
            "ptdhCuts/budgetOnly",
            "ptdhCuts/budgetDeeper",
            "ptdhCuts/toZero",
            "ptdhCuts/deletions",
        ],
    ),
    ("lentCut.json", &["ptdhLentCut/walk"]),
];

/// The fields each case's `expect` holds, exactly (the README's table).
fn fields(id: &str) -> Result<&'static [&'static str], String> {
    Ok(match id {
        "ptdhCuts/ownersCase" => &["amounts", "credits"],
        "ptdhCuts/deepest" => &["amounts"],
        "ptdhCuts/unlimited" => &["amounts", "decPeak", "outRep"],
        "ptdhCuts/daily" | "ptdhCuts/budgetDeeper" | "ptdhCuts/deletions" => &["notes"],
        "ptdhCuts/budgets" => &["notes", "outA", "outNic", "outRep"],
        "ptdhCuts/budgetOnly" => &["decPeak", "notes"],
        "ptdhCuts/toZero" => &["afterScan", "afterSettle"],
        "ptdhLentCut/walk" => &["afterSettle", "afterWalkG", "afterWalkG2"],
        other => return Err(format!("no case {other} in the README's table")),
    })
}

/// A point of a log the Lean vectors read state at: after `step`, whose
/// kind is `op`, the grants of `grants` (a range of the case's), and the
/// fields it holds.
struct Point {
    name: &'static str,
    step: usize,
    op: &'static str,
    grants: Range<usize>,
    fields: &'static [&'static str],
}

fn points(id: &str) -> Vec<Point> {
    let p =
        |name: &'static str, step: usize, op: &'static str, grants: Range<usize>, fields: &'static [&'static str]| {
            Point { name, step, op, grants, fields }
        };
    match id {
        "ptdhCuts/toZero" => {
            vec![p("afterScan", 2, "GRANT_SCAN", 0..3, &["amounts"]), p("afterSettle", 6, "SETTLE", 0..3, &["amounts"])]
        }
        "ptdhLentCut/walk" => vec![
            p("afterWalkG", 11, "GRANT_SCAN", 0..5, &["amounts", "votesEnded"]),
            p("afterWalkG2", 19, "GRANT_SCAN", 5..9, &["amounts", "credits", "votesEnded"]),
            p("afterSettle", 26, "SETTLE", 0..9, &["amounts", "credits"]),
        ],
        _ => vec![],
    }
}

/// The CREDIT steps a `credits` object is, by the README's order: each
/// name, its step, and the grant (by its place) whose grantee, or whose
/// grantor for a name starting with `g`, the step's principal is. `None`
/// where the README ties a credit to no grant of the case.
fn credit_steps(id: &str, point: &str) -> &'static [(&'static str, usize, Option<usize>)] {
    match (id, point) {
        ("ptdhCuts/ownersCase", "") => {
            &[("eA", 6, Some(0)), ("eB", 7, Some(1)), ("gA", 8, Some(0)), ("gB", 9, Some(1))]
        }
        ("ptdhLentCut/walk", "afterWalkG2") => &[("e0a1", 21, Some(0)), ("e1a1", 22, Some(1)), ("ga1", 23, Some(0))],
        ("ptdhLentCut/walk", "afterSettle") => &[("ga1", 27, Some(0)), ("g2b1", 28, Some(5)), ("e6a1", 29, Some(4))],
        _ => &[],
    }
}

fn keys_of(j: &Json) -> Result<BTreeSet<&str>, String> {
    Ok(j.as_object().ok_or_else(|| format!("not an object: {j}"))?.keys().map(String::as_str).collect())
}

fn exactly(what: &str, got: BTreeSet<&str>, want: &[&str]) -> Result<(), String> {
    let want: BTreeSet<&str> = want.iter().copied().collect();
    match got == want {
        true => Ok(()),
        false => Err(format!("{what} holds {got:?}, the check reads {want:?}")),
    }
}

fn compare(what: &str, got: &Json, want: &Json) -> Result<(), String> {
    match got == want {
        true => Ok(()),
        false => Err(format!("{what}: {got}, Lean {want}")),
    }
}

/// A grant as the Lean vectors give it: `[amount, held, status]`, or null
/// once deleted; and its `votesEnded`, or null.
fn grant_at(w: &World, id: &B32) -> Result<(Json, Json), String> {
    let k = keys::ptdh_grant(id);
    if !records::exists(&w.s, &k).map_err(|e| format!("{e:?}"))? {
        return Ok((Json::Null, Json::Null));
    }
    let g = typed::get::<PtdhGrant, _>(&w.s, &k).map_err(|e| format!("{e:?}"))?;
    Ok((serde_json::json!([g.amount, g.held, g.status]), serde_json::json!(g.votes_ended)))
}

fn present_grant(w: &World, id: &B32) -> Result<PtdhGrant, String> {
    typed::get_present::<PtdhGrant, _>(&w.s, &keys::ptdh_grant(id), "a grant the case names")
        .map_err(|e| format!("{e:?}"))
}

fn listed(w: &World, ids: &[B32], votes: bool) -> Result<Json, String> {
    let pick = |id| grant_at(w, id).map(|g| if votes { g.1 } else { g.0 });
    Ok(Json::Array(ids.iter().map(pick).collect::<Result<_, _>>()?))
}

/// The step `at` of `case`'s log, which must be of kind `op`.
fn step_of<'a>(case: &'a Json, at: usize, op: &str) -> Result<&'a Json, String> {
    let st = &case["log"][at];
    match st["op"].as_str() == Some(op) {
        true => Ok(st),
        false => Err(format!("step {at} is {}, the README's {op}", st["op"])),
    }
}

/// Each Lean grant's id in the reference's case: by its key where the case
/// names its grants, by its place where it lists them, and, in the walk,
/// g2's four from its log and start (the README's "Grants"). Every grant of
/// the case is named once, and each name's amount and status before the
/// log are the start's.
fn grant_ids(case: &Json, lean: &Json, w0: &World) -> Result<Vec<B32>, String> {
    let grants = lean["input"]["grants"].as_array().ok_or("no input grants")?;
    let names: Vec<&str> = grants.iter().map(|g| s(&g["name"])).collect::<Result<_, _>>()?;
    if names.is_empty() || names.iter().collect::<BTreeSet<_>>().len() != names.len() {
        return Err(format!("the grants' names {names:?}: none, or one twice"));
    }
    // The walk's nine, g2's four among them, as the README names them.
    let walk = ["voteOnly", "mixed", "rep", "pendingVoteOnly", "pendingMixed", "g2b", "g2c", "g2a", "g2dr"];
    if lean["id"] == "ptdhLentCut/walk" && names != walk {
        return Err(format!("the walk's grants {names:?}, the README's {walk:?}"));
    }
    let g2_revoke = |at: usize| -> Result<B32, String> {
        let st = step_of(case, at, "PTDH_REVOKE")?;
        match st["body"]["grantIds"].as_array().map(Vec::as_slice) {
            Some([one]) => b32(one),
            _ => Err(format!("step {at} revokes other than one grant")),
        }
    };
    let mut ids = Vec::new();
    for (i, name) in names.iter().enumerate() {
        let id = match (&case["grants"], *name) {
            (Json::Object(o), n) if o.contains_key(n) => b32(&o[n])?,
            (Json::Array(a), _) => b32(a.get(i).ok_or(format!("grant {i} past the reference's list"))?)?,
            (Json::Null, "one") => b32(&case["grant"])?,
            (_, "g2a") => g2_revoke(15)?,
            (_, "g2b") => g2_revoke(17)?,
            (_, n @ ("g2c" | "g2dr")) => {
                let g2 = b32(&step_of(case, 15, "PTDH_REVOKE")?["principal"])?;
                let at = if n == "g2c" { 1 } else { 3 };
                typed::get_present::<PtdhGrantAt, _>(&w0.s, &keys::ptdh_grant_at(&g2, at), "g2's grant")
                    .map_err(|e| format!("{e:?}"))?
                    .grant_id
            }
            (_, n) => return Err(format!("no grant {n} in the reference's case")),
        };
        ids.push(id);
    }
    match &case["grants"] {
        Json::Object(o) => {
            let named: BTreeSet<&str> = names.iter().copied().filter(|n| !n.starts_with("g2")).collect();
            exactly(
                "the case's grants",
                o.keys().map(String::as_str).collect(),
                &named.into_iter().collect::<Vec<_>>(),
            )?;
        }
        Json::Array(a) if a.len() != names.len() => {
            return Err(format!("{} grants named, the reference lists {}", names.len(), a.len()));
        }
        _ => {}
    }
    for (g, id) in grants.iter().zip(&ids) {
        let rec = present_grant(w0, id)?;
        let want = serde_json::json!([rec.amount, rec.status]);
        compare(
            &format!("grant {}'s amount and status at the start", g["name"]),
            &want,
            &serde_json::json!([g["amount"], g["status"]]),
        )?;
    }
    Ok(ids)
}

/// A `credits` object: exactly the README's names for it, each the CREDIT
/// step it names, of the principal it names.
fn credits(case: &Json, w0: &World, ids: &[B32], id: &str, point: &str, want: &Json) -> Result<(), String> {
    let steps = credit_steps(id, point);
    if steps.is_empty() {
        return Err(format!("credits at {point:?}, where the README names no CREDIT step"));
    }
    exactly(&format!("{point} credits"), keys_of(want)?, &steps.iter().map(|(n, _, _)| *n).collect::<Vec<_>>())?;
    for (name, at, grant) in steps {
        let st = step_of(case, *at, "CREDIT")?;
        if let Some(i) = grant {
            let g = present_grant(w0, &ids[*i])?;
            let who = if name.starts_with('g') { g.grantor } else { g.grantee };
            compare(
                &format!("{point} credit {name}'s principal"),
                &st["principal"],
                &serde_json::json!(chain_tx::hash::hex(&who)),
            )?;
        }
        compare(&format!("{point} credit {name}"), &st["credit"], &want[*name])?;
    }
    Ok(())
}

/// One Lean case against the replay.
fn check(lean: &Json) -> Result<(), String> {
    exactly("a case", keys_of(lean)?, &["expect", "id", "input", "kind"])?;
    if lean["kind"].as_str() != Some("ptdh") {
        return Err(format!("kind {}", lean["kind"]));
    }
    let id = s(&lean["id"])?;
    let (group, name) = id.split_once('/').ok_or("an id")?;
    let case = &file()[group][name];
    let mut w = World::new(case)?;
    let w0 = World::new(case)?;
    let ids = grant_ids(case, lean, &w0)?;
    let g = present_grant(&w0, &ids[0])?.grantor;
    let expect = &lean["expect"];
    exactly(id, keys_of(expect)?, fields(id)?)?;
    let points = points(id);
    let log = case["log"].as_array().ok_or("a log")?;
    for p in &points {
        exactly(&format!("{id} {}", p.name), keys_of(&expect[p.name])?, p.fields)?;
        // Every point is reached, over grants the case names.
        if p.step >= log.len() || p.grants.end > ids.len() {
            return Err(format!(
                "{} at step {} over grants {:?}, past the log or the grants",
                p.name, p.step, p.grants
            ));
        }
    }
    let notes: &[Json] = match expect.get("notes") {
        Some(n) => n.as_array().ok_or("notes, not a list")?,
        None => &[],
    };
    let mut notes = notes.iter();
    for (i, st) in log.iter().enumerate() {
        step(&mut w, st).map_err(|e| format!("step {i}: {e}"))?;
        let results: Vec<&str> = ["amount", "amounts", "credit"].into_iter().filter(|k| st.get(*k).is_some()).collect();
        // Each note of the reference's with results is the Lean vectors'
        // next, with the same fields, where the case lists notes.
        if expect.get("notes").is_some() && st["op"] == "NOTE" && !results.is_empty() {
            let want = notes.next().ok_or(format!("step {i}: a note the Lean vectors don't list"))?;
            exactly(&format!("the note at step {i}"), keys_of(want)?, &results)?;
            if let Some(a) = want.get("amounts") {
                compare(&format!("step {i} amounts"), &listed(&w, &ids, false)?, a)?;
            }
            if let Some(a) = want.get("amount") {
                compare(&format!("step {i} amount"), &grant_at(&w, &ids[0])?.0[0], a)?;
            }
            if let Some(c) = want.get("credit") {
                let before = step_of(case, i.checked_sub(1).ok_or("a note's credit at step 0")?, "CREDIT")?;
                compare(&format!("step {i} credit"), &before["credit"], c)?;
            }
        }
        for p in points.iter().filter(|p| p.step == i) {
            step_of(case, i, p.op)?;
            let want = &expect[p.name];
            let at = &ids[p.grants.clone()];
            compare(&format!("{} amounts", p.name), &listed(&w, at, false)?, &want["amounts"])?;
            if let Some(v) = want.get("votesEnded") {
                compare(&format!("{} votesEnded", p.name), &listed(&w, at, true)?, v)?;
            }
            if let Some(c) = want.get("credits") {
                credits(case, &w0, &ids, id, p.name, c)?;
            }
        }
    }
    if notes.next().is_some() {
        return Err("a Lean note the reference's log doesn't reach".into());
    }
    if let Some(a) = expect.get("amounts") {
        compare("amounts", &listed(&w, &ids, false)?, a)?;
    }
    if let Some(c) = expect.get("credits") {
        credits(case, &w0, &ids, id, "", c)?;
    }
    let h =
        typed::get::<PtdhHolder, _>(&w.s, &keys::ptdh_holder(holder::PRINCIPAL, &g)).map_err(|e| format!("{e:?}"))?;
    for (field, got) in [("decPeak", h.dec_peak), ("outRep", h.out_rep), ("outNic", h.out_nic), ("outA", h.out_a)] {
        if let Some(want) = expect.get(field) {
            compare(field, &serde_json::json!(got), want)?;
        }
    }
    Ok(())
}

/// The repository's root, where the Lean branch puts `vectors/sm/ptdh` and
/// the generator that writes it.
fn root() -> PathBuf {
    PathBuf::from(format!("{}/../..", env!("CARGO_MANIFEST_DIR")))
}

/// The cross-check over the Lean files in `dir`: `None` where neither the
/// folder nor its generator (`generator`) is in the tree, else the cases
/// checked. Where either is, the folder must hold exactly `CASES`' files,
/// besides its README, each exactly its cases, and every case must agree.
fn cross_check(dir: &Path, generator: &Path) -> Result<Option<usize>, String> {
    if !dir.is_dir() {
        return match generator.exists() {
            true => Err(format!("{} is in the tree, so {} must be", generator.display(), dir.display())),
            false => Ok(None),
        };
    }
    let mut on_disk: Vec<String> = std::fs::read_dir(dir)
        .map_err(|e| format!("{}: {e}", dir.display()))?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    on_disk.retain(|f| f != "README.md");
    on_disk.sort();
    let mut want: Vec<String> = CASES.iter().map(|(f, _)| f.to_string()).collect();
    want.sort();
    if on_disk != want {
        return Err(format!("{} holds {on_disk:?}, the check reads {want:?}", dir.display()));
    }
    let mut differ = Vec::new();
    let mut ran = 0;
    for (f, ids) in CASES {
        let path = dir.join(f);
        let text = std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let v: Json = serde_json::from_str(&text).map_err(|e| format!("{f}: {e}"))?;
        if (v["format"].as_str(), v["machine"].as_str()) != (Some("6529-sm-vectors/1"), Some("ptdh")) {
            return Err(format!("{f}: not a ptdh file of 6529-sm-vectors/1"));
        }
        let cases = v["cases"].as_array().ok_or(format!("{f}: no cases"))?;
        let got: Vec<&str> = cases.iter().map(|c| c["id"].as_str().unwrap_or("?")).collect();
        if got != ids {
            return Err(format!("{f} holds {got:?}, not {ids:?}"));
        }
        for lean in cases {
            ran += 1;
            if let Err(e) = check(lean) {
                differ.push(format!("{}: {e}", lean["id"]));
            }
        }
    }
    match differ.is_empty() {
        true => Ok(Some(ran)),
        false => Err(format!("{} differ:\n{}", differ.len(), differ.join("\n"))),
    }
}

#[test]
fn the_lean_vectors_agree() {
    let (dir, generator) = (root().join("vectors/sm/ptdh"), root().join("lean/validator/Oracle/Ptdh.lean"));
    match cross_check(&dir, &generator) {
        // libtest keeps a passing test's printed lines; a write to stderr's
        // handle shows the skip in every run's log.
        Ok(None) => {
            use std::io::Write;
            let _ =
                writeln!(std::io::stderr(), "skipped: no {} or {} in this tree", dir.display(), generator.display());
        }
        Ok(Some(_)) => {}
        Err(e) => panic!("{e}"),
    }
}

/// A temporary folder, removed when dropped, a failing test's included.
struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Where the folder or its generator is, a missing file, a renamed case or
/// a file the check doesn't read each fail; with neither, nothing is read.
#[test]
fn a_missing_lean_file_or_case_fails() {
    let t = TempDir(std::env::temp_dir().join(format!("ptdh-lean-check-{}", std::process::id())));
    let dir = t.0.join("vectors");
    let generator = t.0.join("Ptdh.lean");
    assert_eq!(cross_check(&dir, &generator), Ok(None), "neither: nothing to check");
    std::fs::create_dir_all(&t.0).unwrap();
    std::fs::write(&generator, "").unwrap();
    assert!(cross_check(&dir, &generator).unwrap_err().contains("must be"), "the generator without its folder");
    std::fs::create_dir_all(&dir).unwrap();
    assert!(cross_check(&dir, &generator).unwrap_err().contains("holds []"), "a missing file");
    let mut ids: Vec<String> = CASES[0].1.iter().map(|s| s.to_string()).collect();
    ids[2] = "ptdhCuts/renamed".into();
    let cases: Vec<Json> = ids.iter().map(|id| serde_json::json!({ "id": id })).collect();
    let body = serde_json::json!({ "format": "6529-sm-vectors/1", "machine": "ptdh", "cases": cases });
    std::fs::write(dir.join("cuts.json"), body.to_string()).unwrap();
    std::fs::write(dir.join("lentCut.json"), body.to_string()).unwrap();
    assert!(cross_check(&dir, &generator).unwrap_err().contains("ptdhCuts/renamed"), "a renamed case");
    std::fs::write(dir.join("more.json"), "{}").unwrap();
    assert!(cross_check(&dir, &generator).unwrap_err().contains("more.json"), "a file the check doesn't read");
}

/// Lean-format cases built from the reference's own fields: its grants as
/// the start holds them, and the results it states (a case's amounts,
/// credits, decPeak and outRep, and its notes' results).
fn from_reference(id: &str, names: &[&str]) -> Json {
    let (group, name) = id.split_once('/').unwrap();
    let case = &file()[group][name];
    let w0 = World::new(case).unwrap();
    let ids: Vec<B32> = match &case["grants"] {
        Json::Object(o) => names.iter().map(|n| b32(&o[*n]).unwrap()).collect(),
        Json::Array(a) => a.iter().map(|g| b32(g).unwrap()).collect(),
        _ => vec![b32(&case["grant"]).unwrap()],
    };
    let grants: Vec<Json> = names
        .iter()
        .zip(&ids)
        .map(|(n, id)| {
            let g = present_grant(&w0, id).unwrap();
            serde_json::json!({ "name": n, "amount": g.amount, "status": g.status })
        })
        .collect();
    let mut expect = serde_json::Map::new();
    for f in fields(id).unwrap() {
        match *f {
            "notes" => {
                let notes: Vec<Json> = case["log"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .filter(|st| st["op"] == "NOTE")
                    .filter_map(|st| {
                        let o: serde_json::Map<String, Json> = ["amount", "amounts", "credit"]
                            .into_iter()
                            .filter_map(|k| st.get(k).map(|v| (k.to_string(), v.clone())))
                            .collect();
                        (!o.is_empty()).then_some(Json::Object(o))
                    })
                    .collect();
                expect.insert("notes".into(), Json::Array(notes));
            }
            f => {
                expect.insert(f.into(), case[f].clone());
            }
        }
    }
    serde_json::json!({ "id": id, "kind": "ptdh", "input": { "grants": grants }, "expect": expect })
}

/// `check` on every tree: cases built from the reference's own fields
/// agree, and each fault the Lean files could carry fails: a wrong value,
/// a field added or missing, an empty expect, a note added or missing, and
/// a grant named wrong.
#[test]
fn the_check_on_the_references_own_fields() {
    let built = [
        from_reference("ptdhCuts/ownersCase", &["A", "B"]),
        from_reference("ptdhCuts/deepest", &["x", "y", "z"]),
        from_reference("ptdhCuts/unlimited", &["u", "d1", "d2"]),
        from_reference("ptdhCuts/daily", &["one"]),
        from_reference("ptdhCuts/budgetDeeper", &["u", "r", "mx"]),
        from_reference("ptdhCuts/deletions", &["0", "1", "2", "3", "4"]),
    ];
    for c in &built {
        assert_eq!(check(c), Ok(()), "{}", c["id"]);
    }
    let faulty = |c: &Json, f: &dyn Fn(&mut Json)| {
        let mut c = c.clone();
        f(&mut c);
        check(&c)
    };
    let owners = &built[0];
    let daily = &built[3];
    assert!(faulty(owners, &|c| c["expect"]["amounts"][0][0] = Json::from(1)).is_err(), "a wrong value");
    assert!(faulty(owners, &|c| c["expect"]["credits"]["gA"] = Json::from(1)).is_err(), "a wrong credit");
    assert!(faulty(owners, &|c| c["expect"]["more"] = Json::from(1)).is_err(), "a field added");
    assert!(faulty(owners, &|c| c["expect"]["credits"]["eC"] = Json::from(1)).is_err(), "a credit added");
    assert!(faulty(owners, &|c| drop(c["expect"].as_object_mut().unwrap().remove("credits"))).is_err(), "missing");
    assert!(faulty(owners, &|c| c["expect"] = serde_json::json!({})).is_err(), "an empty expect");
    assert!(faulty(owners, &|c| c["input"]["grants"][0]["name"] = Json::from("B")).is_err(), "a grant named wrong");
    assert!(faulty(owners, &|c| c["input"]["grants"][0]["amount"] = Json::from(1)).is_err(), "a grant's amount");
    assert!(faulty(owners, &|c| c["kind"] = Json::from("other")).is_err(), "another kind");
    assert!(faulty(daily, &|c| c["expect"]["notes"].as_array_mut().unwrap().push(serde_json::json!({}))).is_err());
    assert!(faulty(daily, &|c| drop(c["expect"]["notes"].as_array_mut().unwrap().pop())).is_err(), "a note missing");
    assert!(
        faulty(daily, &|c| drop(c["expect"]["notes"][0].as_object_mut().unwrap().remove("credit"))).is_err(),
        "a note's field missing"
    );
    assert!(faulty(daily, &|c| c["expect"]["notes"][1]["amount"] = Json::from(1)).is_err(), "a note's value");
}
