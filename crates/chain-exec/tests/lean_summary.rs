//! Replays the Lean summary model's vectors (a byte copy of the Lean
//! lane's `vectors/sm/summary/summary.json`, format `6529-sm-vectors/1`,
//! machine `summary`, version 2, 49 cases, the reference,
//! SHA-256 `SUMMARY_SHA256`, written from the model)
//! through `chain_exec::consensus::invariant::check`, 8.1's invariant on
//! the records the roster fix reads. The file's README gives the replay:
//! - each case's state is built from its records with chain-exec's typed
//!   writes: `state`, or `before` and `after` for a step;
//! - `check` must accept a state the case says holds, and refuse one it
//!   says breaks a rule with exactly that rule's text, after the
//!   `8.1's invariant: ` prefix;
//! - a step's `before` holds, and `expect` is the verdict on its `after`.
//!
//! Two of the steps also run chain-exec's own code on `before` and hold the
//! result to `after` record for record (the two states' roots): `vote`,
//! `votes::raise_last_vote`, whose hook writes the entry's `lastVoteMs` and,
//! while a pass runs, 8.1's renewal rule clears the entry's own LapseBits
//! mark (move 4's X3); and `fixMarks`, the fix's `lapse::mark` over the
//! entries whose lease has ended at the step's lease time. The other steps
//! (AUTH items, the bar, merge step 3, the sweep's removal, the inputs'
//! writes) take signed items or whole blocks, so their verdicts alone are
//! held here; spec_worlds and spec_entries run those paths.
//!
//! Assumption: the file's Principal records carry no fields, and a record
//! whose fields are all zero is not stored (4.1), so each is written as a
//! live one: a `principal` word as SHARED_CREATE writes it (SHARED, ACTIVE,
//! created at height 1), the case the file's principal step models, and a
//! `boundAt` principal the `principal` list leaves out as an ACTIVE
//! PERSON. A `boundAt` principal's Principal record has `wallets` set to
//! its BoundAt entries' count, the list's length in chain-exec's state
//! (`bindings::bound_wallets`); the model keeps the length with the
//! entries. 8.1's invariant reads of a Principal record only whether it
//! exists (an address account's flags) and that length.

mod common;

use chain_exec::typed::{
    self, AccountKeys, AddressBinding, BlsKey, BoundAt, CandidateAt, Incident, KeyAuth, KeyAuthAt, LapseBits,
    LapseSweep, NamedKey, Principal, RosterScan, ValidatorAuth,
};
use chain_state::{keys, State};
use chain_tx::hash::{unhex, unhex32, B32};
use serde_json::Value as Json;

/// The Lean lane's file.
const SUMMARY_SHA256: &str = "0ec6fcb665b18ae9d7131aba630504954782930d89b8165a2fdad76af0495a5f";

fn path() -> String {
    format!("{}/vectors/lean/summary.json", env!("CARGO_MANIFEST_DIR"))
}

fn vectors() -> Json {
    serde_json::from_str(&common::exact(&std::fs::read_to_string(path()).unwrap())).unwrap()
}

fn n(v: &Json) -> u64 {
    common::int(v) as u64
}

fn b32(v: &Json) -> B32 {
    unhex32(v.as_str().unwrap()).unwrap()
}

fn bytes(v: &Json) -> Vec<u8> {
    unhex(v.as_str().unwrap()).unwrap()
}

fn wallet(v: &Json) -> [u8; 20] {
    bytes(v).try_into().unwrap()
}

fn pubkey(v: &Json) -> BlsKey {
    BlsKey(bytes(v).try_into().unwrap())
}

fn list(v: &Json) -> &[Json] {
    v.as_array().unwrap()
}

/// A case's state, its records written with chain-exec's typed writes as
/// the file's README says.
fn state_of(x: &Json) -> State {
    let mut s = State::new();
    for r in list(&x["validatorAuth"]) {
        let a = b32(&r["account"]);
        let va = ValidatorAuth {
            auth_version: 1,
            auth_day: 0,
            wallet: a[12..].try_into().unwrap(),
            keys: n(&r["keys"]) as u8,
            listed: n(&r["listed"]) as u8,
            candidate_at: n(&r["candidateAt"]) as u32,
            weight: n(&r["weight"]),
            weight_day: 0,
            authorized_ms: n(&r["authorizedMs"]),
            last_vote_ms: n(&r["lastVoteMs"]),
            ..ValidatorAuth::default()
        };
        typed::put(&mut s, &keys::validator_auth(&a), &va).unwrap();
    }
    for r in list(&x["keyAuth"]) {
        let rec = KeyAuth {
            account: b32(&r["account"]),
            pubkey: pubkey(&r["pubkey"]),
            share: n(&r["share"]) as u16,
            status: n(&r["status"]) as u8,
            changed_day: n(&r["changedDay"]) as u32,
            index: n(&r["index"]) as u8,
        };
        typed::put(&mut s, &keys::key_auth(&b32(&r["keyId"])), &rec).unwrap();
    }
    for r in list(&x["keyAuthAt"]) {
        let k = keys::key_auth_at(&b32(&r["account"]), n(&r["i"]) as u8);
        typed::put(&mut s, &k, &KeyAuthAt { key_id: b32(&r["keyId"]) }).unwrap();
    }
    let sc = RosterScan { candidates: n(&x["candidates"]) as u32, ..RosterScan::default() };
    typed::put(&mut s, &keys::roster_scan(), &sc).unwrap();
    for r in list(&x["candidateAt"]) {
        let e = CandidateAt {
            account: b32(&r["account"]),
            weight: n(&r["weight"]),
            keys: n(&r["keys"]) as u8,
            flags: n(&r["flags"]) as u8,
            authorized_ms: n(&r["authorizedMs"]),
            last_vote_ms: n(&r["lastVoteMs"]),
            excluded_until_day: n(&r["excludedUntilDay"]) as u32,
            fence_flip_ms: 0,
        };
        typed::put(&mut s, &keys::candidate_at(n(&r["i"]) as u32), &e).unwrap();
    }
    for r in list(&x["accountKeys"]) {
        let rec = AccountKeys {
            keys: list(&r["keys"])
                .iter()
                .map(|k| NamedKey { pubkey: pubkey(&k["pubkey"]), share: n(&k["share"]) as u16 })
                .collect(),
            wallets: list(&r["wallets"]).iter().map(wallet).collect(),
        };
        typed::put(&mut s, &keys::account_keys(&b32(&r["account"])), &rec).unwrap();
    }
    for r in list(&x["incident"]) {
        let rec = Incident { excluded_until_day: n(&r["excludedUntilDay"]) as u32, ..Incident::default() };
        typed::put(&mut s, &keys::incident(&b32(&r["account"])), &rec).unwrap();
    }
    // A Principal record under each word, its `wallets` the count of its
    // BoundAt entries (the module's Assumption).
    let mut principals: std::collections::BTreeMap<B32, (u8, u8)> =
        list(&x["principal"]).iter().map(|p| (b32(p), (Principal::SHARED, 0))).collect();
    for r in list(&x["boundAt"]) {
        let p = b32(&r["principal"]);
        let ws = list(&r["wallets"]);
        for (i, w) in ws.iter().enumerate() {
            typed::put(&mut s, &keys::bound_at(&p, i as u8), &BoundAt { address: wallet(w) }).unwrap();
        }
        principals.entry(p).or_insert((Principal::PERSON, 0)).1 = ws.len() as u8;
    }
    for (p, (kind, wallets)) in principals {
        let rec = Principal { kind, status: Principal::ACTIVE, created_height: 1, wallets, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&p), &rec).unwrap();
    }
    for r in list(&x["addressBinding"]) {
        let rec = AddressBinding { principal_id: b32(&r["principal"]), ..AddressBinding::default() };
        typed::put(&mut s, &keys::address_binding(&wallet(&r["wallet"])), &rec).unwrap();
    }
    if !x["lapseSweep"].is_null() {
        let sw = LapseSweep { lease_at_ms: n(&x["lapseSweep"]["leaseAtMs"]), next: n(&x["lapseSweep"]["next"]) as u32 };
        typed::put(&mut s, &keys::lapse_sweep(), &sw).unwrap();
    }
    for r in list(&x["lapseBits"]) {
        typed::put(&mut s, &keys::lapse_bits(n(&r["chunk"]) as u32), &LapseBits { bits: bytes(&r["bits"]) }).unwrap();
    }
    s
}

/// `check`'s verdict as the file writes it: holds, or the first rule's
/// text after its `8.1's invariant: ` prefix.
fn verdict(s: &State) -> (bool, Option<String>) {
    match chain_exec::consensus::invariant::check(s) {
        Ok(()) => (true, None),
        Err(chain_exec::error::ExecError::Invariant(why)) => {
            (false, Some(why.strip_prefix("8.1's invariant: ").unwrap_or(why).to_string()))
        }
        Err(e) => panic!("not a verdict: {e:?}"),
    }
}

fn expected(c: &Json) -> (bool, Option<String>) {
    let e = &c["expect"];
    (e["holds"].as_bool().unwrap(), e["rule"].as_str().map(str::to_string))
}

/// The steps chain-exec runs itself, on `before`, to be held to `after`.
fn run_step(s: &mut State, step: &Json) -> bool {
    match step["op"].as_str().unwrap() {
        "vote" => {
            let a = b32(&step["account"]);
            let mut m = chain_exec::consensus::lapse::Renewals::default();
            chain_exec::consensus::votes::raise_last_vote(s, &a, n(&step["lastVoteMs"]), false, &mut m).unwrap();
            true
        }
        "fixMarks" => {
            use chain_exec::consensus::lapse;
            let (at, lease) = (n(&step["leaseAtMs"]), n(&step["leaseMs"]));
            let len = typed::get::<RosterScan, _>(&*s, &keys::roster_scan()).unwrap().candidates;
            let lapsed: Vec<u32> = (0..len)
                .filter(|i| {
                    let e = typed::get::<CandidateAt, _>(&*s, &keys::candidate_at(*i)).unwrap();
                    lapse::ended(e.authorized_ms, e.last_vote_ms, at, lease)
                })
                .collect();
            lapse::mark(s, &lapsed, at, &chain_tx::rules::Rules::with_later_ops([0; 32])).unwrap();
            true
        }
        _ => false,
    }
}

#[test]
fn the_summary_vectors() {
    use sha2::Digest;
    let sum = sha2::Sha256::digest(std::fs::read(path()).unwrap());
    assert_eq!(
        chain_tx::hash::hex(&sum).trim_start_matches("0x"),
        SUMMARY_SHA256,
        "the Lean lane's file, byte for byte"
    );
    let v = vectors();
    assert_eq!((v["format"].as_str(), v["machine"].as_str()), (Some("6529-sm-vectors/1"), Some("summary")));
    assert_eq!(v["version"], 2);
    let cases = list(&v["cases"]);
    assert_eq!(cases.len(), 49);
    let (mut states, mut steps, mut ran, mut refused) = (0, 0, Vec::new(), 0);
    for c in cases {
        let id = c["id"].as_str().unwrap();
        let want = expected(c);
        let got = match c["kind"].as_str().unwrap() {
            "state" => {
                states += 1;
                verdict(&state_of(&c["state"]))
            }
            "step" => {
                steps += 1;
                let mut before = state_of(&c["before"]);
                let after = state_of(&c["after"]);
                assert_eq!(verdict(&before), (true, None), "{id}: its before holds");
                if run_step(&mut before, &c["step"]) {
                    assert_eq!(before.roots(), after.roots(), "{id}: chain-exec's step leaves the case's after");
                    ran.push(id.to_string());
                }
                verdict(&after)
            }
            k => panic!("{id}: a case kind {k}"),
        };
        assert_eq!(got, want, "{id}: check's verdict");
        refused += usize::from(!got.0);
    }
    assert_eq!((states, steps, refused), (17, 32, 25));
    assert_eq!(ran, ["vote/last-vote", "fix/lapse-marks", "vote/renewal-clears", "fix/no-lapse", "fix/lapse-one"]);
    // Every one of the invariant's seventeen rules is broken by a case.
    let rules: std::collections::BTreeSet<&str> = cases.iter().filter_map(|c| c["expect"]["rule"].as_str()).collect();
    assert_eq!(rules.len(), 17);
}
