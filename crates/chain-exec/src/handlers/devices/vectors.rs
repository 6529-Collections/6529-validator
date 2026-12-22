//! Messaging devices' stateful vectors (P61 "Messaging devices and records",
//! rule version 18, proposed; `vectors-rv15.json`, the reference's
//! `vectors_rv15.py`; the fixture manifest pins the copy in chain-tx's
//! `vectors/spec` and names its spec commit), replayed through the
//! validator's own code: chain-tx's step 5 (`envelope::check_header`) and
//! step 6 (`Op::check`), this crate's step 9 signer resolution
//! (`signer::resolve`), the handlers (`handlers::run`), the queue's items
//! (`items`) and their costs. The stateless vectors are chain-tx's
//! `tests/mls_devices_vectors.rs`.
//!
//! - `devices`: each case in order on one state from the section's
//!   `start`, comparing its stage, code and detail, its opWork when the
//!   handler ran, the records it changed (key, value before and after) and
//!   their new state bytes.
//! - `keyEnds`: CAPABILITY_GRANT of an ACTIVE key (0x2204);
//!   CAPABILITY_REVOKE under a rule set without devices, on a copy, and
//!   with devices, by the wallet and by the key itself; the key enrolled
//!   again; NAMESPACE_CLEANUP and GRANT_END in time order, each with its
//!   cost from the system budget; and a merge (1.32): bob's key kb holds a
//!   device record, bob is MERGING into ann, and MERGE_WORK's step 3
//!   revokes kb's grant and deletes the record (`bindings::merge`). A
//!   step's changes are compared before and after.
//! - `signers`: step 9 for the device cases step 5 and step 6 pass, the
//!   passkey wallets' (keyType 6) among them.
//! - `largestSet`: MlsDevice's largest value and record.
//! - `prices.mergeGrantUnit`: MERGE_WORK's step 3 unit, 3,000 and 15,700,
//!   19,400 with devices.
//!
//! The file's records (`records`, and the signer cases of RECORD_APPEND)
//! are not replayed: their numbers stay reserved until a rule version
//! opens records, and step 1 refuses them.
//!
//! Each case that runs on state gives its block time (`now`), and each
//! transaction its txId, keyId and authRef, and a CAPABILITY_GRANT's or
//! CAPABILITY_REVOKE's body; each queue item its kind, objectRef and data:
//! the replay reads nothing beyond the file.

use std::collections::BTreeMap;

use chain_state::queue::Item;
use chain_state::records;
use chain_state::state::{Diff, StateView, StateWrite};
use chain_state::{keys, Overlay, State};
use chain_tx::codes::Reject;
use chain_tx::envelope::{check_header, SignedTx};
use chain_tx::hash::{unhex, unhex32, B32, ZERO32};
use chain_tx::header::{SigEntry, TxHeader};
use chain_tx::ids;
use chain_tx::ops::{code, Op};
use chain_tx::rules::Rules;
use chain_tx::schema::{registry, Reader};
use serde_json::Value as Json;

use crate::bindings::{merge, MergeUnit};
use crate::error::Fail;
use crate::handlers::testkit::{admitted, NO_ORDINAL, NO_TDH};
use crate::handlers::{run, Cx};
use crate::items::{self, ItemCosts};
use crate::meter::Meter;
use crate::numbers;
use crate::params::{Block, Params};
use crate::signer::{self, Signer};
use crate::typed::{self, AddressBinding, BoundAt, MergeWork, MlsDevice, Principal, SessionKey};
use crate::work;

/// The reference's block height.
const HEIGHT: u64 = 2_000;

fn file() -> &'static Json {
    static FILE: std::sync::OnceLock<Json> = std::sync::OnceLock::new();
    FILE.get_or_init(|| {
        let path = format!("{}/../chain-tx/vectors/spec/vectors-rv15.json", env!("CARGO_MANIFEST_DIR"));
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    })
}

fn s(j: &Json) -> &str {
    j.as_str().unwrap_or_else(|| panic!("not a string: {j}"))
}

fn u(j: &Json) -> u64 {
    j.as_u64().unwrap_or_else(|| panic!("not a u64: {j}"))
}

fn bytes(j: &Json) -> Vec<u8> {
    unhex(s(j)).unwrap_or_else(|| panic!("not hex: {j}"))
}

fn b32(j: &Json) -> B32 {
    unhex32(s(j)).unwrap_or_else(|| panic!("not 32 bytes: {j}"))
}

fn hex16(j: &Json) -> u16 {
    u16::from_str_radix(&s(j)[2..], 16).unwrap()
}

/// A result `[code, detail]`, detail `field << 16 | item`.
fn result(j: &Json) -> Result<(), Reject> {
    match (u(&j[0]) as u16, u(&j[1]) as u32) {
        (0, _) => Ok(()),
        (code, detail) => Err(Reject { code, detail }),
    }
}

/// The vectors' rule set: rule version 6's values with `$fake6529` the
/// currency (the pTDH row), with messaging devices opened over it
/// (`mls_devices::opened`) or without them.
fn params(devices: bool) -> Params {
    let mut r = Rules::ptdh_preview(ids::NETWORK_ID_VALIDATOR_2);
    r.currency_asset = ids::asset_fake6529();
    match devices {
        true => Params::new(chain_tx::mls_devices::opened(r)),
        false => Params::new(r),
    }
}

/// A decoded body of `op`.
fn body(op: u16, j: &Json) -> Op {
    let raw = bytes(j);
    let name = format!("{}Body", registry().primary_type(op, 1).unwrap());
    let mut r = Reader::new(&raw);
    let v = registry().decode_body(&name, &mut r).unwrap();
    r.finish().unwrap();
    Op::from_value(op, &v).unwrap()
}

/// A transaction's header as the case gives it: its principal, its signer
/// (a wallet, keyType 1, or a session key, keyType 2), keyId and authRef
/// (zero when the case gives none, as a grant's does), valid at step 5.
fn header(case: &Json) -> TxHeader {
    let key_type = match s(&case["signer"]) {
        "wallet" => 1,
        _ => 2,
    };
    let auth_ref = case.get("authRef").map_or(ZERO32, b32);
    TxHeader { principal: b32(&case["principal"]), key_type, key_id: b32(&case["keyId"]), auth_ref, ..base() }
}

/// A changed record as the vectors give it: key, value before, value
/// after.
type Change = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>);

fn changes_of(j: &Json) -> Vec<Change> {
    let opt = |x: &Json| if x.is_null() { None } else { Some(bytes(x)) };
    let mut out: Vec<Change> = j
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            let key = bytes(&c[1]);
            let fam = keys::family_of(&key).and_then(|f| records::family(f).ok()).map(|d| d.name);
            assert_eq!(fam, Some(s(&c[0])), "the family of {}", s(&c[1]));
            (key, opt(&c[2]), opt(&c[3]))
        })
        .collect();
    out.sort();
    out
}

/// One section's state, and what it knows of its session keys.
struct World {
    s: State,
    /// Each grant's key.
    keys: BTreeMap<B32, B32>,
    /// The session keys' grants by name (`devices.grants`).
    grants: BTreeMap<String, B32>,
}

impl World {
    fn new(start: &Json) -> World {
        let mut state = State::new();
        for r in start.as_array().unwrap() {
            state.set(&bytes(&r[1]), bytes(&r[2])).unwrap();
        }
        let mut w = World { s: state, keys: BTreeMap::new(), grants: BTreeMap::new() };
        for r in start.as_array().unwrap() {
            let key = bytes(&r[1]);
            if s(&r[0]) == "SessionKey" {
                let k = typed::get::<SessionKey, _>(&w.s, &key).unwrap();
                w.keys.insert(k.grant_id, key[34..66].try_into().unwrap());
            }
        }
        for (k, g) in file()["devices"]["grants"].as_object().unwrap() {
            w.grants.insert(k.clone(), b32(g));
        }
        w
    }

    /// Binds wallet address `a` to `p` as its next wallet, as the
    /// reference's `bind_wallet` does (via 8).
    fn bind(&mut self, p: &B32, a: [u8; 20]) {
        let mut pr = typed::get::<Principal, _>(&self.s, &keys::principal(p)).unwrap();
        let n = pr.wallets;
        pr.wallets += 1;
        typed::put(&mut self.s, &keys::principal(p), &pr).unwrap();
        typed::put(&mut self.s, &keys::bound_at(p, n), &BoundAt { address: a }).unwrap();
        let b = AddressBinding { principal_id: *p, via: 8, index: n, ..AddressBinding::default() };
        typed::put(&mut self.s, &keys::address_binding(&a), &b).unwrap();
    }

    /// The writes of `diff` that change a record, against this state.
    fn changed(&self, diff: &Diff) -> Vec<Change> {
        let mut out: Vec<Change> = diff
            .iter()
            .filter_map(|(k, after)| {
                let before = self.s.get(k).unwrap();
                (before != *after).then(|| (k.clone(), before, after.clone()))
            })
            .collect();
        out.sort();
        out
    }

    /// Runs one transaction case (steps 5, 6, 9 and the handler) at its
    /// block time, keeps its writes when it applies, and checks every field
    /// the case gives.
    fn tx(&mut self, case: &Json, p: &Params) -> Result<(), String> {
        let name = s(&case["name"]);
        let op = body(hex16(&case["op"]), &case["body"]);
        let h = header(case);
        let id = b32(&case["txId"]);
        let block = Block { height: HEIGHT, time_ms: u(&case["now"]) };
        let meter = Meter::unlimited();
        let mut o = Overlay::new(&self.s);
        let mut ran = false;
        let (stage, got) = if let Err(e) = step5(&h, &op, p) {
            ("step 5", Err(e))
        } else if let Err(e) = op.check(&h, &p.rules) {
            ("step 6", Err(e))
        } else {
            match signer::resolve(&self.s, &admitted(&h, &op), block.time_ms) {
                Err(Fail::Rule(e)) => ("step 9", Err(e)),
                Err(Fail::Stop(e)) => return Err(format!("{name}: step 9 stopped: {e}")),
                Ok(signer) => {
                    ran = true;
                    match run(&mut o, &cx(&h, &id, &signer, &block, p, &meter), &op) {
                        Ok(()) => ("applied", Ok(())),
                        Err(Fail::Rule(e)) => ("handler", Err(e)),
                        Err(Fail::Stop(e)) => return Err(format!("{name}: the handler stopped: {e}")),
                    }
                }
            }
        };
        let want = result(&case["result"]);
        if (stage, got) != (s(&case["stage"]), want) {
            return Err(format!("{name}: {stage} {got:?}, the vectors {} {want:?}", s(&case["stage"])));
        }
        match case.get("opWork") {
            Some(w) if ran => {
                let op_work = chain_tx::work::base_op_work_in(op.code(), &p.rules).unwrap() + meter.op_work();
                if op_work != u(w) {
                    return Err(format!("{name}: opWork {op_work}, the vectors {w}"));
                }
            }
            None if !ran => {}
            _ => return Err(format!("{name}: the handler ran {ran}, the vectors' opWork {:?}", case.get("opWork"))),
        }
        // A refused or failed case writes nothing.
        let diff = o.into_diff();
        let diff = if got.is_ok() { diff } else { Diff::new() };
        let (ours, theirs) = (self.changed(&diff), changes_of(&case["changes"]));
        if ours != theirs {
            return Err(format!("{name}: {} records changed, the vectors {}: {ours:02x?}", ours.len(), theirs.len()));
        }
        let nsb = work::new_state_bytes(&self.s, &diff).unwrap();
        if nsb != u(&case["newStateBytes"]) {
            return Err(format!("{name}: newStateBytes {nsb}, the vectors {}", case["newStateBytes"]));
        }
        self.s.apply(&diff).unwrap();
        Ok(())
    }

    /// Runs a step that writes through `f`, then checks its changes;
    /// `keep` applies them.
    fn step(
        &mut self,
        name: &str,
        theirs: &Json,
        keep: bool,
        f: impl FnOnce(&mut dyn StateWrite) -> Result<(), Fail>,
    ) -> Result<(), String> {
        let mut o = Overlay::new(&self.s);
        f(&mut o).map_err(|e| format!("{name}: {e:?}"))?;
        let diff = o.into_diff();
        let (ours, theirs) = (self.changed(&diff), changes_of(theirs));
        if ours != theirs {
            return Err(format!("{name}: {} records changed, the vectors {}: {ours:02x?}", ours.len(), theirs.len()));
        }
        if keep {
            self.s.apply(&diff).unwrap();
        }
        Ok(())
    }
}

/// A header's fields that step 5 reads beyond the signer's, valid under
/// the vectors' rule set.
fn base() -> TxHeader {
    let r = params(true);
    TxHeader {
        rule_version: r.version,
        not_before: 1,
        expires_at: 2,
        fee_mode: r.fee_modes[0],
        max_work: 1_000_000,
        ..TxHeader::default()
    }
}

/// Step 5's header rules for `op` under `p`.
fn step5(h: &TxHeader, op: &Op, p: &Params) -> Result<(), Reject> {
    let tx = SignedTx {
        network_id: p.network_id,
        header: h.clone(),
        op_type: op.code(),
        op_version: 1,
        body: op.to_value(),
        signatures: vec![SigEntry { role: 0, key_type: h.key_type, sig: vec![], proof: vec![] }],
    };
    check_header(&tx, &p.rules)
}

fn cx<'a>(
    h: &'a TxHeader,
    id: &'a B32,
    signer: &'a Signer,
    block: &'a Block,
    p: &'a Params,
    meter: &'a Meter,
) -> Cx<'a> {
    Cx {
        header: h,
        tx_id: id,
        signer,
        block,
        params: p,
        tdh: &NO_TDH,
        rosters: &crate::consensus::NoRosters,
        meter,
        fee: None,
        entry_ordinal: &NO_ORDINAL,
        cosigners: &[],
        signer_key: None,
        signed: &[],
    }
}

/// `devices`: its cases in order on one state; each failure is reported.
/// Four are at the version's top, k5's record from the start: the set that
/// writes version 2^32 - 1; the next, refused 0x1008, field 7, with nothing
/// written (check 5); one naming 2^32 - 1 for another record, refused
/// 0x1001 at check 3 first; and k5's own with another `mlsSigKey`, refused
/// 0x2232 at check 4 first.
#[test]
fn devices() {
    let v = &file()["devices"];
    let mut w = World::new(&v["start"]);
    let p = params(true);
    let cases = v["cases"].as_array().unwrap();
    let failed: Vec<String> = cases.iter().filter_map(|c| w.tx(c, &p).err()).collect();
    assert!(failed.is_empty(), "{} of {} cases differ:\n{}", failed.len(), cases.len(), failed.join("\n"));
    assert_eq!(cases.len(), 26);
}

/// `signers`: step 9's signer resolution for the device cases steps 5 and 6
/// pass (chain-tx's `mls_devices_vectors.rs` checks those), at each case's
/// time on `devices.start`'s state, where each key's grant is as the
/// reference's setup makes it. A passkey wallet's case (keyType 6, its
/// `keyAddress` given) has its wallet bound as the reference binds it:
/// ann's to p, bob's to the start's other principal. RECORD_APPEND's cases
/// are not ours.
#[test]
fn signers() {
    let v = file();
    let start = &v["devices"]["start"];
    let mut w = World::new(start);
    let principals: Vec<B32> = start
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| s(&r[0]) == "Principal")
        .map(|r| bytes(&r[1])[2..34].try_into().unwrap())
        .collect();
    let (mut n, mut records) = (0, 0);
    for c in v["signers"].as_array().unwrap() {
        let name = s(&c["name"]);
        let op_type = hex16(&c["op"]);
        if !matches!(op_type, code::MLS_DEVICE_SET | code::MLS_DEVICE_REMOVE) {
            records += 1;
            continue;
        }
        if s(&c["stage"]) == "step 5" {
            continue;
        }
        let hj = &c["header"];
        let h = TxHeader {
            principal: b32(&hj["principal"]),
            key_type: u(&hj["keyType"]) as u8,
            key_id: b32(&hj["keyId"]),
            auth_ref: b32(&hj["authRef"]),
            ..base()
        };
        if let Some(a) = c.get("keyAddress") {
            let a: [u8; 20] = bytes(a).try_into().unwrap();
            let owner = match name.contains("bob's") {
                true => *principals.iter().find(|p| **p != h.principal).unwrap(),
                false => h.principal,
            };
            w.bind(&owner, a);
        }
        let key_id = if h.is_session_key() { h.key_id } else { w.keys[&w.grants["k1"]] };
        let op = match op_type {
            code::MLS_DEVICE_REMOVE => {
                Op::MlsDeviceRemove(chain_tx::mls_devices::MlsDeviceRemove { key_id, expected_version: 1 })
            }
            _ => Op::MlsDeviceSet(chain_tx::mls_devices::MlsDeviceSet {
                key_id,
                expected_version: 1,
                ..chain_tx::mls_devices::MlsDeviceSet::default()
            }),
        };
        let got = signer::resolve(&w.s, &admitted(&h, &op), u(&c["now"])).map(|_| ());
        assert_eq!(got, result(&c["result"]).map_err(Fail::Rule), "{name}");
        n += 1;
    }
    assert_eq!((n, records), (8, 5));
}

/// `largestSet`'s device figures from the record itself: MlsDevice at its
/// CE maxima, its value's bytes and its size, key, value and 64 (5.4).
#[test]
fn largest_record() {
    let l = &file()["largestSet"];
    let mut st = State::new();
    let dk = keys::mls_device(&[0x0a; 32], &[0x0b; 32]);
    let device = MlsDevice {
        version: u32::MAX,
        mls_sig_key: [1; 32],
        suites: vec![1, 2, 3, 4],
        last_resort_kp: vec![2; chain_tx::mls_devices::KP_MAX as usize],
        inbox: vec![3; chain_tx::mls_devices::INBOX_MAX as usize],
        expires_at: u64::MAX,
        status: chain_tx::mls_devices::ACTIVE,
    };
    typed::put(&mut st, &dk, &device).unwrap();
    let v = st.get(&dk).unwrap().unwrap();
    let size = (v.len() as u64, chain_tx::work::record_size(&dk, Some(&v)));
    assert_eq!(size, (u(&l["deviceValueMax"]), u(&l["deviceRecordMax"])));
    assert_eq!(size, (chain_tx::mls_devices::VALUE_MAX_BYTES, chain_tx::mls_devices::RECORD_MAX_BYTES));
}

/// `prices.mergeGrantUnit`: MERGE_WORK's step 3 unit (1.32), 3,000 for a
/// GRANT number's read and 15,700 when it revokes; with devices one
/// MlsDevice read more, 19,400 (`merge::unit_in`).
#[test]
fn merge_grant_unit_prices() {
    let m = &file()["prices"]["mergeGrantUnit"];
    let read = params(true).rules.prices().read();
    assert_eq!(
        (merge::work::GRANT_READ, merge::work::GRANT_REVOKE, merge::work::GRANT_REVOKE + read),
        (u(&m["read"]), u(&m["revoke"]), u(&m["revokeWithDevices"]))
    );
}

/// One `keyEnds` step that is no device case: a CAPABILITY_GRANT, a
/// CAPABILITY_REVOKE (`work` its opWork, under a rule set without devices
/// where `devices` is false, its writes then not kept), a queue item
/// (`work` its cost from the system budget), the merge's start or its step
/// 3 unit, at the step's time.
fn key_end(w: &mut World, st: &Json, with: &Params, without: &Params) -> Result<(), String> {
    let name = s(&st["name"]);
    let now = u(&st["now"]);
    let block = Block { height: HEIGHT, time_ms: now };
    if let Some(mu) = st.get("mergeUnit") {
        return merge_unit(w, st, mu, with);
    }
    if st.get("note").is_some() {
        // The merge's start (1.32's effect 3, IDENTITY_MERGE's), as far as
        // step 3 reads it: the reference sets q's Principal MERGING with
        // its `mergedInto` and no more, a stand-in this replay takes from
        // the file's own writes, then reads back.
        let theirs = changes_of(&st["changes"]);
        for (k, _, after) in &theirs {
            match after {
                Some(v) => w.s.set(k, v.clone()).unwrap(),
                None => w.s.delete(k).unwrap(),
            }
        }
        let q: B32 = theirs[0].0[2..34].try_into().unwrap();
        let pr = typed::get::<Principal, _>(&w.s, &keys::principal(&q)).unwrap();
        return match (theirs.len(), pr.status, u(&st["work"])) {
            (1, Principal::MERGING, 0) => Ok(()),
            got => Err(format!("{name}: {got:?}")),
        };
    }
    if let Some(kind) = st.get("queueItem") {
        let it = Item { kind: hex16(kind), due_time: now, object_ref: b32(&st["objectRef"]), data: bytes(&st["data"]) };
        let got = ItemCosts::of(with).cost(&it);
        if got != u(&st["work"]) {
            return Err(format!("{name}: cost {got}, the vectors {}", st["work"]));
        }
        let (cur, extras, devices) = (with.currency_asset, with.rules.identity_extras, with.rules.devices());
        return w.step(name, &st["changes"], true, |s| Ok(items::run_item_in(s, &it, now, &cur, extras, devices)?));
    }
    let op = body(hex16(&st["op"]), &st["body"]);
    let h = header(st);
    let signer = signer::resolve(&w.s, &admitted(&h, &op), now).map_err(|e| format!("{name}: step 9 {e:?}"))?;
    let m = Meter::unlimited();
    match &op {
        Op::CapabilityGrant(_) => {
            let id = b32(&st["txId"]);
            let mut o = Overlay::new(&w.s);
            let got = run(&mut o, &cx(&h, &id, &signer, &block, with, &m), &op);
            let diff = o.into_diff();
            match st.get("grant") {
                // A grant that applies: its id and the records it changed
                // are the vectors', and its writes stay.
                Some(g) => {
                    let gid = ids::object_id(&id, 0, ids::kind::CAPABILITY);
                    let (ours, theirs) = (w.changed(&diff), changes_of(&st["changes"]));
                    match (got, gid == b32(g), ours == theirs) {
                        (Ok(()), true, true) => {
                            w.s.apply(&diff).unwrap();
                            Ok(())
                        }
                        (got, same, changes) => {
                            Err(format!("{name}: {got:?}, the vectors' grant id {same}, their changes {changes}"))
                        }
                    }
                }
                None if got == result(&st["result"]).map_err(Fail::Rule) => Ok(()),
                None => Err(format!("{name}: {got:?}")),
            }
        }
        Op::CapabilityRevoke(_) => {
            let devices = st.get("devices").is_none_or(|d| d.as_bool() == Some(true));
            let pp = if devices { with } else { without };
            let work = chain_tx::work::base_op_work_in(code::CAPABILITY_REVOKE, &pp.rules);
            if work != Some(u(&st["work"])) {
                return Err(format!("{name}: work {work:?}"));
            }
            w.step(name, &st["changes"], devices, |s| run(s, &cx(&h, &ZERO32, &signer, &block, pp, &m), &op))
        }
        _ => Err(format!("{name}: a step no arm replays")),
    }
}

/// MERGE_WORK's step 3 unit for q's grant (1.32), under the rule set with
/// devices: the caller's MergeWork at step 3, its `next` the grant's GRANT
/// number, is put in the state first, as the reference's caller holds it;
/// the unit's RU, its note and the records it changed are the vectors',
/// MergeWork's own move aside, which the reference leaves to its caller.
fn merge_unit(w: &mut World, st: &Json, mu: &Json, with: &Params) -> Result<(), String> {
    let name = s(&st["name"]);
    let now = u(&st["now"]);
    let (q, p, gid) = (b32(&mu["q"]), b32(&mu["p"]), b32(&mu["grant"]));
    let next = numbers::number_of(&w.s, numbers::kind::GRANT, &q, &gid)
        .unwrap()
        .ok_or(format!("{name}: no GRANT number for the grant"))?;
    let mw = MergeWork { from: q, into: p, day: 0, stage: 3, matter: 0, next };
    typed::put(&mut w.s, &keys::merge_work(), &mw).unwrap();
    let mut o = Overlay::new(&w.s);
    let (cur, seat, devices) = (with.currency_asset, with.rules.validator_seat(), Some(with.rules.prices().read()));
    let got =
        merge::unit_under(&mut o, mw, now, HEIGHT, 0, &cur, seat, devices).map_err(|e| format!("{name}: {e:?}"))?;
    let diff = o.into_diff();
    let mut ours = w.changed(&diff);
    ours.retain(|(k, _, _)| *k != keys::merge_work());
    let want = Some((u(&st["work"]), Some(MergeUnit::Grant { grant: gid, revoked: true })));
    match (got == want, ours == changes_of(&st["changes"])) {
        (true, true) => {
            w.s.apply(&diff).unwrap();
            Ok(())
        }
        (unit, _) => Err(format!("{name}: the unit's RU and note {unit}: {got:?}; changes {ours:02x?}")),
    }
}

/// `keyEnds`, step by step on one state.
#[test]
fn key_ends() {
    let v = &file()["keyEnds"];
    let mut w = World::new(&v["start"]);
    let (with, without) = (params(true), params(false));
    let steps = v["steps"].as_array().unwrap();
    let failed: Vec<String> = steps
        .iter()
        .filter_map(|st| match st.get("case") {
            Some(case) => w.tx(case, &with).err(),
            None => key_end(&mut w, st, &with, &without).err(),
        })
        .collect();
    assert!(failed.is_empty(), "{} of {} steps differ:\n{}", failed.len(), steps.len(), failed.join("\n"));
    assert_eq!(steps.len(), 15);
}
