//! The Lean lane's rule version 1 exec cases (`v1exec.json`, kind
//! `v1Exec`, format `6529-ledger-vectors/1`), replayed block by block
//! through this crate's own steps, in the order the chain runs a block
//! (the file's README section, "The block's order"):
//! 1. the settle's part: each day's first slot's day boundary
//!    (`slot::day_start`) and each slot's committee weight
//!    (`awards::slot_weight`), then `settle::step` on the op's `budget`,
//!    its own metering checked to run exactly the op's `units`, and the
//!    best-effort walk (`off_roster::Walk`) on what the walk's chunks left
//!    of the budget, checked to run exactly the op's `offUnits`;
//! 2. the transactions (`transactions`): BALANCE_TRANSFERs that 6.3
//!    charges on the file's `txBytes` and `ruUsed`, which the README says
//!    are the file's own figures, not a signed transfer's (a signed
//!    transfer's whole path is v1Log's, `v1_log.rs`); only that size and
//!    metering are the file's, the fee, the reservation, the handler, the
//!    charge, FEE_POOL and the tip chain-exec's own;
//! 3. the block's end, `awards::block_end`, with the op's proposer and
//!    votes;
//! 4. the op's `authorizationChanges`, after the block's end, which the
//!    next block's units read (`settle::Names`).
//!
//! The two budgets, each where chain-exec's block keeps it: the op's
//! `budget` (rule version 1's 2,000,000 RU, or less where a case narrows
//! it) is the system work of step 1 alone, `settle::step`'s chunks and
//! then the best-effort walk in what they left of it, under its
//! offRosterWorkBps share; the transactions' RU is the TXS section's,
//! never taken from it: each transaction's `maxWork` against the block's
//! RU so far (`fees::block_budget`), and the stand-in's `ruUsed` within
//! its `maxWork`. A block's system work runs before its sections, so no
//! transaction's work reaches the settle's budget in chain-exec either.
//!
//! After each block every family the block's `expect` names, in `post` or
//! in `bookkeeping`, is compared whole with chain-exec's state, through
//! chain-state's own record schema (`records::families`), and every other
//! family of the file is unchanged. A mismatch in `post` (the models'
//! values) is reported apart from one in `bookkeeping` (the oracle's
//! records no model holds), and every mismatch line carries its value's
//! origin from the case's `sources`: `[models]`, `[oracle]` (the oracle's
//! own code: `start`, `walkDays`, `finished`, `enrolls`), `[bookkeeping]`,
//! or `[replay]` for the replay's own checks (the rule values, the clock,
//! keyBuckets, the pending records, the families a block leaves alone, a
//! block that stops). Each line is labelled where it is made, by the
//! value it is about; a value `sources` gives no origin is labelled
//! `[no origin]`, and the missing origin is a shape line. The days of
//! each walk a block starts (`walkDays`) are checked against chain-econ's
//! issuance curve and chain-exec's count of a day's slots
//! (`check_walk_days`). The block's `start`, `units`, `finished`,
//! `offUnits`, `receipts` and `enrolls` are compared too: chain-exec's
//! enrolments are read off the block's state accesses, an enrolment
//! being the SettleCursor read `awards::enroll` makes followed at once by
//! its Bucket read. The file's `enrolls` is each enrolment call, so it
//! holds the calls that change nothing too (a listed bucket whose
//! `lastDay` and start stay); those are included here and compared one by
//! one like the rest. Each `keyBuckets` entry is checked against
//! `awards::holder`, each rule value against rule version 1's (`Rules::v1`),
//! and no Pending or Claimable record is ever written.
//!
//! **The file** is the Lean lane's `vectors/sm/ledger/v1exec.json` at
//! the reference, byte for byte (`V1EXEC`): written by
//! `Oracle.LedgerV1Exec` from `Validator.Ledger.V1` and
//! `Validator.Ledger.SettleList`, which the lane's own check finds equal
//! to P61's reference (settle.py) in every block.
//! Its six cases, 163 blocks, agree here in full.
//!
//! What it exercises: FORFEIT_POOL is seeded in every case's `pre`, so the
//! walks' returned part `Q` and the `proposerReturn` and `voterReturn`
//! splits move money, which the SettleCursor and Balance checks cover. The
//! best-effort walk settles; `offRosterClose` and `offRosterShare` release
//! an own bucket at and under vestDust and close it; `offRosterShare`'s
//! offRosterWorkBps share stops the walk below the block's room; and its
//! block 2's proposer key, which no authorization names, carries a
//! transfer whose tip goes to FEE_POOL. All twelve rule values the file
//! gives are checked against rule version 1's (`v1_value`).
//!
//! Not reached, with why:
//! - a passed offUnit: at rule version 1's values it needs more than 1,024
//!   units in a block (the file's README);
//! - a gone offUnit: only a currency switch makes one;
//! - a unit's forfeit: rule version 1 runs every incident step at 0, so
//!   every `forfeited` is 0.
//!
//! The mutants, each planted alone in product code, each killed on this
//! file, with where it first fails (case, block and slot, and what):
//! - the day boundary's prevDayEnd always the list's length (chain-econ
//!   `SettleCursor::day_boundary`): lateFirstWeight block 2 (slot 2882),
//!   SettleCursor's `prevDayEnd`;
//! - the walk's range end one day short (`settle::range_end`): gapDays
//!   block 14 (slot 10081), `start` (20770, 20770) for (20770, 20771);
//! - the proposer share's bps applied to the voter half (`daily::halves`):
//!   walks block 26 (slot 8649), SettleCursor's four splits;
//! - the largest remainders' ties to the higher keyId
//!   (`daily::make_split`): lateFirstWeight block 12 (slot 8670), unit 2's
//!   record and its bucket's UNVESTED Balance;
//! - vestDust's release with `<` for `<=` (`Vesting::release`):
//!   offRosterShare block 0 (slot 17310), the own bucket's address Balance
//!   ceil(1e18 / 91) for 1e18;
//! - the off-roster walk's offRosterWorkBps share ignored
//!   (`off_roster::walk_with`): offRosterShare block 0 (slot 17310), 8
//!   offUnits for the op's 5;
//! - a vote's fee-share enrolment after its weight's (`awards::block_end`):
//!   walks block 32 (slot 11522), `enrolls`' order;
//! - an unnamed proposer key's tip to a FEE_ACCRUAL bucket, not FEE_POOL
//!   (`awards::credit_tip`): offRosterShare block 1 (slot 17311), FEE_POOL's
//!   Balance 232e15 for 347e15 and FeeShare[17311]'s amount;
//! - an own fold into the key's namer, not the account (`settle`'s walk
//!   unit): walks block 19 (slot 5769), units 4 and 6 and `enrolls`;
//! - every day's Q released from the walk's first day's pool
//!   (`daily::start_range`): gapDays block 14 (slot 10081), DaySplits[20771]'s
//!   return splits.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use chain_exec::awards::{self, Clock, End, Vote};
use chain_exec::consensus::{Cx8, NoBls, NoRosters};
use chain_exec::fees::{BlockFees, FeeRules, FeeStep};
use chain_exec::system::OffRosterWalk;
use chain_exec::{settle, Block, Env, ExecError, Params};
use chain_state::keys::{self, family, HolderKind};
use chain_state::records::{self, FamilyDef};
use chain_state::state::{StateError, StateScan, StateView, StateWrite};
use chain_state::{Entries, State};
use chain_tx::envelope::SignedTx;
use chain_tx::hash::{unhex, B32, ZERO32};
use chain_tx::ops::{BalanceTransfer, Op};
use chain_tx::rules::Rules;
use chain_tx::schedule::{Entry, Schedule};
use chain_tx::schema::{Ty, Value};
use chain_tx::{SigEntry, TxHeader};
use serde_json::Value as Json;

/// The SHA-256 of `vectors/lean/v1exec.json`: the Lean lane's
/// `vectors/sm/ledger/v1exec.json` at the reference.
/// To move to a newer commit, copy the file again and update this.
const V1EXEC: &str = "ba4b9b0aa47f9b1a27662a8b0ca62f35154c024ed650450e55712c687cf5e913";

fn file() -> Json {
    use sha2::{Digest, Sha256};
    let path = format!("{}/vectors/lean/v1exec.json", env!("CARGO_MANIFEST_DIR"));
    let bytes = std::fs::read(path).unwrap();
    let sha: String = Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(sha, V1EXEC, "vectors/lean/v1exec.json is the Lean lane's file, byte for byte");
    serde_json::from_str(&common::exact(std::str::from_utf8(&bytes).unwrap())).unwrap()
}

fn int(v: &Json) -> u128 {
    common::int(v)
}

fn n64(v: &Json) -> u64 {
    u64::try_from(int(v)).unwrap()
}

fn b32(v: &Json) -> B32 {
    unhex(v.as_str().unwrap_or_else(|| panic!("not hex: {v}"))).unwrap().try_into().unwrap()
}

/// An account the file gives, or zero for null: no authorization names
/// the key.
fn account_or_zero(v: &Json) -> B32 {
    if v.is_null() {
        ZERO32
    } else {
        b32(v)
    }
}

fn hex(b: &[u8]) -> String {
    chain_tx::hash::hex(b)
}

// ------------------------------------------------- records, by the schema

/// The family named `name` in chain-state's schema.
fn fam(name: &str) -> &'static FamilyDef {
    records::families().iter().find(|f| f.name == name).unwrap_or_else(|| panic!("no family {name}"))
}

/// The file's name for a schema field of `family`, where it differs.
fn alias(family: &str, field: &str) -> &'static str {
    match (family, field) {
        ("Bucket", "keyId") => "validatorKeyId",
        ("Balance", "assetId") => "asset",
        _ => "",
    }
}

fn field_of<'j>(family: &str, e: &'j Json, field: &str) -> Option<&'j Json> {
    let a = alias(family, field);
    e.get(if a.is_empty() { field } else { a })
}

/// A schema value from the file's JSON.
fn val(ty: &Ty, j: &Json) -> Value {
    match ty {
        Ty::Uint(_) => Value::Uint(int(j)),
        Ty::Bool => Value::Bool(j.as_bool().unwrap()),
        Ty::Address | Ty::BytesN(_) | Ty::Bytes(_) => Value::Bytes(unhex(j.as_str().unwrap()).unwrap()),
        Ty::Struct(name) => {
            Value::Struct(records::registry().fields(name).unwrap().iter().map(|(f, t)| val(t, &j[*f])).collect())
        }
        other => panic!("a field of type {other:?} the file does not give"),
    }
}

/// A schema value as the file would write it, for reports.
fn json_of(v: &Value) -> String {
    match v {
        Value::Uint(x) => x.to_string(),
        Value::Bytes(b) => hex(b),
        Value::Bool(b) => b.to_string(),
        Value::Struct(fs) => format!("{{{}}}", fs.iter().map(json_of).collect::<Vec<_>>().join(", ")),
        other => format!("{other:?}"),
    }
}

/// An entry's state key.
fn key_of(family: &str, e: &Json) -> Vec<u8> {
    let def = fam(family);
    let fields = def
        .key_fields()
        .iter()
        .map(|(f, t)| val(t, field_of(family, e, f).unwrap_or_else(|| panic!("{family}: no key field {f} in {e}"))))
        .collect();
    records::encode_key(def.id, fields).unwrap()
}

/// The entries the file gives a family: a list, or one object.
fn entries(v: &Json) -> Vec<&Json> {
    match v {
        Json::Array(a) => a.iter().collect(),
        Json::Null => vec![],
        one => vec![one],
    }
}

/// The value fields the file leaves out of `post` on purpose (the
/// README's "Left out of `post`").
fn masked(family: &str, part: &str) -> &'static [&'static str] {
    match (family, part) {
        // SettleAccount is split: `post` its index (the models' list),
        // `bookkeeping` its bucket count.
        ("SettleAccount", "post") => &["buckets"],
        ("SettleAccount", "bookkeeping") => &["index"],
        _ => masked_any(family),
    }
}

/// `masked` in either part.
fn masked_any(family: &str) -> &'static [&'static str] {
    match family {
        "SettleCursor" => &["bucketsLeft", "creditsLeft", "dayCreditsLeft", "step"],
        "Bucket" => &["index"],
        "FeeShare" => &["nextSlot"],
        "FeeShares" => &["oldestSlot", "newestSlot"],
        _ => &[],
    }
}

/// A file's fields beside the schema's, each checked here: a key bucket's
/// `holder`.
fn extra_ok(family: &str, e: &Json, field: &str) -> Option<Result<(), String>> {
    match (family, field) {
        ("Bucket", "holder") => {
            let want = awards::holder(&b32(&e["account"]), &b32(&e["validatorKeyId"]));
            Some(if want == b32(&e["holder"]) {
                Ok(())
            } else {
                Err(format!("holder {} where key_bucket gives {}", e["holder"], hex(&want)))
            })
        }
        _ => None,
    }
}

/// Every record of a family: key and value fields.
fn family_records(s: &State, id: u16) -> BTreeMap<Vec<u8>, Vec<Value>> {
    s.range(&id.to_be_bytes(), None, usize::MAX)
        .unwrap()
        .into_iter()
        .map(|(k, v)| (k, records::decode_value(id, &v).unwrap()))
        .collect()
}

/// Writes the file's records of `family` into `s`, every value field given.
/// Two of the file's families are the reference's names: `IssuedTotal` is
/// the Asset record's `issued` (the record's other fields $fake6529's), and
/// `ValidatorKey` is section 8's naming, which the replay holds as
/// `settle::Names` (`Run::names`), not in state.
fn load(s: &mut State, family: &str, list: &Json, pre: &Json, shape: &mut Vec<String>) {
    match family {
        "IssuedTotal" => {
            for e in entries(list) {
                let asset = chain_exec::typed::Asset {
                    kind: 1,
                    decimals: 18,
                    cap: chain_econ::SUPPLY_CAP,
                    issued: int(&e["total"]),
                    burned: 0,
                    controller: ZERO32,
                    symbol: "$fake6529".into(),
                };
                chain_exec::typed::put(s, &keys::asset(&b32(&e["asset"])), &asset).unwrap();
            }
            return;
        }
        "ValidatorKey" => return,
        _ => {}
    }
    let def = fam(family);
    for e in entries(list) {
        let k = key_of(family, e);
        // A SettleAccount's index against its place in SettleAccountAt.
        if family == "SettleAccount" && !e["index"].is_null() {
            let at = entries(&pre["SettleAccountAt"])
                .into_iter()
                .find(|x| x["account"] == e["account"])
                .map(|x| int(&x["i"]));
            if at != Some(int(&e["index"])) {
                shape.push(format!(
                    "pre SettleAccount {} index {}, its SettleAccountAt place {at:?}",
                    e["account"], e["index"]
                ));
            }
        }
        let mut fields = Vec::new();
        for (f, t) in def.value_fields() {
            match field_of(family, e, f) {
                Some(j) => fields.push(val(t, j)),
                // A SettleAccount's index is its place in SettleAccountAt.
                None if family == "SettleAccount" && *f == "index" => {
                    let i = entries(&pre["SettleAccountAt"])
                        .iter()
                        .find(|x| x["account"] == e["account"])
                        .map(|x| int(&x["i"]));
                    shape.push(format!(
                        "pre SettleAccount gives no index; {} from SettleAccountAt",
                        i.map_or("none".into(), |i| i.to_string())
                    ));
                    fields.push(Value::Uint(i.unwrap_or(0)));
                }
                None => {
                    shape.push(format!("pre {family} gives no {f}; 0 here"));
                    fields.push(records::zero_value(def.id).unwrap()[fields.len()].clone());
                }
            }
        }
        records::write(s, &k, fields).unwrap();
    }
}

/// `family` in `s` against the file's entries, whole: the same keys, and
/// each value field the file gives equal, the masked ones left out; an
/// entry with no record reads as zero. Each difference is a line.
fn compare_family(s: &State, family: &str, want: &Json, part: &str) -> Vec<String> {
    if family == "IssuedTotal" {
        // The Asset record's `issued`.
        let mut out = Vec::new();
        for e in entries(want) {
            let a = chain_exec::typed::get::<chain_exec::typed::Asset, _>(s, &keys::asset(&b32(&e["asset"]))).unwrap();
            if a.issued != int(&e["total"]) {
                out.push(format!("IssuedTotal {}: {}, the file's {}", e["asset"], a.issued, e["total"]));
            }
        }
        return out;
    }
    let def = fam(family);
    let mut out = Vec::new();
    let got = family_records(s, def.id);
    let mut seen = BTreeSet::new();
    let names: BTreeSet<&str> = def
        .key_fields()
        .iter()
        .chain(def.value_fields().iter())
        .map(|(f, _)| {
            let a = alias(family, f);
            if a.is_empty() {
                *f
            } else {
                a
            }
        })
        .collect();
    for e in entries(want) {
        let k = key_of(family, e);
        seen.insert(k.clone());
        let zero = records::zero_value(def.id).unwrap();
        let fields = got.get(&k).unwrap_or(&zero);
        for ((f, t), v) in def.value_fields().iter().zip(fields) {
            match field_of(family, e, f) {
                Some(j) => {
                    let w = val(t, j);
                    if w != *v {
                        out.push(format!("{family} {e}: {f} is {}, the file's {}", json_of(v), json_of(&w)));
                    }
                }
                None if masked(family, part).contains(f) => {}
                None => out.push(format!("{family}: the file gives no {f} (shape)")),
            }
        }
        for (x, _) in e.as_object().unwrap() {
            if names.contains(x.as_str()) {
                continue;
            }
            match extra_ok(family, e, x) {
                Some(Ok(())) => {}
                Some(Err(m)) => out.push(format!("{family}: {m}")),
                None => out.push(format!("{family}: a field {x} the schema does not hold (shape)")),
            }
        }
    }
    for (k, v) in &got {
        if !seen.contains(k) {
            let fields: Vec<String> =
                def.value_fields().iter().zip(v).map(|((f, _), x)| format!("{f} {}", json_of(x))).collect();
            out.push(format!("{family}: a record the file does not give, key {} ({})", hex(k), fields.join(", ")));
        }
    }
    out
}

/// `family`'s records, its masked fields set to zero, a record left all
/// zero dropped as an absent one reads: what "unchanged" compares.
fn unmasked(s: &State, family: &str) -> BTreeMap<Vec<u8>, Vec<Value>> {
    let def = fam(family);
    let zero = records::zero_value(def.id).unwrap();
    family_records(s, def.id)
        .into_iter()
        .map(|(k, mut v)| {
            for (i, (f, _)) in def.value_fields().iter().enumerate() {
                if masked_any(family).contains(f) {
                    v[i] = zero[i].clone();
                }
            }
            (k, v)
        })
        .filter(|(_, v)| *v != zero)
        .collect()
}

/// A block's expect values (the README's "`expect`, after the block").
const EXPECT: [&str; 9] =
    ["start", "walkDays", "units", "finished", "offUnits", "receipts", "enrolls", "post", "bookkeeping"];

/// A block's mismatch lines, each with the expect value it is about, given
/// where the line is made: `None` for the replay's own checks (the
/// pending records, the families a block leaves alone, a block end that
/// refuses).
type Lines = Vec<(Option<&'static str>, String)>;

/// The families the file holds (the README's `pre`).
const FILE_FAMILIES: [&str; 19] = [
    "Balance",
    "IssuedTotal",
    "Receivable",
    "ValidatorKey",
    "Bucket",
    "SettleAccount",
    "SettleAccountAt",
    "BucketAt",
    "SettleCursor",
    "DaySplits",
    "SettleRange",
    "OffRosterAccount",
    "OffRosterAt",
    "OffRosterWalk",
    "AwardDay",
    "KeyDay",
    "KeyDayAt",
    "FeeShare",
    "FeeShares",
];

/// Families a block writes that the file leaves out (st's list): the
/// senders' nonces, ValidatorKey (the authorization changes, after the
/// block's end) and SettleRange (the walk's last day, `start`'s
/// `lastDay`); and the account numbers the chain's transaction path gives
/// a recipient address seen first (NumberCounter, NumberToId,
/// IdToNumber), which the file's list does not name yet.
const OUTSIDE: [&str; 6] = ["Nonce", "ValidatorKey", "SettleRange", "NumberCounter", "NumberToId", "IdToNumber"];

// ------------------------------------------- the block's accesses, traced

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    Settle,
    Tip,
    End,
}

#[derive(Clone, Debug)]
enum Access {
    Read(Vec<u8>),
    Write(Vec<u8>),
}

/// The block's state, its accesses recorded in order, each with the phase
/// it fell in.
struct Traced<'a> {
    s: &'a mut State,
    phase: Phase,
    log: std::cell::RefCell<Vec<(Phase, Access)>>,
}

impl StateView for Traced<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.log.borrow_mut().push((self.phase, Access::Read(key.to_vec())));
        self.s.get(key)
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        self.log.borrow_mut().push((self.phase, Access::Read(prefix.to_vec())));
        self.s.range_counted(prefix, count)
    }
}

impl StateWrite for Traced<'_> {
    fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), StateError> {
        self.log.borrow_mut().push((self.phase, Access::Write(key.to_vec())));
        self.s.set(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StateError> {
        self.log.borrow_mut().push((self.phase, Access::Write(key.to_vec())));
        self.s.delete(key)
    }
}

/// The enrolments of a block, from its accesses: `awards::enroll` reads
/// SettleCursor and then, at once, the bucket's record. In the tip phase
/// each is a tip's; at the block's end one after a KeyDay write is a
/// weight's, the proposer's block first when its key is named, a vote's
/// after that, its day the KeyDay's; one with no KeyDay write before it is
/// a vote's fee share. Returns `(account, keyId, day, by)`.
fn enrolls(log: &[(Phase, Access)], today: u32, proposer_named: bool) -> Vec<(B32, B32, u32, &'static str)> {
    let cursor = keys::settle_cursor();
    let mut out = Vec::new();
    let mut keyday: Option<u32> = None;
    let mut block_done = !proposer_named;
    for (i, (phase, a)) in log.iter().enumerate() {
        if let Access::Write(k) = a {
            if keys::family_of(k) == Some(family::KEY_DAY) {
                let (_, fields) = records::decode_key(k).unwrap();
                keyday = Some(fields[0].as_uint().unwrap() as u32);
            }
            continue;
        }
        let Access::Read(k) = a else { continue };
        if keys::family_of(k) != Some(family::BUCKET) || i == 0 {
            continue;
        }
        // `awards::settle_cursor`: SettleCursor, and SettleRange while a
        // walk is under way.
        let prev = |j: usize| matches!(&log[j].1, Access::Read(c) if *c == cursor);
        let range = |j: usize| matches!(&log[j].1, Access::Read(c) if *c == keys::settle_range());
        if !(prev(i - 1) || (i >= 2 && range(i - 1) && prev(i - 2))) {
            continue;
        }
        let (_, fields) = records::decode_key(k).unwrap();
        let bytes = |v: &Value| -> B32 {
            match v {
                Value::Bytes(b) => b.clone().try_into().unwrap(),
                _ => panic!("a key field"),
            }
        };
        let (account, key_id) = (bytes(&fields[0]), bytes(&fields[1]));
        let (day, by) = match phase {
            Phase::Settle => (today, "settle"),
            Phase::Tip => (today, "tip"),
            Phase::End => match keyday.take() {
                Some(d) if !block_done => {
                    block_done = true;
                    (d, "block")
                }
                Some(d) => (d, "vote"),
                None => (today, "fee"),
            },
        };
        out.push((account, key_id, day, by));
    }
    out
}

// ------------------------------------------------------------- the run

struct Run<'c> {
    case: &'c Json,
    id: String,
    rules: Rules,
    params: Params,
    sched: Schedule,
    s: State,
    /// Section 8's authorization: each named key's account.
    names: BTreeMap<B32, B32>,
    /// The block before the next: slot and height.
    parent: (u64, u64),
    slot_weight: u128,
    /// The mismatches: the models' values (`post`), the oracle's records
    /// (`bookkeeping`), and the block's other outputs and the file's
    /// inputs (`io`).
    post: Vec<String>,
    bookkeeping: Vec<String>,
    io: Vec<String>,
    /// What the file leaves out that the replay has to stand in for: the
    /// shape problems, each told to the file's writer.
    shape: Vec<String>,
    /// Each expect value's origin, from the case's `sources`: `models`,
    /// the oracle's own code (`oracle`), or `bookkeeping`.
    origin: BTreeMap<String, String>,
}

/// The rule values the file gives against rule version 1's own (Params'
/// rule version 1 values): each name, its value under `Rules::v1`.
fn v1_value(r: &Rules, name: &str) -> Option<u128> {
    Some(match name {
        "issuanceStartDay" => r.issuance_start_day.into(),
        "proposerShareBps" => r.proposer_share_bps.into(),
        "offRosterSettleDays" => r.off_roster_settle_days.into(),
        "vestDivisor" => r.vest_divisor.into(),
        "vestDust" => r.vest_dust,
        "maxPayoutCredits" => r.max_payout_credits.into(),
        "maxSettleCredits" => r.max_settle_credits.into(),
        "payoutCreditFee" => r.payout_credit_fee,
        "offRosterWorkBps" => r.off_roster_work_bps.into(),
        "systemWorkBps" => r.system_work_bps.into(),
        "systemChunkItems" => r.system_chunk_items.into(),
        "issuanceRule" => r.issuance_rule.into(),
        // sectionCap.6's, TXS'.
        "maxRu" => r.section_cap(6).max_ru.into(),
        _ => return None,
    })
}

impl<'c> Run<'c> {
    fn new(case: &'c Json) -> Run<'c> {
        let id = case["id"].as_str().unwrap().to_string();
        assert_eq!((case["kind"].as_str(), case["spec"].as_str()), (Some("v1Exec"), Some("validator 0.31.18")), "{id}");
        let mut io = Vec::new();
        let mut shape = Vec::new();
        let clock = &case["clock"];
        let nid = chain_tx::ids::NETWORK_ID_VALIDATOR_2;
        let mut rules = Rules::v1(nid);
        for (name, v) in case["rules"].as_object().unwrap() {
            match (v1_value(&rules, name), v) {
                (Some(x), v) if v.is_number() || v.is_string() => {
                    if x != int(v) {
                        io.push(format!("[replay] rules: {name} {}, rule version 1's {x}", int(v)));
                    }
                }
                (None, _) if name.starts_with("sectionCap.") => {
                    let id: u16 = name["sectionCap.".len()..].parse().unwrap();
                    let cap = rules.section_cap(id);
                    if int(&v["maxRu"]) != u128::from(cap.max_ru) {
                        io.push(format!(
                            "[replay] rules: {name}.maxRu {}, rule version 1's {}",
                            v["maxRu"], cap.max_ru
                        ));
                    }
                }
                _ => shape.push(format!("rules: {name}, a value the replay does not know")),
            }
        }
        // The case's clock: its one schedule entry, rule version 1 with
        // the clock's slots, each checked against rule version 1's own, as
        // the rule values are: a file whose clock is another's is reported,
        // never run under it silently.
        for (name, ours) in [
            ("slotMs", u128::from(rules.slot_ms)),
            ("slotsPerEpoch", u128::from(rules.slots_per_epoch)),
            ("voteInclusionEpochs", u128::from(rules.vote_inclusion_epochs)),
        ] {
            if int(&clock[name]) != ours {
                io.push(format!("[replay] clock: {name} {}, rule version 1's {ours}", int(&clock[name])));
            }
        }
        rules.slot_ms = n64(&clock["slotMs"]) as u32;
        rules.slots_per_epoch = n64(&clock["slotsPerEpoch"]) as u16;
        rules.vote_inclusion_epochs = n64(&clock["voteInclusionEpochs"]) as u16;
        let t0 = n64(&clock["activationTimeMs"]);
        let sched = Schedule::new(vec![Entry::new(1, rules.params(), 0, t0)], nid);
        let params = Params::new(rules.clone());
        // Each key bucket's holder the file gives, against key_bucket.
        for e in case["keyBuckets"]["entries"].as_array().unwrap() {
            let got = awards::holder(&b32(&e["account"]), &b32(&e["keyId"]));
            if got != b32(&e["holder"]) {
                io.push(format!(
                    "[replay] keyBuckets: {} {}: holder {}, key_bucket's {}",
                    e["account"],
                    e["keyId"],
                    e["holder"],
                    hex(&got)
                ));
            }
        }
        let mut s = State::new();
        let mut names = BTreeMap::new();
        for (family, list) in case["pre"].as_object().unwrap() {
            if !FILE_FAMILIES.contains(&family.as_str()) {
                shape.push(format!("pre: a family {family} the README does not list"));
            }
            load(&mut s, family, list, &case["pre"], &mut shape);
            if family == "ValidatorKey" {
                for e in entries(list) {
                    names.insert(b32(&e["keyId"]), b32(&e["principal"]));
                }
            }
        }
        // `sources`: each expect value's origin, every one named once, by
        // an origin the README gives. A case without them is a shape line,
        // and its values' lines are labelled `[no origin]`.
        let mut origin = BTreeMap::new();
        match case["sources"].as_object() {
            None => shape.push("sources: none, so no value has an origin".into()),
            Some(sources) => {
                for (o, keys) in sources {
                    if !["models", "oracle", "bookkeeping"].contains(&o.as_str()) {
                        shape.push(format!("sources: an origin {o} the README does not give"));
                    }
                    let Some(keys) = keys.as_array() else {
                        shape.push(format!("sources: {o}'s values not a list"));
                        continue;
                    };
                    for k in keys {
                        match k.as_str() {
                            Some(k) if EXPECT.contains(&k) && origin.insert(k.to_string(), o.clone()).is_none() => {}
                            _ => shape.push(format!("sources: {k} under {o}, not an expect value or named twice")),
                        }
                    }
                }
                for k in EXPECT {
                    if !origin.contains_key(k) {
                        shape.push(format!("sources: no origin for {k}"));
                    }
                }
            }
        }
        let parent = (n64(&case["parent"]["slot"]), n64(&case["parent"]["height"]));
        Run {
            case,
            id,
            rules,
            params,
            sched,
            s,
            names,
            parent,
            slot_weight: int(&clock["slotWeight"]),
            post: Vec::new(),
            bookkeeping: Vec::new(),
            io,
            shape,
            origin,
        }
    }

    fn day(&self, slot: u64) -> u32 {
        self.sched.cycle_day(slot).unwrap() as u32
    }

    /// The label of a line about `value`: its origin from `sources`,
    /// `no origin` when `sources` gives it none, `replay` for the replay's
    /// own checks.
    fn label(&self, value: Option<&str>) -> &str {
        match value {
            None => "replay",
            Some(v) => self.origin.get(v).map_or("no origin", |o| o.as_str()),
        }
    }

    fn block(&mut self, op: &Json, i: usize) -> Result<(), ExecError> {
        assert_eq!(op["op"].as_str(), Some("block"));
        let slot = n64(&op["slot"]);
        let height = n64(&op["height"]);
        let budget = n64(&op["budget"]);
        let at = format!("{} block {i} (slot {slot})", self.id);
        let e = &op["expect"];
        let before = self.s.copy_full();
        let today = self.day(slot);
        let names = self.names.clone();
        let sched = self.sched.clone();
        let cx = Cx8 {
            slot,
            parent_slot: self.parent.0,
            parent_root: ZERO32,
            sched: &sched,
            names: &names,
            bls: &NoBls,
            rosters: &NoRosters,
        };
        let time_ms = sched.slot_start_ms(slot).unwrap();
        let block = Block { height, time_ms };
        let held = chain_exec::tdh::HeldLists::new();
        let params = self.params.clone();
        let env = Env { block, params: &params, tdh: &held, entry_ordinal: &chain_exec::EntryOrdinal::new() };
        let cur = self.rules.currency_asset;
        let (w, parent_slot) = (self.slot_weight, self.parent.0);
        let parent_day = (parent_slot != 0).then(|| self.day(parent_slot));
        let day_of_slot: Vec<(u64, u32)> = (parent_slot + 1..=slot).map(|x| (x, self.day(x))).collect();
        let mut io: Lines = Vec::new();
        let log;
        {
            let mut t = Traced { s: &mut self.s, phase: Phase::Settle, log: Default::default() };
            // 1. The settle's part: the day boundary and the slots'
            // weights, the walk's start and units, the best-effort walk.
            let mut last_day = parent_day;
            for (x, d) in &day_of_slot {
                chain_exec::consensus::slot::day_start(&mut t, &cx, *x, &mut last_day)?;
                awards::slot_weight(&mut t, *d, w)?;
            }
            let run = settle::step(&mut t, block, &params, &cx, budget)?;
            let start = run.start.as_ref().map(|st| (st.day, st.last_day));
            let want_start = (!e["start"].is_null())
                .then(|| (n64(&e["start"]["firstDay"]) as u32, n64(&e["start"]["lastDay"]) as u32));
            if start != want_start {
                io.push((Some("start"), format!("start {start:?}, the file's {want_start:?}")));
            }
            check_walk_days(&sched, self.rules.issuance_start_day, start, &e["walkDays"], &mut io);
            check_units(&run.chunks, &names, &op["units"], &e["units"], &mut io);
            // The file's `finished` is the last day of the walk the block
            // finished (its walkEnd); chain-exec's `Chunks::done` names the
            // walk by its first day, so the finish reads the cursor's new
            // finishedDay.
            let want_done = (!e["finished"].is_null()).then(|| n64(&e["finished"]) as u32);
            let finished = match run.chunks.done {
                Some(_) => Some(awards::cursor(&t)?.finished_day),
                None => None,
            };
            if finished != want_done {
                io.push((
                    Some("finished"),
                    format!("finished {finished:?} (Chunks::done {:?}), the file's {want_done:?}", run.chunks.done),
                ));
            }
            let mut walk = chain_exec::off_roster::Walk::new();
            walk.walk(&mut t, &env, &cx, budget, budget.saturating_sub(run.chunks.work))?;
            check_off_units(&walk, &op["offUnits"], &e["offUnits"], &mut io);
            // 2. The transactions.
            t.phase = Phase::Tip;
            let receipts = transactions(&mut t, &env, &self.rules, op)?;
            let want: Vec<String> = e["receipts"].as_array().unwrap().iter().map(|r| r.to_string()).collect();
            let got: Vec<String> = receipts.iter().map(|r| r.to_string()).collect();
            if got != want {
                io.push((Some("receipts"), format!("receipts {got:?}, the file's {want:?}")));
            }
            // 3. The block's end.
            t.phase = Phase::End;
            let p = &op["proposer"];
            let votes: Vec<Vote> = op["votes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| Vote {
                    slot: n64(&v["slot"]),
                    key_id: b32(&v["keyId"]),
                    account: account_or_zero(&v["account"]),
                    weight: int(&v["weight"]),
                })
                .collect();
            let epoch = |x: u64| sched.epoch(x).unwrap();
            let window = chain_econ::awards::VoteWindow {
                inclusion_epochs: u64::from(self.rules.vote_inclusion_epochs),
                epoch: &epoch,
            };
            let day_of = |x: u64| sched.cycle_day(x).unwrap() as u32;
            let clock = Clock { window, day_of: &day_of, issuance_start_day: self.rules.issuance_start_day };
            let end =
                End { slot, proposer: (account_or_zero(&p["account"]), b32(&p["keyId"])), weight: w, votes: &votes };
            if let Err(x) = awards::block_end(&mut t, &clock, &end, &cur)? {
                io.push((None, format!("the block's end refused it: {x:?}")));
            }
            log = t.log.into_inner();
        }
        // The enrolments, in order.
        let got = enrolls(&log, today, !op["proposer"]["account"].is_null());
        let want: Vec<(B32, B32, u32, &str)> = e["enrolls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| (b32(&x["account"]), b32(&x["keyId"]), n64(&x["day"]) as u32, x["by"].as_str().unwrap()))
            .collect();
        if got != want {
            let f = |l: &[(B32, B32, u32, &str)]| {
                l.iter()
                    .map(|(a, k, d, b)| format!("({}, {}, {d}, {b})", &hex(a)[..10], &hex(k)[..10]))
                    .collect::<Vec<_>>()
            };
            io.push((Some("enrolls"), format!("enrolls {:?}, the file's {:?}", f(&got), f(&want))));
        }
        // No pending credit and no claimable: every account is proven.
        for (_, a) in &log {
            if let Access::Write(k) = a {
                let f = keys::family_of(k);
                let claimable = f == Some(family::BALANCE) && k.get(2) == Some(&(HolderKind::Claimable as u8));
                if f == Some(fam("Pending").id) || f == Some(fam("PendingCount").id) || claimable {
                    io.push((None, format!("a record of a pending credit or a claimable written, {}", hex(k))));
                }
            }
        }
        // 4. The families: those the block's expect names, whole; every
        // other one unchanged.
        let named: BTreeSet<String> =
            ["post", "bookkeeping"].iter().flat_map(|p| e[*p].as_object().unwrap().keys().cloned()).collect();
        for part in ["post", "bookkeeping"] {
            for (family, list) in e[part].as_object().unwrap() {
                for d in compare_family(&self.s, family, list, part) {
                    let line = format!("[{}] {at}: {part}: {d}", self.label(Some(part)));
                    if part == "post" {
                        self.post.push(line);
                    } else {
                        self.bookkeeping.push(line);
                    }
                }
            }
        }
        let written: BTreeSet<u16> = log
            .iter()
            .filter_map(|(_, a)| match a {
                Access::Write(k) => keys::family_of(k),
                _ => None,
            })
            .collect();
        for id in written {
            let def = records::family(id).unwrap();
            let name = if def.name == "Asset" { "IssuedTotal" } else { def.name };
            if named.contains(name) || OUTSIDE.contains(&name) {
                continue;
            }
            if name == "IssuedTotal" {
                let issued = |s: &State| family_records(s, def.id);
                if issued(&before) != issued(&self.s) {
                    io.push((None, "IssuedTotal changed, which the block's expect does not name".into()));
                }
                continue;
            }
            if !FILE_FAMILIES.contains(&def.name) {
                io.push((None, format!("a family the file does not hold written: {}", def.name)));
                continue;
            }
            if unmasked(&before, def.name) != unmasked(&self.s, def.name) {
                io.push((None, format!("{} changed, which the block's expect does not name", def.name)));
            }
        }
        for (value, d) in io {
            let line = format!("[{}] {at}: {d}", self.label(value));
            self.io.push(line);
        }
        // The authorization changes, after the block's end.
        for c in op["authorizationChanges"].as_array().unwrap() {
            let k = b32(&c["keyId"]);
            if c["account"].is_null() {
                self.names.remove(&k);
            } else {
                self.names.insert(k, b32(&c["account"]));
            }
        }
        self.parent = (slot, height);
        Ok(())
    }
}

/// The block's transactions, as the README states them: each a
/// BALANCE_TRANSFER that 6.3 charges on the file's `txBytes` and
/// `ruUsed`, figures of the file's own, not a signed transfer's (those are
/// v1Log's, which `v1_log.rs` replays through the whole path). Only the
/// size and the metering are the file's: the rest is the chain's own, in
/// `tx::run`'s order for a transaction with a fee step:
/// - the transaction's bytes decoded (`chain_tx::admit`), its size the
///   file's `txBytes`;
/// - fee coverage (`fees::cover`), 6.3's terms under the block's fee rules
///   at the op's `baseFees`, its payer's balance and the checks;
/// - the reservation leaves the payer (`fees::take_reserve`);
/// - the handler, BALANCE_TRANSFER's own (`handlers::run`), in an overlay
///   kept only when it succeeds;
/// - the charge at the file's `ruUsed` (`fees::pay`): the base to FEE_POOL
///   and `unassigned`, the tip to the proposer key's bucket
///   (`awards::credit_tip`), the refund to the payer's address.
///
/// The block's transactions share its fee state, as a block's do: each
/// one's coverage and block budget (`fees::block_budget`) read the RU the
/// ones before it used (`BlockFees::ru_so_far`), and coverage takes
/// chain-exec's admission bound (`work::admission_bound`), which decides a
/// fee only for a KEEP or LEAVE. The work bound itself is the stand-in's
/// metering: the file's `ruUsed`, which its `maxWork` covers, so
/// `work::check_bound` against a signed transfer's admission bound, which
/// is above the file's 160,000, is not run.
///
/// The envelope's writes, the sender's nonce and its Receivable, are
/// outside the file, as are steps 8 and 9's signer and nonce checks and
/// the daily fee allowance (`fees::check`), a read-only refusal an
/// address payer with no policy always passes. The
/// file gives no `notBefore` or `expiresAt`: the header here takes the
/// block's time and the next millisecond, a window check 7 passes, and
/// nothing reads them after it. Returns each receipt as the file writes
/// one.
fn transactions(t: &mut Traced<'_>, env: &Env<'_>, rules: &Rules, op: &Json) -> Result<Vec<Json>, ExecError> {
    use chain_exec::error::Fail;
    let fee_rules = fee_rules_of(rules);
    let base_fees: Vec<(u8, u128)> =
        op["baseFees"].as_array().unwrap().iter().map(|f| (n64(&f["resource"]) as u8, int(&f["baseFee"]))).collect();
    let p = &op["proposer"];
    let mut block_fees = BlockFees {
        fee_rules: &fee_rules,
        base_fees,
        ru_so_far: 0,
        proposer: (account_or_zero(&p["account"]), b32(&p["keyId"])),
    };
    let cur = rules.currency_asset;
    let mut out = Vec::new();
    for (i, x) in op["txs"].as_array().unwrap().iter().enumerate() {
        let receipt = |status: &str, code: u16, detail: u32, fee: u128| serde_json::json!({"txIndex": i, "status": status, "code": code, "detail": detail, "feeCharged": fee.to_string()});
        let (h, body) = (&x["header"], &x["body"]);
        assert_eq!(body["type"].as_str(), Some("BALANCE_TRANSFER"));
        let header = TxHeader {
            rule_version: 1,
            principal: b32(&h["principal"]),
            key_type: n64(&h["keyType"]) as u8,
            key_id: b32(&h["keyId"]),
            auth_ref: b32(&h["authRef"]),
            nonce_lane: n64(&h["nonceLane"]) as u32,
            nonce: n64(&h["nonce"]),
            not_before: env.block.time_ms,
            expires_at: env.block.time_ms + 1,
            fee_mode: n64(&h["feeMode"]) as u8,
            max_fee: int(&h["maxFee"]),
            max_work: n64(&h["maxWork"]),
            tip_per_ru: int(&h["tipPerRU"]),
            ..TxHeader::default()
        };
        let transfer = Op::BalanceTransfer(BalanceTransfer {
            asset_id: b32(&body["assetId"]),
            amount: int(&body["amount"]),
            recipient_kind: n64(&body["recipientKind"]) as u8,
            recipient: b32(&body["recipient"]),
            memo: if body["memo"].is_null() { ZERO32 } else { b32(&body["memo"]) },
        });
        let signed = SignedTx {
            network_id: rules.network_id,
            header,
            op_type: transfer.code(),
            op_version: 1,
            body: transfer.to_value(),
            signatures: vec![SigEntry { role: 0, key_type: 1, sig: [&[0u8; 64][..], &[27]].concat(), proof: vec![] }],
        };
        let mut a = match chain_tx::admit(&signed.encode().unwrap(), rules) {
            Ok(a) => a,
            Err(r) => {
                out.push(receipt("inadmissible", r.code, r.detail, 0));
                continue;
            }
        };
        // The stand-in's size.
        a.size = n64(&x["txBytes"]) as usize;
        let step = FeeStep::new(&block_fees, false, rules);
        let least = chain_exec::work::admission_bound(&a.op, &a.tx.signatures, env.params, false)
            .ok_or(ExecError::Invariant("no admission bound for BALANCE_TRANSFER"))?;
        match chain_exec::fees::cover(&*t, &a, &step, least, env.block.time_ms) {
            Ok(_) => {}
            Err(Fail::Rule(r)) => {
                out.push(receipt("inadmissible", r.code, r.detail, 0));
                continue;
            }
            Err(Fail::Stop(e)) => return Err(e),
        }
        // The work bound is the stand-in's metering: the file's `ruUsed`,
        // which its `maxWork` covers, not a signed transfer's admission
        // bound (`work::check_bound` would refuse 160,000 for this one).
        if n64(&x["ruUsed"]) > a.tx.header.max_work {
            return Err(ExecError::Invariant("the file's ruUsed above its maxWork"));
        }
        match chain_exec::fees::block_budget(&step, a.tx.header.max_work) {
            Ok(()) => {}
            Err(Fail::Rule(r)) => {
                out.push(receipt("inadmissible", r.code, r.detail, 0));
                continue;
            }
            Err(Fail::Stop(e)) => return Err(e),
        }
        chain_exec::fees::take_reserve(t, &a, &step, &cur)?;
        let signer = match chain_exec::signer::resolve(&*t, &a, env.block.time_ms) {
            Ok(s) => s,
            Err(Fail::Rule(r)) => {
                out.push(receipt("inadmissible", r.code, r.detail, 0));
                continue;
            }
            Err(Fail::Stop(e)) => return Err(e),
        };
        let meter = chain_exec::meter::Meter::new(a.tx.header.max_work, 0, u64::from(env.params.state_ru_per_byte));
        let cx = chain_exec::handlers::Cx {
            header: &a.tx.header,
            tx_id: &a.tx_id,
            signer: &signer,
            block: &env.block,
            params: env.params,
            tdh: env.tdh,
            rosters: &chain_exec::consensus::NoRosters,
            meter: &meter,
            fee: Some(&step),
            entry_ordinal: &chain_exec::EntryOrdinal::new(),
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let mut inner = chain_state::Overlay::new(&*t);
        let (code, detail) = match chain_exec::handlers::run(&mut inner, &cx, &a.op) {
            Ok(()) => {
                let d = inner.into_diff();
                for (k, v) in &d {
                    match v {
                        Some(v) => t.set(k, v.clone()).unwrap(),
                        None => t.delete(k).unwrap(),
                    }
                }
                (0, 0)
            }
            Err(Fail::Rule(r)) => (r.code, r.detail),
            Err(Fail::Stop(e)) => return Err(e),
        };
        let c = chain_exec::fees::pay(t, &a, &step, n64(&x["ruUsed"]), code, env.block.time_ms)?;
        out.push(receipt(if code == 0 { "ok" } else { "failed" }, code, detail, c.charge));
        block_fees.ru_so_far += c.ru_used;
    }
    Ok(out)
}

fn fee_rules_of(rules: &Rules) -> FeeRules {
    use chain_econ::fees::FeeResource;
    let resources = rules
        .fee_resources
        .iter()
        .map(|(id, r)| {
            let res = FeeResource {
                kind: r.kind,
                section_id: r.section_id,
                target_per_slot: r.target_per_slot,
                max_per_block: r.max_per_block,
                min_base_fee: r.min_base_fee,
                change_denominator: r.change_denominator,
            };
            (*id, res)
        })
        .collect();
    FeeRules::new(resources).unwrap()
}

/// The days of the walk a block starts (`walkDays`, the oracle's): the
/// same days as chain-exec's start, each with its issuance, chain-econ's
/// own curve at the day less `issuanceStartDay` (`daily::day_issuance`,
/// before the supply cap's cut, which `start` and the splits check), and
/// its slots, 7.2's proposer total by chain-exec's own count
/// (`settle::day_slots`: from the later of the day's start and slot 0's to
/// the day's end).
fn check_walk_days(sched: &Schedule, issuance_start_day: u32, start: Option<(u32, u32)>, want: &Json, io: &mut Lines) {
    let days: Vec<u32> = start.map_or(vec![], |(n, m)| (n..=m).collect());
    let listed: Vec<u32> = want.as_array().unwrap().iter().map(|d| n64(&d["day"]) as u32).collect();
    let mut push = |l: String| io.push((Some("walkDays"), l));
    if listed != days {
        push(format!("walkDays: days {listed:?}, the walk's {days:?}"));
        return;
    }
    for d in want.as_array().unwrap() {
        let day = n64(&d["day"]) as u32;
        let (curve, slots) = walk_day(sched, issuance_start_day, day);
        if int(&d["issuance"]) != curve {
            push(format!("walkDays: day {day} issuance {}, chain-econ's curve {curve}", int(&d["issuance"])));
        }
        if int(&d["slots"]) != slots {
            push(format!("walkDays: day {day} slots {}, the clock's {slots}", int(&d["slots"])));
        }
    }
}

/// A walk day's figures as `walkDays` gives them: its issuance on
/// chain-econ's curve and its slots by chain-exec's count.
fn walk_day(sched: &Schedule, issuance_start_day: u32, day: u32) -> (u128, u128) {
    let epoch = |x: u64| sched.epoch(x).unwrap_or(u64::MAX);
    let slot_at = |t: u64| sched.slot_at_ms(t).unwrap_or(0);
    let clock = settle::SlotClock { epoch: &epoch, slot_at_ms: &slot_at, t0_ms: sched.slot_start_ms(0).unwrap() };
    (chain_econ::daily::day_issuance(day - issuance_start_day), settle::day_slots(&clock, day))
}

/// The walk's units against the op's (its metering ran exactly these) and
/// the expect's (what each did).
fn check_units(chunks: &settle::Chunks, names: &BTreeMap<B32, B32>, ops: &Json, want: &Json, io: &mut Lines) {
    let mut push = |l: String| io.push((Some("units"), l));
    let ran: Vec<(B32, B32)> = chunks.ran.iter().map(|r| (r.account, r.key_id)).collect();
    let op_units: Vec<(B32, B32)> =
        ops.as_array().unwrap().iter().map(|u| (b32(&u["account"]), b32(&u["keyId"]))).collect();
    if ran != op_units {
        push(format!(
            "units: {} ran, the op's {}: {:?}",
            ran.len(),
            op_units.len(),
            ran.iter().map(|(a, k)| (hex(a)[..10].to_string(), hex(k)[..10].to_string())).collect::<Vec<_>>()
        ));
        return;
    }
    for (j, (r, w)) in chunks.ran.iter().zip(want.as_array().unwrap()).enumerate() {
        let named = r.key_id == ZERO32 || names.get(&r.key_id) == Some(&r.account);
        if w["named"].as_bool() != Some(named) {
            push(format!("unit {j}: named {named}, the file's {}", w["named"]));
        }
        let got = unit_json(r);
        let mut want_ = w.clone();
        want_.as_object_mut().unwrap().remove("named");
        if got != want_ {
            push(format!("unit {j}: {got}, the file's {want_}"));
        }
    }
}

/// A walk unit as the file writes it.
fn unit_json(r: &settle::Ran) -> Json {
    use serde_json::json;
    let (a, k) = (hex(&r.account), hex(&r.key_id));
    match r.units.as_slice() {
        [] => json!({"account": a, "keyId": k, "result": "noDays"}),
        [settle::Unit::Settled { first, cycle, award, released, fees, forfeited, unvested, removed, .. }] => json!({
            "account": a, "keyId": k, "result": "settled",
            "holder": hex(&if r.key_id == ZERO32 { r.account } else { awards::holder(&r.account, &r.key_id) }),
            "firstDay": first, "lastDay": cycle,
            "record": {"award": award.to_string(), "released": released.to_string(), "fees": fees.to_string(),
                       "forfeited": forfeited.to_string(), "unvested": unvested.to_string()},
            "removed": removed,
        }),
        [settle::Unit::Folded { unvested, fees, .. }] => {
            json!({"account": a, "keyId": k, "result": "folded", "unvested": unvested.to_string(), "fees": fees.to_string()})
        }
        [settle::Unit::LeftUnsettled { .. }] => json!({"account": a, "keyId": k, "result": "left"}),
        other => json!({"account": a, "keyId": k, "result": format!("{other:?}")}),
    }
}

/// The best-effort walk's units against the op's and the expect's.
fn check_off_units(walk: &chain_exec::off_roster::Walk, ops: &Json, want: &Json, io: &mut Lines) {
    let mut push = |l: String| io.push((Some("offUnits"), l));
    use chain_econ::daily::OffUnit;
    use serde_json::json;
    let ran: Vec<B32> = walk.units.iter().map(|u| u.account).collect();
    let op_units: Vec<B32> = ops.as_array().unwrap().iter().map(|u| b32(&u["account"])).collect();
    if ran != op_units {
        let short = |l: &[B32]| l.iter().map(|a| hex(a)[58..].to_string()).collect::<Vec<_>>();
        push(format!(
            "offUnits: {} ran {:?}, the op's {} {:?}",
            ran.len(),
            short(&ran),
            op_units.len(),
            short(&op_units)
        ));
        return;
    }
    for (j, (u, w)) in walk.units.iter().zip(want.as_array().unwrap()).enumerate() {
        let a = hex(&u.account);
        let got = match (&u.kind, &u.detail) {
            (OffUnit::Pass, _) => json!({"account": a, "result": "passed"}),
            (OffUnit::Leave, _) => json!({"account": a, "result": "gone"}),
            (
                OffUnit::Settle { first, last },
                Some((settle::Unit::Settled { award, released, fees, forfeited, unvested, removed, .. }, _)),
            ) => json!({
                "account": a, "result": "settled", "holder": a, "firstDay": first, "lastDay": last,
                "record": {"award": award.to_string(), "released": released.to_string(), "fees": fees.to_string(),
                           "forfeited": forfeited.to_string(), "unvested": unvested.to_string()},
                "removed": *removed || u.removed,
            }),
            other => json!({"account": a, "result": format!("{other:?}")}),
        };
        if got != *w {
            push(format!("offUnit {j}: {got}, the file's {w}"));
        }
    }
}

/// Every case, block by block: the number of blocks run, how many
/// mismatches, and the report of them and of what the file leaves out.
fn replay() -> (usize, usize, usize, String) {
    let v = file();
    let ops: usize = v["cases"].as_array().unwrap().iter().map(|c| c["ops"].as_array().unwrap().len()).sum();
    assert_eq!((v["format"].as_str(), v["ruleVersion"].as_u64()), (Some("6529-ledger-vectors/1"), Some(1)));
    let mut report = String::new();
    let (mut blocks, mut differ) = (0, 0);
    for case in v["cases"].as_array().unwrap() {
        let mut r = Run::new(case);
        for (i, op) in case["ops"].as_array().unwrap().iter().enumerate() {
            if let Err(x) = r.block(op, i) {
                r.io.push(format!("[replay] {} block {i} (slot {}): the block stops: {x}", r.id, op["slot"]));
                break;
            }
            blocks += 1;
        }
        let _ = r.case;
        differ += r.post.len() + r.bookkeeping.len() + r.io.len();
        for (what, lines) in [("io", &r.io), ("post", &r.post), ("bookkeeping", &r.bookkeeping), ("shape", &r.shape)] {
            for l in lines.iter().take(40) {
                let _ = writeln!(report, "[{what}] {} {l}", r.id);
            }
            if lines.len() > 40 {
                let _ = writeln!(report, "[{what}] ... {} more in {}", lines.len() - 40, r.id);
            }
        }
    }
    (ops, blocks, differ, report)
}

#[test]
fn the_v1exec_cases() {
    // Every case, each of its blocks, agrees in full: post, bookkeeping,
    // and every block's start, units, finished, offUnits, receipts and
    // enrolls; and nothing the file leaves out is stood in for.
    let (ops, blocks, differ, report) = replay();
    eprintln!("{report}");
    assert_eq!((blocks, differ), (ops, 0), "what differs:\n{report}");
    assert!(!report.contains("[shape]"), "what the file leaves out:\n{report}");
}

#[test]
fn a_clock_other_than_rule_version_1s_is_reported() {
    // The replay runs a case under its clock's slots: one whose slotMs,
    // slotsPerEpoch or voteInclusionEpochs is not rule version 1's is
    // reported, each value alone, not run silently. The file's first case,
    // its clock doctored.
    let v = file();
    let case = &v["cases"][0];
    assert!(Run::new(case).io.is_empty(), "the file's own clock is rule version 1's");
    for (name, other) in [("slotMs", "6000"), ("slotsPerEpoch", "4"), ("voteInclusionEpochs", "3")] {
        let mut doctored = case.clone();
        doctored["clock"][name] = Json::String(other.into());
        let io = Run::new(&doctored).io;
        assert_eq!(io.len(), 1, "{name}: {io:?}");
        assert!(io[0].starts_with(&format!("[replay] clock: {name} {other}, rule version 1's ")), "{name}: {io:?}");
    }
}

/// The first block of `case` that starts a walk (the first case's block 4).
fn first_walk(case: &Json) -> usize {
    case["ops"].as_array().unwrap().iter().position(|op| op["expect"]["walkDays"] != serde_json::json!([])).unwrap()
}

/// `case` run through its block `i`.
fn run_to(case: &Json, i: usize) -> Run<'_> {
    let mut r = Run::new(case);
    for (j, op) in case["ops"].as_array().unwrap().iter().enumerate().take(i + 1) {
        r.block(op, j).unwrap();
    }
    r
}

#[test]
fn a_walk_day_off_the_curve_is_reported() {
    // walkDays, the oracle's: a day whose issuance is not chain-econ's
    // curve, or whose slots are not the clock's, is reported under the
    // origin `sources` gives it; so is a day list other than the walk's,
    // even when each listed day's figures are that day's own. The first
    // case's first walk (block 4), its day doctored.
    let v = file();
    let mut case = v["cases"][0].clone();
    let i = first_walk(&case);
    case["ops"][i]["expect"]["walkDays"][0]["issuance"] = Json::String("1".into());
    case["ops"][i]["expect"]["walkDays"][0]["slots"] = Json::String("1".into());
    let r = run_to(&case, i);
    let walk: Vec<&String> = r.io.iter().filter(|l| l.contains("walkDays")).collect();
    assert_eq!(walk.len(), 2, "{:?}", r.io);
    assert!(walk.iter().all(|l| l.starts_with("[oracle] ")), "{walk:?}");
    assert!(walk[0].contains("issuance 1") && walk[1].contains("slots 1"), "{walk:?}");
    // The walk's one day moved to the next, its issuance and slots the
    // next day's own: only the day list is wrong.
    let mut case = v["cases"][0].clone();
    assert_eq!(case["ops"][i]["expect"]["walkDays"].as_array().unwrap().len(), 1, "block {i}'s walk is one day");
    let day = n64(&case["ops"][i]["expect"]["walkDays"][0]["day"]) as u32;
    let (issuance, slots) = {
        let r = Run::new(&case);
        walk_day(&r.sched, r.rules.issuance_start_day, day + 1)
    };
    let d = &mut case["ops"][i]["expect"]["walkDays"][0];
    d["day"] = Json::from(day + 1);
    d["issuance"] = Json::String(issuance.to_string());
    d["slots"] = Json::String(slots.to_string());
    let r = run_to(&case, i);
    let walk: Vec<&String> = r.io.iter().filter(|l| l.contains("walkDays")).collect();
    let want = format!(": walkDays: days [{}], the walk's [{day}]", day + 1);
    assert!(walk.len() == 1 && walk[0].starts_with("[oracle] ") && walk[0].ends_with(&want), "{:?}", r.io);
}

#[test]
fn each_line_carries_its_origin() {
    // One line of each origin, each labelled where it is made: a unit's
    // `named` (`models`), the walk's start (`oracle`), an AwardDay record
    // the file leaves out (`bookkeeping`), and two of the replay's own, a
    // rule value (Run::new's) and a family the block's expect no longer
    // names. The first case's first walk (block 4), doctored.
    let v = file();
    let mut case = v["cases"][0].clone();
    let i = first_walk(&case);
    let bps = int(&case["rules"]["proposerShareBps"]) + 1;
    case["rules"]["proposerShareBps"] = Json::String(bps.to_string());
    let e = &mut case["ops"][i]["expect"];
    let named = e["units"][0]["named"].as_bool().unwrap();
    e["units"][0]["named"] = Json::Bool(!named);
    let first = n64(&e["start"]["firstDay"]);
    e["start"]["firstDay"] = Json::from(first - 1);
    e["bookkeeping"]["AwardDay"].as_array_mut().unwrap().pop();
    e["post"].as_object_mut().unwrap().remove("SettleCursor");
    let r = run_to(&case, i);
    let lines: Vec<&String> = r.io.iter().chain(&r.post).chain(&r.bookkeeping).collect();
    for (label, about) in [
        ("[models] ", ": unit 0: named "),
        ("[oracle] ", ": start "),
        ("[bookkeeping] ", ": bookkeeping: AwardDay: a record the file does not give"),
        ("[replay] ", "rules: proposerShareBps "),
        ("[replay] ", ": SettleCursor changed, which the block's expect does not name"),
    ] {
        assert!(lines.iter().any(|l| l.starts_with(label) && l.contains(about)), "{label}{about}: {lines:?}");
    }
    let labels = ["[models] ", "[oracle] ", "[bookkeeping] ", "[replay] "];
    assert!(lines.iter().all(|l| labels.iter().any(|p| l.starts_with(p))), "{lines:?}");
    assert!(r.shape.is_empty(), "{:?}", r.shape);
}

#[test]
fn a_case_without_sources_is_a_shape_line() {
    // A case with no `sources` still runs: one shape line says so, a
    // value's line is labelled `[no origin]`, the replay's own `[replay]`.
    let v = file();
    let mut case = v["cases"][0].clone();
    case.as_object_mut().unwrap().remove("sources");
    let i = first_walk(&case);
    let e = &mut case["ops"][i]["expect"];
    let named = e["units"][0]["named"].as_bool().unwrap();
    e["units"][0]["named"] = Json::Bool(!named);
    e["post"].as_object_mut().unwrap().remove("SettleCursor");
    let r = run_to(&case, i);
    assert_eq!(r.shape, ["sources: none, so no value has an origin"]);
    assert!(r.io.iter().any(|l| l.starts_with("[no origin] ") && l.contains(": unit 0: named ")), "{:?}", r.io);
    assert!(r.io.iter().any(|l| l.starts_with("[replay] ") && l.contains(": SettleCursor changed")), "{:?}", r.io);
}
