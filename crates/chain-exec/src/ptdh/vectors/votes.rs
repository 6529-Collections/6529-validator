//! Credit, votes, ratings and bindings (the integration lane's steps):
//! CREDIT, VOTE_SET, PTDH_RATE, RATING_SET, RATING_REDUCE, BIND, UNBIND and
//! IDENTITY_CREATE, each run through the validator's own code and compared
//! where the vectors pin it (the file's `format.operations` and
//! `format.changes`). A field a step pins that this file doesn't compare
//! fails the step.
//!
//! The handlers here don't run over `once`, which the grant operations do:
//! PTDH_RATE and RATING_SET start from RATING_SET's opWork, which prices
//! RATING_SET's own reads. So each runs over `Logged`, which keeps the
//! first read of every key and the keys written, and the comparison takes:
//! - the checks' reads in order (`reads`), then the effects': their pTDH
//!   reads as a set (`effectReads`), and any other only of a record the
//!   effects write, the effects' own updates, which the reference's log
//!   leaves out. Not in the log either: the TDH day's stand-in record,
//!   which `cap(p)` reads where the reference reads its leaves, and the
//!   records step 9 read;
//! - `readRu`, worked out from the logged reads in P65 section 12's
//!   two-price class with their presence, and `computeRu`, what the
//!   handler charged beside them and RATING_SET's rows for the target kind.
//!
//! VOTE_SET's credit and factor are those its handler's check 15 worked
//! out (`handlers::decisions::check_15`); its reads are its credit's:
//! cap(p)'s BoundAt, SignerChange where defined, then section 5's pTDH
//! reads, each at the read price. A binding's reads are the mask upkeep's
//! (`maskReads`).
//!
//! The world's height follows the reference's log: a rating writes at its
//! height and the next block is one on; VOTE_SET's block is its height.
//! BIND and IDENTITY_CREATE write the world's height.

use std::cell::RefCell;
use std::collections::BTreeSet;

use chain_state::keys::{self, family as fam};
use chain_state::state::{Entries, StateError, StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::B32;
use chain_tx::header::TxHeader;
use chain_tx::ids;
use chain_tx::ops::{IdentityCreate, Op, RatingSet, TARGET_WAVE};
use chain_tx::ptdh_ops::PtdhRate;
use chain_tx::wave_ops::VoteSet;
use serde_json::Value as Json;

use super::tx::{code_detail, signer_of};
use super::{addr, b32, bytes, named, reads_of, result_of, s, u, World};
use crate::decisions::credit::{self as dcredit, Rows};
use crate::error::Fail;
use crate::handlers::decisions::check_15;
use crate::handlers::Cx;
use crate::meter::Meter;
use crate::params::Block;
use crate::ptdh::{holder, signer};
use crate::signer::Signer;
use crate::typed::{self, AddressBinding, Decision, Meta, PtdhGrant, Vote};

/// A handler's state that keeps the first read of each key, with whether
/// the record was there, every key written, and any range read. Keys step 9
/// read are taken as read before it runs.
struct Logged<'a> {
    inner: &'a mut dyn StateWrite,
    seen: RefCell<BTreeSet<Vec<u8>>>,
    log: RefCell<Vec<(Vec<u8>, bool)>>,
    written: BTreeSet<Vec<u8>>,
    ranged: RefCell<Vec<Vec<u8>>>,
}

/// What a run over `Logged` read and wrote.
struct Trace {
    reads: Vec<(Vec<u8>, bool)>,
    written: BTreeSet<Vec<u8>>,
}

const NO_TRACE: Trace = Trace { reads: Vec::new(), written: BTreeSet::new() };

impl<'a> Logged<'a> {
    fn new(inner: &'a mut dyn StateWrite, read_before: &[Vec<u8>]) -> Logged<'a> {
        Logged {
            inner,
            seen: RefCell::new(read_before.iter().cloned().collect()),
            log: RefCell::new(Vec::new()),
            written: BTreeSet::new(),
            ranged: RefCell::new(Vec::new()),
        }
    }

    /// What it logged. The vectors' read logs list keys, so a range read,
    /// which none of these steps' code makes, couldn't be compared, and
    /// fails.
    fn take(self) -> Result<Trace, String> {
        if let Some(prefix) = self.ranged.into_inner().first() {
            return Err(format!("a range read under {prefix:02x?}, which no read log pins"));
        }
        Ok(Trace { reads: self.log.into_inner(), written: self.written })
    }
}

impl StateView for Logged<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        let v = self.inner.get(key)?;
        if self.seen.borrow_mut().insert(key.to_vec()) {
            self.log.borrow_mut().push((key.to_vec(), v.is_some()));
        }
        Ok(v)
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        self.ranged.borrow_mut().push(prefix.to_vec());
        self.inner.range_counted(prefix, count)
    }
}

impl StateWrite for Logged<'_> {
    fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), StateError> {
        self.written.insert(key.to_vec());
        self.inner.set(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StateError> {
        self.written.insert(key.to_vec());
        self.inner.delete(key)
    }
}

/// A key's family, P69's stand-in SignerChange (0x011F, which chain-state
/// doesn't register yet) included.
fn family(key: &[u8]) -> u16 {
    keys::family_of(key).unwrap_or(match key {
        [hi, lo, ..] => u16::from_be_bytes([*hi, *lo]),
        _ => 0,
    })
}

fn is_ptdh(key: &[u8]) -> bool {
    matches!(family(key), fam::PTDH_SCOPE..=0x081E)
}

/// A field the vectors pin that this replay doesn't compare fails the step,
/// so a new pin is never passed over.
fn known(o: &Json, fields: &[&str]) -> Result<(), String> {
    match o.as_object().ok_or("an object")?.keys().find(|k| !fields.contains(&k.as_str())) {
        Some(k) => Err(format!("a field this replay doesn't compare: {k}")),
        None => Ok(()),
    }
}

/// The records step 9 read for this header: the principal's Principal, a
/// wallet signer's AddressBinding, a session key's SessionKey and grant.
fn read_by_step_9(h: &TxHeader, signer: &Signer) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    if h.principal != [0; 32] {
        out.push(keys::principal(&h.principal));
        match signer {
            Signer::Wallet { address } => out.push(keys::address_binding(address)),
            Signer::SessionKey { key_id, grant_id, .. } => {
                out.push(keys::session_key(&h.principal, key_id));
                out.push(keys::capability(grant_id));
            }
            _ => {}
        }
    }
    out
}

/// What a handler run left: its result, what it read and wrote, and its
/// meter's opWork.
struct Ran {
    result: (u16, u32),
    trace: Trace,
    op_work: u64,
}

/// Runs a handler over `Logged` as a transaction runs it, at `block`, with
/// the world's rules and TDH lists. Its writes land when it succeeds.
fn run_handler(
    w: &mut World,
    h: &TxHeader,
    signer: &Signer,
    block: Block,
    tx_id: &B32,
    read_before: &[Vec<u8>],
    f: impl FnOnce(&mut dyn StateWrite, &Cx<'_>) -> Result<(), Fail>,
) -> Result<Ran, String> {
    let params = w.params();
    let meter = Meter::unlimited();
    let ordinal = crate::EntryOrdinal::new();
    let lists = std::mem::take(&mut w.lists);
    let mut trace = None;
    let ran = w.apply(|s| {
        let mut l = Logged::new(s, read_before);
        let cx = Cx {
            header: h,
            tx_id,
            signer,
            block: &block,
            params: &params,
            tdh: &lists,
            rosters: &crate::consensus::NoRosters,
            meter: &meter,
            fee: None,
            entry_ordinal: &ordinal,
            cosigners: &[],
            signer_key: None,
            signed: &[],
        };
        let r = f(&mut l, &cx);
        trace = Some(l.take());
        r
    });
    w.lists = lists;
    let result = code_detail(&ran?)?;
    Ok(Ran { result, trace: trace.ok_or("the handler never ran")??, op_work: meter.op_work() })
}

/// The checks' reads in order against `reads`; after them, the pTDH reads
/// as a set against `effectReads`, and any other only of a record the
/// effects write. `t.reads` is already rid of what the reference doesn't
/// log.
fn compare_logged(st: &Json, t: &Trace) -> Result<(), String> {
    let want = reads_of(&st["reads"])?;
    let got: Vec<(String, String)> = t.reads.iter().map(|(k, _)| named(k)).collect();
    if got.len() < want.len() || got[..want.len()] != want[..] {
        return Err(format!("reads {got:?}, want {want:?}"));
    }
    let after = &t.reads[want.len()..];
    if let Some((k, _)) = after.iter().find(|(k, _)| !is_ptdh(k) && !t.written.contains(k)) {
        return Err(format!("{:?}, read after the checks and not written: reads {got:?}, want {want:?}", named(k)));
    }
    let mut got_effects: Vec<(String, String)> =
        after.iter().filter(|(k, _)| is_ptdh(k)).map(|(k, _)| named(k)).collect();
    let mut want_effects = reads_of(&st["effectReads"])?;
    got_effects.sort();
    want_effects.sort();
    if got_effects != want_effects {
        return Err(format!("effect reads {got_effects:?}, want {want_effects:?}"));
    }
    Ok(())
}

/// What the reference's log for a rating holds: not the TDH day's stand-in
/// record `cap(p)` reads where the reference reads its leaves, nor the Meta
/// read right before it that finds the day. PTDH_RATE's check 4 reads Meta
/// first, and logs it, so there `cap(g)` reads only the day's record.
fn rating_log(t: Trace) -> Trace {
    let n = t.reads.len();
    let reads = (0..n)
        .filter(|&i| {
            let f = family(&t.reads[i].0);
            let day_next = i + 1 < n && family(&t.reads[i + 1].0) == fam::TDH_DAY;
            f != fam::TDH_DAY && !(f == fam::META && day_next)
        })
        .map(|i| t.reads[i].clone())
        .collect();
    Trace { reads, written: t.written }
}

/// What RATING_SET's rows charge for its target kind, beside the handler's
/// own reads and compute: an identity's cap wallets, at the cap price; a
/// wave's WavesImport, Wave and RaterCount reads, and the reads of the
/// rater's membership reader, at the read price.
fn rating_set_side(w: &World, wave: bool, logged: &[(Vec<u8>, bool)]) -> u64 {
    let p = w.rules.prices();
    let count = |f: &dyn Fn(u16) -> bool| logged.iter().filter(|(k, _)| f(family(k))).count() as u64;
    match wave {
        true => {
            let reader = count(&|f| matches!(f, fam::GROUP | fam::GROUP_DEF | fam::GROUP_MEMBER | fam::BOUND_AT));
            chain_tx::work::wave_rating_work(&w.rules) + reader * p.read()
        }
        false => count(&|f| f == fam::BOUND_AT) * p.cap_wallet(),
    }
}

/// Whose reads P65 section 12 prices at the present or absent price.
enum TwoPrice {
    /// PTDH_RATE's: its grant, Meta, scope, g's Principal, a wallet
    /// grantee's AddressBinding and g's PtdhHolder; g is known once the
    /// grant is there.
    PtdhRate { g: Option<B32> },
    /// RATING_SET's: check 5's PtdhHolder and PtdhGrant.
    RatingSet,
}

/// `readRu`: the logged reads in the two-price class, each at the present
/// or absent price.
fn two_price_ru(w: &World, logged: &[(Vec<u8>, bool)], class: &TwoPrice) -> u64 {
    let p = w.rules.prices();
    let priced = |k: &[u8]| match class {
        TwoPrice::PtdhRate { g } => {
            matches!(family(k), fam::PTDH_GRANT | fam::META | fam::PTDH_SCOPE | fam::ADDRESS_BINDING)
                || g.is_some_and(|g| k == keys::principal(&g) || k == keys::ptdh_holder(holder::PRINCIPAL, &g))
        }
        TwoPrice::RatingSet => matches!(family(k), fam::PTDH_HOLDER | fam::PTDH_GRANT),
    };
    logged.iter().filter(|(k, _)| priced(k)).map(|(_, present)| if *present { p.read() } else { p.absent() }).sum()
}

fn rating_set_of(b: &Json) -> Result<RatingSet, String> {
    Ok(RatingSet {
        matter: u(&b["matter"])? as u8,
        target_kind: u(&b["targetKind"])? as u8,
        target: b32(&b["target"])?,
        category: b32(&b["category"])?,
        category_name: s(&b["categoryName"])?.to_string(),
        value: b["value"].as_i64().ok_or("value")?,
        prior_version: u(&b["priorVersion"])?,
    })
}

/// `readRu`, then `computeRu` as what the handler charged beyond it.
fn compare_charge(st: &Json, read_ru: u64, own: u64) -> Result<(), String> {
    let (want_read, want_compute) = (u(&st["readRu"])?, u(&st["computeRu"])?);
    if read_ru != want_read {
        return Err(format!("readRu {read_ru}, want {want_read}"));
    }
    if own.checked_sub(read_ru) != Some(want_compute) {
        return Err(format!("the handler's own charge {own} less readRu {read_ru}, want computeRu {want_compute}"));
    }
    Ok(())
}

/// The signing key's Capability, which step 9 resolved, against the step's
/// `sessionGrant`: null for a wallet.
fn compare_session_grant(st: &Json, signer: &Signer) -> Result<(), String> {
    let want = match &st["sessionGrant"] {
        Json::Null => None,
        g => Some(b32(g)?),
    };
    let got = match signer {
        Signer::SessionKey { grant_id, .. } => Some(*grant_id),
        _ => None,
    };
    if got != want {
        return Err(format!("the session grant {got:?}, want {want:?}"));
    }
    Ok(())
}

const RATING_FIELDS: [&str; 12] = [
    "op",
    "principal",
    "signer",
    "sessionGrant",
    "height",
    "body",
    "result",
    "reads",
    "effectReads",
    "readRu",
    "computeRu",
    "root",
];

const RATING_BODY: [&str; 7] = ["matter", "targetKind", "target", "category", "categoryName", "value", "priorVersion"];

const PTDH_RATE_BODY: [&str; 8] =
    ["matter", "targetKind", "target", "category", "categoryName", "value", "priorVersion", "grantId"];

/// The id the handlers run under: a rating's and a vote's effects make no
/// object, so they never read it, and any id does.
const ANY_TX: B32 = [0x7e; 32];

/// PTDH_RATE and RATING_SET, run as a transaction runs them, at the height
/// the step gives; the next block is one on.
fn rating(w: &mut World, st: &Json, ptdh_rate: bool) -> Result<(), String> {
    known(st, &RATING_FIELDS)?;
    known(&st["body"], if ptdh_rate { &PTDH_RATE_BODY[..] } else { &RATING_BODY[..] })?;
    let height = u(&st["height"])?;
    let r = rating_at(w, st, ptdh_rate, height);
    w.height = height + 1;
    r
}

fn rating_at(w: &mut World, st: &Json, ptdh_rate: bool, height: u64) -> Result<(), String> {
    let rs = rating_set_of(&st["body"])?;
    let wave = rs.target_kind == TARGET_WAVE;
    let (h, signer) = signer_of(w, st)?;
    compare_session_grant(st, &signer)?;
    let want = result_of(&st["result"])?;
    let op = match ptdh_rate {
        true => Op::PtdhRate(PtdhRate { rating: rs, grant_id: b32(&st["body"]["grantId"])? }),
        false => Op::RatingSet(rs),
    };
    // PTDH_RATE runs step 6, then step 9's 0x2811, as the grant operations
    // do; RATING_SET only its handler. The validator's table has no rule
    // set with the pTDH row and without the waves row, so with the vectors'
    // waves row out of force step 6's wave rule is judged as such a rule set
    // would: a wave target is 0x010D at field 2, after field 1's matter
    // (P61 1.15). A wave target is the only PTDH_RATE the gate refuses for
    // the waves row (`ptdh::needs_waves`), and step 6 has refused it first,
    // so without the waves row the gate has nothing left to refuse.
    if ptdh_rate {
        let params = w.params();
        let early = match op.check(&h, &params.rules) {
            Err(r) if r.detail >> 16 == 1 => Err(r),
            _ if wave && !w.waves_row => Err(Reject::field(codes::FIELD_RULE, 2, 0)),
            r => r,
        }
        .map_err(Fail::Rule)
        .and_then(|()| match w.waves_row {
            true => crate::ptdh::gate(&w.view(), &params.rules, &op),
            false => Ok(()),
        });
        if early.is_err() {
            let got = code_detail(&early)?;
            if got != want {
                return Err(format!("result {got:?} before the handler, want {want:?}"));
            }
            compare_logged(st, &NO_TRACE)?;
            return compare_charge(st, 0, 0);
        }
    }
    // The grantor, whose Principal and PtdhHolder PTDH_RATE prices.
    let class = match &op {
        Op::PtdhRate(o) => {
            let view = w.view();
            let gk = keys::ptdh_grant(&o.grant_id);
            let there = chain_state::records::exists(&view, &gk).map_err(|e| format!("{e:?}"))?;
            TwoPrice::PtdhRate {
                g: match there {
                    true => Some(typed::get::<PtdhGrant, _>(&view, &gk).map_err(|e| format!("{e:?}"))?.grantor),
                    false => None,
                },
            }
        }
        _ => TwoPrice::RatingSet,
    };
    let block = Block { height, time_ms: w.now };
    let before = read_by_step_9(&h, &signer);
    let ran = run_handler(w, &h, &signer, block, &ANY_TX, &before, |s, cx| match &op {
        Op::PtdhRate(o) => crate::ptdh::rate::rate(s, cx, o),
        Op::RatingSet(o) => crate::handlers::rating::set(s, cx, o),
        _ => unreachable!("a rating"),
    })?;
    if ran.result != want {
        return Err(format!("result {:?}, want {want:?}", ran.result));
    }
    let t = rating_log(ran.trace);
    compare_logged(st, &t)?;
    let side = rating_set_side(w, wave, &t.reads);
    let own = ran.op_work.checked_sub(side).ok_or_else(|| format!("op_work {} below {side}", ran.op_work))?;
    compare_charge(st, two_price_ru(w, &t.reads, &class), own)
}

const VOTE_FIELDS: [&str; 10] =
    ["op", "principal", "height", "body", "credit", "factor", "result", "reads", "readRu", "root"];

const VOTE_BODY: [&str; 6] =
    ["decisionId", "expectedConfigVersion", "entryId", "amount", "priorVoteVersion", "budgetScope"];

/// VOTE_SET, through its handler at the step's height: the result, check
/// 15's credit and factor, and the credit's reads and their price.
fn vote(w: &mut World, st: &Json) -> Result<(), String> {
    known(st, &VOTE_FIELDS)?;
    let b = &st["body"];
    known(b, &VOTE_BODY)?;
    let o = VoteSet {
        decision_id: b32(&b["decisionId"])?,
        expected_config_version: u(&b["expectedConfigVersion"])? as u32,
        entry_id: b32(&b["entryId"])?,
        amount: b["amount"].as_i64().ok_or("amount")?,
        prior_vote_version: u(&b["priorVoteVersion"])?,
        budget_scope: u(&b["budgetScope"])? as u8,
    };
    let p = b32(&st["principal"])?;
    let height = u(&st["height"])?;
    w.height = height;
    // The step names no signer: step 9 isn't what it pins, and VOTE_SET's
    // handler reads none.
    let h = TxHeader { principal: p, key_type: 1, ..TxHeader::default() };
    let signer = Signer::Wallet { address: [0; 20] };
    let block = Block { height, time_ms: w.now };
    // A vote toward 0 reads no credit (format.operations): its size is no
    // more than the old vote's, with no change of sign.
    let old = typed::get::<Vote, _>(&w.view(), &keys::vote(&p, &o.decision_id, &o.entry_id))
        .map_err(|e| format!("{e:?}"))?
        .value;
    let toward_zero = o.amount.unsigned_abs() <= old.unsigned_abs() && i128::from(o.amount) * i128::from(old) >= 0;
    check_15::take();
    let ran = run_handler(w, &h, &signer, block, &ANY_TX, &[keys::principal(&p)], |s, cx| {
        crate::handlers::decisions::vote_set(s, cx, &o)
    })?;
    let seen = check_15::take();
    if seen.is_none() != toward_zero {
        return Err(format!("check 15 read a credit: {}, for a vote toward 0: {toward_zero}", seen.is_some()));
    }
    // A vote toward 0 has credit 0 and the full factor, as the reference
    // logs it.
    let (credit, factor) = seen.unwrap_or((0, signer::FULL));
    let want = (u128::from(u(&st["credit"])?), u(&st["factor"])?);
    if (credit, u64::from(factor)) != want {
        return Err(format!("check 15's credit and factor ({credit}, {factor}), want {want:?}"));
    }
    let want = result_of(&st["result"])?;
    if ran.result != want {
        return Err(format!("result {:?}, want {want:?}", ran.result));
    }
    // The credit's reads: cap(p)'s BoundAt, SignerChange, section 5's.
    let reads: Vec<(String, String)> = ran
        .trace
        .reads
        .iter()
        .filter(|(k, _)| family(k) == fam::BOUND_AT || *k == signer::injected::key(&p) || is_ptdh(k))
        .map(|(k, _)| named(k))
        .collect();
    let want_reads = reads_of(&st["reads"])?;
    if reads != want_reads {
        return Err(format!("reads {reads:?}, want {want_reads:?}"));
    }
    // Each at the read price, present or not (P65 section 12), and nothing
    // else on the handler's meter.
    let want_ru = u(&st["readRu"])?;
    let priced = w.rules.prices().read() * reads.len() as u64;
    if ran.op_work != want_ru || priced != want_ru {
        return Err(format!("readRu {} ({} reads at {priced}), want {want_ru}", ran.op_work, reads.len()));
    }
    Ok(())
}

/// CREDIT: section 5's credit as the vote scan reads it, unscaled.
fn credit(w: &World, st: &Json) -> Result<(), String> {
    known(st, &["op", "principal", "decision", "credit"])?;
    let p = b32(&st["principal"])?;
    let d_id = b32(&st["decision"])?;
    let view = w.view();
    let d = typed::get::<Decision, _>(&view, &keys::decision(&d_id)).map_err(|e| format!("{e:?}"))?;
    let got =
        dcredit::credit(&view, &w.lists, &p, &d_id, &d, u128::MAX, Rows::of(&w.rules)).map_err(|e| format!("{e:?}"))?;
    let want = u128::from(u(&st["credit"])?);
    if got != want {
        return Err(format!("credit {got}, want {want}"));
    }
    Ok(())
}

/// Each of the step's `writes` [family, key, value or null] as the state
/// now holds it. The root the harness compares after the step covers any
/// write the step doesn't list.
fn compare_writes(w: &World, st: &Json) -> Result<(), String> {
    let view = w.view();
    for wr in st["writes"].as_array().ok_or("writes")? {
        let key = bytes(&wr[1])?;
        if named(&key).0 != s(&wr[0])? {
            return Err(format!("a write of {} as {}", s(&wr[1])?, wr[0]));
        }
        let want = match &wr[2] {
            Json::Null => None,
            v => Some(bytes(v)?),
        };
        let got = view.get(&key).map_err(|e| format!("{e:?}"))?;
        if got != want {
            return Err(format!("{} {} holds {got:?}, want {want:?}", wr[0], s(&wr[1])?));
        }
    }
    Ok(())
}

/// The mask upkeep's reads against the step's `maskReads`, and their price
/// and the write's compute against `readRu` and `computeRu`.
fn compare_mask(w: &World, st: &Json, logged: &[(Vec<u8>, bool)], charged: u64) -> Result<(), String> {
    let mask: Vec<&(Vec<u8>, bool)> = logged.iter().filter(|(k, _)| is_ptdh(k)).collect();
    let got: Vec<(String, String)> = mask.iter().map(|(k, _)| named(k)).collect();
    let want = reads_of(&st["maskReads"])?;
    if got != want {
        return Err(format!("mask reads {got:?}, want {want:?}"));
    }
    let p = w.rules.prices();
    let ru: u64 = mask.iter().map(|(_, present)| if *present { p.read() } else { p.absent() }).sum();
    let want_ru = u(&st["readRu"])?;
    let want_compute = u(&st["computeRu"])?;
    if ru != want_ru || charged != want_ru + want_compute {
        return Err(format!("mask readRu {ru} and charge {charged}, want {want_ru} and {}", want_ru + want_compute));
    }
    Ok(())
}

const UNBIND_FIELDS: [&str; 9] =
    ["op", "principal", "wallet", "index", "maskReads", "readRu", "computeRu", "root", "writes"];

const BIND_FIELDS: [&str; 10] =
    ["op", "principal", "wallet", "index", "via", "maskReads", "readRu", "computeRu", "root", "writes"];

/// BIND and UNBIND: 1.14's binding or unbinding with the mask upkeep
/// (`membership::bind`, `unbind`), as a transaction's does, a binding on
/// Meta's day at the world's height.
fn binding(w: &mut World, st: &Json, bind: bool) -> Result<(), String> {
    known(st, if bind { &BIND_FIELDS[..] } else { &UNBIND_FIELDS[..] })?;
    let p = b32(&st["principal"])?;
    let wallet = addr(&st["wallet"])?;
    let index = u(&st["index"])? as u8;
    let ptdh = w.rules.ptdh();
    let height = w.height;
    let prices = w.rules.prices();
    if !bind {
        let b = typed::get::<AddressBinding, _>(&w.view(), &keys::address_binding(&wallet))
            .map_err(|e| format!("{e:?}"))?;
        if b.index != index {
            return Err(format!("the wallet sits at index {}, want {index}", b.index));
        }
    }
    let via = match bind {
        true => u(&st["via"])? as u8,
        false => 0,
    };
    let day = typed::get::<Meta, _>(&w.view(), &keys::meta()).map_err(|e| format!("{e:?}"))?.tdh_cycle_current;
    let mut trace = None;
    let rules = w.rules.clone();
    let reads = w
        .apply(|s| {
            let mut l = Logged::new(s, &[]);
            let r = match bind {
                true => crate::membership::bind(&mut l, &p, &wallet, via, day, height, ptdh),
                false => crate::membership::unbind(&mut l, &p, &wallet, &rules),
            };
            trace = Some(l.take());
            r.map_err(Fail::Stop)
        })?
        .map_err(|f| format!("{f:?}"))?;
    if bind {
        let after = typed::get::<AddressBinding, _>(&w.view(), &keys::address_binding(&wallet))
            .map_err(|e| format!("{e:?}"))?;
        if after.index != index {
            return Err(format!("bound at index {}, want {index}", after.index));
        }
    }
    compare_writes(w, st)?;
    compare_mask(w, st, &trace.ok_or("no binding ran")??.reads, reads.ru(prices))
}

/// IDENTITY_CREATE under native membership, through its handler, at the
/// world's height and time.
fn identity_create(w: &mut World, st: &Json) -> Result<(), String> {
    known(st, &["op", "wallet", "txId", "principal", "maskReads", "readRu", "computeRu", "root", "writes"])?;
    let wallet = addr(&st["wallet"])?;
    let tx_id = b32(&st["txId"])?;
    let want_p = b32(&st["principal"])?;
    let p = ids::object_id(&tx_id, 0, ids::kind::PRINCIPAL);
    if p != want_p {
        return Err(format!("the new identity {p:?}, want {want_p:?}"));
    }
    let h = TxHeader { key_type: 1, key_id: chain_tx::hash::address_word(&wallet), ..TxHeader::default() };
    let signer = Signer::PreIdentity { address: wallet };
    let body = IdentityCreate { legacy_id: [0; 16], handle: String::new(), profile_doc_cid: vec![] };
    let block = w.block();
    let ran = run_handler(w, &h, &signer, block, &tx_id, &[], |s, cx| crate::handlers::identity::create(s, cx, &body))?;
    if ran.result != (0, 0) {
        return Err(format!("IDENTITY_CREATE {:?}", ran.result));
    }
    compare_writes(w, st)?;
    compare_mask(w, st, &ran.trace.reads, ran.op_work)
}

/// RATING_REDUCE: the rating scan's reduction of one rating, and, under the
/// pTDH row, its `used` rule.
fn rating_reduce(w: &mut World, st: &Json) -> Result<(), String> {
    known(st, &["op", "rater", "matter", "i", "num", "den", "cut", "root", "writes"])?;
    let rater = b32(&st["rater"])?;
    let matter = u(&st["matter"])? as u8;
    let i = u(&st["i"])? as u32;
    let (num, den) = (u(&st["num"])?, u(&st["den"])?);
    let ptdh = w.rules.ptdh();
    let done = w
        .apply(|s| {
            let done = crate::ratings::lists::reduce_one(s, &rater, matter, i, num, den)?;
            if ptdh {
                crate::ptdh::own::scan_cut(s, &rater, matter, &done.via_grant, done.cut)?;
            }
            Ok(done)
        })?
        .map_err(|f| format!("{f:?}"))?;
    let want = u(&st["cut"])?;
    if done.cut != want {
        return Err(format!("cut {}, want {want}", done.cut));
    }
    compare_writes(w, st)
}

/// The integration lane's steps; false for any other.
pub(super) fn step(w: &mut World, st: &Json) -> Result<bool, String> {
    match s(&st["op"])? {
        "CREDIT" => credit(w, st)?,
        "VOTE_SET" => vote(w, st)?,
        "PTDH_RATE" => rating(w, st, true)?,
        "RATING_SET" => rating(w, st, false)?,
        "RATING_REDUCE" => rating_reduce(w, st)?,
        "BIND" => binding(w, st, true)?,
        "UNBIND" => binding(w, st, false)?,
        "IDENTITY_CREATE" => identity_create(w, st)?,
        _ => return Ok(false),
    }
    Ok(true)
}
