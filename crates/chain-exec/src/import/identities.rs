//! Kind 1, the identity import (P61 1.14, rule version 6): 6529.io's
//! identities, reserved handles, NFTDelegation's delegations and REP and NIC
//! ratings, from the Identities v1 file (`chain_tx::identities`) whose
//! keccak256 is `importFileHash` (0x061B). Its cursor is `IdentityImport`.
//!
//! - **The plan** ([`ImportPlan`]): the file as a list of units, each
//!   written whole in one block, in 1.14's order: A one per identity, B one
//!   per reserved handle, C one per delegation, D1 one per REP category, D2
//!   one per rating, D3 one per (rater, matter), D4 one per total, E the
//!   end.
//! - **Once a block** it reads and then writes `NumberCounter[(1, zero)]`
//!   (PRINCIPAL), `NumberCounter[(4, zero)]` (REP_CATEGORY) and
//!   MembershipLog: three records; the cursor, the runner's, is the fourth.
//!   Unit E reads Meta.
//! - **The gate** ([`gate`]): step 9's first identity check, 0x210D
//!   IMPORT_RUNNING until this import has completed.
//!
//! Assumption, for the spec-reference lane: a counter a block reads as
//! absent and whose units assign no number of its kind stays absent (the
//! value read is written back), as `typed::put` of a zero record does.

use std::collections::BTreeMap;
use std::sync::Arc;

use chain_state::keys::{self, DelegationKey};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::{address_word, B32, ZERO32};
use chain_tx::identities::{self as file, IdentitiesFile, REP};
use chain_tx::ids;
use chain_tx::rules::Rules;
use chain_tx::schedule::Schedule;
use chain_tx::schema::Value;

use super::{FileRefused, Imports, Kind, Plan, Units};
use crate::error::{ExecError, Fail};
use crate::numbers::kind;
use crate::ratings::lists::ALL;
use crate::typed::{
    self, AddressBinding, BoundAt, Category, Delegation, Handle, IdentityImport, IdentitySwitch, LegacyId,
    MembershipLog, Meta, Principal, Profile, RaterAt, RaterBudget, Rating, RatingAt, RatingScan, RatingTotal,
};

/// This kind's number.
pub const KIND: u8 = 1;
/// `importFileHash` (0x061B, bytes32): the Identities v1 file's keccak256.
pub const IMPORT_FILE_HASH: u16 = chain_tx::params::IMPORT_FILE_HASH;
/// The file's name beside the genesis files.
pub const FILE: &str = "identities";
/// The most bytes the file may hold, 256 MiB (P61 4.7 rule 1): a node
/// checks the length before it reads or hashes the file, and refuses a
/// longer one as broken (0x2C27 field 5) whatever its hash.
pub const MAX_FILE_BYTES: u64 = 268_435_456;
/// The records a block that runs this kind's units writes once, the
/// cursor apart: the two counters and MembershipLog.
pub const ONCE_RECORDS: u64 = 3;
/// The most records one unit writes (P61 1.14):
/// an identity of 16 wallets with a profile, a handle and a CID, as unit 0,
/// which writes IdentitySwitch too. No unit counts or writes XtdhStanding,
/// as in the reference's `_unit_records`: rule version 6 neither writes
/// nor reads it (1.14), and 4.7 rule 2 refuses a non-zero `xtdh`.
pub const MAX_UNIT_RECORDS: u64 = 88;
/// AddressBinding's `via` for an imported wallet.
pub const VIA_IMPORTED: u8 = 7;
/// DELEGATION_SET and DELEGATION_REVOKE (P61 1.14), which the gate holds
/// back at principal zero too.
pub const DELEGATION_SET: u16 = 0x0120;
pub const DELEGATION_REVOKE: u16 = 0x0121;

/// The identity import, as the runner sees it.
#[derive(Clone, Copy, Debug)]
pub struct Identities;

impl Kind for Identities {
    fn id(&self) -> u8 {
        KIND
    }
    fn name(&self) -> &'static str {
        "identities"
    }
    fn file_name(&self) -> &'static str {
        FILE
    }
    fn hash_key(&self) -> u16 {
        IMPORT_FILE_HASH
    }
    fn hash_key_name(&self) -> &'static str {
        "importFileHash"
    }
    fn refusal_fields(&self) -> (u32, u32) {
        (4, 5)
    }
    fn max_file_bytes(&self) -> Option<u64> {
        Some(MAX_FILE_BYTES)
    }
    fn cursor_key(&self) -> Vec<u8> {
        keys::identity_import()
    }
    /// 4.7's rules, with `maxVoteAbs` and `maxWalletsPerIdentity` the rule
    /// set's at the entry that sets the hash.
    fn plan(&self, file_hash: B32, bytes: &[u8], rules: &Rules) -> Result<Arc<dyn Plan>, FileRefused> {
        let f = IdentitiesFile::read_with(bytes, rules.max_vote_abs, rules.max_wallets_per_identity)
            .map_err(|e| FileRefused::Broken { file: FILE, field: 5, rule: e.rule(), why: e.to_string() })?;
        Ok(Arc::new(ImportPlan::new(file_hash, f)))
    }
    /// 4.7's rule 7: the entry activates at least a day after freezeMs.
    fn check_activation(&self, plan: &dyn Plan, activation_ms: u64) -> Result<(), FileRefused> {
        let Some(p) = plan.as_any().downcast_ref::<ImportPlan>() else { return Ok(()) };
        p.file.check_activation(activation_ms).map_err(|e| FileRefused::Broken {
            file: FILE,
            field: 5,
            rule: e.rule(),
            why: e.to_string(),
        })
    }
}

/// One unit of the plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unit {
    /// A: identity i, file order.
    Identity(usize),
    /// B: reserved handle i, ascending.
    Reserved(usize),
    /// C: delegation i, file order.
    Delegation(usize),
    /// D1: REP category i, ascending by categoryId.
    Category(usize),
    /// D2: rating i, file order.
    Rating(usize),
    /// D3: (rater, matter) i, in the order of each one's first rating.
    Rater(usize),
    /// D4: total i, ascending by (target, matter, category), ALL last.
    Total(usize),
    /// E: RatingScan.
    End,
}

/// D3's unit: a rater's budget of one matter and its place in the matter's
/// rater list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RaterUnit {
    pub rater: B32,
    pub matter: u8,
    pub spent: u64,
    pub count: u32,
    pub index: u32,
}

/// D4's unit: a total.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TotalUnit {
    pub target: B32,
    pub matter: u8,
    pub category: B32,
    pub sum: i128,
    pub count: u64,
}

/// The import's plan: the file and what its units need, built once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImportPlan {
    file_hash: B32,
    file: IdentitiesFile,
    /// Each identity's principal id.
    principals: Vec<B32>,
    /// A profile's principal id by its legacyId.
    by_legacy: BTreeMap<[u8; 16], B32>,
    /// D1: each REP category, ascending by id, with the name of its first
    /// rating in file order.
    categories: Vec<(B32, String)>,
    /// Each rating's categoryId and its place among its rater's ratings of
    /// its matter.
    rating_at: Vec<(B32, u32)>,
    raters: Vec<RaterUnit>,
    totals: Vec<TotalUnit>,
    /// The lengths of REP's and NIC's rater lists.
    rater_counts: (u32, u32),
    /// The end of each section A, B, C, D1, D2, D3, D4 and E in unit
    /// numbers: unit u is in the first section whose end is above u.
    ends: [u64; 8],
}

/// An imported identity's principal id (1.14): with a profile UUID u,
/// `DerivedId(u || 16 zero bytes, 0, 0x0101)`; with none, `DerivedId(the
/// address word of its first wallet, 1, 0x0101)`.
pub fn principal_id(legacy_id: &[u8; 16], first_wallet: &[u8; 20]) -> B32 {
    match *legacy_id == [0; 16] {
        false => ids::holder_id(legacy_id),
        true => ids::derived_id(&address_word(first_wallet), 1, ids::kind::PRINCIPAL),
    }
}

impl ImportPlan {
    /// The plan of a file `read` accepted, `file_hash` its keccak256.
    pub fn new(file_hash: B32, file: IdentitiesFile) -> ImportPlan {
        let principals: Vec<B32> = file.identities.iter().map(|e| principal_id(&e.legacy_id, &e.wallets[0])).collect();
        let by_legacy: BTreeMap<[u8; 16], B32> = file
            .identities
            .iter()
            .zip(&principals)
            .filter(|(e, _)| e.legacy_id != [0; 16])
            .map(|(e, p)| (e.legacy_id, *p))
            .collect();
        let mut categories: BTreeMap<B32, String> = BTreeMap::new();
        let mut rating_at = Vec::with_capacity(file.ratings.len());
        let mut raters: Vec<RaterUnit> = Vec::new();
        let mut totals: BTreeMap<(B32, u8, B32), (i128, u64)> = BTreeMap::new();
        let (mut rep, mut nic) = (0u32, 0u32);
        for r in &file.ratings {
            let cat = r.category_id();
            if r.matter == REP {
                categories.entry(cat).or_insert_with(|| r.category.clone());
            }
            let rater = by_legacy[&r.rater];
            let target = by_legacy[&r.target];
            // The file is ascending by (rater, matter, ...), so each
            // (rater, matter)'s ratings are one run.
            let place = match raters.last_mut() {
                Some(u) if u.rater == rater && u.matter == r.matter => {
                    u.spent += r.value.unsigned_abs();
                    u.count += 1;
                    u.count - 1
                }
                _ => {
                    let index = match r.matter {
                        REP => post_inc(&mut rep),
                        _ => post_inc(&mut nic),
                    };
                    raters.push(RaterUnit { rater, matter: r.matter, spent: r.value.unsigned_abs(), count: 1, index });
                    0
                }
            };
            rating_at.push((cat, place));
            let mut add = |category: B32| {
                let t = totals.entry((target, r.matter, category)).or_insert((0, 0));
                t.0 += i128::from(r.value);
                t.1 += 1;
            };
            add(cat);
            if r.matter == REP {
                add(ALL);
            }
        }
        let categories: Vec<(B32, String)> = categories.into_iter().collect();
        let totals: Vec<TotalUnit> = totals
            .into_iter()
            .map(|((target, matter, category), (sum, count))| TotalUnit { target, matter, category, sum, count })
            .collect();
        let sizes = [
            file.identities.len(),
            file.reserved.len(),
            file.delegations.len(),
            categories.len(),
            file.ratings.len(),
            raters.len(),
            totals.len(),
            1,
        ];
        let mut ends = [0u64; 8];
        let mut at = 0u64;
        for (end, n) in ends.iter_mut().zip(sizes) {
            at += n as u64;
            *end = at;
        }
        ImportPlan {
            file_hash,
            file,
            principals,
            by_legacy,
            categories,
            rating_at,
            raters,
            totals,
            rater_counts: (rep, nic),
            ends,
        }
    }

    /// The file's keccak256, `importFileHash`.
    pub fn file_hash(&self) -> B32 {
        self.file_hash
    }

    /// The plan's units: identities + reserved handles + delegations +
    /// categories + ratings + (rater, matter) pairs + totals + 1.
    pub fn count(&self) -> u64 {
        self.ends[7]
    }

    pub fn file(&self) -> &IdentitiesFile {
        &self.file
    }

    /// Identity i's principal id.
    pub fn principal(&self, i: usize) -> B32 {
        self.principals[i]
    }

    /// The units of each section, A to E.
    pub fn sections(&self) -> [u64; 8] {
        let mut out = [0u64; 8];
        let mut start = 0;
        for (o, end) in out.iter_mut().zip(self.ends) {
            *o = end - start;
            start = end;
        }
        out
    }

    /// Unit `u`, `None` at or past `count`.
    pub fn unit(&self, u: u64) -> Option<Unit> {
        let s = self.ends.iter().position(|end| u < *end)?;
        let start = if s == 0 { 0 } else { self.ends[s - 1] };
        let i = (u - start) as usize;
        Some(match s {
            0 => Unit::Identity(i),
            1 => Unit::Reserved(i),
            2 => Unit::Delegation(i),
            3 => Unit::Category(i),
            4 => Unit::Rating(i),
            5 => Unit::Rater(i),
            6 => Unit::Total(i),
            _ => Unit::End,
        })
    }

    /// The records unit number `u` writes, the four once-a-block records
    /// apart: its section's (`records`), and for unit 0 IdentitySwitch
    /// too.
    pub fn unit_records_at(&self, u: u64) -> u64 {
        self.unit(u).map_or(0, |x| self.records(x)) + u64::from(u == 0)
    }

    /// The records a unit of section `u` writes, the four once-a-block
    /// records and unit 0's IdentitySwitch apart.
    pub fn records(&self, u: Unit) -> u64 {
        match u {
            Unit::Identity(i) => {
                let e = &self.file.identities[i];
                let optional = [e.legacy_id != [0; 16], !e.handle.is_empty(), !e.profile_doc_cid.is_empty()];
                // Principal and its two number records; each wallet's
                // binding, PrincipalAddress, BoundAt and two number records;
                // the principal's BOUND_ADDRESS counter.
                3 + optional.iter().filter(|x| **x).count() as u64 + 5 * e.wallets.len() as u64 + 1
            }
            Unit::Reserved(_) | Unit::Total(_) | Unit::End => 1,
            Unit::Delegation(_) | Unit::Category(_) | Unit::Rating(_) => 3,
            Unit::Rater(_) => 2,
        }
    }
}

fn post_inc(x: &mut u32) -> u32 {
    let v = *x;
    *x += 1;
    v
}

impl Plan for ImportPlan {
    fn kind(&self) -> u8 {
        KIND
    }
    fn file_hash(&self) -> B32 {
        self.file_hash
    }
    fn count(&self) -> u64 {
        self.ends[7]
    }
    fn unit_records(&self, u: u64) -> u64 {
        self.unit_records_at(u)
    }
    fn once_records(&self) -> u64 {
        ONCE_RECORDS
    }
    fn block<'a>(&'a self, s: &dyn StateWrite, start_ms: u64, height: u64) -> Result<Box<dyn Units + 'a>, ExecError> {
        Ok(Box::new(Once {
            plan: self,
            height,
            start_ms,
            principal_next: read_counter(s, kind::PRINCIPAL)?,
            category_next: read_counter(s, kind::REP_CATEGORY)?,
            log: typed::get::<MembershipLog, _>(s, &keys::membership_log())?,
        }))
    }
    fn as_any(&self) -> &dyn std::any::Any {
        self
    }
}

impl Units for Once<'_> {
    fn write(&mut self, s: &mut dyn StateWrite, u: u64) -> Result<(), ExecError> {
        let unit = self.plan.unit(u).ok_or(bad("a unit past the plan"))?;
        if u == 0 {
            write_switch(s, self.plan, self.start_ms)?;
        }
        write_unit(s, self, unit)
    }
    fn finish(self: Box<Self>, s: &mut dyn StateWrite) -> Result<(), ExecError> {
        write_counter(s, kind::PRINCIPAL, &ZERO32, self.principal_next)?;
        write_counter(s, kind::REP_CATEGORY, &ZERO32, self.category_next)?;
        typed::put(s, &keys::membership_log(), &self.log)
    }
}

/// The schedule's `importFileHash` in force from entry `i`; zero when no
/// entry sets it.
pub fn file_hash_at(sched: &Schedule, i: usize) -> B32 {
    super::hash_at(sched, i, IMPORT_FILE_HASH)
}

/// The first entry of `sched` with a non-zero `importFileHash` in force,
/// and that hash: the one a release's identities file must hash to.
pub fn scheduled_hash(sched: &Schedule) -> Option<(usize, B32)> {
    super::scheduled(sched, IMPORT_FILE_HASH)
}

/// The start check's part for the identities file alone: when `sched` sets
/// a non-zero `importFileHash`, `file` must hash to it and pass 4.7's rules
/// under the rule set of the entry that sets it; the plan then. `None` when
/// no entry sets one.
pub fn verify_file(sched: &Schedule, file: Option<&[u8]>) -> Result<Option<ImportPlan>, FileRefused> {
    let Some((i, want)) = scheduled_hash(sched) else { return Ok(None) };
    let rules = sched.rules(i).ok_or(FileRefused::Missing { file: FILE, field: 4, want, got: None })?;
    let plan = verify_bytes(&want, file, rules.max_vote_abs, rules.max_wallets_per_identity)?;
    let at = sched.entries().get(i).map_or(0, |e| e.activation_time_ms);
    Identities.check_activation(&plan, at)?;
    Ok(Some(plan))
}

/// The identities file `file` held to the hash `want` and 4.7's rules, with
/// `max_vote_abs` and `max_wallets` the rule set's `maxVoteAbs` and
/// `maxWalletsPerIdentity`. In 4.7's order: no file is field 4; a file
/// over [`MAX_FILE_BYTES`] field 5, before its hash; another hash field 4;
/// a broken rule field 5.
pub fn verify_bytes(
    want: &B32,
    file: Option<&[u8]>,
    max_vote_abs: u64,
    max_wallets: u8,
) -> Result<ImportPlan, FileRefused> {
    let Some(bytes) = file else { return Err(FileRefused::Missing { file: FILE, field: 4, want: *want, got: None }) };
    if let Some(r) = super::too_long(&Identities, bytes) {
        return Err(r);
    }
    let got = file::file_hash(bytes);
    if got != *want {
        return Err(FileRefused::Missing { file: FILE, field: 4, want: *want, got: Some(got) });
    }
    let f = IdentitiesFile::read_with(bytes, max_vote_abs, max_wallets).map_err(|e| FileRefused::Broken {
        file: FILE,
        field: 5,
        rule: e.rule(),
        why: e.to_string(),
    })?;
    Ok(ImportPlan::new(got, f))
}

/// The identity import's cursor, `None` when it never started.
pub fn cursor<V: StateView + ?Sized>(view: &V) -> Result<Option<IdentityImport>, ExecError> {
    super::cursor_at(view, &keys::identity_import())
}

/// Whether the identity import has completed: IdentityImport exists and
/// `next` is `count`.
pub fn completed<V: StateView + ?Sized>(view: &V) -> Result<bool, ExecError> {
    Ok(cursor(view)?.is_some_and(|c| c.completed()))
}

/// Whether the identity import is under way: IdentityImport exists and
/// `next` is below `count`. The rating scan starts no scan meanwhile.
pub fn running<V: StateView + ?Sized>(view: &V) -> Result<bool, ExecError> {
    Ok(cursor(view)?.is_some_and(|c| !c.completed()))
}

impl Imports {
    /// The identity import's plan, when the release's schedule sets one.
    pub fn identities(&self) -> Option<&ImportPlan> {
        self.get(KIND)?.as_any().downcast_ref::<ImportPlan>()
    }
}

/// Whether rule set `rules` registers `importFileHash`: the gate applies.
pub fn gated(rules: &Rules) -> bool {
    rules.import_gate()
}

/// Step 9's first identity check (1.14, "The gate"): under a rule set that
/// registers `importFileHash`, until the import has completed, every
/// transaction whose principal is not zero, and IDENTITY_CREATE,
/// DELEGATION_SET, DELEGATION_REVOKE and IDENTITY_MERGE_STEP (P61, rule
/// version 10) with principal zero, fail 0x210D IMPORT_RUNNING, detail 0,
/// inadmissible and free; and rule version 10's IDENTITY_EXIT,
/// DELEGATION_MANAGER_SET, DELEGATION_MANAGER_REVOKE and
/// DELEGATION_RENOUNCE with principal zero (`identity_extras`), each of
/// which reads a binding or a record the import writes. One read of
/// IdentityImport; a principal-zero transfer or award operation reads
/// nothing.
pub fn gate<V: StateView + ?Sized>(view: &V, rules: &Rules, principal: &B32, op_code: u16) -> Result<(), Fail> {
    gate_when(view, gated(rules), principal, op_code)
}

/// `gate`, `gated` given: whether the rule set registers `importFileHash`.
pub fn gate_when<V: StateView + ?Sized>(view: &V, gated: bool, principal: &B32, op_code: u16) -> Result<(), Fail> {
    if !gated {
        return Ok(());
    }
    let reads = *principal != ZERO32
        || matches!(
            op_code,
            chain_tx::ops::code::IDENTITY_CREATE
                | DELEGATION_SET
                | DELEGATION_REVOKE
                | chain_tx::ops::code::IDENTITY_MERGE_STEP
        )
        || chain_tx::identity_extras::PRINCIPAL_ZERO_OPS.contains(&op_code);
    if !reads {
        return Ok(());
    }
    match completed(view).map_err(Fail::Stop)? {
        true => Ok(()),
        false => Err(Fail::Rule(Reject::new(codes::IMPORT_RUNNING))),
    }
}

/// What a block's units read once and write once after the last.
struct Once<'a> {
    plan: &'a ImportPlan,
    height: u64,
    start_ms: u64,
    /// NumberCounter[(1, zero)] and NumberCounter[(4, zero)] as stored,
    /// 0 when absent.
    principal_next: u64,
    category_next: u64,
    log: MembershipLog,
}

fn read_counter(s: &dyn StateWrite, kind: u8) -> Result<u64, ExecError> {
    let f = records::read(s, &keys::number_counter(kind, &ZERO32))?;
    let n = records::uint(keys::family::NUMBER_COUNTER, &f, "next").map_err(records::AccessError::Record)?;
    u64::try_from(n).map_err(|_| ExecError::Invariant("a number over 64 bits"))
}

fn write_counter(s: &mut dyn StateWrite, kind: u8, scope: &B32, next: u64) -> Result<(), ExecError> {
    Ok(records::write(s, &keys::number_counter(kind, scope), vec![Value::Uint(next.into())])?)
}

/// The next number of a counter stored as `raw` (1 before the first), and
/// the counter after it.
fn take_number(raw: &mut u64) -> Result<u64, ExecError> {
    let n = (*raw).max(1);
    *raw = n.checked_add(1).ok_or(ExecError::Invariant("a number counter past 2^64"))?;
    Ok(n)
}

/// NumberToId and IdToNumber of `id`'s number `n` in (kind, scope), blind.
fn number(s: &mut dyn StateWrite, kind: u8, scope: &B32, id: &B32, n: u64, height: u64) -> Result<(), ExecError> {
    records::write(s, &keys::number_to_id(kind, scope, n), vec![Value::b32(id), Value::Uint(height.into())])?;
    records::write(s, &keys::id_to_number(kind, scope, id), vec![Value::Uint(n.into()), Value::Uint(height.into())])?;
    Ok(())
}

fn bad(why: &'static str) -> ExecError {
    ExecError::Invariant(why)
}

/// Unit 0's IdentitySwitch (the identity lead's ruling of 22 Nov; P61 1.14
/// at the reference): day C, the cycleDay of the import's
/// `start_ms`, the file's tdhDay and B_T, and its hash, so the TDH
/// programs read the switch from state. Written blind, as every unit
/// writes: under rule version 6 the schedule refuses a second non-zero
/// `importFileHash`, so it is written once. A later rule version that
/// allows another identity import says whether the record is kept.
fn write_switch(s: &mut dyn StateWrite, plan: &ImportPlan, start_ms: u64) -> Result<(), ExecError> {
    let k = keys::identity_switch();
    let day_c = u32::try_from(start_ms / chain_tx::rules::DAY_MS).map_err(|_| bad("day C past 2^32"))?;
    let h = &plan.file.header;
    let rec = IdentitySwitch { day_c, tdh_day: h.tdh_day, freeze_block: h.freeze_block, file_hash: plan.file_hash };
    typed::put(s, &k, &rec)
}

/// Unit `u`'s writes.
fn write_unit(s: &mut dyn StateWrite, o: &mut Once<'_>, u: Unit) -> Result<(), ExecError> {
    let (h, plan) = (o.height, o.plan);
    match u {
        Unit::Identity(i) => {
            let e = &plan.file.identities[i];
            let p = plan.principals[i];
            let wallets = u8::try_from(e.wallets.len()).map_err(|_| bad("an identity past 255 wallets"))?;
            let pr = Principal {
                kind: Principal::PERSON,
                status: Principal::ACTIVE,
                created_height: h,
                anchor: e.primary,
                handle: e.handle.clone(),
                wallets,
                ..Principal::default()
            };
            typed::put(s, &keys::principal(&p), &pr)?;
            let n = take_number(&mut o.principal_next)?;
            number(s, kind::PRINCIPAL, &ZERO32, &p, n, h)?;
            if e.legacy_id != [0; 16] {
                let l = LegacyId { object_id: p, reservation: None };
                typed::put(s, &keys::legacy_id(LegacyId::PROFILE, &e.legacy_id), &l)?;
            }
            if !e.handle.is_empty() {
                let hd = Handle { principal_id: p, status: Handle::CLAIMED, since: o.start_ms, reserved_until: 0 };
                typed::put(s, &keys::handle(&e.handle), &hd)?;
            }
            if !e.profile_doc_cid.is_empty() {
                let pf = Profile { version: 1, doc_cid: e.profile_doc_cid.clone(), updated_height: h };
                typed::put(s, &keys::profile(&p), &pf)?;
            }
            for (index, w) in (0u8..).zip(&e.wallets) {
                let b = AddressBinding { principal_id: p, via: VIA_IMPORTED, cid: ZERO32, bound_cycle: 0, index };
                typed::put(s, &keys::address_binding(w), &b)?;
                records::write(s, &keys::principal_address(&p, w), vec![])?;
                typed::put(s, &keys::bound_at(&p, index), &BoundAt { address: *w })?;
                number(s, kind::BOUND_ADDRESS, &p, &address_word(w), u64::from(index) + 1, h)?;
                o.log = o.log.append(MembershipLog::BIND, &p, w).ok_or(bad("the membership log past its counters"))?;
            }
            write_counter(s, kind::BOUND_ADDRESS, &p, u64::from(wallets) + 1)?;
        }
        Unit::Reserved(i) => {
            let hd =
                Handle { principal_id: ZERO32, status: Handle::RESERVED, since: o.start_ms, reserved_until: u64::MAX };
            typed::put(s, &keys::handle(&plan.file.reserved[i]), &hd)?;
        }
        Unit::Delegation(i) => {
            let d = &plan.file.delegations[i];
            let k = DelegationKey {
                scope: Delegation::ADDRESS,
                holder: address_word(&d.delegator),
                collection: d.collection,
                delegate: d.delegate,
                use_case: d.use_case,
                all_tokens: d.all_tokens,
                token_id: d.token_id,
            };
            let rec = Delegation {
                expiry: d.expiry,
                source: Delegation::IMPORTED,
                set_height: h,
                eth_block: d.eth_block,
                log_index: d.log_index,
                set_by: d.delegator,
            };
            typed::put(s, &k.record(), &rec)?;
            records::write(s, &k.by_delegate(), vec![])?;
            records::write(s, &k.by_collection(), vec![])?;
        }
        Unit::Category(i) => {
            let (id, name) = &plan.categories[i];
            typed::put(s, &keys::category(id), &Category { name: name.clone(), created_height: h })?;
            let n = take_number(&mut o.category_next)?;
            number(s, kind::REP_CATEGORY, &ZERO32, id, n, h)?;
        }
        Unit::Rating(i) => {
            let r = &plan.file.ratings[i];
            let (category, place) = plan.rating_at[i];
            let rater = plan.by_legacy[&r.rater];
            let target = plan.by_legacy[&r.target];
            let rk = keys::rating(&rater, r.matter, 1, &target, &category);
            typed::put(s, &rk, &Rating { value: r.value, updated_height: h, via_grant: ZERO32, index: place })?;
            records::write(s, &keys::rating_by_target(1, &target, r.matter, &category, &rater), vec![])?;
            typed::put(s, &keys::rating_at(&rater, r.matter, place), &RatingAt { target_kind: 1, target, category })?;
        }
        Unit::Rater(i) => {
            let r = &plan.raters[i];
            let rb = RaterBudget { spent: r.spent, count: r.count, rater_index: r.index };
            typed::put(s, &keys::rater_budget(&r.rater, r.matter), &rb)?;
            typed::put(s, &keys::rater_at(r.matter, r.index), &RaterAt { rater: r.rater })?;
        }
        Unit::Total(i) => {
            let t = &plan.totals[i];
            let rec = RatingTotal { sum: t.sum, raters: t.count };
            typed::put(s, &keys::rating_total(1, &t.target, t.matter, &t.category), &rec)?;
        }
        Unit::End => {
            let day = typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current;
            let (raters1, raters2) = plan.rater_counts;
            let sc = RatingScan { raters1, raters2, scan_day: 0, scan_matter: 0, scan_next: 0, finished_day: day };
            typed::put(s, &keys::rating_scan(), &sc)?;
        }
    }
    Ok(())
}
