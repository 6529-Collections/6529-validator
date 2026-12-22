//! The decision export and the delivery jobs, which open at rule version
//! 18 (P61 1.31, "Decision export and delivery jobs", the draft rules, line 15292-
//! 16002; the reference's `delivery.py`):
//! DECISION_EXPORT's handler and kind 8's hook, DELIVERY_JOB_FUND's,
//! DELIVERY_FEE_CLAIM's and DELIVERY_JOB_SETTLE's, the jobs' step in
//! `on_consumed`, the queue item DELIVERY_JOB_END, and the switch's part
//! for jobs (3.6's step 6 and phase 7). The bodies and step 6 are
//! chain-tx's (`delivery_ops`), the keys and prices its `delivery` and
//! `work::delivery`; a decision's export settings and the lookup are
//! 1.28's (`decisions::export`).
//!
//! **Money** is neither made nor lost: a job's escrow,
//! `Balance[(5 ESCROW, jobId, asset)]`, holds `maxAmount` while the job is
//! OPEN and `pay` while it is EARNED, and every step moves all of it to
//! addresses: a relayer's pay numbers the relayer's address at its first
//! credit, and a funder's return is a plain move into its Balance
//! (`to_relayer`, `to_funder`). Once the currency is $6529, a step that
//! would pay out or return a $fake6529 job deletes its escrow instead,
//! into `Asset[$fake6529].burned` (`out_of_escrow`).
//!
//! **The fees** (5.1, 6.3; 1.31's "Who pays"): DELIVERY_FEE_CLAIM pays from
//! what it claims, as PENDING_CLAIM does: its payer is the claimed `pay`
//! (`fees::Payer::ClaimedTotal`), every check is step 9's
//! (`check_claim`), and the handler holds the reservation back before it
//! credits the rest. DELIVERY_JOB_SETTLE pays from the signing wallet's
//! own balance after its handler has run (`tx.rs`'s `late_reserve`), so
//! the funder's own returned job can pay it; step 9 counts that return
//! (`settle_coverage`).

use chain_state::keys::{self, HolderKind};
use chain_state::queue::{self, Item, DELIVERY_JOB_END};
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes;
use chain_tx::delivery::{CLASS_CLAIM_END, CLASS_JOBS, JOBS_LAG_MS};
use chain_tx::delivery_ops::{self as xo, DecisionExport, DeliveryFeeClaim, DeliveryJobFund, DeliveryJobSettle};
use chain_tx::hash::{address_word, uint_word, word_address, word_u64, B32};
use chain_tx::header::TxHeader;
use chain_tx::outbox::{kind as entry_kind, outcome, settled, EntryFields};
use chain_tx::rules::Rules;
use chain_tx::work::delivery as w;

use crate::decisions::export;
use crate::error::{ExecError, Fail};
use crate::eth::lines;
use crate::handlers::Cx;
use crate::money;
use crate::outbox;
use crate::signer::Signer;
use crate::typed::{self, Asset, Decision, DeliveryJob, EntryJobs, OutboxEntry, ResultExport, ResultRecord};

/// ResultExport's status.
pub const PENDING_X: u8 = 1;
pub const EXECUTED_X: u8 = 2;
/// DeliveryJob's status.
pub const OPEN: u8 = 1;
pub const EARNED: u8 = 2;
/// An exported entry's `issuerKind`: 8 WAVE, principal kind 8 (9.3).
pub const ISSUER_WAVE: u8 = 8;

fn invariant(what: &'static str) -> ExecError {
    ExecError::Invariant(what)
}

/// The job's record, `None` when absent.
pub fn job<V: StateView + ?Sized>(v: &V, job_id: &B32) -> Result<Option<DeliveryJob>, ExecError> {
    let k = keys::delivery_job(job_id);
    Ok(match records::exists(v, &k)? {
        true => Some(typed::get(v, &k)?),
        false => None,
    })
}

/// An entry's jobs, in the order they were funded, `None` when it has
/// none.
pub fn entry_jobs<V: StateView + ?Sized>(v: &V, index: u64) -> Result<Option<Vec<B32>>, ExecError> {
    let k = keys::entry_jobs(index);
    Ok(match records::exists(v, &k)? {
        true => Some(typed::get::<EntryJobs, _>(v, &k)?.jobs),
        false => None,
    })
}

/// A job's escrow.
pub fn escrow<V: StateView + ?Sized>(v: &V, job_id: &B32, j: &DeliveryJob) -> Result<u128, ExecError> {
    money::balance(v, HolderKind::Escrow, job_id, &j.asset)
}

/// Takes `amount` out of a job's escrow: whether it is for the caller to
/// credit. At or after the switch a $fake6529 escrow is deleted instead,
/// into its asset's `burned` (1.31, "At the switch to $6529"), and nothing
/// is credited.
fn out_of_escrow(
    s: &mut dyn StateWrite,
    job_id: &B32,
    j: &DeliveryJob,
    amount: u128,
    rules: &Rules,
) -> Result<bool, ExecError> {
    if amount == 0 {
        return Ok(false);
    }
    money::debit(s, HolderKind::Escrow, job_id, &j.asset, amount)?;
    if j.asset != rules.currency_asset {
        let k = keys::asset(&j.asset);
        let mut asset = typed::get::<Asset, _>(&*s, &k)?;
        asset.burned = asset.burned.checked_add(amount).ok_or(invariant("an asset's burned past 2^128"))?;
        typed::put(s, &k, &asset)?;
        return Ok(false);
    }
    Ok(true)
}

/// Pays `amount` of a job's escrow to the relayer at `a`, which gets its
/// ADDRESS number at its first credit (1.6): the rows that pay a relayer
/// count that number (1.31's 6,100, `work::delivery::RELAYER_NUMBER`; the
/// claim's NumberCounter).
fn to_relayer(
    s: &mut dyn StateWrite,
    job_id: &B32,
    j: &DeliveryJob,
    a: &[u8; 20],
    amount: u128,
    rules: &Rules,
    height: u64,
) -> Result<(), ExecError> {
    if out_of_escrow(s, job_id, j, amount, rules)? {
        money::credit_unbound(s, a, &j.asset, amount, height)?;
    }
    Ok(())
}

/// Returns `amount` of a job's escrow to its funder: a plain move into the
/// funder's `Balance[(2, funder, asset)]` that numbers nothing, the one
/// record the rows that return a job list for it (P61 1.31's work rows and
/// the settle's bound, the draft rules, lines 15764-15766 and :15827-15854 at
/// the reference: the JOBS item,
/// CLAIM_END, DELIVERY_JOB_SETTLE's "four funders' Balance records", a
/// higher bounty's displacement and `on_consumed`'s rest).
fn to_funder(
    s: &mut dyn StateWrite,
    job_id: &B32,
    j: &DeliveryJob,
    amount: u128,
    rules: &Rules,
) -> Result<(), ExecError> {
    if out_of_escrow(s, job_id, j, amount, rules)? {
        money::credit(s, HolderKind::Address, &address_word(&j.funder), &j.asset, amount)?;
    }
    Ok(())
}

/// A job's escrow back to its funder; the job is deleted. Returns what
/// went back. A job its entry still lists whose record is gone (the
/// switch's deletion took a $fake6529 one, 3.6's phases 5 and 7, and
/// EntryJobs is kept) is done: nothing is paid or burned again.
fn return_job(s: &mut dyn StateWrite, job_id: &B32, rules: &Rules) -> Result<u128, ExecError> {
    Ok(return_listed(s, job_id, rules)?.unwrap_or(0))
}

/// `return_job`, `None` for a job that is gone, with the same reads and
/// writes: what an ended entry's list counts (`jobs_of_ended_entry`).
fn return_listed(s: &mut dyn StateWrite, job_id: &B32, rules: &Rules) -> Result<Option<u128>, ExecError> {
    let Some(j) = job(&*s, job_id)? else { return Ok(None) };
    records::remove(s, &keys::delivery_job(job_id))?;
    let left = escrow(&*s, job_id, &j)?;
    to_funder(s, job_id, &j, left, rules)?;
    Ok(Some(left))
}

/// The bounty at the delivering head's timestamp `t`, in seconds: from
/// `notBefore + noticeSec` it rises from `startAmount` to `maxAmount` over
/// `riseSec`, rounding down.
pub fn pay_at(j: &DeliveryJob, e: &OutboxEntry, t: u64) -> u128 {
    let from = e.not_before.saturating_add(u64::from(e.notice_sec));
    let (s, m, r) = (j.start_amount, j.max_amount, u64::from(j.rise_sec));
    if t <= from {
        return s;
    }
    if r == 0 || t >= from.saturating_add(r) {
        return m;
    }
    s + (m - s) * u128::from(t - from) / u128::from(r)
}

// ------------------------------------------------------------ the outbox's hooks

/// Kind 8's hook, `on_export_end(hookRef, index, outcome)`: when
/// `ResultExport[hookRef]` exists with this `index`, EXECUTED sets its
/// status to 2 and EXPIRED deletes it; otherwise nothing. One read.
pub fn on_export_end(s: &mut dyn StateWrite, hook_ref: &B32, index: u64, out: u8) -> Result<&'static str, ExecError> {
    let k = keys::result_export(hook_ref);
    if !records::exists(&*s, &k)? {
        return Ok("no record");
    }
    let x = typed::get::<ResultExport, _>(&*s, &k)?;
    if x.index != index {
        return Ok("no record");
    }
    if out == outcome::EXECUTED {
        typed::put(s, &k, &ResultExport { status: EXECUTED_X, ..x })?;
        return Ok("executed");
    }
    records::remove(s, &k)?;
    Ok("deleted")
}

/// `on_consumed`'s step for jobs, when it ends entry `index` EXECUTED:
/// each job in its EntryJobs, in order, is earned by `relayer` at the
/// delivering head's timestamp (`EthInput.head`); `maxAmount - pay` returns
/// to its funder at once; `pay` goes to the relayer's address when the
/// address is in an identity, and the job is deleted; otherwise the job
/// becomes EARNED, with `claimEndMs = tau + exportClaimWindowMs`, and
/// queues DELIVERY_JOB_END class 2. EntryJobs is deleted. It never fails
/// the block: every amount is in the job's own escrow. The jobs it read.
pub fn on_entry_executed(
    s: &mut dyn StateWrite,
    index: u64,
    e: &OutboxEntry,
    relayer: &[u8; 20],
    rules: &Rules,
    block: &crate::Block,
) -> Result<u64, ExecError> {
    let Some(ids) = entry_jobs(&*s, index)? else { return Ok(0) };
    records::remove(s, &keys::entry_jobs(index))?;
    let t =
        crate::eth::facts::eth_input(&*s)?.ok_or(invariant("an execution before the input's opening"))?.head.timestamp;
    let bound = money::bound_to(&*s, relayer)?.is_some();
    for id in &ids {
        // A job the switch's deletion took is done (`return_job`).
        let Some(mut j) = job(&*s, id)? else { continue };
        // A $fake6529 job after the switch: its escrow is burned.
        if j.asset != rules.currency_asset {
            return_job(s, id, rules)?;
            continue;
        }
        let pay = pay_at(&j, e, t);
        to_funder(s, id, &j, j.max_amount - pay, rules)?;
        if bound {
            to_relayer(s, id, &j, relayer, pay, rules, block.height)?;
            records::remove(s, &keys::delivery_job(id))?;
            continue;
        }
        j.status = EARNED;
        j.relayer = *relayer;
        j.pay = pay;
        j.claim_end_ms = block.time_ms.saturating_add(rules.export_claim_window_ms);
        typed::put(s, &keys::delivery_job(id), &j)?;
        queue::add(s, queue::EXPIRY, block.time_ms, claim_end_item(id, j.claim_end_ms))?;
    }
    Ok(ids.len() as u64)
}

/// The jobs step's work for entry `index` and `relayer`, computed before
/// `on_entry_executed` runs (P61 1.31's row, by case): EntryJobs, a
/// present read, or an absent one with no jobs; 23,200 for each listed job
/// that exists and an absent read for a listed id whose job is gone; and a
/// bound relayer's first ADDRESS number, 6,100, once, when a job in the
/// currency pays at once into its address and it has no number yet (a job
/// of another asset is returned, not paid).
pub fn step_work<V: StateView + ?Sized>(
    v: &V,
    index: u64,
    relayer: &[u8; 20],
    rules: &Rules,
) -> Result<u64, ExecError> {
    let p = rules.prices();
    let Some(ids) = entry_jobs(v, index)? else { return Ok(p.absent()) };
    let mut work = p.read();
    let mut pays = false;
    for id in &ids {
        match job(v, id)? {
            Some(j) => {
                work += w::JOB_EXECUTED;
                pays |= j.asset == rules.currency_asset;
            }
            None => work += p.absent(),
        }
    }
    let word = address_word(relayer);
    let numbered = crate::numbers::number_of(v, crate::numbers::kind::ADDRESS, &chain_tx::hash::ZERO32, &word)?;
    if pays && money::bound_to(v, relayer)?.is_some() && numbered.is_none() {
        work += w::RELAYER_NUMBER;
    }
    Ok(work)
}

/// An entry that is gone while its EntryJobs remains ended EXPIRED (an
/// execution's jobs leave EntryJobs in `on_consumed`): each listed job that
/// still exists goes back to its funder, and EntryJobs is deleted. What
/// each returned, one per job that existed: a listed id whose job is gone
/// (the switch's deletion took a $fake6529 one) pays and burns nothing and
/// is not counted (P61 1.31, the reference's `jobs_of_ended_entry`).
pub fn jobs_of_ended_entry(s: &mut dyn StateWrite, index: u64, rules: &Rules) -> Result<Vec<u128>, ExecError> {
    let Some(ids) = entry_jobs(&*s, index)? else { return Ok(Vec::new()) };
    records::remove(s, &keys::entry_jobs(index))?;
    ids.iter().filter_map(|id| return_listed(s, id, rules).transpose()).collect()
}

/// DELIVERY_JOB_END class 1 JOBS for entry `index`, due a day after the
/// entry's OUTBOX_END END.
pub fn jobs_item(index: u64, expires_at: u64) -> Item {
    Item {
        kind: DELIVERY_JOB_END,
        due_time: expires_at.saturating_mul(1_000).saturating_add(JOBS_LAG_MS),
        object_ref: uint_word(index.into()),
        data: vec![CLASS_JOBS],
    }
}

/// DELIVERY_JOB_END class 2 CLAIM_END for job `job_id`, due at its
/// `claimEndMs`.
pub fn claim_end_item(job_id: &B32, claim_end_ms: u64) -> Item {
    Item { kind: DELIVERY_JOB_END, due_time: claim_end_ms, object_ref: *job_id, data: vec![CLASS_CLAIM_END] }
}

// ------------------------------------------------------------ DECISION_EXPORT

/// DECISION_EXPORT (0x0D09): checks 1 to 5 in order, then the effects (P61
/// 1.31). The lookup's reads are metered as they are made, and the
/// outbox's prepayment at the append's effect, so an export refused at any
/// check pays its reads and not the prepayment. A handler that fails
/// undoes its writes (5.1).
pub fn export(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &DecisionExport) -> Result<(), Fail> {
    let rules = &cx.params.rules;
    // 1. The Decision: a poll's result has none and is never exported.
    let dk = keys::decision(&o.decision_id);
    if !records::exists(&*s, &dk)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let dec = typed::get::<Decision, _>(&*s, &dk)?;
    // 2. The Result, FINAL, DECIDED and NATIVE: the export's own read.
    let rk = keys::result(&o.decision_id, o.d);
    if !records::exists(&*s, &rk)? {
        return Err(Fail::field(codes::NOT_FOUND, 2));
    }
    let r = typed::get::<ResultRecord, _>(&*s, &rk)?;
    if !export::exported(&r) {
        return Err(Fail::field(codes::RESULT_NOT_EXPORTABLE, 2));
    }
    // 3. The settings of the Result's occurrence name an export; the
    // notice and the window fitted to the keys in force.
    let look = export::settings_for(&*s, &o.decision_id, r.occurrence)?;
    cx.meter.add(u64::from(look.reads) * rules.prices().read())?;
    let set = look.settings.ok_or(Fail::field(codes::EXPORT_NOT_SET, 1))?;
    let (notice, window) = chain_tx::delivery::effective(set.notice_sec, set.window_sec, rules);
    // 4. An earlier export of the result: EXECUTED is final; PENDING is
    // settled first, and goes on only once its entry is gone.
    let rid = chain_tx::ids::result_id(&o.decision_id, o.d);
    let xk = keys::result_export(&rid);
    if records::exists(&*s, &xk)? {
        let x = typed::get::<ResultExport, _>(&*s, &xk)?;
        if x.status == EXECUTED_X {
            return Err(Fail::field(codes::RESULT_EXPORTED, 2));
        }
        let (res, _) = outbox::settle(s, x.index, cx.block.height)?;
        if res == settled::PENDING || records::exists(&*s, &xk)? {
            return Err(Fail::field(codes::RESULT_EXPORTED, 2));
        }
    }
    // 5. The append, at the block's time in seconds.
    let t = cx.block.time_ms / 1_000;
    let entry = outbox::Append {
        fields: EntryFields {
            issuer_kind: ISSUER_WAVE,
            issuer: dec.wave_id,
            policy_hash: xo::policy_hash(),
            line: set.export_line,
            seq: 0,
            kind: entry_kind::DECISION,
            data_hash: xo::data_hash(&o.decision_id, o.d, &r.outcome_hash, &export::winners_hash(&r)),
            not_before: t,
            notice_sec: notice,
            expires_at: t + u64::from(notice) + u64::from(window),
            origin: *cx.tx_id,
        },
        register_line: rules.outbox_open_register,
        hook_ref: rid,
    };
    let (index, _) = outbox::append(s, rules, &entry, cx.block.time_ms)?;
    cx.meter.add(chain_tx::work::bridge::prepay(rules))?;
    typed::put(s, &xk, &ResultExport { index, status: PENDING_X })?;
    Ok(())
}

// ------------------------------------------------------------ DELIVERY_JOB_FUND

/// The signing wallet at principal zero: step 5 admits the jobs'
/// operations with no other signer.
fn wallet(cx: &Cx<'_>, op: u16) -> Result<[u8; 20], Fail> {
    match cx.signer {
        Signer::PreIdentity { address } => Ok(*address),
        _ => Err(Fail::Stop(ExecError::Unsupported {
            what: "a signer step 5 refuses for a delivery job (principal zero alone)",
            code: op,
        })),
    }
}

/// The lowest `maxAmount` among `ids`, the first listed at it; every id
/// names a job, as the reference's `_lowest` reads them.
fn lowest<V: StateView + ?Sized>(v: &V, ids: &[B32]) -> Result<(usize, u128), ExecError> {
    let mut low: Option<(usize, u128)> = None;
    for (i, id) in ids.iter().enumerate() {
        let m = job(v, id)?.ok_or(invariant("a job its entry lists is absent"))?.max_amount;
        if low.is_none_or(|(_, l)| m < l) {
            low = Some((i, m));
        }
    }
    low.ok_or(invariant("the lowest of no jobs"))
}

/// DELIVERY_JOB_FUND (0x0D0A): checks 1 to 5 in order, then the effects
/// (P61 1.31). The wallet's balance is read after the fee's reservation
/// left it (6.3). The prepayment is metered when the job's escrow is
/// written.
pub fn fund(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &DeliveryJobFund) -> Result<(), Fail> {
    let a = wallet(cx, chain_tx::ops::code::DELIVERY_JOB_FUND)?;
    let rules = &cx.params.rules;
    // 1. The entry.
    let ek = keys::outbox_entry(o.index);
    if !records::exists(&*s, &ek)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let e = typed::get::<OutboxEntry, _>(&*s, &ek)?;
    // 2. Before its deadline, its register not marked changed.
    let held = lines::line(&*s, e.register_line)?.is_some_and(|l| l.code_changed == 1);
    if cx.block.time_ms / 1_000 >= e.expires_at || held {
        return Err(Fail::field(codes::ENTRY_CLOSED, 1));
    }
    // 3. One job a funder an entry.
    let id = xo::job_id(o.index, &a);
    let jk = keys::delivery_job(&id);
    if records::exists(&*s, &jk)? {
        return Err(Fail::field(codes::JOB_EXISTS, 1));
    }
    // 4. Fewer than four jobs, or above the lowest. A listed job that is
    // gone (the switch's deletion of its $fake6529 jobs) holds no place
    // (P61 1.31): only the jobs that exist count, and the effects drop the
    // gone ids from EntryJobs.
    let mut ids = entry_jobs(&*s, o.index)?;
    let live = match &ids {
        None => None,
        Some(list) => {
            let mut kept = Vec::with_capacity(list.len());
            for id in list {
                if job(&*s, id)?.is_some() {
                    kept.push(*id);
                }
            }
            Some(kept)
        }
    };
    let mut displaced = None;
    if let Some(list) = &live {
        if list.len() >= xo::JOBS_MAX {
            let (i, low) = lowest(&*s, list)?;
            if o.max_amount <= low {
                return Err(Fail::field(codes::JOBS_FULL, 3));
            }
            displaced = Some(list[i]);
        }
    }
    // 5. The wallet's own currency covers maxAmount.
    let cur = rules.currency_asset;
    if money::balance(&*s, HolderKind::Address, &address_word(&a), &cur)? < o.max_amount {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 3));
    }
    // The effects: the gone ids leave the list, the lowest returns, the
    // escrow is written and metered, the job, its entry's list and, for the
    // first, the JOBS item.
    if let (Some(list), Some(kept)) = (ids.as_mut(), live) {
        *list = kept;
    }
    if let (Some(low), Some(list)) = (displaced, ids.as_mut()) {
        list.retain(|id| *id != low);
        return_job(s, &low, rules)?;
    }
    money::debit(s, HolderKind::Address, &address_word(&a), &cur, o.max_amount)?;
    money::credit(s, HolderKind::Escrow, &id, &cur, o.max_amount)?;
    let first = ids.is_none();
    cx.meter.add(w::prepay(first))?;
    let j = DeliveryJob {
        index: o.index,
        funder: a,
        asset: cur,
        start_amount: o.start_amount,
        max_amount: o.max_amount,
        rise_sec: o.rise_sec,
        status: OPEN,
        relayer: [0; 20],
        pay: 0,
        claim_end_ms: 0,
    };
    typed::put(s, &jk, &j)?;
    if first {
        queue::add(s, queue::EXPIRY, cx.block.time_ms, jobs_item(o.index, e.expires_at))?;
    }
    let mut list = ids.unwrap_or_default();
    list.push(id);
    typed::put(s, &keys::entry_jobs(o.index), &EntryJobs { jobs: list })?;
    Ok(())
}

// ------------------------------------------------------------ DELIVERY_FEE_CLAIM

/// DELIVERY_FEE_CLAIM's checks, every one step 9's (P61 1.31): the job
/// exists (0x1002 field 1); it is EARNED, `tau` is before `claimEndMs` and
/// its asset is the currency (0x2D13 field 1); the signing wallet's address
/// is its relayer (0x2D14 field 1); that address is in an identity (0x2D15
/// field 1). Fee coverage then reads its `pay` (`claimed_pay`), 0x0305
/// when it can't cover the reservation. A claim that fails one is
/// inadmissible, pays nothing and leaves its nonce unused.
pub fn check_claim<V: StateView + ?Sized>(
    v: &V,
    h: &TxHeader,
    o: &DeliveryFeeClaim,
    now: u64,
    cur: &B32,
) -> Result<(), Fail> {
    let j = job(v, &o.job_id)?.ok_or(Fail::field(codes::NOT_FOUND, 1))?;
    if j.status != EARNED || now >= j.claim_end_ms || j.asset != *cur {
        return Err(Fail::field(codes::JOB_STATE, 1));
    }
    let a = word_address(&h.key_id).ok_or(invariant("a wallet signer with no address"))?;
    if j.relayer != a {
        return Err(Fail::field(codes::NOT_RELAYER, 1));
    }
    if money::bound_to(v, &a)?.is_none() {
        return Err(Fail::field(codes::RELAYER_NOT_BOUND, 1));
    }
    Ok(())
}

/// What a claim's fee coverage reads, its payer `ClaimedTotal`: the job's
/// `pay`, 0 when absent (step 9 has refused it then).
pub fn claimed_pay<V: StateView + ?Sized>(v: &V, job_id: &B32) -> Result<u128, ExecError> {
    Ok(job(v, job_id)?.map_or(0, |j| j.pay))
}

/// DELIVERY_FEE_CLAIM's handler, after step 9's checks: `pay` leaves the
/// escrow, the fee's reservation is held back from it (6.3, as
/// PENDING_CLAIM's), the rest goes to the relayer's address, and the job is
/// deleted. It never fails: the bound counts its worst state, 564 bytes.
pub fn claim(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &DeliveryFeeClaim) -> Result<(), Fail> {
    let rules = &cx.params.rules;
    let j = job(&*s, &o.job_id)?.ok_or(invariant("a claim of a job step 9 did not admit"))?;
    let reservation = cx.fee.map_or(0, |f| f.claim_reservation());
    let held = reservation.min(j.pay);
    records::remove(s, &keys::delivery_job(&o.job_id))?;
    // The reservation leaves the escrow and is in flight (`fees::pay`); the
    // rest is the relayer's.
    money::debit(s, HolderKind::Escrow, &o.job_id, &j.asset, held)?;
    to_relayer(s, &o.job_id, &j, &j.relayer, j.pay - held, rules, cx.block.height)?;
    if held == j.pay {
        // Its ADDRESS number at the claim, as a credit would assign it, so
        // the refund after the handler, which is not metered, assigns none,
        // as PENDING_CLAIM's `money::claim_each` does.
        crate::numbers::assign(
            s,
            crate::numbers::kind::ADDRESS,
            &chain_tx::hash::ZERO32,
            &address_word(&j.relayer),
            cx.block.height,
        )?;
    }
    if let Some(f) = cx.fee {
        f.held_back(held);
    }
    Ok(())
}

// ------------------------------------------------------------ DELIVERY_JOB_SETTLE

/// What step 9 reads of a settle's entry: it is gone, or `outbox_settle`
/// would end it at this place in the block (S1 to S4 as the settle reads
/// them).
pub fn would_end<V: StateView + ?Sized>(v: &V, index: u64) -> Result<bool, ExecError> {
    outbox::would_end(v, index)
}

/// DELIVERY_JOB_SETTLE's fee coverage (6.3): the signing wallet's balance,
/// plus its job's escrow when it is the job's OPEN funder in the currency
/// and the job's entry would end now, since the handler runs before the
/// reservation and returns that escrow first.
pub fn settle_coverage<V: StateView + ?Sized>(
    v: &V,
    a: &[u8; 20],
    o: &DeliveryJobSettle,
    cur: &B32,
) -> Result<u128, ExecError> {
    let have = money::balance(v, HolderKind::Address, &address_word(a), cur)?;
    let back = match job(v, &o.job_id)? {
        Some(j) if j.status == OPEN && j.funder == *a && j.asset == *cur && would_end(v, j.index)? => {
            escrow(v, &o.job_id, &j)?
        }
        _ => 0,
    };
    have.checked_add(back).ok_or(ExecError::Invariant("a balance and an escrow past 2^128"))
}

/// DELIVERY_JOB_SETTLE (0x0D0C): the job exists (0x1002 field 1); it is
/// OPEN (0x2D13 field 1); when its entry exists, `outbox_settle` on it
/// returns GONE (0x2D16 field 1). Then every job of the entry returns to
/// its funder.
pub fn settle(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &DeliveryJobSettle) -> Result<(), Fail> {
    let rules = &cx.params.rules;
    let j = job(&*s, &o.job_id)?.ok_or(Fail::field(codes::NOT_FOUND, 1))?;
    if j.status != OPEN {
        return Err(Fail::field(codes::JOB_STATE, 1));
    }
    if records::exists(&*s, &keys::outbox_entry(j.index))? {
        let (res, _) = outbox::settle(s, j.index, cx.block.height)?;
        if res == settled::PENDING {
            return Err(Fail::field(codes::ENTRY_PENDING, 1));
        }
    }
    jobs_of_ended_entry(s, j.index, rules)?;
    Ok(())
}

// ------------------------------------------------------------ DELIVERY_JOB_END

/// DELIVERY_JOB_END's price before it runs, by its class alone (4.4):
/// JOBS 63,200, CLAIM_END 19,500.
pub fn fit_cost(it: &Item) -> u64 {
    match it.data.first() {
        Some(&CLASS_CLAIM_END) => w::CLAIM_END_ITEM,
        _ => w::JOBS_ITEM,
    }
}

/// One DELIVERY_JOB_END item. Class 1 JOBS ends when EntryJobs is absent,
/// and while the entry still exists (the jobs wait for a settle);
/// otherwise the entry ended EXPIRED and every job returns. Class 2
/// CLAIM_END returns a job still EARNED to its funder, else ends. Nobody
/// signs it and it pays no fee. What it did.
pub fn run_job_end(s: &mut dyn StateWrite, it: &Item, rules: &Rules) -> Result<&'static str, ExecError> {
    match it.data.first().copied() {
        Some(CLASS_JOBS) => {
            let Some(index) = word_u64(&it.object_ref) else { return Ok("JOBS: not an index") };
            if entry_jobs(&*s, index)?.is_none() {
                return Ok("JOBS: none left");
            }
            if records::exists(&*s, &keys::outbox_entry(index))? {
                return Ok("JOBS: entry pending, the jobs wait for a settle");
            }
            let back = jobs_of_ended_entry(s, index, rules)?;
            Ok(["JOBS: returned 0", "JOBS: returned 1", "JOBS: returned 2", "JOBS: returned 3", "JOBS: returned 4"]
                .get(back.len())
                .copied()
                .unwrap_or("JOBS: returned more than 4"))
        }
        Some(CLASS_CLAIM_END) => match job(&*s, &it.object_ref)? {
            Some(j) if j.status == EARNED => {
                return_job(s, &it.object_ref, rules)?;
                Ok("CLAIM_END: returned")
            }
            _ => Ok("CLAIM_END: nothing"),
        },
        _ => Ok("no class"),
    }
}

// ------------------------------------------------------------ the switch to $6529

/// 3.6's switch step, its part for jobs (P61 1.31, "At the switch to
/// $6529"): when the rule set before the entry registers the outbox,
/// SwitchJobs is written with `jobsTo`, OutboxState's `count` as the step
/// reads it, for phase 7. At `count` 0 the record is all zero, so it is not
/// stored (4.1) and phase 7 has no position; the step still reads
/// OutboxState. A rule set without the outbox reads and writes nothing for
/// it. Its RU: the read of OutboxState at the switch table's SwitchJobs row
/// of the rule set in force, `prices` (3,700); the write of SwitchJobs, 78
/// bytes, is outside RU.
pub fn switch_step(
    s: &mut dyn StateWrite,
    prev: &Rules,
    prices: &chain_econ::switch::work::Prices,
) -> Result<u64, ExecError> {
    if !prev.holds_key(chain_tx::params::OUTBOX_VALUE_REGISTER) {
        return Ok(0);
    }
    write_switch_jobs(s, prices)
}

/// The switch step's part for jobs once the rule set before registers the
/// outbox: SwitchJobs with OutboxState's `count`, none at 0 (4.1), and the
/// read's RU, the switch table's SwitchJobs row.
pub fn write_switch_jobs(s: &mut dyn StateWrite, prices: &chain_econ::switch::work::Prices) -> Result<u64, ExecError> {
    let jobs_to = outbox::count(&*s)?;
    typed::put(s, &keys::switch_jobs(), &crate::typed::SwitchJobs { jobs_to })?;
    Ok(prices.switch_jobs())
}

/// SwitchJobs' `jobsTo`, phase 7's bound, read once in each block phase 7
/// runs (3,700); `None` when the switch wrote none.
pub fn jobs_to<V: StateView + ?Sized>(v: &V) -> Result<Option<u64>, ExecError> {
    let k = keys::switch_jobs();
    Ok(match records::exists(v, &k)? {
        true => Some(typed::get::<crate::typed::SwitchJobs, _>(v, &k)?.jobs_to),
        false => None,
    })
}

/// 3.6's phase 7, JOBS, the unit of outbox index `index` (P61 1.31): each
/// job its EntryJobs lists, in its order. A job still holding `retired`,
/// $fake6529, loses its escrow and its record; a job phase 5 already took
/// through its DELIVERY_JOB_END item is done, and nothing is paid or
/// burned again; a job of another asset is left. EntryJobs, OutboxEntry and
/// ResultExport hold no money and are kept: each job's entry carries on
/// with no job. The amount it deleted, which the deletion adds to the
/// retired asset's `burned`. Its work is chain-econ's
/// (`chain_econ::switch::block_at`), the one price of the deletion's units.
pub fn phase7_unit(s: &mut dyn StateWrite, index: u64, retired: &B32) -> Result<u128, ExecError> {
    let mut burned = 0u128;
    for id in entry_jobs(&*s, index)?.unwrap_or_default() {
        let x = delete_retired(s, &id, retired)?;
        burned = burned.checked_add(x).ok_or(invariant("a burn past 2^128"))?;
    }
    Ok(burned)
}

/// 3.6's phase 5 meeting a DELIVERY_JOB_END item `it` (P61 1.31, "At the
/// switch to $6529": "a job they name that holds $fake6529 loses its
/// escrow and its record"): class 1 JOBS names its entry's jobs, and is
/// phase 7's unit of that index; class 2 CLAIM_END names its job. A job of
/// another asset, or already gone, is left. The item stays, and does
/// nothing of the kind when it runs (4.4): `run_job_end` finds no job to
/// return. The amount it deleted, as `phase7_unit`'s.
pub fn phase5_item(s: &mut dyn StateWrite, it: &Item, retired: &B32) -> Result<u128, ExecError> {
    match it.data.first().copied() {
        Some(CLASS_JOBS) => match word_u64(&it.object_ref) {
            Some(index) => phase7_unit(s, index, retired),
            None => Ok(0),
        },
        Some(CLASS_CLAIM_END) => delete_retired(s, &it.object_ref, retired),
        _ => Ok(0),
    }
}

/// Job `id` deleted with its escrow when it holds `retired`: the amount
/// deleted, which the caller adds to the asset's `burned`; 0 for a job
/// that is gone (phase 5 took it, or it ended) or holds another asset,
/// which is left.
fn delete_retired(s: &mut dyn StateWrite, id: &B32, retired: &B32) -> Result<u128, ExecError> {
    let Some(j) = job(&*s, id)? else { return Ok(0) };
    if j.asset != *retired {
        return Ok(0);
    }
    let x = escrow(&*s, id, &j)?;
    if x > 0 {
        money::debit(s, HolderKind::Escrow, id, &j.asset, x)?;
    }
    records::remove(s, &keys::delivery_job(id))?;
    Ok(x)
}

/// Phase 7's end: SwitchJobs is deleted, and the deletion may end.
pub fn phase7_end(s: &mut dyn StateWrite) -> Result<(), ExecError> {
    let k = keys::switch_jobs();
    if records::exists(&*s, &k)? {
        records::remove(s, &k)?;
    }
    Ok(())
}

/// The export's settings' lookup a stored head admits at (1.28's
/// `search_reads`): `DecisionExportHead[decisionId]`, 0 when none.
pub fn stored_export_head<V: StateView + ?Sized>(v: &V, decision_id: &B32) -> Result<u32, ExecError> {
    export::head(v, decision_id)
}

/// Whether a fund's entry holds no job yet, so the fund prepays and writes
/// a first job's (step 9's bound).
pub fn stored_first_job<V: StateView + ?Sized>(v: &V, index: u64) -> Result<bool, ExecError> {
    Ok(!records::exists(v, &keys::entry_jobs(index))?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;

    /// A job's return to its funder (P61 1.31, `to_funder`): a plain move
    /// into the funder's `Balance[(2, funder, asset)]`. A funder with
    /// no ADDRESS number gets none; the job is deleted and its escrow is
    /// empty.
    #[test]
    fn a_return_to_an_unnumbered_funder_numbers_nothing() {
        let start = chain_tx::rules::EthStart { number: 64, hash: [5; 32], timestamp: 1_000 };
        let rules = Rules::bridge_preview([1; 32], start);
        let cur = rules.currency_asset;
        let (funder, id) = ([0xf7; 20], [0x33; 32]);
        let mut s = State::new();
        let j = DeliveryJob { index: 0, funder, asset: cur, max_amount: 50, status: OPEN, ..DeliveryJob::default() };
        typed::put(&mut s, &keys::delivery_job(&id), &j).unwrap();
        money::credit(&mut s, HolderKind::Escrow, &id, &cur, 50).unwrap();
        assert_eq!(return_job(&mut s, &id, &rules).unwrap(), 50);
        let w = address_word(&funder);
        assert_eq!(money::balance(&s, HolderKind::Address, &w, &cur).unwrap(), 50);
        assert_eq!(money::balance(&s, HolderKind::Escrow, &id, &cur).unwrap(), 0);
        assert!(!records::exists(&s, &keys::delivery_job(&id)).unwrap());
        let number = crate::numbers::number_of(&s, crate::numbers::kind::ADDRESS, &chain_tx::hash::ZERO32, &w);
        assert_eq!(number.unwrap(), None, "the return numbers nothing");
    }
}
