//! A single, explicitly offered pair of signed bytes. This is not a pool.
//! Nothing here reads files, relays transactions or asks a key to sign.
use super::*;
use crate::driver::ports::Now;
use chain_block::{propose, store_sidecar};
use std::sync::atomic::{AtomicBool, Ordering};

/// Local admission only. An offer is never a promise of inclusion.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StoreRefusal {
    Unavailable,
    Busy,
    Stale,
    Invalid,
}

struct Pair {
    slot: u64,
    parent: B32,
    tx_id: B32,
    max_fee: u128,
    tx: Vec<u8>,
    attachment: Vec<u8>,
}

/// One in-flight verification, one retained pair, no persistence. The
/// proposer never waits for an API caller to release either reservation.
pub struct StoreInbox {
    schedule: Arc<Schedule>,
    checking: AtomicBool,
    pending: Mutex<Option<(Pair, ordered::StorePlan)>>,
}

/// Only the proposing node can check this request against its own head.
pub struct StoreRequest {
    owner: Arc<StoreInbox>,
    pair: Option<Pair>,
}

impl Drop for StoreRequest {
    fn drop(&mut self) {
        self.owner.checking.store(false, Ordering::Release);
    }
}

/// Dropping a reply, including on an operator timeout, queues nothing.
pub struct StoreTicket {
    request: StoreRequest,
    until: Instant,
    plan: ordered::StorePlan,
}

impl StoreInbox {
    pub fn new(schedule: Arc<Schedule>) -> Self {
        Self { schedule, checking: AtomicBool::new(false), pending: Mutex::new(None) }
    }

    /// Bound both inputs and check their canonical shape before allocating
    /// a command. The actual authorization runs against the driver's head.
    pub fn prepare(
        self: &Arc<Self>,
        slot: u64,
        parent: B32,
        tx: &[u8],
        attachment: &[u8],
    ) -> Result<StoreRequest, StoreRefusal> {
        let rules = self.schedule.rules_at(slot).ok_or(StoreRefusal::Invalid)?;
        if !store_sidecar::matches_transaction(tx, rules, attachment) {
            return Err(StoreRefusal::Invalid);
        }
        let a = chain_tx::envelope::admit(tx, rules).map_err(|_| StoreRefusal::Invalid)?;
        let time = self.schedule.slot_start_ms(slot).ok_or(StoreRefusal::Invalid)?;
        if a.tx.network_id != rules.network_id
            || a.tx.header.rule_version != rules.version
            || chain_tx::envelope::check_window(&a.tx.header, time).is_err()
            || a.tx.encode().as_deref() != Ok(tx)
        {
            return Err(StoreRefusal::Invalid);
        }
        let pending = self.pending.try_lock().map_err(|_| StoreRefusal::Busy)?;
        if pending.as_ref().is_some_and(|(p, _)| p.slot >= slot) || self.checking.swap(true, Ordering::AcqRel) {
            return Err(StoreRefusal::Busy);
        }
        drop(pending);
        let pair = Pair {
            slot,
            parent,
            tx_id: a.tx_id,
            max_fee: a.tx.header.max_fee,
            tx: tx.to_vec(),
            attachment: attachment.to_vec(),
        };
        Ok(StoreRequest { owner: self.clone(), pair: Some(pair) })
    }

    pub(super) fn expire(&self, slot: u64) {
        let Ok(mut pending) = self.pending.try_lock() else { return };
        if pending.as_ref().is_some_and(|(p, _)| p.slot <= slot) {
            let expired = pending.take();
            drop(pending);
            drop(expired);
        }
    }

    /// The original SYSTEM, VOTES, AUTH and FAULTS stay in place. If
    /// any other TXS item is waiting, or this run fails, the ordinary
    /// builder continues with exactly its original selection.
    pub fn assemble<S: Store, P: Clone + Ord + core::fmt::Debug>(
        &self,
        engine: &Engine<S, P>,
        parent: &Parent<'_>,
        inp: &Inputs<'_, Native>,
        step: &StepAhead,
        reveal: [u8; 96],
        contents: &Contents,
    ) -> Option<(propose::Unsigned, Contents)> {
        let slot = step.slot();
        let (pair, plan) = {
            let mut q = self.pending.try_lock().ok()?;
            if q.as_ref()?.0.slot > slot {
                return None;
            }
            q.take()?
        };
        if pair.slot != slot
            || pair.parent != parent.root
            || engine.tree().head() != parent.root
            || !contents.txs.is_empty()
            || !core::ptr::eq(engine.sched(), inp.sched)
            || self.schedule.entries() != inp.sched.entries()
            || self.schedule.rules_at(slot) != inp.sched.rules_at(slot)
        {
            return None;
        }
        let mut c = contents.clone();
        c.txs.push(pair.tx);
        let key = &step.proposer().key_id;
        let unsigned = match plan {
            ordered::StorePlan::Posting => {
                propose::assemble_with_post_as(parent, step.clone(), key, reveal, &c, inp, &pair.attachment)
            }
            ordered::StorePlan::Creation(path) => {
                ordered::with_store_path(*path, engine.store(), parent, slot, inp, |o| {
                    propose::assemble_with_store_as(
                        parent,
                        step.clone(),
                        key,
                        reveal,
                        &c,
                        &Inputs { rosters: o.rosters, ..*inp },
                        o.timeline,
                        o.opening,
                        o.archive,
                        &pair.attachment,
                    )
                })
            }
        }
        .ok()?
        .ok()?;
        let [result] = unsigned.applied().results.as_slice() else { return None };
        (result.tx_id == pair.tx_id
            && result.code == chain_tx::codes::OK
            && result.ru_used > 0
            && result.fee_paid > 0
            && result.fee_paid <= pair.max_fee)
            .then_some((unsigned, c))
    }
}

impl StoreRequest {
    /// Check the operator's explicit confirmation against the actual
    /// signed transaction, without treating either field as authority.
    pub fn confirms(&self, id: &B32, max_fee: u128) -> bool {
        self.pair.as_ref().is_some_and(|p| p.tx_id == *id && p.max_fee == max_fee)
    }

    /// Only the next slot, after this slot's vote deadline and before
    /// the proposer lead time. The local caller can shorten that window.
    pub fn check<S: Store, P: Clone + Ord + core::fmt::Debug>(
        self,
        engine: &Engine<S, P>,
        now: Now,
    ) -> Result<StoreTicket, StoreRefusal> {
        self.check_before(engine, now, Instant::now() + Duration::from_secs(30))
    }

    pub fn check_before<S: Store, P: Clone + Ord + core::fmt::Debug>(
        self,
        engine: &Engine<S, P>,
        now: Now,
        deadline: Instant,
    ) -> Result<StoreTicket, StoreRefusal> {
        let request = self.pair.as_ref().ok_or(StoreRefusal::Unavailable)?;
        let sched = engine.sched();
        let slot = request.slot;
        let start = sched.slot_start_ms(slot).ok_or(StoreRefusal::Stale)?;
        let current = sched.slot_start_ms(now.slot).ok_or(StoreRefusal::Stale)?;
        let rules = sched.rules_at(now.slot).ok_or(StoreRefusal::Stale)?;
        if !now.may_sign
            || now.slot.checked_add(1) != Some(slot)
            || now.ms.saturating_sub(current) <= u64::from(rules.vote_deadline_ms)
            || sched.slot_at_ms(now.ms) != Some(now.slot)
            || self.owner.schedule.entries() != sched.entries()
            || self.owner.schedule.rules_at(slot) != sched.rules_at(slot)
            || engine.tree().head() != request.parent
        {
            return Err(StoreRefusal::Stale);
        }
        let window = start.checked_sub(now.ms).and_then(|left| left.checked_sub(LEAD_MS)).ok_or(StoreRefusal::Stale)?;
        let until = deadline.min(Instant::now() + Duration::from_millis(window));
        if Instant::now() >= until {
            return Err(StoreRefusal::Stale);
        }
        let plan = engine
            .check_storage_envelope(&request.parent, slot, &request.tx, &request.attachment, until)
            .map_err(|_| StoreRefusal::Unavailable)?
            .ok_or(StoreRefusal::Invalid)?;
        if Instant::now() >= until {
            return Err(StoreRefusal::Stale);
        }
        Ok(StoreTicket { request: self, until, plan })
    }
}

impl StoreTicket {
    /// Enqueue only when the operator is still awaiting the result. The
    /// transaction ID describes the offered bytes, not a paid receipt.
    pub fn queue(mut self) -> Result<B32, StoreRefusal> {
        let mut q = self.request.owner.pending.try_lock().map_err(|_| StoreRefusal::Busy)?;
        let pair = self.request.pair.take().ok_or(StoreRefusal::Unavailable)?;
        if Instant::now() >= self.until {
            return Err(StoreRefusal::Stale);
        }
        if q.as_ref().is_some_and(|(p, _)| p.slot >= pair.slot) {
            return Err(StoreRefusal::Busy);
        }
        let id = pair.tx_id;
        let expired = q.replace((pair, self.plan));
        drop(q);
        drop(expired);
        Ok(id)
    }
}
