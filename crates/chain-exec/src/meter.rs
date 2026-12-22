//! 5.4's meter: a handler adds its work as it goes.
//!
//! - Its operation's `opWork` when it starts, and each extra at the point
//!   the operation's text names; for a list in the body, each item's work
//!   before that item's checks run, in list order (`Meter::add`).
//! - A record's state bytes when the record is written: `newStateBytes` is
//!   the envelope's growth (`Meter::envelope`) plus the sum, over the keys
//!   the handler has written so far, of `max(0, size now - size before)`,
//!   `before` the state before the transaction with each key the envelope
//!   wrote as the envelope left it (`Metered`, the handler's view of
//!   state). So a key the envelope also wrote counts from the envelope's
//!   write, and a Balance the fee's reservation emptied and the handler
//!   writes again is not new (draft A, 6.3).
//! - **Running out.** The first addition that would make `opWork + sigWork
//!   + stateRuPerByte x newStateBytes` pass `maxWork` stops the handler: it
//!   fails 0x1009 with no detail, its writes are undone, and `ruUsed` is
//!   `maxWork`. `add` returns that failure, so the handler stops there; a
//!   write can't return it through `StateWrite`, so the meter keeps it,
//!   and whatever the handler does after it, the transaction ends 0x1009
//!   (`out_of_work`).
//! - **Any other failure** is charged the `opWork` added up to it, sigWork
//!   and the envelope's state bytes (`tx`).
//!
//! `UNMETERED` never runs out, for a handler run outside a transaction.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use chain_state::state::{Entries, StateError, StateView, StateWrite};
use chain_tx::codes::{self, Reject};

use crate::error::Fail;
use crate::work;

/// A transaction's work, as its handler runs.
pub struct Meter {
    max_work: u64,
    sig_work: u64,
    ru_per_byte: u64,
    op_work: AtomicU64,
    /// The envelope's part of `newStateBytes` and the handler's.
    envelope_bytes: AtomicU64,
    state_bytes: AtomicU64,
    out: AtomicBool,
    /// Each written key's part of `newStateBytes`.
    parts: Mutex<BTreeMap<Vec<u8>, u64>>,
}

/// A meter that never runs out.
pub static UNMETERED: Meter = Meter::unlimited();

impl Meter {
    /// A transaction's meter: `maxWork`, its sigWork and stateRuPerByte.
    pub const fn new(max_work: u64, sig_work: u64, ru_per_byte: u64) -> Meter {
        Meter {
            max_work,
            sig_work,
            ru_per_byte,
            op_work: AtomicU64::new(0),
            envelope_bytes: AtomicU64::new(0),
            state_bytes: AtomicU64::new(0),
            out: AtomicBool::new(false),
            parts: Mutex::new(BTreeMap::new()),
        }
    }

    /// A meter with no `maxWork`.
    pub const fn unlimited() -> Meter {
        Meter::new(u64::MAX, 0, 0)
    }

    /// `opWork + sigWork + stateRuPerByte x newStateBytes`, saturating.
    pub fn ru_used(&self) -> u64 {
        work::ru_used(self.op_work(), self.sig_work, self.state_bytes(), self.ru_per_byte)
    }

    pub fn op_work(&self) -> u64 {
        self.op_work.load(Ordering::Relaxed)
    }

    /// `newStateBytes`: the envelope's and the handler's.
    pub fn state_bytes(&self) -> u64 {
        self.envelope_bytes.load(Ordering::Relaxed).saturating_add(self.state_bytes.load(Ordering::Relaxed))
    }

    /// The envelope's new state bytes, as `envelope` counted them.
    pub fn envelope_bytes(&self) -> u64 {
        self.envelope_bytes.load(Ordering::Relaxed)
    }

    /// The handler's new state bytes so far.
    pub fn handler_bytes(&self) -> u64 {
        self.state_bytes.load(Ordering::Relaxed)
    }

    /// The envelope's growth, counted before the handler runs: 0x1009 if
    /// that passes `maxWork`, which step 9's bound rules out.
    pub fn envelope(&self, bytes: u64) -> Result<(), Fail> {
        self.envelope_bytes.store(bytes, Ordering::Relaxed);
        self.check()
    }

    pub fn max_work(&self) -> u64 {
        self.max_work
    }

    /// Whether an addition has passed `maxWork`.
    pub fn out_of_work(&self) -> bool {
        self.out.load(Ordering::Relaxed)
    }

    fn check(&self) -> Result<(), Fail> {
        if self.ru_used() > self.max_work {
            self.out.store(true, Ordering::Relaxed);
            return Err(Fail::Rule(Reject::new(codes::WORK_EXHAUSTED)));
        }
        Ok(())
    }

    /// Adds `bytes` to the handler's new state for a record system work
    /// writes later, which pays no state RU of its own (P61 1.16:
    /// POLL_CREATE prepays the 169-byte Result its poll's close writes):
    /// 0x1009 if that passes `maxWork`.
    pub fn prepay(&self, bytes: u64) -> Result<(), Fail> {
        let _ = self.state_bytes.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |b| Some(b.saturating_add(bytes)));
        self.check()
    }

    /// Adds `ru` of opWork: 0x1009 if that passes `maxWork`.
    pub fn add(&self, ru: u64) -> Result<(), Fail> {
        let _ = self.op_work.fetch_update(Ordering::Relaxed, Ordering::Relaxed, |w| Some(w.saturating_add(ru)));
        self.check()
    }

    /// Key `key`'s part of `newStateBytes` is now `part`.
    fn wrote(&self, key: &[u8], part: u64) {
        let mut parts = self.parts.lock().unwrap_or_else(|e| e.into_inner());
        let old = parts.insert(key.to_vec(), part).unwrap_or(0);
        let _ = self
            .state_bytes
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |b| Some(b.saturating_sub(old).saturating_add(part)));
        drop(parts);
        let _ = self.check();
    }
}

/// The state a handler writes through: each write's bytes go to the meter,
/// measured against `before`, the state before the transaction with the
/// envelope's writes.
pub struct Metered<'a, B: StateView + ?Sized> {
    inner: &'a mut dyn StateWrite,
    before: &'a B,
    meter: &'a Meter,
}

impl<'a, B: StateView + ?Sized> Metered<'a, B> {
    pub fn new(inner: &'a mut dyn StateWrite, before: &'a B, meter: &'a Meter) -> Metered<'a, B> {
        Metered { inner, before, meter }
    }
}

/// Records key `key` now holding `value` (`None` when deleted) on the
/// meter, against `before`.
pub fn record<B: StateView + ?Sized>(
    before: &B,
    meter: &Meter,
    key: &[u8],
    value: Option<&[u8]>,
) -> Result<(), StateError> {
    let was = work::record_size(key, before.get(key)?.as_deref());
    meter.wrote(key, work::record_size(key, value).saturating_sub(was));
    Ok(())
}

impl<B: StateView + ?Sized> StateView for Metered<'_, B> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        self.inner.get(key)
    }

    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        self.inner.range_counted(prefix, count)
    }
}

impl<B: StateView + ?Sized> StateWrite for Metered<'_, B> {
    fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), StateError> {
        record(self.before, self.meter, key, Some(&value))?;
        self.inner.set(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StateError> {
        record(self.before, self.meter, key, None)?;
        self.inner.delete(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::{Overlay, State};

    #[test]
    fn the_first_addition_past_max_work_stops_it() {
        let m = Meter::new(100, 10, 1);
        assert_eq!(m.add(90), Ok(()));
        assert_eq!(m.ru_used(), 100);
        assert!(!m.out_of_work(), "at maxWork exactly");
        assert_eq!(m.add(1), Err(Fail::Rule(Reject::new(codes::WORK_EXHAUSTED))));
        assert!(m.out_of_work());
        assert!(UNMETERED.add(u64::MAX).is_ok() && !UNMETERED.out_of_work());
    }

    /// A value of `n` bytes for a key of family [1, 1].
    fn v(n: usize) -> Vec<u8> {
        let mut v = vec![0; n];
        v[..2].copy_from_slice(&[1, 1]);
        v
    }

    #[test]
    fn a_write_counts_its_bytes_against_the_state_before() {
        let (k1, k2, k3) = ([1, 1, 1], [1, 1, 2], [1, 1, 3]);
        let mut before = State::new();
        before.set(&k1, v(10)).unwrap();
        // A record of 3 + 4 + 64 bytes, then grown, then a record that
        // shrinks: each key counts max(0, now - before).
        let m = Meter::new(1_000, 0, 1);
        let mut o = Overlay::new(&before);
        {
            let mut w = Metered::new(&mut o, &before, &m);
            w.set(&k2, v(4)).unwrap();
            assert_eq!(m.state_bytes(), 3 + 4 + 64);
            w.set(&k2, v(7)).unwrap();
            assert_eq!(m.state_bytes(), 3 + 7 + 64);
            w.set(&k1, v(6)).unwrap();
            assert_eq!(m.state_bytes(), 3 + 7 + 64, "a smaller record adds nothing");
            w.set(&k1, v(12)).unwrap();
            assert_eq!(m.state_bytes(), 3 + 7 + 64 + 2);
            w.delete(&k2).unwrap();
            assert_eq!(m.state_bytes(), 2);
        }
        assert!(!m.out_of_work());
        // A write past maxWork leaves the meter out of work, though the
        // write itself goes on.
        let small = Meter::new(70, 0, 1);
        let mut w = Metered::new(&mut o, &before, &small);
        w.set(&k3, v(4)).unwrap();
        assert!(small.out_of_work());
    }
}
