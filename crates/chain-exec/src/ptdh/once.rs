//! Read-once charging for the pTDH handlers (P65 section 12, "Reads and
//! their prices").
//! Within one transaction a handler pays for a record once, the first time
//! it reads it, at the rule set's present or absent price; a later read,
//! by a later check or an effect, uses the transaction's current value,
//! its own writes included, and is not charged again. A record step 9 read
//! is charged already. A record the handler writes without having read it
//! costs a read too: the meter looks it up for its size
//! (`chain_tx::work::ptdh`'s model).
//!
//! The handler runs over `Once`, so every read below it is charged by this
//! rule: its checks, the narrow walk, P69's record and the grant-ending
//! path (`book`), with no count of reads kept by hand.

use std::cell::RefCell;
use std::collections::BTreeSet;

use chain_state::keys;
use chain_state::state::{Entries, StateError, StateView, StateWrite};
use chain_tx::codes::{self, Reject};
use chain_tx::hash::ZERO32;

use crate::error::Fail;
use crate::handlers::Cx;
use crate::meter::Meter;
use crate::signer::Signer;

/// A record's first read as a test sees it: whether it was there, and
/// whether a price of its own covered it (`read_apart`) rather than the
/// read price.
#[cfg(test)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Logged {
    pub key: Vec<u8>,
    pub present: bool,
    pub apart: bool,
}

#[cfg(test)]
thread_local! {
    static LOGGED: RefCell<Vec<Logged>> = const { RefCell::new(Vec::new()) };
}

/// Every first read on this thread since the last call to `logged` or
/// `charged`, in order, those priced apart included: what the reference
/// vectors list as a handler's reads.
#[cfg(test)]
pub fn logged() -> Vec<Logged> {
    LOGGED.with(|c| std::mem::take(&mut *c.borrow_mut()))
}

/// The records charged at the read or absent price on this thread since
/// the last call, in order, each with whether it was there: what a test
/// pins as a handler's reads.
#[cfg(test)]
pub fn charged() -> Vec<(Vec<u8>, bool)> {
    logged().into_iter().filter(|l| !l.apart).map(|l| (l.key, l.present)).collect()
}

/// A handler's state, charging each record's first read or unread write.
pub struct Once<'a> {
    inner: &'a mut dyn StateWrite,
    meter: &'a Meter,
    present: u64,
    absent: u64,
    seen: RefCell<BTreeSet<Vec<u8>>>,
}

impl<'a> Once<'a> {
    /// The transaction's state for its pTDH handler, with step 9's reads
    /// that a pTDH check reads again taken as charged: the principal's
    /// Principal and a wallet signer's AddressBinding.
    pub fn new<'c: 'a>(inner: &'a mut dyn StateWrite, cx: &Cx<'c>) -> Once<'a> {
        let p = cx.params.rules.prices();
        let once =
            Once { inner, meter: cx.meter, present: p.read(), absent: p.absent(), seen: RefCell::new(BTreeSet::new()) };
        if cx.header.principal != ZERO32 {
            once.read_already(&keys::principal(&cx.header.principal));
            if let Signer::Wallet { address } = cx.signer {
                once.read_already(&keys::address_binding(address));
            }
        }
        once
    }

    /// Takes `key` as read: a record step 9 read.
    pub fn read_already(&self, key: &[u8]) {
        self.seen.borrow_mut().insert(key.to_vec());
    }

    /// Takes `key` as read at a price of its own, which the caller charges
    /// (`cap(p)`'s wallets), so no later read of it costs the read price.
    pub fn read_apart(&self, key: &[u8]) {
        if self.seen.borrow_mut().insert(key.to_vec()) {
            #[cfg(test)]
            LOGGED.with(|c| c.borrow_mut().push(Logged { key: key.to_vec(), present: true, apart: true }));
        }
    }

    /// The state below, uncharged, for reads priced their own way, as
    /// `cap(p)`'s are by its wallet count.
    pub fn priced_apart(&self) -> &dyn StateView {
        &*self.inner
    }

    /// 0x1009 once a charge has passed `maxWork`. A charge inside a read
    /// can't fail the read, so a handler asks here at each check; the
    /// transaction fails 0x1009 whatever the handler returns, as for a
    /// write's bytes (`Metered`).
    pub fn work_left(&self) -> Result<(), Fail> {
        match self.meter.out_of_work() {
            true => Err(Fail::Rule(Reject::new(codes::WORK_EXHAUSTED))),
            false => Ok(()),
        }
    }

    /// The first touch of `key`, whose value is `value`: one read at its
    /// price. Past `maxWork`, the meter keeps the mark (`work_left`).
    fn first(&self, key: &[u8], present: bool) {
        if self.seen.borrow_mut().insert(key.to_vec()) {
            let _ = self.meter.add(if present { self.present } else { self.absent });
            #[cfg(test)]
            LOGGED.with(|c| c.borrow_mut().push(Logged { key: key.to_vec(), present, apart: false }));
        }
    }

    /// A write's lookup, charged when the handler has not read the key.
    fn lookup(&self, key: &[u8]) -> Result<(), StateError> {
        if !self.seen.borrow().contains(key) {
            let present = self.inner.get(key)?.is_some();
            self.first(key, present);
        }
        Ok(())
    }
}

impl StateView for Once<'_> {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, StateError> {
        let v = self.inner.get(key)?;
        self.first(key, v.is_some());
        Ok(v)
    }

    /// No pTDH handler walks a counted prefix; one that did would price it
    /// apart, so it passes through uncharged.
    fn range_counted(&self, prefix: &[u8], count: u64) -> Result<Entries, StateError> {
        self.inner.range_counted(prefix, count)
    }
}

impl StateWrite for Once<'_> {
    fn set(&mut self, key: &[u8], value: Vec<u8>) -> Result<(), StateError> {
        self.lookup(key)?;
        self.inner.set(key, value)
    }

    fn delete(&mut self, key: &[u8]) -> Result<(), StateError> {
        self.lookup(key)?;
        self.inner.delete(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::params::Params;
    use chain_state::{Overlay, State};
    use chain_tx::rules::Rules;

    /// Each record once: a read, a read again, a write after a read, a write
    /// of an unread record, step 9's records, and a key priced apart.
    #[test]
    fn each_record_is_charged_once() {
        let (k1, k2, k3, k4) = ([1u8, 1, 1], [1u8, 1, 2], [1u8, 1, 3], [1u8, 1, 4]);
        // A value as state stores it: its key's family first, 4 bytes or more.
        let v = |x: u8| vec![1, 1, 0, x];
        let mut s = State::new();
        s.set(&k1, v(1)).unwrap();
        s.set(&k3, v(3)).unwrap();
        let p = Params::new(Rules::ptdh_preview([0; 32]));
        let (read, absent) = (p.rules.prices().read(), p.rules.prices().absent());
        assert_ne!(read, absent, "the test tells the two prices apart");
        let m = Meter::unlimited();
        let (h, w) = (wallet_header(), wallet());
        let c = Cx { meter: &m, ..cx(&h, &w, &p) };
        let mut o = Overlay::new(&s);
        let mut once = Once::new(&mut o, &c);
        // Present, then again, then written: one present read.
        assert_eq!(once.get(&k1).unwrap(), Some(v(1)));
        assert_eq!(once.get(&k1).unwrap(), Some(v(1)));
        once.set(&k1, v(9)).unwrap();
        assert_eq!(once.get(&k1).unwrap(), Some(v(9)), "the transaction's own write");
        assert_eq!(m.op_work(), read);
        // Absent, read once; written new without a read: its lookup.
        assert_eq!(once.get(&k2).unwrap(), None);
        assert_eq!(m.op_work(), read + absent);
        once.set(&k4, v(4)).unwrap();
        once.set(&k4, v(5)).unwrap();
        assert_eq!(m.op_work(), read + 2 * absent);
        // Deleted unread: a present lookup.
        once.delete(&k3).unwrap();
        assert_eq!(m.op_work(), 2 * read + 2 * absent);
        // Step 9's records and a record priced apart cost nothing here.
        let before = m.op_work();
        once.get(&keys::principal(&h.principal)).unwrap();
        if let Signer::Wallet { address } = &w {
            once.get(&keys::address_binding(address)).unwrap();
        }
        once.read_already(&[1, 1, 7]);
        once.get(&[1, 1, 7]).unwrap();
        assert_eq!(once.priced_apart().get(&[1, 1, 8]).unwrap(), None);
        assert_eq!(m.op_work(), before);
        assert_eq!(once.work_left(), Ok(()));
    }

    /// A record priced apart costs nothing here, is logged as such, and is
    /// not charged again when read after.
    #[test]
    fn a_read_priced_apart() {
        let p = Params::new(Rules::ptdh_preview([0; 32]));
        let m = Meter::unlimited();
        let (h, w) = (wallet_header(), wallet());
        let c = Cx { meter: &m, ..cx(&h, &w, &p) };
        let s = State::new();
        let mut o = Overlay::new(&s);
        let once = Once::new(&mut o, &c);
        logged();
        once.read_apart(&[1, 1, 9]);
        once.get(&[1, 1, 9]).unwrap();
        assert_eq!(m.op_work(), 0);
        assert_eq!(logged(), vec![Logged { key: vec![1, 1, 9], present: true, apart: true }]);
        once.read_apart(&[1, 1, 10]);
        assert_eq!(charged(), Vec::<(Vec<u8>, bool)>::new(), "charged() leaves it out");
    }

    /// A read past `maxWork` marks the meter, and `work_left` says 0x1009.
    #[test]
    fn a_read_past_max_work() {
        let p = Params::new(Rules::ptdh_preview([0; 32]));
        let m = Meter::new(p.rules.prices().absent(), 0, 0);
        let (h, w) = (wallet_header(), wallet());
        let c = Cx { meter: &m, ..cx(&h, &w, &p) };
        let s = State::new();
        let mut o = Overlay::new(&s);
        let once = Once::new(&mut o, &c);
        once.get(&[1, 1, 1]).unwrap();
        assert_eq!(once.work_left(), Ok(()), "at maxWork exactly");
        once.get(&[1, 1, 2]).unwrap();
        assert_eq!(once.work_left(), Err(Fail::Rule(Reject::new(codes::WORK_EXHAUSTED))));
    }
}
