//! What pTDH reads of TDH v1.6's signer-change record (P65 section 9; P69
//! 5.3, 5.5 and 5.7): the factor, and the wallets P69 doesn't read, from
//! which T is taken.
//!
//! ```text
//! read(p)    = p's bound wallets less those of unreadMask
//! T          = cap(p) on day E over read(p)          C when unreadMask is 0
//! factor     = factor(p, E) in basis points, E = Meta.tdhCycleCurrent
//! ```
//!
//! pTDH reads `SignerChange[p]` once, right after `cap(p)`, wherever it
//! uses T or the factor: VOTE_SET, the vote scan's check, PTDH_GRANT's
//! check 7 and the grant scan's per-grantor check. Under a rule set whose
//! rule version doesn't define the record nothing is read: the factor is
//! 10,000 and T is C (P65 section 1, "P69"). No rule version defines it
//! yet, so `defined` is false for every rule set, and P69's row replaces
//! the stand-in read here with its record's. The grant scan's phase 3 reads
//! P69's day queue's head and its group queue the same way
//! (`day_queue_head`, `group_queue`).
//!
//! Tests reach the defined path through `inject`, which sets a record per
//! identity for the calling thread until its guard drops.

use chain_state::state::StateView;
use chain_tx::hash::B32;
use chain_tx::rules::Rules;

use crate::error::ExecError;
use crate::ratings::cap;
use crate::tdh::TdhInputs;

/// The factor of an identity with no signer change, in basis points.
pub const FULL: u32 = super::FULL_FACTOR;

/// `SignerChange[p]` as pTDH reads it on one day.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignerRead {
    /// `factor(p, E)`, 0 to 10,000.
    pub factor: u32,
    /// The wallets P69 doesn't read, bit i the wallet at BoundAt index i.
    pub unread_mask: u16,
}

impl SignerRead {
    /// An absent record: full weight and no unread wallet (P69 5.3).
    pub const ABSENT: SignerRead = SignerRead { factor: FULL, unread_mask: 0 };
}

/// Whether `rules` defines P69's `SignerChange` record. While it doesn't,
/// nothing reads it and nothing charges for it.
pub fn defined(rules: &Rules) -> bool {
    let _ = rules;
    #[cfg(test)]
    if injected::active() {
        return true;
    }
    false
}

/// `SignerChange[p]` on day `day`, under a rule set that defines it.
/// Callers check `defined` first, since the read is charged.
pub fn read<V: StateView + ?Sized>(view: &V, p: &B32, day: u32) -> Result<SignerRead, ExecError> {
    let _ = (view, day);
    #[cfg(test)]
    if injected::active() {
        // The record's one read goes through the view, as P69's will, so a
        // test's read log and Once's charge see it.
        view.get(&injected::key(p)).map_err(|e| ExecError::State(e.into()))?;
        return Ok(injected::get(p));
    }
    let _ = p;
    Err(ExecError::Unsupported { what: "P69's SignerChange record", code: 0x011F })
}

/// The day of P69's day queue's head entry, when the queue holds one (P65
/// section 8, phase 3's wait): a read of DayQueue and, when it holds one,
/// its head entry. Under a rule set that defines P69's records only.
/// P69's row must read an absent queue as empty, or phase 3 could never
/// start.
pub fn day_queue_head<V: StateView + ?Sized>(view: &V) -> Result<Option<u32>, ExecError> {
    let _ = view;
    #[cfg(test)]
    if injected::active() {
        return Ok(injected::queues().0);
    }
    Err(ExecError::Unsupported { what: "P69's DayQueue", code: 0x011F })
}

/// P69's group queue as (head, tail), one read of GroupQueue (P65 section
/// 8, phase 3's wait). Under a rule set that defines P69's records only.
/// An absent queue reads as (0, 0).
pub fn group_queue<V: StateView + ?Sized>(view: &V) -> Result<(u32, u32), ExecError> {
    let _ = view;
    #[cfg(test)]
    if injected::active() {
        return Ok(injected::queues().1);
    }
    Err(ExecError::Unsupported { what: "P69's GroupQueue", code: 0x011F })
}

/// T: `cap(p)` over the wallets P69 reads. `wallets` is p's BoundAt list as
/// `cap(p)` read it and `c` is that cap, so no wallet is read twice and a
/// zero mask costs nothing.
pub fn t<V: StateView + ?Sized>(
    view: &V,
    tdh: &dyn TdhInputs,
    wallets: &[[u8; 20]],
    unread_mask: u16,
    c: u128,
) -> Result<u128, ExecError> {
    if unread_mask == 0 {
        return Ok(c);
    }
    let read: Vec<[u8; 20]> =
        wallets.iter().enumerate().filter(|(i, _)| *i >= 16 || unread_mask & (1 << i) == 0).map(|(_, w)| *w).collect();
    cap::cap_wallets(view, tdh, &read)
}

/// `floor(x x factor / 10,000)`: P69 5.7's `voteWeight` of a credit x.
pub fn scaled(x: u128, factor: u32) -> u128 {
    if factor >= FULL {
        return x;
    }
    // A credit is a sum of uint64 amounts, so the product stays far below
    // 2^128.
    x.saturating_mul(u128::from(factor)) / u128::from(FULL)
}

/// Sets `records` as the calling thread's `SignerChange` records, every
/// other identity reading as absent, until the guard drops. While a guard
/// lives, every rule set defines the record.
#[cfg(test)]
pub fn inject(records: &[(B32, SignerRead)]) -> injected::Guard {
    injected::set(records)
}

#[cfg(test)]
pub mod injected {
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    use super::{SignerRead, B32};

    /// P69's queues while injected: the day queue's head day, if any, and
    /// the group queue's (head, tail).
    type Queues = (Option<u32>, (u32, u32));

    thread_local! {
        static RECORDS: RefCell<Option<BTreeMap<B32, SignerRead>>> = const { RefCell::new(None) };
        static QUEUES: Cell<Queues> = const { Cell::new((None, (0, 0))) };
    }

    /// Ends an injection when dropped.
    #[must_use]
    pub struct Guard(());

    impl Drop for Guard {
        fn drop(&mut self) {
            RECORDS.with(|r| *r.borrow_mut() = None);
            QUEUES.with(|q| q.set((None, (0, 0))));
        }
    }

    pub(super) fn set(records: &[(B32, SignerRead)]) -> Guard {
        RECORDS.with(|r| *r.borrow_mut() = Some(records.iter().copied().collect()));
        Guard(())
    }

    /// Sets P69's queues for the calling thread while `_live` lives: the day
    /// queue's head day, if it holds an entry, and the group queue's head and
    /// tail. The guard's drop empties them, so none outlives a test.
    pub fn set_queues(_live: &Guard, day_head: Option<u32>, group_head: u32, group_tail: u32) {
        QUEUES.with(|q| q.set((day_head, (group_head, group_tail))));
    }

    pub(super) fn queues() -> Queues {
        QUEUES.with(Cell::get)
    }

    pub(super) fn active() -> bool {
        RECORDS.with(|r| r.borrow().is_some())
    }

    /// The key a test's stand-in SignerChange record sits at: family
    /// 0x011F, then p, as P69 keys it.
    pub fn key(p: &B32) -> Vec<u8> {
        [&0x011Fu16.to_be_bytes()[..], &p[..]].concat()
    }

    pub(super) fn get(p: &B32) -> SignerRead {
        RECORDS.with(|r| r.borrow().as_ref().and_then(|m| m.get(p).copied()).unwrap_or(SignerRead::ABSENT))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_rule_set_defines_the_record_yet() {
        // P65 section 1, "P69": until a rule version defines SignerChange,
        // the factor is 10,000, T is C and nothing is read.
        for r in [Rules::v1([0; 32]), Rules::row7_preview([0; 32])] {
            assert!(!defined(&r));
        }
        let g = inject(&[([1; 32], SignerRead { factor: 5_000, unread_mask: 0 })]);
        assert!(defined(&Rules::v1([0; 32])));
        let s = chain_state::State::new();
        assert_eq!(read(&s, &[1; 32], 9), Ok(SignerRead { factor: 5_000, unread_mask: 0 }));
        assert_eq!(read(&s, &[2; 32], 9), Ok(SignerRead::ABSENT), "an absent record");
        drop(g);
        assert!(!defined(&Rules::v1([0; 32])), "the guard ends the injection");
    }

    #[test]
    fn the_factor_rounds_down_and_never_raises() {
        assert_eq!(scaled(1_000_001, FULL), 1_000_001);
        assert_eq!(scaled(1_000_001, 3_333), 333_300);
        assert_eq!(scaled(9_999, 1), 0);
        assert_eq!(scaled(u128::from(u64::MAX) * 8, 0), 0);
        assert_eq!(scaled(u128::from(u64::MAX) * 8, 9_999), u128::from(u64::MAX) * 8 * 9_999 / 10_000);
    }
}
