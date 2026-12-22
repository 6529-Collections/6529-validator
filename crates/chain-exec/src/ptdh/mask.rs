//! An identity's receiving mask (P65 section 3): bit i is set while the
//! wallet at the identity's BoundAt index i has a PtdhHolder with
//! `inKeys > 0`, so a credit finds the pTDH a plain wallet received
//! without walking the identity's wallets (P65 section 5, step 5).
//!
//! It is kept up to date at every binding and unbinding (1.14's
//! native-membership rules 1 and 2, `membership::bind` and `unbind`),
//! whatever operation makes it, and wherever a bound wallet's `inKeys`
//! crosses 0 (`in_keys_changed`: the settle, a revoke, a lapse, a cut):
//! - **a binding at index i** reads the wallet's PtdhHolder and sets bit i
//!   when its `inKeys > 0`;
//! - **an unbinding at index i,** with c = `wallets - 1` before it, sets
//!   bit i to bit c and clears bit c, as BoundAt's swap moves the wallet at
//!   c into i;
//! - **5.7's bindings** (`bindings::bind` and `unbind`, the binding step,
//!   merges, IDENTITY_LEAVE and KEEP_DUE) run only without native
//!   membership, which the pTDH row always has, so they keep no mask;
//! - **the identity's PtdhHolder** is created when a bit is set, and
//!   deleted, as every summary is, once every field but `checkedDay` is 0
//!   (`ptdh::put_holder`).

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::hash::{address_word, word_address, B32};

use super::{holder, put_holder};
use crate::error::ExecError;
use crate::typed::{self, PtdhHolder};

/// The pTDH records a transaction read, each charged once at the present
/// or absent price (P65 section 12, `readRu`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Reads {
    pub present: u64,
    pub absent: u64,
    /// Whether the mask upkeep wrote or deleted the identity's summary,
    /// which costs the prices lane's `MASK_WRITE_COMPUTE` beside the reads
    /// (P65 section 12, "Reads and their prices"), as admission counts it.
    pub mask_written: bool,
}

pub use chain_tx::work::ptdh::MASK_WRITE_COMPUTE;

impl Reads {
    /// One read of a record that is there or not.
    pub fn one(present: bool) -> Reads {
        Reads { present: u64::from(present), absent: u64::from(!present), mask_written: false }
    }

    /// The RU they cost at the rule set's prices.
    pub fn ru(self, p: &chain_tx::work::Prices) -> u64 {
        self.present * p.read() + self.absent * p.absent() + u64::from(self.mask_written) * MASK_WRITE_COMPUTE
    }
}

impl core::ops::Add for Reads {
    type Output = Reads;
    fn add(self, o: Reads) -> Reads {
        Reads {
            present: self.present + o.present,
            absent: self.absent + o.absent,
            mask_written: self.mask_written || o.mask_written,
        }
    }
}

/// Sets or clears bit `i` of identity p's receiving mask, reading its
/// summary once.
fn set_bit(s: &mut dyn StateWrite, p: &B32, i: u8, on: bool) -> Result<Reads, ExecError> {
    let bit =
        1u16.checked_shl(u32::from(i)).filter(|b| *b != 0).ok_or(ExecError::Invariant("a BoundAt index past 15"))?;
    let hk = keys::ptdh_holder(holder::PRINCIPAL, p);
    let mut read = Reads::one(records::exists(&*s, &hk)?);
    let mut h = typed::get::<PtdhHolder, _>(&*s, &hk)?;
    let mask = if on { h.receiving_mask | bit } else { h.receiving_mask & !bit };
    if mask != h.receiving_mask {
        h.receiving_mask = mask;
        put_holder(s, holder::PRINCIPAL, p, &h)?;
        read.mask_written = true;
    }
    Ok(read)
}

/// Wallet w bound to identity p at BoundAt index `index`. Returns the
/// records it read, which the binding operation pays (P65 section 12): the
/// wallet's PtdhHolder, and the identity's when it sets the bit.
pub fn bound(s: &mut dyn StateWrite, p: &B32, w: &[u8; 20], index: u8) -> Result<Reads, ExecError> {
    let wk = keys::ptdh_holder(holder::ADDRESS, &address_word(w));
    let read = Reads::one(records::exists(&*s, &wk)?);
    let wh = typed::get::<PtdhHolder, _>(&*s, &wk)?;
    if wh.in_keys == 0 {
        return Ok(read);
    }
    Ok(read + set_bit(s, p, index, true)?)
}

/// The wallet at BoundAt index `index` of identity p unbound, `last` being
/// `wallets - 1` before it: the wallet at `last` moves into `index`, and its
/// bit with it. Returns the records it read, which the unbinding pays:
/// the identity's PtdhHolder.
pub fn unbound(s: &mut dyn StateWrite, p: &B32, index: u8, last: u8) -> Result<Reads, ExecError> {
    if index > last || last > 15 {
        return Err(ExecError::Invariant("an unbinding past the identity's wallets"));
    }
    let k = keys::ptdh_holder(holder::PRINCIPAL, p);
    if !records::exists(&*s, &k)? {
        return Ok(Reads::one(false));
    }
    let mut h = typed::get::<PtdhHolder, _>(&*s, &k)?;
    let moved = (h.receiving_mask >> last) & 1;
    let mask = (h.receiving_mask & !(1 << index)) | (moved << index);
    let mask = mask & !(1 << last);
    let mut read = Reads::one(true);
    if mask != h.receiving_mask {
        h.receiving_mask = mask;
        put_holder(s, holder::PRINCIPAL, p, &h)?;
        read.mask_written = true;
    }
    Ok(read)
}

/// Holder `id` of kind `kind` has had its `inKeys` become non-zero
/// (`nonzero`) or zero. For a bound wallet, its bit in its identity's mask
/// follows, through `AddressBinding.index`; an identity, or a wallet bound
/// to none, has no bit.
pub fn in_keys_changed(s: &mut dyn StateWrite, kind: u8, id: &B32, nonzero: bool) -> Result<(), ExecError> {
    if kind != holder::ADDRESS {
        return Ok(());
    }
    let w = word_address(id).ok_or(ExecError::Invariant("an ADDRESS holder that is no address word"))?;
    let Some(b) = crate::bindings::binding_of(&*s, &w)? else { return Ok(()) };
    set_bit(s, &b.principal_id, b.index, nonzero).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;

    const P: B32 = [0xb1; 32];

    fn mask(s: &State) -> Option<u16> {
        let k = keys::ptdh_holder(holder::PRINCIPAL, &P);
        records::exists(s, &k).unwrap().then(|| typed::get::<PtdhHolder, _>(s, &k).unwrap().receiving_mask)
    }

    fn holding(s: &mut State, w: &[u8; 20], in_keys: u32) {
        let h = PtdhHolder { in_u: 5, in_keys, ..PtdhHolder::default() };
        typed::put(s, &keys::ptdh_holder(holder::ADDRESS, &address_word(w)), &h).unwrap();
    }

    #[test]
    fn a_binding_sets_the_bit_of_a_wallet_that_holds_ptdh() {
        let mut s = State::new();
        bound(&mut s, &P, &[1; 20], 0).unwrap();
        assert_eq!(mask(&s), None, "a wallet with no summary: nothing written");
        holding(&mut s, &[2; 20], 1);
        bound(&mut s, &P, &[2; 20], 3).unwrap();
        assert_eq!(mask(&s), Some(0b1000), "the identity's summary is created with the bit");
    }

    #[test]
    fn an_unbinding_moves_the_last_bit_into_the_gap() {
        let mut s = State::new();
        let put = |s: &mut State, m: u16| {
            let h = PtdhHolder { receiving_mask: m, out_u: 7, ..PtdhHolder::default() };
            typed::put(s, &keys::ptdh_holder(holder::PRINCIPAL, &P), &h).unwrap();
        };
        // Four wallets; index 1 leaves, the wallet at 3 moves into 1.
        put(&mut s, 0b1001);
        unbound(&mut s, &P, 1, 3).unwrap();
        assert_eq!(mask(&s), Some(0b0011));
        put(&mut s, 0b0110);
        unbound(&mut s, &P, 1, 3).unwrap();
        assert_eq!(mask(&s), Some(0b0100), "bit 1 takes bit 3's 0");
        // The last wallet leaves: its own bit goes.
        put(&mut s, 0b1000);
        unbound(&mut s, &P, 3, 3).unwrap();
        assert_eq!(mask(&s), Some(0));
        assert!(unbound(&mut s, &P, 4, 3).is_err());
    }

    #[test]
    fn a_summary_left_with_only_its_day_is_deleted() {
        let mut s = State::new();
        let h = PtdhHolder { receiving_mask: 1, checked_day: 9, ..PtdhHolder::default() };
        typed::put(&mut s, &keys::ptdh_holder(holder::PRINCIPAL, &P), &h).unwrap();
        unbound(&mut s, &P, 0, 0).unwrap();
        assert_eq!(mask(&s), None);
        // A grantor's place in PtdhGrantorAt keeps it.
        let h = PtdhHolder { receiving_mask: 1, grantor_at: 4, checked_day: 9, ..PtdhHolder::default() };
        typed::put(&mut s, &keys::ptdh_holder(holder::PRINCIPAL, &P), &h).unwrap();
        unbound(&mut s, &P, 0, 0).unwrap();
        assert_eq!(mask(&s), Some(0));
        records::remove(&mut s, &keys::ptdh_holder(holder::PRINCIPAL, &P)).unwrap();
        // An identity with no summary has no bits to move.
        unbound(&mut s, &P, 0, 2).unwrap();
        assert_eq!(mask(&s), None);
    }

    #[test]
    fn in_keys_crossing_zero_follows_the_binding() {
        let mut s = State::new();
        let w = [7u8; 20];
        // Unbound: no bit anywhere.
        in_keys_changed(&mut s, holder::ADDRESS, &address_word(&w), true).unwrap();
        assert_eq!(mask(&s), None);
        let b = crate::typed::AddressBinding { principal_id: P, via: 8, index: 2, ..Default::default() };
        typed::put(&mut s, &keys::address_binding(&w), &b).unwrap();
        in_keys_changed(&mut s, holder::ADDRESS, &address_word(&w), true).unwrap();
        assert_eq!(mask(&s), Some(0b100));
        in_keys_changed(&mut s, holder::ADDRESS, &address_word(&w), false).unwrap();
        assert_eq!(mask(&s), None, "the bit cleared, the summary is empty");
        // An identity holder has no bit.
        in_keys_changed(&mut s, holder::PRINCIPAL, &P, true).unwrap();
        assert_eq!(mask(&s), None);
    }
}
