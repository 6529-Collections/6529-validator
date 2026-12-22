//! An account's weight on a TDH day (CHAIN-SPEC 8.1, "The weight is the
//! identity's" the draft rules; P61
//! decisions row 31, line 56169, the owner's of 11 November), which the
//! roster scan writes, AUTH's check 9 reads and an unbinding rewrites
//! (`account_weight`).
//!
//! An address account weighs its cluster's identity TDH (`address_weight`),
//! read from its wallet's own leaf on the day's wallet list (5.2), I the
//! leaf's `identityTDH` and w its `walletTDH`:
//!
//! ```text
//! weight = w                      a leaf whose walletCount is above 16: a cluster of its own (5.2)
//!        = I                      any other leaf, a cluster of one wallet or of several
//!        = 0                      a wallet with no leaf
//! ```
//!
//! So every authorized wallet of a cluster weighs the whole cluster's TDH, a
//! hot wallet with no TDH of its own included, and check 9 passes it;
//! AUTH_NO_TDH means a wallet with no leaf on the day, or a cluster with no
//! TDH. Stored weights can add up to more than the day's TDH. The weight reads
//! one leaf, never the cluster's others; the scan's and check 9's prices stay
//! as they were. The roster fix's step 3 (`roster::cid_seats`, lines
//! 49537-49553) counts each admitted address account at most this
//! weight on the fix's day, and of a cid's accounts only the seat. Every count
//! is at most the fix day's weight, and tdh-v1.4 makes no leaf above 16
//! wallets (5.2), so the roster's counted weights add up to at most that day's
//! TDH, and a wallet's TDH counts for one account at most (lines 49031-49036
//! and 49600-49602). Before the first TDH day applies the fix
//! counts the stored weights, the genesis file's (lines 49544-49546 at
//! draft A).
//!
//! [L] An identity's weight is 5.5's cap over its bound wallets
//! (`ratings::cap::cap_wallets`), which takes the min against their
//! `walletTDH` for a partial cluster. Rule version 1 has no identity, so
//! every account it weighs is an address account.

use chain_state::state::StateView;
use chain_tx::hash::B32;

use crate::error::ExecError;
use crate::tdh::{self, DayLists, TdhInputs};

/// 8.1's weight of the address account of wallet `w` on `day`: its leaf's
/// `identityTDH`, or its own `walletTDH` for a leaf of a cluster above 16
/// wallets; 0 with no leaf.
pub fn address_weight(inputs: &dyn TdhInputs, day: &DayLists, w: &[u8; 20]) -> Result<u64, ExecError> {
    let Some(leaf) = inputs.leaf(day, w)? else { return Ok(0) };
    if tdh::reads_alone(&leaf) {
        return Ok(leaf.wallet_tdh);
    }
    Ok(leaf.identity_tdh)
}

/// 8.1's weight of `account` on the day execution reads now
/// (`Meta.tdhCycleCurrent`): an address account's `address_weight`, an
/// identity's 5.5 cap over its bound wallets. 0 before the first day.
pub fn account_weight<V: StateView + ?Sized>(
    view: &V,
    inputs: &dyn TdhInputs,
    account: &B32,
) -> Result<u64, ExecError> {
    if super::roster::is_address_account(view, account)? {
        let Some(day) = tdh::current_day(view)? else { return Ok(0) };
        let w: [u8; 20] = account[12..].try_into().expect("20 bytes");
        return address_weight(inputs, &day, &w);
    }
    let w = crate::ratings::cap::cap_wallets(view, inputs, &super::roster::wallets(view, account)?)?;
    u64::try_from(w).map_err(|_| ExecError::Invariant("an account's weight past 2^64"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tdh::{HeldLists, Lists, TdhLeaf};

    fn leaf(w: u8, cid: u8, identity: u64, own: u64, count: u8) -> TdhLeaf {
        TdhLeaf { wallet: [w; 20], cid: [cid; 32], identity_tdh: identity, wallet_tdh: own, wallet_count: count }
    }

    /// The three forms: a one-wallet cluster and each wallet of a larger
    /// one weigh I, its own walletTDH 0 included; a leaf above 16 wallets
    /// weighs its walletTDH; no leaf weighs 0. The old share, floor(I x w
    /// / S), gives 125, 62 and 12 for cluster A and 0 for D's wallets.
    #[test]
    fn an_address_account_weighs_its_clusters_identity_tdh() {
        let leaves = vec![
            leaf(1, 0xA, 200, 100, 3),
            leaf(2, 0xA, 200, 50, 3),
            leaf(3, 0xA, 200, 10, 3),
            leaf(4, 0xB, 70, 70, 1),
            leaf(5, 0xC, 400, 5, 17),
            leaf(6, 0xD, 5, 0, 2),
            leaf(7, 0xD, 5, 0, 2),
        ];
        let mut held = HeldLists::new();
        let day = held.insert_lists(9, Lists { leaves, ..Lists::default() }).unwrap();
        let w = |x: u8| address_weight(&held, &day, &[x; 20]).unwrap();
        assert_eq!([1, 2, 3, 4, 5, 6, 7, 8].map(w), [200, 200, 200, 70, 5, 5, 5, 0]);
        // One leaf is read, not the cluster: a list that holds one of
        // cluster A's three leaves weighs it all the same.
        let short = vec![leaf(1, 0xA, 200, 100, 3)];
        let mut held = HeldLists::new();
        let day = held.insert_lists(9, Lists { leaves: short, ..Lists::default() }).unwrap();
        assert_eq!(address_weight(&held, &day, &[1; 20]), Ok(200));
    }
}
