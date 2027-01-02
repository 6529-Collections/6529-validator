//! Handle claims limited by TDH (P61, rule version 8): what the feature
//! puts in a rule version's definition (`open`) and the params its entry
//! carries (`ENTRY`, `entry_params`). The first chain's row 8 lists
//! `params::KEYS_HANDLES` and calls `open` from its definition; a rule set
//! that registers handleMinTdh has the limits (`Rules::handle_limits`).
//!
//! - **IDENTITY_CREATE** carries no handle: a non-empty one is refused at
//!   step 6, 0x010D naming field 2 (`ops::check_identity_create`). A new
//!   identity is created first and claims its name after.
//! - **HANDLE_CLAIM**, after P40's check 2, refuses in this order a name of
//!   3 or 4 bytes while the currency is $fake6529 (0x2130), a claim within
//!   handleClaimWaitMs of the identity's last (0x2131), and an identity
//!   whose seasoned wallets hold less than handleMinTdh TDH (0x2132):
//!   chain-exec's `handlers::handle::claim_limits`.
//! - A wallet is seasoned once bound handleSeasonDays TDH cycles (an
//!   imported binding always is), so a wallet's TDH backs a claim only
//!   after it has stayed in that identity.
//! - **Prices**: HANDLE_CLAIM's opWork grows by three reads (Meta,
//!   IdentitySwitch and HandleClaimAt) and IDENTITY_CREATE's by one (Meta,
//!   for its binding's boundCycle): `op_work_extra`. The seasoned cap's
//!   wallets are charged as read.
//! - `minTxRuleVersion` stays: what an admitted HANDLE_CLAIM does is the
//!   same when it passes.
//!
//! Rule 21 replaces the seasoned TDH check with a minimum level for
//! ordinary names. A test handle has no minimum. Both keep the same
//! prices and use the same last-claim time and released-name rules.

use crate::ops::code;
use crate::params::{key_type, Param, KEYS_HANDLES};
use crate::versions::Definition;

/// The feature's entry values (P61 3.2's [8] rows), keys ascending:
/// handleMinTdh, handleClaimWaitMs (30 days) and handleSeasonDays (30 TDH
/// cycles). All proposed until the release that carries row 8's entry.
pub const ENTRY: [(u16, u128); 3] = [
    (0x065D, 1_000),         // handleMinTdh
    (0x065E, 2_592_000_000), // handleClaimWaitMs: 30 days
    (0x065F, 30),            // handleSeasonDays: 30 TDH cycles
];

/// Puts the feature into `d`. The limits are keyed (`Rules::handle_limits`
/// reads handleMinTdh's registration), so the definition takes nothing:
/// row 8 calls it all the same, so every family's row is composed the same
/// way (`versions::FIRST_CHAIN`).
pub fn open(_d: &mut Definition) {}

/// The feature's entry params (3.3), each at its key's CE width.
pub fn entry_params() -> Vec<Param> {
    debug_assert!(ENTRY.iter().map(|(k, _)| *k).eq(KEYS_HANDLES));
    ENTRY
        .iter()
        .map(|&(k, v)| {
            let w = key_type(k).expect("a key of 3.2").width();
            (k, v.to_be_bytes()[16 - w..].to_vec())
        })
        .collect()
}

/// What the feature adds to an operation's opWork when it starts, at the
/// rule set's read price `read`: HANDLE_CLAIM's Meta, IdentitySwitch and
/// HandleClaimAt (each counted present), and IDENTITY_CREATE's Meta for
/// its binding's boundCycle. 0 for any other operation.
pub const fn op_work_extra(op_type: u16, read: u64) -> u64 {
    match op_type {
        code::HANDLE_CLAIM => 3 * read,
        code::IDENTITY_CREATE => read,
        _ => 0,
    }
}

/// HANDLE_CLAIM's work per bound wallet. Rule 21 keeps the original
/// charge for the cap and one read for both kinds of handle.
pub const fn claim_wallet_work(cap_wallet: u64, read: u64) -> u64 {
    cap_wallet + read
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_entry_sets_each_key_at_its_width() {
        let p = entry_params();
        assert_eq!(p.iter().map(|(k, _)| *k).collect::<Vec<_>>(), KEYS_HANDLES);
        assert_eq!(p[0].1, 1_000u64.to_be_bytes().to_vec(), "handleMinTdh, a uint64");
        assert_eq!(p[1].1, 2_592_000_000u64.to_be_bytes().to_vec(), "handleClaimWaitMs, a uint64");
        assert_eq!(p[2].1, 30u16.to_be_bytes().to_vec(), "handleSeasonDays, a uint16");
    }

    #[test]
    fn open_puts_nothing_in_the_definition() {
        let mut d = Definition::later().clone();
        open(&mut d);
        assert_eq!(&d, Definition::later());
    }

    #[test]
    fn the_opwork_extras() {
        // The spec's counts at READ_RU 3,700: HANDLE_CLAIM 43,800 + 11,100
        // = 54,900; IDENTITY_CREATE 61,300 + 3,700 = 65,000.
        assert_eq!(op_work_extra(code::HANDLE_CLAIM, 3_700), 11_100);
        assert_eq!(op_work_extra(code::IDENTITY_CREATE, 3_700), 3_700);
        assert_eq!(op_work_extra(code::PROFILE_REPLACE, 3_700), 0);
        assert_eq!(claim_wallet_work(3_700, 3_700), 7_400);
    }
}
