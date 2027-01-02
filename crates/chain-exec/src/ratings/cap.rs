//! A rater's cap (CHAIN-SPEC 5.5): the TDH a principal may give as REP
//! and NIC, on the day execution reads.
//!
//! `cap(p)` sums over the distinct clusters of day N among p's bound
//! wallets: for each, the cluster's `identityTDH` when every wallet of it
//! is bound to p. Otherwise it is the smaller of the `walletTDH` of p's own
//! wallets in it and their share of the `identityTDH`,
//! `floor(identityTDH x mine / all)`, with mine and all the `walletTDH`
//! sums of p's wallets and of every wallet of the cluster (0 when all is
//! 0). So the caps of a split cluster's principals sum to at most its
//! `identityTDH`, even where P26 rounds an identity below its wallets'
//! sum. A bound wallet without a leaf adds 0.
//!
//! p's bound wallets are its BoundAt list (5.7), `Principal.wallets`
//! entries; each costs 1,000 RU on top of the reader's own price
//! (`CAP_WALLET_WORK`).

use std::collections::BTreeSet;

use chain_state::keys;
use chain_state::state::StateView;
use chain_tx::hash::B32;

use crate::error::ExecError;
use crate::tdh::{self, TdhInputs};
use crate::typed::{self, IdentitySwitch, Principal};

pub use crate::bindings::bound_wallets;

/// What the cap costs per wallet it reads, in RATING_SET and the rating
/// scan (CHAIN-SPEC 5.4, 5.6).
pub const CAP_WALLET_WORK: u64 = 1_000;

/// The wallets `cap(p)` reads: `Principal.wallets`.
pub fn wallets_read<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<u64, ExecError> {
    Ok(u64::from(typed::get::<Principal, _>(view, &keys::principal(p))?.wallets))
}

/// `cap(p)` on the day `Meta.tdhCycleCurrent` names; 0 before the first
/// day.
pub fn cap<V: StateView + ?Sized>(view: &V, inputs: &dyn TdhInputs, p: &B32) -> Result<u128, ExecError> {
    cap_wallets(view, inputs, &bound_wallets(view, p)?)
}

/// The cap over the wallets `mine`, as `cap` sums it over p's bound
/// wallets: section 8 weighs an account so (8.1), a principal over its
/// bound wallets and an address account over its one wallet. 0 before the
/// first day.
pub fn cap_wallets<V: StateView + ?Sized>(
    view: &V,
    inputs: &dyn TdhInputs,
    mine: &[[u8; 20]],
) -> Result<u128, ExecError> {
    let Some(day) = tdh::current_day(view)? else { return Ok(0) };
    cap_wallets_on(inputs, &day, mine)
}

/// The cap over the wallets `mine` on the applied day `day`, whether or not
/// it is the day execution reads now: the level function's TDH for day N
/// (P61 1.14).
pub fn cap_wallets_on(inputs: &dyn TdhInputs, day: &tdh::DayLists, mine: &[[u8; 20]]) -> Result<u128, ExecError> {
    cap_wallets_with_parts(inputs, day, mine, |_, _| {})
}

/// The inputs selected by the cap for one contribution. A whole or split
/// group appears once even if the profile owns more than one member.
pub enum CapPart<'a> {
    Missing(&'a [u8; 20]),
    Wallet(&'a tdh::TdhLeaf),
    Whole(&'a tdh::TdhLeaf, &'a [tdh::TdhLeaf]),
    Split { leaf: &'a tdh::TdhLeaf, cluster: &'a [tdh::TdhLeaf], own: u128, all: u128, share: u128 },
}

/// Report each contribution at the point it enters the total. A reader
/// never needs to repeat the selection, rounding or proportional cap.
pub fn cap_wallets_with_parts(
    inputs: &dyn TdhInputs,
    day: &tdh::DayLists,
    mine: &[[u8; 20]],
    mut observe: impl FnMut(CapPart<'_>, u128),
) -> Result<u128, ExecError> {
    let set: BTreeSet<[u8; 20]> = mine.iter().copied().collect();
    let mut seen: BTreeSet<B32> = BTreeSet::new();
    let mut total: u128 = 0;
    for w in mine {
        let Some(leaf) = inputs.leaf(day, w)? else {
            observe(CapPart::Missing(w), 0);
            continue;
        };
        // 5.2: a cluster above 16 wallets reads as {w}, whole and bound to
        // p, with its own walletTDH; no other leaf of it is read.
        if tdh::reads_alone(&leaf) {
            let amount = u128::from(leaf.wallet_tdh);
            observe(CapPart::Wallet(&leaf), amount);
            total += amount;
            continue;
        }
        if !seen.insert(leaf.cid) {
            continue;
        }
        let cluster = tdh::cluster_of(inputs, day, &leaf)?;
        let (part, amount) = if cluster.iter().all(|l| set.contains(&l.wallet)) {
            (CapPart::Whole(&leaf, &cluster), u128::from(leaf.identity_tdh))
        } else {
            let own: u128 = cluster.iter().filter(|l| set.contains(&l.wallet)).map(|l| u128::from(l.wallet_tdh)).sum();
            let all: u128 = cluster.iter().map(|l| u128::from(l.wallet_tdh)).sum();
            // 0 when all is 0; exact, though the product can pass 2^128.
            let share = if all == 0 { 0 } else { mul_div(u128::from(leaf.identity_tdh), own, all)? };
            (CapPart::Split { leaf: &leaf, cluster: &cluster, own, all, share }, own.min(share))
        };
        observe(part, amount);
        total += amount;
    }
    Ok(total)
}

/// p's bound wallets whose TDH backs a HANDLE_CLAIM on TDH day `n`,
/// `Meta.tdhCycleCurrent` (P61, rule version 8's handle limits), in BoundAt
/// order: a binding the import made (`via` IMPORTED) always; any other once
/// `boundCycle + season_days <= n`, where a boundCycle of 0 that is not the
/// import's (an identity created under rule versions 6 and 7, which wrote
/// 0) counts from day C, `IdentitySwitch.dayC`. A wallet that joins an
/// identity, or anchors a new one, backs its claims only after
/// `season_days` cycles there. Reads each wallet's AddressBinding.
pub fn seasoned_wallets<V: StateView + ?Sized>(
    view: &V,
    p: &B32,
    n: u32,
    season_days: u16,
) -> Result<Vec<[u8; 20]>, ExecError> {
    let day_c = typed::get::<IdentitySwitch, _>(view, &keys::identity_switch())?.day_c;
    let mut out = Vec::new();
    for w in bound_wallets(view, p)? {
        let b = crate::bindings::binding_of(view, &w)?
            .ok_or(ExecError::Invariant("a BoundAt wallet with no AddressBinding"))?;
        let seasoned = b.via == crate::membership::VIA_IMPORTED || {
            let from = if b.bound_cycle == 0 { day_c } else { b.bound_cycle };
            u64::from(from) + u64::from(season_days) <= u64::from(n)
        };
        if seasoned {
            out.push(w);
        }
    }
    Ok(out)
}

/// `floor(a x b / c)` in exact integers, for `c` above 0: the product in
/// 256 bits, then long division. An error if the quotient passes 2^128,
/// which `cap`'s share, at most `a`, never does.
fn mul_div(a: u128, b: u128, c: u128) -> Result<u128, ExecError> {
    const LOW: u128 = u64::MAX as u128;
    let (a1, a0, b1, b0) = (a >> 64, a & LOW, b >> 64, b & LOW);
    let (p00, p01, p10, p11) = (a0 * b0, a0 * b1, a1 * b0, a1 * b1);
    let mid = (p00 >> 64) + (p01 & LOW) + (p10 & LOW);
    let lo = (p00 & LOW) | (mid << 64);
    let hi = p11 + (p01 >> 64) + (p10 >> 64) + (mid >> 64);
    let (mut rem, mut q) = (0u128, 0u128);
    for i in (0..256u32).rev() {
        let bit = if i >= 128 { (hi >> (i - 128)) & 1 } else { (lo >> i) & 1 };
        let carry = rem >> 127;
        rem = (rem << 1) | bit;
        if carry == 1 || rem >= c {
            rem = rem.wrapping_sub(c);
            if i >= 128 {
                return Err(ExecError::Invariant("a cap's share past 2^128"));
            }
            q |= 1 << i;
        }
    }
    Ok(q)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tdh::{HeldLists, TdhLeaf};
    use crate::typed::{AddressBinding, Meta, TdhDay};
    use chain_state::State;

    #[test]
    fn a_split_clusters_share_is_exact_past_128_bits() {
        // 5.5: floor(identityTDH x mine / all) in exact integers. With
        // identityTDH 2^64 - 1 and two of three wallets of 2^64 - 1 bound
        // to p, the product passes 2^128.
        let (p, m, cid) = ([1; 32], u64::MAX, [0xc1; 32]);
        let (a, b, c) = ([0xa1; 20], [0xa2; 20], [0xa3; 20]);
        let mut s = State::new();
        typed::put(&mut s, &keys::principal(&p), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        for w in [a, b] {
            crate::bindings::bind(&mut s, &p, &w, AddressBinding::CLUSTER, cid, 0, 1, &chain_tx::ids::asset_fake6529())
                .unwrap();
        }
        let mut lists = HeldLists::new();
        let leaf = |w| TdhLeaf { wallet: w, cid, identity_tdh: m, wallet_tdh: m, wallet_count: 3 };
        let (wallet_root, changes_root) = lists.insert(9, vec![leaf(a), leaf(b), leaf(c)], vec![]).unwrap();
        let day = TdhDay { wallet_root, wallet_count: 3, changes_root, ..TdhDay::default() };
        typed::put(&mut s, &keys::tdh_day(9), &day).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
        // mine 2m, all 3m: floor(m x 2m / 3m) = floor(2m / 3).
        assert_eq!(cap(&s, &lists, &p), Ok(2 * u128::from(m) / 3));
        let mut seen = 0;
        cap_wallets_with_parts(&lists, &lists.roots(9).unwrap(), &[a, b], |part, amount| {
            let CapPart::Split { own, all, share, .. } = part else { panic!("expected a split") };
            assert_eq!((own, all), (u128::from(m) * 2, u128::from(m) * 3));
            assert_eq!(share, 2 * u128::from(m) / 3);
            assert_eq!(amount, share);
            seen += 1;
        })
        .unwrap();
        assert_eq!(seen, 1);
    }

    #[test]
    fn a_cluster_above_16_wallets_counts_its_wallet_alone() {
        // 5.2: a leaf whose cluster has 17 wallets reads as {w},
        // whole and bound to p, with its own walletTDH, and no other leaf
        // of it is read. Read whole, p's share of the cluster would be
        // floor(100 x 50 / 850) = 5.
        let (p, cid) = ([1; 32], [0xc1; 32]);
        let ws: Vec<[u8; 20]> = (0..17u8).map(|i| [0xa0 + i; 20]).collect();
        let mut s = State::new();
        typed::put(&mut s, &keys::principal(&p), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        crate::bindings::bind(&mut s, &p, &ws[0], AddressBinding::ANCHOR, cid, 0, 1, &chain_tx::ids::asset_fake6529())
            .unwrap();
        let mut lists = HeldLists::new();
        let leaves = ws
            .iter()
            .map(|w| TdhLeaf { wallet: *w, cid, identity_tdh: 100, wallet_tdh: 50, wallet_count: 17 })
            .collect();
        let (wallet_root, changes_root) = lists.insert(9, leaves, vec![]).unwrap();
        let day = TdhDay { wallet_root, wallet_count: 17, changes_root, ..TdhDay::default() };
        typed::put(&mut s, &keys::tdh_day(9), &day).unwrap();
        typed::put(&mut s, &keys::meta(), &Meta { tdh_cycle_current: 9 }).unwrap();
        assert_eq!(cap(&s, &lists, &p), Ok(50));
        let mut credits = vec![];
        cap_wallets_with_parts(&lists, &lists.roots(9).unwrap(), &ws[..2], |part, amount| {
            assert!(matches!(part, CapPart::Wallet(_)));
            credits.push(amount);
        })
        .unwrap();
        assert_eq!(credits, [50, 50]);
    }

    #[test]
    fn mul_div_is_floor_of_the_exact_quotient() {
        let m = u128::MAX;
        assert_eq!(mul_div(m, m, m), Ok(m));
        assert_eq!(mul_div(m, 2, 3), Ok(m / 3 * 2 + (m % 3) * 2 / 3));
        assert_eq!(mul_div(7, 5, 2), Ok(17));
        assert!(mul_div(m, 2, 1).is_err(), "a quotient past 2^128");
    }
}
