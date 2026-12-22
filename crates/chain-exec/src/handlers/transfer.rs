//! BALANCE_TRANSFER (0x0901): P40 §10.1 without check 1, with an ADDRESS
//! recipient credited as CHAIN-SPEC 1.10 says (`money::credit_address`).
//!
//! **Rule version 1** (CHAIN-SPEC 1.3) accepts only an address account's
//! transfer: principal zero, signed by its wallet, to an address
//! (`from_address`). Its handler runs check 3, the recipient is not the
//! signer's own address (0x2901, field 4), then check 5,
//! `Balance[ADDRESS a]` after the reservation covers the amount (0x1007,
//! field 2). The amount then moves to `Balance[ADDRESS b]` at once, with no
//! pending credit, b's first credit assigning its ADDRESS number (1.6).
//! The rest of this table is the later rule versions' [L], from an
//! identity or a shared account:
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 2 | A PRINCIPAL recipient is ACTIVE or HELD; MERGING and MERGED are refused (5.7) | 0x100F, field 4 |
//! | 3 | The resolved recipient (the principal, or the one the address is bound to) is not p | 0x2901, field 4 |
//! | 4 | A grant's ASSET budget covers the amount | 0x100D |
//! | 5 | `Balance[p]` covers the amount | 0x1007, field 2 |
//! | | An address that would pend: the amount is at least `minPendingAmount` | 0x2906 |
//! | | An address that would pend: neither pending bound is reached | 0x2902 |
//!
//! Check 1, the funds rule (0x1010), is not in rule version 1: it has no
//! funds policy. Check 4 can't be reached in rule version 1: a session key
//! signs no transfer (step 5 refuses it, 0x020D) and no grant carries an
//! ASSET budget, so a session key here stops the block as unsupported.
//!
//! Check 5 reads `Balance[p]` after section 6's reservation, which leaves
//! the payer before the handler runs (`fees::take_reserve`). From rule
//! version 7 a wallet pays an identity's fee when `Balance[p]` is short of
//! the reservation (`fees::wallet_payer`), so all of p's leftover can move.
//!
//! **Rule version 7** (P61 1.15, 6.3) takes an ADDRESS recipient alone:
//! step 6 refuses a PRINCIPAL one (0x010A, field 3), so no transfer goes
//! into an identity. Money leaves one: p sends its leftover to an
//! address, and a bound wallet sends its own balance at principal zero
//! (`from_address`).
//!
//! From rule version 12 an address account also sends a created asset, at
//! principal zero (`asset::transfer`, with its own checks and codes).
//!
//! **Under identity policies** (the shared accounts row, P61 1.9,
//! `Rules::identity_policies`) step 6 takes a PRINCIPAL recipient again, and
//! check 2 takes a SHARED principal with status ACTIVE alone, else 0x100F,
//! field 4 (`takes_principal`): money goes into a shared account, never
//! into an identity.
//!
//! Effects: p's balance falls by the amount and the recipient's holder
//! gains it (the principal, the principal the address is bound to, the
//! address's own balance, or a pending credit), so the sum of balances is
//! unchanged. Under rule set L a credit that pends adds 5,000 RU of opWork
//! to the meter as it pends. Under held transfers (P61 "Held transfers
//! from addresses") an address account's credit that would be held adds
//! 7,400 before it reads the pending bounds and 17,200 once 0x2902 has
//! passed (`money::credit_from_address`), and an identity's credit lands
//! at once.

use chain_state::keys::{self, HolderKind};
use chain_tx::codes;
use chain_tx::hash::{address_word, word_address, B32};
use chain_tx::ops::{code, BalanceTransfer, RECIPIENT_ADDRESS, RECIPIENT_PRINCIPAL};

use super::Cx;
use crate::error::{ExecError, Fail};
use crate::money::{self, Credited};
use crate::signer::Signer;
use crate::typed::{self, Principal};
use crate::work;

pub fn transfer(s: &mut dyn chain_state::state::StateWrite, cx: &Cx<'_>, o: &BalanceTransfer) -> Result<(), Fail> {
    match cx.signer {
        // An identity's wallet, or a shared account's members (1.9).
        Signer::Wallet { .. } | Signer::Member { .. } => {}
        Signer::SessionKey { .. } => {
            return Err(Fail::Stop(ExecError::Unsupported {
                what: "a grant's ASSET budget (P40 §10.1 check 4)",
                code: code::BALANCE_TRANSFER,
            }))
        }
        // Rule version 1's one transaction: an address account sends.
        // Step 5 admits principal zero only where the rule set lists the
        // transfer among its principal-zero operations (1.3).
        Signer::PreIdentity { address } => {
            // Rule version 12: a created asset, the holding wallet's own
            // (`asset::transfer`); step 6 admits it at principal zero alone.
            if cx.params.assets() && o.asset_id != cx.params.currency_asset {
                return super::asset::transfer(s, cx, address, o);
            }
            return from_address(s, address, o, cx);
        }
        // A group's epoch key signs no transfer: step 5 holds key type 4
        // to KEY_EPOCH_COMMIT and KEY_EPOCH_PROPOSAL (P61 "Private groups").
        Signer::EpochKey { .. } => {
            return Err(Fail::Stop(ExecError::Invariant("a transfer signed by a group's epoch key")))
        }
    }
    move_funds(s, &cx.header.principal, o, cx)
}

/// An address account's transfer (CHAIN-SPEC 1.3, 5.5): address account
/// `a`, principal zero, sends `o.amount` to an address. Check 3, the
/// recipient is `a` itself (0x2901, field 4); then check 5,
/// `Balance[ADDRESS a]` after the fee reservation below the amount (0x1007,
/// field 2). Then the amount moves to `Balance[ADDRESS b]`: at once under
/// rule versions 1 to 10, whether or not b has signed, with no pending
/// credit and no binding read; under held transfers (P61 "Held transfers
/// from addresses") at once when b is proven or the amount is below
/// `minPendingAmount`, else held for b's claim (`money::credit_from_address`).
/// b's first credit assigns its ADDRESS number (1.6). Step 6 holds the
/// recipient to an address, so another kind stops the block.
pub fn from_address(
    s: &mut dyn chain_state::state::StateWrite,
    a: &[u8; 20],
    o: &BalanceTransfer,
    cx: &Cx<'_>,
) -> Result<(), Fail> {
    let cur = &cx.params.currency_asset;
    if o.asset_id != *cur {
        return Err(Fail::Stop(ExecError::Invariant("a transfer of an asset step 6 refuses")));
    }
    let from = address_word(a);
    let to = match o.recipient_kind {
        RECIPIENT_ADDRESS => Some(
            word_address(&o.recipient)
                .ok_or(Fail::Stop(ExecError::Invariant("an ADDRESS recipient step 6 refuses")))?,
        ),
        // Rule version 6 (1.14): an address account funds an identity. 2:
        // the principal ACTIVE or HELD; one with no record fails. A rule
        // set that doesn't take the kind refused it at step 6.
        RECIPIENT_PRINCIPAL
            if cx.params.transfer_recipient_kinds.contains(&RECIPIENT_PRINCIPAL)
                && cx.params.principal_zero_ops.contains(&code::BALANCE_TRANSFER) =>
        {
            let r = typed::get::<Principal, _>(&*s, &keys::principal(&o.recipient))?;
            if !takes_principal(&r, cx) {
                return Err(Fail::field(codes::TARGET_INACTIVE, 4));
            }
            None
        }
        _ => return Err(Fail::Stop(ExecError::Invariant("a recipient kind step 6 refuses"))),
    };
    // 3.
    if to.is_some() && o.recipient == from {
        return Err(Fail::field(codes::SELF_TRANSFER, 4));
    }
    // 5.
    if money::balance(&*s, HolderKind::Address, &from, cur)? < o.amount {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2));
    }
    match to {
        // Held transfers (P61 "Held transfers from addresses"): at once, or
        // held until b claims it, with a's address as its sender; a credit
        // that would be held meters its 24,600 RU as it goes
        // (`money::credit_from_address`).
        Some(b) if cx.params.held_transfers => {
            money::credit_from_address(s, a, &b, o.amount, cx.block, cx.params, cx.meter)?;
        }
        Some(b) => money::credit_unbound(s, &b, cur, o.amount, cx.block.height)?,
        None => money::credit(s, HolderKind::Principal, &o.recipient, cur, o.amount)?,
    }
    money::debit(s, HolderKind::Address, &from, cur, o.amount)?;
    Ok(())
}

/// Check 2 for a PRINCIPAL recipient, `r` its record: ACTIVE or HELD (5.7),
/// MERGING and MERGED refused, as rule version 6 has it; under identity
/// policies (`Rules::identity_policies`, the shared accounts row, P61 1.9)
/// a SHARED principal with status ACTIVE alone, since money never goes
/// into an identity from rule version 7 (6.3). Either way 0x100F, field 4,
/// when it fails; a principal with no record reads as kind 0 and fails.
fn takes_principal(r: &Principal, cx: &Cx<'_>) -> bool {
    match cx.params.rules.identity_policies() {
        true => r.kind == Principal::SHARED && r.status == Principal::ACTIVE,
        false => r.counts_as_active(),
    }
}

/// Checks 2 to 5 and the effects, from principal `p`: the handler's, and
/// PROPOSAL_EXECUTE's action with p the shared account (CHAIN-SPEC 1.12).
/// A credit that pends adds 5,000 RU to `cx.meter` when it pends.
pub fn move_funds(
    s: &mut dyn chain_state::state::StateWrite,
    p: &B32,
    o: &BalanceTransfer,
    cx: &Cx<'_>,
) -> Result<(), Fail> {
    let (block, params) = (cx.block, cx.params);
    let cur = &params.currency_asset;
    if o.asset_id != *cur {
        return Err(Fail::Stop(ExecError::Invariant("a transfer of an asset step 6 refuses")));
    }
    let p = *p;
    // 2, and the recipient resolved for 3.
    let (to_principal, address) = match o.recipient_kind {
        RECIPIENT_PRINCIPAL => {
            let r = typed::get::<Principal, _>(&*s, &keys::principal(&o.recipient))?;
            if !takes_principal(&r, cx) {
                return Err(Fail::field(codes::TARGET_INACTIVE, 4));
            }
            (Some(o.recipient), None)
        }
        RECIPIENT_ADDRESS => {
            let a = word_address(&o.recipient)
                .ok_or(Fail::Stop(ExecError::Invariant("an ADDRESS recipient step 6 refuses")))?;
            // Under native membership an address bound to p is its own
            // account: check 3 refuses the PRINCIPAL p alone (1.14).
            match params.reads_through_bindings() && !params.held_transfers {
                true => (money::bound_to(&*s, &a)?, Some(a)),
                false => (None, Some(a)),
            }
        }
        _ => return Err(Fail::Stop(ExecError::Invariant("a recipient kind step 6 refuses"))),
    };
    // 3.
    if to_principal == Some(p) {
        return Err(Fail::field(codes::SELF_TRANSFER, 4));
    }
    // 5.
    if money::balance(&*s, HolderKind::Principal, &p, cur)? < o.amount {
        return Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2));
    }
    let pends = match (to_principal, address) {
        (Some(r), _) => {
            money::credit(s, HolderKind::Principal, &r, cur, o.amount)?;
            false
        }
        // Held transfers: an identity's transfer lands at once, since an
        // expiry must never put money back into an identity.
        (None, Some(a)) if params.held_transfers => {
            money::credit_unbound(s, &a, cur, o.amount, block.height)?;
            false
        }
        (None, Some(a)) => matches!(money::credit_address(s, &a, o.amount, &p, block, params)?, Credited::Pending(_)),
        (None, None) => return Err(Fail::Stop(ExecError::Invariant("a transfer with no recipient"))),
    };
    if pends {
        cx.meter.add(work::TRANSFER_PENDS)?;
    }
    money::debit(s, HolderKind::Principal, &p, cur, o.amount)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::super::testkit::*;
    use super::*;
    use crate::params::Params;
    use crate::typed::{AddressBinding, Capability, PendingCount};
    use chain_state::state::StateView;
    use chain_state::{records, Overlay, State};
    use chain_tx::hash::ZERO32;
    use chain_tx::header::TxHeader;
    use chain_tx::ids;

    const Q: B32 = [0xb2; 32];
    const Q_WALLET: [u8; 20] = [0xb2; 20];
    const PROVEN: [u8; 20] = [0xc0; 20];
    const FRESH: [u8; 20] = [0xd0; 20];
    const ONE: u128 = 1_000_000_000_000_000_000;

    fn world() -> State {
        let mut s = state();
        typed::put(&mut s, &keys::principal(&Q), &Principal { kind: 1, status: 1, ..Principal::default() }).unwrap();
        let b = AddressBinding { principal_id: Q, via: 1, ..Default::default() };
        typed::put(&mut s, &keys::address_binding(&Q_WALLET), &b).unwrap();
        records::write(&mut s, &keys::receivable(&PROVEN), vec![]).unwrap();
        money::credit(&mut s, HolderKind::Principal, &P, &chain_tx::ids::asset_fake6529(), 10 * ONE).unwrap();
        s
    }

    fn to_principal(r: B32, amount: u128) -> BalanceTransfer {
        BalanceTransfer {
            asset_id: ids::asset_fake6529(),
            amount,
            recipient_kind: RECIPIENT_PRINCIPAL,
            recipient: r,
            memo: ZERO32,
        }
    }

    fn to_address(a: [u8; 20], amount: u128) -> BalanceTransfer {
        BalanceTransfer {
            recipient_kind: RECIPIENT_ADDRESS,
            recipient: address_word(&a),
            ..to_principal(ZERO32, amount)
        }
    }

    fn go(s: &mut Overlay<'_, State>, o: &BalanceTransfer) -> Result<u64, Fail> {
        go_with(s, o, &Params::with_later_ops())
    }

    /// The handler's result, and on success the opWork it added beyond the
    /// base.
    fn go_with(s: &mut Overlay<'_, State>, o: &BalanceTransfer, params: &Params) -> Result<u64, Fail> {
        let (h, w, m) = (wallet_header(), wallet(), crate::meter::Meter::unlimited());
        transfer(s, &Cx { meter: &m, ..cx(&h, &w, params) }, o).map(|()| m.op_work())
    }

    fn bal<V: StateView>(v: &V, kind: HolderKind, holder: &B32) -> u128 {
        money::balance(v, kind, holder, &chain_tx::ids::asset_fake6529()).unwrap()
    }

    #[test]
    fn to_a_principal() {
        let s = world();
        let mut o = Overlay::new(&s);
        assert_eq!(go(&mut o, &to_principal(Q, 3)), Ok(0));
        assert_eq!((bal(&o, HolderKind::Principal, &P), bal(&o, HolderKind::Principal, &Q)), (10 * ONE - 3, 3));
    }

    #[test]
    fn to_addresses_bound_proven_and_new() {
        let s = world();
        let mut o = Overlay::new(&s);
        // Bound to Q: Q is credited.
        assert_eq!(go(&mut o, &to_address(Q_WALLET, 1)), Ok(0));
        assert_eq!(bal(&o, HolderKind::Principal, &Q), 1);
        // Proven: its own balance, and its number.
        assert_eq!(go(&mut o, &to_address(PROVEN, 2)), Ok(0));
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&PROVEN)), 2);
        // Never signed: it pends, and counts 5,000 more opWork.
        assert_eq!(go(&mut o, &to_address(FRESH, ONE)), Ok(5_000));
        let id = ids::pending_id(&P, 0);
        assert_eq!(bal(&o, HolderKind::Pending, &id), ONE);
        assert_eq!(bal(&o, HolderKind::Principal, &P), 9 * ONE - 3);
    }

    #[test]
    fn check_2_an_inactive_or_absent_principal() {
        // CHAIN-SPEC 5.7: a HELD recipient counts as ACTIVE; a MERGING or
        // MERGED one is refused.
        let mut s = world();
        for (status, ok) in [(Principal::HELD, true), (Principal::MERGING, false), (Principal::MERGED, false)] {
            typed::put(&mut s, &keys::principal(&Q), &Principal { kind: 1, status, ..Principal::default() }).unwrap();
            let mut o = Overlay::new(&s);
            let r = go(&mut o, &to_principal(Q, 1));
            assert_eq!(r.is_ok(), ok, "status {status}: {r:?}");
            if !ok {
                assert_eq!(r, Err(Fail::field(codes::TARGET_INACTIVE, 4)));
            }
        }
        let mut o = Overlay::new(&s);
        assert_eq!(go(&mut o, &to_principal(Q, 1)), Err(Fail::field(codes::TARGET_INACTIVE, 4)));
        assert_eq!(go(&mut o, &to_principal([0xee; 32], 1)), Err(Fail::field(codes::TARGET_INACTIVE, 4)));
        // An address bound to an inactive principal is credited: check 2
        // reads PRINCIPAL recipients only.
        assert_eq!(go(&mut o, &to_address(Q_WALLET, 1)), Ok(0));
    }

    #[test]
    fn check_3_never_to_itself() {
        let s = world();
        let mut o = Overlay::new(&s);
        assert_eq!(go(&mut o, &to_principal(P, 1)), Err(Fail::field(codes::SELF_TRANSFER, 4)));
        // Its own wallet resolves to p.
        assert_eq!(go(&mut o, &to_address(ADDR, 1)), Err(Fail::field(codes::SELF_TRANSFER, 4)));
        assert!(o.diff().is_empty());
    }

    #[test]
    fn check_5_the_balance_covers_the_amount() {
        let s = world();
        let mut o = Overlay::new(&s);
        assert_eq!(go(&mut o, &to_principal(Q, 10 * ONE + 1)), Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2)));
        assert_eq!(go(&mut o, &to_principal(Q, 10 * ONE)), Ok(0));
        assert_eq!(bal(&o, HolderKind::Principal, &P), 0);
        assert!(!records::exists(&o, &keys::balance(HolderKind::Principal, &P, &ids::asset_fake6529())).unwrap());
    }

    #[test]
    fn the_order_of_checks() {
        // P40's 2 to 5 come before 0x2906 and 0x2902.
        let s = world();
        let tight = Params::new(chain_tx::rules::Rules {
            max_pending_per_sender: 0,
            ..chain_tx::rules::Rules::with_later_ops([0; 32])
        });
        let mut o = Overlay::new(&s);
        // Past the balance and below the minimum: 0x1007.
        assert_eq!(go(&mut o, &to_address(FRESH, 11 * ONE)), Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2)));
        // Below the minimum and over the bound: 0x2906.
        assert_eq!(go_with(&mut o, &to_address(FRESH, ONE - 1), &tight), Err(Fail::field(codes::PENDING_TOO_SMALL, 0)));
        // Over the bound alone: 0x2902.
        assert_eq!(go_with(&mut o, &to_address(FRESH, ONE), &tight), Err(Fail::field(codes::PENDING_LIMIT, 0)));
        // 3 before 5: to itself, past its balance.
        assert_eq!(go(&mut o, &to_principal(P, 11 * ONE)), Err(Fail::field(codes::SELF_TRANSFER, 4)));
        // 2 before 5.
        assert_eq!(go(&mut o, &to_principal([0xee; 32], 11 * ONE)), Err(Fail::field(codes::TARGET_INACTIVE, 4)));
    }

    #[test]
    fn the_pending_counts_follow_the_sender() {
        let s = world();
        let mut o = Overlay::new(&s);
        for i in 0..3 {
            assert_eq!(go(&mut o, &to_address([0xd0 + i; 20], ONE)), Ok(5_000));
        }
        let c = typed::get::<PendingCount, _>(&o, &keys::pending_count(PendingCount::SENDER, &P)).unwrap();
        assert_eq!(c, PendingCount { open: 3, next_seq: 3 });
    }

    /// Rule version 1's transfer by address account ADDR, principal zero.
    fn v1_go(s: &mut Overlay<'_, State>, o: &BalanceTransfer) -> Result<u64, Fail> {
        let p = Params::v1();
        let h = TxHeader { principal: ZERO32, ..wallet_header() };
        let (pre, m) = (Signer::PreIdentity { address: ADDR }, crate::meter::Meter::unlimited());
        transfer(s, &Cx { meter: &m, ..cx(&h, &pre, &p) }, o).map(|()| m.op_work())
    }

    #[test]
    fn rule_version_1_credits_an_address_at_once() {
        // CHAIN-SPEC 1.3: Balance[ADDRESS a] pays Balance[ADDRESS b] at once,
        // whether b has signed (PROVEN) or never has (FRESH): no pending
        // credit, no extra opWork, and b's first credit assigns its ADDRESS
        // number. A bound address is credited at its own address too:
        // rule version 1 reads no binding.
        let mut s = world();
        money::credit(&mut s, HolderKind::Address, &address_word(&ADDR), &chain_tx::ids::asset_fake6529(), 10 * ONE)
            .unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(v1_go(&mut o, &to_address(FRESH, 1)), Ok(0));
        assert_eq!(v1_go(&mut o, &to_address(PROVEN, 2)), Ok(0));
        assert_eq!(v1_go(&mut o, &to_address(Q_WALLET, 3)), Ok(0));
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&FRESH)), 1);
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&PROVEN)), 2);
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&Q_WALLET)), 3);
        assert_eq!(bal(&o, HolderKind::Principal, &Q), 0);
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&ADDR)), 10 * ONE - 6);
        assert_eq!(
            typed::get::<PendingCount, _>(&o, &keys::pending_count(PendingCount::SENDER, &P)).unwrap(),
            PendingCount::default()
        );
        let n = crate::numbers::number_of(&o, crate::numbers::kind::ADDRESS, &ZERO32, &address_word(&FRESH)).unwrap();
        assert!(n.is_some(), "the first credit numbers the address");
    }

    /// Rule version 6's rule set (`Rules::row6_preview`): native
    /// membership, no pending credits.
    fn native() -> Params {
        Params::new(chain_tx::rules::Rules::row6_preview([0; 32]))
    }

    fn native_from_address(s: &mut Overlay<'_, State>, o: &BalanceTransfer) -> Result<u64, Fail> {
        let p = native();
        let h = TxHeader { principal: ZERO32, ..wallet_header() };
        let (pre, m) = (Signer::PreIdentity { address: ADDR }, crate::meter::Meter::unlimited());
        transfer(s, &Cx { meter: &m, ..cx(&h, &pre, &p) }, o).map(|()| m.op_work())
    }

    #[test]
    fn under_native_membership_a_principals_credits_are_the_addresses() {
        // 1.14 (N5, N7, INTERFACES 4): from P to the wallet bound to Q, to a
        // proven and to a fresh address, each credited at once to the
        // address, no pending credit and no extra opWork; to Q itself the
        // principal. Check 3 refuses the PRINCIPAL P alone: P's own bound
        // wallet's address account is another account.
        let s = world();
        let mut o = Overlay::new(&s);
        let p = native();
        assert_eq!(go_with(&mut o, &to_address(Q_WALLET, 1), &p), Ok(0));
        assert_eq!(go_with(&mut o, &to_address(PROVEN, 2), &p), Ok(0));
        assert_eq!(go_with(&mut o, &to_address(FRESH, 3), &p), Ok(0));
        assert_eq!(go_with(&mut o, &to_address(ADDR, 4), &p), Ok(0), "its own wallet's address account");
        assert_eq!(go_with(&mut o, &to_principal(Q, 5), &p), Ok(0));
        for (a, x) in [(Q_WALLET, 1), (PROVEN, 2), (FRESH, 3), (ADDR, 4)] {
            assert_eq!(bal(&o, HolderKind::Address, &address_word(&a)), x);
        }
        assert_eq!(bal(&o, HolderKind::Principal, &Q), 5);
        assert_eq!(bal(&o, HolderKind::Principal, &P), 10 * ONE - 15);
        assert_eq!(
            typed::get::<PendingCount, _>(&o, &keys::pending_count(PendingCount::SENDER, &P)).unwrap(),
            PendingCount::default()
        );
        assert_eq!(go_with(&mut o, &to_principal(P, 1), &p), Err(Fail::field(codes::SELF_TRANSFER, 4)));
    }

    #[test]
    fn under_native_membership_an_address_account_funds_an_identity() {
        // 1.14 (3.7): principal zero to a PRINCIPAL recipient, its own
        // identity included; check 2 refuses one with no record (0x100F,
        // field 4); the signer's own address still fails 0x2901; a bound
        // wallet is credited at its address.
        let mut s = world();
        money::credit(&mut s, HolderKind::Address, &address_word(&ADDR), &chain_tx::ids::asset_fake6529(), 10 * ONE)
            .unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(native_from_address(&mut o, &to_principal(P, 2)), Ok(0), "ADDR funds its own identity");
        assert_eq!(native_from_address(&mut o, &to_principal(Q, 3)), Ok(0));
        assert_eq!(native_from_address(&mut o, &to_address(Q_WALLET, 4)), Ok(0));
        assert_eq!((bal(&o, HolderKind::Principal, &P), bal(&o, HolderKind::Principal, &Q)), (10 * ONE + 2, 3));
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&Q_WALLET)), 4);
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&ADDR)), 10 * ONE - 9);
        let none: B32 = [0x99; 32];
        assert_eq!(native_from_address(&mut o, &to_principal(none, 1)), Err(Fail::field(codes::TARGET_INACTIVE, 4)));
        assert_eq!(native_from_address(&mut o, &to_address(ADDR, 1)), Err(Fail::field(codes::SELF_TRANSFER, 4)));
        assert_eq!(
            native_from_address(&mut o, &to_principal(Q, 10 * ONE)),
            Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2))
        );
    }

    /// Rule version 7's rule set (`Rules::row7_preview`): its transfers
    /// take an ADDRESS recipient alone (P61 1.15, 6.3).
    fn rv7() -> Params {
        Params::new(chain_tx::rules::Rules::row7_preview([0; 32]))
    }

    #[test]
    fn under_rule_version_7_money_leaves_an_identity_and_never_enters_one() {
        // Out of P to addresses: another identity's wallet is credited at
        // its address, and all of P's leftover can go, to its own wallet's
        // address account too.
        let cur = chain_tx::ids::asset_fake6529();
        let mut s = world();
        money::credit(&mut s, HolderKind::Address, &address_word(&ADDR), &cur, 10 * ONE).unwrap();
        let mut o = Overlay::new(&s);
        let p = rv7();
        assert_eq!(go_with(&mut o, &to_address(Q_WALLET, 1), &p), Ok(0));
        assert_eq!(go_with(&mut o, &to_address(ADDR, 10 * ONE - 1), &p), Ok(0), "the whole leftover");
        assert_eq!(bal(&o, HolderKind::Principal, &P), 0);
        assert_eq!(bal(&o, HolderKind::Principal, &Q), 0, "Q's wallet, not Q");
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&Q_WALLET)), 1);
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&ADDR)), 20 * ONE - 1);
        // P's bound wallet sends its own balance at principal zero.
        let h = TxHeader { principal: ZERO32, ..wallet_header() };
        let (pre, m) = (Signer::PreIdentity { address: ADDR }, crate::meter::Meter::unlimited());
        let zero =
            |o: &mut Overlay<'_, State>, t: &BalanceTransfer| transfer(o, &Cx { meter: &m, ..cx(&h, &pre, &p) }, t);
        assert_eq!(zero(&mut o, &to_address(FRESH, 2 * ONE)), Ok(()));
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&FRESH)), 2 * ONE);
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&ADDR)), 18 * ONE - 1);
        // Into an identity: step 6 refuses it, 0x010A naming field 3, from
        // P and from principal zero, so the handler never meets one; one
        // that did would stop the block.
        let into = chain_tx::ops::Op::BalanceTransfer(to_principal(Q, 1));
        let bad_enum = Err(codes::Reject::field(codes::BAD_ENUM, 3, 0));
        assert_eq!(into.check(&wallet_header(), &p.rules), bad_enum);
        assert_eq!(into.check(&h, &p.rules), bad_enum);
        assert!(into.check(&h, &native().rules).is_ok(), "rule version 6 took it");
        let before = o.diff().clone();
        assert!(matches!(zero(&mut o, &to_principal(Q, 1)), Err(Fail::Stop(ExecError::Invariant(_)))));
        assert_eq!(o.diff(), &before);
    }

    /// Under identity policies (the shared accounts row, P61 1.9) a transfer
    /// names a PRINCIPAL recipient again, a SHARED one with status ACTIVE
    /// alone: from p and from an address account. An identity, a shared
    /// account not ACTIVE and an absent principal fail 0x100F, field 4,
    /// moving nothing.
    #[test]
    fn under_the_shared_accounts_row_money_enters_a_shared_account_alone() {
        let cur = chain_tx::ids::asset_fake6529();
        const S: B32 = [0x5a; 32];
        const DORMANT: B32 = [0x5b; 32];
        let mut s = world();
        let shared = |status| Principal { kind: Principal::SHARED, status, ..Principal::default() };
        typed::put(&mut s, &keys::principal(&S), &shared(Principal::ACTIVE)).unwrap();
        typed::put(&mut s, &keys::principal(&DORMANT), &shared(0)).unwrap();
        money::credit(&mut s, HolderKind::Address, &address_word(&ADDR), &cur, 10 * ONE).unwrap();
        let p = Params::new(chain_tx::rules::Rules::multisig_preview([0; 32]));
        assert!(p.rules.identity_policies());
        let into = chain_tx::ops::Op::BalanceTransfer(to_principal(S, 1));
        assert_eq!(into.check(&wallet_header(), &p.rules), Ok(()), "step 6 takes the kind again");
        let h = TxHeader { principal: ZERO32, ..wallet_header() };
        let (pre, m) = (Signer::PreIdentity { address: ADDR }, crate::meter::Meter::unlimited());
        let zero =
            |o: &mut Overlay<'_, State>, t: &BalanceTransfer| transfer(o, &Cx { meter: &m, ..cx(&h, &pre, &p) }, t);
        let mut o = Overlay::new(&s);
        assert_eq!(go_with(&mut o, &to_principal(S, 3), &p), Ok(0));
        assert_eq!(zero(&mut o, &to_principal(S, 2 * ONE)), Ok(()));
        assert_eq!(bal(&o, HolderKind::Principal, &S), 2 * ONE + 3);
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&ADDR)), 8 * ONE);
        let before = o.diff().clone();
        let refused = Fail::field(codes::TARGET_INACTIVE, 4);
        for r in [Q, DORMANT, [0x77; 32]] {
            assert_eq!(go_with(&mut o, &to_principal(r, 1), &p), Err(refused.clone()), "{r:?} from p");
            assert_eq!(zero(&mut o, &to_principal(r, 1)), Err(refused.clone()), "{r:?} from an address");
        }
        assert_eq!(o.diff(), &before, "nothing moved");
        // Rule version 6 took an identity as recipient.
        assert_eq!(go_with(&mut Overlay::new(&s), &to_principal(Q, 1), &native()), Ok(0));
    }

    #[test]
    fn rule_version_1_checks_3_then_5() {
        // 0x2901 for the signer's own address, before 0x1007, then 0x1007
        // past Balance[ADDRESS a]; the whole balance moves.
        let mut s = world();
        money::credit(&mut s, HolderKind::Address, &address_word(&ADDR), &chain_tx::ids::asset_fake6529(), 10 * ONE)
            .unwrap();
        let mut o = Overlay::new(&s);
        assert_eq!(v1_go(&mut o, &to_address(ADDR, 11 * ONE)), Err(Fail::field(codes::SELF_TRANSFER, 4)));
        assert_eq!(v1_go(&mut o, &to_address(FRESH, 10 * ONE + 1)), Err(Fail::field(codes::INSUFFICIENT_BALANCE, 2)));
        assert!(o.diff().is_empty());
        // The principal's balance is not the payer's: P holds 10, ADDR 10.
        assert_eq!(v1_go(&mut o, &to_address(FRESH, 10 * ONE)), Ok(0));
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&ADDR)), 0);
        assert_eq!(bal(&o, HolderKind::Principal, &P), 10 * ONE);
    }

    #[test]
    fn signers_steps_5_and_6_refuse_stop_the_block() {
        let s = world();
        let mut o = Overlay::new(&s);
        let p = Params::with_later_ops();
        let h = session_header();
        let k = session(Capability { ops: vec![code::BALANCE_TRANSFER], ..live_grant() });
        assert!(matches!(
            transfer(&mut o, &cx(&h, &k, &p), &to_principal(Q, 1)),
            Err(Fail::Stop(ExecError::Unsupported { .. }))
        ));
        // Principal zero to a principal, or in another asset: step 6's.
        let h = TxHeader { principal: ZERO32, ..wallet_header() };
        let pre = Signer::PreIdentity { address: ADDR };
        assert!(matches!(
            transfer(&mut o, &cx(&h, &pre, &p), &to_principal(Q, 1)),
            Err(Fail::Stop(ExecError::Invariant(_)))
        ));
        let other = BalanceTransfer { asset_id: [1; 32], ..to_address(FRESH, 1) };
        assert!(matches!(transfer(&mut o, &cx(&h, &pre, &p), &other), Err(Fail::Stop(ExecError::Invariant(_)))));
        let other = BalanceTransfer { asset_id: [1; 32], ..to_principal(Q, 1) };
        assert!(matches!(go(&mut o, &other), Err(Fail::Stop(ExecError::Invariant(_)))));
        let other = BalanceTransfer { recipient_kind: 3, ..to_principal(Q, 1) };
        assert!(matches!(go(&mut o, &other), Err(Fail::Stop(ExecError::Invariant(_)))));
        assert!(o.diff().is_empty());
    }

    /// Held transfers (P61 "Held transfers from addresses"), opened over rule
    /// version 7's rule set by `held_transfers::opened`, never a rule-version
    /// number.
    fn held() -> Params {
        Params::new(chain_tx::held_transfers::opened(chain_tx::rules::Rules::row7_preview([0; 32]), 11))
    }

    fn held_from_address(s: &mut Overlay<'_, State>, o: &BalanceTransfer) -> Result<u64, Fail> {
        let p = held();
        let h = TxHeader { principal: ZERO32, ..wallet_header() };
        let (pre, m) = (Signer::PreIdentity { address: ADDR }, crate::meter::Meter::unlimited());
        transfer(s, &Cx { meter: &m, ..cx(&h, &pre, &p) }, o).map(|()| m.op_work())
    }

    #[test]
    fn held_transfers_hold_an_address_accounts_credit_to_an_address_that_never_signed() {
        let cur = chain_tx::ids::asset_fake6529();
        let mut s = world();
        money::credit(&mut s, HolderKind::Address, &address_word(&ADDR), &cur, 10 * ONE).unwrap();
        let mut o = Overlay::new(&s);
        // Proven: at once, no extra work.
        assert_eq!(held_from_address(&mut o, &to_address(PROVEN, ONE)), Ok(0));
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&PROVEN)), ONE);
        // Never signed: held, its sender ADDR's address word, 24,600 more RU.
        assert_eq!(held_from_address(&mut o, &to_address(FRESH, 2 * ONE)), Ok(24_600));
        let id = ids::pending_id(&address_word(&ADDR), 0);
        assert_eq!(bal(&o, HolderKind::Pending, &id), 2 * ONE);
        let pen = typed::get::<crate::typed::Pending, _>(&o, &keys::pending(&id)).unwrap();
        assert_eq!((pen.recipient, pen.sender), (FRESH, address_word(&ADDR)));
        let c = typed::get::<PendingCount, _>(&o, &keys::pending_count(PendingCount::SENDER, &address_word(&ADDR)));
        assert_eq!(c.unwrap(), PendingCount { open: 1, next_seq: 1 });
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&FRESH)), 0);
        // A wallet bound to Q that never signed: held too, the binding unread.
        assert_eq!(held_from_address(&mut o, &to_address(Q_WALLET, ONE)), Ok(24_600));
        assert_eq!(bal(&o, HolderKind::Principal, &Q), 0);
        // Below minPendingAmount to an address that never signed: at once.
        assert_eq!(held_from_address(&mut o, &to_address([0xd3; 20], ONE - 1)), Ok(0));
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&[0xd3; 20])), ONE - 1);
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&ADDR)), 5 * ONE + 1);
    }

    #[test]
    fn held_transfers_land_an_identitys_credit_at_once() {
        // From P (a wallet of P signs): never held, whatever the address's
        // state; nothing is ever returned into an identity.
        let s = world();
        let mut o = Overlay::new(&s);
        let p = held();
        assert_eq!(go_with(&mut o, &to_address(FRESH, 2 * ONE), &p), Ok(0));
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&FRESH)), 2 * ONE);
        assert_eq!(go_with(&mut o, &to_address(Q_WALLET, ONE), &p), Ok(0));
        assert_eq!(bal(&o, HolderKind::Address, &address_word(&Q_WALLET)), ONE);
        assert_eq!(bal(&o, HolderKind::Principal, &P), 7 * ONE);
        assert!(!records::exists(&o, &keys::pending_count(PendingCount::SENDER, &P)).unwrap());
    }

    #[test]
    fn held_transfers_bound_each_side() {
        let cur = chain_tx::ids::asset_fake6529();
        let mut s = world();
        money::credit(&mut s, HolderKind::Address, &address_word(&ADDR), &cur, 10 * ONE).unwrap();
        let mut r = held();
        r.rules.max_pending_per_sender = 1;
        let tight = r;
        let h = TxHeader { principal: ZERO32, ..wallet_header() };
        let pre = Signer::PreIdentity { address: ADDR };
        let go = |o: &mut Overlay<'_, State>, t: &BalanceTransfer| {
            let m = crate::meter::Meter::unlimited();
            transfer(o, &Cx { meter: &m, ..cx(&h, &pre, &tight) }, t)
        };
        let mut o = Overlay::new(&s);
        assert_eq!(go(&mut o, &to_address(FRESH, ONE)), Ok(()));
        assert_eq!(go(&mut o, &to_address([0xd4; 20], ONE)), Err(Fail::field(codes::PENDING_LIMIT, 0)));
    }
}
