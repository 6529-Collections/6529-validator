//! HANDLE_CLAIM (0x0103, P40 §6.3; CHAIN-SPEC §5.5).
//!
//! Signed by a bound wallet only in rule version 1 (step 5 refuses a
//! session key with 0x020D).
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 1 | `Principal[p].handle` equals `expectedCurrent` | 0x1001, field 2 |
//! | 2 | `Handle[handle]` is absent, or RESERVED with `reservedUntil <= tau`, or, under the identity extras' rules, RESERVED for p itself and named by `HandleTakeBack[p]` (a take-back of the name it gave up last, E7 and E15) | 0x2103 if CLAIMED, 0x2104 if RESERVED; field 1 |
//!
//! Effects, one atomic release and claim:
//! 1. `Handle[handle] = (p, CLAIMED, since tau)`;
//! 2. if p had a handle, `Handle[old] = (zero, RESERVED, since tau,
//!    reservedUntil tau + handleCooldownMs)`, and a HANDLE_COOLDOWN_END
//!    item due then, whose data is the old handle (§5.5); under the
//!    identity extras' rules the reservation's holder is p, not zero, so p
//!    may take its old name back during the cooldown (E7, as after a
//!    HANDLE_RELEASE), and `HandleTakeBack[p]` names it (E15), unless p's
//!    take-back record is live, when the old name goes to holder zero and
//!    the record stays (`identity_extras::give_up`); or unless the claim is
//!    itself a take-back: the name a take-back gives up keeps holder zero,
//!    a public cooldown (E14), and the take-back deletes
//!    `HandleTakeBack[p]`;
//! 3. `Principal.handle = handle`.
//!
//! **Rule version 8** (P61, handle claims limited by TDH,
//! `Rules::handle_limits`): after check 2, `claim_limits` refuses, in
//! order:
//!
//! | # | Check | On failure |
//! | ---: | --- | --- |
//! | a | The handle is not 3 or 4 bytes while currencyAsset is $fake6529 | 0x2130, field 1 |
//! | b | `HandleClaimAt[p]` absent, or tau at least `lastClaimMs + handleClaimWaitMs` | 0x2131 |
//! | c | The seasoned cap, `cap` over p's seasoned wallets, at least handleMinTdh | 0x2132 |
//!
//! Its opWork counts Meta, IdentitySwitch and HandleClaimAt
//! (`handles::op_work_extra`); once (b) passes the cap's wallets are
//! charged, each its cap work and AddressBinding read. On success it also
//! writes `HandleClaimAt[p] = tau`, first claims and renames alike. Under
//! the identity extras' rules a take-back (E7, `claim_checks_at`) skips
//! (a) to (c) and writes no HandleClaimAt.

use chain_state::keys;
use chain_state::queue;
use chain_state::state::{StateView, StateWrite};
use chain_tx::codes;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::ops::HandleClaim;
use chain_tx::rules::Rules;

use super::Cx;
use crate::error::{ExecError, Fail};
use crate::items;
use crate::ratings::cap;
use crate::tdh::TdhInputs;
use crate::typed::{self, Handle, HandleClaimAt, Meta, Principal};

/// The key of a handle that passed admission's 15-byte bound.
pub(crate) fn handle_key(h: &str) -> Result<Vec<u8>, ExecError> {
    if h.len() > chain_tx::text::HANDLE_MAX {
        return Err(ExecError::Invariant("a handle over 15 bytes past admission"));
    }
    Ok(keys::handle(h))
}

pub fn claim(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &HandleClaim) -> Result<(), Fail> {
    let p = &cx.header.principal;
    let tau = cx.block.time_ms;
    let pk = keys::principal(p);
    let (mut principal, take_back) = claim_checks_at(&*s, &cx.params.rules, p, o, tau)?;
    let hk = handle_key(&o.handle)?;
    // A take-back (E7) skips rule version 8's limits and writes no
    // HandleClaimAt: the name was p's before the release or rename.
    let limits = cx.params.rules.handle_limits() && !take_back;
    if limits {
        let charge = &mut |ru| cx.meter.add(ru);
        claim_limits(&*s, &cx.params.rules, cx.tdh, p, &o.handle, tau, charge)?;
    }
    typed::put(s, &hk, &Handle { principal_id: *p, status: Handle::CLAIMED, since: tau, reserved_until: 0 })?;
    // E15: a take-back uses up p's one right.
    if take_back {
        chain_state::records::remove(s, &keys::handle_take_back(p))?;
    }
    if !principal.handle.is_empty() {
        let until = tau.checked_add(cx.params.handle_cooldown_ms).ok_or(Fail::field(codes::ARITHMETIC, 0))?;
        if cx.params.rules.identity_extras && !take_back {
            // E7, E15: a rename's old name is held for p as a release's
            // is, unless p's take-back record is live.
            super::identity_extras::give_up(s, p, &principal.handle, tau, until)?;
        } else {
            // Holder zero: before the identity extras, and (E14) for the
            // name a take-back gives up, so p cannot keep two names by
            // taking each back in turn.
            let old = Handle { principal_id: ZERO32, status: Handle::RESERVED, since: tau, reserved_until: until };
            typed::put(s, &handle_key(&principal.handle)?, &old)?;
        }
        queue::add(s, queue::EXPIRY, tau, items::cooldown_end(&principal.handle, until))?;
    }
    principal.handle = o.handle.clone();
    typed::put(s, &pk, &principal)?;
    if limits {
        typed::put(s, &keys::handle_claim_at(p), &HandleClaimAt { last_claim_ms: tau })?;
    }
    Ok(())
}

/// P40's checks 1 and 2 of principal p's HANDLE_CLAIM `o` at block time
/// `tau`: `expectedCurrent` is p's handle (0x1001, field 2), and the handle
/// is neither CLAIMED (0x2103) nor RESERVED past `tau` (0x2104), field 1.
/// Returns p's Principal. The handler runs them first, then
/// `claim_limits`; a draft runs both in that order too.
pub fn claim_checks<V: StateView + ?Sized>(view: &V, p: &B32, o: &HandleClaim, tau: u64) -> Result<Principal, Fail> {
    checks(view, p, o, tau, false).map(|(principal, _)| principal)
}

/// `claim_checks` under rule set `rules`: under the identity extras' rules
/// check 2 also passes a take-back, p's own name held for p
/// (`identity_extras::takes_back`, E7). Returns p's Principal and whether
/// the claim is a take-back, which skips `claim_limits` and writes no
/// HandleClaimAt. Without the flag it is `claim_checks`, and never a
/// take-back.
pub fn claim_checks_at<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    p: &B32,
    o: &HandleClaim,
    tau: u64,
) -> Result<(Principal, bool), Fail> {
    checks(view, p, o, tau, rules.identity_extras)
}

fn checks<V: StateView + ?Sized>(
    view: &V,
    p: &B32,
    o: &HandleClaim,
    tau: u64,
    extras: bool,
) -> Result<(Principal, bool), Fail> {
    let principal = typed::get::<Principal, _>(view, &keys::principal(p))?;
    if principal.handle != o.expected_current {
        return Err(Fail::field(codes::STALE_VERSION, 2));
    }
    let held = typed::get::<Handle, _>(view, &handle_key(&o.handle)?)?;
    let take_back = extras && super::identity_extras::takes_back(view, p, &o.handle, &held, tau)?;
    match held.status {
        Handle::CLAIMED => Err(Fail::field(codes::HANDLE_TAKEN, 1)),
        Handle::RESERVED if held.reserved_until > tau && !take_back => Err(Fail::field(codes::HANDLE_RESERVED, 1)),
        _ => Ok((principal, take_back)),
    }
}

/// Rule version 8's limits on principal p's HANDLE_CLAIM of `handle` at
/// block time `tau` (P61, handle claims limited by TDH), after P40's check
/// 2, in order: (a) no 3 or 4 byte handle while the currency is $fake6529,
/// 0x2130 naming field 1; (b) no claim within handleClaimWaitMs of p's last
/// (`HandleClaimAt[p]`, absent for every imported or created identity),
/// 0x2131; (c) the seasoned cap (`cap::seasoned_wallets`) at least
/// handleMinTdh, 0x2132. `charge` takes the cap's work once (b) passes,
/// each of p's wallets its cap work and its AddressBinding read; the three
/// reads before it are in the opWork.
///
/// The consensus path: it takes the TDH lists, so (c) always runs. A draft
/// that may hold no lists calls `draft::claim_limits_draft`; both run the
/// same checks (`claim_limits_before_tdh`, `claim_tdh_bar`), private to
/// this module.
///
/// A take-back of p's own reserved name under the identity extras' rules
/// (E7, `claim_checks_at`) does not run it.
pub fn claim_limits<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    tdh: &dyn TdhInputs,
    p: &B32,
    handle: &str,
    tau: u64,
    charge: &mut dyn FnMut(u64) -> Result<(), Fail>,
) -> Result<(), Fail> {
    claim_limits_before_tdh(view, rules, p, handle, tau)?;
    claim_tdh_bar(view, rules, tdh, p, charge)
}

/// A HANDLE_CLAIM draft's limits (P61, rule version 8): draft and API use
/// only; consensus calls `claim_limits`, which always reads the TDH bar.
/// Only chain-api's draft calls this module.
#[doc(hidden)]
pub mod draft {
    use super::*;

    /// What `claim_limits_draft` checked: whether it read the seasoned
    /// cap, which it skips with no TDH lists to read (an API that holds
    /// none). `claim_limits` has no such answer.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum Limits {
        Checked,
        TdhNotRead,
    }

    /// `claim_limits` for an API's draft, which charges nothing: (a) and (b),
    /// then (c) when the API holds the TDH lists (`tdh` `Some`), else
    /// `Limits::TdhNotRead`, so the draft says the TDH is checked when the
    /// transaction runs. Draft and API use only; consensus calls
    /// `claim_limits`.
    pub fn claim_limits_draft<V: StateView + ?Sized>(
        view: &V,
        rules: &Rules,
        tdh: Option<&dyn TdhInputs>,
        p: &B32,
        handle: &str,
        tau: u64,
    ) -> Result<Limits, Fail> {
        claim_limits_before_tdh(view, rules, p, handle, tau)?;
        let Some(inputs) = tdh else { return Ok(Limits::TdhNotRead) };
        claim_tdh_bar(view, rules, inputs, p, &mut |_| Ok(()))?;
        Ok(Limits::Checked)
    }
}

/// `claim_limits`' checks (a) and (b).
fn claim_limits_before_tdh<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    p: &B32,
    handle: &str,
    tau: u64,
) -> Result<(), Fail> {
    // (a)
    if short_name_held(rules, handle) {
        return Err(Fail::field(codes::HANDLE_TOO_SHORT, 1));
    }
    // (b)
    if next_claim_at(view, rules, p)?.is_some_and(|at| tau < at) {
        return Err(Fail::field(codes::HANDLE_CLAIM_WAIT, 0));
    }
    Ok(())
}

/// `claim_limits`' check (c), its work charged first.
fn claim_tdh_bar<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    inputs: &dyn TdhInputs,
    p: &B32,
    charge: &mut dyn FnMut(u64) -> Result<(), Fail>,
) -> Result<(), Fail> {
    let pr = rules.prices();
    charge(cap::wallets_read(view, p)? * chain_tx::handles::claim_wallet_work(pr.cap_wallet(), pr.read()))?;
    if seasoned_cap(view, rules, inputs, p)? < u128::from(rules.handle_min_tdh) {
        return Err(Fail::field(codes::HANDLE_TDH_LOW, 0));
    }
    Ok(())
}

/// Whether short names (3 and 4 bytes) can be claimed: once the currency is
/// no longer $fake6529 (`claim_limits`' check a).
pub fn short_names_open(rules: &Rules) -> bool {
    rules.currency_asset != chain_tx::ids::asset_fake6529()
}

/// `claim_limits`' check a: `handle` is 3 or 4 bytes while short names are
/// held back.
pub fn short_name_held(rules: &Rules, handle: &str) -> bool {
    matches!(handle.len(), 3 | 4) && !short_names_open(rules)
}

/// `claim_limits`' check b: the first block time principal p may claim
/// again, `HandleClaimAt[p].lastClaimMs + handleClaimWaitMs`, or `None`
/// when p has no claim on record (an imported or created identity).
pub fn next_claim_at<V: StateView + ?Sized>(view: &V, rules: &Rules, p: &B32) -> Result<Option<u64>, ExecError> {
    let k = keys::handle_claim_at(p);
    if !chain_state::records::exists(view, &k)? {
        return Ok(None);
    }
    let at = typed::get::<HandleClaimAt, _>(view, &k)?.last_claim_ms;
    Ok(Some(at.saturating_add(rules.handle_claim_wait_ms)))
}

/// `claim_limits`' check c's value: `cap` over p's wallets seasoned on the
/// TDH day `Meta.tdhCycleCurrent` (`cap::seasoned_wallets`), 0 before the
/// first day.
pub fn seasoned_cap<V: StateView + ?Sized>(
    view: &V,
    rules: &Rules,
    inputs: &dyn TdhInputs,
    p: &B32,
) -> Result<u128, ExecError> {
    let n = typed::get::<Meta, _>(view, &keys::meta())?.tdh_cycle_current;
    let seasoned = cap::seasoned_wallets(view, p, n, rules.handle_season_days)?;
    cap::cap_wallets(view, inputs, &seasoned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handlers::testkit::*;
    use crate::params::Params;
    use chain_state::Overlay;

    fn op(handle: &str, current: &str) -> HandleClaim {
        HandleClaim { handle: handle.into(), expected_current: current.into() }
    }

    fn handle_of<V: chain_state::StateView>(v: &V, h: &str) -> Handle {
        typed::get::<Handle, _>(v, &keys::handle(h)).unwrap()
    }

    #[test]
    fn a_rename_releases_the_old_handle_for_the_cooldown() {
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let mut o = Overlay::new(&s);
        claim(&mut o, &cx(&h, &w, &p), &op("alice_9", "alice_1")).unwrap();
        let tau = BLOCK.time_ms;
        assert_eq!(handle_of(&o, "alice_9"), Handle { principal_id: P, status: 1, since: tau, reserved_until: 0 });
        let until = tau + p.handle_cooldown_ms;
        assert_eq!(
            handle_of(&o, "alice_1"),
            Handle { principal_id: ZERO32, status: 2, since: tau, reserved_until: until }
        );
        assert_eq!(typed::get::<Principal, _>(&o, &keys::principal(&P)).unwrap().handle, "alice_9");
        // The item: due when the reservation ends, data the old handle.
        let head = queue::head(&o, queue::EXPIRY).unwrap();
        assert_eq!(head.pending, 1);
        let bucket = until / queue::BUCKET_MS;
        let it = queue::item(&o, queue::EXPIRY, bucket, 0).unwrap();
        assert_eq!(it, items::cooldown_end("alice_1", until));
        assert_eq!(it.data, b"alice_1".to_vec());
        // The spec lane's ruling of 2026-11-08: objectRef zero.
        assert_eq!(it.object_ref, ZERO32);
    }

    #[test]
    fn a_first_handle_queues_nothing() {
        let mut s = state();
        let none = Principal { handle: String::new(), ..principal() };
        typed::put(&mut s, &keys::principal(&P), &none).unwrap();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let mut o = Overlay::new(&s);
        claim(&mut o, &cx(&h, &w, &p), &op("carol_3", "")).unwrap();
        assert_eq!(queue::head(&o, queue::EXPIRY).unwrap().pending, 0);
        assert_eq!(o.diff().len(), 2, "the new Handle and the Principal");
    }

    #[test]
    fn checks_in_order() {
        let mut s = state();
        let tau = BLOCK.time_ms;
        let reserved = |until| Handle { principal_id: ZERO32, status: 2, since: 1, reserved_until: until };
        typed::put(
            &mut s,
            &keys::handle("bob_2"),
            &Handle { principal_id: [2; 32], status: 1, since: 1, reserved_until: 0 },
        )
        .unwrap();
        typed::put(&mut s, &keys::handle("dave_4"), &reserved(tau + 1)).unwrap();
        typed::put(&mut s, &keys::handle("erin_5"), &reserved(tau)).unwrap();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let c = cx(&h, &w, &p);
        let mut o = Overlay::new(&s);
        // 1 before 2: a stale current handle, even for a taken handle.
        assert_eq!(claim(&mut o, &c, &op("bob_2", "")), Err(Fail::field(codes::STALE_VERSION, 2)));
        assert_eq!(claim(&mut o, &c, &op("bob_2", "alice_2")), Err(Fail::field(codes::STALE_VERSION, 2)));
        // 2: CLAIMED, RESERVED a millisecond more, and a reservation that
        // ends at tau.
        assert_eq!(claim(&mut o, &c, &op("bob_2", "alice_1")), Err(Fail::field(codes::HANDLE_TAKEN, 1)));
        assert_eq!(claim(&mut o, &c, &op("dave_4", "alice_1")), Err(Fail::field(codes::HANDLE_RESERVED, 1)));
        assert!(o.diff().is_empty(), "failed checks write nothing");
        claim(&mut o, &c, &op("erin_5", "alice_1")).unwrap();
        assert_eq!(handle_of(&o, "erin_5").principal_id, P);
    }

    #[test]
    fn a_cooldown_past_the_last_millisecond_fails() {
        let s = state();
        let (h, w, p) = (wallet_header(), wallet(), Params::with_later_ops());
        let late = crate::params::Block { height: 1, time_ms: u64::MAX - 1 };
        let c = Cx { block: &late, ..cx(&h, &w, &p) };
        let mut o = Overlay::new(&s);
        assert_eq!(claim(&mut o, &c, &op("alice_9", "alice_1")), Err(Fail::field(codes::ARITHMETIC, 0)));
    }

    #[test]
    fn a_handle_over_15_bytes_stops_instead_of_panicking() {
        assert!(handle_key("abcdefghijklmnop").is_err());
        assert!(handle_key("abcdefghijklmno").is_ok());
    }
}
