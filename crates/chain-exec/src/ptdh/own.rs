//! The grantor's own ratings from the pTDH row (P65 section 6): RATING_SET's
//! check 5 for matters 1, 2 and 3, its effects on a proxied rating, and the
//! rating scan's `used` rule.
//!
//! ```text
//! used'_m = used_m - |old|              when g replaces a proxied rating
//!         = used_m - |old| + |value|    when g trims a proxied rating
//!         = used_m                      otherwise
//! own     = spent - used_m
//! spent'  = spent - |old| + |value|
//! own'    = spent' - used'_m
//! pass when (own' <= cap(g) - out_m and spent' <= min(cap(g), 2^59)), or own' <= own
//! ```
//!
//! `used_m` and `out_m` are g's summary's (`usedRep` and `outRep`,
//! `usedNic` and `outNic`, `usedWaveRep` and `outWaveRep`), so g's own
//! ratings and what g has granted share g's TDH. A rating is **proxied**
//! when its `viaGrant` names a live pTDH grant of g: one that exists, is
//! PENDING or ACTIVE, and has grantor g.
//! - **A trim** keeps it proxied: the same sign with a smaller size, or 0.
//!   The grant and the summary lower `used_m` by `|old| - |value|`, so g can
//!   trim a grantee's rating with no room of its own.
//! - **Any other change** replaces it: the grant and the summary give back
//!   `|old|`, and `viaGrant` becomes what RATING_SET writes today.
//! - **A repeat** writes nothing, and the rating stays proxied.
//!
//! The second branch implies `spent' <= spent`, so g's REP, NIC or wave REP
//! never passes its TDH, even after a cut leaves a grant's `used` above its
//! amount.

use chain_state::keys;
use chain_state::records;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::{B32, ZERO32};

use super::{holder, status};
use crate::error::ExecError;
use crate::ratings::lists::{NIC, REP, WAVE_REP};
use crate::typed::{self, PtdhGrant, PtdhHolder, Rating};

/// RATING_SET never raises a `spent` above 2^59.
const SPENT_MAX: i128 = crate::handlers::rating::SPENT_MAX as i128;

/// A grant's or a summary's `used` of state matter `m`.
fn used_of<'a>(m: u8, rep: &'a mut u64, nic: &'a mut u64, wave: &'a mut u64) -> Result<&'a mut u64, ExecError> {
    match m {
        REP => Ok(rep),
        NIC => Ok(nic),
        WAVE_REP => Ok(wave),
        _ => Err(ExecError::Invariant("a rating of no matter pTDH knows")),
    }
}

pub(crate) fn grant_used(g: &mut PtdhGrant, m: u8) -> Result<&mut u64, ExecError> {
    used_of(m, &mut g.used_rep, &mut g.used_nic, &mut g.used_wave_rep)
}

pub(crate) fn holder_used(h: &mut PtdhHolder, m: u8) -> Result<&mut u64, ExecError> {
    used_of(m, &mut h.used_rep, &mut h.used_nic, &mut h.used_wave_rep)
}

/// The summary's `used` of state matter `m`: what g's grantees hold of
/// g's budget as ratings they set.
pub fn used_in(h: &PtdhHolder, m: u8) -> Result<u64, ExecError> {
    match m {
        REP => Ok(h.used_rep),
        NIC => Ok(h.used_nic),
        WAVE_REP => Ok(h.used_wave_rep),
        _ => Err(ExecError::Invariant("a rating of no matter pTDH knows")),
    }
}

/// The summary's live amount granted in the budget family of state matter
/// `m`.
pub fn out_of(h: &PtdhHolder, m: u8) -> Result<u64, ExecError> {
    match m {
        REP => Ok(h.out_rep),
        NIC => Ok(h.out_nic),
        WAVE_REP => Ok(h.out_wave_rep),
        _ => Err(ExecError::Invariant("a rating of no matter pTDH knows")),
    }
}

/// The grant `via` names, when it is a live pTDH grant of `g`.
pub fn live_grant<V: StateView + ?Sized>(view: &V, g: &B32, via: &B32) -> Result<Option<PtdhGrant>, ExecError> {
    let k = keys::ptdh_grant(via);
    if !records::exists(view, &k)? {
        return Ok(None);
    }
    let r = typed::get::<PtdhGrant, _>(view, &k)?;
    let live = matches!(r.status, status::PENDING | status::ACTIVE) && r.grantor == *g;
    Ok(live.then_some(r))
}

/// What check 5 leaves the effects to do to a proxied rating's grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Change {
    /// No proxied rating changes: the rating takes RATING_SET's `viaGrant`.
    None,
    /// A trim: the grant and the summary give back `back`, and the rating
    /// keeps the grant as its `viaGrant`.
    Trim { grant: B32, back: u64 },
    /// A replace: the grant and the summary give back `back`, `|old|`, and
    /// the rating takes RATING_SET's `viaGrant`.
    Replace { grant: B32, back: u64 },
}

/// Check 5's verdict.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub pass: bool,
    pub change: Change,
    /// The records it read, present or absent: g's PtdhHolder, and the
    /// PtdhGrant the old `viaGrant` names when that is not zero.
    /// RATING_SET charges them.
    pub reads: super::mask::Reads,
}

/// RATING_SET's check 5 from the pTDH row, for rater g and state matter
/// `m`: `old` is g's rating as it stands (all zero when absent), `value`
/// the new one, `spent` g's `RaterBudget[(g, m)].spent` and `cap` `cap(g)`.
pub fn check5<V: StateView + ?Sized>(
    view: &V,
    g: &B32,
    m: u8,
    old: &Rating,
    value: i64,
    spent: u64,
    cap: u128,
) -> Result<Verdict, ExecError> {
    let hk = keys::ptdh_holder(holder::PRINCIPAL, g);
    let mut reads = super::mask::Reads::one(records::exists(view, &hk)?);
    let h = typed::get::<PtdhHolder, _>(view, &hk)?;
    let used = i128::from(used_in(&h, m)?);
    let out = i128::from(out_of(&h, m)?);
    let (o, v) = (old.value, value);
    let (old_size, new_size) = (i128::from(o.unsigned_abs()), i128::from(v.unsigned_abs()));
    let mut change = Change::None;
    let mut used_new = used;
    if old.via_grant != ZERO32 {
        reads = reads + super::mask::Reads::one(records::exists(view, &keys::ptdh_grant(&old.via_grant))?);
        if live_grant(view, g, &old.via_grant)?.is_some() && v != o {
            let trim = v == 0 || ((v > 0) == (o > 0) && new_size < old_size);
            // `back` is at most |old|, which the grant's `used` holds.
            let back = if trim { old_size - new_size } else { old_size };
            used_new = used - back;
            let back = u64::try_from(back).map_err(|_| ExecError::Invariant("a rating's size past 2^64"))?;
            change = match trim {
                true => Change::Trim { grant: old.via_grant, back },
                false => Change::Replace { grant: old.via_grant, back },
            };
        }
    }
    let spent = i128::from(spent);
    let own = spent - used;
    let spent_new = spent - old_size + new_size;
    let own_new = spent_new - used_new;
    let cap = i128::try_from(cap).unwrap_or(i128::MAX);
    let room = own_new <= cap - out && spent_new <= cap.min(SPENT_MAX);
    Ok(Verdict { pass: room || own_new <= own, change, reads })
}

/// Lowers the `used` of state matter `m` in grant `grant` and in its
/// grantor g's summary by `back`.
fn give_back(s: &mut dyn StateWrite, g: &B32, m: u8, grant: &B32, back: u64) -> Result<(), ExecError> {
    if back == 0 {
        return Ok(());
    }
    const BELOW: &str = "a proxied rating's size above its grant's used";
    let gk = keys::ptdh_grant(grant);
    let mut r = typed::get_present::<PtdhGrant, _>(&*s, &gk, "a live grant is absent")?;
    let u = grant_used(&mut r, m)?;
    *u = u.checked_sub(back).ok_or(ExecError::Invariant(BELOW))?;
    typed::put(s, &gk, &r)?;
    let hk = keys::ptdh_holder(holder::PRINCIPAL, g);
    let mut h = typed::get_present::<PtdhHolder, _>(&*s, &hk, "a grantor with a live grant has no PtdhHolder")?;
    let u = holder_used(&mut h, m)?;
    *u = u.checked_sub(back).ok_or(ExecError::Invariant(BELOW))?;
    super::put_holder(s, holder::PRINCIPAL, g, &h)
}

/// Check 5's change, as the effects make it, before the rating is set:
/// returns the rating's `viaGrant`, the grant for a trim, else `via`, what
/// RATING_SET writes today.
pub fn apply(s: &mut dyn StateWrite, g: &B32, m: u8, change: Change, via: B32) -> Result<B32, ExecError> {
    match change {
        Change::None => Ok(via),
        Change::Trim { grant, back } => {
            give_back(s, g, m, &grant, back)?;
            Ok(grant)
        }
        Change::Replace { grant, back } => {
            give_back(s, g, m, &grant, back)?;
            Ok(via)
        }
    }
}

/// The rating scan's `used` rule (P65 section 6, P61 5.6): a reduced
/// rating of rater g, state matter `m`, whose `viaGrant` `via` names a live
/// pTDH grant of g lowers that grant's and g's summary's `used_m` by the
/// cut. Returns whether it did, for the scan's price: a grant read for
/// every reduced rating with a `viaGrant`, and for a pTDH one the summary's
/// read and two writes.
pub fn scan_cut(s: &mut dyn StateWrite, g: &B32, m: u8, via: &B32, cut: u64) -> Result<bool, ExecError> {
    if *via == ZERO32 || live_grant(&*s, g, via)?.is_none() {
        return Ok(false);
    }
    give_back(s, g, m, via, cut)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ptdh::mask::Reads;
    use chain_state::State;

    const G: B32 = [0x91; 32];
    const GRANT: B32 = [0x92; 32];

    fn rating(value: i64, via: B32) -> Rating {
        Rating { value, updated_height: 3, via_grant: via, index: 0 }
    }

    /// G holds `used` of REP through GRANT, which carries `amount`, and has
    /// granted `out` of REP in all.
    fn world(used: u64, amount: u64, out: u64) -> State {
        let mut s = State::new();
        let gr = PtdhGrant { grantor: G, amount, used_rep: used, status: status::ACTIVE, ..PtdhGrant::default() };
        typed::put(&mut s, &keys::ptdh_grant(&GRANT), &gr).unwrap();
        let h = PtdhHolder { out_rep: out, used_rep: used, grants_out: 1, ..PtdhHolder::default() };
        typed::put(&mut s, &keys::ptdh_holder(holder::PRINCIPAL, &G), &h).unwrap();
        s
    }

    #[test]
    fn a_grantor_rates_only_what_it_has_not_granted() {
        // cap 1,000, 600 granted as REP: g's own REP room is 400.
        let s = world(0, 600, 600);
        let v = |value, spent| check5(&s, &G, REP, &rating(0, ZERO32), value, spent, 1_000).unwrap();
        assert!(v(400, 0).pass);
        assert!(!v(401, 0).pass);
        assert!(!v(1, 400).pass, "spent 400 of its own already");
        assert_eq!(v(1, 0).reads, Reads::one(true), "no viaGrant: the summary alone");
        // With no summary, out and used are 0: RATING_SET's check as before.
        let empty = State::new();
        assert!(check5(&empty, &G, REP, &rating(0, ZERO32), 1_000, 0, 1_000).unwrap().pass);
    }

    #[test]
    fn a_trim_keeps_the_rating_proxied_and_needs_no_room() {
        // A grantee set 300 through GRANT; g has 0 room of its own (all
        // granted), and trims it to 100: 200 comes back.
        let s = world(300, 1_000, 1_000);
        let old = rating(300, GRANT);
        let v = check5(&s, &G, REP, &old, 100, 300, 1_000).unwrap();
        let reads = Reads { present: 2, absent: 0, mask_written: false };
        assert_eq!(v, Verdict { pass: true, change: Change::Trim { grant: GRANT, back: 200 }, reads });
        let to_zero = check5(&s, &G, REP, &old, 0, 300, 1_000).unwrap();
        assert_eq!(to_zero.change, Change::Trim { grant: GRANT, back: 300 });
        // The same size, the other sign, is a replace: g's own room is 0
        // after the 1,000 granted, so it fails.
        let flip = check5(&s, &G, REP, &old, -300, 300, 1_000).unwrap();
        assert_eq!((flip.pass, flip.change), (false, Change::Replace { grant: GRANT, back: 300 }));
        // A repeat writes nothing and stays proxied.
        let same = check5(&s, &G, REP, &old, 300, 300, 1_000).unwrap();
        assert_eq!((same.pass, same.change), (true, Change::None));
        // Raising it is a replace that g's own room must hold.
        let s = world(300, 500, 500);
        let up = check5(&s, &G, REP, &old, 400, 300, 1_000).unwrap();
        assert_eq!((up.pass, up.change), (true, Change::Replace { grant: GRANT, back: 300 }));
        let s2 = world(300, 700, 700);
        assert!(!check5(&s2, &G, REP, &old, 400, 300, 1_000).unwrap().pass, "own' 400 above 1,000 - 700");
    }

    #[test]
    fn a_rating_via_another_grant_is_not_proxied() {
        let mut s = world(300, 1_000, 1_000);
        let old = rating(300, GRANT);
        // An ENDED grant, and one of another grantor, are not live.
        for gr in [
            PtdhGrant { grantor: G, status: status::ENDED, ..PtdhGrant::default() },
            PtdhGrant { grantor: [0x33; 32], status: status::ACTIVE, used_rep: 300, ..PtdhGrant::default() },
        ] {
            typed::put(&mut s, &keys::ptdh_grant(&GRANT), &gr).unwrap();
            let v = check5(&s, &G, REP, &old, 100, 300, 1_000).unwrap();
            assert_eq!((v.change, v.reads), (Change::None, Reads { present: 2, absent: 0, mask_written: false }));
        }
        // A session key's grant id is no PtdhGrant: its read finds none.
        let v = check5(&s, &G, REP, &rating(300, [0x6a; 32]), 100, 300, 1_000).unwrap();
        assert_eq!((v.change, v.reads), (Change::None, Reads { present: 1, absent: 1, mask_written: false }));
        // A rater that never granted has no summary.
        let none = check5(&State::new(), &G, REP, &rating(0, ZERO32), 5, 0, 1_000).unwrap();
        assert_eq!(none.reads, Reads::one(false));
    }

    #[test]
    fn a_change_gives_back_used_in_the_grant_and_the_summary() {
        let mut s = world(300, 1_000, 1_000);
        let via = apply(&mut s, &G, REP, Change::Trim { grant: GRANT, back: 200 }, [0x6a; 32]).unwrap();
        assert_eq!(via, GRANT, "a trim keeps viaGrant");
        let gr = typed::get::<PtdhGrant, _>(&s, &keys::ptdh_grant(&GRANT)).unwrap();
        let h = typed::get::<PtdhHolder, _>(&s, &keys::ptdh_holder(holder::PRINCIPAL, &G)).unwrap();
        assert_eq!((gr.used_rep, h.used_rep), (100, 100));
        let via = apply(&mut s, &G, REP, Change::Replace { grant: GRANT, back: 100 }, ZERO32).unwrap();
        assert_eq!(via, ZERO32, "a replace takes RATING_SET's viaGrant");
        let gr = typed::get::<PtdhGrant, _>(&s, &keys::ptdh_grant(&GRANT)).unwrap();
        assert_eq!(gr.used_rep, 0);
        assert!(apply(&mut s, &G, REP, Change::Replace { grant: GRANT, back: 1 }, ZERO32).is_err(), "below 0");
    }

    #[test]
    fn the_scan_lowers_used_by_its_cut_in_every_matter() {
        for m in [REP, NIC, WAVE_REP] {
            let mut s = State::new();
            let mut gr = PtdhGrant { grantor: G, amount: 500, status: status::ACTIVE, ..PtdhGrant::default() };
            *grant_used(&mut gr, m).unwrap() = 400;
            typed::put(&mut s, &keys::ptdh_grant(&GRANT), &gr).unwrap();
            let mut h = PtdhHolder { grants_out: 1, ..PtdhHolder::default() };
            *holder_used(&mut h, m).unwrap() = 400;
            typed::put(&mut s, &keys::ptdh_holder(holder::PRINCIPAL, &G), &h).unwrap();
            assert_eq!(scan_cut(&mut s, &G, m, &GRANT, 150), Ok(true));
            let mut gr = typed::get::<PtdhGrant, _>(&s, &keys::ptdh_grant(&GRANT)).unwrap();
            let mut h = typed::get::<PtdhHolder, _>(&s, &keys::ptdh_holder(holder::PRINCIPAL, &G)).unwrap();
            assert_eq!((*grant_used(&mut gr, m).unwrap(), *holder_used(&mut h, m).unwrap()), (250, 250), "matter {m}");
            assert_eq!(scan_cut(&mut s, &G, m, &ZERO32, 10), Ok(false), "a wallet's rating");
            assert_eq!(scan_cut(&mut s, &G, m, &[0x6a; 32], 10), Ok(false), "a session key's");
        }
    }
}
