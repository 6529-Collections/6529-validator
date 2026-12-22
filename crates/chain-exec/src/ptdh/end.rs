//! Ending a grant as PTDH_REVOKE does (P65 section 10's effects), for the
//! revoke's handler and for every other path that ends grants the same
//! way: the unified identity design's MERGE and CLOSE end the grants the
//! merged or closed identity gave, walking its PtdhGrantAt as identity work
//! units, each grant as a revoke (P65 section 3, "Merges and closes").
//!
//! - **Which grants.** Only those the identity gave. Grants it received
//!   never follow a merge: they stay until their grantors, or the identity
//!   before it merged, revoke them. A wallet grantee's grants are the
//!   wallet's: when the wallet leaves or moves nothing ends, and only the
//!   receiving mask moves, through `mask::bound` and `mask::unbound` on
//!   every binding path.
//! - **No meter.** A transaction runs these over its read-charging state
//!   (`once::Once`), so its reads are charged as made; a system unit runs
//!   them over plain state, priced before it runs at
//!   `work::ptdh::end(k, wallet)` and, when it queues one,
//!   `work::ptdh::release(k)` (`Revoked::release_queued`).
//! - **The walk.** A unit takes index `i = min(cursor, grants_out) - 1` and
//!   calls `end_grant_at`; the cursor goes down. A deletion moves the last
//!   entry into the gap, which is always an entry already visited, so a
//!   walk down never misses one; a grant settle that deletes an ENDED grant
//!   meanwhile only shortens the list, hence the clamp (P65 3, "Cursors").
//!   The caller keeps the identity from granting while it walks.

use chain_state::keys;
use chain_state::state::{StateView, StateWrite};
use chain_tx::hash::B32;

use super::book::{self, Ended};
use super::{holder, key, status};
use crate::error::ExecError;
use crate::typed::{self, Meta, PtdhGrant, PtdhGrantAt};

/// What ending one grant did, for its caller's price.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revoked {
    /// It left state at once, or it is ENDED with `held` until its settle.
    pub ended: Ended,
    /// k: its scope's WAVE and DECISION items.
    pub narrow_keys: u64,
    /// Whether it queued a release (a SETTLE entry raising `settleDay`),
    /// which the caller pays, `work::ptdh::release(narrow_keys)`.
    pub release_queued: bool,
}

/// Ends PENDING or ACTIVE grant `id` exactly as PTDH_REVOKE's effects do
/// (P65 section 10, `book::end`). Reads Meta for M, and VoteScan for D,
/// only when an ACTIVE grant's decision side moves to held. An absent or
/// ENDED grant is a broken invariant: a caller refuses or skips those first.
pub fn end_as_revoke(s: &mut dyn StateWrite, id: &B32) -> Result<Revoked, ExecError> {
    let l = book::load(&*s, id)?;
    let narrow_keys = l.keys.iter().filter(|(kind, _)| *kind == key::WAVE || *kind == key::DECISION).count() as u64;
    // M is read for D alone, which only an ACTIVE grant whose decision side
    // moves to held takes; `end` reads no day otherwise.
    let m = match l.grant.status == status::ACTIVE && l.votes_live() {
        true => typed::get::<Meta, _>(&*s, &keys::meta())?.tdh_cycle_current,
        false => 0,
    };
    let ended = book::end(s, id, m)?;
    // A deleted grant reads as all zero.
    let now = typed::get::<PtdhGrant, _>(&*s, &keys::ptdh_grant(id))?;
    Ok(Revoked { ended, narrow_keys, release_queued: now.settle_day > l.grant.settle_day })
}

/// Grantor `g`'s grants, `grantsOut`: 0 when it holds none.
pub fn grants_out<V: StateView + ?Sized>(view: &V, g: &B32) -> Result<u32, ExecError> {
    Ok(book::holder(view, holder::PRINCIPAL, g)?.grants_out)
}

/// One step of ending `g`'s grants.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// `i` is at or past `grantsOut`: the caller clamps its cursor.
    Beyond,
    /// The grant at `i` is ENDED already, waiting for its settle.
    Skipped,
    /// The grant at `i` ended as a revoke ends it.
    Ended(Revoked),
}

/// Ends the grant at `g`'s PtdhGrantAt index `i` as a revoke does, one
/// identity work unit of a MERGE or CLOSE (P65 section 3).
pub fn end_grant_at(s: &mut dyn StateWrite, g: &B32, i: u32) -> Result<Step, ExecError> {
    if i >= grants_out(&*s, g)? {
        return Ok(Step::Beyond);
    }
    let at = typed::get_present::<PtdhGrantAt, _>(&*s, &keys::ptdh_grant_at(g, i), "a PtdhGrantAt below grantsOut")?;
    let gr = book::grant(&*s, &at.grant_id)?.ok_or(ExecError::Invariant("a listed grant is absent"))?;
    if gr.status == status::ENDED {
        return Ok(Step::Skipped);
    }
    end_as_revoke(s, &at.grant_id).map(Step::Ended)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ptdh::testkit::*;
    use chain_state::Overlay;

    const G: u8 = 1;

    fn world() -> World {
        let mut w = World::new();
        w.activate(10);
        w.votes(9, None);
        w.decision(1, 1);
        w.identity(&identity(G), &[wallet(G)]);
        w.tdh(10, wallet(G), 1_000);
        for n in 2..=4 {
            w.identity(&identity(n), &[wallet(n)]);
        }
        w
    }

    /// The state PTDH_REVOKE's effects leave and the state `end_as_revoke`
    /// leaves are one, for a PENDING grant (deleted), an ACTIVE grant of a
    /// wave (held, a release queued) and an ACTIVE ratings-only grant.
    #[test]
    fn end_as_revoke_is_the_revokes_effect() {
        let mut w = world();
        let (g, wave, rep) = (identity(G), scope(0, &[1], &[]), scope(crate::ptdh::scope::REP, &[], &[]));
        // Grant 2 goes ACTIVE: the vote scan of day 10 runs, then its settle.
        w.grant(grant_id(2), &g, World::to(3), &wave, 50, 0);
        w.votes(10, None);
        w.settle_after_votes(10);
        assert_eq!(w.grant_of(&grant_id(2)).map(|x| x.status), Some(status::ACTIVE));
        // Grant 1 stays PENDING, for day 11's settle; grant 3 is ratings-only.
        w.grant(grant_id(1), &g, World::to(2), &wave, 100, 0);
        w.grant(grant_id(3), &g, World::to(4), &rep, 10, 0);
        assert_eq!(w.grant_of(&grant_id(1)).map(|x| (x.status, x.settle_day)), Some((status::PENDING, 11)));
        let mut o = Overlay::new(&w.s);
        let r1 = end_as_revoke(&mut o, &grant_id(1)).unwrap();
        let r2 = end_as_revoke(&mut o, &grant_id(2)).unwrap();
        let r3 = end_as_revoke(&mut o, &grant_id(3)).unwrap();
        assert_eq!(r1, Revoked { ended: Ended::Deleted, narrow_keys: 1, release_queued: false });
        assert_eq!(r2, Revoked { ended: Ended::Held, narrow_keys: 1, release_queued: true });
        assert_eq!(r3, Revoked { ended: Ended::Deleted, narrow_keys: 0, release_queued: false });
        // The same by `book::end`, PTDH_REVOKE's path before this module, with
        // its own M: one state.
        let mut b = Overlay::new(&w.s);
        book::end(&mut b, &grant_id(1), 0).unwrap();
        book::end(&mut b, &grant_id(2), w.m()).unwrap();
        book::end(&mut b, &grant_id(3), 0).unwrap();
        assert_eq!(o.into_diff(), b.into_diff());
        // An ENDED grant can't end again, nor an absent one.
        let mut o = Overlay::new(&w.s);
        end_as_revoke(&mut o, &grant_id(2)).unwrap();
        assert!(end_as_revoke(&mut o, &grant_id(2)).is_err());
        assert!(end_as_revoke(&mut o, &grant_id(9)).is_err());
    }

    /// A MERGE's walk down g's PtdhGrantAt, one index a unit: every grant
    /// g gave ends, an ENDED one is skipped, and the walk stops at index 0;
    /// grants g received stay.
    #[test]
    fn a_walk_down_ends_every_grant_given() {
        let mut w = world();
        let g = identity(G);
        let (wave, nic) = (scope(0, &[1], &[]), scope(crate::ptdh::scope::NIC, &[], &[]));
        w.grant(grant_id(1), &g, World::to(2), &wave, 100, 0);
        w.grant(grant_id(2), &g, World::to(3), &nic, 10, 0);
        w.grant(grant_id(3), &g, World::to(4), &wave, 30, 0);
        // A grant g received, from identity 2.
        w.tdh(10, wallet(2), 500);
        w.grant(grant_id(4), &identity(2), World::to(G), &nic, 5, 0);
        w.votes(10, None);
        w.settle_after_votes(10);
        // Grant 3 is ENDED already, held until its settle.
        end_as_revoke(&mut w.s, &grant_id(3)).unwrap();
        assert_eq!(grants_out(&w.s, &g).unwrap(), 3);
        assert_eq!(end_grant_at(&mut w.s, &g, 3).unwrap(), Step::Beyond);
        let mut cursor = grants_out(&w.s, &g).unwrap();
        let mut steps = vec![];
        while cursor > 0 {
            cursor = cursor.min(grants_out(&w.s, &g).unwrap()) - 1;
            steps.push(end_grant_at(&mut w.s, &g, cursor).unwrap());
        }
        assert_eq!(
            steps.iter().map(|x| matches!(x, Step::Ended(_))).collect::<Vec<_>>(),
            [false, true, true],
            "index 2 skipped (ENDED), then 1 and 0 ended"
        );
        for id in [1, 2, 3] {
            let x = w.grant_of(&grant_id(id));
            assert!(x.as_ref().is_none_or(|x| x.status == status::ENDED), "grant {id}: {x:?}");
        }
        assert_eq!(w.grant_of(&grant_id(4)).map(|x| x.status), Some(status::ACTIVE), "a received grant stays");
        let h = book::holder(&w.s, holder::PRINCIPAL, &g).unwrap();
        assert_eq!((h.out_u, h.out_a, h.out_nic), (0, 0, 0));
    }
}
