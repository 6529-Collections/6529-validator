//! The heir rule (rule version 14; the catalogue's rule M, NF1's rule
//! N-M; P61 1.18, 1.22 and 1.23): under a rule set
//! that sets it (`Rules::heirs`, which `market::open` sets), a merged
//! identity's heir acts for it in the 6529 NFT's and the created assets'
//! checks.
//!
//! - **The signer** (`acts_for`, `aliases`): principal p acts for a stored
//!   identity x when x is p or x is in p's `mergedFrom`. That list holds
//!   every identity merged into p, at most `maxMergedAliases`, since a
//!   merge's stage 5 adds q and q's own list; one read of p's own
//!   Principal answers it, and step 9 has read that record, so the test
//!   adds nothing to a price. It counts from stage 5: before it q's places
//!   stay q's, and q signs nothing while MERGING.
//! - **Two stored identities** (`heir`): an identity's heir follows its
//!   `mergedInto` two steps at most, as a credit does, each step a
//!   Principal read the caller meters.
//! - **An address's identity** (the NFT's `creator_side`): the identity an
//!   address is bound to stands for each identity in its `mergedFrom`, one
//!   more Principal read.
//!
//! A rule set without the rule (rows 12 and 13 and every row before) keeps
//! stored ids as they are: x is p, and nothing more is read.

use chain_state::keys;
use chain_state::state::StateView;
use chain_tx::hash::{B32, ZERO32};
use chain_tx::rules::Rules;

use crate::error::ExecError;
use crate::typed::{self, Principal};

/// Every identity merged into `p`: its `mergedFrom`, empty for an identity
/// that took in none, or that has no record.
pub fn merged_from<V: StateView + ?Sized>(view: &V, p: &B32) -> Result<Vec<B32>, ExecError> {
    Ok(typed::get::<Principal, _>(view, &keys::principal(p))?.merged_from)
}

/// The identities `p` acts for besides itself under `rules`: its
/// `mergedFrom` under the heir rule, none otherwise.
pub fn aliases<V: StateView + ?Sized>(view: &V, rules: &Rules, p: &B32) -> Result<Vec<B32>, ExecError> {
    if rules.heirs && *p != ZERO32 {
        merged_from(view, p)
    } else {
        Ok(Vec::new())
    }
}

/// Whether principal `p` acts for the stored identity `x` under `rules`:
/// x is p, or, under the heir rule, x is in p's `mergedFrom`. A zero `x`
/// (no holder, a FIXED asset's controller) is no one's.
pub fn acts_for<V: StateView + ?Sized>(view: &V, rules: &Rules, p: &B32, x: &B32) -> Result<bool, ExecError> {
    if *x == ZERO32 || *p == ZERO32 {
        return Ok(false);
    }
    if x == p {
        return Ok(true);
    }
    Ok(rules.heirs && merged_from(view, p)?.contains(x))
}

/// The heir of the stored identity `x`, and how many Principal records were
/// read to find it: x itself while its `mergedInto` is zero, else that
/// identity, or the one it merged into since, two steps at most (until a
/// merge's step 8 an identity merged earlier into q still names q). A
/// `mergedInto` that names no principal stops the block.
pub fn heir<V: StateView + ?Sized>(view: &V, x: &B32) -> Result<(B32, u64), ExecError> {
    let mut q = *x;
    for step in 0..3u64 {
        let k = keys::principal(&q);
        let into = if step == 0 {
            typed::get::<Principal, _>(view, &k)?
        } else {
            typed::get_present::<Principal, _>(view, &k, "a mergedInto that names no principal")?
        }
        .merged_into;
        if into == ZERO32 {
            return Ok((q, step + 1));
        }
        q = into;
    }
    Err(ExecError::Invariant("an heir past two steps of mergedInto"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::State;

    const P: B32 = [0x11; 32];
    const Q: B32 = [0x22; 32];
    const R: B32 = [0x33; 32];
    const X: B32 = [0x44; 32];

    fn put(s: &mut State, id: &B32, pr: Principal) {
        typed::put(s, &keys::principal(id), &pr).unwrap();
    }

    /// R merged into Q, then Q into P, both at stage 5: P's list holds Q
    /// and R; Q and R name their heirs.
    fn merged() -> State {
        let mut s = State::new();
        put(&mut s, &P, Principal { kind: 1, merged_from: vec![Q, R], ..Principal::default() });
        put(&mut s, &Q, Principal { kind: 1, status: Principal::MERGED, merged_into: P, ..Principal::default() });
        put(&mut s, &R, Principal { kind: 1, status: Principal::MERGED, merged_into: P, ..Principal::default() });
        put(&mut s, &X, Principal { kind: 1, ..Principal::default() });
        s
    }

    fn with(heirs: bool) -> Rules {
        Rules { heirs, ..Rules::with_later_ops([0; 32]) }
    }

    #[test]
    fn p_acts_for_itself_and_under_the_rule_for_its_aliases() {
        let s = merged();
        for heirs in [false, true] {
            let r = with(heirs);
            assert!(acts_for(&s, &r, &P, &P).unwrap());
            assert_eq!(acts_for(&s, &r, &P, &Q).unwrap(), heirs, "an alias");
            assert_eq!(acts_for(&s, &r, &P, &R).unwrap(), heirs, "an alias of an alias");
            assert!(!acts_for(&s, &r, &P, &X).unwrap(), "a stranger");
            assert!(!acts_for(&s, &r, &Q, &P).unwrap(), "never the other way");
            assert!(!acts_for(&s, &r, &P, &ZERO32).unwrap(), "zero is no one's");
            assert_eq!(aliases(&s, &r, &P).unwrap(), if heirs { vec![Q, R] } else { vec![] });
        }
    }

    #[test]
    fn a_merging_identity_before_stage_5_is_not_yet_in_the_list() {
        let mut s = State::new();
        put(&mut s, &P, Principal { kind: 1, ..Principal::default() });
        put(&mut s, &Q, Principal { kind: 1, status: Principal::MERGING, merged_into: P, ..Principal::default() });
        assert!(!acts_for(&s, &with(true), &P, &Q).unwrap());
        // Its heir is already P by mergedInto, which a stored-id comparison
        // of two others reads.
        assert_eq!(heir(&s, &Q).unwrap(), (P, 2));
    }

    #[test]
    fn the_heir_follows_merged_into_two_steps_at_most() {
        let s = merged();
        assert_eq!(heir(&s, &P).unwrap(), (P, 1));
        assert_eq!(heir(&s, &Q).unwrap(), (P, 2));
        // R merged into Q before Q's merge reached its step 8: R still
        // names Q, two steps to P.
        let mut t = merged();
        put(&mut t, &R, Principal { kind: 1, status: Principal::MERGED, merged_into: Q, ..Principal::default() });
        assert_eq!(heir(&t, &R).unwrap(), (P, 3));
        // A third step is an invariant broken.
        put(&mut t, &P, Principal { kind: 1, status: Principal::MERGED, merged_into: X, ..Principal::default() });
        assert!(matches!(heir(&t, &R), Err(ExecError::Invariant(_))));
    }
}
