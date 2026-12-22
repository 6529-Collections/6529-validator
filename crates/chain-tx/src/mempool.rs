//! The mempool (CHAIN-SPEC 6.5): the entry window, when a transaction
//! leaves, and what a node holds of one namespace and nonce. Each node's
//! mempool is its own and decides nothing about a block's validity.
//!
//! With `b2` the node's RU base fee for its next slot, a version beats
//! another when it raises `maxFee` and `tipPerRU` each by at least 10%, and
//! `tipPerRU` by at least `b2 / 10`, in exact integers:
//!
//! ```text
//! beats(new, old) = new.maxFee > old.maxFee and 10 x new.maxFee >= 11 x old.maxFee
//!               and new.tipPerRU > old.tipPerRU and 10 x new.tipPerRU >= 11 x old.tipPerRU
//!               and 10 x (new.tipPerRU - old.tipPerRU) >= b2
//! ```
//!
//! No version beats one with equal fields, two at `maxFee` 0 and `tipPerRU`
//! 0 included, and one with `tipPerRU` 0 is beaten only by one that tips at
//! least `b2 / 10`. A node holds, of the versions it has accepted, the ones
//! no other beats, at most four: those that rank highest by a fixed order,
//! the highest `maxFee`, then the highest `tipPerRU`, then the lowest txId.
//! It accepts at most eight versions of a nonce, the four it can hold and
//! P34 §8.4's `MAX_REPLACEMENTS` more, counted from the first until it
//! holds none of the nonce's versions again. Two or more held versions
//! make the nonce contested: the node forwards them all and proposes none
//! until a version that beats every one of them arrives.

use std::cmp::Ordering;

use crate::codes::{Reject, NONCE, NONCE_WINDOW, REPLACEMENT_UNDERPRICED};
use crate::hash::B32;

/// The most versions of one nonce a node holds.
pub const MAX_VERSIONS: usize = 4;

/// P34 §8.4's `MAX_REPLACEMENTS`: the versions a node accepts beyond the
/// four it can hold, so eight in all while any is held.
pub const MAX_REPLACEMENTS: usize = 4;

/// One version of a namespace's nonce: its txId and the two fields the
/// rule compares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Version {
    pub tx_id: B32,
    pub max_fee: u128,
    pub tip_per_ru: u128,
}

/// `x * k` for a small `k`, as (high, low) halves of the exact product.
fn wide(x: u128, k: u128) -> (u128, u128) {
    let (lo, hi) = ((x & u128::from(u64::MAX)) * k, (x >> 64) * k);
    let low = lo.wrapping_add(hi << 64);
    ((hi >> 64) + u128::from(low < lo), low)
}

/// `new > old` and `10 x new >= 11 x old`, exact past u128.
fn up(new: u128, old: u128) -> bool {
    new > old && wide(new, 10) >= wide(old, 11)
}

impl Version {
    /// Whether this version beats `old` at an RU base fee of `b2`.
    pub fn beats(&self, old: &Version, b2: u128) -> bool {
        up(self.max_fee, old.max_fee)
            && up(self.tip_per_ru, old.tip_per_ru)
            && wide(self.tip_per_ru - old.tip_per_ru, 10) >= (0, b2)
    }

    /// The fixed order a node keeps its versions in: the highest `maxFee`
    /// first, then the highest `tipPerRU`, then the lowest txId.
    pub fn rank(&self, other: &Version) -> Ordering {
        other.max_fee.cmp(&self.max_fee).then(other.tip_per_ru.cmp(&self.tip_per_ru)).then(self.tx_id.cmp(&other.tx_id))
    }
}

/// Why a version is refused, 0x0383 REPLACEMENT_UNDERPRICED with no
/// detail, and not forwarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Underpriced {
    /// A held version beats it.
    HeldBeatsIt,
    /// Four held versions it does not beat rank above it.
    RanksBelowHeld,
    /// The node has accepted eight versions since it last held none.
    EightAccepted,
}

impl Underpriced {
    pub fn reject(self) -> Reject {
        Reject::new(REPLACEMENT_UNDERPRICED)
    }

    /// The reference's words for it.
    pub fn why(self) -> &'static str {
        match self {
            Underpriced::HeldBeatsIt => "a held version beats it",
            Underpriced::RanksBelowHeld => "four held versions rank above it",
            Underpriced::EightAccepted => "eight versions accepted",
        }
    }
}

/// A node's state for one (namespace, nonce): the versions it holds, in
/// rank order, and the versions it has accepted since it last held none.
/// The count is the node's own, not consensus.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NonceVersions {
    pub held: Vec<Version>,
    pub accepted: usize,
}

impl NonceVersions {
    /// The state once `new` arrives, in 6.5's order: a version already held
    /// changes nothing; one a held version beats is refused; the held ones
    /// `new` beats are dropped and the four that rank highest of the rest
    /// and `new` are kept, and `new` is refused if it is not among them;
    /// and once eight have been accepted, `new` is refused. A refused
    /// version leaves the state as it was.
    pub fn offer(&self, new: Version, b2: u128) -> Result<NonceVersions, Underpriced> {
        if self.held.iter().any(|x| x.tx_id == new.tx_id) {
            return Ok(self.clone());
        }
        if self.held.iter().any(|x| x.beats(&new, b2)) {
            return Err(Underpriced::HeldBeatsIt);
        }
        let mut kept: Vec<Version> = self.held.iter().filter(|x| !new.beats(x, b2)).copied().collect();
        kept.push(new);
        kept.sort_by(Version::rank);
        kept.truncate(MAX_VERSIONS);
        if !kept.iter().any(|x| x.tx_id == new.tx_id) {
            return Err(Underpriced::RanksBelowHeld);
        }
        if self.accepted >= MAX_VERSIONS + MAX_REPLACEMENTS {
            return Err(Underpriced::EightAccepted);
        }
        Ok(NonceVersions { held: kept, accepted: self.accepted + 1 })
    }

    /// The state once a held version leaves (included, expired or no
    /// longer admissible). When none is left, the count starts again.
    pub fn leave(&self, tx_id: &B32) -> NonceVersions {
        let held: Vec<Version> = self.held.iter().filter(|x| x.tx_id != *tx_id).copied().collect();
        let accepted = if held.is_empty() { 0 } else { self.accepted };
        NonceVersions { held, accepted }
    }

    /// Two or more held versions: the nonce is contested.
    pub fn contested(&self) -> bool {
        self.held.len() > 1
    }
}

/// The set a node should hold of the versions it has received, eight or
/// fewer: the unbeaten ones that rank highest, at most four. Nodes that
/// received the same versions hold it whatever order they came in, but for
/// one case: a version dropped for its rank does not come back when a
/// later one beats two held ones.
pub fn held_set(versions: &[Version], b2: u128) -> Vec<Version> {
    let mut out: Vec<Version> = versions.iter().filter(|x| !versions.iter().any(|y| y.beats(x, b2))).copied().collect();
    out.sort_by(Version::rank);
    out.truncate(MAX_VERSIONS);
    out
}

/// 6.5's entry window (1.7): a nonce below the namespace's next is 0x0301,
/// one at or past `next + nonceWindow` 0x0381, each naming header field 7.
pub fn window_check(nonce: u64, next: u64, nonce_window: u64) -> Result<(), Reject> {
    if nonce < next {
        return Err(Reject::header(NONCE, 7));
    }
    if u128::from(nonce) >= u128::from(next) + u128::from(nonce_window) {
        return Err(Reject::header(NONCE_WINDOW, 7));
    }
    Ok(())
}

/// Why a held version leaves at the node's next slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Leaves {
    /// A block included it, another version of its nonce or a NONCE_SKIP.
    NextPassed,
    /// The next slot's time has reached its `expiresAt`.
    Expired,
    /// It is no longer admissible except for the nonce.
    Inadmissible,
}

impl Leaves {
    /// The reference's words for it.
    pub fn why(self) -> &'static str {
        match self {
            Leaves::NextPassed => "the namespace's next has passed its nonce",
            Leaves::Expired => "the slot's time has reached expiresAt",
            Leaves::Inadmissible => "no longer admissible except for the nonce",
        }
    }
}

/// Whether, and why, a held version leaves at the node's next slot,
/// starting at `slot_ms`, given the namespace's next nonce there and
/// whether it is still admissible except for the nonce.
pub fn leaves(nonce: u64, expires_at: u64, next: u64, slot_ms: u64, admissible: bool) -> Option<Leaves> {
    if next > nonce {
        Some(Leaves::NextPassed)
    } else if slot_ms >= expires_at {
        Some(Leaves::Expired)
    } else if !admissible {
        Some(Leaves::Inadmissible)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const B2: u128 = 10_000_000_000_000;

    fn v(id: u8, max_fee: u128, tip: u128) -> Version {
        Version { tx_id: [id; 32], max_fee, tip_per_ru: tip }
    }

    #[test]
    fn beats_is_strict() {
        let old = v(0, 1_000_000, B2);
        assert!(v(1, 1_100_000, B2 + B2 / 10).beats(&old, B2));
        // The tip rises 10% but not by b2 / 10 at twice the base fee.
        assert!(!v(1, 1_100_000, B2 + B2 / 10).beats(&old, 2 * B2));
        assert!(!v(1, 1_100_000, B2 + B2 / 10 - 1).beats(&old, B2), "9.9%");
        // Equal fields, and two at (0, 0): neither beats.
        assert!(!old.beats(&v(1, 1_000_000, B2), B2));
        assert!(!v(1, 0, 0).beats(&v(2, 0, 0), B2));
        // No tip: beaten only by one that tips at least b2 / 10.
        assert!(!v(1, 2_000_000, 0).beats(&v(0, 1_000_000, 0), B2));
        assert!(v(1, 2_000_000, B2 / 10).beats(&v(0, 1_000_000, 0), B2));
        // Exact past u128.
        let top = u128::MAX;
        assert!(v(1, top, top).beats(&v(0, top / 11 * 10, top / 11 * 10), B2));
        assert!(!v(1, top, top).beats(&v(0, top, top), B2));
    }

    #[test]
    fn rank_and_hold() {
        let s = NonceVersions::default().offer(v(5, 1_000_000, B2), B2).unwrap();
        let s = s.offer(v(1, 2_000_000, 900), B2).unwrap();
        assert_eq!(s.held, vec![v(1, 2_000_000, 900), v(5, 1_000_000, B2)], "maxFee first");
        assert!(s.contested());
        assert_eq!(s.offer(v(2, 900_000, 900), B2), Err(Underpriced::HeldBeatsIt));
        // Four held within 10%: a fifth that ranks below them is refused.
        let mut s = NonceVersions::default();
        for (i, f) in [1_000_000, 1_020_000, 1_040_000, 1_060_000].into_iter().enumerate() {
            s = s.offer(v(i as u8, f, B2), B2).unwrap();
        }
        assert_eq!(s.offer(v(9, 999_999, B2), B2), Err(Underpriced::RanksBelowHeld));
        // One above them drops the lowest.
        let t = s.offer(v(8, 1_080_000, B2), B2).unwrap();
        assert_eq!(
            t.held.iter().map(|x| x.max_fee).collect::<Vec<_>>(),
            vec![1_080_000, 1_060_000, 1_040_000, 1_020_000]
        );
        assert_eq!(t.accepted, 5);
        // Leaving: the count starts again once none is held.
        let one = NonceVersions::default().offer(v(1, 1, 0), B2).unwrap();
        assert_eq!(one.leave(&[1; 32]), NonceVersions::default());
    }

    #[test]
    fn the_window_and_leaving() {
        assert_eq!(window_check(4, 5, 16), Err(Reject::header(NONCE, 7)));
        assert_eq!(window_check(20, 5, 16), Ok(()));
        assert_eq!(window_check(21, 5, 16), Err(Reject::header(NONCE_WINDOW, 7)));
        assert_eq!(window_check(u64::MAX, u64::MAX - 1, u64::MAX), Ok(()));
        assert_eq!(leaves(5, 10, 6, 0, true), Some(Leaves::NextPassed));
        assert_eq!(leaves(5, 10, 5, 10, true), Some(Leaves::Expired));
        assert_eq!(leaves(5, 10, 5, 9, false), Some(Leaves::Inadmissible));
        assert_eq!(leaves(5, 10, 5, 9, true), None);
    }
}
