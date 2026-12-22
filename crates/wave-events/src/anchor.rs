//! The anchor rule (waves plan section 1): from the chain's switch-on, an
//! event's `anchor` names a finalized chain height the checker knows, and
//! its claimed time is not before that block's time. The anchor bounds an
//! event's time from below, so a stolen device key cannot backdate new
//! events past a revocation's cutoff by more than the anchor allows.
//!
//! It changes no signed format: `anchor` is a signed field of every event
//! and is 0 in every event signed so far. Events claimed before the
//! switch-on are history and need no anchor. The rule is off until the
//! relay's operator turns it on ([`AnchorRule`] in its config).

/// When the rule applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnchorRule {
    /// The switch-on, epoch milliseconds: an event claimed at or after it
    /// needs an anchor.
    pub from_ms: u64,
}

/// Why an event fails the anchor rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AnchorReject {
    /// Claimed at or after the switch-on with `anchor` 0.
    Missing,
    /// The anchor is above the checker's finalized height.
    NotFinalized { anchor: u64, finalized: u64 },
    /// The checker does not know that height's block time.
    Unknown(u64),
    /// The claimed time is before the anchor block's time.
    BeforeAnchor { claimed_time: u64, block_time: u64 },
}

impl std::fmt::Display for AnchorReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AnchorReject::Missing => f.write_str("anchor: an event after the switch-on needs a finalized height"),
            AnchorReject::NotFinalized { anchor, finalized } => {
                write!(f, "anchor: height {anchor} is above the finalized height {finalized}")
            }
            AnchorReject::Unknown(h) => write!(f, "anchor: height {h} is not known here"),
            AnchorReject::BeforeAnchor { claimed_time, block_time } => {
                write!(f, "anchor: claimed time {claimed_time} is before the anchor block's time {block_time}")
            }
        }
    }
}

impl AnchorRule {
    /// Whether an event claimed at `claimed_time` needs an anchor.
    pub fn applies(&self, claimed_time: u64) -> bool {
        claimed_time >= self.from_ms
    }

    /// Checks an event's anchor. `finalized` is the checker's finalized
    /// height; `block_time_ms` gives the time of a finalized block it knows.
    pub fn check(
        &self,
        anchor: u64,
        claimed_time: u64,
        finalized: u64,
        block_time_ms: impl FnOnce(u64) -> Option<u64>,
    ) -> Result<(), AnchorReject> {
        if !self.applies(claimed_time) {
            return Ok(());
        }
        if anchor == 0 {
            return Err(AnchorReject::Missing);
        }
        if anchor > finalized {
            return Err(AnchorReject::NotFinalized { anchor, finalized });
        }
        let block_time = block_time_ms(anchor).ok_or(AnchorReject::Unknown(anchor))?;
        if claimed_time < block_time {
            return Err(AnchorReject::BeforeAnchor { claimed_time, block_time });
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ON: u64 = 1_764_115_200_000; // Thu 26 Nov 2026 00:00 UTC

    fn times(h: u64) -> Option<u64> {
        (h <= 1_000).then_some(ON + h * 12_000)
    }

    #[test]
    fn history_needs_no_anchor() {
        let r = AnchorRule { from_ms: ON };
        assert_eq!(r.check(0, ON - 1, 10, times), Ok(()));
        assert!(!r.applies(ON - 1));
    }

    #[test]
    fn after_the_switch_on_the_anchor_bounds_time() {
        let r = AnchorRule { from_ms: ON };
        assert_eq!(r.check(0, ON, 10, times), Err(AnchorReject::Missing));
        assert_eq!(r.check(11, ON + 200_000, 10, times), Err(AnchorReject::NotFinalized { anchor: 11, finalized: 10 }));
        assert_eq!(r.check(5, ON + 60_000, 10, times), Ok(()));
        assert_eq!(
            r.check(5, ON + 60_000 - 1, 10, times),
            Err(AnchorReject::BeforeAnchor { claimed_time: ON + 59_999, block_time: ON + 60_000 })
        );
        assert_eq!(r.check(2_000, ON + 99_000_000, 5_000, times), Err(AnchorReject::Unknown(2_000)));
    }
}
