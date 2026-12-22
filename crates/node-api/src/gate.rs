//! The signing gate: [`SignableRoot`] is the only value the node's
//! [`Signer`](crate::ports::Signer) signs a vote over.
//!
//! It exists only when
//! - the input's history is signable: an `eth::SignableInput` (a
//!   [`eth::Signable`] history, D118, and the D130 mode once the eth crate
//!   adds it), or a devnet replay on a network that is not mainnet;
//! - both built-in TDH implementations ran and agreed (D125);
//! - the header is the input's: same cycle, same cutoff block, hash and
//!   timestamp, boundary `86,400 N`;
//! - the source text is what a report may carry.
//!
//! The gate guards against mistakes, not against code in the same process.

use crate::network::{NetworkKind, NetworkParams};
use crate::types::{CycleHeader, DualRunReport, SourceEvidence};
use crate::B32;
use keys::digests::SourceClass;
use std::fmt;

/// Why the gate refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GateError {
    /// The dual run did not agree, or did not run both implementations.
    DualRun,
    /// The header names another cycle or another boundary.
    WrongCycle,
    /// The header's cutoff is not the input's.
    CutoffMismatch,
    /// A replayed input on mainnet's NETWORK_ID, or outside a devnet.
    NotDevnet,
    /// The source text is not printable ASCII of at most 64 bytes.
    BadSourceText,
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            GateError::DualRun => "the two TDH implementations did not both run and agree",
            GateError::WrongCycle => "the header names another cycle",
            GateError::CutoffMismatch => "the header's cutoff is not the input's",
            GateError::NotDevnet => "a replayed cycle is signable only on a devnet",
            GateError::BadSourceText => "the source text is not printable ASCII of at most 64 bytes",
        })
    }
}

impl std::error::Error for GateError {}

/// A cycle root that may be signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignableRoot {
    header: CycleHeader,
    root: B32,
    source_class: SourceClass,
    network_id: B32,
}

fn common(header: &CycleHeader, source: &SourceEvidence, dual: &DualRunReport) -> Result<(), GateError> {
    if !dual.agreed() {
        return Err(GateError::DualRun);
    }
    if header.boundary != u64::from(header.cycle_day) * 86_400 {
        return Err(GateError::WrongCycle);
    }
    if !source.source_text_ok() {
        return Err(GateError::BadSourceText);
    }
    Ok(())
}

impl SignableRoot {
    /// The root of a checked input (D118), or of any history the eth crate
    /// marks [`eth::Signable`]. An unchecked input has no `signable()`, so it
    /// cannot get here:
    ///
    /// ```compile_fail
    /// fn f(i: &eth::CanonicalInput<eth::UncheckedHistory>) {
    ///     let _ = i.signable();
    /// }
    /// ```
    ///
    /// # Errors
    ///
    /// [`GateError`].
    pub fn checked<H: eth::Signable>(
        input: eth::SignableInput<'_, H>,
        header: &CycleHeader,
        source: &SourceEvidence,
        dual: &DualRunReport,
        net: &NetworkParams,
    ) -> Result<Self, GateError> {
        common(header, source, dual)?;
        if u64::from(header.cycle_day) != input.day() {
            return Err(GateError::WrongCycle);
        }
        let c = input.cutoff();
        if header.cutoff_number != c.number()
            || header.cutoff_hash != c.hash().0
            || header.cutoff_timestamp != c.timestamp()
        {
            return Err(GateError::CutoffMismatch);
        }
        Ok(SignableRoot {
            root: header.root(&net.network_id),
            header: header.clone(),
            source_class: source.class,
            network_id: net.network_id,
        })
    }

    /// The root of a recorded cycle replayed on a devnet. Refused on
    /// mainnet's NETWORK_ID whatever the configuration says.
    ///
    /// # Errors
    ///
    /// [`GateError`].
    pub fn devnet_replay(
        header: &CycleHeader,
        source: &SourceEvidence,
        dual: &DualRunReport,
        net: &NetworkParams,
    ) -> Result<Self, GateError> {
        if net.kind != NetworkKind::Devnet || net.is_mainnet_id() {
            return Err(GateError::NotDevnet);
        }
        common(header, source, dual)?;
        Ok(SignableRoot {
            root: header.root(&net.network_id),
            header: header.clone(),
            source_class: source.class,
            network_id: net.network_id,
        })
    }

    /// N.
    pub fn cycle_day(&self) -> u32 {
        self.header.cycle_day
    }

    /// The header.
    pub fn header(&self) -> &CycleHeader {
        &self.header
    }

    /// `cycleRoot_N`.
    pub fn root(&self) -> &B32 {
        &self.root
    }

    /// The class the vote states (D117, D118).
    pub fn source_class(&self) -> SourceClass {
        self.source_class
    }

    /// The NETWORK_ID the root binds.
    pub fn network_id(&self) -> &B32 {
        &self.network_id
    }

    /// `voteDigest` (P53 §7.2), for logs and tests; the signer computes it
    /// again itself.
    pub fn vote_digest(&self) -> B32 {
        keys::digests::vote_digest(&self.network_id, self.header.cycle_day, &self.root, self.source_class)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use protocol::messages::implementations::{PROGRAM_B, RUST_CORE};
    use protocol::messages::DualRun;

    fn header(day: u32) -> CycleHeader {
        CycleHeader {
            cycle_day: day,
            boundary: u64::from(day) * 86_400,
            tdh_rule_id: [1; 32],
            cutoff_number: 100,
            cutoff_hash: [2; 32],
            cutoff_timestamp: u64::from(day) * 86_400 - 1,
            wallet_root: [3; 32],
            wallet_count: 1,
            identity_count: 1,
            total_tdh: 10,
            token_root: [4; 32],
            token_count: 1,
        }
    }

    fn agreed() -> DualRunReport {
        DualRunReport {
            implementations: RUST_CORE | PROGRAM_B,
            outcome: DualRun::Agreed,
            differences: vec![],
            millis: [0; 3],
        }
    }

    fn source() -> SourceEvidence {
        SourceEvidence {
            class: SourceClass::Verified,
            source_text: "replay".into(),
            anchor_number: 0,
            anchor_hash: [0; 32],
            servers: vec![],
        }
    }

    #[test]
    fn a_replay_signs_only_on_a_devnet() {
        let dev = NetworkParams::devnet("t").unwrap();
        let r = SignableRoot::devnet_replay(&header(20_740), &source(), &agreed(), &dev).unwrap();
        assert_eq!(r.cycle_day(), 20_740);
        assert_eq!(*r.root(), header(20_740).root(&dev.network_id));
        assert_eq!(
            SignableRoot::devnet_replay(&header(20_740), &source(), &agreed(), &NetworkParams::mainnet()),
            Err(GateError::NotDevnet)
        );
        // A devnet kind with mainnet's ID is still refused.
        let mut forged = NetworkParams::mainnet();
        forged.kind = NetworkKind::Devnet;
        assert_eq!(SignableRoot::devnet_replay(&header(1), &source(), &agreed(), &forged), Err(GateError::NotDevnet));
    }

    #[test]
    fn the_gate_needs_the_dual_run_and_a_consistent_header() {
        let dev = NetworkParams::devnet("t").unwrap();
        let mut d = agreed();
        d.outcome = DualRun::Mismatch;
        assert_eq!(SignableRoot::devnet_replay(&header(5), &source(), &d, &dev), Err(GateError::DualRun));
        let mut h = header(5);
        h.boundary += 1;
        assert_eq!(SignableRoot::devnet_replay(&h, &source(), &agreed(), &dev), Err(GateError::WrongCycle));
        let mut s = source();
        s.source_text = "\n".into();
        assert_eq!(SignableRoot::devnet_replay(&header(5), &s, &agreed(), &dev), Err(GateError::BadSourceText));
    }

    #[test]
    fn the_vote_digest_is_keys_own() {
        let dev = NetworkParams::devnet("t").unwrap();
        let r = SignableRoot::devnet_replay(&header(7), &source(), &agreed(), &dev).unwrap();
        assert_eq!(r.vote_digest(), keys::digests::vote_digest(&dev.network_id, 7, r.root(), SourceClass::Verified));
    }
}
