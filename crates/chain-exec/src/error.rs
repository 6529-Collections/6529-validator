//! What can go wrong in execution, in two kinds that must never mix:
//!
//! - a rule's verdict on a transaction (`Fail::Rule`): at step 9 the
//!   transaction is inadmissible and its block invalid; in a handler it
//!   fails, its nonce stays used and its own writes are dropped;
//! - an error that stops the block (`ExecError`): a witness without a key
//!   the block needs, a record that breaks an invariant, or work this crate
//!   doesn't run yet. These are never a transaction's result: otherwise a
//!   prover picks which transactions fail by what it leaves out of a
//!   witness.

use chain_state::records::AccessError;
use chain_tx::codes::Reject;

/// An error that stops the block: no transaction result can be given.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecError {
    /// The state refused a read or write: a key outside the witness, a
    /// counted range that disagrees with its count, or a record that does
    /// not decode under its family.
    State(AccessError),
    /// A record that breaks a rule execution keeps, such as a count that
    /// would fall below zero or a queue item whose data names no record.
    Invariant(&'static str),
    /// Work this crate doesn't run yet. `what` names it; `code` is the
    /// operation or queue item kind, 0 when it has none.
    Unsupported { what: &'static str, code: u16 },
    /// A committed input the block needs (a TDH day's leaf, cluster or
    /// change) that the source doesn't hold, or holds under another root
    /// than state commits. A witness without a proof stops the block here.
    Input(&'static str),
}

impl ExecError {
    /// An operation this crate has no handler for.
    pub fn unsupported_op(code: u16) -> ExecError {
        ExecError::Unsupported { what: "an operation without a handler here", code }
    }
}

impl From<AccessError> for ExecError {
    fn from(e: AccessError) -> ExecError {
        ExecError::State(e)
    }
}

impl core::fmt::Display for ExecError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ExecError::State(e) => write!(f, "state: {e}"),
            ExecError::Invariant(why) => write!(f, "broken invariant: {why}"),
            ExecError::Unsupported { what, code } => write!(f, "not run by this crate yet: {what} (0x{code:04X})"),
            ExecError::Input(why) => write!(f, "committed input: {why}"),
        }
    }
}

impl std::error::Error for ExecError {}

/// A rule's verdict, or an error that stops the block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Fail {
    /// The transaction breaks a rule, with P40's code and detail.
    Rule(Reject),
    /// The block can't be executed on this state.
    Stop(ExecError),
}

impl Fail {
    /// A rule failure naming body field `field` (1-based), or no field
    /// when 0 (P40 §2.6).
    pub fn field(code: u16, field: u32) -> Fail {
        Fail::Rule(Reject::field(code, field, 0))
    }
}

impl From<ExecError> for Fail {
    fn from(e: ExecError) -> Fail {
        Fail::Stop(e)
    }
}

impl From<AccessError> for Fail {
    fn from(e: AccessError) -> Fail {
        Fail::Stop(ExecError::State(e))
    }
}

impl From<Reject> for Fail {
    fn from(r: Reject) -> Fail {
        Fail::Rule(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_state::StateError;
    use chain_tx::codes;

    #[test]
    fn state_errors_stop_the_block_and_rules_do_not() {
        let gap = AccessError::State(StateError::RangeOnWitness);
        assert_eq!(Fail::from(gap.clone()), Fail::Stop(ExecError::State(gap)));
        assert_eq!(Fail::from(Reject::new(codes::NONCE)), Fail::Rule(Reject::new(codes::NONCE)));
        assert_eq!(Fail::field(codes::STALE_VERSION, 2), Fail::Rule(Reject::field(codes::STALE_VERSION, 2, 0)));
        assert_eq!(
            ExecError::unsupported_op(0x0901).to_string(),
            "not run by this crate yet: an operation without a handler here (0x0901)"
        );
    }
}
