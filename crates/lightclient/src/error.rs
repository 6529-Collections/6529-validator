//! Errors. Every failed check is an error: nothing is skipped, guessed or
//! applied on a timeout (P27 section 3.2).

use alloc::string::String;
use core::fmt;

use crate::types::Epoch;

/// Why a bootstrap, an update or a decoding was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// A slot lies at or after the activation of a fork this build does not
    /// know, or before Altair, where no light-client protocol exists.
    UnknownFork {
        /// The epoch that has no supported fork.
        epoch: Epoch,
    },
    /// A fork name this build does not know, for example `gloas` before its
    /// light-client rules are added.
    UnknownForkName(String),
    /// The store's finalized header is older than the weak-subjectivity
    /// period at the current slot (P27 section 3.2 rule 5). The store must
    /// not continue: bootstrap again from a trusted block root.
    WeakSubjectivityExpired {
        /// The epoch of the store's finalized header.
        finalized_epoch: Epoch,
        /// The epoch of the caller's current slot.
        current_epoch: Epoch,
    },
    /// The fork named by the data's `version` differs from the fork the
    /// schedule gives for the header's slot.
    ForkMismatch {
        /// The fork the data declares.
        declared: &'static str,
        /// The fork the schedule gives for the header's slot.
        expected: &'static str,
    },
    /// The bootstrap header does not hash to the trusted block root.
    TrustedRootMismatch,
    /// A header's execution payload header and execution branch do not prove
    /// against its beacon `body_root`.
    InvalidExecutionBranch,
    /// A pre-Capella header carries execution data.
    UnexpectedExecutionPayload,
    /// A pre-Deneb header carries non-zero blob gas fields.
    UnexpectedBlobGas,
    /// The finalized header has no execution payload (pre-Capella).
    NoExecutionPayload,
    /// `current_sync_committee` does not prove against the bootstrap state root.
    InvalidCurrentSyncCommitteeBranch,
    /// `next_sync_committee` does not prove against the attested state root.
    InvalidNextSyncCommitteeBranch,
    /// The finalized header does not prove against the attested state root.
    InvalidFinalityBranch,
    /// Fewer than 2/3 of the sync committee signed (P27 section 3.2 rule 2).
    InsufficientParticipation {
        /// Number of set bits in `sync_committee_bits`.
        participants: usize,
    },
    /// The slots do not satisfy
    /// `current_slot >= signature_slot > attested_slot >= finalized_slot`.
    InvalidSlotOrder,
    /// The update's signature period is not the store's period, or the next
    /// one when the store knows the next sync committee.
    PeriodNotFollowing {
        /// The sync-committee period of the store's finalized header.
        store_period: u64,
        /// The sync-committee period of the update's signature slot.
        update_period: u64,
    },
    /// The update neither advances the attested slot past the store's
    /// finalized slot nor supplies the missing next sync committee.
    NotRelevant,
    /// An update without a finality branch carries a finalized header.
    UnexpectedFinalizedHeader,
    /// An update without a next-sync-committee branch carries a committee.
    UnexpectedNextSyncCommittee,
    /// The update's next sync committee differs from the one already known
    /// for the same period.
    NextSyncCommitteeMismatch,
    /// The finalized header's period does not match the store's period while
    /// the next sync committee is unknown.
    FinalizedPeriodMismatch,
    /// The sync aggregate signature does not verify.
    InvalidSignature,
    /// A container field is malformed (lengths, encodings, JSON shape).
    Decode(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnknownFork { epoch } => write!(f, "no supported fork at epoch {epoch}"),
            Error::UnknownForkName(name) => write!(f, "unknown fork name {name:?}"),
            Error::WeakSubjectivityExpired { finalized_epoch, current_epoch } => write!(
                f,
                "store finalized at epoch {finalized_epoch} is outside the weak-subjectivity period at epoch \
                 {current_epoch}: bootstrap again from a trusted block root"
            ),
            Error::ForkMismatch { declared, expected } => {
                write!(f, "data declares fork {declared} but the header's slot is in {expected}")
            }
            Error::TrustedRootMismatch => f.write_str("bootstrap header does not match the trusted block root"),
            Error::InvalidExecutionBranch => {
                f.write_str("execution branch does not prove the execution payload header")
            }
            Error::UnexpectedExecutionPayload => f.write_str("pre-Capella header carries execution data"),
            Error::UnexpectedBlobGas => f.write_str("pre-Deneb header carries blob gas fields"),
            Error::NoExecutionPayload => f.write_str("finalized header has no execution payload"),
            Error::InvalidCurrentSyncCommitteeBranch => f.write_str("current sync committee branch is invalid"),
            Error::InvalidNextSyncCommitteeBranch => f.write_str("next sync committee branch is invalid"),
            Error::InvalidFinalityBranch => f.write_str("finality branch is invalid"),
            Error::InsufficientParticipation { participants } => {
                write!(f, "sync committee participation {participants} is below 2/3")
            }
            Error::InvalidSlotOrder => f.write_str("slots violate current >= signature > attested >= finalized"),
            Error::PeriodNotFollowing { store_period, update_period } => {
                write!(f, "update period {update_period} does not follow store period {store_period}")
            }
            Error::NotRelevant => f.write_str("update brings nothing new"),
            Error::UnexpectedFinalizedHeader => f.write_str("finalized header without finality branch"),
            Error::UnexpectedNextSyncCommittee => f.write_str("next sync committee without branch"),
            Error::NextSyncCommitteeMismatch => f.write_str("next sync committee differs from the known one"),
            Error::FinalizedPeriodMismatch => f.write_str("finalized header is outside the store's period"),
            Error::InvalidSignature => f.write_str("sync aggregate signature does not verify"),
            Error::Decode(what) => write!(f, "malformed input: {what}"),
        }
    }
}

impl core::error::Error for Error {}

/// Shorthand for results in this crate.
pub type Result<T> = core::result::Result<T, Error>;
