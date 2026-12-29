//! The executor owns the checkpoint index. State witnesses can come from
//! outside that index and must verify against the independently selected root.

use super::{wire, Check, Execution, Need, Refusal, Version, B32, ZERO32};
use chain_state::StateProof;
use chain_tx::rules::joint_version;

const SUPPORTED_RULE: u32 = 19;

/// The state height and time refer to the commitment in the block. The
/// slot length is the schedule's at that height.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    pub network: B32,
    pub rule_version: u32,
    pub height: u64,
    pub time_ms: u64,
    pub slot_ms: u32,
    pub root: B32,
}

/// A successful STORE_CREATE, resolved independently of the follow body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Creation {
    pub transaction: B32,
    pub height: u64,
    pub controller: B32,
    pub open_to_all: bool,
    pub first: Version,
    pub leaf: B32,
    pub wake: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Revision {
    pub term: u32,
    pub revision: u32,
    pub transcript: B32,
}

/// The original wake and posting, retained together. The start is the
/// exact state the wake began from, even if it was only seen much later.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Original {
    pub champion: B32,
    pub wake: u64,
    pub previous: B32,
    pub leaf: B32,
    pub start_height: u64,
    pub start_root: B32,
    pub first_seen_ms: u64,
    pub revision: Revision,
    pub minute: u32,
    pub poster: B32,
    pub index: u32,
    pub post_height: u64,
}

/// An appointment certified by the committee protocol. Both height bounds
/// refer to committed states. Both end bounds are exclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Appointment {
    pub champion: B32,
    pub revision: Revision,
    pub key: [u8; 48],
    pub first_height: u64,
    pub end_height: u64,
    pub first_wake: u64,
    pub end_wake: u64,
}

/// The retained execution history for a particular chain, selected by
/// the executor, never by a transaction. Each lookup must be relative to
/// the exact parent root. Return None for missing, ambiguous, orphaned or
/// unauthenticated facts. A proof lookup alone confers no trust.
///
/// A start requires the committed state the wake used. The earliest post
/// or a later re-post cannot supply it. An appointment requires the actual
/// handoff and threshold verification. A grant identifier is insufficient.
pub trait History {
    fn checkpoint(&self, parent: &B32, height: u64) -> Option<Checkpoint>;
    fn height_at_or_before(&self, parent: &B32, time_ms: u64) -> Option<u64>;
    fn proof(&self, checkpoint: &Checkpoint, key: &[u8]) -> Option<StateProof>;
    fn accepted_creation(&self, parent: &B32, store: &B32) -> Option<Creation>;
    fn original(&self, parent: &B32, champion: &B32, wake: u64) -> Option<Original>;
    fn certified_appointment(&self, parent: &B32, champion: &B32, height: u64) -> Option<Appointment>;
}

pub(super) struct Ledger<'a> {
    pub execution: &'a Execution<'a>,
    pub parent: Checkpoint,
}

#[derive(Clone, Copy)]
pub(super) struct Origin {
    pub start: Checkpoint,
    pub signed: Checkpoint,
    pub posted: Checkpoint,
    pub original: Original,
}

impl<'a> Ledger<'a> {
    pub fn open(execution: &'a Execution<'a>) -> Check<Self> {
        let parent = execution.parent.ok_or(Refusal::Unavailable(Need::Parent))?;
        if joint_version(execution.rule_version) != SUPPORTED_RULE
            || joint_version(parent.rule_version) != SUPPORTED_RULE
        {
            return Err(Refusal::Unavailable(Need::RuleVersion));
        }
        if execution.network == ZERO32
            || parent.network != execution.network
            || parent.root == ZERO32
            || parent.height.checked_add(1) != Some(execution.height)
            || parent.time_ms >= execution.time_ms
            || parent.slot_ms == 0
        {
            return Err(Refusal::Block);
        }
        Ok(Self { execution, parent })
    }

    pub fn at(&self, height: u64, need: Need) -> Check<Checkpoint> {
        if height == self.parent.height {
            return Ok(self.parent);
        }
        if height > self.parent.height {
            return Err(Refusal::Block);
        }
        let point = self.execution.history.checkpoint(&self.parent.root, height).ok_or(Refusal::Unavailable(need))?;
        if joint_version(point.rule_version) != SUPPORTED_RULE {
            return Err(Refusal::Unavailable(Need::RuleVersion));
        }
        if point.network != self.parent.network
            || point.height != height
            || point.time_ms >= self.parent.time_ms
            || point.root == ZERO32
            || point.root == self.parent.root
            || point.slot_ms == 0
        {
            return Err(Refusal::Block);
        }
        Ok(point)
    }

    /// Select the state covering the end of a minute. With a skipped slot,
    /// check the next adjacent height too so an older state cannot stand in.
    pub fn covering(&self, time: u64, need: Need) -> Check<Checkpoint> {
        let missing = Refusal::Unavailable(need);
        if time > self.parent.time_ms {
            return Err(missing);
        }
        let height = self.execution.history.height_at_or_before(&self.parent.root, time).ok_or(missing)?;
        let at = self.at(height, need)?;
        if at.time_ms > time {
            return Err(Refusal::Block);
        }
        if at.time_ms < time {
            let next = self.at(height.checked_add(1).ok_or(missing)?, need)?;
            if next.time_ms <= time {
                return Err(Refusal::Block);
            }
        }
        Ok(at)
    }

    /// A verified absence is distinct from a missing witness.
    pub fn proven(&self, at: &Checkpoint, key: &[u8], need: Need) -> Check<Option<Vec<u8>>> {
        let proof = self.execution.history.proof(at, key).ok_or(Refusal::Unavailable(need))?;
        let fields = &proof.fields;
        if fields.rule_version != at.rule_version || joint_version(fields.rule_version) != SUPPORTED_RULE {
            return Err(Refusal::Unavailable(Need::RuleVersion));
        }
        if fields.height != at.height
            || fields.native_time != at.time_ms
            || fields.network_id != self.parent.network
            || fields.network_id != at.network
            || proof.proof.state_key != key
        {
            return Err(Refusal::Block);
        }
        proof.verify(&at.root).map_err(|_| Refusal::Block)?;
        Ok(proof.proof.value)
    }

    pub fn required(&self, at: &Checkpoint, key: &[u8], need: Need) -> Check<Vec<u8>> {
        self.proven(at, key, need)?.ok_or(Refusal::Unavailable(need))
    }

    pub fn current(&self, key: &[u8], need: Need) -> Check<Option<Vec<u8>>> {
        self.execution.current.get(key).map_err(|_| Refusal::Unavailable(need))
    }

    pub fn original(&self, leaf: &wire::Leaf<'_>) -> Check<Origin> {
        let history = self.execution.history;
        let original = history
            .original(&self.parent.root, &leaf.champion, leaf.wake)
            .ok_or(Refusal::Unavailable(Need::Original))?;
        if original.champion != leaf.champion
            || original.wake != leaf.wake
            || original.previous != leaf.prior_wake
            || original.leaf != leaf.hash
        {
            return Err(Refusal::Link);
        }
        if original.minute != leaf.minute || original.poster != leaf.poster || original.index != leaf.index {
            return Err(Refusal::Anchor);
        }
        let start = self.at(original.start_height, Need::Start)?;
        let posted = self.at(original.post_height, Need::Anchor)?;
        if start.root != original.start_root || start.height >= posted.height || start.time_ms >= posted.time_ms {
            return Err(Refusal::Block);
        }
        let first = u64::from(original.minute) * super::MINUTE;
        if start.time_ms > original.first_seen_ms || !(first..first + super::MINUTE).contains(&original.first_seen_ms) {
            return Err(Refusal::Unavailable(Need::Original));
        }
        // A wake can begin before the minute in which it was observed.
        // Select the signing committee independently of that starting state.
        let signed = self.covering(first, Need::Appointment)?;
        Ok(Origin { start, signed, posted, original })
    }

    pub fn appointment(&self, leaf: &wire::Leaf<'_>, origin: &Origin) -> Check<Appointment> {
        let missing = Refusal::Unavailable(Need::Appointment);
        let records = self.execution.history;
        let initial =
            records.certified_appointment(&self.parent.root, &leaf.champion, origin.signed.height).ok_or(missing)?;
        let posted =
            records.certified_appointment(&self.parent.root, &leaf.champion, origin.posted.height).ok_or(missing)?;
        if initial != posted
            || initial.champion != leaf.champion
            || initial.revision != origin.original.revision
            || initial.revision.transcript == ZERO32
            || initial.first_height > origin.signed.height
            || initial.end_height <= origin.posted.height
            || !(initial.first_wake..initial.end_wake).contains(&leaf.wake)
        {
            return Err(Refusal::Committee);
        }
        Ok(initial)
    }
}
