//! Exact-position join for accepted 1103 STORE_CREATE and 1112 history.
//!
//! This is a reader. It never decodes an untrusted claim into verified
//! history and has no fallback to a present-day key, a wallet signature,
//! a list admission or a rehearsal committee. No live producer exists.
//! Producers must retain the independently verified objects at execution.
//! Every call borrows one immutable accepted replay branch. Replace the
//! view on reorganization. Finality is not an extra waiting period.

use super::super::Revision;
use super::{Executed, ExecutedActs, Position};
use chain_tx::hash::{B32, ZERO32};
use chain_tx::schema::Value;
use chain_tx::standing::CREATE;

/// One exact action identified in the committee-authorized record.
/// Expose this only after verifying the original combined signature,
/// charter, wake, runner, settlement mode and all required verdicts.
#[derive(Clone)]
pub struct AcceptedAction {
    pub(crate) position: Position,
    pub(crate) carrier: u16,
    pub(crate) carrier_id: B32,
    pub(crate) leaf: B32,
    pub(crate) champion: B32,
    pub(crate) key_type: u8,
    pub(crate) committee: [u8; 48],
    pub(crate) revision: Revision,
    pub(crate) operation: (u16, u16),
    pub(crate) body: Value,
}

/// Outcome of the selected inner operation, independent of the outer
/// result. Discard the whole branch on rollback. Never use a planned
/// transaction ID as the ID of a committed inner operation.
pub enum Outcome {
    Held,
    Refused,
    Committed(B32),
}

/// Exact receipt retained by the executor. The body is the value the
/// executor actually consumed, after schema validation in that block.
pub struct Receipt {
    pub(crate) position: Position,
    pub(crate) carrier_id: B32,
    pub(crate) leaf: B32,
    pub(crate) champion: B32,
    pub(crate) operation: (u16, u16),
    pub(crate) body: Value,
    pub(crate) outcome: Outcome,
}

/// Applicable 1112 revision at this pre-state, supported by independently
/// verified appointment history. A handoff can retain the same public key.
/// The position names the query snapshot, not the appointment height.
pub struct Appointment {
    pub(crate) position: Position,
    pub(crate) champion: B32,
    pub(crate) committee: [u8; 48],
    pub(crate) revision: Revision,
}

/// Evidence must come from accepted historical execution. No request
/// fields, caller-provided success flags or current committee can fill
/// a gap. Return None on ambiguity, unknown policy, rewind or pruning.
pub trait AcceptedHistory {
    /// Independent canonical position at the requested ordinals from the
    /// selected replay branch. Never use roots supplied by the requester.
    fn selected(&self, height: u64, transaction_index: u32, action_index: u32) -> Option<&Position>;
    fn action(&self, at: &Position) -> Option<&AcceptedAction>;
    fn receipt(&self, at: &Position) -> Option<&Receipt>;
    fn appointment(&self, at: &Position, champion: &B32) -> Option<&Appointment>;
}

/// Narrow adapter for the store reader. Never infers a transaction ID,
/// chooses a committee or computes a key from the identity of a signer.
pub struct Confirmed<'a>(pub &'a dyn AcceptedHistory);

fn consecutive(at: &Position) -> bool {
    let parent = &at.parent;
    let block = &at.block;
    parent.height.checked_add(1) == Some(block.height)
        && parent.network == block.network
        && parent.root != ZERO32
        && block.root != ZERO32
        && block.root != parent.root
        && block.time_ms > parent.time_ms
        && chain_tx::rules::joint_version(block.rule_version) == 19
}

impl Confirmed<'_> {
    fn selected(&self, at: &Position) -> bool {
        consecutive(at) && self.0.selected(at.block.height, at.transaction_index, at.action_index) == Some(at)
    }
}

impl ExecutedActs for Confirmed<'_> {
    fn completed(&self, at: &Position) -> Option<Executed> {
        if !self.selected(at) {
            return None;
        }
        let approved = self.0.action(at)?;
        if approved.position != *at
            || approved.carrier != 0x1103
            || approved.operation != (CREATE, 1)
            || approved.key_type != 16
            || approved.carrier_id == ZERO32
            || approved.leaf == ZERO32
        {
            return None;
        }
        let revision = self.revision(at, &approved.champion, &approved.committee)?;
        if revision != approved.revision {
            return None;
        }
        let receipt = self.0.receipt(at)?;
        let Outcome::Committed(transaction) = &receipt.outcome else {
            return None;
        };
        if *transaction == ZERO32
            || receipt.position != *at
            || receipt.carrier_id != approved.carrier_id
            || receipt.leaf != approved.leaf
            || receipt.champion != approved.champion
            || receipt.operation != approved.operation
            || receipt.body != approved.body
        {
            return None;
        }
        Some(Executed {
            position: *at,
            carrier: approved.carrier,
            carrier_id: approved.carrier_id,
            carrier_leaf: approved.leaf,
            operation: receipt.operation,
            transaction: *transaction,
            champion: approved.champion,
            committee: approved.committee,
            revision,
            body: receipt.body.clone(),
        })
    }

    fn revision(&self, at: &Position, champion: &B32, key: &[u8; 48]) -> Option<Revision> {
        if !self.selected(at) || *champion == ZERO32 || *key == [0; 48] {
            return None;
        }
        let proof = self.0.appointment(at, champion)?;
        (proof.position == *at
            && proof.champion == *champion
            && proof.committee == *key
            && proof.revision.transcript != ZERO32)
            .then_some(proof.revision)
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::Checkpoint;
    use super::*;

    struct Facts {
        accepted: Option<Position>,
        action: Option<AcceptedAction>,
        receipt: Option<Receipt>,
        key: Option<Appointment>,
    }

    // Deliberately ignore the query to test the join's own comparisons.
    impl AcceptedHistory for Facts {
        fn selected(&self, height: u64, tx: u32, index: u32) -> Option<&Position> {
            self.accepted
                .as_ref()
                .filter(|p| p.block.height == height && p.transaction_index == tx && p.action_index == index)
        }
        fn action(&self, _: &Position) -> Option<&AcceptedAction> {
            self.action.as_ref()
        }
        fn receipt(&self, _: &Position) -> Option<&Receipt> {
            self.receipt.as_ref()
        }
        fn appointment(&self, _: &Position, _: &B32) -> Option<&Appointment> {
            self.key.as_ref()
        }
    }

    fn facts() -> (Position, Facts) {
        let parent =
            Checkpoint { network: [1; 32], rule_version: 19, height: 32, time_ms: 50000, slot_ms: 2000, root: [2; 32] };
        let block = Checkpoint { height: 33, time_ms: 52000, root: [3; 32], ..parent };
        let position = Position {
            parent,
            block,
            transaction_index: 7,
            action_index: 1,
            application: [4; 32],
            registration: [5; 32],
        };
        let revision = Revision { term: 11, revision: 2, transcript: [6; 32] };
        let champion = [7; 32];
        let committee = [8; 48];
        // Synthetic opaque comparator values only. The receiving store
        // reader still requires a real decoded body and a valid key.
        let action = AcceptedAction {
            position,
            carrier: 0x1103,
            carrier_id: [9; 32],
            leaf: [10; 32],
            champion,
            key_type: 16,
            committee,
            revision,
            operation: (CREATE, 1),
            body: Value::Struct(vec![Value::Uint(7)]),
        };
        let receipt = Receipt {
            position,
            carrier_id: action.carrier_id,
            leaf: action.leaf,
            champion,
            operation: action.operation,
            body: action.body.clone(),
            outcome: Outcome::Committed([11; 32]),
        };
        let key = Appointment { position, champion, committee, revision };
        (position, Facts { accepted: Some(position), action: Some(action), receipt: Some(receipt), key: Some(key) })
    }

    fn refuses(change: impl FnOnce(&mut Facts)) {
        let (at, mut f) = facts();
        change(&mut f);
        assert!(Confirmed(&f).completed(&at).is_none());
    }

    #[test]
    fn uses_the_independent_inner_receipt() {
        let (at, f) = facts();
        let act = Confirmed(&f).completed(&at).unwrap();
        assert_eq!(act.transaction, [11; 32]);
        assert_eq!(act.carrier_id, [9; 32]);
        assert_eq!(act.operation, (CREATE, 1));
        assert_eq!(act.position, at);
    }

    #[test]
    fn no_success_from_missing_or_provisional_history() {
        refuses(|f| f.action = None);
        refuses(|f| f.receipt = None);
        refuses(|f| f.key = None);
        for outcome in [Outcome::Held, Outcome::Refused, Outcome::Committed(ZERO32)] {
            refuses(|f| f.receipt.as_mut().unwrap().outcome = outcome);
        }
    }

    #[test]
    fn cannot_move_the_evidence_to_another_action_or_fork() {
        let (p, f) = facts();
        for q in [
            Position { parent: Checkpoint { root: [12; 32], ..p.parent }, ..p },
            Position { block: Checkpoint { root: [13; 32], ..p.block }, ..p },
            Position { transaction_index: 8, ..p },
            Position { action_index: 0, ..p },
            Position { application: [14; 32], ..p },
            Position { registration: [15; 32], ..p },
        ] {
            assert!(Confirmed(&f).completed(&q).is_none());
            refuses(|x| x.receipt.as_mut().unwrap().position = q);
            refuses(|x| x.action.as_mut().unwrap().position = q);
            refuses(|x| x.key.as_mut().unwrap().position = q);
        }
    }

    #[test]
    fn same_public_key_cannot_replace_the_required_revision() {
        refuses(|f| f.key.as_mut().unwrap().revision.term += 1);
        refuses(|f| f.key.as_mut().unwrap().revision.revision += 1);
        refuses(|f| f.key.as_mut().unwrap().revision.transcript = [24; 32]);
        refuses(|f| f.key.as_mut().unwrap().committee = [25; 48]);
        refuses(|f| f.key.as_mut().unwrap().champion = [26; 32]);
        refuses(|f| f.action.as_mut().unwrap().key_type = 2);
        refuses(|f| f.action.as_mut().unwrap().key_type = 1);
    }

    #[test]
    fn no_other_carrier_or_operation_can_authorize_the_record() {
        for code in [0x1111, 0x1033, 0x1112, 0x1113, 0x1114, CREATE] {
            refuses(|f| f.action.as_mut().unwrap().carrier = code);
            refuses(|f| {
                f.action.as_mut().unwrap().operation = (code, 2);
                f.receipt.as_mut().unwrap().operation = (code, 2);
            });
        }
        refuses(|f| f.receipt.as_mut().unwrap().operation = (CREATE, 2));
        refuses(|f| f.receipt.as_mut().unwrap().leaf = [31; 32]);
        refuses(|f| f.receipt.as_mut().unwrap().champion = [32; 32]);
        refuses(|f| f.receipt.as_mut().unwrap().carrier_id = [33; 32]);
        refuses(|f| f.receipt.as_mut().unwrap().body = Value::Struct(Vec::new()));
    }

    #[test]
    fn branch_change_invalidates_a_previously_accepted_action_and_revision() {
        let (old, mut f) = facts();
        let champion = [7; 32];
        let key = [8; 48];
        let sibling = Position { block: Checkpoint { root: [56; 32], ..old.block }, ..old };
        assert!(Confirmed(&f).completed(&old).is_some());
        assert!(Confirmed(&f).revision(&old, &champion, &key).is_some());

        // The evidence from the old fork remains in memory. Replacing just
        // the branch selection must make it unusable at either position.
        for selected in [None, Some(sibling)] {
            f.accepted = selected;
            for at in [old, sibling] {
                assert!(Confirmed(&f).completed(&at).is_none());
                assert!(Confirmed(&f).revision(&at, &champion, &key).is_none());
            }
        }
        f.action.as_mut().unwrap().position = sibling;
        f.receipt.as_mut().unwrap().position = sibling;
        assert!(Confirmed(&f).completed(&sibling).is_none());
        f.key.as_mut().unwrap().position = sibling;
        assert!(Confirmed(&f).completed(&sibling).is_some());
        assert!(Confirmed(&f).completed(&old).is_none());
    }

    #[test]
    fn require_adjacent_checkpoints_of_the_same_network() {
        let (at, _) = facts();
        for block in [
            Checkpoint { height: 34, ..at.block },
            Checkpoint { root: at.parent.root, ..at.block },
            Checkpoint { network: [55; 32], ..at.block },
            Checkpoint { time_ms: at.parent.time_ms, ..at.block },
            Checkpoint { rule_version: 18, ..at.block },
        ] {
            assert!(!consecutive(&Position { block, ..at }));
        }
    }
}
