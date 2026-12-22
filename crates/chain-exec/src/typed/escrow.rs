//! Escrow (P61 "Escrow: rule version 11"): an escrow's terms and state.
//! Its money is held at its id, `Balance[(5, escrowId, assetId)]`
//! (`held_money`).

use chain_state::keys::family as fam;
use chain_tx::escrow::EscrowPayout;
use chain_tx::hash::B32;
use chain_tx::schema::Value;

use super::{record, FieldValue};

/// `list<EscrowPayout>`, as ESCROW_CREATE carries it.
impl FieldValue for Vec<EscrowPayout> {
    fn from_value(v: &Value) -> Option<Vec<EscrowPayout>> {
        <Vec<EscrowPayout> as chain_tx::wave_ops::BodyField>::from_value(v)
    }
    fn to_value(&self) -> Value {
        chain_tx::wave_ops::BodyField::to_value(self)
    }
}

record! {
    /// `Escrow[escrowId]` (0x0B01). The terms never change after the create;
    /// `funded`, `status` and `endRuns` move.
    Escrow = fam::ESCROW;
    /// 1 CONTROLLED, 2 DECISION_PRIZE (`chain_tx::escrow::template`).
    template: u16 = "template",
    /// The address that signed the create.
    funder: [u8; 20] = "funder",
    /// 1 PRINCIPAL, 2 ADDRESS; 0 for a prize.
    controller_kind: u8 = "controllerKind",
    controller: B32 = "controller",
    asset_id: B32 = "assetId",
    target: u128 = "target",
    /// The held amount: `Balance[(5, escrowId, assetId)]`.
    funded: u128 = "funded",
    /// 1 FUNDING, 2 ACTIVE, 3 RELEASED, 4 REFUNDED, 5 CANCELLED
    /// (`chain_tx::escrow::status`).
    status: u8 = "status",
    decision_id: B32 = "decisionId",
    result_time: u64 = "resultTime",
    deadline: u64 = "deadline",
    /// The refund beneficiary, the funder unless the create named another.
    refund_to: [u8; 20] = "refundTo",
    /// ESCROW_END's postponements of an open prize.
    end_runs: u8 = "endRuns",
    payouts: Vec<EscrowPayout> = "payouts",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;
    use chain_state::keys;
    use chain_state::records;

    fn largest() -> Escrow {
        Escrow {
            template: 1,
            funder: [0xff; 20],
            controller_kind: 2,
            controller: [0xff; 32],
            asset_id: [0xff; 32],
            target: u128::MAX,
            funded: u128::MAX,
            status: 5,
            decision_id: [0xff; 32],
            result_time: u64::MAX,
            deadline: u64::MAX,
            refund_to: [0xff; 20],
            end_runs: 255,
            payouts: vec![EscrowPayout { rank: 255, payee: [0xff; 20], amount: u128::MAX }; 16],
        }
    }

    #[test]
    fn the_struct_matches_its_family() {
        check(largest());
        check(Escrow {
            template: 2,
            target: 30,
            payouts: vec![EscrowPayout { rank: 1, payee: [0; 20], amount: 30 }],
            ..Escrow::default()
        });
    }

    #[test]
    fn the_record_is_at_most_887_bytes() {
        // Its 34-byte key, a 789-byte value at 16 payouts, the leaf's 64.
        let k = keys::escrow(&[1; 32]);
        let v = records::encode_value(fam::ESCROW, super::super::Record::to_fields(&largest())).unwrap();
        assert_eq!((k.len(), v.len()), (34, 789));
        assert_eq!(crate::work::record_size(&k, Some(v.as_slice())), chain_tx::work::escrow::ESCROW_RECORD_MAX);
    }
}
