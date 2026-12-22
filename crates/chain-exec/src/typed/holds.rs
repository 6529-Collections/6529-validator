//! Delayed large payments' records (P61, "Delayed large payments: rule
//! version 17", proposed): a wallet's window and safety-tip bucket, its
//! holds and their stamp, and who started its pending recovery, each keyed
//! by the wallet's address word.

use chain_tx::hash::B32;
use chain_tx::schema::Value;

use super::{record, FieldValue};

record! {
    /// `MoneySpend[ADDRESS W]` (0x0136): the window's bucket, as W's last
    /// payment or tip under MONEY left it, and the safety-tip bucket, as
    /// its last tip from it left it (chain-tx's `holds::Window`).
    MoneySpend = chain_state::keys::MONEY_SPEND_FAMILY;
    used: u128 = "used",
    at_ms: u64 = "atMs",
    safety_used: u128 = "safetyUsed",
    safety_at_ms: u64 = "safetyAtMs",
}

/// One hold of a wallet's: its holdId, the count it held, when it is due
/// and when it ends.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HeldPayment {
    pub hold_id: B32,
    pub amount: u128,
    pub due_ms: u64,
    pub end_ms: u64,
}

impl FieldValue for HeldPayment {
    fn from_value(v: &Value) -> Option<HeldPayment> {
        let [hold_id, amount, due_ms, end_ms] = v.as_struct()? else { return None };
        Some(HeldPayment {
            hold_id: B32::from_value(hold_id)?,
            amount: u128::from_value(amount)?,
            due_ms: u64::from_value(due_ms)?,
            end_ms: u64::from_value(end_ms)?,
        })
    }

    fn to_value(&self) -> Value {
        Value::Struct(vec![
            self.hold_id.to_value(),
            self.amount.to_value(),
            self.due_ms.to_value(),
            self.end_ms.to_value(),
        ])
    }
}

/// HeldPayments' `holds`, at most four.
impl FieldValue for Vec<HeldPayment> {
    fn from_value(v: &Value) -> Option<Vec<HeldPayment>> {
        v.as_list()?.iter().map(HeldPayment::from_value).collect()
    }

    fn to_value(&self) -> Value {
        Value::List(self.iter().map(FieldValue::to_value).collect())
    }
}

record! {
    /// `HeldPayments[ADDRESS W]` (0x0135): W's holds and the stamp of the
    /// policy they were made under; live while the stamp is W's policy's
    /// in force. No record holds an empty list: the record is deleted.
    HeldPayments = chain_state::keys::HELD_PAYMENTS_FAMILY;
    stamp: B32 = "stamp",
    holds: Vec<HeldPayment> = "holds",
}

record! {
    /// `PendingStarters[ADDRESS W]` (0x0137): the key addresses that
    /// started W's pending RECOVERY at opVersion 2, in member order, and
    /// its `appliesAtMs`; live while W's settled pending change is that
    /// recovery.
    PendingStarters = chain_state::keys::PENDING_STARTERS_FAMILY;
    applies_at_ms: u64 = "appliesAtMs",
    starters: Vec<[u8; 20]> = "starters",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn every_struct_matches_its_family() {
        check(MoneySpend { used: 1, at_ms: 2, safety_used: 3, safety_at_ms: 4 });
        let hold = |i: u8| HeldPayment { hold_id: [i; 32], amount: 5, due_ms: 6, end_ms: 7 };
        check(HeldPayments { stamp: [9; 32], holds: vec![hold(1), hold(2), hold(3), hold(4)] });
        check(PendingStarters { applies_at_ms: 8, starters: vec![[1; 20], [2; 20]] });
    }

    /// The records' sizes the section's prices count: each its key, its
    /// value and the leaf's 64.
    #[test]
    fn the_sizes_the_prices_count() {
        use chain_state::{keys, records};
        let size = |k: Vec<u8>, f: Vec<Value>, family: u16| {
            k.len() as u64 + records::encode_value(family, f).unwrap().len() as u64 + 64
        };
        let a = [3; 32];
        let hold = |i: u8| HeldPayment { hold_id: [i; 32], amount: u128::MAX, due_ms: u64::MAX, end_ms: u64::MAX };
        let four = HeldPayments { stamp: [9; 32], holds: vec![hold(1), hold(2), hold(3), hold(4)] };
        use crate::typed::Record;
        assert_eq!(
            size(keys::held_payments(&a), four.to_fields(), keys::HELD_PAYMENTS_FAMILY),
            chain_tx::holds::HELD_PAYMENTS_STATE_BYTES
        );
        let ms = MoneySpend { used: u128::MAX, at_ms: u64::MAX, safety_used: u128::MAX, safety_at_ms: u64::MAX };
        assert_eq!(
            size(keys::money_spend(&a), ms.to_fields(), keys::MONEY_SPEND_FAMILY),
            chain_tx::holds::MONEY_SPEND_STATE_BYTES
        );
        for n in [1usize, 2, 16] {
            let ps = PendingStarters { applies_at_ms: 1, starters: vec![[1; 20]; n] };
            assert_eq!(
                size(keys::pending_starters(&a), ps.to_fields(), keys::PENDING_STARTERS_FAMILY),
                chain_tx::holds::PENDING_STARTERS_STATE_BYTES + chain_tx::holds::PENDING_STARTER_BYTES * n as u64,
                "{n} starters"
            );
        }
    }
}
