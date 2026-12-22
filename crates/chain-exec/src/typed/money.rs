//! Pending credits and payout routes (CHAIN-SPEC 1.10, 1.11).

use chain_state::keys::family as fam;
use chain_tx::hash::B32;
use chain_tx::ops::PayoutRecipient;
use chain_tx::schema::Value;

use super::{record, FieldValue, Fields, Record};

record! {
    /// `Pending[pendingId]` (0x0905): a credit held until its address
    /// claims it. The amount is `Balance[PENDING, pendingId, asset]`.
    Pending = fam::PENDING;
    recipient: [u8; 20] = "recipient",
    /// The principal it returns to.
    sender: B32 = "sender",
    expires_ms: u64 = "expiresMs",
}

record! {
    /// `PendingCount[side, party]` (0x0906): a sender's or an address's
    /// open pending credits. A sender's `nextSeq` numbers its credits; an
    /// address's stays 0.
    PendingCount = fam::PENDING_COUNT;
    open: u32 = "open",
    next_seq: u64 = "nextSeq",
}

impl PendingCount {
    /// The sides of the key: a sender principal, a recipient address word.
    pub const SENDER: u8 = 1;
    pub const RECIPIENT: u8 = 2;
}

/// `PayoutRoute[principalId, validatorKeyId]` (0x0907): the route in
/// force, and the one waiting from `nextFromDay` (0: none waits).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PayoutRoute {
    pub current: Vec<PayoutRecipient>,
    pub next: Vec<PayoutRecipient>,
    pub next_from_day: u32,
}

fn recipients(v: &Value) -> Option<Vec<PayoutRecipient>> {
    v.as_list()?
        .iter()
        .map(|r| {
            let mut f = Fields::new(r.as_struct()?);
            let out = PayoutRecipient { kind: f.next()?, id: f.next()?, bps: f.next()? };
            f.done().map(|_| out)
        })
        .collect()
}

fn recipients_value(rs: &[PayoutRecipient]) -> Value {
    Value::List(rs.iter().map(|r| Value::Struct(vec![r.kind.to_value(), r.id.to_value(), r.bps.to_value()])).collect())
}

impl Record for PayoutRoute {
    const FAMILY: u16 = fam::PAYOUT_ROUTE;
    const FIELDS: &'static [&'static str] = &["current", "next", "nextFromDay"];

    fn from_fields(f: &[Value]) -> Option<PayoutRoute> {
        let mut r = Fields::new(f);
        let route =
            PayoutRoute { current: recipients(r.raw()?)?, next: recipients(r.raw()?)?, next_from_day: r.next()? };
        r.done().map(|_| route)
    }

    fn to_fields(&self) -> Vec<Value> {
        vec![recipients_value(&self.current), recipients_value(&self.next), self.next_from_day.to_value()]
    }
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn every_struct_matches_its_family() {
        check(Pending { recipient: [3; 20], sender: [4; 32], expires_ms: 5 });
        check(PendingCount { open: 2, next_seq: 9 });
        let r = |kind, b, bps| PayoutRecipient { kind, id: [b; 32], bps };
        check(PayoutRoute {
            current: vec![r(1, 1, 4_000), r(2, 2, 6_000)],
            next: vec![r(2, 3, 10_000)],
            next_from_day: 7,
        });
    }

    #[test]
    fn an_empty_route_with_nothing_waiting_is_no_record() {
        assert_eq!(PayoutRoute::default().to_fields(), chain_state::records::zero_value(fam::PAYOUT_ROUTE).unwrap());
        // A wrong shape inside a list is refused.
        let bad = vec![Value::List(vec![Value::Struct(vec![Value::Uint(1)])]), Value::List(vec![]), Value::Uint(0)];
        assert_eq!(PayoutRoute::from_fields(&bad), None);
    }
}
