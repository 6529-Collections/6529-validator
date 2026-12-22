//! Rule version 14's market records (catalogue NF2.2, with the held fill of
//! the block's clearing step): Order, MakerOrders, Fill, FillList and
//! FillListAt. A maker and a buyer are address words.

use chain_state::keys::family as fam;
use chain_tx::hash::B32;
use chain_tx::market_ops::Fee;
use chain_tx::schema::Value;

use super::{record, FieldValue, Fields};

impl FieldValue for Fee {
    fn from_value(v: &Value) -> Option<Fee> {
        let mut f = Fields::new(v.as_struct()?);
        let x = Fee { recipient: f.next()?, bps: f.next()?, flat: f.next()? };
        f.done().map(|_| x)
    }
    fn to_value(&self) -> Value {
        Value::Struct(vec![self.recipient.to_value(), self.bps.to_value(), self.flat.to_value()])
    }
}

record! {
    /// `Order[orderId]` (0x1705): a stored order, written by ORDER_CREATE,
    /// its `filled` by the clearing step; deleted at its last unit, by
    /// ORDER_CANCEL or by ORDER_END.
    Order = fam::ORDER;
    maker: B32 = "maker",
    side: u8 = "side",
    work_id: B32 = "workId",
    class_index: u8 = "classIndex",
    serial: u64 = "serial",
    quantity: u64 = "quantity",
    filled: u64 = "filled",
    unit_price: u128 = "unitPrice",
    end_unit_price: u128 = "endUnitPrice",
    pay_asset: B32 = "payAsset",
    start_ms: u64 = "startMs",
    expires_ms: u64 = "expiresMs",
    taker: B32 = "taker",
    maker_fee: Fee = "makerFee",
    min_keep: u128 = "minKeep",
    bind: B32 = "bind",
    counter: u64 = "counter",
}

record! {
    /// `MakerOrders[maker]` (0x1706): a maker's open stored orders and its
    /// counter. Not stored while both are 0.
    MakerOrders = fam::MAKER_ORDERS;
    open: u32 = "open",
    counter: u64 = "counter",
}

record! {
    /// `Fill[(itemId, buyer)]` (rule version 14): a fill held for the
    /// block's clearing step, which deletes it. Its money is
    /// `Balance[(ESCROW, ObjectId(txId, 0, FILL), currency)]`.
    Fill = fam::FILL;
    order_id: B32 = "orderId",
    quantity: u64 = "quantity",
    limit: u128 = "limit",
    tx_id: B32 = "txId",
}

record! {
    /// `FillList` (rule version 14): how many fills the block holds. The
    /// clearing step deletes it.
    FillList = fam::FILL_LIST;
    count: u32 = "count",
}

record! {
    /// `FillListAt[i]` (rule version 14): the block's i-th held fill, by its
    /// item and buyer. The clearing step deletes it.
    FillListAt = fam::FILL_LIST_AT;
    item_id: B32 = "itemId",
    buyer: B32 = "buyer",
}

#[cfg(test)]
mod tests {
    use super::super::check::check;
    use super::*;

    #[test]
    fn each_is_its_familys() {
        check(Order {
            maker: [1; 32],
            side: 1,
            work_id: [2; 32],
            class_index: 1,
            quantity: 5,
            filled: 2,
            unit_price: 100,
            end_unit_price: 80,
            pay_asset: [3; 32],
            start_ms: 9,
            expires_ms: 99,
            maker_fee: Fee::default(),
            bind: [4; 32],
            ..Order::default()
        });
        check(MakerOrders { open: 3, counter: 0 });
        check(Fill { order_id: [5; 32], quantity: 2, limit: 300, tx_id: [6; 32] });
        check(FillList { count: 2 });
        check(FillListAt { item_id: [7; 32], buyer: [8; 32] });
    }
}
