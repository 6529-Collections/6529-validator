//! Signed requests from earlier rules on the combined test clock.
use super::*;
use chain_tx::{ai_ops as ao, codes, ops::Op, testing::SessionKey};

#[path = "earlier_ai/founder.rs"]
mod founder;
#[path = "earlier_ai/mandate.rs"]
mod mandate;
#[path = "earlier_ai/offchain.rs"]
mod offchain;
#[path = "earlier_ai/payments.rs"]
mod payments;
#[path = "earlier_ai/provider.rs"]
mod provider;
#[path = "../common/ai_keys.rs"]
mod serving;
#[path = "earlier_ai/volunteers.rs"]
mod volunteers;

const COIN: u128 = 1_000_000_000_000_000_000;
const HOUR: u64 = ao::HOUR_MS;
const SELLER: u8 = 3;

fn address(x: &mut Run, i: u8, op: &Op, code: u16) -> B32 {
    x.request(i, ZERO32, (op.code(), op.version()), op.to_value(), code)
}

fn payment(x: &mut Run, i: u8, op: u16, rows: Vec<Value>, code: u16) -> B32 {
    x.request(i, ZERO32, (op, 1), S(rows), code)
}

fn signed(x: &mut Run, i: u8, op: &Op, code: u16) -> B32 {
    x.request(i, person(i), (op.code(), op.version()), op.to_value(), code)
}
