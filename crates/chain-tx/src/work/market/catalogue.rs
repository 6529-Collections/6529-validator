//! NF2 and NF2b market prices on the first chain. The earlier price
//! table still supplies each operation's fixed minimum.
use super::{Rules, ESCROW_BYTES, EVENT, HIGH_BYTES, HOLDER_BYTES};
use crate::schema::Value;

pub const SALE_ENTRY: u64 = 9_000;
pub const SEALED_ENTRY: u64 = 6_000;
pub const CLAUSE: u64 = 300;
pub(super) const SPLIT: u64 = 32;

pub fn active(r: &Rules) -> bool {
    crate::actions::active(r) && r.network_id == crate::ids::NETWORK_ID_CHAIN_1
}

pub(crate) fn priced(code: u16, r: &Rules) -> bool {
    matches!(code, 0x1422..=0x1426 | 0x1428..=0x142f) && active(r)
}

// M-Q prepays twenty runs without their events. SEALED_BID_END has
// no event. A lien auction has its own prepayment under NF9.
const REFUND: u64 = 6_500;
const UNLOCK: u64 = 5_000;
const PREPAY: u64 = 20;

/// System work for a well-formed queue item. BASKET_END records the
/// number of locked entries at creation, even if the order later fills.
pub fn expiry(kind: u16, data: &[u8]) -> Option<u64> {
    Some(match (kind, data) {
        (0x0f88 | 0x0f89 | 0x0f8e, []) => REFUND + EVENT,
        (0x0f88, [1]) => 30_500 + EVENT,
        (0x0f8b, []) => UNLOCK + EVENT,
        (0x0f8c, bidder) if bidder.len() == 32 => REFUND,
        (0x0f8d, [n]) if *n <= 16 => {
            let n = u64::from(*n);
            REFUND + 1_000 * n + EVENT * n.max(1)
        }
        _ => return None,
    })
}

/// The signed body fixes the prepayment for an auction or basket.
/// Before decoding a body, quote the more expensive case.
pub(crate) fn fixed(code: u16, quote: u64, fields: Option<&[Value]>) -> u64 {
    let number = |i: usize| fields?.get(i)?.as_uint();
    let count = |i: usize, bound: u64| {
        fields.and_then(|a| a.get(i)?.as_list()).map_or(bound, |list| (list.len() as u64).min(bound))
    };
    let compute = match code {
        // The shared listing handler adds the event or pooled read.
        0x1422 => 18_200 + 1_500 + PREPAY * if number(0) == Some(3) { UNLOCK } else { REFUND },
        0x1423 => 53_200,
        0x1424 => 182_500,
        0x1425 => 18_200 + 5_000 + 15_000 + 3_000 + PREPAY * REFUND,
        0x1426 => 1_842_800,
        0x1428 | 0x142d => 18_200 + 5_000 + PREPAY * REFUND,
        0x1429 => 16_700,
        0x142a => 302_500,
        0x142b => {
            let named = count(3, 16);
            let extras = count(7, 8);
            let locks = if number(0) == Some(2) { extras } else { named.max(1) };
            18_200 + 5_000 + 1_000 * named + 3_000 * extras + EVENT * locks + PREPAY * (REFUND + 1_000 * locks)
        }
        0x142c => 741_000,
        0x142e => 134_700,
        0x142f => 514_300,
        _ => 0,
    };
    quote.max(compute)
}

// NF2b admits BASKET_FILL on work alone. Keep the separate growth
// estimate for the full journal. A split payee has proved its address
// but its first credit can still assign a number. The lot can pay both
// splits, and each extra can pay a gift split. Count a seller and a
// refund, two fees and a temporary escrow. Each of the nine deliveries
// can open a holding with lots, both counters and a giver's pot balance.
pub(super) fn basket_growth() -> u64 {
    use super::super::nft::{COUNTER_BYTES, NUMBER_BYTES};
    let addresses = 10 * SPLIT + 2;
    let full = COUNTER_BYTES
        + addresses * (NUMBER_BYTES + ESCROW_BYTES)
        + 3 * ESCROW_BYTES
        + 9 * (HOLDER_BYTES + HIGH_BYTES + ESCROW_BYTES);
    full.saturating_sub(crate::market_ext::state_bytes(0x142c).expect("basket fill"))
}
