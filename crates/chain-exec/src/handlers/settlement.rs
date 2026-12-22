//! SETTLEMENT_REQUEST (0x0609, P61 1.16; catalogue C.7, TQ-C5): counts a
//! due occurrence of a decision, or as much of it as its sender pays for.
//! Anyone sends it: an address account with principal zero, or a bound
//! wallet of any p; never a session key. It reads nothing of the sender,
//! and the sender supplies a decision and a number of units, never a
//! score, a winner or a position.
//!
//! | # | Check, in order | On failure |
//! | ---: | --- | --- |
//! | 1 | The Decision exists | 0x1002, field 1 |
//! | 2 | PUBLISHED, or ARCHIVED with `phase` SETTLING | 0x2606, field 1 |
//! | 3 | `occurrence` is `nextOccurrence` | 0x261B, field 2 |
//! | 4 | The decision is due | 0x261B, 0 |
//!
//! An APPROVE decision and a leaderboard are never due, so a request for
//! one fails at check 4. A request that arrives after another closed the
//! count fails at check 3 or 4 and pays its fee.
//!
//! Effects: `count::settle_step` with at most `maxEntries` scoring units.
//! Work: 48,100, one price whoever signs, plus the count's (3,700 per
//! PauseAt entry the opening reads, 196,400 per scoring unit, 241,800 for
//! a DECIDED closing unit). Step 9 admits it with the stored `livePauses`,
//! the closing unit and `maxEntries` units, and the Result's 1,273 bytes,
//! so an admitted count never runs out in its handler.

use chain_state::keys;
use chain_state::records;
use chain_state::state::StateWrite;
use chain_tx::codes;
use chain_tx::wave_ops::SettlementRequest;

use super::Cx;
use crate::decisions::count::{self, CountPrices};
use crate::decisions::{due, phase, status};
use crate::error::Fail;
use crate::meter::Meter;
use crate::typed::{self, Decision};

/// SETTLEMENT_REQUEST, as the dispatch runs it.
pub fn request(s: &mut dyn StateWrite, cx: &Cx<'_>, o: &SettlementRequest) -> Result<count::Step, Fail> {
    let prices = CountPrices::of(cx.params.rules.prices());
    count_request(s, cx.meter, &prices, cx.block.height, cx.block.time_ms, o)
}

/// SETTLEMENT_REQUEST's checks and its count in the block at `height` and
/// time `tau`, its work on `meter`: what the sender's transaction runs,
/// whoever sends it.
pub fn count_request(
    s: &mut dyn StateWrite,
    meter: &Meter,
    prices: &CountPrices,
    height: u64,
    tau: u64,
    o: &SettlementRequest,
) -> Result<count::Step, Fail> {
    let dk = keys::decision(&o.decision_id);
    // 1.
    if !records::exists(&*s, &dk)? {
        return Err(Fail::field(codes::NOT_FOUND, 1));
    }
    let d: Decision = typed::get(&*s, &dk)?;
    // 2.
    let settling = d.status == status::ARCHIVED && d.phase == phase::SETTLING;
    if d.status != status::PUBLISHED && !settling {
        return Err(Fail::field(codes::DECISION_NOT_OPEN, 1));
    }
    // 3.
    if o.occurrence != d.next_occurrence {
        return Err(Fail::field(codes::RESULT_NOT_DUE, 2));
    }
    // 4.
    if !due(&d, tau) {
        return Err(Fail::field(codes::RESULT_NOT_DUE, 0));
    }
    count::settle_step(s, meter, prices, height, tau, &o.decision_id, u32::from(o.max_entries))
}
