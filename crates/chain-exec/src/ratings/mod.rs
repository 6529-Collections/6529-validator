//! REP and NIC (CHAIN-SPEC §5.5, §5.6): a rating's records and index
//! lists, a rater's cap, and the daily scan that shrinks ratings when a
//! rater's TDH falls. RATING_SET's handler is `handlers::rating`.
//!
//! - `lists`: setting, deleting and reducing one rating, its totals and
//!   the index lists, entries leaving by swap;
//! - `cap`: `cap(p)` over the day's clusters among p's bound wallets;
//! - `scan`: the daily scan and its reductions, within the system budget.

pub mod cap;
pub mod lists;
pub mod scan;

pub use lists::{RatingKey, ALL, NIC, REP};
