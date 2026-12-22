//! Owner rule R2 (29 Nov 2026), from the owner's rule that every permission
//! is limited and expires: from the pTDH row a grant's end day is never 0. PTDH_GRANT takes one from N + 2 to
//! N + 366 and PTDH_END_SET one from N + 1 to N + 366, N the TDH day in
//! force (`chain_tx::ptdh::MAX_END_DAYS`), else 0x280C PTDH_END_DAY, field
//! 2. A grant is renewed by moving its end day on with PTDH_END_SET.
//!
//! Every test grant carries an end day, and P65's vectors follow the rule
//! and replay with it.

use chain_tx::ptdh::MAX_END_DAYS;

/// Whether `end_day` is a day a grant may end on when it is given (`given`)
/// or moved by PTDH_END_SET, on TDH day `n`: from N + 2 (N + 1) to
/// N + 366, never 0.
pub fn end_day_ok(end_day: u32, n: u32, given: bool) -> bool {
    let (e, n) = (u64::from(end_day), u64::from(n));
    let least = n + if given { 2 } else { 1 };
    least <= e && e <= n + u64::from(MAX_END_DAYS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_days() {
        let n = 100;
        for (e, given, want) in [
            (0, true, false),
            (n + 1, true, false),
            (n + 2, true, true),
            (n + 366, true, true),
            (n + 367, true, false),
            (0, false, false),
            (n, false, false),
            (n + 1, false, true),
            (n + 366, false, true),
            (n + 367, false, false),
        ] {
            assert_eq!(end_day_ok(e, n, given), want, "end day {e}, given {given}");
        }
    }
}
