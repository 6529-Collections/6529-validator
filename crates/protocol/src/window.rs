//! Signing windows (P53 §10). Times are Unix seconds, always passed in by
//! the caller: the library has no clock.

use keys::provisional::{
    FINAL_AFTER_CLOSE_SECS, FROZEN_AFTER_SECS, LATE_MIN_REMAINING_SECS, WINDOW_CLOSE_SECS, WINDOW_TOLERANCE_SECS,
};

pub use crate::messages::boundary;

/// `close_D = t_D + 19 h` (P53 §10.1; VA17).
pub fn close(day: u32) -> u64 {
    boundary(day) + WINDOW_CLOSE_SECS
}

/// The window in which votes for one cycle count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Window {
    /// The cycle voted on, N.
    pub cycle_day: u32,
    /// The day whose window is used: N, or a later day D for a late cycle.
    pub window_day: u32,
    /// `t_N`: no vote can honestly exist earlier.
    pub opens: u64,
    /// `close_D`.
    pub closes: u64,
}

impl Window {
    /// The normal window of cycle N: `t_N` to `close_N`.
    pub fn normal(cycle_day: u32) -> Self {
        Window { cycle_day, window_day: cycle_day, opens: boundary(cycle_day), closes: close(cycle_day) }
    }

    /// Cycle N signed in day D's window (P53 §10.2). `None` if D < N.
    pub fn late(cycle_day: u32, window_day: u32) -> Option<Self> {
        (window_day >= cycle_day).then(|| Window {
            cycle_day,
            window_day,
            opens: boundary(cycle_day),
            closes: close(window_day),
        })
    }

    /// The window of cycle N given when B_N + 1 finalized, as this node saw
    /// it: the first window from day N on with at least one hour left
    /// (P53 §10.2). With finality by `t_N + 18 h` that is N's own window.
    pub fn for_cycle(cycle_day: u32, final_at: u64) -> Self {
        let need = final_at.saturating_add(LATE_MIN_REMAINING_SECS);
        let mut day = cycle_day;
        if close(day) < need {
            // close(D) >= need  <=>  D >= (need - 19 h) / 86,400, rounded up.
            let d = (need - WINDOW_CLOSE_SECS).div_ceil(86_400);
            day = u32::try_from(d).unwrap_or(u32::MAX).max(cycle_day);
        }
        Window::late(cycle_day, day).unwrap_or(Window::normal(cycle_day))
    }

    /// A late cycle: signed in a later day's window; its certificates carry
    /// `LATE`.
    pub fn is_late(&self) -> bool {
        self.window_day > self.cycle_day
    }

    /// Whether a vote received at `receipt` counts: `t_N <= receipt <=
    /// close + 5 min` (P53 §7.2, §10.1).
    pub fn accepts(&self, receipt: u64) -> bool {
        self.opens <= receipt && receipt <= self.closes + WINDOW_TOLERANCE_SECS
    }

    /// Whether this node may still sign at `now`.
    pub fn signing_open(&self, now: u64) -> bool {
        self.opens <= now && now <= self.closes
    }

    /// When the final certificate is published: `close + 30 min`.
    pub fn final_at(&self) -> u64 {
        self.closes + FINAL_AFTER_CLOSE_SECS
    }

    /// When the cycle's certificates freeze: `t_N + 7 days` (P53 §9.3).
    pub fn frozen_at(&self) -> u64 {
        boundary(self.cycle_day) + FROZEN_AFTER_SECS
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const N: u32 = 20_737;

    #[test]
    fn normal_window_of_p53_example() {
        let w = Window::normal(N);
        assert_eq!(w.opens, 1_791_676_800);
        assert_eq!(w.closes, 1_791_676_800 + 19 * 3600);
        assert!(!w.accepts(w.opens - 1));
        assert!(w.accepts(w.opens));
        assert!(w.accepts(w.closes + 300));
        assert!(!w.accepts(w.closes + 301));
        assert_eq!(w.final_at(), w.closes + 1800);
        assert!(!w.is_late());
    }

    #[test]
    fn late_windows() {
        let t = boundary(N);
        // Final at 00:15: the cycle's own window.
        assert_eq!(Window::for_cycle(N, t + 900), Window::normal(N));
        // Final exactly at t_N + 18 h: one hour left, still its own window.
        assert_eq!(Window::for_cycle(N, t + 18 * 3600), Window::normal(N));
        // A second later: the next day's window.
        let w = Window::for_cycle(N, t + 18 * 3600 + 1);
        assert_eq!(w.window_day, N + 1);
        assert!(w.is_late());
        assert_eq!(w.closes, close(N + 1));
        // Final three days later in the evening: the day after that.
        let w = Window::for_cycle(N, boundary(N + 3) + 18 * 3600 + 5);
        assert_eq!(w.window_day, N + 4);
        assert!(Window::late(N, N - 1).is_none());
    }
}
