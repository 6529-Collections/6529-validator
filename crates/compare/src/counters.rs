//! `TDH_CLEAN` (P38 §3.5, P53 §12 item 5).
//!
//! P38's rule: +1 for each cycle with a published commit, a completed
//! comparison and no open class C or D. An open D or C holds the counter;
//! a D resolved to A or B restores the day; a C resets it to 0 at the
//! release that fixes it. A reporting gap of more than one cycle, a new
//! rule version, or a release that changes any output resets it.
//!
//! The counter is a pure function of the history, so anyone can recompute
//! it from the CompareReports and certificates (P38 §3.5). Resolving a D
//! means updating that cycle's entry and recomputing:
//!
//! - cycles count from the last reset, in order;
//! - the first cycle with an open C or D holds the counter there: it and
//!   every later cycle count only once nothing earlier is open;
//! - a cycle without a commit or without a completed comparison is a gap:
//!   it does not count, and two consecutive gap cycles (or a jump of two or
//!   more cycle days) reset;
//! - a change of rule version between consecutive cycles resets before the
//!   new cycle;
//! - [`CounterEvent::Release`] that changes output, or that fixes a class
//!   C, resets.
//!
//! A reset sets the value to 0 and never releases a hold (P38 §3.5: "An
//! open D or C holds it"). An open D is released only by its resolution,
//! which changes its cycle's entry. An open C is released only by the
//! release that fixes it: a release names the cycles whose class C it
//! fixes (`fixes_class_c`), and releases those and no other, so a C of
//! another defect, found on another cycle, keeps holding. A cycle whose
//! open C items are fixed by different releases is named by the last of
//! them; until then its entry can be updated, as a resolved D's is.

use crate::class::Class;
use crate::report::CompareResult;
use std::fmt;

/// One cycle's inputs to the counter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CycleOutcome {
    pub cycle_day: u32,
    /// The node's commit (its vote, or the certified root it signed) was
    /// published for the cycle.
    pub committed: bool,
    /// The comparison completed (status COMPARED).
    pub compared: bool,
    pub open_c: u64,
    pub open_d: u64,
    pub rule_version: String,
}

impl CycleOutcome {
    /// From a comparison result. `open_c_extra` adds class C items found
    /// outside the comparison, such as the node's root differing from the
    /// STRONG root (P53 §13.2).
    pub fn from_result(r: &CompareResult, committed: bool, rule_version: &str, open_c_extra: u64) -> CycleOutcome {
        CycleOutcome {
            cycle_day: r.cycle_day,
            committed,
            compared: r.status == crate::report::CompareStatus::Compared,
            open_c: r.count(Class::C) + open_c_extra,
            open_d: r.count(Class::D),
            rule_version: rule_version.to_string(),
        }
    }

    fn reported(&self) -> bool {
        self.committed && self.compared
    }
}

/// The history the counter reads, in order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CounterEvent {
    Cycle(CycleOutcome),
    /// A software release. `changes_output`: it changes any output (checked
    /// by the vectors and a 10-cycle differential replay). `fixes_class_c`:
    /// the cycles whose open class C it fixes (empty: it fixes none). Each
    /// must be an earlier cycle with an open C.
    Release {
        changes_output: bool,
        fixes_class_c: Vec<u32>,
    },
}

/// Why the counter last went to 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResetReason {
    ReportingGap { last_reported: u32, next: u32 },
    RuleVersion { from: String, to: String, at: u32 },
    ReleaseChangedOutput,
    ReleaseFixedClassC,
}

/// The counter's value.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TdhClean {
    pub value: u32,
    /// The cycle holding the counter, if a C or D is open: the earlier of
    /// the first open D and the first cycle with a C no release has fixed.
    pub held_at: Option<u32>,
    pub last_reset: Option<ResetReason>,
}

/// A history the counter cannot read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CounterError(pub String);

impl fmt::Display for CounterError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TDH_CLEAN history: {}", self.0)
    }
}

impl std::error::Error for CounterError {}

/// Compute `TDH_CLEAN` over `history`.
pub fn tdh_clean(history: &[CounterEvent]) -> Result<TdhClean, CounterError> {
    let mut st = TdhClean::default();
    let mut last_day: Option<u32> = None;
    let mut last_rule: Option<String> = None;
    let mut last_reported: Option<u32> = None;
    let mut gap_run = 0u32;
    // The first cycle with an open D, and every cycle with an open C.
    let mut hold_d: Option<u32> = None;
    let mut hold_c: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    // A reset never releases a hold.
    let reset = |st: &mut TdhClean, why: ResetReason| {
        st.value = 0;
        st.last_reset = Some(why);
    };
    for ev in history {
        match ev {
            CounterEvent::Release { changes_output, fixes_class_c } => {
                for day in fixes_class_c {
                    if !hold_c.remove(day) {
                        return Err(CounterError(format!(
                            "a release fixes the class C of cycle {}, which has no open class C",
                            day
                        )));
                    }
                }
                if !fixes_class_c.is_empty() {
                    reset(&mut st, ResetReason::ReleaseFixedClassC);
                } else if *changes_output {
                    reset(&mut st, ResetReason::ReleaseChangedOutput);
                }
            }
            CounterEvent::Cycle(c) => {
                if let Some(d) = last_day {
                    if c.cycle_day <= d {
                        return Err(CounterError(format!("cycle {} after cycle {}", c.cycle_day, d)));
                    }
                    gap_run += c.cycle_day - d - 1; // cycles with no entry at all
                }
                last_day = Some(c.cycle_day);
                if let Some(r) = &last_rule {
                    if *r != c.rule_version {
                        let why =
                            ResetReason::RuleVersion { from: r.clone(), to: c.rule_version.clone(), at: c.cycle_day };
                        reset(&mut st, why);
                    }
                }
                last_rule = Some(c.rule_version.clone());
                if !c.reported() {
                    gap_run += 1;
                }
                if gap_run > 1 {
                    let why =
                        ResetReason::ReportingGap { last_reported: last_reported.unwrap_or(0), next: c.cycle_day };
                    reset(&mut st, why);
                    gap_run = if c.reported() { 0 } else { 1 };
                }
                if !c.reported() {
                    continue;
                }
                gap_run = 0;
                last_reported = Some(c.cycle_day);
                if c.open_d > 0 && hold_d.is_none() {
                    hold_d = Some(c.cycle_day);
                }
                if c.open_c > 0 {
                    hold_c.insert(c.cycle_day);
                }
                if hold_d.is_none() && hold_c.is_empty() {
                    st.value += 1;
                }
            }
        }
        st.held_at = match (hold_d, hold_c.first().copied()) {
            (Some(d), Some(c)) => Some(d.min(c)),
            (d, c) => d.or(c),
        };
    }
    Ok(st)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cyc(day: u32, open_d: u64) -> CounterEvent {
        CounterEvent::Cycle(CycleOutcome {
            cycle_day: day,
            committed: true,
            compared: true,
            open_c: 0,
            open_d,
            rule_version: "tdh-v1.4".into(),
        })
    }

    fn gap(day: u32) -> CounterEvent {
        CounterEvent::Cycle(CycleOutcome {
            cycle_day: day,
            committed: true,
            compared: false,
            open_c: 0,
            open_d: 0,
            rule_version: "tdh-v1.4".into(),
        })
    }

    #[test]
    fn counts_clean_cycles() {
        let h: Vec<_> = (1..=5).map(|d| cyc(d, 0)).collect();
        assert_eq!(tdh_clean(&h).unwrap().value, 5);
    }

    #[test]
    fn an_open_d_holds_and_its_resolution_restores() {
        let mut h: Vec<_> = (1..=3).map(|d| cyc(d, 0)).collect();
        h.push(cyc(4, 1));
        h.extend((5..=7).map(|d| cyc(d, 0)));
        let t = tdh_clean(&h).unwrap();
        assert_eq!((t.value, t.held_at), (3, Some(4)));
        // The D is classified A: the history entry changes, every day counts.
        h[3] = cyc(4, 0);
        assert_eq!(tdh_clean(&h).unwrap(), TdhClean { value: 7, held_at: None, last_reset: None });
    }

    #[test]
    fn a_c_resets_at_the_fixing_release() {
        let mut h: Vec<_> = (1..=3).map(|d| cyc(d, 0)).collect();
        if let CounterEvent::Cycle(c) = &mut h[2] {
            c.open_c = 1;
        }
        h.push(cyc(4, 0));
        assert_eq!(tdh_clean(&h).unwrap().value, 2);
        h.push(CounterEvent::Release { changes_output: false, fixes_class_c: vec![3] });
        h.push(cyc(5, 0));
        let t = tdh_clean(&h).unwrap();
        assert_eq!((t.value, t.last_reset), (1, Some(ResetReason::ReleaseFixedClassC)));
    }

    fn with_c(day: u32) -> CounterEvent {
        let mut e = cyc(day, 0);
        if let CounterEvent::Cycle(c) = &mut e {
            c.open_c = 1;
        }
        e
    }

    /// Verifier probe `n6`: two class C of different defects, on cycles 2
    /// and 4. A release fixed the first, and released both.
    #[test]
    fn a_release_clears_only_the_c_it_fixes() {
        let fix = |days: Vec<u32>| CounterEvent::Release { changes_output: false, fixes_class_c: days };
        let h = vec![cyc(1, 0), with_c(2), cyc(3, 0), with_c(4), fix(vec![2]), cyc(5, 0), cyc(6, 0)];
        let t = tdh_clean(&h).unwrap();
        assert_eq!((t.value, t.held_at, t.last_reset), (0, Some(4), Some(ResetReason::ReleaseFixedClassC)));
        // The release that fixes the second clears it too.
        let mut h2 = h.clone();
        h2.extend([fix(vec![4]), cyc(7, 0)]);
        assert_eq!(
            tdh_clean(&h2).unwrap(),
            TdhClean { value: 1, held_at: None, last_reset: Some(ResetReason::ReleaseFixedClassC) }
        );
        // One release may fix both.
        let h3 = vec![with_c(2), with_c(4), fix(vec![2, 4]), cyc(5, 0)];
        assert_eq!(tdh_clean(&h3).unwrap().held_at, None);
        // A release that names a cycle with no open C, or a C it already
        // fixed, is not a history the counter reads.
        assert!(tdh_clean(&[cyc(1, 0), fix(vec![1])]).is_err());
        assert!(tdh_clean(&[with_c(1), fix(vec![1]), fix(vec![1])]).is_err());
        assert!(tdh_clean(&[fix(vec![3]), with_c(3)]).is_err());
    }

    /// Review probe `open_d_released_by_an_unrelated_reset`: a release
    /// that changes output reset the counter and released the open D of
    /// cycle 2, so cycles 3 and 4 counted again.
    #[test]
    fn a_reset_never_releases_an_open_d() {
        let release = CounterEvent::Release { changes_output: true, fixes_class_c: vec![] };
        let h = vec![cyc(1, 0), cyc(2, 1), release.clone(), cyc(3, 0), cyc(4, 0)];
        let t = tdh_clean(&h).unwrap();
        assert_eq!((t.value, t.held_at, t.last_reset), (0, Some(2), Some(ResetReason::ReleaseChangedOutput)));
        // Nor a rule-version change or a reporting gap.
        let mut h = vec![cyc(1, 0), cyc(2, 1), gap(3), gap(4), cyc(5, 0)];
        assert_eq!(tdh_clean(&h).unwrap().held_at, Some(2));
        if let CounterEvent::Cycle(c) = &mut h[4] {
            c.rule_version = "tdh-v1.5".into();
        }
        assert_eq!(tdh_clean(&h).unwrap().held_at, Some(2));
        // Nor the release that fixes a C: it releases only the C.
        let fix = CounterEvent::Release { changes_output: false, fixes_class_c: vec![1] };
        let mut both = cyc(1, 1);
        if let CounterEvent::Cycle(c) = &mut both {
            c.open_c = 1;
        }
        let h = vec![both, fix, cyc(2, 0)];
        assert_eq!(tdh_clean(&h).unwrap().held_at, Some(1));
        // The D resolved (its entry changes): the days count again.
        let h = vec![cyc(1, 0), cyc(2, 0), release, cyc(3, 0), cyc(4, 0)];
        assert_eq!(
            tdh_clean(&h).unwrap(),
            TdhClean { value: 2, held_at: None, last_reset: Some(ResetReason::ReleaseChangedOutput) }
        );
    }

    #[test]
    fn a_c_and_a_d_hold_until_each_is_cleared() {
        // A C at 2 and a D at 3: the fixing release clears the C only.
        let mut h = vec![cyc(1, 0), cyc(2, 0), cyc(3, 1), cyc(4, 0)];
        if let CounterEvent::Cycle(c) = &mut h[1] {
            c.open_c = 1;
        }
        assert_eq!(tdh_clean(&h).unwrap().held_at, Some(2));
        h.push(CounterEvent::Release { changes_output: false, fixes_class_c: vec![2] });
        h.push(cyc(5, 0));
        let t = tdh_clean(&h).unwrap();
        assert_eq!((t.value, t.held_at), (0, Some(3)));
    }

    #[test]
    fn gaps_and_rule_versions() {
        // One missing cycle holds nothing; two reset.
        let one = vec![cyc(1, 0), cyc(2, 0), gap(3), cyc(4, 0)];
        assert_eq!(tdh_clean(&one).unwrap().value, 3);
        let two = vec![cyc(1, 0), cyc(2, 0), gap(3), gap(4), cyc(5, 0)];
        let t = tdh_clean(&two).unwrap();
        assert_eq!(t.value, 1);
        assert_eq!(t.last_reset, Some(ResetReason::ReportingGap { last_reported: 2, next: 4 }));
        // A jump over two cycle days is a gap too.
        let jump = vec![cyc(1, 0), cyc(4, 0)];
        assert_eq!(tdh_clean(&jump).unwrap().value, 1);
        let skip_one = vec![cyc(1, 0), cyc(3, 0)];
        assert_eq!(tdh_clean(&skip_one).unwrap().value, 2);
        // A new rule version resets before its first cycle.
        let mut rv = vec![cyc(1, 0), cyc(2, 0)];
        rv.push(CounterEvent::Cycle(CycleOutcome {
            cycle_day: 3,
            committed: true,
            compared: true,
            open_c: 0,
            open_d: 0,
            rule_version: "tdh-v1.5".into(),
        }));
        assert_eq!(tdh_clean(&rv).unwrap().value, 1);
        // A release that changes output resets.
        let rel = vec![cyc(1, 0), CounterEvent::Release { changes_output: true, fixes_class_c: vec![] }, cyc(2, 0)];
        assert_eq!(tdh_clean(&rel).unwrap().value, 1);
        // Out of order.
        assert!(tdh_clean(&[cyc(2, 0), cyc(1, 0)]).is_err());
    }

    #[test]
    fn from_a_result() {
        let r = CompareResult::not_compared(9, crate::report::CompareStatus::PendingLive);
        let o = CycleOutcome::from_result(&r, true, "tdh-v1.4", 0);
        assert!(!o.compared);
        assert_eq!(tdh_clean(&[CounterEvent::Cycle(o)]).unwrap().value, 0);
    }
}
