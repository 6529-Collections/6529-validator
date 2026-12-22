//! B82: how far a scan of Ethereum blocks has got, for the status
//! (`DataView::blocks`): the blocks read and the blocks to read, counted
//! from where this pass started, and the time left at the rate measured
//! over the last few minutes. A joining node reads every block since the
//! agreed history before it rebuilds the agreed day; that step sat at 90%
//! for about 30 minutes with no sign of progress.
//!
//! B101: before it reads a block, the scan links every header from the
//! finalized anchor down to the first block of the pass, and the count of
//! blocks read stood at 0 for 7 to 13 minutes on rc.6's live joiners; the
//! first time left, measured from the start of the pass, was then two hours
//! for twenty minutes of work. The headers linked are counted while that
//! runs, and no time left is said then: the rate of reading blocks is not
//! known yet. The rate is measured from the first block read, over the
//! blocks read since, and the time left counts down between two reads; a
//! read that comes much later than the reads before it slows the rate.
//!
//! The data source says only where its scan is (blocks done of blocks to
//! do, counted from the history's first block; headers linked of headers to
//! link); the node keeps the pass's start and the samples here, in
//! [`crate::core::Core::blocks`], and the API's cache builder feeds it.

use node_api::status::BlocksView;
use std::collections::VecDeque;
use std::time::{Duration, Instant};

/// The rate is measured over this much of the latest samples.
pub const RATE_WINDOW: Duration = Duration::from_secs(300);
/// No time left is said before the samples span this long.
pub const RATE_MIN_SPAN: Duration = Duration::from_secs(10);
/// A read later than this many times the mean gap between the reads before
/// it is a stall: the time since the last read counts in the rate.
pub const STALL_GAPS: u32 = 2;

/// The measuring state of one pass of a block scan.
#[derive(Clone, Debug, Default)]
pub struct BlockMeter {
    /// The first `done` seen in this pass.
    base: Option<u64>,
    /// `(when, done)`: the first sample once blocks are read, then each
    /// time `done` moved; the samples of the last [`RATE_WINDOW`] and the
    /// one before them.
    samples: VecDeque<(Instant, u64)>,
}

impl BlockMeter {
    /// Takes the data source's scan at `at` (`(done, total)`, `None` when
    /// no scan runs) and, while the scan links headers before it reads a
    /// block, its `headers` (linked, to link); says where the pass is. A
    /// pass ends when the scan does; a `done` below the last one seen
    /// starts a new pass.
    pub fn observe(
        &mut self,
        scan: Option<(u64, u64)>,
        headers: Option<(u64, u64)>,
        at: Instant,
    ) -> Option<BlocksView> {
        let Some((done, total)) = scan else {
            *self = BlockMeter::default();
            return None;
        };
        if self.samples.back().is_some_and(|(_, d)| done < *d) {
            *self = BlockMeter::default();
        }
        let base = *self.base.get_or_insert(done);
        let view = |eta_secs| BlocksView {
            read: done - base,
            total: total.saturating_sub(base),
            eta_secs,
            headers: headers.map(|(h, _)| h),
        };
        if headers.is_some() {
            // Linking: nothing read yet, and no rate to tell the time by.
            self.samples.clear();
            return Some(view(None));
        }
        if self.samples.back().is_none_or(|(_, d)| *d != done) {
            self.samples.push_back((at, done));
        }
        while self.samples.get(1).is_some_and(|(t, _)| *t + RATE_WINDOW <= at) {
            self.samples.pop_front();
        }
        Some(view(self.eta(done, total, at)))
    }

    /// The time left, from the reads sampled: `None` until two samples a
    /// read apart span [`RATE_MIN_SPAN`].
    fn eta(&self, done: u64, total: u64, at: Instant) -> Option<u64> {
        let (&(first_t, first_d), &(last_t, last_d)) = (self.samples.front()?, self.samples.back()?);
        let reads = self.samples.len() - 1;
        let span = last_t.saturating_duration_since(first_t);
        if reads == 0 || span < RATE_MIN_SPAN || last_d <= first_d {
            return None;
        }
        let left = u128::from(total.saturating_sub(done));
        let read = u128::from(last_d - first_d);
        let since = at.saturating_duration_since(last_t);
        let gap = span / u32::try_from(reads).unwrap_or(u32::MAX);
        let secs = if since > gap * STALL_GAPS {
            // A stall: the time since the last read counts.
            left * at.saturating_duration_since(first_t).as_millis() / read / 1000
        } else {
            // On pace: the time left at the rate between the reads, less
            // the time since the last one.
            (left * span.as_millis() / read).saturating_sub(since.as_millis()) / 1000
        };
        Some(u64::try_from(secs).unwrap_or(u64::MAX))
    }
}

/// B145: when the join's stage began in this run, and when its count last
/// moved, for the status (`DataView::stage_since_unix`, `moved_unix`), so a
/// page says the work is alive even where it has no count ("last one 2 s
/// ago", "for 3 min"). Testers watched "0 of 11,345" for ten minutes with
/// nothing to say the node was still at it.
#[derive(Clone, Debug, Default)]
pub struct StageClock {
    /// The stage, as last seen.
    stage: Option<&'static str>,
    /// When it began, protocol time.
    since: u64,
    /// The counts last seen.
    counts: Vec<u64>,
    /// When they last moved, protocol time; the stage's start before that.
    moved: u64,
}

impl StageClock {
    /// Takes the history's `stage` (`None` once it is held) and its counts
    /// at protocol `now` (blocks read, headers read, history leaves
    /// downloaded, the join's per mille: any that moves); says when the
    /// stage began and when a count last moved.
    pub fn observe(&mut self, stage: Option<&'static str>, counts: &[u64], now: u64) -> Option<(u64, u64)> {
        let Some(stage) = stage else {
            *self = StageClock::default();
            return None;
        };
        if self.stage != Some(stage) {
            *self = StageClock { stage: Some(stage), since: now, counts: counts.to_vec(), moved: now };
        } else if self.counts != counts {
            self.counts = counts.to_vec();
            self.moved = now;
        }
        Some((self.since, self.moved))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// B145: a stage's start, then each time a count moves; a new stage
    /// starts the clock again, and none once the history is held.
    #[test]
    fn the_stage_clock_says_when_the_work_last_moved() {
        let mut c = StageClock::default();
        assert_eq!(c.observe(Some("BLOCKS"), &[0, 0], 100), Some((100, 100)));
        assert_eq!(c.observe(Some("BLOCKS"), &[0, 0], 160), Some((100, 100)), "nothing moved");
        assert_eq!(c.observe(Some("BLOCKS"), &[4, 0], 161), Some((100, 161)));
        assert_eq!(c.observe(Some("BLOCKS"), &[4, 0], 190), Some((100, 161)));
        assert_eq!(c.observe(Some("REBUILDING"), &[4, 0], 200), Some((200, 200)), "a new stage");
        assert_eq!(c.observe(None, &[], 210), None, "held");
        assert_eq!(c.observe(Some("REBUILDING"), &[4, 0], 220), Some((220, 220)));
    }

    fn v(read: u64, total: u64, eta_secs: Option<u64>) -> BlocksView {
        BlocksView { read, total, eta_secs, headers: None }
    }

    /// The rate over the last minutes and the time left at it, from where
    /// the pass started: nothing said before 10 s of reads.
    #[test]
    fn the_time_left_comes_from_the_rate_over_the_last_minutes() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut m = BlockMeter::default();
        // The pass starts at block 1,000,000 of the history; 96,000 to read.
        let start = 1_000_000;
        let v0 = m.observe(Some((start, start + 96_000)), None, at(0)).unwrap();
        assert_eq!(v0, v(0, 96_000, None), "the base is the first sample");
        let v1 = m.observe(Some((start + 400, start + 96_000)), None, at(5)).unwrap();
        assert_eq!((v1.read, v1.eta_secs), (400, None), "5 s of samples are too few");
        // 50 blocks a second: 1,000 in 20 s, 95,000 left, 1,900 s.
        let v2 = m.observe(Some((start + 1_000, start + 96_000)), None, at(20)).unwrap();
        assert_eq!(v2, v(1_000, 96_000, Some(1_900)));
        // It counts down between two reads.
        let v3 = m.observe(Some((start + 1_000, start + 96_000)), None, at(25)).unwrap();
        assert_eq!(v3.eta_secs, Some(1_895));
        // The newest final block moves on: the total grows.
        let v4 = m.observe(Some((start + 2_000, start + 96_010)), None, at(40)).unwrap();
        assert_eq!(v4, v(2_000, 96_010, Some(1_880)));
        // A stall counts: no block for 40 s, twice the gap between reads,
        // halves the rate.
        let v5 = m.observe(Some((start + 2_000, start + 96_010)), None, at(80)).unwrap();
        assert_eq!(v5.eta_secs, Some(3_760));
        // Ten minutes on at 100 blocks a second, the window holds only the
        // last five: the old, slower samples no longer count.
        for s in (90..=690).step_by(10) {
            m.observe(Some((start + 2_000 + (s - 80) * 100, start + 200_000)), None, at(s));
        }
        let v6 = m.observe(Some((start + 63_000, start + 200_000)), None, at(690)).unwrap();
        assert_eq!(v6.read, 63_000);
        assert_eq!(v6.eta_secs, Some(1_370), "137,000 left at 100 a second");
    }

    /// A pass ends with its scan; a new one counts from its own start.
    #[test]
    fn a_new_pass_counts_from_its_own_start() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut m = BlockMeter::default();
        m.observe(Some((500, 1_500)), None, at(0));
        assert_eq!(m.observe(Some((900, 1_500)), None, at(30)).map(|v| v.read), Some(400));
        assert_eq!(m.observe(None, None, at(31)), None, "the scan ended");
        let v1 = m.observe(Some((1_400, 2_000)), None, at(40)).unwrap();
        assert_eq!(v1, v(0, 600, None), "a new base");
        // A scan that starts again lower is a new pass too.
        m.observe(Some((1_600, 2_000)), None, at(60));
        let v2 = m.observe(Some((100, 2_000)), None, at(61)).unwrap();
        assert_eq!(v2, v(0, 1_900, None));
    }

    /// B101, the rc.6 home joiner: 10,419 blocks to read; the headers took
    /// 13 minutes, then each 1,000 blocks about two minutes. The headers
    /// are counted while they are linked, with no time left; the time left
    /// comes from the reads alone (it said 7,233 s at the first thousand,
    /// for about 1,200 s of work).
    #[test]
    fn the_headers_are_counted_and_their_time_is_not_a_rate() {
        let t0 = Instant::now();
        let at = |s: u64| t0 + Duration::from_secs(s);
        let mut m = BlockMeter::default();
        let (start, total) = (5_000_000, 5_010_419);
        for (s, h) in [(0, 0), (60, 800), (400, 5_600), (780, 10_419)] {
            let got = m.observe(Some((start, total)), Some((h, 10_419)), at(s)).unwrap();
            assert_eq!(got, BlocksView { read: 0, total: 10_419, eta_secs: None, headers: Some(h) });
        }
        // The headers are linked; blocks are read from here.
        assert_eq!(m.observe(Some((start, total)), None, at(790)).unwrap().eta_secs, None);
        let first = m.observe(Some((start + 1_000, total)), None, at(910)).unwrap();
        assert_eq!(first.read, 1_000);
        // 1,000 in 120 s: 9,419 left, 1,130 s; not 7,233.
        assert_eq!(first.eta_secs, Some(1_130));
        let next = m.observe(Some((start + 2_000, total)), None, at(1_030)).unwrap();
        assert_eq!(next.eta_secs, Some(1_010));
    }
}
