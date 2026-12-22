//! The heap's freed memory given back to the system.
//!
//! glibc gives memory back only from the top of a heap. What the daily
//! computation frees below an allocation that outlives it (the next cycle's
//! weights, the day's lists, peer buffers) stays resident until
//! `malloc_trim`, and nothing called it: our sentries kept 0.2-0.4 GB more
//! after each night's computation. On Linux with glibc a thread calls
//! `malloc_trim(0)` every [`EVERY`], and every [`TRIMS_PER_LINE`] calls (an
//! hour) logs one line: the resident size before and after the hour's last
//! call, what the hour's calls gave back, and the heap's bytes in use and
//! free, by `mallinfo2`. Elsewhere it does nothing.
//!
//! `malloc_trim` holds each arena's lock while it runs. The calls to glibc
//! are in this module's `sys`, the only place they are made.

// Elsewhere only the tests read the line's parts.
#![cfg_attr(not(all(target_os = "linux", target_env = "gnu")), allow(dead_code))]

use std::time::Duration;

/// How often the heap is trimmed.
pub const EVERY: Duration = Duration::from_secs(10 * 60);

/// Trims per log line: one line an hour.
pub const TRIMS_PER_LINE: u32 = 6;

/// Starts the thread, once per process. A no-op where glibc isn't the
/// allocator.
pub fn start() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        static STARTED: std::sync::Once = std::sync::Once::new();
        STARTED.call_once(|| {
            let spawned = std::thread::Builder::new().name("validator-heap-trim".into()).spawn(|| {
                let mut hour = Hour::default();
                loop {
                    std::thread::sleep(EVERY);
                    hour.add(sys::trim());
                    if hour.trims >= TRIMS_PER_LINE {
                        tracing::info!("{}", hour.line(sys::heap()));
                        hour = Hour::default();
                    }
                }
            });
            if let Err(e) = spawned {
                tracing::warn!("the heap's freed memory is not given back in this run: {e}");
            }
        });
    }
}

/// Gives the heap's freed memory back after a computation
/// (`node::Node::set_after_compute`, on the compute lane), with one line. A
/// new validator works out the days since its history back to back, seconds
/// apart, and each computation frees what it built (the input, both
/// programs' working data) below the records it keeps. glibc keeps freed
/// memory resident until a trim (an rc.25 Arm node's hourly lines on 22 Nov:
/// 0.8 and 1.3 GB given back an hour), and the thread's trim comes every 10
/// minutes: a catch-up of days 11 s apart had none in between (an rc.24
/// machine of 3.8 GB, which had no trim at all, was killed for want of
/// memory on its eighth day). Elsewhere it does nothing.
pub fn after_compute() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    {
        let t = sys::trim();
        if let (Some(before), Some(after)) = (t.before, t.after) {
            tracing::info!(
                "memory: resident {} MB after the day's computation, {} MB after the heap trim",
                before / 1_000_000,
                after / 1_000_000
            );
        }
    }
}

/// One `malloc_trim` call: the process's resident bytes before and after,
/// `None` where they couldn't be read.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Trim {
    pub before: Option<u64>,
    pub after: Option<u64>,
}

/// The heap by `mallinfo2`, summed over glibc's arenas, in bytes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Heap {
    /// Allocated and not freed (`uordblks` + `hblkhd`).
    pub in_use: u64,
    /// Freed and kept by glibc for later allocations (`fordblks`), whether
    /// resident or given back by a trim.
    pub free: u64,
    /// Taken from the system (`arena` + `hblkhd`): a trim leaves it as it
    /// is, as it gives back pages and keeps the address space.
    pub from_system: u64,
}

/// The trims since the last line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Hour {
    pub trims: u32,
    /// The resident bytes the trims gave back, summed.
    pub freed: u64,
    /// The last trim.
    pub last: Trim,
}

impl Hour {
    pub fn add(&mut self, t: Trim) {
        self.trims += 1;
        if let (Some(b), Some(a)) = (t.before, t.after) {
            self.freed = self.freed.saturating_add(b.saturating_sub(a));
        }
        self.last = t;
    }

    /// The hour's log line.
    pub fn line(&self, heap: Heap) -> String {
        let mb = |b: Option<u64>| b.map_or_else(|| "?".to_string(), |b| (b / 1_000_000).to_string());
        format!(
            "memory: resident {} MB before the heap trim, {} MB after; {} trims gave back {} MB this hour; the heap \
             has {} MB in use and {} MB free, of {} MB taken from the system",
            mb(self.last.before),
            mb(self.last.after),
            self.trims,
            self.freed / 1_000_000,
            heap.in_use / 1_000_000,
            heap.free / 1_000_000,
            heap.from_system / 1_000_000,
        )
    }
}

/// The process's resident bytes (`VmRSS` in /proc/self/status).
fn resident() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let kb: u64 = s.lines().find_map(|l| l.strip_prefix("VmRSS:"))?.trim().strip_suffix("kB")?.trim().parse().ok()?;
    kb.checked_mul(1024)
}

#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[allow(unsafe_code)]
mod sys {
    use super::{resident, Heap, Trim};

    /// One `malloc_trim(0)`, with the resident size before and after.
    pub fn trim() -> Trim {
        let before = resident();
        // SAFETY: malloc_trim takes a size and touches only glibc's own
        // free lists, under each arena's lock; any thread may call it.
        unsafe { libc::malloc_trim(0) };
        Trim { before, after: resident() }
    }

    /// The heap by `mallinfo2` (glibc 2.33; releases need 2.35).
    pub fn heap() -> Heap {
        // SAFETY: mallinfo2 takes no argument and returns a plain struct
        // of counters, summed under each arena's lock.
        let m = unsafe { libc::mallinfo2() };
        let n = |v: libc::size_t| v as u64;
        Heap {
            in_use: n(m.uordblks).saturating_add(n(m.hblkhd)),
            free: n(m.fordblks),
            from_system: n(m.arena).saturating_add(n(m.hblkhd)),
        }
    }
}

/// The real computation, days worked out back to back: a measurement, run
/// by hand.
#[cfg(all(test, target_os = "linux", target_env = "gnu"))]
mod catch_up;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_line_says_the_last_trim_and_what_the_hour_gave_back() {
        let mut h = Hour::default();
        h.add(Trim { before: Some(900_000_000), after: Some(700_000_000) });
        h.add(Trim { before: None, after: Some(1) });
        h.add(Trim { before: Some(810_000_000), after: Some(750_000_000) });
        assert_eq!((h.trims, h.freed), (3, 260_000_000));
        assert_eq!(
            h.line(Heap { in_use: 420_000_000, free: 220_000_000, from_system: 640_000_000 }),
            "memory: resident 810 MB before the heap trim, 750 MB after; 3 trims gave back 260 MB this hour; the \
             heap has 420 MB in use and 220 MB free, of 640 MB taken from the system"
        );
        // A size that couldn't be read is said so, never as 0.
        h.add(Trim { before: None, after: None });
        assert!(h.line(Heap::default()).starts_with("memory: resident ? MB before the heap trim, ? MB after;"));
        // A trim during which the process grew gives back nothing.
        let mut g = Hour::default();
        g.add(Trim { before: Some(5), after: Some(9) });
        assert_eq!(g.freed, 0);
    }

    /// Freed chunks below a live allocation stay resident until the trim
    /// gives them back. The process's resident size is shared with the
    /// tests running beside this one, so a try that another test's
    /// allocations hid is made again, up to three times.
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    #[test]
    fn a_trim_gives_back_what_was_freed_below_a_live_allocation() {
        const MB: u64 = 1_000_000;
        let try_once = || {
            std::thread::spawn(|| {
                // About 200 MB in boxes of 1,000 bytes, written so their
                // pages are resident, then one later box that stays.
                let boxes: Vec<Box<[u8]>> =
                    (0..200_000).map(|i| vec![(i % 251) as u8 + 1; 1_000].into_boxed_slice()).collect();
                let keep = std::hint::black_box(vec![7u8; 1_000].into_boxed_slice());
                drop(boxes);
                let t = sys::trim();
                std::hint::black_box(&keep);
                (t.before.unwrap(), t.after.unwrap())
            })
            .join()
            .unwrap()
        };
        let gave_back = |&(before, after): &(u64, u64)| before.saturating_sub(after) >= 150 * MB;
        let mut tries = vec![try_once()];
        while tries.len() < 3 && !tries.iter().any(gave_back) {
            tries.push(try_once());
        }
        assert!(tries.iter().any(gave_back), "resident before and after each trim: {tries:?}");
        let heap = sys::heap();
        assert!(heap.from_system >= heap.in_use && heap.in_use > 0, "{heap:?}");
    }
}
