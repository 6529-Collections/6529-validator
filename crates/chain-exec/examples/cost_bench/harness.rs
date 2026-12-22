//! Arguments, timing and the machine record.

use std::hint::black_box;
use std::time::Instant;

use serde_json::{json, Value as Json};

use crate::alloc;

pub struct Args {
    pub records: u64,
    pub reps: usize,
    pub json: Option<String>,
    pub affinity: Option<usize>,
    /// Run only the cases whose name holds one of these.
    pub only: Vec<String>,
    /// The state sizes of the `readcost` cases.
    pub read_sizes: Vec<u64>,
}

impl Args {
    pub fn parse() -> Args {
        let mut a = Args {
            records: 1_000_000,
            reps: 9,
            json: None,
            affinity: None,
            only: Vec::new(),
            read_sizes: vec![1_000_000],
        };
        let mut it = std::env::args().skip(1);
        while let Some(k) = it.next() {
            let mut v = || it.next().unwrap_or_else(|| panic!("{k} takes a value"));
            match k.as_str() {
                "--records" => a.records = v().parse().expect("--records N"),
                "--reps" => a.reps = v().parse().expect("--reps N"),
                "--json" => a.json = Some(v()),
                "--affinity" => {
                    let s = v();
                    let s = s.trim_start_matches("0x");
                    a.affinity = Some(usize::from_str_radix(s, 16).expect("--affinity MASK, in hex"));
                }
                "--only" => a.only.push(v()),
                "--read-sizes" => {
                    a.read_sizes = v().split(',').map(|x| x.trim().parse().expect("--read-sizes N,N,...")).collect()
                }
                "--quick" => {
                    a.records = 100_000;
                    a.reps = 3;
                }
                "--help" | "-h" => {
                    println!(
                        "cost_bench [--records N] [--reps N] [--json PATH|-] [--affinity HEXMASK] [--only NAME]... [--read-sizes N,N,...] [--quick]"
                    );
                    std::process::exit(0);
                }
                other => panic!("unknown argument {other}"),
            }
        }
        assert!(a.reps >= 1, "--reps at least 1");
        a
    }

    pub fn wants(&self, name: &str) -> bool {
        self.only.is_empty() || self.only.iter().any(|o| name.contains(o.as_str()))
    }
}

/// Run times in ns, and the peak heap of the runs.
#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub ns: Vec<u64>,
    pub peak_bytes: usize,
}

impl Stats {
    fn sorted(&self) -> Vec<u64> {
        let mut v = self.ns.clone();
        v.sort_unstable();
        v
    }

    pub fn median(&self) -> u64 {
        let v = self.sorted();
        if v.is_empty() {
            return 0;
        }
        v[v.len() / 2]
    }

    pub fn worst(&self) -> u64 {
        self.ns.iter().copied().max().unwrap_or(0)
    }

    pub fn best(&self) -> u64 {
        self.ns.iter().copied().min().unwrap_or(0)
    }

    /// The run at fraction `q` of the sorted runs (0.25, 0.75).
    pub fn quantile(&self, q: f64) -> u64 {
        let v = self.sorted();
        if v.is_empty() {
            return 0;
        }
        v[((v.len() - 1) as f64 * q).round() as usize]
    }

    pub fn json(&self) -> Json {
        json!({
            "medianNs": self.median(),
            "worstNs": self.worst(),
            "bestNs": self.best(),
            "p25Ns": self.quantile(0.25),
            "p75Ns": self.quantile(0.75),
            "runs": self.ns.len(),
            "allNs": self.ns,
            "peakHeapBytes": self.peak_bytes,
        })
    }
}

/// `f` once to warm up, then `reps` timed runs. Returns the runs' times
/// and peak heap, and the last run's result.
pub fn time<T>(reps: usize, mut f: impl FnMut() -> T) -> (Stats, T) {
    black_box(f());
    let mut st = Stats::default();
    let mut last = None;
    for _ in 0..reps {
        let base = alloc::mark();
        let t = Instant::now();
        let out = black_box(f());
        let ns = t.elapsed().as_nanos() as u64;
        st.peak_bytes = st.peak_bytes.max(alloc::peak_since(base));
        st.ns.push(ns);
        last = Some(out);
    }
    (st, last.expect("at least one run"))
}

pub fn us(ns: u64) -> f64 {
    ns as f64 / 1_000.0
}

pub fn ms(ns: u64) -> f64 {
    ns as f64 / 1_000_000.0
}

/// A run's reads, by whether the state held the key: what a recorder saw
/// it read, classified against the state it ran on.
#[derive(Clone, Copy, Debug, Default)]
pub struct Reads {
    pub present: u64,
    pub absent: u64,
}

impl Reads {
    pub fn of<V: chain_state::state::StateView + ?Sized>(
        view: &V,
        keys: &std::collections::BTreeSet<Vec<u8>>,
    ) -> Reads {
        let mut r = Reads::default();
        for k in keys {
            if view.get(k).expect("a read of the base state").is_some() {
                r.present += 1;
            } else {
                r.absent += 1;
            }
        }
        r
    }

    /// The RU they come to at rule set `rules`' read prices (5.4).
    pub fn ru(&self, rules: &chain_tx::rules::Rules) -> u64 {
        let p = rules.prices();
        self.present * p.read() + self.absent * p.absent()
    }
}

/// The process's peak resident memory, in bytes, where the platform gives
/// it: Linux's VmHWM (`/proc/self/status`). None elsewhere.
pub fn peak_resident_bytes() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kb: u64 = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kb * 1024)
}

/// ns per RU, 0 for no RU.
pub fn per_ru(ns: u64, ru: u64) -> f64 {
    if ru == 0 {
        0.0
    } else {
        ns as f64 / ru as f64
    }
}

/// What the bench knows of the machine it ran on.
pub fn machine() -> Json {
    let env = |k: &str| std::env::var(k).ok();
    let m = json!({
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "logicalCpus": std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0),
        "processorIdentifier": env("PROCESSOR_IDENTIFIER"),
        "heldHeapBytesAtStart": alloc::held(),
    });
    #[cfg(windows)]
    let m = with_windows_cpu(m);
    #[cfg(target_os = "linux")]
    let m = with_linux_cpu(m);
    m
}

/// The processor's model name and current clock from /proc/cpuinfo, and
/// its core count: the CPU alone, no name of the machine.
#[cfg(target_os = "linux")]
fn with_linux_cpu(mut m: Json) -> Json {
    let text = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
    let field = |k: &str| {
        text.lines().find(|l| l.starts_with(k)).and_then(|l| l.split(':').nth(1)).map(|v| v.trim().to_string())
    };
    m["cpuName"] = json!(field("model name"));
    m["cpuMhzNow"] = json!(field("cpu MHz"));
    m["cpuCores"] = json!(field("cpu cores"));
    m
}

/// The processor's name and registry clock, which only Windows reports
/// this way.
#[cfg(windows)]
fn with_windows_cpu(mut m: Json) -> Json {
    let reg = |v: &str| -> Option<String> {
        let out = std::process::Command::new("reg")
            .args(["query", r"HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0", "/v", v])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let line = text.lines().find(|l| l.contains(v))?;
        Some(line.split_whitespace().skip(2).collect::<Vec<_>>().join(" "))
    };
    m["cpuName"] = json!(reg("ProcessorNameString"));
    m["cpuMhzRegistry"] = json!(reg("~MHz")
        .and_then(|h| { u64::from_str_radix(h.trim_start_matches("0x"), 16).ok().or_else(|| h.parse().ok()) }));
    m
}

/// Pins the process to the logical CPUs in `mask`. Windows only; elsewhere
/// it reports false and the caller pins with `taskset`.
#[cfg(windows)]
pub fn set_affinity(mask: usize) -> bool {
    #[link(name = "kernel32")]
    extern "system" {
        fn GetCurrentProcess() -> *mut core::ffi::c_void;
        fn SetProcessAffinityMask(process: *mut core::ffi::c_void, mask: usize) -> i32;
    }
    // SAFETY: GetCurrentProcess returns a pseudo-handle that needs no
    // closing; SetProcessAffinityMask reads only its two arguments.
    unsafe { SetProcessAffinityMask(GetCurrentProcess(), mask) != 0 }
}

#[cfg(not(windows))]
pub fn set_affinity(_mask: usize) -> bool {
    false
}
