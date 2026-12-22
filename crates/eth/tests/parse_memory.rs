//! The memory `rpc::parse_answer` takes, measured by a counting allocator
//! (security review M8). Its own test binary: the allocator counts every
//! allocation of the process, so nothing else runs beside these tests.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::Mutex;

struct Counting;
static CUR: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

// SAFETY: every call is forwarded to the system allocator unchanged; the
// counters only observe sizes.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        let p = System.alloc(l);
        let c = CUR.fetch_add(l.size(), SeqCst) + l.size();
        PEAK.fetch_max(c, SeqCst);
        p
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        System.dealloc(p, l);
        CUR.fetch_sub(l.size(), SeqCst);
    }
    unsafe fn realloc(&self, p: *mut u8, l: Layout, n: usize) -> *mut u8 {
        let q = System.realloc(p, l, n);
        if n > l.size() {
            let c = CUR.fetch_add(n - l.size(), SeqCst) + n - l.size();
            PEAK.fetch_max(c, SeqCst);
        } else {
            CUR.fetch_sub(l.size() - n, SeqCst);
        }
        q
    }
}

#[global_allocator]
static A: Counting = Counting;

/// The tests run one at a time: the counters are the process's.
static ONE: Mutex<()> = Mutex::new(());

/// The peak heap `f` adds, and its result.
fn peak_of<T>(f: impl FnOnce() -> T) -> (usize, T) {
    let base = CUR.load(SeqCst);
    PEAK.store(base, SeqCst);
    let out = f();
    (PEAK.load(SeqCst).saturating_sub(base), out)
}

/// The PoC `value_parse_amplifies_32x`: 8 Mi zeros in a JSON-RPC answer
/// (16 MiB) took more than 20 times their size as a `Value`, and the
/// result was copied once more. Now the check pass refuses them, keeping
/// nothing: the peak stays a small fraction of the body.
#[test]
fn a_dense_answer_is_refused_without_building_it() {
    let _one = ONE.lock().unwrap_or_else(|p| p.into_inner());
    let n = 8 << 20;
    let mut body = Vec::with_capacity(2 * n + 64);
    body.extend_from_slice(br#"{"jsonrpc":"2.0","id":1,"result":["#);
    for i in 0..n {
        if i > 0 {
            body.push(b',');
        }
        body.push(b'0');
    }
    body.extend_from_slice(b"]}");
    let (peak, result) = peak_of(|| eth::rpc::parse_answer(&body));
    let e = result.unwrap_err();
    assert!(e.is_data() && e.to_string().contains("too much memory"), "{e}");
    eprintln!("dense: body {} bytes, peak {peak} bytes", body.len());
    assert!(peak < body.len() / 8, "peak {peak} for a body of {}", body.len());
}

/// Dense shapes of every kind: refused, with a small peak.
#[test]
fn dense_shapes_of_every_kind_are_refused_cheaply() {
    let _one = ONE.lock().unwrap_or_else(|p| p.into_inner());
    let n = 1 << 20;
    for inner in ["[]", "{}", "\"\"", "null", "[[],[]]"] {
        let body = format!(r#"{{"result":[{}]}}"#, vec![inner; n].join(",")).into_bytes();
        let (peak, result) = peak_of(|| eth::rpc::parse_answer(&body));
        assert!(result.is_err(), "{inner}");
        assert!(peak < body.len() / 4, "{inner}: peak {peak} for a body of {}", body.len());
    }
    // An object with a million members: the check keeps their names only
    // until the budget runs out.
    let members: Vec<String> = (0..n).map(|i| format!("\"m{i}\":0")).collect();
    let body = format!("{{{}}}", members.join(",")).into_bytes();
    let (peak, result) = peak_of(|| eth::rpc::parse_answer(&body));
    assert!(result.is_err());
    assert!(peak as u64 <= eth::rpc::parse_budget(body.len()), "members: peak {peak}, body {}", body.len());
}

/// Real answers, made large: every recorded block's receipts in one batch
/// answer, many times over (about 30 MB). Parsed, they take less than the
/// budget the check allows, which they pass.
#[test]
fn honest_answers_parse_within_the_budget() {
    let _one = ONE.lock().unwrap_or_else(|p| p.into_inner());
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let mut items = Vec::new();
    for f in ["block-19185167", "block-26066231", "block-26192078", "block-26193736"] {
        let text = std::fs::read(dir.join(format!("{f}.json"))).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&text).unwrap();
        for part in ["receipts", "block", "header"] {
            items.push(serde_json::to_string(&v[part]).unwrap());
        }
    }
    let mut body = String::from("[");
    let mut id = 0;
    while body.len() < 30 << 20 {
        for item in &items {
            if id > 0 {
                body.push(',');
            }
            body.push_str(&format!(r#"{{"jsonrpc":"2.0","id":{id},"result":{item}}}"#));
            id += 1;
        }
    }
    body.push(']');
    let body = body.into_bytes();
    drop(items);
    let (peak, result) = peak_of(|| eth::rpc::parse_answer(&body));
    let v = result.unwrap();
    assert_eq!(v.as_array().unwrap().len(), id);
    drop(v);
    let ratio = peak as f64 / body.len() as f64;
    eprintln!("honest: body {} bytes, peak {peak} bytes ({ratio:.2}x)", body.len());
    assert!((peak as u64) < eth::rpc::parse_budget(body.len()), "{ratio:.2}x");
}
