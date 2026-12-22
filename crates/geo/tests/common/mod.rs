//! Shared test helpers: the fixture data directory, scratch directories,
//! fake address sources, local fake services ([`servers`]) and the canary
//! check. Every address written here is a documentation address (RFC 5737,
//! RFC 3849) or a special-purpose one.

#![allow(dead_code)]

pub mod servers;

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use geo::discovery::{AddressSource, Event, SourceError, SourceKind, ROUTER};
use geo::{Discovery, Family, SecretIp};

pub fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests").join("fixtures").join("data")
}

pub fn databases() -> geo::Databases {
    geo::Databases::open(fixtures()).expect("fixture data directory opens")
}

pub fn ip(text: &str) -> IpAddr {
    text.parse().unwrap()
}

pub fn secret(text: &str) -> SecretIp {
    SecretIp::new(ip(text))
}

/// A scratch directory, removed on drop.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(format!("geo-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }

    /// Copies every fixture file here.
    pub fn with_fixtures(name: &str) -> Scratch {
        let s = Scratch::new(name);
        for entry in std::fs::read_dir(fixtures()).unwrap() {
            let entry = entry.unwrap();
            std::fs::copy(entry.path(), s.0.join(entry.file_name())).unwrap();
        }
        s
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A source that gives a fixed answer and counts its calls.
pub struct Fake {
    name: String,
    operator: String,
    kind: SourceKind,
    family: Family,
    answer: Result<IpAddr, SourceError>,
    pub calls: Arc<AtomicUsize>,
}

impl Fake {
    pub fn new(name: &str, operator: &str, kind: SourceKind, answer: Result<&str, SourceError>) -> Fake {
        Fake::with_addr(name, operator, kind, answer.map(ip))
    }

    /// The same, with an address that is not written as text (the
    /// production-path test computes its public addresses).
    pub fn with_addr(name: &str, operator: &str, kind: SourceKind, answer: Result<IpAddr, SourceError>) -> Fake {
        let family = match &answer {
            Ok(IpAddr::V6(a)) if a.to_ipv4_mapped().is_none() => Family::V6,
            _ => Family::V4,
        };
        Fake {
            name: name.into(),
            operator: operator.into(),
            kind,
            family,
            answer,
            calls: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// A router source (operator "local router").
    pub fn router(name: &str, answer: Result<&str, SourceError>) -> Fake {
        Fake::new(name, ROUTER, SourceKind::Router, answer)
    }

    /// A STUN source run by `operator`.
    pub fn echo(name: &str, operator: &str, answer: Result<&str, SourceError>) -> Fake {
        Fake::new(name, operator, SourceKind::Stun, answer)
    }

    pub fn https(name: &str, operator: &str, answer: Result<&str, SourceError>) -> Fake {
        Fake::new(name, operator, SourceKind::Https, answer)
    }

    pub fn family(mut self, family: Family) -> Fake {
        self.family = family;
        self
    }

    pub fn boxed(self) -> Box<dyn AddressSource> {
        Box::new(self)
    }
}

impl AddressSource for Fake {
    fn name(&self) -> &str {
        &self.name
    }

    fn operator(&self) -> &str {
        &self.operator
    }

    fn kind(&self) -> SourceKind {
        self.kind
    }

    fn family(&self) -> Family {
        self.family
    }

    fn query(&self, _timeout: Duration) -> Result<SecretIp, SourceError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.answer.clone().map(SecretIp::new)
    }
}

/// Records events and sleeps.
#[derive(Clone, Default)]
pub struct Recorder {
    pub events: Arc<Mutex<Vec<Event>>>,
    pub sleeps: Arc<Mutex<Vec<Duration>>>,
}

impl Recorder {
    pub fn events(&self) -> Vec<Event> {
        self.events.lock().unwrap().clone()
    }

    pub fn sleeps(&self) -> Vec<Duration> {
        self.sleeps.lock().unwrap().clone()
    }

    /// The sources asked, in order.
    pub fn asked(&self) -> Vec<String> {
        self.events()
            .into_iter()
            .filter_map(|e| match e {
                Event::Asking { source, .. } => Some(source),
                _ => None,
            })
            .collect()
    }
}

/// A discovery with `sources` that never really sleeps and records
/// everything, using the production classifier.
pub fn production_discovery(seed: u64, sources: Vec<Box<dyn AddressSource>>) -> (Discovery, Recorder) {
    let rec = Recorder::default();
    let (events, sleeps) = (rec.events.clone(), rec.sleeps.clone());
    let d = sources
        .into_iter()
        .fold(Discovery::new(), Discovery::source)
        .seed(seed)
        .sleeper(move |d| sleeps.lock().unwrap().push(d))
        .observer(move |e| events.lock().unwrap().push(e.clone()));
    (d, rec)
}

/// The same, but accepting documentation addresses as public (the only
/// "public" addresses tests may write down).
pub fn discovery(seed: u64, sources: Vec<Box<dyn AddressSource>>) -> (Discovery, Recorder) {
    let (d, rec) = production_discovery(seed, sources);
    (d.accept_documentation_ranges_for_tests(), rec)
}

/// The canary addresses the exposure tests run through each path.
pub const CANARY_V4: &str = "203.0.113.77";
pub const CANARY_V6: &str = "2001:db8::77";

/// STUN's magic cookie (RFC 8489): XOR-MAPPED-ADDRESS carries the address
/// XORed with it (IPv6: with it and the transaction ID).
pub const STUN_COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A decimal byte list without spaces, as [`compact`] leaves `{:?}` of a
/// byte slice: "203,0,113,77".
fn decimal_list<T: std::fmt::Display>(items: &[T]) -> String {
    items.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",")
}

/// Every form of the canaries a formatter, a hex dump or a packet dump
/// might produce: the text and its prefixes; the address bytes and the
/// text's bytes in lower- and upper-case hex (padded or, as `{:x?}` prints
/// them, not) and as decimal byte lists; the address as an integer (either
/// byte order) in decimal and hex; and the address as STUN's
/// XOR-MAPPED-ADDRESS carries it (for IPv6, the first four bytes: the rest
/// is XORed with the random transaction ID). Decimal and unpadded lists are
/// written without spaces, as [`exposure`] compares them.
pub fn forbidden() -> Vec<String> {
    let v4: std::net::Ipv4Addr = CANARY_V4.parse().unwrap();
    let v6: std::net::Ipv6Addr = CANARY_V6.parse().unwrap();
    let o4 = v4.octets();
    let o6 = v6.octets();
    let xor4: Vec<u8> = o4.iter().zip(STUN_COOKIE).map(|(b, k)| b ^ k).collect();
    let xor6: Vec<u8> = o6[..4].iter().zip(STUN_COOKIE).map(|(b, k)| b ^ k).collect();
    let le4 = u32::from_le_bytes(o4);
    let text = [CANARY_V4, CANARY_V6, "203.0.113", "203.0.11", "2001:db8", "2001:0db8", "::ffff:203"];
    // The address bytes, the integers (both byte orders), the first
    // eight bytes of the text, and the XOR-mapped bytes.
    let hex = [
        hex_lower(&o4),
        format!("{:x}", u32::from(v4)),
        format!("{le4:x}"),
        format!("{:x}", u128::from(v6)),
        hex_lower(&CANARY_V4.as_bytes()[..8]),
        hex_lower(&CANARY_V6.as_bytes()[..8]),
        hex_lower(&xor4),
        hex_lower(&xor6),
    ];
    let decimal = [
        u32::from(v4).to_string(),
        le4.to_string(),
        u32::from_be_bytes([xor4[0], xor4[1], xor4[2], xor4[3]]).to_string(),
        decimal_list(&o4),
        decimal_list(&o6),
        decimal_list(&o6[..4]),
        decimal_list(&v6.segments()),
        decimal_list(&v6.segments()[..2]),
        decimal_list(&CANARY_V4.as_bytes()[..8]),
        decimal_list(&CANARY_V6.as_bytes()[..8]),
        decimal_list(&xor4),
        decimal_list(&xor6),
    ];
    // `{:x?}` pads nothing: [cb, 0, 71, 4d].
    let unpadded = [
        o4.iter().map(|b| format!("{b:x}")).collect::<Vec<_>>().join(","),
        xor4.iter().map(|b| format!("{b:x}")).collect::<Vec<_>>().join(","),
        o6[..4].iter().map(|b| format!("{b:x}")).collect::<Vec<_>>().join(","),
        xor6.iter().map(|b| format!("{b:x}")).collect::<Vec<_>>().join(","),
        v6.segments()[..2].iter().map(|s| format!("{s:x}")).collect::<Vec<_>>().join(","),
    ];
    let mut out: Vec<String> = text.iter().map(|t| t.to_string()).collect();
    out.extend(hex.iter().chain(&unpadded).map(|h| h.to_ascii_uppercase()));
    out.extend(hex);
    out.extend(unpadded);
    out.extend(decimal);
    out.sort();
    out.dedup();
    out
}

/// `text` with every space removed, so a hex dump split into groups
/// ("3230 332e ...") and a `{:?}` byte list ("[203, 0, ...]") are found
/// too.
fn squeezed(text: &str) -> String {
    text.chars().filter(|c| !c.is_whitespace()).collect()
}

/// `text` without spaces, separators, brackets or `0x` prefixes, so a hex
/// byte list in any notation ("[0xCB, 0x00, ...]", "cb:00:71:4d") reads
/// as one run of hex.
fn compact(text: &str) -> String {
    let squeezed = squeezed(text).replace("0x", "").replace("0X", "");
    squeezed.chars().filter(|c| !matches!(c, ',' | ';' | ':' | '-' | '[' | ']' | '(' | ')' | '{' | '}')).collect()
}

/// The first form of the canaries `text` contains, if any.
pub fn exposure(text: &str) -> Option<String> {
    let (squeezed, compact) = (squeezed(text), compact(text));
    forbidden().into_iter().find(|f| text.contains(f) || squeezed.contains(f) || compact.contains(f))
}

pub fn assert_clean(what: &str, text: &str) {
    if let Some(f) = exposure(text) {
        panic!("{what} exposes the address as {f:?}: {text}");
    }
}
