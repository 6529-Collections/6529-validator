//! No log record ever carries the address.
//!
//! A capturing logger is installed at trace level for every target, then
//! every real source (STUN, DNS whoami, NAT-PMP, UPnP IGD and, with the
//! `system` feature, the HTTPS echo) asks a local fake service that answers
//! with the canary address, and a full discovery and lookup runs on top.
//! Every record any crate logged (rustls's handshake logs among them: the
//! tests turn rustls's logging feature on) is searched for the canary in
//! every common form, hex dumps included.
//!
//! The ureq client used before for the HTTPS echo failed this: ureq-proto
//! logs each response's raw bytes at trace level, so the body, which is the
//! address, appeared in the log as a hex and ASCII dump.
//!
//! The forms searched for are in `common::forbidden`: text, lower- and
//! upper-case hex, decimal byte lists, and STUN's XOR-mapped encoding.
//! `every_form_of_the_address_is_caught` renders the fakes' real packets
//! the ways a library might log them and checks each is caught.

mod common;

use std::net::{IpAddr, Ipv6Addr};
use std::sync::Mutex;
use std::time::Duration;

use common::servers::{FakeIgd, UdpResponder};
use common::{assert_clean, databases, exposure, CANARY_V4, CANARY_V6, STUN_COOKIE};
use geo::discovery::{AddressSource, DnsWhoami, NatPmp, Stun, Upnp};
use geo::{AddressScope, Discovery, Family, Settings};

struct Capture(Mutex<Vec<String>>);

impl log::Log for Capture {
    fn enabled(&self, _: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, record: &log::Record<'_>) {
        let line = format!("{} {}: {}", record.level(), record.target(), record.args());
        self.0.lock().unwrap().push(line);
    }

    fn flush(&self) {}
}

static CAPTURE: Capture = Capture(Mutex::new(Vec::new()));

fn canary() -> IpAddr {
    CANARY_V4.parse().unwrap()
}

/// A STUN binding success carrying `addr` for the request's transaction,
/// in a XOR-MAPPED-ADDRESS attribute.
fn stun_answer_for(request: &[u8], addr: IpAddr) -> Option<Vec<u8>> {
    if request.len() != 20 || request[..2] != [0, 1] {
        return None;
    }
    // XOR key: the cookie, then (IPv6) the transaction ID.
    let key: Vec<u8> = STUN_COOKIE.iter().chain(&request[8..20]).copied().collect();
    let (family, octets) = match addr {
        IpAddr::V4(a) => (1, a.octets().to_vec()),
        IpAddr::V6(a) => (2, a.octets().to_vec()),
    };
    let mut value = vec![0, family, 0x21 ^ 0x12, 0xa4 ^ 0x42];
    value.extend(octets.iter().zip(&key).map(|(b, k)| b ^ k));
    let mut out = vec![0x01, 0x01, 0, 4 + value.len() as u8];
    out.extend_from_slice(&request[4..20]);
    out.extend_from_slice(&[0x00, 0x20, 0, value.len() as u8]);
    out.extend_from_slice(&value);
    Some(out)
}

/// A STUN binding success carrying the canary for the request's
/// transaction.
fn stun_answer(request: &[u8]) -> Option<Vec<u8>> {
    stun_answer_for(request, canary())
}

/// A DNS answer to an A question, carrying the canary.
fn dns_answer(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 17 {
        return None;
    }
    let IpAddr::V4(addr) = canary() else { unreachable!() };
    let mut out = query.to_vec();
    out[2..4].copy_from_slice(&[0x81, 0x80]);
    out[6..8].copy_from_slice(&[0, 1]);
    out.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
    out.extend_from_slice(&addr.octets());
    Some(out)
}

/// A NAT-PMP external address answer carrying the canary.
fn natpmp_answer(request: &[u8]) -> Option<Vec<u8>> {
    if request != [0, 0] {
        return None;
    }
    let IpAddr::V4(addr) = canary() else { unreachable!() };
    let mut out = vec![0, 128, 0, 0, 0, 0, 4, 210];
    out.extend_from_slice(&addr.octets());
    Some(out)
}

fn check(source: &dyn AddressSource) {
    let ip = source.query(Duration::from_secs(3)).unwrap_or_else(|e| panic!("{}: {e}", source.name()));
    assert_eq!(ip.family(), Family::V4, "{}", source.name());
    assert_eq!(ip.scope(), AddressScope::Documentation, "{}", source.name());
}

#[test]
fn no_log_record_carries_the_address() {
    log::set_logger(&CAPTURE).unwrap();
    log::set_max_level(log::LevelFilter::Trace);

    let stun = UdpResponder::start(stun_answer);
    let dns = UdpResponder::start(dns_answer);
    let natpmp = UdpResponder::start(natpmp_answer);
    let igd = FakeIgd::start(CANARY_V4);

    // Without the system feature there is no HTTPS echo to add.
    #[allow(unused_mut)]
    let mut sources: Vec<Box<dyn AddressSource>> = vec![
        Box::new(Stun::new("stun:local", "Local STUN", "127.0.0.1", stun.addr.port(), Family::V4)),
        Box::new(DnsWhoami::opendns(Family::V4).at("127.0.0.1", dns.addr.port())),
        Box::new(NatPmp::with_gateway_port(natpmp.addr).unwrap()),
        Box::new(Upnp::with_ssdp_target(igd.ssdp.addr)),
    ];

    #[cfg(feature = "system")]
    let tls = common::servers::TlsEcho::start(&format!("{CANARY_V4}\n"));
    #[cfg(feature = "system")]
    sources.push(Box::new(
        geo::discovery::HttpsEcho::new("https:local", "Local HTTPS", "https://echo.test/", Family::V4)
            .for_tests(common::servers::test_ca(), tls.addr),
    ));

    for source in &sources {
        check(source.as_ref());
    }

    // The whole path: discovery over the same sources (the router answers
    // first and alone), the lookup, the payload.
    let d = sources
        .into_iter()
        .fold(Discovery::new(), Discovery::source)
        .start_delay(Duration::ZERO)
        .gap(Duration::ZERO, Duration::ZERO)
        .accept_documentation_ranges_for_tests();
    let located = geo::locate(&d, &databases(), &Settings::default()).unwrap();
    let payload = located.payload(&Settings::default());
    assert_clean("payload", &serde_json::to_string(&payload).unwrap());

    let records = CAPTURE.0.lock().unwrap().clone();
    for record in &records {
        assert_clean("a log record", record);
    }
    // The logger did capture: with the system feature, rustls logs its
    // handshakes (the tests enable its logging feature).
    #[cfg(feature = "system")]
    {
        assert!(records.iter().any(|r| r.contains("rustls")), "no rustls records captured: {records:?}");
        assert_eq!(tls.requests.lock().unwrap().len(), 1);
        let request = tls.requests.lock().unwrap()[0].clone();
        // Only Host and Connection: no User-Agent, no Accept.
        assert_eq!(request, "GET / HTTP/1.1\r\nHost: echo.test\r\nConnection: close");
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

/// Every way a library might log the address, rendered from real packets
/// (the fakes' STUN answers for both families, the HTTPS echo's body), is
/// caught: text, decimal byte lists, lower- and upper-case hex, and STUN's
/// XOR-mapped encoding. Without these forms in `common::forbidden`, a
/// record dumping a STUN answer in decimal or upper-case hex would pass.
#[test]
fn every_form_of_the_address_is_caught() {
    let IpAddr::V4(v4) = canary() else { unreachable!() };
    let v6: Ipv6Addr = CANARY_V6.parse().unwrap();
    let mut request = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
    request.extend([0x5a; 12]);
    let stun4 = stun_answer(&request).unwrap();
    let stun6 = stun_answer_for(&request, IpAddr::V6(v6)).unwrap();
    // The XOR-mapped address alone: the attribute's last 4 or 16 bytes.
    let xor4 = &stun4[stun4.len() - 4..];
    let xor6 = &stun6[stun6.len() - 16..];
    let body = format!("{CANARY_V4}\n");
    let samples: Vec<(&str, String)> = vec![
        ("text", format!("answer {v4} from 127.0.0.1")),
        ("IPv6 text", format!("answer {v6}")),
        ("decimal octets", format!("{:?}", v4.octets())),
        ("decimal body bytes", format!("read {:?}", body.as_bytes())),
        ("decimal IPv6 octets", format!("{:?}", v6.octets())),
        ("decimal IPv6 segments", format!("{:?}", v6.segments())),
        ("decimal integer", format!("addr={}", u32::from(v4))),
        ("lower-case hex octets", format!("{:02x?}", v4.octets())),
        ("upper-case hex octets", format!("{:02X?}", v4.octets())),
        ("unpadded hex octets", format!("{:x?}", v4.octets())),
        ("unpadded upper-case hex octets", format!("{:X?}", v4.octets())),
        ("0x hex octets", format!("{:#04X?}", v4.octets())),
        ("upper-case hex integer", format!("{:08X}", u32::from(v4))),
        ("upper-case hex body", hex_upper(body.as_bytes())),
        ("upper-case hex IPv6", format!("{:X}", u128::from(v6))),
        ("unpadded hex IPv6 segments", format!("{:x?}", v6.segments())),
        ("STUN answer, decimal", format!("recv {:?}", stun4)),
        ("STUN answer, upper-case hex", format!("recv {}", hex_upper(&stun4))),
        ("STUN answer, upper-case hex list", format!("recv {:02X?}", stun4)),
        ("STUN answer, unpadded hex list", format!("recv {:x?}", stun4)),
        ("XOR-mapped address, decimal", format!("{xor4:?}")),
        ("XOR-mapped address, integer", u32::from_be_bytes(xor4.try_into().unwrap()).to_string()),
        ("STUN IPv6 answer, decimal", format!("recv {:?}", stun6)),
        ("STUN IPv6 answer, upper-case hex", format!("recv {}", hex_upper(&stun6))),
        ("STUN IPv6 answer, unpadded hex list", format!("recv {:x?}", stun6)),
        ("XOR-mapped IPv6 address, lower-case hex", xor6.iter().map(|b| format!("{b:02x}")).collect()),
    ];
    for (form, text) in &samples {
        assert!(exposure(text).is_some(), "{form} is not caught: {text}");
    }
    // Nor does the detector see the address where it is not.
    let mut other = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
    other.extend([0x5a; 12]);
    let clean = stun_answer_for(&other, IpAddr::V4([192, 0, 2, 1].into())).unwrap();
    for text in [format!("{clean:?}"), hex_upper(&clean), format!("{clean:x?}"), "GET / HTTP/1.1".to_string()] {
        assert_eq!(exposure(&text), None, "{text}");
    }
}
