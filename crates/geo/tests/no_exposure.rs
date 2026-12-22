//! The address never comes out: not through any returned value, Debug,
//! Display, serialization, error or log event (D126: "The IP address never
//! leaves the machine").
//!
//! Each test runs a canary address through a path and searches everything
//! that path can print or serialize for the address in any common form.

mod common;

use std::io;

use common::{assert_clean, databases, discovery, secret, Fake, Scratch, CANARY_V4, CANARY_V6};
use geo::discovery::{Event, SourceError};
use geo::{Databases, Settings};

#[test]
fn secret_ip_debug() {
    for a in [CANARY_V4, CANARY_V6, "::ffff:203.0.113.77"] {
        let ip = secret(a);
        assert_clean("SecretIp Debug", &format!("{ip:?}"));
        assert_clean("SecretIp pretty Debug", &format!("{ip:#?}"));
    }
}

#[test]
fn discovery_success_path() {
    let (d, rec) = discovery(
        1,
        vec![
            Fake::router("upnp", Ok("100.64.0.77")).boxed(),
            Fake::echo("e1", "O1", Ok(CANARY_V4)).boxed(),
            Fake::echo("e2", "O2", Ok("198.51.100.1")).boxed(),
            Fake::echo("e3", "O3", Err(SourceError::Timeout)).boxed(),
            Fake::echo("e4", "O4", Ok(CANARY_V4)).boxed(),
        ],
    );
    let d = d.max_echo_queries(4);
    assert_clean("Discovery Debug", &format!("{d:?}"));
    let found = d.run().unwrap();
    assert_clean("Discovered Debug", &format!("{found:?} {found:#?}"));
    assert_clean("sources", &found.sources().join(","));
    for e in rec.events() {
        assert_clean("Event Debug", &format!("{e:?}"));
        assert_clean("Event Display", &e.to_string());
    }
}

#[test]
fn discovery_failure_path() {
    let (d, rec) = discovery(
        2,
        vec![
            Fake::echo("e1", "O1", Ok(CANARY_V4)).boxed(),
            Fake::echo("e2", "O2", Ok("198.51.100.1")).boxed(),
            Fake::echo("v6a", "O1", Ok(CANARY_V6)).boxed(),
            Fake::echo("v6b", "O2", Ok("fd00::77")).boxed(),
        ],
    );
    let err = d.run().unwrap_err();
    assert_clean("DiscoveryError", &format!("{err:?} {err}"));
    let wrapped = geo::Error::from(err);
    assert_clean("Error", &format!("{wrapped:?} {wrapped}"));
    let events = rec.events();
    assert!(events.iter().any(|e| matches!(e, Event::Refused { .. })));
    assert!(events.iter().any(|e| matches!(e, Event::Disagreed { .. })));
    for e in events {
        assert_clean("Event", &format!("{e:?} {e}"));
    }
}

#[test]
fn source_errors_drop_messages() {
    for kind in [io::ErrorKind::ConnectionRefused, io::ErrorKind::TimedOut, io::ErrorKind::Other] {
        let e = SourceError::from(io::Error::new(kind, format!("{CANARY_V4}:3478 and [{CANARY_V6}]:3478")));
        assert_clean("SourceError", &format!("{e:?} {e}"));
    }
}

#[test]
fn lookup_results() {
    let dbs = databases();
    assert_clean("Databases Debug", &format!("{dbs:?}"));
    for a in [CANARY_V4, CANARY_V6] {
        let location = dbs.lookup(&secret(a)).unwrap();
        assert_clean("Location Debug", &format!("{location:?} {location:#?}"));
        assert_clean("Location JSON", &serde_json::to_string(&location).unwrap());
        let effective = location.with_settings(&Settings::default());
        assert_clean("effective Location", &serde_json::to_string_pretty(&effective).unwrap());
        let payload = effective.payload(&Settings::default());
        assert_clean("Payload", &format!("{payload:?} {}", serde_json::to_string(&payload).unwrap()));
    }
}

#[test]
fn locate_results() {
    let (d, rec) = discovery(
        3,
        vec![Fake::echo("e1", "O1", Ok(CANARY_V4)).boxed(), Fake::echo("e2", "O2", Ok(CANARY_V4)).boxed()],
    );
    let located = geo::locate(&d, &databases(), &Settings::default()).unwrap();
    assert_clean("Located", &format!("{located:?}"));
    assert_clean("Located JSON", &serde_json::to_string(&located.effective).unwrap());
    for e in rec.events() {
        assert_clean("Event", &format!("{e:?} {e}"));
    }
}

#[test]
fn database_errors() {
    let s = Scratch::with_fixtures("exposure");
    std::fs::write(s.0.join("ipinfo-lite.mmdb"), CANARY_V4).unwrap();
    let err = Databases::open(&s.0).unwrap_err();
    assert_clean("DbError", &format!("{err:?} {err}"));
    let wrapped = geo::Error::from(err);
    assert_clean("Error", &format!("{wrapped:?} {wrapped}"));
}

/// The source holds no print or log call at all, and no public function
/// returns an address: the only way an address could reach a log is
/// through the values tested above.
#[test]
fn no_print_or_log_calls_and_no_address_accessors() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = vec![src.clone()];
    let mut checked = 0;
    while let Some(path) = files.pop() {
        if path.is_dir() {
            for entry in std::fs::read_dir(&path).unwrap() {
                files.push(entry.unwrap().path());
            }
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        // Code only: doc examples may print a country.
        for line in text.lines().map(str::trim_start).filter(|l| !l.starts_with("//")) {
            for needle in ["print!", "println!", "dbg!", "log::", "tracing::", "stdout", "stderr"] {
                assert!(!line.contains(needle), "{} contains {needle}: {line}", path.display());
            }
            if line.starts_with("pub fn") && line.contains("->") {
                let ret = line.split("->").nth(1).unwrap_or("");
                assert!(!ret.contains("IpAddr") && !ret.contains("Ipv4Addr") && !ret.contains("Ipv6Addr"), "{line}");
            }
        }
        checked += 1;
    }
    assert!(checked >= 10, "{checked}");
}
