//! The discovery engine with fake sources: the router preferred and
//! accepted alone, echo agreement between independent operators, refusals
//! of private, shared (CGNAT) and bogon answers, fallbacks, limits,
//! randomization, and the production acceptance path.

mod common;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::time::Duration;

use common::{discovery, production_discovery, Fake};
use geo::discovery::{Event, SourceError, SourceKind};
use geo::{AddressScope, DiscoveryError, Family};

const A: &str = "203.0.113.10";
const B: &str = "198.51.100.20";
const C: &str = "192.0.2.30";
const D: &str = "203.0.113.40";

fn refused(events: &[Event]) -> Vec<(String, AddressScope)> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::Refused { source, scope } => Some((source.clone(), *scope)),
            _ => None,
        })
        .collect()
}

#[test]
fn a_public_router_answer_is_accepted_alone() {
    let x = Fake::echo("stun:x", "X", Ok(A));
    let y = Fake::echo("stun:y", "Y", Ok(A));
    let (x_calls, y_calls) = (x.calls.clone(), y.calls.clone());
    for seed in 0..8 {
        let (d, rec) = discovery(
            seed,
            vec![
                Fake::router("upnp", Ok(A)).boxed(),
                Fake::echo("stun:x", "X", Ok(A)).boxed(),
                Fake::echo("stun:y", "Y", Ok(A)).boxed(),
            ],
        );
        let found = d.run().unwrap();
        assert_eq!(found.ip().family(), Family::V4);
        assert_eq!(found.sources(), ["upnp"]);
        // No third party is asked anything: one query, and no delay before
        // it but the start delay.
        assert_eq!(rec.asked(), ["upnp"]);
        assert_eq!(rec.sleeps().len(), 1);
        assert!(rec.events().contains(&Event::RouterAccepted { source: "upnp".into() }));
        assert!(!rec.events().iter().any(|e| matches!(e, Event::Agreed { .. })));
    }
    // The router wins even when echo services would say otherwise.
    let (d, rec) = discovery(
        9,
        vec![Fake::router("nat-pmp", Ok(A)).boxed(), x.boxed(), y.boxed(), Fake::echo("z", "Z", Ok(B)).boxed()],
    );
    assert_eq!(d.run().unwrap().sources(), ["nat-pmp"]);
    assert_eq!(rec.asked(), ["nat-pmp"]);
    assert_eq!(x_calls.load(Ordering::SeqCst) + y_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn both_router_protocols_are_one_device() {
    let (d, rec) = discovery(3, vec![Fake::router("upnp", Ok(A)).boxed(), Fake::router("nat-pmp", Ok(A)).boxed()]);
    let found = d.run().unwrap();
    assert_eq!(found.sources().len(), 1);
    // The second protocol is not asked once the first answered.
    assert_eq!(rec.asked().len(), 1);
}

#[test]
fn two_echo_services_agree_without_a_router() {
    let (d, rec) =
        discovery(2, vec![Fake::echo("stun:x", "X", Ok(A)).boxed(), Fake::echo("dns:y", "Y", Ok(A)).boxed()]);
    let found = d.run().unwrap();
    let mut sources = found.sources().to_vec();
    sources.sort();
    assert_eq!(sources, ["dns:y", "stun:x"]);
    assert_eq!(rec.asked().len(), 2);
    assert!(rec.events().contains(&Event::Agreed { sources: found.sources().to_vec() }));
}

#[test]
fn one_echo_service_alone_is_not_enough() {
    let (d, rec) = discovery(
        3,
        vec![Fake::router("upnp", Err(SourceError::NoGateway)).boxed(), Fake::echo("e", "E", Ok(A)).boxed()],
    );
    assert_eq!(d.run().unwrap_err(), DiscoveryError::NoAgreement { asked: 2, answered: 1, refused: 0, failed: 1 });
    assert!(rec.events().contains(&Event::GaveUp { family: Family::V4 }));
}

#[test]
fn same_operator_never_counts_twice() {
    let x1 = Fake::echo("stun:x", "X", Ok(A));
    let x2 = Fake::new("dns:x", "X", SourceKind::Dns, Ok(A));
    let (d, rec) = discovery(4, vec![x1.boxed(), x2.boxed()]);
    let err = d.run().unwrap_err();
    assert!(matches!(err, DiscoveryError::NoAgreement { asked: 1, answered: 1, .. }), "{err:?}");
    // After X answered, X's other service is skipped.
    assert_eq!(rec.asked().len(), 1);
}

#[test]
fn disagreement_without_a_majority_fails() {
    let (d, rec) = discovery(
        5,
        vec![
            Fake::echo("e1", "O1", Ok(A)).boxed(),
            Fake::echo("e2", "O2", Ok(B)).boxed(),
            Fake::echo("e3", "O3", Ok(C)).boxed(),
            Fake::echo("e4", "O4", Ok(D)).boxed(),
        ],
    );
    let err = d.run().unwrap_err();
    assert_eq!(err, DiscoveryError::NoAgreement { asked: 4, answered: 4, refused: 0, failed: 0 });
    let disagreed = rec.events().iter().filter(|e| matches!(e, Event::Disagreed { .. })).count();
    assert_eq!(disagreed, 3);
    assert!(rec.events().contains(&Event::GaveUp { family: Family::V4 }));
    assert!(err.to_string().contains("4 asked"));
}

#[test]
fn disagreement_then_agreement() {
    // One echo says A, two say B: B wins with two independent operators,
    // whatever the order.
    for seed in 0..12 {
        let (d, _rec) = discovery(
            seed,
            vec![
                Fake::echo("e1", "O1", Ok(A)).boxed(),
                Fake::echo("e2", "O2", Ok(B)).boxed(),
                Fake::echo("e3", "O3", Ok(B)).boxed(),
            ],
        );
        let found = d.run().unwrap();
        let mut sources = found.sources().to_vec();
        sources.sort();
        assert_eq!(sources, ["e2", "e3"], "seed {seed}");
    }
}

#[test]
fn cgnat_router_falls_back_to_echo_services() {
    let (d, rec) = discovery(
        7,
        vec![
            Fake::router("upnp", Ok("100.64.12.34")).boxed(),
            Fake::echo("e1", "O1", Ok(A)).boxed(),
            Fake::echo("e2", "O2", Ok(A)).boxed(),
        ],
    );
    let found = d.run().unwrap();
    assert!(!found.sources().contains(&"upnp".to_string()));
    assert_eq!(found.sources().len(), 2);
    assert_eq!(refused(&rec.events()), [("upnp".to_string(), AddressScope::SharedCgnat)]);
}

#[test]
fn private_router_falls_back_to_the_other_protocol_then_echoes() {
    // Double NAT: the router's WAN side is itself private.
    let (d, rec) = discovery(
        8,
        vec![
            Fake::router("upnp", Ok("192.168.1.1")).boxed(),
            Fake::router("nat-pmp", Ok("10.20.30.40")).boxed(),
            Fake::echo("e1", "O1", Ok(A)).boxed(),
            Fake::echo("e2", "O2", Ok(A)).boxed(),
        ],
    );
    let found = d.run().unwrap();
    assert_eq!(found.sources().len(), 2);
    let r = refused(&rec.events());
    assert_eq!(r.len(), 2);
    assert!(r.iter().all(|(_, scope)| *scope == AddressScope::Private));
}

#[test]
fn a_failed_protocol_falls_back_to_the_other_one() {
    let (d, rec) = discovery(
        9,
        vec![
            Fake::router("upnp", Err(SourceError::NoGateway)).boxed(),
            Fake::router("nat-pmp", Ok(A)).boxed(),
            Fake::echo("e1", "O1", Ok(A)).boxed(),
        ],
    );
    assert_eq!(d.run().unwrap().sources(), ["nat-pmp"]);
    assert!(!rec.asked().contains(&"e1".to_string()));
}

#[test]
fn router_failure_falls_back() {
    let (d, rec) = discovery(
        9,
        vec![
            Fake::router("upnp", Err(SourceError::NoGateway)).boxed(),
            Fake::router("nat-pmp", Err(SourceError::Unsupported)).boxed(),
            Fake::echo("e1", "O1", Ok(A)).boxed(),
            Fake::echo("e2", "O2", Ok(A)).boxed(),
        ],
    );
    d.run().unwrap();
    let failed = rec.events().iter().filter(|e| matches!(e, Event::Failed { .. })).count();
    assert_eq!(failed, 2);
}

#[test]
fn bogon_answers_never_agree() {
    for bogon in
        ["10.0.0.1", "100.127.0.1", "127.0.0.1", "169.254.1.1", "0.0.0.0", "198.18.0.1", "240.0.0.1", "224.0.0.1"]
    {
        let (d, rec) = discovery(
            10,
            vec![
                Fake::router("upnp", Ok(bogon)).boxed(),
                Fake::echo("e1", "O1", Ok(bogon)).boxed(),
                Fake::echo("e2", "O2", Ok(bogon)).boxed(),
            ],
        );
        let err = d.run().unwrap_err();
        assert_eq!(err, DiscoveryError::NoAgreement { asked: 3, answered: 0, refused: 3, failed: 0 }, "{bogon}");
        assert_eq!(refused(&rec.events()).len(), 3);
    }
    for bogon in ["fd00::1", "fe80::1", "::1", "2002:c000:201::1", "64:ff9b::c000:201"] {
        let (d, _) =
            discovery(10, vec![Fake::echo("e1", "O1", Ok(bogon)).boxed(), Fake::echo("e2", "O2", Ok(bogon)).boxed()]);
        assert!(d.run().is_err(), "{bogon}");
    }
}

#[test]
fn documentation_addresses_are_refused_in_production() {
    let (d, _) = production_discovery(
        11,
        vec![
            Fake::router("upnp", Ok(A)).boxed(),
            Fake::echo("e1", "O1", Ok(A)).boxed(),
            Fake::echo("e2", "O2", Ok(A)).boxed(),
        ],
    );
    assert_eq!(d.run().unwrap_err(), DiscoveryError::NoAgreement { asked: 3, answered: 0, refused: 3, failed: 0 });
}

/// Public addresses, computed here and never written down: the first
/// address after, and the last before, each documentation range. Each is
/// checked to be public by the IANA registries before use.
fn computed_public_addresses() -> Vec<IpAddr> {
    let v4 = [Ipv4Addr::new(192, 0, 2, 0), Ipv4Addr::new(198, 51, 100, 0), Ipv4Addr::new(203, 0, 113, 0)];
    let v6 = [Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 0), Ipv6Addr::new(0x3fff, 0, 0, 0, 0, 0, 0, 0)];
    let mut out: Vec<IpAddr> = Vec::new();
    for net in v4 {
        let first = u32::from(net);
        out.push(IpAddr::V4(Ipv4Addr::from(first - 1)));
        out.push(IpAddr::V4(Ipv4Addr::from(first + 256)));
    }
    for (net, len) in v6.into_iter().zip([32u32, 20]) {
        let first = u128::from(net);
        out.push(IpAddr::V6(Ipv6Addr::from(first - 1)));
        out.push(IpAddr::V6(Ipv6Addr::from(first + (1u128 << (128 - len)))));
    }
    out
}

/// The production path (no test classifier) accepts real public addresses,
/// from the router and from two echo services. Every other test accepts
/// documentation addresses through a test classifier, so without this one a
/// classifier that refused every real address would go unnoticed.
#[test]
fn production_discovery_accepts_public_addresses() {
    let candidates = computed_public_addresses();
    assert_eq!(candidates.len(), 10);
    for (i, &addr) in candidates.iter().enumerate() {
        assert_eq!(geo::scope(addr), AddressScope::Public, "candidate {i} is not public");
        let family = if addr.is_ipv4() { Family::V4 } else { Family::V6 };

        let router = Fake::with_addr("upnp", geo::discovery::ROUTER, SourceKind::Router, Ok(addr)).family(family);
        let (d, rec) = production_discovery(i as u64, vec![router.boxed()]);
        let found = d.run().unwrap_or_else(|e| panic!("candidate {i}: the router's public answer was refused: {e}"));
        assert_eq!(found.ip().scope(), AddressScope::Public, "candidate {i}");
        assert_eq!(found.ip().family(), family, "candidate {i}");
        assert!(refused(&rec.events()).is_empty(), "candidate {i}");

        let echoes = vec![
            Fake::with_addr("e1", "O1", SourceKind::Stun, Ok(addr)).family(family).boxed(),
            Fake::with_addr("e2", "O2", SourceKind::Dns, Ok(addr)).family(family).boxed(),
        ];
        let (d, _) = production_discovery(i as u64, echoes);
        let found = d.run().unwrap_or_else(|e| panic!("candidate {i}: two echo services were refused: {e}"));
        assert_eq!(found.sources().len(), 2, "candidate {i}");
    }
}

#[test]
fn at_most_one_https_echo() {
    let (d, rec) = discovery(
        11,
        vec![
            Fake::https("h1", "O1", Ok(A)).boxed(),
            Fake::https("h2", "O2", Ok(A)).boxed(),
            Fake::https("h3", "O3", Ok(A)).boxed(),
        ],
    );
    assert!(d.run().is_err());
    assert_eq!(rec.asked().len(), 1);
    // With one HTTPS and STUN services, agreement still works.
    let (d, rec) = discovery(
        12,
        vec![
            Fake::https("h1", "O1", Ok(A)).boxed(),
            Fake::https("h2", "O2", Ok(A)).boxed(),
            Fake::echo("s", "O3", Ok(A)).boxed(),
        ],
    );
    d.run().unwrap();
    let https_asked = rec.asked().iter().filter(|s| s.starts_with('h')).count();
    assert!(https_asked <= 1);
}

#[test]
fn the_https_cap_is_per_run_not_per_family() {
    // IPv4: an HTTPS echo that fails, and nothing else that answers. IPv6:
    // an HTTPS echo and one STUN service that would agree. The cap is per
    // run, so the IPv6 HTTPS echo is never asked and IPv6 cannot agree.
    let h6 = Fake::https("h6", "O3", Ok("2001:db8::10"));
    let h6_calls = h6.calls.clone();
    let (d, rec) = discovery(
        13,
        vec![
            Fake::https("h4", "O1", Err(SourceError::Timeout)).boxed(),
            Fake::echo("s4", "O2", Err(SourceError::Timeout)).boxed(),
            h6.boxed(),
            Fake::echo("s6", "O4", Ok("2001:db8::10")).boxed(),
        ],
    );
    assert!(d.run().is_err());
    assert_eq!(h6_calls.load(Ordering::SeqCst), 0, "a second HTTPS echo was asked in the same run");
    let https_asked = rec.asked().iter().filter(|s| s.starts_with('h')).count();
    assert_eq!(https_asked, 1);
}

#[test]
fn echo_queries_are_capped() {
    let sources =
        (0..8).map(|i| Fake::echo(&format!("e{i}"), &format!("O{i}"), Err(SourceError::Timeout)).boxed()).collect();
    let (d, rec) = discovery(13, sources);
    let d = d.max_echo_queries(3);
    assert_eq!(d.run().unwrap_err(), DiscoveryError::NoAgreement { asked: 3, answered: 0, refused: 0, failed: 3 });
    assert_eq!(rec.asked().len(), 3);
}

#[test]
fn order_and_timing_are_random() {
    let make = |seed| {
        let sources =
            (0..6).map(|i| Fake::echo(&format!("e{i}"), &format!("O{i}"), Err(SourceError::Timeout)).boxed()).collect();
        let (d, rec) = discovery(seed, sources);
        let d = d
            .max_echo_queries(6)
            .start_delay(Duration::from_secs(30))
            .gap(Duration::from_millis(200), Duration::from_secs(3));
        let _ = d.run();
        (rec.asked(), rec.sleeps())
    };
    let mut orders = std::collections::BTreeSet::new();
    let mut delays = std::collections::BTreeSet::new();
    for seed in 0..20 {
        let (asked, sleeps) = make(seed);
        assert_eq!(asked.len(), 6);
        // One start delay, then one before each echo query.
        assert_eq!(sleeps.len(), 7);
        assert!(sleeps[0] <= Duration::from_secs(30));
        for gap in &sleeps[1..] {
            assert!(*gap >= Duration::from_millis(200) && *gap <= Duration::from_secs(3), "{gap:?}");
        }
        orders.insert(asked);
        delays.insert(sleeps[0]);
    }
    assert!(orders.len() >= 15, "{}", orders.len());
    assert!(delays.len() >= 15, "{}", delays.len());
    // The same seed repeats exactly.
    assert_eq!(make(42), make(42));
}

#[test]
fn ipv6_is_tried_when_ipv4_fails() {
    let (d, rec) = discovery(
        14,
        vec![
            Fake::echo("v4a", "O1", Err(SourceError::Timeout)).boxed(),
            Fake::echo("v4b", "O2", Ok(A)).boxed(),
            Fake::echo("v6a", "O1", Ok("2001:db8::10")).boxed(),
            Fake::echo("v6b", "O3", Ok("2001:db8::10")).boxed(),
        ],
    );
    let found = d.run().unwrap();
    assert_eq!(found.ip().family(), Family::V6);
    assert!(rec.events().contains(&Event::GaveUp { family: Family::V4 }));
}

#[test]
fn an_answer_in_the_wrong_family_is_malformed() {
    let (d, rec) = discovery(
        15,
        vec![
            Fake::echo("e1", "O1", Ok("2001:db8::10")).family(Family::V4).boxed(),
            Fake::echo("e2", "O2", Ok(A)).boxed(),
        ],
    );
    assert_eq!(d.run().unwrap_err(), DiscoveryError::NoAgreement { asked: 2, answered: 1, refused: 0, failed: 1 });
    assert!(rec.events().contains(&Event::Failed { source: "e1".into(), error: SourceError::Malformed }));
}

#[test]
fn no_sources() {
    assert_eq!(geo::Discovery::new().run().unwrap_err(), DiscoveryError::NoSources);
}

#[test]
fn mapped_ipv4_answers_agree_with_plain_ipv4() {
    let (d, _) = discovery(
        16,
        vec![
            Fake::echo("e1", "O1", Ok("::ffff:203.0.113.10")).family(Family::V4).boxed(),
            Fake::echo("e2", "O2", Ok(A)).boxed(),
        ],
    );
    let found = d.run().unwrap();
    assert_eq!(found.ip().family(), Family::V4);
}

/// Owner, rc.5: with Tor on, discovery must send nothing a third party
/// sees. This machine's own public address (a server's, or a home line's
/// global IPv6) is read from its interfaces and accepted before the router
/// is asked; a private one is refused and the router answers.
#[test]
fn this_machines_own_public_address_comes_first_and_nothing_is_sent() {
    use geo::discovery::{AddressSource, Interfaces, THIS_MACHINE};
    let own = |addrs: Vec<&'static str>| {
        Interfaces::with(Family::V4, Box::new(move || addrs.iter().map(|a| a.parse().unwrap()).collect()))
    };
    assert_eq!(own(vec![]).operator(), THIS_MACHINE);
    assert_eq!(own(vec![]).kind(), SourceKind::Local);
    let upnp = Fake::router("upnp", Ok(B));
    let calls = upnp.calls.clone();
    let (d, rec) = discovery(1, vec![upnp.boxed(), Box::new(own(vec!["10.0.0.5", A]))]);
    let found = d.run().unwrap();
    assert_eq!(found.sources(), ["interfaces:v4"]);
    assert_eq!(calls.load(Ordering::SeqCst), 0, "the router is not asked");
    assert!(rec.events().contains(&Event::LocalAccepted { source: "interfaces:v4".into() }));
    // Only a private address here (a home PC behind its router): refused,
    // and the router answers.
    let (d, rec) = discovery(2, vec![Box::new(own(vec!["192.168.1.20"])), Fake::router("nat-pmp", Ok(B)).boxed()]);
    assert_eq!(d.run().unwrap().sources(), ["nat-pmp"]);
    assert_eq!(refused(&rec.events()), [("interfaces:v4".to_string(), AddressScope::Private)]);
    // No address of the family: no answer, nothing else asked of it.
    let v6 = Interfaces::with(Family::V6, Box::new(|| vec!["192.0.2.1".parse().unwrap()]));
    assert_eq!(v6.query(Duration::from_secs(1)).err(), Some(SourceError::NoAnswer));
}
