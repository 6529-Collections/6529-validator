//! UPnP IGD against a fake gateway on 127.0.0.1, with the proxy
//! environment variables pointing at a listener that must never be
//! contacted.
//!
//! This file is its own test binary (see Cargo.toml): it sets environment
//! variables for the whole process. The igd-next crate used before sent
//! every gateway request to `HTTP_PROXY` (attohttpc reads the proxy
//! variables by default), so the proxy saw the router's answer, which is
//! the public address.

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use common::servers::{CountingListener, FakeIgd, HttpServer, UdpResponder};
use geo::discovery::{AddressSource, SourceError, Upnp};
use geo::{AddressScope, Family};

const EXTERNAL: &str = "203.0.113.45";

fn set_proxies(proxy: &CountingListener) {
    let url = format!("http://{}", proxy.addr);
    for name in ["HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"] {
        std::env::set_var(name, &url);
    }
    for name in ["NO_PROXY", "no_proxy"] {
        std::env::remove_var(name);
    }
}

#[test]
fn upnp_against_a_fake_gateway_ignores_proxy_variables() {
    let proxy = CountingListener::start();
    set_proxies(&proxy);

    // A gateway that answers.
    let igd = FakeIgd::start(EXTERNAL);
    let upnp = Upnp::with_ssdp_target(igd.ssdp.addr);
    let ip = upnp.query(Duration::from_secs(3)).expect("the fake gateway answers");
    assert_eq!(ip.family(), Family::V4);
    assert_eq!(ip.scope(), AddressScope::Documentation);
    let requests = igd.http.requests.lock().unwrap().clone();
    assert_eq!(requests, ["GET /desc.xml HTTP/1.1", "POST /ctl HTTP/1.1"]);
    assert_eq!(proxy.connections.load(Ordering::SeqCst), 0, "a gateway request went to the proxy");
    assert_eq!(upnp.kind(), geo::discovery::SourceKind::Router);
    assert_eq!(upnp.operator(), geo::discovery::ROUTER);

    // A gateway whose router has no external address yet.
    let empty = FakeIgd::start("");
    let err = Upnp::with_ssdp_target(empty.ssdp.addr).query(Duration::from_secs(1)).unwrap_err();
    assert_eq!(err, SourceError::NoAnswer);

    // An SSDP answer whose LOCATION names another host than the sender is
    // ignored: no request is made to it.
    let elsewhere = HttpServer::start(|_, _| (200, String::new()));
    let foreign = format!("http://127.0.0.2:{}/desc.xml", elsewhere.addr.port());
    let liar = UdpResponder::start(move |_| {
        Some(format!("HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nLOCATION: {foreign}\r\n\r\n").into_bytes())
    });
    let err = Upnp::with_ssdp_target(liar.addr).query(Duration::from_millis(500)).unwrap_err();
    assert_eq!(err, SourceError::NoGateway);
    assert!(elsewhere.requests.lock().unwrap().is_empty());

    // Nobody answers the search.
    let silent = UdpResponder::start(|_| None);
    let err = Upnp::with_ssdp_target(silent.addr).query(Duration::from_millis(300)).unwrap_err();
    assert_eq!(err, SourceError::NoGateway);

    assert_eq!(proxy.connections.load(Ordering::SeqCst), 0, "a gateway request went to the proxy");
}
