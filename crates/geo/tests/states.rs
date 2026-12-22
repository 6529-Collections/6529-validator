//! States and metro areas (the network D127): the state table built by the
//! fetch script from the synthetic City Lite fixture, the state label's
//! rules, the operator's corrections, and the payload.

mod common;

use common::{databases, discovery, secret, Fake, Scratch};
use geo::{
    Confidence, CountryCode, Databases, Location, MetroId, Payload, ProviderClass, Settings, Source, StateCode,
    StateLabel,
};

fn lookup(addr: &str) -> Location {
    databases().lookup(&secret(addr)).unwrap()
}

fn state(addr: &str) -> Option<StateLabel> {
    lookup(addr).state
}

fn code(text: &str) -> Option<StateCode> {
    Some(StateCode::new(text).unwrap())
}

#[test]
fn the_state_where_d127_applies() {
    // 198.51.100.0/24 is US in both country databases.
    for (addr, expected) in [
        ("198.51.100.10", "US-CA"),
        ("198.51.100.70", "US-WA"),
        ("198.51.100.200", "US-TX"),
        ("198.51.100.230", "US-TX"),
    ] {
        let s = state(addr).unwrap();
        assert_eq!(s.code, code(expected), "{addr}");
        // One source for states: never more than single.
        assert_eq!(s.confidence, Confidence::Single, "{addr}");
        assert_eq!(s.sources, [Source::DbipCityLite], "{addr}");
    }
    // IPv6: Odisha from DB-IP's older name "Orissa", and Buenos Aires City
    // from GeoNames' "Buenos Aires F.D.".
    assert_eq!(state("2001:db8:5::1").unwrap().code, code("IN-OD"));
    assert_eq!(lookup("2001:db8:5::1").country.code, CountryCode::new("IN"));
    assert_eq!(state("2001:db8:6::1").unwrap().code, code("AR-C"));
}

#[test]
fn no_state_without_a_d127_country() {
    // Germany, the Netherlands (a São Paulo entry in the City table does not
    // matter: the country label decides), Japan, a country conflict.
    for addr in ["203.0.113.10", "192.0.2.130", "2001:db8::1", "192.0.2.10"] {
        assert_eq!(state(addr), None, "{addr}");
    }
    let json = serde_json::to_value(lookup("203.0.113.10")).unwrap();
    assert!(json.get("state").is_none());
}

#[test]
fn missing_and_conflicting_states() {
    // US, but the City table has the country only.
    let s = state("198.51.100.150").unwrap();
    assert_eq!((s.code, s.confidence), (None, Confidence::Missing));
    // A name without an ISO 3166-2 code in its country: country only.
    let s = state("2001:db8:7::1").unwrap();
    assert_eq!((s.code, s.confidence), (None, Confidence::Missing));
    // US by the country databases, Saint Petersburg by the City table: no
    // state is chosen.
    let s = state("198.51.100.245").unwrap();
    assert_eq!((s.code, s.confidence), (None, Confidence::Conflict));
    assert_eq!(s.sources, [Source::DbipCityLite]);
    // Without the state table, a D127 country's state is missing.
    let l = databases().without(Source::DbipCityLite).lookup(&secret("198.51.100.10")).unwrap();
    assert_eq!(l.state.unwrap().confidence, Confidence::Missing);
}

#[test]
fn a_damaged_state_table_is_rejected() {
    let s = Scratch::with_fixtures("states-damaged");
    let path = s.0.join("dbip-city-states.bin");
    let mut bytes = std::fs::read(&path).unwrap();
    bytes[0] = b'X';
    std::fs::write(&path, &bytes).unwrap();
    // The checksum catches it first; with a matching manifest the format
    // check does.
    assert!(matches!(Databases::open(&s.0), Err(geo::DbError::Checksum { .. })));
    let manifest = std::fs::read_to_string(s.0.join("manifest.json")).unwrap();
    let mut value: serde_json::Value = serde_json::from_str(&manifest).unwrap();
    let digest: String = {
        use sha2::{Digest, Sha256};
        Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect()
    };
    value["files"]["dbip-city-states.bin"]["sha256"] = digest.into();
    std::fs::write(s.0.join("manifest.json"), value.to_string()).unwrap();
    match Databases::open(&s.0) {
        Err(geo::DbError::Format { file, .. }) => assert_eq!(file, "dbip-city-states.bin"),
        other => panic!("{other:?}"),
    }
}

#[test]
fn the_operator_confirms_or_corrects_the_state() {
    let (d, _) = discovery(1, vec![Fake::router("upnp", Ok("198.51.100.10")).boxed()]);
    let settings = Settings::default();
    let located = geo::locate(&d, &databases(), &settings).unwrap();
    assert_eq!(located.effective.state.as_ref().unwrap().code, code("US-CA"));

    let mut settings = Settings::default();
    settings.state = StateCode::new("US-OR");
    let (d, _) = discovery(1, vec![Fake::router("upnp", Ok("198.51.100.10")).boxed()]);
    let located = geo::locate(&d, &databases(), &settings).unwrap();
    assert_eq!(located.detected.as_ref().unwrap().state.as_ref().unwrap().code, code("US-CA"));
    let effective = located.effective.state.as_ref().unwrap();
    assert_eq!((effective.code, effective.confidence), (code("US-OR"), Confidence::Operator));
}

#[test]
fn a_metro_area_is_only_ever_the_operators_choice() {
    // Discovery and lookup never produce a metro area.
    let (d, _) = discovery(2, vec![Fake::router("upnp", Ok("198.51.100.10")).boxed()]);
    let located = geo::locate(&d, &databases(), &Settings::default()).unwrap();
    assert_eq!(located.payload(&Settings::default()).metro, None);

    // The operator chooses Seattle: country and state follow, and it is
    // published only after opting in.
    let mut settings = Settings::default();
    settings.metro = MetroId::new("us-seattle");
    let (d, _) = discovery(3, vec![Fake::router("upnp", Ok("198.51.100.10")).boxed()]);
    let located = geo::locate(&d, &databases(), &settings).unwrap();
    let payload = located.payload(&settings);
    assert_eq!(payload.metro, MetroId::new("us-seattle"));
    assert_eq!(payload.state, code("US-WA"));
    assert_eq!(payload.public_metro(), None);
    settings.publish_metro = true;
    assert_eq!(located.payload(&settings).public_metro(), MetroId::new("us-seattle"));
}

#[test]
fn the_payload_leaves_the_rest_on_the_node() {
    let (d, _) = discovery(4, vec![Fake::router("nat-pmp", Ok("198.51.100.10")).boxed()]);
    let mut settings = Settings::default();
    settings.publish_state = true;
    let located = geo::locate(&d, &databases(), &settings).unwrap();
    assert_eq!(located.effective.discovered_by, ["nat-pmp"]);
    let payload: Payload = located.payload(&settings);
    let json = serde_json::to_value(payload).unwrap();
    let keys: Vec<&String> = json.as_object().unwrap().keys().collect();
    assert_eq!(keys, ["country", "metro", "provider", "publish_country", "publish_metro", "publish_state", "state"]);
    assert_eq!(json["state"], "US-CA");
    assert_eq!(json["provider"], serde_json::to_value(ProviderClass::Aws).unwrap());
    assert!(!json.to_string().contains("nat-pmp"));
    assert_eq!(payload.public_state(), code("US-CA"));
    assert_eq!(payload.public_country(), None);
}

#[test]
fn attribution_for_the_loaded_data() {
    // GeoNames comes with the state table, whose names it mapped.
    let all: Vec<&str> = databases().attribution().iter().map(|a| a.id).collect();
    assert_eq!(all, ["dbip", "ipinfo", "geonames"]);
    let dbip_only = databases().without(Source::IpinfoLite);
    assert_eq!(dbip_only.attribution().iter().map(|a| a.id).collect::<Vec<_>>(), ["dbip", "geonames"]);
    let no_states = databases().without(Source::IpinfoLite).without(Source::DbipCityLite);
    assert_eq!(no_states.attribution().iter().map(|a| a.id).collect::<Vec<_>>(), ["dbip"]);
    assert!(Databases::empty().attribution().is_empty());
    let ids: Vec<&str> = geo::attribution().iter().map(|a| a.id).collect();
    assert_eq!(ids, ["dbip", "ipinfo", "geonames", "un-wup-2018"]);
}
