//! Metro areas that span states (the network D127). A metro area implies a
//! state only when it lies in exactly one; a chosen or detected state that
//! it reaches is never replaced; only a chosen state it does not reach is
//! refused.
//!
//! The states of each metro area come from the delineations cited in
//! `tables/metros.tsv` (OMB Bulletin 23-01 for the US, Statistics Canada,
//! INDEC, the NCR Planning Board).

use geo::{Confidence, CountryCode, Location, MetroId, Settings, StateCode};
use serde_json::json;

/// Each metro area with a state other than its principal city's that it
/// reaches.
const SPANNING: [(&str, &str); 12] = [
    ("us-washington", "US-VA"),
    ("us-new-york", "US-NJ"),
    ("ar-buenos-aires", "AR-B"),
    ("in-delhi", "IN-HR"),
    ("ca-ottawa", "CA-QC"),
    ("us-chicago", "US-IN"),
    ("us-kansas-city", "US-KS"),
    ("us-st-louis", "US-IL"),
    ("us-philadelphia", "US-NJ"),
    ("us-cincinnati", "US-KY"),
    ("us-portland", "US-WA"),
    ("us-providence", "US-MA"),
];

fn state(code: &str) -> Option<StateCode> {
    Some(StateCode::new(code).unwrap())
}

/// A location as the lookup would give it: the country agreed, the state
/// from the state table.
fn detected(state: &str) -> Location {
    let country = &state[..2];
    serde_json::from_value(json!({
        "country": {"code": country, "confidence": "agreed", "sources": ["dbip_country_lite", "ipinfo_lite"]},
        "state": {"code": state, "confidence": "single", "sources": ["dbip_city_lite"]},
        "provider": {"class": "unknown", "step": "unlabelled", "confidence": "missing", "sources": []},
        "discovered_by": []
    }))
    .unwrap()
}

fn settings(text: serde_json::Value) -> Result<Settings, serde_json::Error> {
    serde_json::from_value(text)
}

#[test]
fn a_chosen_state_the_metro_area_reaches_is_accepted() {
    for (metro, code) in SPANNING {
        let s = settings(json!({"state": code, "metro": metro})).unwrap_or_else(|e| panic!("{metro} {code}: {e}"));
        assert_eq!(s.check(), Ok(()), "{metro} {code}");
        let country = &code[..2];
        let s2 = settings(json!({"country": country, "state": code, "metro": metro}));
        assert!(s2.is_ok(), "{metro} {code} with the country");

        // Used, and carried with the metro area in the payload.
        assert_eq!(MetroId::new(metro).unwrap().country(), CountryCode::new(country).unwrap());
        let effective = detected(code).with_settings(&s);
        let label = effective.state.clone().unwrap();
        assert_eq!((label.code, label.confidence), (state(code), Confidence::Operator), "{metro}");
        let payload = effective.payload(&s);
        assert_eq!((payload.state, payload.metro), (state(code), MetroId::new(metro)), "{metro}");
    }
}

#[test]
fn a_detected_state_the_metro_area_reaches_is_kept() {
    for (metro, code) in SPANNING {
        let mut s = Settings::default();
        s.metro = MetroId::new(metro);
        let found = detected(code);
        let effective = found.with_settings(&s);
        // Not replaced by the principal city's state: the detected label
        // stays, with its confidence and source.
        assert_eq!(effective.state, found.state, "{metro} {code}");
        let payload = effective.payload(&s);
        assert_eq!((payload.state, payload.metro), (state(code), MetroId::new(metro)), "{metro}");
    }
}

#[test]
fn a_metro_area_across_states_implies_no_state() {
    // Nothing detected in that country, or a detected state the metro area
    // does not reach: the state is left for the operator, not set to the
    // principal city's.
    for (metro, code) in SPANNING {
        let mut s = Settings::default();
        s.metro = MetroId::new(metro);
        assert_eq!(s.state_setting(), None, "{metro}");
        let elsewhere = if code.starts_with("US") { "CA-ON" } else { "US-TX" };
        let effective = detected(elsewhere).with_settings(&s);
        assert_eq!(effective.country.code, CountryCode::new(&code[..2]), "{metro}");
        let label = effective.state.unwrap();
        assert_eq!((label.code, label.confidence), (None, Confidence::Missing), "{metro}");
    }
    let mut s = Settings::default();
    s.metro = MetroId::new("us-washington");
    let label = detected("US-CA").with_settings(&s).state.unwrap();
    assert_eq!((label.code, label.confidence), (None, Confidence::Missing));
    assert_eq!(detected("US-CA").with_settings(&s).payload(&s).metro, MetroId::new("us-washington"));
}

#[test]
fn a_metro_area_in_one_state_still_implies_it() {
    let mut s = Settings::default();
    s.metro = MetroId::new("us-seattle");
    assert_eq!(s.state_setting(), state("US-WA"));
    // It corrects a detected state it does not reach, and keeps one it does.
    let label = detected("US-CA").with_settings(&s).state.unwrap();
    assert_eq!((label.code, label.confidence), (state("US-WA"), Confidence::Operator));
    let found = detected("US-WA");
    assert_eq!(found.with_settings(&s).state, found.state);
}

#[test]
fn only_true_contradictions_are_refused() {
    for (metro, code) in [
        ("us-washington", "US-CA"),
        ("us-new-york", "US-CA"),
        ("us-chicago", "US-TX"),
        ("ca-ottawa", "CA-BC"),
        ("ar-buenos-aires", "AR-X"),
        ("in-delhi", "IN-MH"),
        ("us-seattle", "US-OR"),
    ] {
        let err = settings(json!({"state": code, "metro": metro})).unwrap_err();
        assert!(err.to_string().contains("the metro area is not in the chosen state"), "{metro} {code}: {err}");
    }
    // Another country is a contradiction too.
    assert!(settings(json!({"state": "US-NY", "metro": "ca-ottawa"})).is_err());
    assert!(settings(json!({"country": "US", "metro": "ar-buenos-aires"})).is_err());
}
