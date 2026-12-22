//! The opt-in live test: real discovery against the router and the echo
//! services, and a lookup in a real data directory.
//!
//! It runs only with `GEO_LIVE=1` and `GEO_DATA_DIR` naming a directory
//! filled by `scripts/fetch_data.py`; otherwise it returns at once. It prints
//! only the country code, the state and the provider class, never the
//! address:
//!
//! ```text
//! GEO_LIVE=1 GEO_DATA_DIR=crates/geo/data cargo test -p geo --test live -- --nocapture
//! ```

use std::time::Duration;

#[test]
fn live_country_and_provider() {
    if std::env::var_os("GEO_LIVE").is_none_or(|v| v != "1") {
        eprintln!("live test skipped: set GEO_LIVE=1 and GEO_DATA_DIR to run it");
        return;
    }
    let dir = std::env::var_os("GEO_DATA_DIR").expect("GEO_DATA_DIR names the data directory");
    let databases = geo::Databases::open(&dir).expect("data directory opens");
    let discovery =
        geo::Discovery::system().start_delay(Duration::ZERO).gap(Duration::ZERO, Duration::from_millis(500));
    let located = geo::locate(&discovery, &databases, &geo::Settings::default()).expect("discovery and lookup");
    let payload = located.payload(&geo::Settings::default());
    let country = payload.country.map_or_else(|| "unknown".to_string(), |c| c.to_string());
    let state = payload.state.map_or_else(|| "-".to_string(), |s| s.to_string());
    println!("country={country} state={state} provider={}", payload.provider);
}
