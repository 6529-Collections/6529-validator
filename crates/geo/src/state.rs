//! States and provinces: first-level subdivisions (ISO 3166-2) in the nine
//! countries where the network D127 counts by state.
//!
//! D127: "the private totals of D124 therefore count by first-level
//! subdivision (state or province, ISO 3166-2) in the US, Canada,
//! Australia, Brazil, India, Mexico, Russia, China and Argentina". The
//! table is `tables/states.tsv`, compiled into the crate: each code with
//! its ISO name, an English name, and the aliases the fetch script uses to
//! map DB-IP's names to codes. The file's header cites its sources.

use std::fmt;
use std::sync::OnceLock;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::country::CountryCode;

const TABLE: &str = include_str!("../tables/states.tsv");

/// The nine countries where D127 counts by state, as ISO 3166-1 alpha-2.
pub const STATE_COUNTRIES: [&str; 9] = ["US", "CA", "AU", "BR", "IN", "MX", "RU", "CN", "AR"];

/// Whether D127 counts `country` by state.
pub fn counts_by_state(country: CountryCode) -> bool {
    STATE_COUNTRIES.contains(&country.as_str())
}

/// One state or province.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct State {
    /// The ISO 3166-2 code, such as `US-CA`.
    pub code: &'static str,
    /// The country.
    pub country: CountryCode,
    /// The name as ISO 3166-2 publishes it.
    pub iso_name: &'static str,
    /// An English name for people.
    pub name: &'static str,
}

fn table() -> &'static [State] {
    static STATES: OnceLock<Vec<State>> = OnceLock::new();
    STATES.get_or_init(|| parse(TABLE).unwrap_or_else(|e| panic!("tables/states.tsv: {e}")))
}

fn parse(text: &'static str) -> Result<Vec<State>, String> {
    let mut out: Vec<State> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') || line.starts_with("code\t") {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        if !(3..=4).contains(&cols.len()) {
            return Err(format!("line {}: expected 3 or 4 columns", n + 1));
        }
        let code = cols[0];
        let Some((cc, sub)) = code.split_once('-') else {
            // A bare country code: names without an ISO 3166-2 code, used
            // only by the fetch script.
            if !STATE_COUNTRIES.contains(&code) {
                return Err(format!("line {}: {code} is not one of the nine countries with states", n + 1));
            }
            continue;
        };
        let country = CountryCode::new(cc).filter(|c| counts_by_state(*c));
        let Some(country) = country else {
            return Err(format!("line {}: {code} is not in one of the nine countries with states", n + 1));
        };
        let well_formed = (1..=3).contains(&sub.len())
            && sub.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            && cc.bytes().all(|b| b.is_ascii_uppercase());
        if !well_formed {
            return Err(format!("line {}: {code} is not an ISO 3166-2 code", n + 1));
        }
        if cols[1].trim().is_empty() || cols[2].trim().is_empty() {
            return Err(format!("line {}: {code} has no name", n + 1));
        }
        if out.iter().any(|s| s.code == code) {
            return Err(format!("line {}: {code} appears twice", n + 1));
        }
        out.push(State { code, country, iso_name: cols[1], name: cols[2] });
    }
    if out.len() > usize::from(u16::MAX) {
        return Err("too many rows".into());
    }
    Ok(out)
}

/// Every state and province of the nine countries, in the table's order.
pub fn states() -> &'static [State] {
    table()
}

/// An ISO 3166-2 code of a state or province in one of the nine D127
/// countries, such as `US-CA`. Only codes in the crate's table are
/// accepted; input is case-insensitive.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct StateCode(u16);

impl StateCode {
    /// Parses a code; `None` unless the table lists it.
    pub fn new(code: &str) -> Option<StateCode> {
        let upper = code.to_ascii_uppercase();
        table().iter().position(|s| s.code == upper).and_then(|i| u16::try_from(i).ok()).map(StateCode)
    }

    /// The table row.
    pub fn state(&self) -> &'static State {
        &table()[usize::from(self.0)]
    }

    /// The code, such as `US-CA`.
    pub fn as_str(&self) -> &'static str {
        self.state().code
    }

    /// The country the state is in.
    pub fn country(&self) -> CountryCode {
        self.state().country
    }

    /// An English name for people.
    pub fn name(&self) -> &'static str {
        self.state().name
    }
}

impl fmt::Display for StateCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for StateCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "StateCode({})", self.as_str())
    }
}

impl Serialize for StateCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for StateCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<StateCode, D::Error> {
        let text = String::deserialize(deserializer)?;
        StateCode::new(&text).ok_or_else(|| {
            serde::de::Error::custom(
                "not an ISO 3166-2 state or province code of one of the nine countries with states",
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_parses_with_the_iso_counts() {
        let expected =
            [("US", 51), ("CA", 13), ("AU", 8), ("BR", 27), ("IN", 36), ("MX", 32), ("RU", 83), ("CN", 31), ("AR", 24)];
        for (cc, n) in expected {
            let count = states().iter().filter(|s| s.country.as_str() == cc).count();
            assert_eq!(count, n, "{cc}");
        }
        assert_eq!(states().len(), 305);
        assert_eq!(expected.map(|(cc, _)| cc), STATE_COUNTRIES);
    }

    #[test]
    fn codes_are_unique_and_prefixed_by_their_country() {
        let mut seen = std::collections::BTreeSet::new();
        for s in states() {
            assert!(seen.insert(s.code), "{}", s.code);
            assert!(s.code.starts_with(&format!("{}-", s.country)), "{}", s.code);
        }
    }

    #[test]
    fn known_codes() {
        for (code, name) in [
            ("US-CA", "California"),
            ("US-DC", "District of Columbia"),
            ("CA-QC", "Quebec"),
            ("AU-NSW", "New South Wales"),
            ("BR-SP", "São Paulo"),
            ("IN-OD", "Odisha"),
            ("IN-TS", "Telangana"),
            ("MX-CMX", "Mexico City"),
            ("RU-SPE", "Saint Petersburg"),
            ("RU-MOW", "Moscow"),
            ("RU-MOS", "Moscow Oblast"),
            ("CN-XZ", "Tibet"),
            ("AR-C", "Buenos Aires City"),
        ] {
            let s = StateCode::new(code).unwrap();
            assert_eq!(s.as_str(), code);
            assert_eq!(s.name(), name);
            assert_eq!(StateCode::new(&code.to_ascii_lowercase()), Some(s));
        }
        // Retired, outlying, or not a D127 country.
        for code in ["IN-OR", "IN-TG", "US-PR", "CN-HK", "CN-TW", "DE-BY", "US", "US-", "RU-CR", ""] {
            assert_eq!(StateCode::new(code), None, "{code}");
        }
    }

    #[test]
    fn serde_round_trip() {
        let s = StateCode::new("us-ca").unwrap();
        assert_eq!(serde_json::to_string(&s).unwrap(), "\"US-CA\"");
        assert_eq!(serde_json::from_str::<StateCode>("\"br-sp\"").unwrap().as_str(), "BR-SP");
        assert!(serde_json::from_str::<StateCode>("\"DE-BY\"").is_err());
        assert_eq!(format!("{s:?} {s}"), "StateCode(US-CA) US-CA");
        assert_eq!(s.country().as_str(), "US");
    }

    #[test]
    fn nine_countries() {
        for cc in STATE_COUNTRIES {
            assert!(counts_by_state(CountryCode::new(cc).unwrap()));
        }
        for cc in ["DE", "JP", "GB", "FR"] {
            assert!(!counts_by_state(CountryCode::new(cc).unwrap()));
        }
    }

    #[test]
    fn malformed_tables_are_rejected() {
        assert!(parse("US-CA\tCalifornia\n").is_err());
        assert!(parse("DE-BY\tBayern\tBavaria\t\n").is_err());
        assert!(parse("US-ca\tx\ty\t\n").is_err());
        assert!(parse("US-CA\tx\ty\t\nUS-CA\tx\ty\t\n").is_err());
        assert!(parse("US-CAXX\tx\ty\t\n").is_err());
        assert!(parse("US-CA\t\ty\t\n").is_err());
        assert!(parse("DE\t-\t-\tx\n").is_err());
        assert_eq!(parse("RU\t-\t-\tCrimea\n").unwrap(), Vec::new());
    }
}
