//! Large metro areas an operator may choose (the network D127).
//!
//! D127: "A city is never derived from the IP, because IP lookups place an
//! address within 50 km only about two times in three. An operator may
//! instead choose a large metro area (about 1 million people or more) from
//! a list; smaller places round up to the state." Nothing in this crate
//! derives a metro area: it exists only as the operator's setting.
//!
//! The list is `tables/metros.tsv`, compiled into the crate. Its header
//! cites the source of the list (UN DESA, World Urbanization Prospects
//! 2018, CC BY 3.0 IGO) and the selection, and, for the nine D127
//! countries, where each metro area's states come from: many metro areas
//! span states (Washington, D.C. reaches into Virginia, Maryland and West
//! Virginia; Ottawa into Quebec; Buenos Aires into Buenos Aires Province).
//! The interface that shows the list shows the attribution from
//! [`crate::attribution`].

use std::fmt;
use std::sync::OnceLock;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::country::CountryCode;
use crate::state::{counts_by_state, StateCode};

const TABLE: &str = include_str!("../tables/metros.tsv");

/// The sources the table's `source` column may name, with the countries
/// each covers and whether it puts a metro area in exactly one state.
const SOURCES: [(&str, &[&str], bool); 9] = [
    ("omb-2023", &["US"], false),
    ("statcan-2021", &["CA"], false),
    ("abs-gccsa", &["AU"], true),
    ("br-rm", &["BR"], true),
    ("br-ride-df", &["BR"], false),
    ("ncr-cncr", &["IN"], false),
    ("conapo-2015", &["MX"], false),
    ("indec", &["AR"], false),
    ("wup-unit", &["IN", "RU", "CN"], true),
];

/// One metro area.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Metro {
    /// A stable identifier, such as `us-chicago`.
    pub id: &'static str,
    /// The country.
    pub country: CountryCode,
    /// In the nine D127 countries, every state or province the metro area
    /// lies in, its principal city's first; empty elsewhere. Chicago is
    /// `[US-IL, US-IN]`.
    pub states: Vec<StateCode>,
    /// The name shown to people.
    pub name: &'static str,
    /// The entry is near D127's threshold of about 1 million people and
    /// its size has not been checked against the source file
    /// (WUP2018-F12); see the table's header.
    pub size_unverified: bool,
}

fn table() -> &'static [Metro] {
    static METROS: OnceLock<Vec<Metro>> = OnceLock::new();
    METROS.get_or_init(|| parse(TABLE).unwrap_or_else(|e| panic!("tables/metros.tsv: {e}")))
}

fn valid_id(id: &str, country: CountryCode) -> bool {
    let Some(rest) = id.strip_prefix(&country.as_str().to_ascii_lowercase()).and_then(|r| r.strip_prefix('-')) else {
        return false;
    };
    !rest.is_empty()
        && !rest.starts_with('-')
        && !rest.ends_with('-')
        && !rest.contains("--")
        && rest.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn parse(text: &'static str) -> Result<Vec<Metro>, String> {
    let mut out: Vec<Metro> = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') || line.starts_with("id\t") {
            continue;
        }
        let at = |what: &str| format!("line {}: {what}", n + 1);
        let cols: Vec<&str> = line.split('\t').collect();
        let [id, country, states, source, check, name] = cols[..] else { return Err(at("expected 6 columns")) };
        let country = CountryCode::new(country).ok_or_else(|| at("bad country"))?;
        if !valid_id(id, country) {
            return Err(at("bad id"));
        }
        let states = match states {
            "-" => Vec::new(),
            list => {
                let mut codes = Vec::new();
                for code in list.split(',') {
                    let state = StateCode::new(code).filter(|s| s.as_str() == code).ok_or_else(|| at("bad state"))?;
                    if state.country() != country || codes.contains(&state) {
                        return Err(at("a state outside the country, or twice"));
                    }
                    codes.push(state);
                }
                codes
            }
        };
        if counts_by_state(country) == states.is_empty() {
            return Err(at("a metro area has states exactly in the nine countries with states"));
        }
        match (source, SOURCES.iter().find(|(key, _, _)| *key == source)) {
            ("-", _) if states.is_empty() => {}
            (_, Some((_, countries, single))) if countries.contains(&country.as_str()) => {
                if *single && states.len() != 1 {
                    return Err(at("this source puts a metro area in exactly one state"));
                }
            }
            _ => return Err(at("bad source for the country")),
        }
        let size_unverified = match check {
            "-" => false,
            "size" => true,
            _ => return Err(at("bad check")),
        };
        if name.trim().is_empty() {
            return Err(at("no name"));
        }
        if out.iter().any(|m| m.id == id) {
            return Err(at("duplicate id"));
        }
        out.push(Metro { id, country, states, name, size_unverified });
    }
    if out.len() > usize::from(u16::MAX) {
        return Err("too many rows".into());
    }
    Ok(out)
}

/// Every metro area, in the table's order.
pub fn metros() -> &'static [Metro] {
    table()
}

/// A metro area from the list, by its identifier.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MetroId(u16);

impl MetroId {
    /// Looks an identifier up; `None` unless the list has it.
    pub fn new(id: &str) -> Option<MetroId> {
        table().iter().position(|m| m.id == id).and_then(|i| u16::try_from(i).ok()).map(MetroId)
    }

    /// The table row.
    pub fn metro(&self) -> &'static Metro {
        &table()[usize::from(self.0)]
    }

    /// The identifier, such as `us-chicago`.
    pub fn as_str(&self) -> &'static str {
        self.metro().id
    }

    /// The country.
    pub fn country(&self) -> CountryCode {
        self.metro().country
    }

    /// Every state the metro area lies in, in the nine D127 countries;
    /// empty elsewhere.
    pub fn states(&self) -> &'static [StateCode] {
        &self.metro().states
    }

    /// The state the metro area implies: `Some` only when it lies in
    /// exactly one. Chicago, which reaches into Indiana, implies none.
    pub fn state(&self) -> Option<StateCode> {
        match self.states() {
            [only] => Some(*only),
            _ => None,
        }
    }

    /// Whether the metro area lies (partly) in `state`.
    pub fn contains(&self, state: StateCode) -> bool {
        self.states().contains(&state)
    }
}

impl fmt::Display for MetroId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for MetroId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "MetroId({})", self.as_str())
    }
}

impl Serialize for MetroId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for MetroId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<MetroId, D::Error> {
        let text = String::deserialize(deserializer)?;
        MetroId::new(&text).ok_or_else(|| serde::de::Error::custom("not a metro area in the list"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::STATE_COUNTRIES;

    fn codes(id: &str) -> Vec<&'static str> {
        MetroId::new(id).unwrap().states().iter().map(|s| s.as_str()).collect()
    }

    #[test]
    fn list_parses() {
        let all = metros();
        assert_eq!(all.len(), 426);
        // Every D127 country has entries, each with its states.
        for cc in STATE_COUNTRIES {
            let of: Vec<&Metro> = all.iter().filter(|m| m.country.as_str() == cc).collect();
            assert!(!of.is_empty(), "{cc}");
            assert!(
                of.iter().all(|m| !m.states.is_empty() && m.states.iter().all(|s| s.country() == m.country)),
                "{cc}"
            );
        }
        assert!(all.iter().filter(|m| !counts_by_state(m.country)).all(|m| m.states.is_empty()));
    }

    #[test]
    fn metro_areas_that_span_states() {
        // Office of Management and Budget, Bulletin 23-01 (US).
        assert_eq!(codes("us-washington"), ["US-DC", "US-VA", "US-MD", "US-WV"]);
        assert_eq!(codes("us-new-york"), ["US-NY", "US-NJ"]);
        assert_eq!(codes("us-chicago"), ["US-IL", "US-IN"]);
        assert_eq!(codes("us-kansas-city"), ["US-MO", "US-KS"]);
        assert_eq!(codes("us-st-louis"), ["US-MO", "US-IL"]);
        assert_eq!(codes("us-philadelphia"), ["US-PA", "US-NJ", "US-DE", "US-MD"]);
        assert_eq!(codes("us-cincinnati"), ["US-OH", "US-KY", "US-IN"]);
        assert_eq!(codes("us-portland"), ["US-OR", "US-WA"]);
        assert_eq!(codes("us-providence"), ["US-RI", "US-MA"]);
        // Statistics Canada, INDEC, the NCR plan, CONAPO, RIDE-DF.
        assert_eq!(codes("ca-ottawa"), ["CA-ON", "CA-QC"]);
        assert_eq!(codes("ar-buenos-aires"), ["AR-C", "AR-B"]);
        assert_eq!(codes("in-delhi"), ["IN-DL", "IN-HR", "IN-UP"]);
        assert_eq!(codes("mx-mexico-city"), ["MX-CMX", "MX-MEX", "MX-HID"]);
        assert_eq!(codes("br-brasilia"), ["BR-DF", "BR-GO", "BR-MG"]);
        // A state is implied only by a metro area in exactly one.
        for multi in ["us-washington", "us-chicago", "ca-ottawa", "ar-buenos-aires", "in-delhi"] {
            assert_eq!(MetroId::new(multi).unwrap().state(), None, "{multi}");
        }
        assert_eq!(MetroId::new("us-seattle").unwrap().state(), StateCode::new("US-WA"));
        assert_eq!(MetroId::new("ca-montreal").unwrap().state(), StateCode::new("CA-QC"));
        let chicago = MetroId::new("us-chicago").unwrap();
        assert!(chicago.contains(StateCode::new("US-IN").unwrap()));
        assert!(!chicago.contains(StateCode::new("US-WI").unwrap()));
    }

    #[test]
    fn the_entries_near_the_threshold_are_marked_unverified() {
        let flagged: Vec<&str> = metros().iter().filter(|m| m.size_unverified).map(|m| m.id).collect();
        assert_eq!(flagged, ["us-providence", "in-chandigarh", "in-tiruchirappalli", "in-guwahati", "ar-mendoza"]);
    }

    #[test]
    fn lookups() {
        let chicago = MetroId::new("us-chicago").unwrap();
        assert_eq!(chicago.metro().name, "Chicago");
        assert_eq!(chicago.country().as_str(), "US");
        let tokyo = MetroId::new("jp-tokyo").unwrap();
        assert_eq!(tokyo.state(), None);
        assert!(tokyo.states().is_empty());
        assert_eq!(MetroId::new("US-CHICAGO"), None);
        assert_eq!(MetroId::new("us-springfield"), None);
        assert_eq!(serde_json::to_string(&chicago).unwrap(), "\"us-chicago\"");
        assert_eq!(serde_json::from_str::<MetroId>("\"jp-tokyo\"").unwrap(), tokyo);
        assert!(serde_json::from_str::<MetroId>("\"xx-nowhere\"").is_err());
        // Two Hyderabads, told apart by country.
        assert_eq!(MetroId::new("in-hyderabad").unwrap().state().unwrap().as_str(), "IN-TS");
        assert_eq!(MetroId::new("pk-hyderabad").unwrap().state(), None);
    }

    #[test]
    fn malformed_lists_are_rejected() {
        assert!(parse("us-x\tUS\tUS-IL\tomb-2023\t-\tX\n").is_ok());
        assert!(parse("us-x\tUS\tUS-IL,US-IN\tomb-2023\tsize\tX\n").is_ok());
        assert!(parse("jp-x\tJP\t-\t-\t-\tX\n").is_ok());
        for bad in [
            "us-x\tUS\t-\t-\t-\tX\n",
            "jp-x\tJP\tUS-IL\tomb-2023\t-\tX\n",
            "us-x\tUS\tCA-ON\tomb-2023\t-\tX\n",
            "us-x\tUS\tUS-IL,CA-ON\tomb-2023\t-\tX\n",
            "us-x\tUS\tUS-IL,US-IL\tomb-2023\t-\tX\n",
            "us-x\tUS\tUS-IL,\tomb-2023\t-\tX\n",
            "us-x\tUS\tus-il\tomb-2023\t-\tX\n",
            "us-x\tUS\tUS-IL\t-\t-\tX\n",
            "us-x\tUS\tUS-IL\tstatcan-2021\t-\tX\n",
            "us-x\tUS\tUS-IL\tnowhere\t-\tX\n",
            "ru-x\tRU\tRU-MOW,RU-MOS\twup-unit\t-\tX\n",
            "jp-x\tJP\t-\tomb-2023\t-\tX\n",
            "us-x\tUS\tUS-IL\tomb-2023\tmaybe\tX\n",
            "de-x\tUS\tUS-IL\tomb-2023\t-\tX\n",
            "us-X\tUS\tUS-IL\tomb-2023\t-\tX\n",
            "us-\tUS\tUS-IL\tomb-2023\t-\tX\n",
            "us-x\tUS\tUS-IL\tomb-2023\t-\t \n",
            "us-x\tUS\tUS-IL\tX\n",
            "us-x\tUS\tUS-IL\tomb-2023\t-\tX\nus-x\tUS\tUS-IL\tomb-2023\t-\tY\n",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }
}
