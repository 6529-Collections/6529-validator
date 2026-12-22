//! ISO 3166-1 alpha-2 country codes.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The 249 officially assigned ISO 3166-1 alpha-2 codes, sorted, two
/// letters each.
const ASSIGNED: &str = concat!(
    "ADAEAFAGAIALAMAOAQARASATAUAWAXAZ",
    "BABBBDBEBFBGBHBIBJBLBMBNBOBQBRBSBTBVBWBYBZ",
    "CACCCDCFCGCHCICKCLCMCNCOCRCUCVCWCXCYCZ",
    "DEDJDKDMDODZ",
    "ECEEEGEHERESET",
    "FIFJFKFMFOFR",
    "GAGBGDGEGFGGGHGIGLGMGNGPGQGRGSGTGUGWGY",
    "HKHMHNHRHTHU",
    "IDIEILIMINIOIQIRISIT",
    "JEJMJOJP",
    "KEKGKHKIKMKNKPKRKWKYKZ",
    "LALBLCLILKLRLSLTLULVLY",
    "MAMCMDMEMFMGMHMKMLMMMNMOMPMQMRMSMTMUMVMWMXMYMZ",
    "NANCNENFNGNINLNONPNRNUNZ",
    "OM",
    "PAPEPFPGPHPKPLPMPNPRPSPTPWPY",
    "QA",
    "RERORSRURW",
    "SASBSCSDSESGSHSISJSKSLSMSNSOSRSSSTSVSXSYSZ",
    "TCTDTFTGTHTJTKTLTMTNTOTRTTTVTWTZ",
    "UAUGUMUSUYUZ",
    "VAVCVEVGVIVNVU",
    "WFWS",
    "YEYT",
    "ZAZMZW",
);

/// Kosovo. User-assigned in ISO 3166-1, but used by the European Commission,
/// DB-IP and IPinfo, so a database answer of `XK` is a real country.
const KOSOVO: [u8; 2] = *b"XK";

fn assigned(code: [u8; 2]) -> bool {
    if code == KOSOVO {
        return true;
    }
    let table = ASSIGNED.as_bytes();
    let (mut lo, mut hi) = (0, table.len() / 2);
    while lo < hi {
        let mid = (lo + hi) / 2;
        let entry = [table[2 * mid], table[2 * mid + 1]];
        match entry.cmp(&code) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => return true,
        }
    }
    false
}

/// An ISO 3166-1 alpha-2 country code, such as `DE`.
///
/// Only assigned codes (and `XK`, Kosovo) are accepted: `ZZ` (DB-IP's
/// "unknown"), other user-assigned codes and the region codes `EU` and `AP`
/// that some databases use are not countries, and parsing them fails. Input
/// is case-insensitive and stored in upper case.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CountryCode([u8; 2]);

impl CountryCode {
    /// Parses a code; `None` unless it is an assigned alpha-2 code.
    pub fn new(code: &str) -> Option<CountryCode> {
        let bytes = code.as_bytes();
        if bytes.len() != 2 || !bytes.iter().all(u8::is_ascii_alphabetic) {
            return None;
        }
        let upper = [bytes[0].to_ascii_uppercase(), bytes[1].to_ascii_uppercase()];
        assigned(upper).then_some(CountryCode(upper))
    }

    /// The code, in upper case.
    pub fn as_str(&self) -> &str {
        // Both bytes are ASCII letters by construction.
        std::str::from_utf8(&self.0).unwrap_or("??")
    }
}

impl fmt::Display for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Debug for CountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CountryCode({})", self.as_str())
    }
}

/// The error for a string that is not an assigned alpha-2 code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvalidCountryCode;

impl fmt::Display for InvalidCountryCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not an assigned ISO 3166-1 alpha-2 country code")
    }
}

impl std::error::Error for InvalidCountryCode {}

impl FromStr for CountryCode {
    type Err = InvalidCountryCode;

    fn from_str(s: &str) -> Result<CountryCode, InvalidCountryCode> {
        CountryCode::new(s).ok_or(InvalidCountryCode)
    }
}

impl Serialize for CountryCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for CountryCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<CountryCode, D::Error> {
        let text = String::deserialize(deserializer)?;
        CountryCode::new(&text).ok_or_else(|| serde::de::Error::custom(InvalidCountryCode))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_and_complete() {
        let table = ASSIGNED.as_bytes();
        assert_eq!(table.len(), 2 * 249);
        for pair in table.chunks(2).collect::<Vec<_>>().windows(2) {
            assert!(pair[0] < pair[1], "{:?} then {:?}", pair[0], pair[1]);
        }
        for code in table.chunks(2) {
            assert!(code.iter().all(u8::is_ascii_uppercase));
        }
    }

    #[test]
    fn parses_assigned_codes() {
        for code in ["DE", "us", "Jp", "XK", "AD", "ZW", "GB"] {
            let parsed = CountryCode::new(code).unwrap();
            assert_eq!(parsed.as_str(), code.to_ascii_uppercase());
        }
    }

    #[test]
    fn rejects_everything_else() {
        for code in ["ZZ", "XX", "EU", "AP", "AA", "QZ", "UK", "A1", "", "D", "DEU", "D\u{e9}", "12"] {
            assert_eq!(CountryCode::new(code), None, "{code}");
        }
    }

    #[test]
    fn serde_round_trip() {
        let de = CountryCode::new("de").unwrap();
        assert_eq!(serde_json::to_string(&de).unwrap(), "\"DE\"");
        assert_eq!(serde_json::from_str::<CountryCode>("\"fr\"").unwrap().as_str(), "FR");
        assert!(serde_json::from_str::<CountryCode>("\"ZZ\"").is_err());
        assert_eq!(format!("{de:?}"), "CountryCode(DE)");
        assert_eq!(de.to_string(), "DE");
    }
}
