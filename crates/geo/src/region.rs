//! Where in its provider's network a data center's address is (B78;
//! the network D159: "a city or region for data centers from the providers'
//! own address lists").
//!
//! [`CloudRegions`] maps the address ranges of nine hosting providers to a
//! region code (AWS `ip-ranges.json`, Google Cloud `cloud.json`, Azure's
//! `AzureCloud.<region>` service tags, Oracle `public_ip_ranges.json`) or a
//! city (the RFC 8805 geofeeds of DigitalOcean, Linode/Akamai, Vultr,
//! Hetzner and Contabo). `scripts/cloud_regions.py` builds it from each
//! provider's own list at a release cut, the most specific prefix winning,
//! into `tables/cloud-regions.bin`, which is compiled in
//! ([`CloudRegions::builtin`]); `tables/cloud-regions.json` says when and
//! from what. `tables/cloud-regions.tsv` names the city of each region
//! code ([`region_city`]), from the providers' own pages.
//!
//! Every validator looks up a data center's address in it, its own and a
//! peer's it sees, as it does for the country and the provider: nothing
//! is fetched at run time, and the address is not kept.

use std::net::IpAddr;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

use crate::{CountryCode, ProviderClass, SecretIp};

/// The city of each region code.
const CITIES: &str = include_str!("../tables/cloud-regions.tsv");
/// The ranges, as `scripts/cloud_regions.py` wrote them.
const TABLE: &[u8] = include_bytes!("../tables/cloud-regions.bin");
/// When and from what the ranges were built.
pub const CLOUD_REGIONS_MANIFEST: &str = include_str!("../tables/cloud-regions.json");

const MAGIC: &[u8] = b"6529-cloud-regions 1\n";

/// Where a data center's address is in its provider's network.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloudRegion {
    /// The provider whose list holds the address.
    pub provider: ProviderClass,
    /// The region code, as the provider's list spells it (`eu-central-1`);
    /// `None` for a geofeed, which names cities.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// The city, or the area the provider names when it names no city.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub city: Option<String>,
    /// The country of the region or city, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub country: Option<CountryCode>,
}

impl CloudRegion {
    /// For people: "Frankfurt (eu-central-1)", "Frankfurt" from a geofeed,
    /// or "me-west-1" for a code no page names a city for.
    pub fn label(&self) -> String {
        match (&self.city, &self.code) {
            (Some(city), Some(code)) => format!("{city} ({code})"),
            (Some(city), None) => city.clone(),
            (None, Some(code)) => code.clone(),
            (None, None) => self.provider.label().to_string(),
        }
    }
}

/// The table's rows of region codes: (provider, code, city, country).
pub fn region_table() -> Vec<(ProviderClass, &'static str, Option<&'static str>, Option<CountryCode>)> {
    CITIES
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .filter_map(|l| {
            let mut f = l.split('\t');
            let (p, c, city, country) = (f.next()?, f.next()?, f.next()?, f.next()?);
            Some((provider_of_slug(p)?, c, (city != "-").then_some(city), CountryCode::new(country)))
        })
        .collect()
}

/// The city and country the table names for a provider's region code;
/// `None` for a code it does not hold.
pub fn region_city(provider: ProviderClass, code: &str) -> Option<(Option<&'static str>, Option<CountryCode>)> {
    region_table().into_iter().find(|r| r.0 == provider && r.1 == code).map(|r| (r.2, r.3))
}

/// The providers the table can hold, with their names in its files.
const PROVIDERS: [(u8, &str, ProviderClass); 9] = [
    (1, "aws", ProviderClass::Aws),
    (2, "google_cloud", ProviderClass::GoogleCloud),
    (3, "azure", ProviderClass::Azure),
    (4, "oracle", ProviderClass::Oracle),
    (5, "digitalocean", ProviderClass::DigitalOcean),
    (6, "linode_akamai", ProviderClass::LinodeAkamai),
    (7, "vultr", ProviderClass::Vultr),
    (8, "hetzner", ProviderClass::Hetzner),
    (9, "contabo", ProviderClass::Contabo),
];

fn provider_of_slug(slug: &str) -> Option<ProviderClass> {
    PROVIDERS.iter().find(|p| p.1 == slug).map(|p| p.2)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Place {
    Code(String),
    City(String, Option<CountryCode>),
}

/// One provider's ranges: where its IPv4 and IPv6 records start in the
/// table, and how many there are.
#[derive(Clone, Copy, Debug)]
struct Section {
    provider: ProviderClass,
    v4: (usize, usize),
    v6: (usize, usize),
}

const V4_RECORD: usize = 10;
const V6_RECORD: usize = 34;

/// The cloud region table: address ranges of hosting providers, each with
/// its region code or city.
#[derive(Clone, Debug)]
pub struct CloudRegions {
    bytes: std::borrow::Cow<'static, [u8]>,
    places: Vec<Place>,
    sections: Vec<Section>,
}

/// Why a table was refused. Carries no address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TableError(&'static str);

impl std::fmt::Display for TableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cloud region table: {}", self.0)
    }
}

impl std::error::Error for TableError {}

impl CloudRegions {
    /// The table compiled into this build, read once.
    pub fn builtin() -> &'static CloudRegions {
        static BUILTIN: OnceLock<CloudRegions> = OnceLock::new();
        BUILTIN.get_or_init(|| {
            CloudRegions::read(std::borrow::Cow::Borrowed(TABLE)).unwrap_or_else(|_| CloudRegions {
                bytes: std::borrow::Cow::Borrowed(&[]),
                places: Vec::new(),
                sections: Vec::new(),
            })
        })
    }

    /// A table in the format of `scripts/cloud_regions.py`.
    ///
    /// # Errors
    ///
    /// Not that format, or ranges that are not sorted and apart.
    pub fn from_bytes(bytes: Vec<u8>) -> Result<CloudRegions, TableError> {
        CloudRegions::read(std::borrow::Cow::Owned(bytes))
    }

    fn read(bytes: std::borrow::Cow<'static, [u8]>) -> Result<CloudRegions, TableError> {
        let b: &[u8] = &bytes;
        let mut at = MAGIC.len();
        if !b.starts_with(MAGIC) {
            return Err(TableError("not a cloud region table"));
        }
        let take = |at: &mut usize, n: usize| -> Result<&[u8], TableError> {
            let s = b.get(*at..at.checked_add(n).ok_or(TableError("too long"))?).ok_or(TableError("cut short"))?;
            *at += n;
            Ok(s)
        };
        let u32_at = |s: &[u8]| u32::from_be_bytes([s[0], s[1], s[2], s[3]]);
        let n = u16::from_be_bytes(take(&mut at, 2)?.try_into().map_err(|_| TableError("cut short"))?);
        let mut places = Vec::with_capacity(usize::from(n));
        for _ in 0..n {
            let head = take(&mut at, 2)?;
            let (kind, len) = (head[0], usize::from(head[1]));
            let text = std::str::from_utf8(take(&mut at, len)?).map_err(|_| TableError("a name is not UTF-8"))?;
            let country = std::str::from_utf8(take(&mut at, 2)?).ok().and_then(CountryCode::new);
            places.push(match kind {
                1 => Place::Code(text.to_string()),
                2 => Place::City(text.to_string(), country),
                _ => return Err(TableError("an unknown kind of place")),
            });
        }
        let count = take(&mut at, 1)?[0];
        let mut sections = Vec::with_capacity(usize::from(count));
        for _ in 0..count {
            let id = take(&mut at, 1)?[0];
            let provider =
                PROVIDERS.iter().find(|p| p.0 == id).map(|p| p.2).ok_or(TableError("an unknown provider"))?;
            let n4 = u32_at(take(&mut at, 4)?) as usize;
            let v4 = (at, n4);
            take(&mut at, n4.checked_mul(V4_RECORD).ok_or(TableError("too long"))?)?;
            let n6 = u32_at(take(&mut at, 4)?) as usize;
            let v6 = (at, n6);
            take(&mut at, n6.checked_mul(V6_RECORD).ok_or(TableError("too long"))?)?;
            sections.push(Section { provider, v4, v6 });
        }
        if at != b.len() {
            return Err(TableError("trailing bytes"));
        }
        let table = CloudRegions { bytes, places, sections };
        table.check()?;
        Ok(table)
    }

    /// Every range is sorted, apart from the next, and names a place.
    fn check(&self) -> Result<(), TableError> {
        for s in &self.sections {
            let mut last: Option<u128> = None;
            for i in 0..s.v4.1 {
                let (first, end, place) = self.v4(s, i);
                if first > end
                    || last.is_some_and(|l| u128::from(first) <= l)
                    || usize::from(place) >= self.places.len()
                {
                    return Err(TableError("IPv4 ranges out of order"));
                }
                last = Some(u128::from(end));
            }
            let mut last: Option<u128> = None;
            for i in 0..s.v6.1 {
                let (first, end, place) = self.v6(s, i);
                if first > end || last.is_some_and(|l| first <= l) || usize::from(place) >= self.places.len() {
                    return Err(TableError("IPv6 ranges out of order"));
                }
                last = Some(end);
            }
        }
        Ok(())
    }

    fn v4(&self, s: &Section, i: usize) -> (u32, u32, u16) {
        let r = &self.bytes[s.v4.0 + i * V4_RECORD..s.v4.0 + (i + 1) * V4_RECORD];
        (
            u32::from_be_bytes([r[0], r[1], r[2], r[3]]),
            u32::from_be_bytes([r[4], r[5], r[6], r[7]]),
            u16::from_be_bytes([r[8], r[9]]),
        )
    }

    fn v6(&self, s: &Section, i: usize) -> (u128, u128, u16) {
        let r = &self.bytes[s.v6.0 + i * V6_RECORD..s.v6.0 + (i + 1) * V6_RECORD];
        let mut a = [0u8; 16];
        let mut b = [0u8; 16];
        a.copy_from_slice(&r[..16]);
        b.copy_from_slice(&r[16..32]);
        (u128::from_be_bytes(a), u128::from_be_bytes(b), u16::from_be_bytes([r[32], r[33]]))
    }

    /// The providers the table holds ranges of.
    pub fn providers(&self) -> Vec<ProviderClass> {
        self.sections.iter().map(|s| s.provider).collect()
    }

    /// How many ranges it holds.
    pub fn len(&self) -> usize {
        self.sections.iter().map(|s| s.v4.1 + s.v6.1).sum()
    }

    /// Whether it holds no range.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Where `ip` is in `provider`'s network: its region code with the
    /// city the code table names, or a geofeed's city. `None` outside the
    /// provider's ranges.
    pub fn region(&self, provider: ProviderClass, ip: &SecretIp) -> Option<CloudRegion> {
        let s = self.sections.iter().find(|s| s.provider == provider)?;
        let place = match ip.addr().to_canonical() {
            IpAddr::V4(a) => {
                let x = u32::from(a);
                let i = partition(s.v4.1, |i| self.v4(s, i).0 <= x);
                (i > 0).then(|| self.v4(s, i - 1)).filter(|r| x <= r.1)?.2
            }
            IpAddr::V6(a) => {
                let x = u128::from(a);
                let i = partition(s.v6.1, |i| self.v6(s, i).0 <= x);
                (i > 0).then(|| self.v6(s, i - 1)).filter(|r| x <= r.1)?.2
            }
        };
        Some(match &self.places[usize::from(place)] {
            Place::Code(code) => {
                let (city, country) = region_city(provider, code).unwrap_or((None, None));
                CloudRegion { provider, code: Some(code.clone()), city: city.map(str::to_string), country }
            }
            Place::City(city, country) => {
                CloudRegion { provider, code: None, city: Some(city.clone()), country: *country }
            }
        })
    }
}

/// The first index in `0..n` for which `below` is false; `below` holds for
/// a prefix of the indexes.
fn partition(n: usize, below: impl Fn(usize) -> bool) -> usize {
    let (mut lo, mut hi) = (0, n);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        if below(mid) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    lo
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    fn ip(s: &str) -> SecretIp {
        SecretIp::new(s.parse().unwrap())
    }

    /// One provider's ranges: (first, last, place).
    type Ranges<'a> = Vec<(&'a str, &'a str, u16)>;

    /// A table in the script's format: places (kind, name, country), and
    /// per provider id its IPv4 and IPv6 (first, last, place) ranges.
    pub(crate) fn table(places: &[(u8, &str, &str)], sections: &[(u8, Ranges<'_>)]) -> Vec<u8> {
        let mut b = MAGIC.to_vec();
        b.extend((places.len() as u16).to_be_bytes());
        for (kind, name, country) in places {
            b.extend([*kind, name.len() as u8]);
            b.extend(name.as_bytes());
            b.extend(country.as_bytes());
        }
        b.push(sections.len() as u8);
        for (id, ranges) in sections {
            b.push(*id);
            let parse = |s: &str| s.parse::<IpAddr>().unwrap();
            let v4: Vec<_> = ranges.iter().filter(|r| parse(r.0).is_ipv4()).collect();
            let v6: Vec<_> = ranges.iter().filter(|r| parse(r.0).is_ipv6()).collect();
            b.extend((v4.len() as u32).to_be_bytes());
            for (f, l, p) in v4 {
                for x in [f, l] {
                    let IpAddr::V4(a) = parse(x) else { unreachable!() };
                    b.extend(u32::from(a).to_be_bytes());
                }
                b.extend(p.to_be_bytes());
            }
            b.extend((v6.len() as u32).to_be_bytes());
            for (f, l, p) in v6 {
                for x in [f, l] {
                    let IpAddr::V6(a) = parse(x) else { unreachable!() };
                    b.extend(u128::from(a).to_be_bytes());
                }
                b.extend(p.to_be_bytes());
            }
        }
        b
    }

    pub(crate) fn sample() -> CloudRegions {
        CloudRegions::from_bytes(table(
            &[(1, "eu-central-1", "--"), (1, "us-east-1", "--"), (2, "Falkenstein", "DE"), (1, "me-west-1", "--")],
            &[
                (
                    1,
                    vec![
                        ("192.0.2.0", "192.0.2.255", 3),
                        ("198.51.100.0", "198.51.100.31", 0),
                        ("198.51.100.32", "198.51.100.63", 1),
                        ("198.51.100.64", "198.51.100.191", 0),
                        ("2001:db8:1::", "2001:db8:1:ffff:ffff:ffff:ffff:ffff", 0),
                    ],
                ),
                (8, vec![("203.0.113.0", "203.0.113.63", 2)]),
            ],
        ))
        .unwrap()
    }

    #[test]
    fn the_table_names_frankfurt_for_each_providers_frankfurt_region() {
        for (p, code) in [
            (ProviderClass::Aws, "eu-central-1"),
            (ProviderClass::GoogleCloud, "europe-west3"),
            (ProviderClass::Azure, "germanywc"),
            (ProviderClass::Oracle, "eu-frankfurt-1"),
        ] {
            assert_eq!(region_city(p, code), Some((Some("Frankfurt"), CountryCode::new("DE"))), "{p:?} {code}");
        }
        assert_eq!(region_city(ProviderClass::Aws, "me-west-1"), Some((None, None)), "a code no page places");
        assert_eq!(region_city(ProviderClass::Aws, "no-such-1"), None);
        let rows = region_table();
        assert!(rows.len() > 200, "{}", rows.len());
        let mut keys: Vec<_> = rows.iter().map(|r| (r.0, r.1)).collect();
        keys.sort();
        let n = keys.len();
        keys.dedup();
        assert_eq!(keys.len(), n, "each code once per provider");
    }

    #[test]
    fn a_range_gives_its_region_or_city() {
        let t = sample();
        let at = |p, s: &str| t.region(p, &ip(s)).map(|r| r.label());
        assert_eq!(at(ProviderClass::Aws, "198.51.100.5").as_deref(), Some("Frankfurt (eu-central-1)"));
        assert_eq!(at(ProviderClass::Aws, "198.51.100.40").as_deref(), Some("Northern Virginia (us-east-1)"));
        assert_eq!(at(ProviderClass::Aws, "198.51.100.191").as_deref(), Some("Frankfurt (eu-central-1)"));
        assert_eq!(at(ProviderClass::Aws, "198.51.100.192"), None, "past the last range");
        assert_eq!(at(ProviderClass::Aws, "192.0.2.9").as_deref(), Some("me-west-1"), "a code with no city");
        assert_eq!(at(ProviderClass::Aws, "2001:db8:1::7").as_deref(), Some("Frankfurt (eu-central-1)"));
        assert_eq!(at(ProviderClass::Aws, "::ffff:198.51.100.5").as_deref(), Some("Frankfurt (eu-central-1)"));
        assert_eq!(at(ProviderClass::Aws, "203.0.113.1"), None, "another provider's range");
        let r = t.region(ProviderClass::Hetzner, &ip("203.0.113.1")).unwrap();
        assert_eq!((r.label(), r.code, r.country), ("Falkenstein".to_string(), None, CountryCode::new("DE")));
        assert_eq!(at(ProviderClass::Azure, "198.51.100.5"), None, "no section");
        assert_eq!(t.providers(), [ProviderClass::Aws, ProviderClass::Hetzner]);
        assert_eq!(t.len(), 6);
    }

    #[test]
    fn a_malformed_table_is_refused() {
        let good = table(&[(1, "eu-central-1", "--")], &[(1, vec![("198.51.100.0", "198.51.100.9", 0)])]);
        assert!(CloudRegions::from_bytes(good.clone()).is_ok());
        assert!(CloudRegions::from_bytes(good[..good.len() - 1].to_vec()).is_err(), "cut short");
        let mut more = good.clone();
        more.push(0);
        assert!(CloudRegions::from_bytes(more).is_err(), "trailing");
        assert!(CloudRegions::from_bytes(b"something else".to_vec()).is_err());
        let out_of_order = table(
            &[(1, "a", "--")],
            &[(1, vec![("198.51.100.10", "198.51.100.20", 0), ("198.51.100.0", "198.51.100.5", 0)])],
        );
        assert!(CloudRegions::from_bytes(out_of_order).is_err());
        let bad_place = table(&[(1, "a", "--")], &[(1, vec![("198.51.100.0", "198.51.100.5", 1)])]);
        assert!(CloudRegions::from_bytes(bad_place).is_err());
        let bad_provider = table(&[(1, "a", "--")], &[(42, vec![])]);
        assert!(CloudRegions::from_bytes(bad_provider).is_err());
        let e = CloudRegions::from_bytes(b"x".to_vec()).unwrap_err().to_string();
        assert!(e.starts_with("cloud region table:"), "{e}");
    }

    /// The table this build carries: the manifest's bytes and SHA-256, all
    /// nine providers, and every region code of a list in the city table.
    #[test]
    fn the_builtin_table_is_the_one_its_manifest_names() {
        use sha2::{Digest, Sha256};
        let m: serde_json::Value = serde_json::from_str(CLOUD_REGIONS_MANIFEST).unwrap();
        let hex: String = Sha256::digest(TABLE).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(m["sha256"].as_str(), Some(hex.as_str()), "rerun scripts/cloud_regions.py");
        assert_eq!(m["bytes"].as_u64(), Some(TABLE.len() as u64));
        let t = CloudRegions::builtin();
        assert!(t.len() > 10_000, "{}", t.len());
        let mut providers = t.providers();
        providers.sort();
        let mut all: Vec<ProviderClass> = PROVIDERS.iter().map(|p| p.2).collect();
        all.sort();
        assert_eq!(providers, all);
        let codes = region_table();
        for p in &t.places {
            if let Place::Code(c) = p {
                assert!(codes.iter().any(|r| r.1 == c), "{c} is in no row of cloud-regions.tsv");
            }
        }
        let built = m["built"].as_str().unwrap();
        assert_eq!(built.len(), 10, "{built}");
        assert!(m["sources"].as_array().unwrap().iter().all(|s| s["terms"].as_str().is_some_and(|t| !t.is_empty())));
    }
}
