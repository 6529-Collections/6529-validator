//! The local lookup: the bundled IP databases, the state table and the
//! providers' published lists, verified against the data directory's
//! manifest.
//!
//! A data directory holds `manifest.json` and the files it lists. The fetch
//! script (`scripts/fetch_data.py`) writes both; the tests use the same
//! layout under `tests/fixtures/data`. Only files listed in the manifest
//! are read, and each must match its recorded length and SHA-256.

use std::collections::BTreeMap;
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::path::Path;

use maxminddb::{PathElement, Reader};
use serde::de::DeserializeOwned;
use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::attribution::{attribution, Attribution};
use crate::country::CountryCode;
use crate::ip::SecretIp;
use crate::location::{Confidence, CountryLabel, Location, ProviderLabel, ProviderStep, Source, StateLabel};
use crate::provider::{asn_entry, ProviderClass};
use crate::ranges::{self, RangeSet};
use crate::state::counts_by_state;
use crate::statedb::{Entry, StateDb};

/// The manifest's file name.
pub const MANIFEST: &str = "manifest.json";

/// The data files the crate reads, by name in the data directory.
pub const DATA_FILES: [(&str, Source); 8] = [
    ("dbip-country-lite.mmdb", Source::DbipCountryLite),
    ("dbip-asn-lite.mmdb", Source::DbipAsnLite),
    ("dbip-city-states.bin", Source::DbipCityLite),
    ("ipinfo-lite.mmdb", Source::IpinfoLite),
    ("aws-ip-ranges.json", Source::AwsIpRanges),
    ("google-cloud.json", Source::GoogleCloudRanges),
    ("azure-service-tags.json", Source::AzureServiceTags),
    ("oracle-public-ip-ranges.json", Source::OracleIpRanges),
];

/// An error opening the data directory or reading a database. It names files
/// and sources, never an address.
#[derive(Debug)]
#[non_exhaustive]
pub enum DbError {
    /// A file could not be read.
    Io {
        /// The file name.
        file: String,
        /// What went wrong.
        kind: io::ErrorKind,
    },
    /// The manifest is malformed.
    Manifest {
        /// What is wrong with it.
        reason: String,
    },
    /// A file's length or SHA-256 differs from the manifest.
    Checksum {
        /// The file name.
        file: String,
    },
    /// A file is not in the expected format.
    Format {
        /// The file name.
        file: String,
        /// What is wrong with it.
        reason: String,
    },
    /// The manifest lists none of the data files.
    Empty,
    /// A lookup in a database failed (the file is damaged).
    Lookup {
        /// The database.
        source: Source,
    },
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DbError::Io { file, kind } => write!(f, "cannot read {file}: {kind}"),
            DbError::Manifest { reason } => write!(f, "bad {MANIFEST}: {reason}"),
            DbError::Checksum { file } => write!(f, "{file} does not match its length and SHA-256 in {MANIFEST}"),
            DbError::Format { file, reason } => write!(f, "{file} is not in the expected format: {reason}"),
            DbError::Empty => write!(f, "{MANIFEST} lists none of the data files"),
            DbError::Lookup { source } => write!(f, "lookup in {source:?} failed; the database may be damaged"),
        }
    }
}

impl std::error::Error for DbError {}

#[derive(Deserialize)]
struct Manifest {
    format: u32,
    files: BTreeMap<String, ManifestEntry>,
}

#[derive(Deserialize)]
struct ManifestEntry {
    sha256: String,
    bytes: u64,
}

struct List {
    source: Source,
    class: ProviderClass,
    set: RangeSet,
}

/// The loaded databases and lists.
pub struct Databases {
    dbip_country: Option<Reader<Vec<u8>>>,
    dbip_asn: Option<Reader<Vec<u8>>>,
    states: Option<StateDb>,
    ipinfo: Option<Reader<Vec<u8>>>,
    lists: Vec<List>,
    /// The cloud region table, when not the one compiled in (tests).
    regions: Option<std::sync::Arc<crate::CloudRegions>>,
}

impl fmt::Debug for Databases {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Databases").field("sources", &self.sources()).finish()
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn list_class(source: Source) -> Option<ProviderClass> {
    match source {
        Source::AwsIpRanges => Some(ProviderClass::Aws),
        Source::GoogleCloudRanges => Some(ProviderClass::GoogleCloud),
        Source::AzureServiceTags => Some(ProviderClass::Azure),
        Source::OracleIpRanges => Some(ProviderClass::Oracle),
        _ => None,
    }
}

impl Databases {
    /// No databases: every lookup is unknown.
    pub fn empty() -> Databases {
        Databases { dbip_country: None, dbip_asn: None, states: None, ipinfo: None, lists: Vec::new(), regions: None }
    }

    /// Opens a data directory: reads `manifest.json`, checks the length and
    /// SHA-256 of every data file it lists, and loads them.
    pub fn open(dir: impl AsRef<Path>) -> Result<Databases, DbError> {
        let dir = dir.as_ref();
        let read = |name: &str| {
            std::fs::read(dir.join(name)).map_err(|e| DbError::Io { file: name.to_string(), kind: e.kind() })
        };
        let manifest: Manifest = serde_json::from_slice(&read(MANIFEST)?)
            .map_err(|e| DbError::Manifest { reason: format!("not the expected JSON (line {})", e.line()) })?;
        if manifest.format != 1 {
            return Err(DbError::Manifest { reason: format!("format {} is not 1", manifest.format) });
        }
        let mut dbs = Databases::empty();
        for (name, source) in DATA_FILES {
            let Some(entry) = manifest.files.get(name) else { continue };
            let bytes = read(name)?;
            if bytes.len() as u64 != entry.bytes || hex(&Sha256::digest(&bytes)) != entry.sha256.to_ascii_lowercase() {
                return Err(DbError::Checksum { file: name.to_string() });
            }
            dbs.load(name, source, bytes)?;
        }
        if dbs.sources().is_empty() {
            return Err(DbError::Empty);
        }
        Ok(dbs)
    }

    fn load(&mut self, name: &str, source: Source, bytes: Vec<u8>) -> Result<(), DbError> {
        let format = |reason: String| DbError::Format { file: name.to_string(), reason };
        if let Some(class) = list_class(source) {
            let set = match source {
                Source::AwsIpRanges => ranges::parse_aws(&bytes),
                Source::GoogleCloudRanges => ranges::parse_google_cloud(&bytes),
                Source::AzureServiceTags => ranges::parse_azure(&bytes),
                _ => ranges::parse_oracle(&bytes),
            }
            .map_err(format)?;
            self.lists.push(List { source, class, set });
            return Ok(());
        }
        if source == Source::DbipCityLite {
            self.states = Some(StateDb::parse(&bytes).map_err(format)?);
            return Ok(());
        }
        let reader = Reader::from_source(bytes).map_err(|e| format(e.to_string()))?;
        let kind = &reader.metadata().database_type;
        let (expected, slot) = match source {
            Source::DbipCountryLite => ("DBIP-Country", &mut self.dbip_country),
            Source::DbipAsnLite => ("DBIP-ASN", &mut self.dbip_asn),
            _ => ("ipinfo", &mut self.ipinfo),
        };
        if !kind.starts_with(expected) {
            return Err(format(format!("database type {kind:?} does not start with {expected:?}")));
        }
        *slot = Some(reader);
        Ok(())
    }

    /// The same databases with another cloud region table than the one
    /// compiled in ([`crate::CloudRegions::builtin`]).
    pub fn with_cloud_regions(mut self, table: crate::CloudRegions) -> Databases {
        self.regions = Some(std::sync::Arc::new(table));
        self
    }

    /// The same databases without one source, for an operator who does not
    /// want it used.
    pub fn without(mut self, source: Source) -> Databases {
        match source {
            Source::DbipCountryLite => self.dbip_country = None,
            Source::DbipAsnLite => self.dbip_asn = None,
            Source::DbipCityLite => self.states = None,
            Source::IpinfoLite => self.ipinfo = None,
            _ => self.lists.retain(|l| l.source != source),
        }
        self
    }

    /// The sources loaded.
    pub fn sources(&self) -> Vec<Source> {
        let mut out = Vec::new();
        for (present, source) in [
            (self.dbip_country.is_some(), Source::DbipCountryLite),
            (self.dbip_asn.is_some(), Source::DbipAsnLite),
            (self.states.is_some(), Source::DbipCityLite),
            (self.ipinfo.is_some(), Source::IpinfoLite),
        ] {
            if present {
                out.push(source);
            }
        }
        out.extend(self.lists.iter().map(|l| l.source));
        out
    }

    /// The attributions the interface must show for the loaded data (see
    /// [`crate::attribution`]): DB-IP's and IPinfo's when their files are
    /// loaded. The metro list's attribution is not included: show it with
    /// the list.
    pub fn attribution(&self) -> Vec<&'static Attribution> {
        let loaded = self.sources();
        attribution().iter().filter(|a| a.sources.iter().any(|s| loaded.contains(s))).collect()
    }

    /// Looks an address up and returns the labels. The address is not kept.
    pub fn lookup(&self, ip: &SecretIp) -> Result<Location, DbError> {
        let addr = ip.addr();

        let country_of = |source: Source, reader: &Option<Reader<Vec<u8>>>, path: &[&str]| {
            let text: Option<String> = decode(source, reader.as_ref(), addr, path)?;
            Ok::<_, DbError>((source, text.as_deref().and_then(CountryCode::new)))
        };
        let countries = [
            country_of(Source::DbipCountryLite, &self.dbip_country, &["country", "iso_code"])?,
            country_of(Source::IpinfoLite, &self.ipinfo, &["country_code"])?,
        ];
        let (code, confidence, sources) = combine(&countries);
        let country = CountryLabel::new(code, confidence, sources);
        let state = code.filter(|c| counts_by_state(*c)).map(|country| self.state(addr, country));

        let dbip_asn: Option<u32> =
            decode(Source::DbipAsnLite, self.dbip_asn.as_ref(), addr, &["autonomous_system_number"])?;
        let ipinfo_asn: Option<String> = decode(Source::IpinfoLite, self.ipinfo.as_ref(), addr, &["asn"])?;
        let asns = [(Source::DbipAsnLite, dbip_asn), (Source::IpinfoLite, ipinfo_asn.as_deref().and_then(parse_asn))];
        let provider = self.provider(addr, &asns);

        // A hosting provider's address: where in its network (B78), from
        // the cloud region table.
        let region = (provider.class.hosting() == Some(true))
            .then(|| {
                self.regions.as_deref().unwrap_or_else(|| crate::CloudRegions::builtin()).region(provider.class, ip)
            })
            .flatten();
        let mut location = Location::new(country, state, provider);
        location.region = region;
        Ok(location)
    }

    /// The state label for an address whose country is a D127 country.
    /// One source (DB-IP City Lite), so at most `Single`. A table entry in
    /// another country than the country label is a conflict: no state.
    fn state(&self, addr: IpAddr, country: CountryCode) -> StateLabel {
        let source = vec![Source::DbipCityLite];
        match self.states.as_ref().and_then(|db| db.lookup(addr)) {
            Some(Entry::State(s)) if s.country() == country => StateLabel::new(Some(s), Confidence::Single, source),
            Some(Entry::State(_)) => StateLabel::new(None, Confidence::Conflict, source),
            Some(Entry::Country(c)) if c != country => StateLabel::new(None, Confidence::Conflict, source),
            Some(Entry::Country(_)) | None => StateLabel::missing(),
        }
    }

    fn provider(&self, addr: IpAddr, asns: &[(Source, Option<u32>)]) -> ProviderLabel {
        // The ASN step's answer per database that had an ASN: the table's
        // class, or None for an ASN the table does not list (or a mixed one
        // whose provider's list is loaded).
        let by_asn: Vec<(Source, Option<ProviderClass>)> =
            asns.iter().filter_map(|&(source, asn)| asn.map(|asn| (source, self.asn_class(asn)))).collect();
        // A mixed ASN (one that also carries the provider's own services)
        // labels an address only without the provider's list, and then at
        // most as `Single`: the databases agreeing on the ASN do not make
        // the address a cloud one.
        let mixed = asns.iter().any(|&(_, asn)| asn.and_then(asn_entry).is_some_and(|e| e.mixed));

        // Step 1: the published lists.
        let hits: Vec<&List> = self.lists.iter().filter(|l| l.set.contains(addr)).collect();
        if let Some(first) = hits.first() {
            if hits.iter().any(|l| l.class != first.class) {
                return ProviderLabel::unlabelled(Confidence::Conflict, hits.iter().map(|l| l.source).collect());
            }
            let mut sources: Vec<Source> = hits.iter().map(|l| l.source).collect();
            sources.extend(by_asn.iter().filter(|(_, c)| *c == Some(first.class)).map(|(s, _)| *s));
            let confidence = if sources.len() >= 2 { Confidence::Agreed } else { Confidence::Single };
            return ProviderLabel::new(first.class, ProviderStep::PublishedList, confidence, sources);
        }

        // Step 2: the announcing network. Every database that had an ASN
        // must map to the same class; one that maps to a different class,
        // or to none, is a conflict: never guess.
        let mapped: Vec<(Source, ProviderClass)> = by_asn.iter().filter_map(|&(s, c)| c.map(|c| (s, c))).collect();
        let Some(&(_, class)) = mapped.first() else {
            return ProviderLabel::unlabelled(Confidence::Missing, Vec::new());
        };
        if mapped.len() != by_asn.len() || mapped.iter().any(|&(_, c)| c != class) {
            return ProviderLabel::unlabelled(Confidence::Conflict, by_asn.iter().map(|&(s, _)| s).collect());
        }
        let confidence = if mapped.len() >= 2 && !mixed { Confidence::Agreed } else { Confidence::Single };
        ProviderLabel::new(class, ProviderStep::Asn, confidence, mapped.iter().map(|&(s, _)| s).collect())
    }

    fn asn_class(&self, asn: u32) -> Option<ProviderClass> {
        let entry = asn_entry(asn)?;
        if entry.mixed && self.lists.iter().any(|l| l.class == entry.class) {
            return None;
        }
        Some(entry.class)
    }
}

/// Combines the countries from independent databases. Databases without
/// an answer do not count. Every answer the same: that value, `Agreed` for
/// two or more and `Single` for one. Answers differ: no value, `Conflict`.
fn combine<T: Copy + PartialEq>(answers: &[(Source, Option<T>)]) -> (Option<T>, Confidence, Vec<Source>) {
    let given: Vec<(Source, T)> = answers.iter().filter_map(|&(s, v)| v.map(|v| (s, v))).collect();
    let sources: Vec<Source> = given.iter().map(|(s, _)| *s).collect();
    let Some(&(_, first)) = given.first() else {
        return (None, Confidence::Missing, Vec::new());
    };
    if given.iter().any(|(_, v)| *v != first) {
        return (None, Confidence::Conflict, sources);
    }
    let confidence = if given.len() >= 2 { Confidence::Agreed } else { Confidence::Single };
    (Some(first), confidence, sources)
}

/// IPinfo writes ASNs as `AS15169`.
fn parse_asn(text: &str) -> Option<u32> {
    let digits = text.strip_prefix("AS")?;
    if digits.is_empty() || digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

/// One field of the record for an address, or `None` if the database has no
/// record or the record lacks the field. Errors carry only the source.
fn decode<T: DeserializeOwned>(
    source: Source,
    reader: Option<&Reader<Vec<u8>>>,
    addr: IpAddr,
    path: &[&str],
) -> Result<Option<T>, DbError> {
    let Some(reader) = reader else { return Ok(None) };
    if addr.is_ipv6() && reader.metadata().ip_version == 4 {
        return Ok(None);
    }
    let fail = |_| DbError::Lookup { source };
    let result = reader.lookup(addr).map_err(fail)?;
    if !result.has_data() {
        return Ok(None);
    }
    let path: Vec<PathElement<'_>> = path.iter().map(|k| PathElement::Key(k)).collect();
    result.decode_path(&path).map_err(fail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asn_text() {
        assert_eq!(parse_asn("AS24940"), Some(24940));
        assert_eq!(parse_asn("AS4294967295"), Some(u32::MAX));
        for bad in ["", "AS", "24940", "as24940", "AS-1", "AS4294967296", "AS 1", "AS12345678901"] {
            assert_eq!(parse_asn(bad), None, "{bad}");
        }
    }

    #[test]
    fn combining_answers() {
        use Source::*;
        let de = CountryCode::new("DE");
        let fr = CountryCode::new("FR");
        assert_eq!(
            combine(&[(DbipCountryLite, de), (IpinfoLite, de)]),
            (de, Confidence::Agreed, vec![DbipCountryLite, IpinfoLite])
        );
        assert_eq!(
            combine(&[(DbipCountryLite, de), (IpinfoLite, None)]),
            (de, Confidence::Single, vec![DbipCountryLite])
        );
        assert_eq!(
            combine(&[(DbipCountryLite, de), (IpinfoLite, fr)]),
            (None, Confidence::Conflict, vec![DbipCountryLite, IpinfoLite])
        );
        assert_eq!(
            combine::<CountryCode>(&[(DbipCountryLite, None), (IpinfoLite, None)]),
            (None, Confidence::Missing, vec![])
        );
    }
}
