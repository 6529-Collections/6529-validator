//! A validator's own country, state and provider class, worked out on its
//! own machine (the network D126 and D127, P53 §15.3, amending D124).
//!
//! Validators hide their IP behind Tor, so the network cannot see where
//! they run. Each validator therefore:
//! 1. learns its public IP outside Tor ([`discovery`]): from the home
//!    router over UPnP IGD or NAT-PMP, whose public answer is accepted on
//!    its own; only when the router gives no usable public answer, from
//!    several unrelated echo services (STUN, DNS whoami, at most one HTTPS
//!    echo), asked in random order at random times, carrying no validator
//!    data, two of which, run by different operators, must agree. Private,
//!    shared (CGNAT) and bogon answers are refused;
//! 2. looks the IP up locally ([`Databases`]): DB-IP Lite and IPinfo Lite
//!    for the country and the announcing network, a state table derived
//!    from DB-IP City Lite for the state or province in the nine countries
//!    D127 names, and the providers' published lists (AWS, Google Cloud,
//!    Azure, Oracle) and a curated ASN table ([`ASN_TABLE`]) for the
//!    provider class;
//! 3. keeps only a [`Location`]: the country (ISO 3166-1 alpha-2), the state
//!    (ISO 3166-2) where D127 applies, the provider class, how sure each is,
//!    and which sources agreed.
//!
//! The operator confirms or corrects each label and may choose a large
//! metro area ([`metros`]); a city is never derived from the IP. What leaves
//! the node is a [`Payload`]: the country, the state where D127 applies,
//! the provider class, the chosen metro area and the opt-in flags. Each of
//! country, state and metro area is published per validator only if the
//! operator opts in ([`Settings`]); all three are off by default. Location
//! never weighs, rewards or excludes anyone (D59).
//!
//! The IP never leaves this crate. It exists only as a [`SecretIp`], which
//! cannot be printed, serialized, compared or converted back, and no error,
//! event, log record or result carries it. The data files are not part of
//! the source: `scripts/fetch_data.py` downloads them into a data directory
//! with a SHA-256 manifest, and [`attribution`] gives the words the
//! interface must show (`DATA-LICENSES.md` has the licences).
//!
//! ```no_run
//! # #[cfg(feature = "system")]
//! # fn main() -> Result<(), geo::Error> {
//! let databases = geo::Databases::open("data")?;
//! let settings = geo::Settings::default();
//! let located = geo::locate(&geo::Discovery::system(), &databases, &settings)?;
//! let payload = located.payload(&settings);
//! println!("{:?} {:?} {}", payload.country, payload.state, payload.provider);
//! # Ok(())
//! # }
//! # #[cfg(not(feature = "system"))]
//! # fn main() {}
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod discovery;

mod attribution;
mod country;
mod ip;
mod location;
mod lookup;
mod metro;
mod provider;
mod ranges;
mod region;
mod state;
mod statedb;

use std::fmt;

pub use attribution::{attribution, Attribution};
pub use country::{CountryCode, InvalidCountryCode};
pub use discovery::{Discovered, Discovery, DiscoveryError};
pub use ip::{scope, AddressScope, Family, SecretIp};
pub use location::{
    Confidence, CountryLabel, Location, Payload, ProviderLabel, ProviderStep, Settings, SettingsError, Source,
    StateLabel,
};
pub use lookup::{Databases, DbError, DATA_FILES, MANIFEST};
pub use metro::{metros, Metro, MetroId};
pub use provider::{asn_entry, AsnEntry, ProviderClass, ASN_TABLE};
pub use region::{region_city, region_table, CloudRegion, CloudRegions, TableError, CLOUD_REGIONS_MANIFEST};
pub use state::{counts_by_state, states, State, StateCode, STATE_COUNTRIES};

/// Discovery or lookup failed. Carries no address.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// Neither the router nor two independent echo services gave the
    /// public address.
    Discovery(DiscoveryError),
    /// The databases could not be read.
    Database(DbError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Discovery(e) => write!(f, "address discovery: {e}"),
            Error::Database(e) => write!(f, "location databases: {e}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Discovery(e) => Some(e),
            Error::Database(e) => Some(e),
        }
    }
}

impl From<DiscoveryError> for Error {
    fn from(e: DiscoveryError) -> Error {
        Error::Discovery(e)
    }
}

impl From<DbError> for Error {
    fn from(e: DbError) -> Error {
        Error::Database(e)
    }
}

/// The result of [`locate`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct Located {
    /// What discovery and lookup found, before the operator's corrections;
    /// `None` when the settings override every label and nothing was
    /// looked up. Show it to the operator next to [`Located::effective`].
    pub detected: Option<Location>,
    /// The labels to use: the detected ones with the operator's corrections
    /// applied.
    pub effective: Location,
}

impl Located {
    /// What may leave the node, from the effective labels: see
    /// [`Location::payload`].
    pub fn payload(&self, settings: &Settings) -> Payload {
        self.effective.payload(settings)
    }
}

/// Discovers the public address, looks it up, forgets it, and applies the
/// operator's settings.
///
/// When the settings set the country, the state where D127 applies, and
/// the provider, nothing is discovered or looked up: no packet leaves the
/// machine. When discovery fails, the error is returned;
/// [`Location::from_settings`] then gives whatever the operator set.
pub fn locate(discovery: &Discovery, databases: &Databases, settings: &Settings) -> Result<Located, Error> {
    if settings.overrides_everything() {
        return Ok(Located { detected: None, effective: Location::from_settings(settings) });
    }
    let found = discovery.run()?;
    let mut detected = databases.lookup(found.ip())?;
    detected.discovered_by = found.sources().to_vec();
    drop(found);
    let effective = detected.with_settings(settings);
    Ok(Located { detected: Some(detected), effective })
}
