//! The location labels a CycleReport carries (P53 §15.3; D124, D126,
//! D127, D159): the tier-1 labels, continent and infrastructure, unless
//! the holder turned "Show my continent" off (`publish_continent`); the
//! country with "Show my country" (`publish_country`), which is on by
//! default only in a data center; the state and metro area only when the
//! operator opted in. No report carries an IP address or a provider: the
//! report has no field for one, so a viewer that sees a data center's
//! address names its provider from its own IP data ([`ip_place`]).
//!
//! The continent is read from the country (detected by `geo` on this
//! machine, or set in `[location] country`), with the table below.
//!
//! A data center's address also gives where in its provider's network it
//! is ("Frankfurt (europe-west3)", B78), from the cloud region table the
//! release carries (`geo::CloudRegions`): this machine's for its own pages
//! ([`Labels::region`]), and a directly connected peer's for the Network
//! page ([`data_center_place`]). No report carries it; each viewer works it
//! out from the address it sees, as it does the provider.

use node_api::config::LocationSection;
use protocol::messages::{Continent, Country, Infrastructure, MetroArea, State};

/// The metro list version the node publishes with (D127's first list).
pub const METRO_LIST_VERSION: u16 = 1;

const AFRICA: &str = "DZ AO BJ BW BF BI CV CM CF TD KM CG CD CI DJ EG GQ ER SZ ET GA GM GH GN GW KE LS LR LY MG MW ML \
                      MR MU YT MA MZ NA NE NG RE RW SH ST SN SC SL SO ZA SS SD TZ TG TN UG EH ZM ZW";
const ANTARCTICA: &str = "AQ BV TF HM GS";
const ASIA: &str = "AF AM AZ BH BD BT IO BN KH CN CY GE HK IN ID IR IQ IL JP JO KZ KW KG LA LB MO MY MV MN MM NP KP \
                    OM PK PS PH QA SA SG KR LK SY TW TJ TH TL TR TM AE UZ VN YE CX CC";
const EUROPE: &str = "AX AL AD AT BY BE BA BG HR CZ DK EE FO FI FR DE GI GR GG VA HU IS IE IM IT JE XK LV LI LT LU MT \
                      MD MC ME NL MK NO PL PT RO RU SM RS SK SI ES SJ SE CH UA GB";
const NORTH_AMERICA: &str = "AI AG AW BS BB BZ BM BQ VG CA KY CR CU CW DM DO SV GL GD GP GT HT HN JM MQ MX MS NI PA \
                             PR BL KN LC MF PM VC SX TT TC US VI UM";
const OCEANIA: &str = "AS AU CK FJ PF GU KI MH FM NR NC NZ NU NF MP PW PG PN WS SB TK TO TV VU WF";
const SOUTH_AMERICA: &str = "AR BO BR CL CO EC FK GF GY PY PE SR UY VE";

/// The continent of an ISO 3166-1 alpha-2 country code, `None` for a code
/// the table does not hold.
pub fn continent_of(country: &str) -> Option<Continent> {
    let c = country.trim().to_ascii_uppercase();
    if c.len() != 2 {
        return None;
    }
    [
        (AFRICA, Continent::Africa),
        (ANTARCTICA, Continent::Antarctica),
        (ASIA, Continent::Asia),
        (EUROPE, Continent::Europe),
        (NORTH_AMERICA, Continent::NorthAmerica),
        (OCEANIA, Continent::Oceania),
        (SOUTH_AMERICA, Continent::SouthAmerica),
    ]
    .into_iter()
    .find(|(list, _)| list.split_whitespace().any(|x| x == c))
    .map(|(_, k)| k)
}

/// The tier-1 infrastructure label of `[location] infrastructure`.
pub fn infrastructure_of(label: &str) -> Option<Infrastructure> {
    Some(match label {
        "home" => Infrastructure::Home,
        "office" => Infrastructure::Office,
        "rack" => Infrastructure::Rack,
        "off-grid" => Infrastructure::OffGrid,
        "sea" => Infrastructure::Sea,
        _ => return None,
    })
}

/// What this node's CycleReports say about where it runs, and the label
/// it shows itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Labels {
    /// Tier 1, when known. Published unless `tier1_published` is false;
    /// this node's own label either way.
    pub continent: Option<Continent>,
    /// Tier 1. Published unless `tier1_published` is false.
    pub infrastructure: Option<Infrastructure>,
    /// `[location] publish_continent` ("Show my continent"): the reports
    /// carry the continent and the kind of place.
    pub tier1_published: bool,
    /// Published only with "Show my country": `publish_country`, else on
    /// in a data center ([`Labels::data_center`]).
    pub country: Option<Country>,
    /// Published only with `publish_state`.
    pub state: Option<State>,
    /// Published only with `publish_metro`.
    pub metro: Option<MetroArea>,
    /// The country the continent is read from, and where it came from.
    /// Never published itself: `country` is, with the opt-in. For this
    /// node's own page and CLI ([`Labels::view`]).
    pub known: Option<(Country, CountryFrom)>,
    /// The provider whose data center the public address belongs to, when
    /// the IP data says so. Never published; it makes the kind of place
    /// `rack` unless `[location] infrastructure` is set.
    pub hosting: Option<String>,
    /// Where in the provider's network ("Frankfurt (europe-west3)"), in a
    /// data center only (B78). Never published; for this node's own pages.
    pub region: Option<String>,
    /// This machine's address is a data center's: the IP data names a
    /// hosting provider and the kind of place is data center. Its address
    /// is public, so "Show my country" is on by default (owner,
    /// 2026-11-02, D159).
    pub data_center: bool,
    /// The labels come from the bundled IP data (the page credits DB-IP).
    pub ip_data: bool,
    /// Why no country was found (`LocationView::not_found`), once the
    /// search ended without one.
    pub not_found: Option<&'static str>,
    /// What [`detect`] found on this machine, or why it found nothing
    /// (a `not_found` code), kept so a changed `[location]` applies at
    /// once ([`Labels::relabel`]). `None` before it ran. Never
    /// published.
    pub detected: Option<Result<Detected, &'static str>>,
}

impl Default for Labels {
    fn default() -> Self {
        Labels {
            continent: None,
            infrastructure: None,
            tier1_published: true,
            country: None,
            state: None,
            metro: None,
            known: None,
            hosting: None,
            region: None,
            data_center: false,
            ip_data: false,
            not_found: None,
            detected: None,
        }
    }
}

/// Whether the reports carry the country: "Show my country" as the
/// holder set it, else on in a data center, whose address is public, and
/// off anywhere else (owner, 2026-11-02, D159).
pub fn publishes_country(loc: &LocationSection, data_center: bool) -> bool {
    loc.publish_country.unwrap_or(data_center && loc.country.as_deref() != Some("SPACE"))
}

/// What [`detect`] found on this machine, from the IP data: the country and
/// state, and the provider when the address is a data center's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Detected {
    /// ISO 3166-1 alpha-2.
    pub country: Option<String>,
    /// ISO 3166-2, in the nine D127 countries.
    pub state: Option<String>,
    /// "Amazon", "Hetzner", "other hosting": a data center (the provider class
    /// is a hosting one).
    pub hosting: Option<String>,
    /// "Frankfurt (europe-west3)": where in the provider's network, from
    /// the cloud region table, when it holds the address.
    pub region: Option<String>,
}

/// Where [`Labels::known`]'s country came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CountryFrom {
    /// `[location] country` in config.toml.
    Configured,
    /// Looked up on this machine (D126).
    Detected,
}

impl Labels {
    /// The labels from the configuration and, when `geo` ran, the detected
    /// country and state (`detected_*`, which the configured values
    /// correct). The opt-ins decide what is kept for publication; a label
    /// that names another country than the published ones is dropped, so
    /// the report's location fields always name one country.
    pub fn new(
        loc: &LocationSection,
        infrastructure: &str,
        detected_country: Option<&str>,
        detected_state: Option<&str>,
    ) -> Labels {
        let from = if loc.country.is_some() { CountryFrom::Configured } else { CountryFrom::Detected };
        // Never infer Space from IP data or a legacy, manually entered XS.
        let space = loc.country.as_deref() == Some("SPACE");
        let country_s = if space {
            Some("XS".to_string())
        } else {
            loc.country.as_deref().or(detected_country).map(|s| s.trim().to_ascii_uppercase()).filter(|c| c != "XS")
        };
        let state_s = loc.state.as_deref().or(detected_state).map(|s| s.trim().to_ascii_uppercase());
        let continent = country_s.as_deref().and_then(continent_of);
        let country = country_s.as_deref().and_then(Country::new);
        let mut out = Labels {
            continent,
            infrastructure: infrastructure_of(infrastructure),
            tier1_published: loc.publish_continent,
            country: if publishes_country(loc, false) { country } else { None },
            state: if loc.publish_state { state_s.as_deref().and_then(State::new) } else { None },
            metro: if loc.publish_metro {
                loc.metro.as_deref().and_then(|m| MetroArea::new(METRO_LIST_VERSION, m))
            } else {
                None
            },
            known: country.map(|c| (c, from)),
            hosting: None,
            region: None,
            data_center: false,
            ip_data: false,
            not_found: None,
            detected: None,
        };
        // A subdivision or metro must never supply XS on its own.
        if space || out.state.as_ref().is_some_and(|s| s.country().as_str() == "XS") {
            out.state = None;
        }
        if space || out.metro.as_ref().is_some_and(|m| m.country().as_str() == "XS") {
            out.metro = None;
        }
        // One country across the published fields (protocol's
        // `location_country`); the configured country wins.
        let named = country.map(|c| c.as_bytes());
        if let (Some(c), Some(s)) = (named, &out.state) {
            if s.country().as_bytes() != c {
                out.state = None;
            }
        }
        if let (Some(c), Some(m)) = (named, &out.metro) {
            if m.country().as_bytes() != c {
                out.metro = None;
            }
        }
        if let (Some(s), Some(m)) = (&out.state, &out.metro) {
            if s.country() != m.country() {
                out.metro = None;
            }
        }
        out
    }
}

impl Labels {
    /// [`Labels::new`] with what [`detect`] found (owner, rc.5): the
    /// detected country and state, which the configured ones correct, and a
    /// data center's address makes the kind of place `rack` ("data
    /// center"), unless `[location] infrastructure` is set. There the
    /// country is published unless the holder turned "Show my country" off
    /// (D159).
    pub fn detected(loc: &LocationSection, infrastructure: &str, found: &Detected) -> Labels {
        let mut l = Labels::new(loc, infrastructure, found.country.as_deref(), found.state.as_deref());
        if let Some(p) = &found.hosting {
            l.hosting = Some(p.clone());
            if loc.infrastructure.is_none() {
                l.infrastructure = Some(Infrastructure::Rack);
            }
            l.data_center = l.infrastructure == Some(Infrastructure::Rack);
            if l.country.is_none() && publishes_country(loc, l.data_center) {
                l.country = l.known.map(|(c, _)| c);
            }
            l.region = found.region.clone().filter(|_| l.data_center);
        }
        // Credited where the IP data gave what the page shows.
        l.ip_data = (found.country.is_some() && loc.country.is_none()) || l.hosting.is_some();
        if l.known.is_none() {
            l.not_found = Some(node_api::status::NOT_FOUND_NOT_IN_DATA);
        }
        l.detected = Some(Ok(found.clone()));
        l
    }

    /// These labels again from a changed `[location]` (owner, 14 Nov:
    /// Settings' country and its two switches apply at once, never "from
    /// the next start"): what [`detect`] found stays as found, and why it
    /// found no country shows again while none is set. Only the opt-ins
    /// and the configured country change; the kind of place and the
    /// provider are the start's.
    pub fn relabel(&self, loc: &LocationSection, infrastructure: &str) -> Labels {
        let mut l = match &self.detected {
            Some(Ok(found)) => Labels::detected(loc, infrastructure, found),
            _ => Labels::new(loc, infrastructure, None, None),
        };
        if let Some(Err(code)) = self.detected {
            if l.known.is_none() {
                l.not_found = Some(code);
            }
        }
        l.detected = self.detected.clone();
        l
    }

    /// The continent the reports carry: none with "Show my continent"
    /// off.
    pub fn published_continent(&self) -> Option<Continent> {
        self.continent.filter(|_| self.tier1_published)
    }

    /// The kind of place the reports carry: none with "Show my continent"
    /// off.
    pub fn published_infrastructure(&self) -> Option<Infrastructure> {
        self.infrastructure.filter(|_| self.tier1_published)
    }

    /// The labels as the local API shows them: this machine's label, what
    /// the reports carry of it, and the country the continent is read
    /// from.
    pub fn view(&self) -> node_api::status::LocationView {
        use node_api::status::{LocationView, COUNTRY_CONFIGURED, COUNTRY_DETECTED};
        LocationView {
            continent: self.continent.map(|c| continent_code(c).to_string()),
            infrastructure: self.infrastructure.map(|i| infrastructure_label(i).to_string()),
            continent_published: self.tier1_published,
            country: self.known.map(|(c, _)| c.as_str().to_string()),
            country_source: self.known.map(|(_, f)| {
                match f {
                    CountryFrom::Configured => COUNTRY_CONFIGURED,
                    CountryFrom::Detected => COUNTRY_DETECTED,
                }
                .to_string()
            }),
            country_published: self.country.is_some(),
            state: self.state.as_ref().map(|s| s.as_str().to_string()),
            metro: self.metro.as_ref().map(|m| m.id().to_string()),
            hosting: self.hosting.clone(),
            region: self.region.clone(),
            ip_data: self.ip_data,
            not_found: self.not_found.map(str::to_string),
        }
    }
}

/// The API's name of a continent (`EUROPE`, `NORTH_AMERICA`).
pub fn continent_code(c: Continent) -> &'static str {
    match c {
        Continent::Africa => "AFRICA",
        Continent::Antarctica => "ANTARCTICA",
        Continent::Asia => "ASIA",
        Continent::Europe => "EUROPE",
        Continent::NorthAmerica => "NORTH_AMERICA",
        Continent::Oceania => "OCEANIA",
        Continent::SouthAmerica => "SOUTH_AMERICA",
    }
}

/// The continent in words (`Europe`, `North America`), as the CLI says it.
pub fn continent_words(code: &str) -> &str {
    match code {
        "AFRICA" => "Africa",
        "ANTARCTICA" => "Antarctica",
        "ASIA" => "Asia",
        "EUROPE" => "Europe",
        "NORTH_AMERICA" => "North America",
        "OCEANIA" => "Oceania",
        "SOUTH_AMERICA" => "South America",
        other => other,
    }
}

/// `[location] infrastructure`'s label of a tier-1 kind of place.
pub fn infrastructure_label(i: Infrastructure) -> &'static str {
    match i {
        Infrastructure::Home => "home",
        Infrastructure::Office => "office",
        Infrastructure::Rack => "rack",
        Infrastructure::OffGrid => "off-grid",
        Infrastructure::Sea => "sea",
    }
}

/// What the LOCATION note says when the country is not found: words a
/// holder can act on. Releases ship DB-IP's country data (B55), so a node
/// says this when that list and this machine's own signals give no
/// country, or when the data is missing (a build from source). The continent needs
/// only the country; the country itself stays on the machine unless
/// `publish_country` is on (owner, rc.3: the old note had the holder
/// publish the country to get any label). It names Settings' picker, and
/// the key the node reads, for a machine without the page.
pub const LOCATION_NOT_FOUND: &str = "This validator couldn't find its country, so its daily reports name no \
     continent. To add one, pick your country in Settings › Privacy. On a computer without the page, add \
     `country = \"US\"` (your two-letter code) under `[location]` in config.toml, and restart. The country itself \
     stays on this computer unless you switch on Show my country.";

/// Where the IP data is: the data directory's `geo/` when an operator put
/// data there (`crates/geo/scripts/fetch_data.py`), else the release's,
/// `geo/` beside the program, where every installer puts it, as it does
/// `release.json` (owner, rc.5).
pub fn geo_dirs(data_geo: std::path::PathBuf) -> Vec<std::path::PathBuf> {
    let mut dirs = vec![data_geo];
    if let Some(dir) = std::env::current_exe().ok().and_then(|p| p.canonicalize().ok()).and_then(|p| {
        let s = p.to_string_lossy().into_owned();
        let p = std::path::PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s));
        p.parent().map(|d| d.join("geo"))
    }) {
        dirs.push(dir);
    }
    dirs
}

/// Where a peer's address is, from the IP data in the first of `dirs` that
/// holds it ([`geo_dirs`]), in the words the list of machines that served
/// the history shows (D156): its country's code, and "data center" with
/// the provider's name when the address is in a provider's network ("DE,
/// data center, Amazon"; "DE, data center" for a provider the data has no
/// name for). A report never names the provider (D159), so a viewer names
/// it here, from the address. Only those words leave the lookup, never the
/// address. `None` when no dir holds IP data.
///
/// A data center's address names where in the provider's network it is in
/// place of the country ("Frankfurt (europe-west3), data center, Google",
/// B78). `ip_place` also keeps the IP data for [`data_center_place`].
#[allow(clippy::type_complexity)]
pub fn ip_place(dirs: &[std::path::PathBuf]) -> Option<Box<dyn Fn(&std::net::IpAddr) -> Option<String> + Send + Sync>> {
    let db = std::sync::Arc::new(dirs.iter().find_map(|d| geo::Databases::open(d).ok())?);
    let _ = PEER_IP_DATA.set(db.clone());
    Some(Box::new(move |ip: &std::net::IpAddr| {
        let found = db.lookup(&geo::SecretIp::new(*ip)).ok()?;
        Some(place_words(&found, false).join(", ")).filter(|w| !w.is_empty())
    }))
}

/// The IP data [`ip_place`] opened, for [`data_center_place`].
static PEER_IP_DATA: std::sync::OnceLock<std::sync::Arc<geo::Databases>> = std::sync::OnceLock::new();

/// Where a directly connected peer runs, from its address, when the
/// address is a hosting provider's (B78, D159), in the owner's words
/// ("Germany · data center · Amazon"): "Frankfurt (europe-west3) · data
/// center · Google", or "Germany · data center · Hetzner" where the cloud
/// region table does not hold the address. `None` for any other address:
/// a home line's place is the holder's to publish, never this lookup's.
/// Only these words leave the lookup, never the address. `None` until
/// [`ip_place`] found IP data.
pub fn data_center_place(ip: &std::net::IpAddr) -> Option<String> {
    let found = PEER_IP_DATA.get()?.lookup(&geo::SecretIp::new(*ip)).ok()?;
    data_center_words(&found)
}

/// [`data_center_place`]'s words for a lookup's result.
fn data_center_words(found: &geo::Location) -> Option<String> {
    (found.provider.class.hosting() == Some(true)).then(|| place_words(found, true).join(" · "))
}

/// The parts of a place: the cloud region, else the country (its name
/// with `full`, else its code), then "data center" and the provider's
/// name ([`provider_name`]) for a hosting provider's address.
fn place_words(found: &geo::Location, full: bool) -> Vec<String> {
    let provider = found.provider.class;
    let hosting = provider.hosting() == Some(true);
    let named = (hosting && provider != geo::ProviderClass::OtherHosting).then(|| provider_name(provider));
    let region = found.region.as_ref().filter(|_| hosting).map(geo::CloudRegion::label);
    let country = found.country.code.map(|c| {
        let code = c.as_str();
        if full {
            country_name(code).unwrap_or(code).to_string()
        } else {
            code.to_string()
        }
    });
    let mut parts: Vec<String> = region.or(country).into_iter().collect();
    if hosting {
        parts.push("data center".into());
    }
    parts.extend(named.map(str::to_string));
    parts
}

/// How the pages and the CLI name a hosting provider: the company, as the
/// owner does ("Germany · data center · Amazon", D159), for the four
/// clouds; the IP data's own name for the rest. The one mapping from
/// `geo::ProviderClass` to words the holder reads.
pub fn provider_name(class: geo::ProviderClass) -> &'static str {
    match class {
        geo::ProviderClass::Aws => "Amazon",
        geo::ProviderClass::GoogleCloud => "Google",
        geo::ProviderClass::Azure => "Microsoft",
        geo::ProviderClass::Oracle => "Oracle",
        other => other.label(),
    }
}

/// A country's English name, from the page's own list
/// (`node-ui/assets/countries.js`), so the CLI and the pages agree.
pub fn country_name(code: &str) -> Option<&'static str> {
    const LIST: &str = include_str!("../../node-ui/assets/countries.js");
    let code = code.trim().to_ascii_uppercase();
    LIST.lines().find_map(|l| {
        let rest = l.trim().strip_prefix('"')?;
        let (c, rest) = rest.split_once(' ')?;
        (c == code).then(|| rest.split('|').nth(1).map(|n| n.trim_end_matches(['"', ','])))?
    })
}

/// Whether `detect` may ask outside echo services for this machine's
/// address: `[location] outside_lookup` when set, else only with Tor off
/// (its peers and servers see the address then anyway).
pub fn may_ask_outside(loc: &LocationSection, tor: bool) -> bool {
    loc.outside_lookup.unwrap_or(!tor)
}

/// How a node may learn its public address (owner, rc.5): from this
/// machine's own interfaces and the home router, which sends nothing to a
/// third party; and, only when `outside` (Tor off, or the holder turned
/// `[location] outside_lookup` on), from outside echo services, which see
/// the address.
pub fn discovery(outside: bool) -> geo::Discovery {
    if outside {
        geo::Discovery::system()
    } else {
        geo::Discovery::local()
    }
}

/// Why [`detect`] found no country.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotFound {
    /// No IP data could be read (a build from source, without `geo/`).
    NoIpData,
    /// Discovery found no public address.
    NoAddress,
}

impl NotFound {
    /// Its `LocationView::not_found` code; `outside`: outside services
    /// were asked too ([`may_ask_outside`]).
    pub fn code(self, outside: bool) -> &'static str {
        use node_api::status::{NOT_FOUND_NO_ADDRESS, NOT_FOUND_NO_ADDRESS_OUTSIDE, NOT_FOUND_NO_IP_DATA};
        match self {
            NotFound::NoIpData => NOT_FOUND_NO_IP_DATA,
            NotFound::NoAddress if outside => NOT_FOUND_NO_ADDRESS_OUTSIDE,
            NotFound::NoAddress => NOT_FOUND_NO_ADDRESS,
        }
    }
}

impl std::fmt::Display for NotFound {
    /// The `LOCATION` note: the same words whatever the cause, which
    /// Settings explains from the code.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(LOCATION_NOT_FOUND)
    }
}

/// The country, state and data center `geo` finds for this machine (D126):
/// the public address from `discovery` ([`discovery`]), looked up in the
/// first of `dirs` that holds IP data ([`geo_dirs`]), then forgotten.
/// Nothing but the two codes and the provider's name leaves this function;
/// the address never leaves the machine.
///
/// # Errors
///
/// No IP data in `dirs` ([`NotFound::NoIpData`]), or discovery found no
/// public address ([`NotFound::NoAddress`]). Each says
/// [`LOCATION_NOT_FOUND`]; the cause goes to the log, for whoever runs the
/// node.
pub fn detect(dirs: &[std::path::PathBuf], discovery: &geo::Discovery) -> Result<Detected, NotFound> {
    let db = dirs.iter().find_map(|d| geo::Databases::open(d).ok()).ok_or_else(|| {
        tracing::info!(
            "location: no IP data in {}",
            dirs.iter().map(|d| d.display().to_string()).collect::<Vec<_>>().join(" or ")
        );
        NotFound::NoIpData
    })?;
    let located = geo::locate(discovery, &db, &geo::Settings::default()).map_err(|e| {
        tracing::info!("location: not found ({e})");
        match e {
            geo::Error::Discovery(_) => NotFound::NoAddress,
            // The databases could not be read.
            _ => NotFound::NoIpData,
        }
    })?;
    let country = located.effective.country.code.map(|c| c.as_str().to_string());
    let state = located.effective.state.and_then(|s| s.code).map(|s| s.as_str().to_string());
    let provider = located.effective.provider.class;
    let hosting = (provider.hosting() == Some(true)).then(|| provider_name(provider).to_string());
    let region = located.effective.region.as_ref().filter(|_| hosting.is_some()).map(geo::CloudRegion::label);
    Ok(Detected { country, state, hosting, region })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn space_requires_a_choice_and_permission_to_publish() {
        let found = Detected { country: Some("US".into()), hosting: Some("Cloud".into()), ..Detected::default() };
        let mut loc = LocationSection {
            country: Some("SPACE".into()),
            state: Some("US-CA".into()),
            publish_state: true,
            ..LocationSection::default()
        };
        let private = Labels::detected(&loc, "rack", &found);
        assert_eq!(private.view().country.as_deref(), Some("XS"));
        assert!(private.country.is_none());
        loc.publish_country = Some(true);
        let public = private.relabel(&loc, "rack");
        assert_eq!(public.country.unwrap().as_str(), "XS");
        assert!(public.published_continent().is_none() && public.state.is_none() && public.metro.is_none());
        loc.country = None;
        assert_eq!(public.relabel(&loc, "rack").country.unwrap().as_str(), "US");
        assert!(Labels::new(&loc, "home", Some("XS"), None).known.is_none());
        loc.country = Some("XS".into());
        assert!(Labels::new(&loc, "home", None, None).known.is_none());
    }

    /// Owner, rc.5, at home in Athens with Tor on: Settings said "It has no
    /// continent until you pick your country" and gave no reason. The view
    /// says why no country was found, so the page can: no address (and
    /// whether outside services were asked), no IP data, or none in it.
    #[test]
    fn the_view_says_why_no_country_was_found() {
        use node_api::status::{NOT_FOUND_NOT_IN_DATA, NOT_FOUND_NO_ADDRESS, NOT_FOUND_NO_ADDRESS_OUTSIDE};
        assert_eq!(NotFound::NoAddress.code(false), NOT_FOUND_NO_ADDRESS);
        assert_eq!(NotFound::NoAddress.code(true), NOT_FOUND_NO_ADDRESS_OUTSIDE);
        assert_eq!(NotFound::NoIpData.code(true), "NO_IP_DATA");
        assert_eq!(NotFound::NoAddress.to_string(), LOCATION_NOT_FOUND);
        // Discovery that finds no public address: this machine's own
        // interfaces (private only) and no router.
        let fixtures = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../geo/tests/fixtures/data");
        assert_eq!(detect(&[fixtures], &own("192.168.1.20", geo::Family::V4)).unwrap_err(), NotFound::NoAddress);
        // The IP data gave no country.
        let loc = LocationSection::default();
        assert_eq!(
            Labels::detected(&loc, "home", &Detected::default()).view().not_found.as_deref(),
            Some(NOT_FOUND_NOT_IN_DATA)
        );
        // A country, found or configured: nothing to explain; and nothing
        // while the search runs.
        let gr = Detected { country: Some("GR".into()), ..Detected::default() };
        assert_eq!(Labels::detected(&loc, "home", &gr).view().not_found, None);
        let mine = LocationSection { country: Some("JP".into()), ..LocationSection::default() };
        assert_eq!(Labels::detected(&mine, "home", &Detected::default()).view().not_found, None);
        assert_eq!(Labels::new(&loc, "home", None, None).view().not_found, None);
    }

    /// D156: with no IP data in any dir there is no lookup, and the list of
    /// machines that served the history keeps each address's network.
    #[test]
    fn no_ip_data_no_place() {
        let dir = std::env::temp_dir().join(format!("node-labels-no-geo-{}", std::process::id()));
        assert!(ip_place(&[dir.clone(), dir.join("geo")]).is_none());
        assert!(ip_place(&[]).is_none());
    }

    /// D159: a report has no field for the provider, so a viewer names a
    /// data center's provider from its address, beside the country, in the
    /// list of machines that served the history.
    #[test]
    fn a_viewer_names_a_data_centers_provider_from_its_address() {
        let fixtures = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../geo/tests/fixtures/data");
        let place = ip_place(std::slice::from_ref(&fixtures)).unwrap();
        let at = |a: &str| place(&a.parse().unwrap());
        assert_eq!(at("203.0.113.10").as_deref(), Some("DE, data center, Hetzner"));
        assert_eq!(at("2001:db8:8::1").as_deref(), Some("GR"), "a home line: its country only");
        // B78: the Network page's words for a directly connected peer, a
        // hosting provider's address only.
        assert_eq!(
            data_center_place(&"203.0.113.10".parse().unwrap()).as_deref(),
            Some("Germany · data center · Hetzner")
        );
        assert_eq!(data_center_place(&"2001:db8:8::1".parse().unwrap()), None, "never a home line's place");
        // With the cloud region table holding the address, the region
        // stands in for the country.
        let db = geo::Databases::open(&fixtures).unwrap().with_cloud_regions(cloud_regions());
        let found = db.lookup(&geo::SecretIp::new("198.51.100.70".parse().unwrap())).unwrap();
        assert_eq!(place_words(&found, false).join(", "), "Frankfurt (europe-west3), data center, Google");
        assert_eq!(data_center_words(&found).as_deref(), Some("Frankfurt (europe-west3) · data center · Google"));
        let home = db.lookup(&geo::SecretIp::new("2001:db8:8::1".parse().unwrap())).unwrap();
        assert_eq!((place_words(&home, true), data_center_words(&home)), (vec!["Greece".to_string()], None));
        // One mapping to the words the holder reads.
        assert_eq!(provider_name(geo::ProviderClass::Aws), "Amazon");
        assert_eq!(provider_name(geo::ProviderClass::Hetzner), "Hetzner");
        assert_eq!(
            (country_name("de"), country_name("GR"), country_name("XX")),
            (Some("Germany"), Some("Greece"), None)
        );
    }

    /// A cloud region table in geo's format: Google Cloud's
    /// 198.51.100.64/26 in europe-west3 (the geo fixtures' Google range).
    fn cloud_regions() -> geo::CloudRegions {
        let mut b = b"6529-cloud-regions 1\n".to_vec();
        b.extend(1u16.to_be_bytes());
        b.extend([1, 12]);
        b.extend(b"europe-west3--");
        b.extend([1, 2]);
        b.extend(1u32.to_be_bytes());
        b.extend([198, 51, 100, 64, 198, 51, 100, 127, 0, 0]);
        b.extend(0u32.to_be_bytes());
        geo::CloudRegions::from_bytes(b).unwrap()
    }

    /// B78: in a data center this machine's own pages name its region; at
    /// home, or with the kind of place set to something else, nothing.
    #[test]
    fn a_data_center_shows_its_own_region() {
        let found = Detected {
            country: Some("DE".into()),
            state: None,
            hosting: Some("AWS".into()),
            region: Some("Frankfurt (europe-west3)".into()),
        };
        let v = Labels::detected(&LocationSection::default(), "rack", &found).view();
        assert_eq!(v.region.as_deref(), Some("Frankfurt (europe-west3)"));
        let office = LocationSection { infrastructure: Some("office".into()), ..LocationSection::default() };
        assert_eq!(Labels::detected(&office, "office", &found).view().region, None);
        assert_eq!(Labels::new(&LocationSection::default(), "home", Some("DE"), None).view().region, None);
    }

    /// Releases ship no location database: every tester saw a note that
    /// pointed at a developer script. Then (owner, rc.3) the note had the
    /// holder publish the country to get any label, while the continent
    /// needs only the country. The note says the reports name no
    /// continent, how to add one, and that the country stays private; it
    /// names no script or folder.
    #[test]
    fn detection_without_databases_says_what_to_do_and_sends_nothing() {
        let dir = std::env::temp_dir().join(format!("node-geo-none-{}", std::process::id()));
        let e = detect(&[dir], &geo::Discovery::new()).unwrap_err();
        assert_eq!(e, NotFound::NoIpData);
        assert_eq!(e.code(false), "NO_IP_DATA");
        let e = e.to_string();
        assert_eq!(e, LOCATION_NOT_FOUND);
        assert!(e.starts_with("This validator couldn't find its country, so its daily reports name no continent."));
        for dev in ["fetch_data", ".py", "geo/", "database", "publish_country"] {
            assert!(!e.contains(dev), "{dev}: {e}");
        }
        assert!(e.contains("pick your country in Settings › Privacy") && e.contains("stays on this computer"), "{e}");
        // The key it names is the one the node reads: config.toml as
        // `validator init` writes it, with the line the note gives, gets
        // the continent and keeps the country.
        let mut cfg = node_api::Config::defaults(node_api::Mode::Home);
        let written = cfg.to_toml();
        assert!(written.contains("[location]\npublish_continent = true\n"), "{written}");
        assert!(e.contains("add `country = \"US\"`"), "{e}");
        let edited = written.replace("[location]\n", "[location]\ncountry = \"US\"\n");
        cfg = node_api::Config::parse(&edited).unwrap();
        let l = Labels::new(&cfg.location, "home", None, None);
        assert_eq!(l.country, None, "the country stays here");
        assert_eq!(l.continent, Some(Continent::NorthAmerica));
        // Without them, nothing about the place but the kind of place.
        let l = Labels::new(&LocationSection::default(), "home", None, None);
        assert_eq!((l.continent, l.country, l.state, l.metro), (None, None, None, None));
    }

    /// Owner, 14 Nov: a country picked in Settings, and Show my continent
    /// and Show my country, apply at once. Relabelling keeps what detection
    /// found (the country it falls back to, a data center's provider and
    /// kind of place) and why it found none, and takes the new opt-ins and
    /// configured country.
    #[test]
    fn a_changed_location_relabels_at_once_and_keeps_what_was_found() {
        use node_api::status::{COUNTRY_CONFIGURED, COUNTRY_DETECTED, NOT_FOUND_NO_ADDRESS};
        // At home with Tor on, nothing found: the start's labels, and why.
        let start = LocationSection::default();
        let mut none = Labels::new(&start, "home", None, None);
        none.not_found = Some(NOT_FOUND_NO_ADDRESS);
        none.detected = Some(Err(NOT_FOUND_NO_ADDRESS));
        let gr = LocationSection { country: Some("GR".into()), ..start.clone() };
        let l = none.relabel(&gr, "home");
        assert_eq!(l.continent, Some(Continent::Europe));
        assert_eq!(l.published_continent(), Some(Continent::Europe));
        assert_eq!(l.published_infrastructure(), Some(Infrastructure::Home));
        assert_eq!(l.country, None, "the country stays here");
        assert_eq!(l.view().country_source.as_deref(), Some(COUNTRY_CONFIGURED));
        assert_eq!(l.not_found, None, "a country is set");
        // Removed again: no continent, and the reason shows again.
        let back = l.relabel(&start, "home");
        assert_eq!((back.continent, back.not_found), (None, Some(NOT_FOUND_NO_ADDRESS)));
        assert_eq!(back, none, "as at the start");
        // Show my continent off: no continent and no kind of place in the
        // reports; this machine still knows both.
        let off = none.relabel(&LocationSection { publish_continent: false, ..gr.clone() }, "home");
        assert_eq!((off.published_continent(), off.published_infrastructure()), (None, None));
        assert_eq!(off.continent, Some(Continent::Europe));
        // Show my country on: the country goes in.
        let shown = none.relabel(&LocationSection { publish_country: Some(true), ..gr.clone() }, "home");
        assert_eq!(shown.country, Country::new("GR"));
        // Before detection ran (or with it off): the configured labels.
        let plain = Labels::new(&start, "home", None, None).relabel(&gr, "home");
        assert_eq!((plain.continent, plain.not_found, plain.detected), (Some(Continent::Europe), None, None));

        // Found in a data center: Germany, Hetzner. A configured country
        // corrects the found one; the provider and the kind stay.
        let found = Detected { country: Some("DE".into()), hosting: Some("Hetzner".into()), ..Detected::default() };
        let dc = Labels::detected(&start, "home", &found);
        assert_eq!(dc.detected, Some(Ok(found.clone())));
        assert!(dc.data_center && dc.country == Country::new("DE"), "named by default in a data center");
        let fr = dc.relabel(&LocationSection { country: Some("FR".into()), ..start.clone() }, "home");
        assert_eq!(fr.known.map(|(c, _)| c), Country::new("FR"));
        assert_eq!((fr.hosting.as_deref(), fr.infrastructure), (Some("Hetzner"), Some(Infrastructure::Rack)));
        assert_eq!(fr.country, Country::new("FR"), "still named, as a data center's");
        // Show my country off there: not named.
        let hidden = dc.relabel(&LocationSection { publish_country: Some(false), ..start.clone() }, "home");
        assert_eq!(hidden.country, None);
        assert_eq!(hidden.view().country_source.as_deref(), Some(COUNTRY_DETECTED));
        // Relabelling with the same section changes nothing.
        assert_eq!(dc.relabel(&start, "home"), dc);
    }

    /// Owner, rc.3: the page showed "Asia · home ✓ Set", a guess from the
    /// computer's time zone, while the reports carried no continent. The
    /// API now gives the labels the reports carry, from `Labels::new`.
    #[test]
    fn the_api_shows_the_labels_the_reports_carry() {
        use node_api::status::{COUNTRY_CONFIGURED, COUNTRY_DETECTED};
        // No country: no continent, whatever the time zone.
        let v = Labels::new(&LocationSection::default(), "home", None, None).view();
        assert_eq!(v.continent, None);
        assert_eq!(v.infrastructure.as_deref(), Some("home"));
        assert_eq!((v.country, v.country_source, v.country_published), (None, None, false));
        // GR configured: Europe, and Greece stays here.
        let gr = LocationSection { country: Some("GR".into()), ..LocationSection::default() };
        let v = Labels::new(&gr, "home", None, None).view();
        assert_eq!(v.continent.as_deref(), Some("EUROPE"));
        assert_eq!(v.country.as_deref(), Some("GR"));
        assert_eq!(v.country_source.as_deref(), Some(COUNTRY_CONFIGURED));
        assert!(!v.country_published);
        // Shown with the opt-in, and the report's own field says so.
        let shown = LocationSection { publish_country: Some(true), ..gr.clone() };
        let l = Labels::new(&shown, "home", None, None);
        assert!(l.view().country_published && l.country == Country::new("GR"));
        // JP configured: Asia; a configured country corrects a detected one.
        let jp = LocationSection { country: Some("jp".into()), ..LocationSection::default() };
        let v = Labels::new(&jp, "office", Some("GR"), None).view();
        assert_eq!(v.continent.as_deref(), Some("ASIA"));
        assert_eq!((v.country.as_deref(), v.infrastructure.as_deref()), (Some("JP"), Some("office")));
        // Detected only: it says so.
        let v = Labels::new(&LocationSection::default(), "home", Some("GR"), None).view();
        assert_eq!(v.continent.as_deref(), Some("EUROPE"));
        assert_eq!(v.country_source.as_deref(), Some(COUNTRY_DETECTED));
        // Showing the country with none known shows nothing.
        let none = LocationSection { publish_country: Some(true), ..LocationSection::default() };
        let v = Labels::new(&none, "home", None, None).view();
        assert_eq!((v.continent, v.country_published), (None, false));
    }

    /// A discovery that reads `addr` as this machine's own address, at once.
    fn own(addr: &'static str, family: geo::Family) -> geo::Discovery {
        let read: geo::discovery::ListAddresses = Box::new(move || vec![addr.parse().unwrap()]);
        geo::Discovery::new()
            .source(Box::new(geo::discovery::Interfaces::with(family, read)))
            .start_delay(std::time::Duration::ZERO)
            .sleeper(|_| {})
            .accept_documentation_ranges_for_tests()
    }

    /// Owner, rc.5, with the release's IP data (here the geo crate's
    /// fixtures, documentation ranges only): a home line in Athens (the
    /// owner's laptop, Tor on, its own global IPv6 address) gives Greece,
    /// Europe and home; a data center's address gives "data center"; a
    /// configured country and kind of place win; a missing data folder is
    /// skipped for the next.
    #[test]
    fn the_ip_data_gives_greece_at_home_and_a_data_center_for_a_cloud_address() {
        use node_api::status::COUNTRY_DETECTED;
        let fixtures = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../geo/tests/fixtures/data");
        let none = std::env::temp_dir().join(format!("node-geo-empty-{}", std::process::id()));
        let dirs = [none, fixtures];
        let athens = detect(&dirs, &own("2001:db8:8::1", geo::Family::V6)).unwrap();
        assert_eq!((athens.country.as_deref(), athens.hosting.as_deref()), (Some("GR"), None));
        let v = Labels::detected(&LocationSection::default(), "home", &athens).view();
        assert_eq!(v.continent.as_deref(), Some("EUROPE"));
        assert_eq!(v.infrastructure.as_deref(), Some("home"));
        assert_eq!((v.country.as_deref(), v.country_source.as_deref()), (Some("GR"), Some(COUNTRY_DETECTED)));
        assert!(v.ip_data && !v.country_published && v.hosting.is_none());

        // Hetzner's network: a data center, whatever the mode chosen.
        let cloud = detect(&dirs, &own("203.0.113.10", geo::Family::V4)).unwrap();
        assert_eq!((cloud.country.as_deref(), cloud.hosting.as_deref()), (Some("DE"), Some("Hetzner")));
        let v = Labels::detected(&LocationSection::default(), "home", &cloud).view();
        assert_eq!((v.continent.as_deref(), v.infrastructure.as_deref()), (Some("EUROPE"), Some("rack")));
        assert_eq!(v.hosting.as_deref(), Some("Hetzner"));

        // The holder's own settings win.
        let mine = LocationSection {
            country: Some("JP".into()),
            infrastructure: Some("office".into()),
            ..LocationSection::default()
        };
        let v = Labels::detected(&mine, "office", &cloud).view();
        assert_eq!((v.continent.as_deref(), v.infrastructure.as_deref()), (Some("ASIA"), Some("office")));
        assert_eq!(v.country.as_deref(), Some("JP"));

        // Tor on: no outside service unless the holder turns it on.
        assert!(!may_ask_outside(&LocationSection::default(), true));
        assert!(may_ask_outside(&LocationSection::default(), false));
        let on = LocationSection { outside_lookup: Some(true), ..LocationSection::default() };
        assert!(may_ask_outside(&on, true));
    }

    /// The page's country list (assets/countries.js) puts each country on
    /// the continent the node reads from it, so the continent the picker
    /// promises is the one the reports carry, and it holds every code the
    /// node knows.
    #[test]
    fn the_page_country_list_agrees_with_the_continents_here() {
        let js = include_str!("../../node-ui/assets/countries.js");
        let mut n = 0;
        for (code, continent) in js.lines().filter_map(|l| {
            let rest = l.trim().strip_prefix('"')?;
            let (code, rest) = rest.split_once(' ')?;
            let continent = rest.split_once('|')?.0.trim();
            (code.len() == 2).then_some((code, continent))
        }) {
            assert_eq!(continent_of(code).map(continent_code), Some(continent), "{code}");
            n += 1;
        }
        let all = [AFRICA, ANTARCTICA, ASIA, EUROPE, NORTH_AMERICA, OCEANIA, SOUTH_AMERICA].join(" ");
        assert_eq!(n, all.split_whitespace().count(), "every code the node knows is on the page's list");
    }

    #[test]
    fn continents_of_countries() {
        assert_eq!(continent_of("de"), Some(Continent::Europe));
        assert_eq!(continent_of("US"), Some(Continent::NorthAmerica));
        assert_eq!(continent_of("BR"), Some(Continent::SouthAmerica));
        assert_eq!(continent_of("JP"), Some(Continent::Asia));
        assert_eq!(continent_of("NZ"), Some(Continent::Oceania));
        assert_eq!(continent_of("KE"), Some(Continent::Africa));
        assert_eq!(continent_of("AQ"), Some(Continent::Antarctica));
        assert_eq!(continent_of("ZZ"), None);
        assert_eq!(continent_of("USA"), None);
        // Each code is in one list only.
        let all = [AFRICA, ANTARCTICA, ASIA, EUROPE, NORTH_AMERICA, OCEANIA, SOUTH_AMERICA].join(" ");
        let mut codes: Vec<&str> = all.split_whitespace().collect();
        let n = codes.len();
        codes.sort_unstable();
        codes.dedup();
        assert_eq!(codes.len(), n);
    }

    #[test]
    fn only_opted_in_labels_are_kept_and_they_name_one_country() {
        let loc = LocationSection { country: Some("us".into()), ..LocationSection::default() };
        let l = Labels::new(&loc, "home", None, None);
        assert_eq!(l.continent, Some(Continent::NorthAmerica));
        assert_eq!(l.infrastructure, Some(Infrastructure::Home));
        assert_eq!((l.country, l.state.clone(), l.metro.clone()), (None, None, None));

        let loc = LocationSection {
            country: Some("US".into()),
            state: Some("US-IL".into()),
            metro: Some("us-chicago".into()),
            publish_country: Some(true),
            publish_state: true,
            publish_metro: true,
            ..LocationSection::default()
        };
        let l = Labels::new(&loc, "rack", None, None);
        assert_eq!(l.country.unwrap().as_str(), "US");
        assert_eq!(l.state.as_ref().unwrap().as_str(), "US-IL");
        assert!(l.metro.is_some());
        assert_eq!(l.infrastructure, Some(Infrastructure::Rack));

        // A state of another country is dropped.
        let loc = LocationSection {
            country: Some("DE".into()),
            state: Some("US-IL".into()),
            publish_country: Some(true),
            publish_state: true,
            ..LocationSection::default()
        };
        assert_eq!(Labels::new(&loc, "home", None, None).state, None);
        // The detected country stands in when none is configured.
        let l = Labels::new(&LocationSection::default(), "off-grid", Some("BR"), None);
        assert_eq!(l.continent, Some(Continent::SouthAmerica));
        assert_eq!(l.infrastructure, Some(Infrastructure::OffGrid));
        assert_eq!(Labels::new(&LocationSection::default(), "moon", None, None).infrastructure, None);
    }
}
