//! The result: what the crate keeps once the IP is gone, the operator's
//! settings, and the payload that may leave the node.
//!
//! P53 §15.3 (D126): the validator "keeps only the country and the provider
//! class ..., shows them to the operator to confirm or correct, and sends
//! them only to the private aggregation." D127 adds the state or province
//! (ISO 3166-2) in nine countries, confirmed or corrected the same way, and
//! a metro area the operator may choose; a city is never derived from the
//! IP. Each label also records how sure it is and which sources agreed, and
//! the provider label records which step set it. Those details, and which
//! discovery sources answered, stay on the node: a [`Payload`] carries only
//! the country, the state where D127 applies, the provider class, the
//! operator's metro area and the opt-in flags.
//!
//! Publishing per validator is opt-in for each of country, state and metro
//! area, off by default and revocable ([`Settings`]).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::country::CountryCode;
use crate::metro::MetroId;
use crate::provider::ProviderClass;
use crate::state::{counts_by_state, StateCode};

/// Where a label came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum Source {
    /// DB-IP IP-to-Country Lite (CC BY 4.0).
    DbipCountryLite,
    /// DB-IP IP-to-ASN Lite (CC BY 4.0), through the curated ASN table.
    DbipAsnLite,
    /// The state table derived from DB-IP IP-to-City Lite (CC BY 4.0) by
    /// the fetch script: address ranges to ISO 3166-2 codes, nine countries
    /// only.
    DbipCityLite,
    /// IPinfo Lite (CC BY-SA 4.0): its country, or its ASN through the
    /// curated ASN table.
    IpinfoLite,
    /// AWS `ip-ranges.json`.
    AwsIpRanges,
    /// Google Cloud `cloud.json`.
    GoogleCloudRanges,
    /// Azure service tags, the `AzureCloud` tag.
    AzureServiceTags,
    /// Oracle Cloud `public_ip_ranges.json`.
    OracleIpRanges,
    /// The operator's settings.
    Operator,
}

/// How sure a label is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// The operator set it.
    Operator,
    /// Two or more independent sources gave the same answer.
    Agreed,
    /// One source had an answer. For a provider this includes the
    /// provider's own published list, which is authoritative but single,
    /// and an ASN that also carries the provider's own non-cloud services
    /// (Google's AS15169 and AS19527, Microsoft's AS8068 and AS8075), which
    /// is never `Agreed` however many databases name it.
    Single,
    /// Sources disagreed, so no value was chosen.
    Conflict,
    /// No source had an answer.
    Missing,
}

/// Which step of P53 §15.3's order set the provider class.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderStep {
    /// The provider's published address list.
    PublishedList,
    /// The network that announces the address, through the curated ASN
    /// table.
    Asn,
    /// The operator's settings.
    Operator,
    /// No step labelled it: the class is `Unknown`.
    Unlabelled,
}

/// The country label.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct CountryLabel {
    /// The country, if the sources gave one without disagreeing.
    pub code: Option<CountryCode>,
    /// How sure the label is.
    pub confidence: Confidence,
    /// The sources that gave this answer. With a conflict, the sources that
    /// disagreed.
    pub sources: Vec<Source>,
}

/// The state label, for a country where D127 counts by state.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct StateLabel {
    /// The state or province, if known.
    pub code: Option<StateCode>,
    /// How sure the label is: at most `Single` from the bundled data, which
    /// has one source for states.
    pub confidence: Confidence,
    /// The sources that gave this answer.
    pub sources: Vec<Source>,
}

/// The provider label.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProviderLabel {
    /// The class; `Unknown` unless a step labelled it.
    pub class: ProviderClass,
    /// Which step labelled it.
    pub step: ProviderStep,
    /// How sure the label is.
    pub confidence: Confidence,
    /// The sources that gave this answer. With a conflict, the sources that
    /// disagreed.
    pub sources: Vec<Source>,
}

/// A validator's location: everything the crate keeps, to store and to show
/// the operator. It holds no IP address, ASN or network name. It is not
/// what leaves the node: that is [`Location::payload`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct Location {
    /// The country.
    pub country: CountryLabel,
    /// The state or province: `Some` exactly when the country is one of the
    /// nine where D127 counts by state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<StateLabel>,
    /// The provider class.
    pub provider: ProviderLabel,
    /// The discovery sources that gave the address, such as `["nat-pmp"]`
    /// or `["stun:cloudflare", "dns:opendns"]`; empty when no discovery ran.
    /// For the operator only: never part of the payload.
    #[serde(default)]
    pub discovered_by: Vec<String>,
    /// Where in its provider's network a data center's address is, from
    /// the providers' own lists ([`crate::CloudRegions`], B78). For the
    /// operator and the pages only: never part of the payload.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<crate::CloudRegion>,
}

/// The operator's settings (D126, D127): corrections, a metro area, and the
/// opt-ins to publish per validator.
///
/// A state implies its country, and a metro area implies its country. In
/// the nine D127 countries a metro area may span states (Washington, D.C.
/// reaches into Virginia, Maryland and West Virginia): it implies a state
/// only when it lies in exactly one, and a chosen or detected state that
/// it lies in is kept. Only settings that truly contradict themselves (a
/// state or metro area outside the set country, a metro area that does not
/// reach the set state) are refused, when read and by [`Settings::check`].
///
/// ```
/// let settings: geo::Settings = serde_json::from_str(r#"{"country": "de"}"#).unwrap();
/// assert_eq!(settings.country.unwrap().as_str(), "DE");
/// assert!(!settings.publish_country && !settings.publish_state && !settings.publish_metro);
/// assert!(serde_json::from_str::<geo::Settings>(r#"{"country": "DE", "state": "US-CA"}"#).is_err());
/// // The Washington metro area reaches into Virginia; it does not reach California.
/// assert!(serde_json::from_str::<geo::Settings>(r#"{"state": "US-VA", "metro": "us-washington"}"#).is_ok());
/// assert!(serde_json::from_str::<geo::Settings>(r#"{"state": "US-CA", "metro": "us-washington"}"#).is_err());
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RawSettings")]
#[non_exhaustive]
pub struct Settings {
    /// The country, overriding the detected one.
    pub country: Option<CountryCode>,
    /// The state or province, overriding the detected one (nine countries).
    pub state: Option<StateCode>,
    /// The provider class, overriding the detected one.
    pub provider: Option<ProviderClass>,
    /// A metro area of about 1 million people or more, chosen from
    /// [`crate::metros`]. Never derived from the IP; anywhere smaller is
    /// left unset and rounds up to the state or the country.
    pub metro: Option<MetroId>,
    /// Publish the country per validator. Off by default; revocable by
    /// setting it back to false. A public country next to a public account
    /// narrows where that holder lives.
    pub publish_country: bool,
    /// Publish the state per validator, where D127 applies. Off by default
    /// and revocable, like the country; it also reveals the country.
    pub publish_state: bool,
    /// Publish the metro area per validator. Off by default and revocable;
    /// the interface shows a plain warning before it is turned on, since a
    /// public city next to a public account narrows where a holder lives.
    pub publish_metro: bool,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct RawSettings {
    country: Option<CountryCode>,
    state: Option<StateCode>,
    provider: Option<ProviderClass>,
    metro: Option<MetroId>,
    publish_country: bool,
    publish_state: bool,
    publish_metro: bool,
}

impl TryFrom<RawSettings> for Settings {
    type Error = SettingsError;

    fn try_from(raw: RawSettings) -> Result<Settings, SettingsError> {
        let settings = Settings {
            country: raw.country,
            state: raw.state,
            provider: raw.provider,
            metro: raw.metro,
            publish_country: raw.publish_country,
            publish_state: raw.publish_state,
            publish_metro: raw.publish_metro,
        };
        settings.check()?;
        Ok(settings)
    }
}

/// Settings that contradict themselves.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SettingsError {
    /// The state is not in the set country.
    StateOutsideCountry,
    /// The metro area is not in the set country.
    MetroOutsideCountry,
    /// The metro area does not reach the set state.
    MetroOutsideState,
}

impl fmt::Display for SettingsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            SettingsError::StateOutsideCountry => "the state is not in the chosen country",
            SettingsError::MetroOutsideCountry => "the metro area is not in the chosen country",
            SettingsError::MetroOutsideState => "the metro area is not in the chosen state",
        })
    }
}

impl std::error::Error for SettingsError {}

impl Settings {
    /// Checks that the country, state and metro area agree: the state is in
    /// the country, the metro area in the country, and the metro area
    /// reaches the state (one of [`MetroId::states`]).
    pub fn check(&self) -> Result<(), SettingsError> {
        if let (Some(c), Some(s)) = (self.country, self.state) {
            if s.country() != c {
                return Err(SettingsError::StateOutsideCountry);
            }
        }
        if let Some(m) = self.metro {
            if self.country.or(self.state.map(|s| s.country())).is_some_and(|c| c != m.country()) {
                return Err(SettingsError::MetroOutsideCountry);
            }
            if self.state.is_some_and(|s| !m.contains(s)) {
                return Err(SettingsError::MetroOutsideState);
            }
        }
        Ok(())
    }

    /// The country the operator set, directly or through a state or metro
    /// area.
    pub fn country_setting(&self) -> Option<CountryCode> {
        self.country.or(self.state.map(|s| s.country())).or(self.metro.map(|m| m.country()))
    }

    /// The state the operator set: directly, or through a metro area that
    /// lies in exactly one state. A metro area that spans states sets none.
    pub fn state_setting(&self) -> Option<StateCode> {
        self.state.or(self.metro.and_then(|m| m.state()))
    }

    /// Whether the chosen metro area, if any, reaches `state`.
    fn metro_allows(&self, state: StateCode) -> bool {
        self.metro.is_none_or(|m| m.contains(state))
    }

    /// Whether the operator set everything [`crate::locate`] would look up
    /// (the country, the state where D127 applies, and the provider), so no
    /// discovery or lookup is needed.
    pub fn overrides_everything(&self) -> bool {
        let Some(country) = self.country_setting() else { return false };
        self.provider.is_some() && (!counts_by_state(country) || self.state_setting().is_some())
    }
}

impl CountryLabel {
    pub(crate) fn new(code: Option<CountryCode>, confidence: Confidence, sources: Vec<Source>) -> CountryLabel {
        CountryLabel { code, confidence, sources }
    }

    fn operator(code: CountryCode) -> CountryLabel {
        CountryLabel::new(Some(code), Confidence::Operator, vec![Source::Operator])
    }

    fn missing() -> CountryLabel {
        CountryLabel::new(None, Confidence::Missing, Vec::new())
    }
}

impl StateLabel {
    pub(crate) fn new(code: Option<StateCode>, confidence: Confidence, sources: Vec<Source>) -> StateLabel {
        StateLabel { code, confidence, sources }
    }

    pub(crate) fn missing() -> StateLabel {
        StateLabel::new(None, Confidence::Missing, Vec::new())
    }

    fn operator(code: StateCode) -> StateLabel {
        StateLabel::new(Some(code), Confidence::Operator, vec![Source::Operator])
    }
}

impl ProviderLabel {
    pub(crate) fn new(
        class: ProviderClass,
        step: ProviderStep,
        confidence: Confidence,
        sources: Vec<Source>,
    ) -> ProviderLabel {
        ProviderLabel { class, step, confidence, sources }
    }

    pub(crate) fn unlabelled(confidence: Confidence, sources: Vec<Source>) -> ProviderLabel {
        ProviderLabel::new(ProviderClass::Unknown, ProviderStep::Unlabelled, confidence, sources)
    }

    fn operator(class: ProviderClass) -> ProviderLabel {
        ProviderLabel::new(class, ProviderStep::Operator, Confidence::Operator, vec![Source::Operator])
    }
}

impl Location {
    pub(crate) fn new(country: CountryLabel, state: Option<StateLabel>, provider: ProviderLabel) -> Location {
        Location { country, state, provider, discovered_by: Vec::new(), region: None }
    }

    /// The location from the operator's settings alone, for when discovery
    /// was skipped or failed. Labels the operator did not set are missing.
    pub fn from_settings(settings: &Settings) -> Location {
        Location::new(CountryLabel::missing(), None, ProviderLabel::unlabelled(Confidence::Missing, Vec::new()))
            .with_settings(settings)
    }

    /// This location with the operator's corrections applied. Keep the
    /// detected location too, to show the operator both.
    ///
    /// The state follows the country: it is dropped outside the nine D127
    /// countries, and a detected state of another country than the
    /// effective one becomes missing. Then, in order:
    /// - a state the operator chose is used;
    /// - a detected state is kept if the chosen metro area, if any, reaches
    ///   it (Philadelphia's metro area keeps a detected New Jersey);
    /// - a metro area that lies in exactly one state gives that state;
    /// - otherwise the state is missing, for the operator to choose (a
    ///   detected state the chosen metro area does not reach is dropped).
    pub fn with_settings(&self, settings: &Settings) -> Location {
        let mut out = self.clone();
        if let Some(code) = settings.country_setting() {
            out.country = CountryLabel::operator(code);
        }
        out.state = out.country.code.filter(|c| counts_by_state(*c)).map(|country| {
            if let Some(state) = settings.state.filter(|s| s.country() == country) {
                return StateLabel::operator(state);
            }
            let detected = self.state.as_ref().filter(|label| label.code.is_none_or(|s| s.country() == country));
            if let Some(label) = detected.filter(|label| label.code.is_some_and(|s| settings.metro_allows(s))) {
                return label.clone();
            }
            if let Some(state) = settings.metro.and_then(|m| m.state()).filter(|s| s.country() == country) {
                return StateLabel::operator(state);
            }
            match detected {
                Some(label) if label.code.is_none() => label.clone(),
                _ => StateLabel::missing(),
            }
        });
        if let Some(class) = settings.provider {
            out.provider = ProviderLabel::operator(class);
        }
        out
    }

    /// What may leave the node (D124, D126, D127): the country, the state
    /// where D127 applies, the provider class, the operator's metro area and
    /// the opt-in flags. Build it from the effective location
    /// ([`crate::Located::payload`]). Confidence, sources, the provider step
    /// and the discovery sources are not in it.
    pub fn payload(&self, settings: &Settings) -> Payload {
        let country = self.country.code;
        let state = self.state.as_ref().and_then(|s| s.code).filter(|s| Some(s.country()) == country);
        let metro = settings.metro.filter(|m| Some(m.country()) == country && state.is_none_or(|s| m.contains(s)));
        Payload {
            country,
            state,
            provider: self.provider.class,
            metro,
            publish_country: settings.publish_country,
            publish_state: settings.publish_state,
            publish_metro: settings.publish_metro,
        }
    }

    /// The country to publish for this validator: `None` unless the
    /// operator opted in with [`Settings::publish_country`].
    pub fn public_country(&self, settings: &Settings) -> Option<CountryCode> {
        self.payload(settings).public_country()
    }

    /// The state to publish for this validator: `None` unless the operator
    /// opted in with [`Settings::publish_state`].
    pub fn public_state(&self, settings: &Settings) -> Option<StateCode> {
        self.payload(settings).public_state()
    }
}

/// What leaves the node: for the private aggregation (D124), and, through
/// the `public_*` methods, what the operator opted in to publish per
/// validator. It never carries an address, an ASN, a confidence, a source,
/// or which discovery sources answered (for example whether the router
/// did).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct Payload {
    /// The country, if known.
    pub country: Option<CountryCode>,
    /// The state or province, only in the nine D127 countries.
    pub state: Option<StateCode>,
    /// The provider class; `unknown` is never "not cloud".
    pub provider: ProviderClass,
    /// The metro area the operator chose, if any.
    pub metro: Option<MetroId>,
    /// The operator opted in to publish the country per validator.
    pub publish_country: bool,
    /// The operator opted in to publish the state per validator.
    pub publish_state: bool,
    /// The operator opted in to publish the metro area per validator.
    pub publish_metro: bool,
}

impl Payload {
    /// The country to publish per validator, if opted in.
    pub fn public_country(&self) -> Option<CountryCode> {
        self.country.filter(|_| self.publish_country)
    }

    /// The state to publish per validator, if opted in.
    pub fn public_state(&self) -> Option<StateCode> {
        self.state.filter(|_| self.publish_state)
    }

    /// The metro area to publish per validator, if opted in.
    pub fn public_metro(&self) -> Option<MetroId> {
        self.metro.filter(|_| self.publish_metro)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn detected() -> Location {
        Location::new(
            CountryLabel::new(
                CountryCode::new("DE"),
                Confidence::Agreed,
                vec![Source::DbipCountryLite, Source::IpinfoLite],
            ),
            None,
            ProviderLabel::new(
                ProviderClass::Hetzner,
                ProviderStep::Asn,
                Confidence::Single,
                vec![Source::DbipAsnLite],
            ),
        )
    }

    fn detected_us() -> Location {
        Location::new(
            CountryLabel::new(CountryCode::new("US"), Confidence::Agreed, vec![Source::DbipCountryLite]),
            Some(StateLabel::new(StateCode::new("US-CA"), Confidence::Single, vec![Source::DbipCityLite])),
            ProviderLabel::unlabelled(Confidence::Missing, Vec::new()),
        )
    }

    fn st(code: &str) -> Option<StateCode> {
        StateCode::new(code)
    }

    #[test]
    fn publication_is_off_by_default() {
        let settings = Settings::default();
        assert!(!settings.publish_country && !settings.publish_state && !settings.publish_metro);
        assert_eq!(detected().public_country(&settings), None);
        assert_eq!(detected_us().public_state(&settings), None);
        let opted_in = Settings { publish_country: true, ..Settings::default() };
        assert_eq!(detected().public_country(&opted_in), CountryCode::new("DE"));
        assert_eq!(detected_us().public_state(&opted_in), None);
        let opted_in = Settings { publish_state: true, ..Settings::default() };
        assert_eq!(detected_us().public_state(&opted_in), st("US-CA"));
        assert_eq!(detected_us().public_country(&opted_in), None);
    }

    #[test]
    fn overrides_replace_and_mark_the_label() {
        let settings = Settings { country: CountryCode::new("FR"), ..Settings::default() };
        let effective = detected().with_settings(&settings);
        assert_eq!(effective.country.code, CountryCode::new("FR"));
        assert_eq!(effective.country.confidence, Confidence::Operator);
        assert_eq!(effective.country.sources, vec![Source::Operator]);
        assert_eq!(effective.provider, detected().provider);
        assert_eq!(effective.state, None);

        let settings = Settings { provider: Some(ProviderClass::ResidentialIsp), ..Settings::default() };
        let effective = detected().with_settings(&settings);
        assert_eq!(effective.provider.class, ProviderClass::ResidentialIsp);
        assert_eq!(effective.provider.step, ProviderStep::Operator);
        assert_eq!(effective.country, detected().country);
    }

    #[test]
    fn the_state_follows_the_country() {
        // Detected US-CA, kept.
        assert_eq!(detected_us().with_settings(&Settings::default()), detected_us());
        // The operator corrects the state.
        let s = Settings { state: st("US-TX"), ..Settings::default() };
        let e = detected_us().with_settings(&s);
        assert_eq!(e.state, Some(StateLabel::operator(st("US-TX").unwrap())));
        assert_eq!(e.country.code, CountryCode::new("US"));
        assert_eq!(e.country.confidence, Confidence::Operator);
        // A state implies its country, even against the detected one.
        let e = detected().with_settings(&s);
        assert_eq!(e.country.code, CountryCode::new("US"));
        assert_eq!(e.state.unwrap().code, st("US-TX"));
        // The operator moves the country to Canada: California is dropped.
        let s = Settings { country: CountryCode::new("CA"), ..Settings::default() };
        let e = detected_us().with_settings(&s);
        assert_eq!(e.state, Some(StateLabel::missing()));
        // Or to Germany, where D127 does not count states.
        let s = Settings { country: CountryCode::new("DE"), ..Settings::default() };
        assert_eq!(detected_us().with_settings(&s).state, None);
        // Germany to the US without a state: missing.
        let s = Settings { country: CountryCode::new("US"), ..Settings::default() };
        assert_eq!(detected().with_settings(&s).state, Some(StateLabel::missing()));
    }

    #[test]
    fn a_metro_area_implies_country_and_state() {
        // Seattle's metro area lies in Washington only.
        let s = Settings { metro: MetroId::new("us-seattle"), ..Settings::default() };
        let e = detected().with_settings(&s);
        assert_eq!(e.country.code, CountryCode::new("US"));
        assert_eq!(e.state, Some(StateLabel::operator(st("US-WA").unwrap())));
        let p = e.payload(&s);
        assert_eq!(p.metro, MetroId::new("us-seattle"));
        assert_eq!(p.public_metro(), None);
        let s = Settings { metro: MetroId::new("us-seattle"), publish_metro: true, ..Settings::default() };
        assert_eq!(detected().with_settings(&s).payload(&s).public_metro(), MetroId::new("us-seattle"));
        // Chicago's reaches into Indiana: the country follows, the state is
        // left for the operator.
        let s = Settings { metro: MetroId::new("us-chicago"), ..Settings::default() };
        let e = detected().with_settings(&s);
        assert_eq!(e.country.code, CountryCode::new("US"));
        assert_eq!(e.state, Some(StateLabel::missing()));
        assert_eq!(e.payload(&s).metro, MetroId::new("us-chicago"));
        assert!(
            !s.overrides_everything() && !Settings { provider: Some(ProviderClass::Aws), ..s }.overrides_everything()
        );
        // A metro area outside the nine countries has no state.
        let s = Settings { metro: MetroId::new("jp-tokyo"), ..Settings::default() };
        let e = detected_us().with_settings(&s);
        assert_eq!(e.country.code, CountryCode::new("JP"));
        assert_eq!(e.state, None);
    }

    #[test]
    fn contradicting_settings_are_refused() {
        let bad = [
            r#"{"country": "DE", "state": "US-CA"}"#,
            r#"{"country": "DE", "metro": "us-chicago"}"#,
            r#"{"state": "US-CA", "metro": "us-chicago"}"#,
            r#"{"state": "CA-ON", "metro": "us-chicago"}"#,
        ];
        let errors = [
            SettingsError::StateOutsideCountry,
            SettingsError::MetroOutsideCountry,
            SettingsError::MetroOutsideState,
            SettingsError::MetroOutsideCountry,
        ];
        for (text, error) in bad.iter().zip(errors) {
            let err = serde_json::from_str::<Settings>(text).unwrap_err();
            assert!(err.to_string().contains(&error.to_string()), "{text}: {err}");
        }
        let good: Settings =
            serde_json::from_str(r#"{"country": "US", "state": "US-IL", "metro": "us-chicago"}"#).unwrap();
        assert_eq!(good.check(), Ok(()));
        assert!(good.overrides_everything() == good.provider.is_some());
    }

    #[test]
    fn overrides_everything_needs_the_state_in_the_nine_countries() {
        let mut s =
            Settings { country: CountryCode::new("US"), provider: Some(ProviderClass::Aws), ..Settings::default() };
        assert!(!s.overrides_everything());
        s.state = st("US-WA");
        assert!(s.overrides_everything());
        let s = Settings { country: CountryCode::new("DE"), provider: Some(ProviderClass::Aws), ..Settings::default() };
        assert!(s.overrides_everything());
        let s =
            Settings { metro: MetroId::new("ca-toronto"), provider: Some(ProviderClass::Aws), ..Settings::default() };
        assert!(s.overrides_everything());
    }

    #[test]
    fn from_settings_alone() {
        let location = Location::from_settings(&Settings::default());
        assert_eq!(location.country.code, None);
        assert_eq!(location.country.confidence, Confidence::Missing);
        assert_eq!(location.state, None);
        assert_eq!(location.provider.class, ProviderClass::Unknown);
        assert_eq!(location.provider.step, ProviderStep::Unlabelled);
    }

    #[test]
    fn settings_reject_unknown_keys_and_bad_values() {
        assert!(serde_json::from_str::<Settings>(r#"{"publish_contry": true}"#).is_err());
        assert!(serde_json::from_str::<Settings>(r#"{"country": "ZZ"}"#).is_err());
        assert!(serde_json::from_str::<Settings>(r#"{"provider": "cloud"}"#).is_err());
        assert!(serde_json::from_str::<Settings>(r#"{"state": "DE-BY"}"#).is_err());
        assert!(serde_json::from_str::<Settings>(r#"{"metro": "us-springfield"}"#).is_err());
        let s: Settings = serde_json::from_str(
            r#"{"provider": "residential_isp", "publish_country": true, "publish_state": true, "publish_metro": true}"#,
        )
        .unwrap();
        assert_eq!(s.provider, Some(ProviderClass::ResidentialIsp));
        assert!(s.publish_country && s.publish_state && s.publish_metro);
        assert_eq!(serde_json::from_str::<Settings>("{}").unwrap(), Settings::default());
        // A written settings file reads back.
        let s = Settings { state: st("BR-SP"), publish_state: true, ..Settings::default() };
        let back: Settings = serde_json::from_str(&serde_json::to_string(&s).unwrap()).unwrap();
        assert_eq!(back, s);
    }

    #[test]
    fn serialized_shape() {
        let json = serde_json::to_value(detected()).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "country": {"code": "DE", "confidence": "agreed", "sources": ["dbip_country_lite", "ipinfo_lite"]},
                "provider": {"class": "hetzner", "step": "asn", "confidence": "single", "sources": ["dbip_asn_lite"]},
                "discovered_by": []
            })
        );
        let back: Location = serde_json::from_value(json).unwrap();
        assert_eq!(back, detected());
        let json = serde_json::to_value(detected_us()).unwrap();
        assert_eq!(
            json["state"],
            serde_json::json!({"code": "US-CA", "confidence": "single", "sources": ["dbip_city_lite"]})
        );
        assert_eq!(serde_json::from_value::<Location>(json).unwrap(), detected_us());
    }

    #[test]
    fn the_payload_carries_only_what_may_leave_the_node() {
        let mut location = detected_us();
        location.discovered_by = vec!["upnp-igd".into()];
        let settings = Settings { publish_country: true, ..Settings::default() };
        let payload = location.payload(&settings);
        let json = serde_json::to_value(payload).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "country": "US", "state": "US-CA", "provider": "unknown", "metro": null,
                "publish_country": true, "publish_state": false, "publish_metro": false
            })
        );
        let text = json.to_string();
        for detail in ["upnp", "router", "confidence", "source", "step", "dbip", "agreed", "single"] {
            assert!(!text.contains(detail), "{detail} in {text}");
        }
        assert_eq!(serde_json::from_value::<Payload>(json).unwrap(), payload);
        assert!(serde_json::from_str::<Payload>(
            r#"{"country": null, "state": null, "provider": "unknown", "metro": null, "publish_country": false,
                "publish_state": false, "publish_metro": false, "discovered_by": ["nat-pmp"]}"#
        )
        .is_err());
        // Outside the nine countries there is no state, even if a stale
        // label says otherwise.
        let mut odd = detected();
        odd.state = Some(StateLabel::new(st("US-CA"), Confidence::Single, vec![]));
        assert_eq!(odd.payload(&Settings::default()).state, None);
    }
}
