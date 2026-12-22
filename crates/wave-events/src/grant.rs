//! Device grants: a wallet's signed permission for a device key to sign
//! drop writes (D111), byte-compatible with the web and the backend.
//!
//! - The sign-in grant: an ERC-4361 message with one
//!   `urn:6529:device-grant:v1:ed25519:...` resource (and optionally a second
//!   `urn:6529:mls-device-grant:v1:...` one) and a statement rendered from
//!   them (`lib/device-signing/grant-message.ts`).
//! - The app grant: EIP-712 `DeviceGrant` under domain "6529 Device Grant",
//!   which 6529 Mobile and 6529 Desktop ask the wallet to sign
//!   (`lib/device-signing/app-grant.ts`, backend `app-device-grant.ts`).
//!
//! Encrypted-messages keys come in two grant versions (D172). Version 1
//! names one MLS ciphersuite (`uint16 ciphersuite`). Version 2 names a set
//! (`uint16[] ciphersuites`: 1 to 4 code points, strictly ascending) under
//! domain version "2", so a later suite move needs no new signature. The
//! statements are the same.
//!
//! Statements are signed commitments, not UI copy: they are never localized
//! and must match the web's renderers byte for byte.

use crate::auth::parse_siwe;
use crate::eip712::{
    digest, domain_name_version_salt, hash_struct, interim_salt, word_address, word_dynamic, word_u64, word_uint_array,
};
use crate::time::{MAX_DATE_SECONDS, grant_expiry_date, utc_minute};
use crate::{B32, eth, hex};

/// Scopes in canonical order.
pub const SCOPES: [&str; 5] = ["post", "edit", "delete", "react", "vote"];
/// The default scopes of a grant.
pub const DEFAULT_SCOPES: [&str; 4] = ["post", "edit", "delete", "react"];
/// The host that serves the 6529 app, as a sign-in grant's first line names
/// it (the wallet signs that line). A grant signed for any other host never
/// counts, unless a verifier's configuration names that host too
/// ([`AppDomains`]): a test site of the app is configured, never built in.
pub const APP_GRANT_DOMAINS: [&str; 1] = ["6529.io"];
/// The longest grant the backend accepts (181 days).
pub const MAX_GRANT_TTL_SECONDS: i64 = 181 * 24 * 60 * 60;
/// New app grants last 180 days from the issuing minute.
pub const APP_GRANT_TTL_SECONDS: i64 = 180 * 24 * 60 * 60;
/// The app grant's `origin` for 6529 Desktop.
pub const DESKTOP_ORIGIN: &str = "6529 Desktop";

/// What a device grant permits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Terms {
    /// Raw Ed25519 public key.
    pub device_key: B32,
    pub scopes: Vec<String>,
    pub expires_at_seconds: i64,
}

/// The most suites a version-2 grant names.
pub const MAX_GRANT_SUITES: usize = 4;

/// A version-2 suite set: 1 to 4 code points, strictly ascending (so sorted
/// and without duplicates), none zero. Verifiers refuse anything else.
pub fn is_canonical_suites(suites: &[u16]) -> bool {
    !suites.is_empty() && suites.len() <= MAX_GRANT_SUITES && suites[0] >= 1 && suites.windows(2).all(|w| w[0] < w[1])
}

/// The suites of a grant: version 1 names one, version 2 a canonical set.
fn valid_suites(version: u8, suites: &[u16]) -> bool {
    match version {
        1 => suites.len() == 1 && suites[0] >= 1,
        2 => is_canonical_suites(suites),
        _ => false,
    }
}

/// The encrypted-messages key of a combined grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MlsTerms {
    pub device_key: B32,
    /// 1: one suite (`mls-device-grant:v1`); 2: a set (`v2`).
    pub version: u8,
    pub ciphersuites: Vec<u16>,
    pub expires_at_seconds: i64,
}

/// `urn:6529:mls-device-grant:v1:{suite}:{key}:{expiry}`, or `v2` with the
/// suites joined by ".".
pub fn mls_grant_urn(m: &MlsTerms) -> String {
    let suites: Vec<String> = m.ciphersuites.iter().map(u16::to_string).collect();
    format!(
        "urn:6529:mls-device-grant:v{}:{}:{}:{}",
        m.version,
        suites.join("."),
        hex::encode(&m.device_key),
        m.expires_at_seconds
    )
}

/// Canonical order, no duplicates, includes "post".
pub fn are_canonical_scopes<S: AsRef<str>>(scopes: &[S]) -> bool {
    let mut previous: Option<usize> = None;
    for s in scopes {
        let Some(i) = SCOPES.iter().position(|x| *x == s.as_ref()) else {
            return false;
        };
        if previous.is_some_and(|p| i <= p) {
            return false;
        }
        previous = Some(i);
    }
    scopes.iter().any(|s| s.as_ref() == "post")
}

fn english_list(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [one] => (*one).to_string(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

fn scope_noun(s: &str) -> &str {
    match s {
        "post" => "posts",
        "edit" => "edits",
        "delete" => "deletes",
        "react" => "reactions",
        "vote" => "votes",
        other => other,
    }
}

/// What the device will sign, e.g. "posts, edits, deletes and reactions".
pub fn describe_scopes<S: AsRef<str>>(scopes: &[S]) -> String {
    let nouns: Vec<&str> = scopes.iter().map(|s| scope_noun(s.as_ref())).collect();
    english_list(&nouns)
}

/// First and last eight hex digits: `d75a9801...f707511a`.
pub fn fingerprint(key: &B32) -> String {
    let h = hex::encode(key);
    format!("{}...{}", &h[..8], &h[56..])
}

const NO_FUNDS: &str = "It can't move funds, change your handle, add devices or act as an admin. \
                        No transaction, no gas, no token approvals. ";
const ENCRYPTED: &str = "It will also encrypt (send) and decrypt (read) your end-to-end encrypted \
                         messages, which 6529.io cannot read. ";

/// The current sign-in grant statement.
pub fn signin_statement(t: &Terms) -> String {
    format!(
        "Sign in to 6529 and turn on signed messages on this device until {}. \
         This device will sign your {} so anyone can verify they came from your wallet. {NO_FUNDS}\
         (Device key {})",
        grant_expiry_date(t.expires_at_seconds),
        describe_scopes(&t.scopes),
        fingerprint(&t.device_key)
    )
}

/// The statement of grants issued before the current wording.
pub fn legacy_signin_statement(t: &Terms) -> String {
    let scopes: Vec<&str> = t.scopes.iter().map(String::as_str).collect();
    format!(
        "Sign in to 6529 and let this device post as you until {} UTC (device key {}). \
         It may {}. It cannot move funds, change your handle, add devices or act as an admin. \
         This request does not create a blockchain transaction, cost gas, or approve tokens.",
        utc_minute(t.expires_at_seconds),
        fingerprint(&t.device_key),
        english_list(&scopes)
    )
}

/// The combined (signing and encrypted messages) sign-in statement, v1.
pub fn combined_signin_statement(t: &Terms, mls: &MlsTerms) -> String {
    format!(
        "Sign in to 6529 and turn on signed messages on this device until {}. \
         This device will sign your {} so anyone can verify they came from your wallet. \
         {ENCRYPTED}{NO_FUNDS}(Device key {}, encrypted messages key {})",
        grant_expiry_date(t.expires_at_seconds),
        describe_scopes(&t.scopes),
        fingerprint(&t.device_key),
        fingerprint(&mls.device_key)
    )
}

/// `urn:6529:device-grant:v1:ed25519:{key}:{scopes}:{expiry}`.
pub fn device_grant_urn(t: &Terms) -> String {
    format!(
        "urn:6529:device-grant:v1:ed25519:{}:{}:{}",
        hex::encode(&t.device_key),
        t.scopes.join("."),
        t.expires_at_seconds
    )
}

fn positive_decimal(s: &str, max_digits: usize) -> Option<i64> {
    if s.is_empty() || s.len() > max_digits || s.starts_with('0') || !s.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// A grant expiry in seconds: a positive decimal the web can render as a
/// date (at most MAX_DATE_SECONDS).
fn expiry_seconds(s: &str) -> Option<i64> {
    positive_decimal(s, 16).filter(|&t| t <= MAX_DATE_SECONDS)
}

fn lower_key(s: &str) -> Option<B32> {
    if s.len() != 64 || !s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)) {
        return None;
    }
    hex::decode(s)?.try_into().ok()
}

fn parse_device_urn(r: &str) -> Option<Terms> {
    let rest = r.strip_prefix("urn:6529:device-grant:v1:ed25519:")?;
    let mut it = rest.split(':');
    let (key, scopes, exp) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || scopes.is_empty() || !scopes.bytes().all(|c| c.is_ascii_lowercase() || c == b'.') {
        return None;
    }
    let scopes: Vec<String> = scopes.split('.').map(str::to_string).collect();
    if !are_canonical_scopes(&scopes) {
        return None;
    }
    Some(Terms { device_key: lower_key(key)?, scopes, expires_at_seconds: expiry_seconds(exp)? })
}

fn parse_mls_urn(r: &str) -> Option<MlsTerms> {
    let rest = r.strip_prefix("urn:6529:mls-device-grant:v")?;
    let (version, rest) = rest.split_once(':')?;
    let version: u8 = match version {
        "1" => 1,
        "2" => 2,
        _ => return None,
    };
    let mut it = rest.split(':');
    let (suites, key, exp) = (it.next()?, it.next()?, it.next()?);
    if it.next().is_some() || (version == 1 && suites.contains('.')) {
        return None;
    }
    let ciphersuites =
        suites.split('.').map(|s| u16::try_from(positive_decimal(s, 5)?).ok()).collect::<Option<Vec<u16>>>()?;
    if !valid_suites(version, &ciphersuites) {
        return None;
    }
    let expires_at_seconds = expiry_seconds(exp)?;
    if expires_at_seconds % 60 != 0 {
        return None;
    }
    Some(MlsTerms { device_key: lower_key(key)?, version, ciphersuites, expires_at_seconds })
}

/// A sign-in message that grants a device key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigninGrant {
    pub terms: Terms,
    pub mls: Option<MlsTerms>,
    /// The SIWE header domain, lower case.
    pub domain: String,
    /// The wallet as written in the message.
    pub address: String,
    pub chain_id: u64,
}

/// Whether a SIWE domain is exactly a built-in 6529 app host (no port, path
/// or anything else). [`AppDomains::contains`] also takes the hosts a
/// verifier's configuration adds; neither ever takes a local host or an IP
/// address.
pub fn is_app_domain(domain: &str) -> bool {
    APP_GRANT_DOMAINS.contains(&domain)
}

/// The hosts whose sign-in grants count: [`APP_GRANT_DOMAINS`], and any
/// extra hosts a verifier's configuration names (a test site of the app).
/// The default is the built-in hosts only.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AppDomains {
    extra: Vec<String>,
}

impl AppDomains {
    /// The built-in hosts only.
    pub fn builtin() -> AppDomains {
        AppDomains::default()
    }

    /// The built-in hosts and `extra`. Each extra host is a bare DNS name
    /// of at least two labels (letters, digits and inner hyphens), with no
    /// scheme, port, path or trailing dot, compared in lower case as SIWE
    /// domains are. An IP address (a last label of digits only) and a name
    /// under `localhost` are refused: a grant counts for a public site only.
    ///
    /// # Errors
    ///
    /// The first name that is not such a host.
    pub fn with_extra<S: AsRef<str>>(extra: &[S]) -> Result<AppDomains, String> {
        let mut out = AppDomains::default();
        for name in extra {
            let host = name.as_ref().trim().to_ascii_lowercase();
            if !is_host_name(&host) {
                return Err(format!(
                    "{:?} is not a public host name (letters, digits, hyphens and dots, at least two labels, \
                     no scheme, port, path, IP address or localhost)",
                    name.as_ref()
                ));
            }
            if !APP_GRANT_DOMAINS.contains(&host.as_str()) && !out.extra.contains(&host) {
                out.extra.push(host);
            }
        }
        Ok(out)
    }

    /// The hosts added to the built-in ones, lower case.
    pub fn extra(&self) -> &[String] {
        &self.extra
    }

    /// Whether a SIWE domain (lower case, as [`parse_signin_grant`] gives
    /// it) is exactly one of these hosts.
    pub fn contains(&self, domain: &str) -> bool {
        is_app_domain(domain) || self.extra.iter().any(|h| h == domain)
    }
}

/// A lower-case DNS name of two or more labels, each 1 to 63 letters,
/// digits or inner hyphens, whose last label is not all digits (an IP
/// address) and not `localhost`.
fn is_host_name(s: &str) -> bool {
    let labels: Vec<&str> = s.split('.').collect();
    let last = labels.last().copied().unwrap_or_default();
    s.len() <= 253
        && labels.len() >= 2
        && !last.bytes().all(|c| c.is_ascii_digit())
        && last != "localhost"
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        })
}

/// Parses a sign-in grant: exactly one device-grant resource (or it and one
/// MLS resource) and a statement the web renders from exactly those terms.
pub fn parse_signin_grant(message: &str) -> Option<SigninGrant> {
    let siwe = parse_siwe(message)?;
    let statement = siwe.statement.as_deref()?;
    let (terms, mls) = match siwe.resources.as_slice() {
        [one] => {
            let t = parse_device_urn(one)?;
            if statement != signin_statement(&t) && statement != legacy_signin_statement(&t) {
                return None;
            }
            (t, None)
        }
        [one, two] => {
            let t = parse_device_urn(one)?;
            let m = parse_mls_urn(two)?;
            if m.expires_at_seconds != t.expires_at_seconds
                || m.device_key == t.device_key
                || statement != combined_signin_statement(&t, &m)
            {
                return None;
            }
            (t, Some(m))
        }
        _ => return None,
    };
    Some(SigninGrant { terms, mls, domain: siwe.domain, address: siwe.address, chain_id: siwe.chain_id })
}

/// An app device grant (EIP-712 `DeviceGrant`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppGrant {
    /// 1: `uint16 ciphersuite`; 2: `uint16[] ciphersuites` (D172).
    pub version: u8,
    pub wallet: crate::Address,
    pub device_key: B32,
    pub scopes: Vec<String>,
    /// The encrypted-messages key and the suites it is granted for: one for
    /// version 1, a canonical set for version 2.
    pub mls: Option<(B32, Vec<u16>)>,
    pub issued_at_seconds: i64,
    pub expires_at_seconds: i64,
    /// "6529 Desktop", or the page host.
    pub origin: String,
}

const REVOCATION_TYPE: &str = "DeviceGrantRevocation(bytes32 grantId,uint64 seqCutoff,uint64 revokedAt)";

/// A wallet's revocation of one device grant (R16 M3, a proposal until a
/// the network D-number): after it, an event of the grant counts only if its
/// `seq` is at most `seq_cutoff` and its claimed time at most
/// `revoked_at_ms`. EIP-712 under the app grant's domain ("6529 Device
/// Grant", version 1, the interim salt), signed by the grant's wallet.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Revocation {
    pub grant_id: B32,
    pub seq_cutoff: u64,
    pub revoked_at_ms: u64,
}

impl Revocation {
    /// The EIP-712 digest the wallet signs.
    pub fn digest(&self) -> B32 {
        let domain = domain_name_version_salt("6529 Device Grant", "1", &interim_salt());
        let s = hash_struct(REVOCATION_TYPE, &[self.grant_id, word_u64(self.seq_cutoff), word_u64(self.revoked_at_ms)]);
        digest(&domain, &s)
    }
}

const APP_GRANT_TYPE: &str = "DeviceGrant(string statement,address wallet,bytes32 deviceKey,string scopes,bytes32 mlsDeviceKey,uint16 ciphersuite,uint64 issuedAt,uint64 expiresAt,string origin)";
const APP_GRANT_TYPE_V2: &str = "DeviceGrant(string statement,address wallet,bytes32 deviceKey,string scopes,bytes32 mlsDeviceKey,uint16[] ciphersuites,uint64 issuedAt,uint64 expiresAt,string origin)";

impl AppGrant {
    /// A new version-1 desktop grant issued at `now_seconds`, minute-aligned
    /// expiry; `mls` names one suite.
    pub fn new_desktop(
        wallet: crate::Address,
        device_key: B32,
        scopes: Vec<String>,
        mls: Option<(B32, u16)>,
        now_seconds: i64,
    ) -> AppGrant {
        AppGrant {
            version: 1,
            wallet,
            device_key,
            scopes,
            mls: mls.map(|(k, s)| (k, vec![s])),
            issued_at_seconds: now_seconds,
            expires_at_seconds: now_seconds / 60 * 60 + APP_GRANT_TTL_SECONDS,
            origin: DESKTOP_ORIGIN.into(),
        }
    }

    /// A new version-2 desktop grant: `mls` names a canonical suite set.
    pub fn new_desktop_v2(
        wallet: crate::Address,
        device_key: B32,
        scopes: Vec<String>,
        mls: Option<(B32, Vec<u16>)>,
        now_seconds: i64,
    ) -> AppGrant {
        AppGrant { version: 2, mls, ..AppGrant::new_desktop(wallet, device_key, scopes, None, now_seconds) }
    }

    /// The suites the grant names (empty for a signing-only grant).
    pub fn ciphersuites(&self) -> &[u16] {
        self.mls.as_ref().map_or(&[], |(_, s)| s.as_slice())
    }

    /// The approved statement for these fields.
    pub fn statement(&self) -> String {
        let keys = match &self.mls {
            None => format!("(Device key {})", fingerprint(&self.device_key)),
            Some((k, _)) => {
                format!("(Device key {}, encrypted messages key {})", fingerprint(&self.device_key), fingerprint(k))
            }
        };
        format!(
            "Turn on signed messages on this device until {}. \
             This device will sign your {} so anyone can verify they came from your wallet. \
             {}{NO_FUNDS}{keys}",
            grant_expiry_date(self.expires_at_seconds),
            describe_scopes(&self.scopes),
            if self.mls.is_some() { ENCRYPTED } else { "" },
        )
    }

    /// Terms the backend accepts.
    pub fn is_valid(&self) -> bool {
        are_canonical_scopes(&self.scopes)
            && !self.origin.is_empty()
            && self.origin.len() <= 64
            && self.origin.bytes().all(|c| (0x20..=0x7e).contains(&c))
            && self.expires_at_seconds % 60 == 0
            && self.expires_at_seconds > self.issued_at_seconds
            && self.issued_at_seconds > 0
            && self.expires_at_seconds <= MAX_DATE_SECONDS
            && self.expires_at_seconds - self.issued_at_seconds <= MAX_GRANT_TTL_SECONDS
            && matches!(self.version, 1 | 2)
            && self.mls.as_ref().is_none_or(|(k, suites)| *k != self.device_key && valid_suites(self.version, suites))
    }

    /// The EIP-712 digest the wallet signs; also the grant id.
    pub fn digest(&self) -> B32 {
        let v2 = self.version == 2;
        let domain = domain_name_version_salt("6529 Device Grant", if v2 { "2" } else { "1" }, &interim_salt());
        let mls_key = self.mls.as_ref().map_or([0u8; 32], |(k, _)| *k);
        let suites: Vec<u64> = self.ciphersuites().iter().map(|s| u64::from(*s)).collect();
        let suite_word = if v2 { word_uint_array(&suites) } else { word_u64(suites.first().copied().unwrap_or(0)) };
        let s = hash_struct(
            if v2 { APP_GRANT_TYPE_V2 } else { APP_GRANT_TYPE },
            &[
                word_dynamic(self.statement().as_bytes()),
                word_address(&self.wallet),
                self.device_key,
                word_dynamic(self.scopes.join(",").as_bytes()),
                mls_key,
                suite_word,
                word_u64(self.issued_at_seconds as u64),
                word_u64(self.expires_at_seconds as u64),
                word_dynamic(self.origin.as_bytes()),
            ],
        );
        digest(&domain, &s)
    }

    /// The message exactly as the backend stores and serves it: the
    /// typed-data message as JSON, in the type's member order.
    pub fn message_text(&self) -> String {
        let mls_key = self.mls.as_ref().map_or([0u8; 32], |(k, _)| *k);
        let q = |s: &str| serde_json::Value::from(s).to_string();
        // The version shows in the suite member's name.
        let suites = if self.version == 2 {
            let list: Vec<String> = self.ciphersuites().iter().map(u16::to_string).collect();
            format!("\"ciphersuites\":[{}]", list.join(","))
        } else {
            format!("\"ciphersuite\":{}", self.ciphersuites().first().copied().unwrap_or(0))
        };
        format!(
            "{{\"statement\":{},\"wallet\":{},\"deviceKey\":{},\"scopes\":{},\"mlsDeviceKey\":{},{suites},\"issuedAt\":{},\"expiresAt\":{},\"origin\":{}}}",
            q(&self.statement()),
            q(&eth::checksum(&self.wallet)),
            q(&hex::encode_0x(&self.device_key)),
            q(&self.scopes.join(",")),
            q(&hex::encode_0x(&mls_key)),
            self.issued_at_seconds,
            self.expires_at_seconds,
            q(&self.origin),
        )
    }

    /// Reads a stored app grant message: every field well formed and the
    /// statement exactly the one rendered from them.
    pub fn parse_message(text: &str) -> Option<AppGrant> {
        let v: serde_json::Value = serde_json::from_str(text).ok()?;
        let o = v.as_object()?;
        let s = |k: &str| o.get(k)?.as_str();
        let n = |k: &str| o.get(k)?.as_i64().filter(|x| *x > 0);
        let key = |k: &str| lower_key(s(k)?.strip_prefix("0x")?);
        let mls_raw = s("mlsDeviceKey")?;
        let zero = mls_raw == hex::encode_0x(&[0u8; 32]);
        // Version 2 names `ciphersuites` (a list); version 1 `ciphersuite`.
        let (version, suites): (u8, Vec<u16>) = match (o.get("ciphersuites"), o.get("ciphersuite")) {
            (Some(list), None) => {
                (2, list.as_array()?.iter().map(|v| u16::try_from(v.as_u64()?).ok()).collect::<Option<Vec<u16>>>()?)
            }
            (None, Some(one)) => {
                let one = u16::try_from(one.as_u64()?).ok()?;
                (1, if one == 0 { vec![] } else { vec![one] })
            }
            _ => return None,
        };
        let mls = match (zero, suites.is_empty()) {
            (true, true) => None,
            (false, false) => Some((key("mlsDeviceKey")?, suites)),
            _ => return None,
        };
        let grant = AppGrant {
            version,
            wallet: eth::parse_address(s("wallet")?)?,
            device_key: key("deviceKey")?,
            scopes: s("scopes")?.split(',').map(str::to_string).collect(),
            mls,
            issued_at_seconds: n("issuedAt")?,
            expires_at_seconds: n("expiresAt")?,
            origin: s("origin")?.to_string(),
        };
        (grant.is_valid() && s("statement")? == grant.statement()).then_some(grant)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(b: u8) -> B32 {
        [b; 32]
    }

    fn terms() -> Terms {
        Terms {
            device_key: key(0xd7),
            scopes: DEFAULT_SCOPES.iter().map(|s| s.to_string()).collect(),
            expires_at_seconds: 1_807_876_800,
        }
    }

    #[test]
    fn statement_matches_the_backend_doc() {
        // backend docs/auth/wallet-auth.md quotes this wording for the defaults.
        let s = signin_statement(&terms());
        assert!(s.starts_with(
            "Sign in to 6529 and turn on signed messages on this device until 16 Apr 2027. \
             This device will sign your posts, edits, deletes and reactions so anyone can verify \
             they came from your wallet. It can't move funds, change your handle, add devices or \
             act as an admin. No transaction, no gas, no token approvals. (Device key d7d7d7d7...d7d7d7d7)"
        ));
    }

    #[test]
    fn scopes() {
        assert!(are_canonical_scopes(&["post", "react"]));
        assert!(!are_canonical_scopes(&["react", "post"]));
        assert!(!are_canonical_scopes(&["edit"]));
        assert!(!are_canonical_scopes(&["post", "post"]));
        assert!(!are_canonical_scopes(&["post", "transfer"]));
        assert_eq!(describe_scopes(&["post"]), "posts");
        assert_eq!(describe_scopes(&["post", "vote"]), "posts and votes");
    }

    fn siwe_on(host: &str, statement: &str, resources: &[String]) -> String {
        let mut m = format!(
            "{host} wants you to sign in with your Ethereum account:\n0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed\n\n{statement}\n\nURI: https://{host}\nVersion: 1\nChain ID: 1\nNonce: abcdef0123456789\nIssued At: 2026-11-06T23:20:00.000Z\nResources:"
        );
        for r in resources {
            m.push_str(&format!("\n- {r}"));
        }
        m
    }

    /// A sign-in grant as the app's own site asks for it.
    fn siwe_with(statement: &str, resources: &[String]) -> String {
        siwe_on("6529.io", statement, resources)
    }

    #[test]
    fn signin_grant_round_trip() {
        let t = terms();
        let m = siwe_with(&signin_statement(&t), &[device_grant_urn(&t)]);
        let g = parse_signin_grant(&m).unwrap();
        assert_eq!(g.terms, t);
        assert_eq!(g.domain, "6529.io");
        assert!(is_app_domain(&g.domain));
        // Legacy wording still parses.
        let legacy = siwe_with(&legacy_signin_statement(&t), &[device_grant_urn(&t)]);
        assert!(parse_signin_grant(&legacy).is_some());
        // A statement that does not match its resource never parses.
        let mut other = t.clone();
        other.expires_at_seconds += 86_400;
        let wrong = siwe_with(&signin_statement(&other), &[device_grant_urn(&t)]);
        assert!(parse_signin_grant(&wrong).is_none());
        // Upper-case key hex is not the canonical URN.
        let upper = device_grant_urn(&t).replace("d7", "D7");
        assert!(parse_signin_grant(&siwe_with(&signin_statement(&t), &[upper])).is_none());
    }

    /// The app's own host is the only built-in one; another host counts
    /// only where a verifier's configuration names it.
    #[test]
    fn app_domains_are_built_in_or_configured() {
        assert_eq!(APP_GRANT_DOMAINS, ["6529.io"]);
        let builtin = AppDomains::builtin();
        assert!(builtin.contains("6529.io"));
        assert!(!builtin.contains("app.example"));
        assert!(!is_app_domain("app.example"));
        assert!(!builtin.contains("www.6529.io"), "exact hosts, no subdomains");

        let t = terms();
        let m = siwe_on("app.example", &signin_statement(&t), &[device_grant_urn(&t)]);
        let g = parse_signin_grant(&m).unwrap();
        assert_eq!(g.domain, "app.example");
        assert!(!builtin.contains(&g.domain));

        let configured = AppDomains::with_extra(&["App.Example", " app.example ", "6529.io"]).unwrap();
        assert_eq!(configured.extra(), ["app.example"]);
        assert!(configured.contains(&g.domain));
        assert!(configured.contains("6529.io"));
        assert!(!configured.contains("x.app.example"));
        assert!(!configured.contains("app.example:443"));
        assert_eq!(AppDomains::with_extra::<&str>(&[]), Ok(AppDomains::builtin()));

        for bad in [
            "",
            "localhost",
            "app.localhost",
            "127.0.0.1",
            "10.0.0.1",
            "https://app.example",
            "app.example:8443",
            "app.example/x",
            "app.example.",
            "b\u{fc}cher.example",
            "-a.example",
            "a..example",
        ] {
            assert!(AppDomains::with_extra(&[bad]).is_err(), "{bad}");
        }
        // One bad name refuses the whole list.
        assert!(AppDomains::with_extra(&["app.example", "app.example."]).is_err());
        assert!(AppDomains::with_extra(&["a1.example", "x-1.example"]).is_ok(), "digits inside a name are fine");
    }

    #[test]
    fn combined_grant() {
        let t = terms();
        let m = MlsTerms {
            device_key: key(0x11),
            version: 1,
            ciphersuites: vec![0x004f],
            expires_at_seconds: t.expires_at_seconds,
        };
        let urn = format!("urn:6529:mls-device-grant:v1:79:{}:{}", hex::encode(&m.device_key), m.expires_at_seconds);
        assert_eq!(mls_grant_urn(&m), urn);
        let msg = siwe_with(&combined_signin_statement(&t, &m), &[device_grant_urn(&t), urn]);
        assert_eq!(parse_signin_grant(&msg).unwrap().mls, Some(m));
    }

    /// D172: `v2:<suites joined by ".">`, canonical sets only.
    #[test]
    fn combined_grant_v2() {
        let t = terms();
        for suites in [vec![0x004e], vec![0x004e, 0x1234]] {
            let m = MlsTerms {
                device_key: key(0x11),
                version: 2,
                ciphersuites: suites,
                expires_at_seconds: t.expires_at_seconds,
            };
            let urn = mls_grant_urn(&m);
            assert!(urn.starts_with("urn:6529:mls-device-grant:v2:78"));
            let msg = siwe_with(&combined_signin_statement(&t, &m), &[device_grant_urn(&t), urn]);
            assert_eq!(parse_signin_grant(&msg).unwrap().mls, Some(m));
        }
        assert!(
            mls_grant_urn(&MlsTerms {
                device_key: key(0x11),
                version: 2,
                ciphersuites: vec![78, 4660],
                expires_at_seconds: 60,
            })
            .contains(":v2:78.4660:")
        );
        let k = hex::encode(&key(0x11));
        for bad in [
            format!("urn:6529:mls-device-grant:v2:79.78:{k}:{}", t.expires_at_seconds),
            format!("urn:6529:mls-device-grant:v2:78.78:{k}:{}", t.expires_at_seconds),
            format!("urn:6529:mls-device-grant:v2:1.2.3.4.5:{k}:{}", t.expires_at_seconds),
            format!("urn:6529:mls-device-grant:v2::{k}:{}", t.expires_at_seconds),
            format!("urn:6529:mls-device-grant:v1:78.79:{k}:{}", t.expires_at_seconds),
            format!("urn:6529:mls-device-grant:v3:78:{k}:{}", t.expires_at_seconds),
        ] {
            assert!(parse_mls_urn(&bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn suite_sets_are_canonical() {
        assert!(is_canonical_suites(&[78]));
        assert!(is_canonical_suites(&[1, 78, 79, 65535]));
        assert!(!is_canonical_suites(&[]));
        assert!(!is_canonical_suites(&[0]));
        assert!(!is_canonical_suites(&[79, 78]));
        assert!(!is_canonical_suites(&[78, 78]));
        assert!(!is_canonical_suites(&[1, 2, 3, 4, 5]));
    }

    #[test]
    fn app_grant_v2_round_trip() {
        let wallet = eth::parse_address("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").unwrap();
        let scopes: Vec<String> = DEFAULT_SCOPES.iter().map(|s| s.to_string()).collect();
        let g =
            AppGrant::new_desktop_v2(wallet, key(0xd7), scopes.clone(), Some((key(0x11), vec![0x004e])), 1_762_471_234);
        assert!(g.is_valid());
        let text = g.message_text();
        assert!(text.contains("\"ciphersuites\":[78]"));
        assert!(!text.contains("\"ciphersuite\":"));
        assert_eq!(AppGrant::parse_message(&text), Some(g.clone()));
        // Version 1 with the same terms is another grant.
        let v1 = AppGrant::new_desktop(wallet, key(0xd7), scopes.clone(), Some((key(0x11), 0x004e)), 1_762_471_234);
        assert_ne!(v1.digest(), g.digest());
        assert!(v1.message_text().contains("\"ciphersuite\":78"));
        // Signing-only: a zero key and no suites.
        let signing = AppGrant::new_desktop_v2(wallet, key(0xd7), scopes.clone(), None, 1_762_471_234);
        assert!(signing.message_text().contains("\"ciphersuites\":[]"));
        assert_eq!(AppGrant::parse_message(&signing.message_text()), Some(signing));
        // Non-canonical sets are refused, in the record and in parsing.
        let mut bad = g.clone();
        bad.mls = Some((key(0x11), vec![79, 78]));
        assert!(!bad.is_valid());
        let swapped = text.replace("[78]", "[79,78]");
        assert!(AppGrant::parse_message(&swapped).is_none());
        let both = text.replace("\"ciphersuites\":[78]", "\"ciphersuites\":[78],\"ciphersuite\":78");
        assert!(AppGrant::parse_message(&both).is_none());
    }

    #[test]
    fn app_grant_round_trip() {
        let wallet = eth::parse_address("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").unwrap();
        let g = AppGrant::new_desktop(
            wallet,
            key(0xd7),
            DEFAULT_SCOPES.iter().map(|s| s.to_string()).collect(),
            Some((key(0x11), 0x004f)),
            1_762_471_234,
        );
        assert!(g.is_valid());
        assert_eq!(g.expires_at_seconds % 60, 0);
        let text = g.message_text();
        assert_eq!(AppGrant::parse_message(&text), Some(g.clone()));
        let tampered = text.replace("posts, edits", "posts,  edits");
        assert!(AppGrant::parse_message(&tampered).is_none());
        let mut same_keys = g;
        same_keys.mls = Some((key(0xd7), vec![0x004f]));
        assert!(!same_keys.is_valid());
    }

    #[test]
    fn expiries_the_web_cannot_render_are_refused_without_panicking() {
        // 16 digits overflowed seconds-to-milliseconds while rendering.
        let mut t = terms();
        t.expires_at_seconds = 9_999_999_999_999_960;
        let urn = device_grant_urn(&t);
        for statement in [signin_statement(&t), legacy_signin_statement(&t)] {
            let m = siwe_with(&statement, std::slice::from_ref(&urn));
            assert!(parse_signin_grant(&m).is_none());
        }
        // The last second the web can render still parses.
        t.expires_at_seconds = MAX_DATE_SECONDS;
        let m = siwe_with(&signin_statement(&t), &[device_grant_urn(&t)]);
        assert_eq!(parse_signin_grant(&m).map(|g| g.terms), Some(t));

        // An app grant with a huge issue time and a valid relative expiry.
        let wallet = eth::parse_address("0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed").unwrap();
        let mut g = AppGrant::new_desktop(
            wallet,
            key(0xd7),
            DEFAULT_SCOPES.iter().map(|s| s.to_string()).collect(),
            None,
            1_762_471_234,
        );
        g.issued_at_seconds = i64::MAX / 1000 - 600;
        g.expires_at_seconds = g.issued_at_seconds / 60 * 60 + 300;
        assert!(!g.is_valid());
        assert!(AppGrant::parse_message(&g.message_text()).is_none());
    }
}
