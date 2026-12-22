//! Sign-in messages a wallet signs with `personal_sign` (EIP-191):
//!
//! - the 6529 structured message, version 2, which native and desktop
//!   clients sign (backend `structured-wallet-signatures.ts`);
//! - ERC-4361 Sign-In with Ethereum, which the website signs, optionally
//!   carrying a device grant (see [`crate::grant`]).
//!
//! The signer accepts a structured message only if re-rendering its fields
//! gives back the exact bytes, so nothing unparsed can hide in it.

use crate::eth;
use crate::time::parse_iso_utc_ms;

/// The structured message's kind line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Authentication,
    Action,
}

/// A parsed 6529 structured message (version 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Structured {
    pub kind: Kind,
    pub audience: String,
    pub domain: String,
    pub client_origin: Option<String>,
    pub session_type: Option<String>,
    /// As written (any case).
    pub wallet: String,
    pub chain_id: u64,
    pub issued_at: String,
    pub expiration_time: String,
    pub nonce: String,
    pub action: String,
    pub payload_hash: Option<String>,
    pub purpose: String,
}

const STRUCTURED_VERSION: &str = "2";
const ACTIONS: [&str; 4] = ["login", "create_drop", "add_rememe", "nextgen_admin"];
const SESSION_TYPES: [&str; 4] = ["first_party_web", "external_client", "native", "desktop"];

impl Structured {
    /// The exact text the backend builds for these fields.
    pub fn render(&self) -> String {
        let mut lines = vec![
            match self.kind {
                Kind::Authentication => "6529 Authentication".to_string(),
                Kind::Action => "6529 Action".to_string(),
            },
            format!("Version: {STRUCTURED_VERSION}"),
            format!("Audience: {}", self.audience),
            format!("Domain: {}", self.domain),
        ];
        if let Some(o) = &self.client_origin {
            lines.push(format!("Client Origin: {o}"));
        }
        if let Some(t) = &self.session_type {
            lines.push(format!("Session Type: {t}"));
        }
        lines.push(format!("Wallet: {}", self.wallet));
        lines.push(format!("Chain ID: {}", self.chain_id));
        lines.push(format!("Issued At: {}", self.issued_at));
        lines.push(format!("Expiration Time: {}", self.expiration_time));
        lines.push(format!("Nonce: {}", self.nonce));
        lines.push(format!("Action: {}", self.action));
        if let Some(h) = &self.payload_hash {
            lines.push(format!("Payload Hash: {h}"));
        }
        lines.push(format!("Purpose: {}", self.purpose));
        lines.join("\n")
    }

    /// Unix ms of `Issued At` and `Expiration Time`.
    pub fn times_ms(&self) -> Option<(i64, i64)> {
        Some((parse_iso_utc_ms(&self.issued_at)?, parse_iso_utc_ms(&self.expiration_time)?))
    }
}

/// Parses a structured message. `None` unless every field is well formed and
/// rendering the fields gives back exactly `message`.
pub fn parse_structured(message: &str) -> Option<Structured> {
    if message.chars().any(|c| c.is_control() && c != '\n') {
        return None;
    }
    let mut lines = message.split('\n');
    let kind = match lines.next()? {
        "6529 Authentication" => Kind::Authentication,
        "6529 Action" => Kind::Action,
        _ => return None,
    };
    let mut fields: Vec<(&str, &str)> = Vec::new();
    for line in lines {
        let (k, v) = line.split_once(": ")?;
        if fields.iter().any(|(fk, _)| *fk == k) {
            return None;
        }
        fields.push((k, v));
    }
    let get = |k: &str| fields.iter().find(|(fk, _)| *fk == k).map(|(_, v)| (*v).to_string());
    if get("Version")? != STRUCTURED_VERSION {
        return None;
    }
    let wallet = get("Wallet")?;
    eth::parse_address(&wallet)?;
    let chain_id: u64 = get("Chain ID")?.parse().ok().filter(|c| *c >= 1)?;
    let action = get("Action")?;
    if !ACTIONS.contains(&action.as_str()) {
        return None;
    }
    let session_type = get("Session Type");
    if session_type.as_deref().is_some_and(|t| !SESSION_TYPES.contains(&t)) {
        return None;
    }
    let nonce = get("Nonce")?;
    if nonce.is_empty() || nonce.len() > 256 || !nonce.bytes().all(|c| c.is_ascii_graphic()) {
        return None;
    }
    let payload_hash = get("Payload Hash");
    if payload_hash
        .as_deref()
        .is_some_and(|h| h.len() != 64 || !h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)))
    {
        return None;
    }
    let parsed = Structured {
        kind,
        audience: get("Audience")?,
        domain: get("Domain")?,
        client_origin: get("Client Origin"),
        session_type,
        wallet,
        chain_id,
        issued_at: get("Issued At")?,
        expiration_time: get("Expiration Time")?,
        nonce,
        action,
        payload_hash,
        purpose: get("Purpose").filter(|p| !p.trim().is_empty())?,
    };
    parsed.times_ms()?;
    (parsed.render() == message).then_some(parsed)
}

/// A parsed ERC-4361 message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Siwe {
    /// The header's domain (host, with port if any), lower case.
    pub domain: String,
    /// The header origin as written, when it carried a scheme.
    pub scheme: Option<String>,
    pub address: String,
    pub statement: Option<String>,
    pub uri: String,
    pub version: String,
    pub chain_id: u64,
    pub nonce: String,
    pub issued_at: String,
    pub expiration_time: Option<String>,
    pub not_before: Option<String>,
    pub request_id: Option<String>,
    /// Resource lines without their `- ` prefix.
    pub resources: Vec<String>,
}

const SIWE_SUFFIX: &str = " wants you to sign in with your Ethereum account:";

/// Parses an ERC-4361 message strictly: the ABNF's line order, no unknown
/// lines, `Version: 1`.
pub fn parse_siwe(message: &str) -> Option<Siwe> {
    let lines: Vec<&str> = message.split('\n').collect();
    let header = lines.first()?.strip_suffix(SIWE_SUFFIX)?;
    let (scheme, domain) = match header.split_once("://") {
        Some((s, d)) => (Some(s.to_string()), d),
        None => (None, header),
    };
    if domain.is_empty() || domain.contains(['/', ' ', '?', '#', '@']) {
        return None;
    }
    let address = (*lines.get(1)?).to_string();
    eth::parse_address(&address)?;
    if !lines.get(2)?.is_empty() {
        return None;
    }
    // Either "statement", "" or directly the URI line.
    let (statement, mut i) = if lines.get(3)?.starts_with("URI: ") {
        (None, 3)
    } else {
        if !lines.get(4)?.is_empty() {
            return None;
        }
        (Some((*lines.get(3)?).to_string()), 5)
    };
    let mut take = |prefix: &str, required: bool| -> Option<Option<String>> {
        match lines.get(i).and_then(|l| l.strip_prefix(prefix)) {
            Some(v) => {
                i += 1;
                Some(Some(v.to_string()))
            }
            None if required => None,
            None => Some(None),
        }
    };
    let uri = take("URI: ", true)??;
    let version = take("Version: ", true)??;
    let chain_id: u64 = take("Chain ID: ", true)??.parse().ok()?;
    let nonce = take("Nonce: ", true)??;
    let issued_at = take("Issued At: ", true)??;
    let expiration_time = take("Expiration Time: ", false)?;
    let not_before = take("Not Before: ", false)?;
    let request_id = take("Request ID: ", false)?;
    let mut resources = Vec::new();
    if lines.get(i) == Some(&"Resources:") {
        i += 1;
        while let Some(r) = lines.get(i).and_then(|l| l.strip_prefix("- ")) {
            resources.push(r.to_string());
            i += 1;
        }
    }
    // Trailing empty lines only.
    if lines[i..].iter().any(|l| !l.is_empty()) || version != "1" || nonce.len() < 8 {
        return None;
    }
    parse_iso_utc_ms(&issued_at).or_else(|| iso_offset_ok(&issued_at))?;
    Some(Siwe {
        domain: domain.to_ascii_lowercase(),
        scheme,
        address,
        statement,
        uri,
        version,
        chain_id,
        nonce,
        issued_at,
        expiration_time,
        not_before,
        request_id,
        resources,
    })
}

/// SIWE allows any RFC 3339 time; accept a numeric offset form too.
fn iso_offset_ok(s: &str) -> Option<i64> {
    let (base, _) = s.rsplit_once(['+', '-']).filter(|(b, o)| b.len() >= 19 && o.len() == 5)?;
    // A checked slice: byte 19 can fall inside a multi-byte character.
    parse_iso_utc_ms(&format!("{}Z", base.get(..19)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const DESKTOP_LOGIN: &str = "6529 Authentication\nVersion: 2\nAudience: api.app.example\nDomain: localhost:4529\nClient Origin: http://localhost:4529\nSession Type: desktop\nWallet: 0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed\nChain ID: 1\nIssued At: 2026-11-06T23:20:00.000Z\nExpiration Time: 2026-11-06T23:25:00.000Z\nNonce: 3b0f1c2d4e5f60718293a4b5c6d7e8f9\nAction: login\nPurpose: Sign in to 6529";

    #[test]
    fn structured_round_trip() {
        let m = parse_structured(DESKTOP_LOGIN).unwrap();
        assert_eq!(m.kind, Kind::Authentication);
        assert_eq!(m.session_type.as_deref(), Some("desktop"));
        assert_eq!(m.render(), DESKTOP_LOGIN);
    }

    #[test]
    fn structured_rejects_anything_extra() {
        assert!(parse_structured(&format!("{DESKTOP_LOGIN}\nExtra: x")).is_none());
        assert!(parse_structured(&DESKTOP_LOGIN.replace("Version: 2", "Version: 3")).is_none());
        assert!(parse_structured(&DESKTOP_LOGIN.replace("Action: login", "Action: transfer")).is_none());
        assert!(parse_structured(&DESKTOP_LOGIN.replace("Chain ID: 1\n", "")).is_none());
        // Same fields, other order: not what the backend renders.
        let swapped = DESKTOP_LOGIN.replace(
            "Audience: api.app.example\nDomain: localhost:4529",
            "Domain: localhost:4529\nAudience: api.app.example",
        );
        assert!(parse_structured(&swapped).is_none());
        assert!(parse_structured(&format!("{DESKTOP_LOGIN}\r")).is_none());
    }

    #[test]
    fn siwe_parses() {
        let m = "app.example wants you to sign in with your Ethereum account:\n0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed\n\nSign in to 6529.\n\nURI: https://app.example\nVersion: 1\nChain ID: 1\nNonce: abcdef0123456789\nIssued At: 2026-11-06T23:20:00.000Z\nExpiration Time: 2026-11-06T23:25:00.000Z\nResources:\n- urn:example:1";
        let s = parse_siwe(m).unwrap();
        assert_eq!(s.domain, "app.example");
        assert_eq!(s.statement.as_deref(), Some("Sign in to 6529."));
        assert_eq!(s.resources, vec!["urn:example:1".to_string()]);
        assert!(parse_siwe(&m.replace("Version: 1", "Version: 2")).is_none());
        assert!(parse_siwe(&format!("{m}\nsomething")).is_none());
        assert!(parse_siwe(&m.replace("app.example wants", "evil.example/x.app.example wants")).is_none());
    }

    #[test]
    fn an_issued_at_that_splits_a_character_is_refused() {
        // Byte 19 falls inside the two-byte "é": a plain slice panicked here.
        let issued = "2026-11-06T23:20:0\u{e9}+01:00";
        assert_eq!(iso_offset_ok(issued), None);
        let m = format!(
            "app.example wants you to sign in with your Ethereum account:\n0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed\n\nSign in to 6529.\n\nURI: https://app.example\nVersion: 1\nChain ID: 1\nNonce: abcdef0123456789\nIssued At: {issued}"
        );
        assert!(parse_siwe(&m).is_none());
    }
}
