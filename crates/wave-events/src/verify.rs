//! Signed-event verification, entirely on this device: a port of the web's
//! `lib/device-signing/verify-signed-events.ts`. Each event id is recomputed
//! from its fields and canonical body, its Ed25519 signature is checked
//! against the grant's key, and the grant is checked against the wallet's
//! signature (EIP-191 for sign-in grants, EIP-712 for app grants).
//!
//! A contract wallet (EIP-1271) can only be checked on Ethereum; without a
//! reader such a grant is "unverifiable", never trusted.
//!
//! Two entry points:
//! - [`verify_drop`]: the drop-level verdict, with the web's exact rules, so
//!   the desktop and the web show the same badge;
//! - [`check_event`]: one event as a relay or the desktop core checks it
//!   before trusting it (R16 section 6 steps 1-3), with a [`Reject`] reason,
//!   decode bounds, expiry and revocation.
//!
//! A sign-in grant counts only on the app's own host. The `_with` forms
//! ([`check_grant_with`], [`grant_status`], [`check_event_with`],
//! [`verify_drop_with`]) also take the hosts a verifier's configuration adds
//! ([`AppDomains`]); the plain forms are the built-in hosts only. A sound
//! grant signed on a host the verifier does not take is refused with its
//! own reason, [`Reject::GrantHost`]: another verifier may take it, so it is
//! not a forgery.

use crate::event::{self, Fields, Kind};
use crate::grant::{self, AppDomains, AppGrant};
use crate::{B32, eth, hex};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedEvent {
    pub id: String,
    pub kind: u16,
    pub kind_version: u16,
    pub wave: String,
    pub author: String,
    pub key_type: u8,
    pub device_key: String,
    pub auth_ref: String,
    pub seq: u64,
    pub anchor: u64,
    pub claimed_time: u64,
    pub refs: Vec<String>,
    pub body: Option<String>,
    pub body_hash: String,
    pub body_size: u32,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrantProof {
    pub id: String,
    pub message: String,
    pub wallet_signature: String,
    pub chain_id: u64,
    pub wallet: String,
    pub device_key: String,
    pub scopes: Vec<String>,
    pub domain: String,
    pub expires_at: i64,
    /// When the grant was revoked, epoch milliseconds; events signed before
    /// it stay valid.
    #[serde(default)]
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DropSignedEvents {
    pub drop_id: String,
    pub current_event_id: Option<String>,
    pub events: Vec<SignedEvent>,
    pub grants: Vec<GrantProof>,
}

/// The verdict for one drop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// No content event: the drop was not signed.
    Unsigned,
    /// Something does not verify; never shown as signed.
    Invalid(&'static str),
    /// The events verify but the grant needs a contract-wallet check.
    Unverifiable,
    Signed {
        event_id: String,
        wallet: String,
        device_key: String,
        grant_expires_at: i64,
        /// Whether the drop's current content is the signed version.
        current_content_signed: bool,
    },
}

fn same(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Why an event or its grant does not verify. Names follow R16 section 6's
/// check order: decoding and sizes, then the event itself, then the grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Reject {
    /// A field is not well-formed hex, an address or a signature.
    Decode(&'static str),
    /// A field is over the decode bounds of [`Limits`].
    TooLarge(&'static str),
    UnknownKind,
    UnknownKindVersion,
    /// Not keyType 2 (Ed25519).
    KeyType,
    /// The body is not canonical JSON, or does not match bodyHash and bodySize.
    Body,
    /// The id is not the EIP-712 digest of the fields.
    EventId,
    /// The Ed25519 signature over the id does not verify.
    Signature,
    /// No grant with the event's authRef was served.
    GrantMissing,
    /// The event's authRef, device key or author is not the grant's.
    NotBound,
    /// The grant does not carry the kind's scope.
    Scope,
    /// The stored grant terms are not the terms the wallet signed.
    GrantInconsistent,
    /// The wallet signature over the grant does not verify (not chain 1, so
    /// no contract wallet could explain it).
    GrantSignature,
    /// A sign-in grant, sound in itself, signed on a host this verifier
    /// does not take ([`AppDomains`]). A verifier configured with that host
    /// takes it.
    GrantHost,
    /// Signed at or after the grant's expiry.
    GrantExpired,
    /// Signed after the grant was revoked.
    Revoked,
}

impl Reject {
    /// A short stable name, for logs and tallies.
    pub fn name(self) -> &'static str {
        match self {
            Reject::Decode(_) => "decode",
            Reject::TooLarge(_) => "too large",
            Reject::UnknownKind => "unknown kind",
            Reject::UnknownKindVersion => "unknown kind version",
            Reject::KeyType => "key type",
            Reject::Body => "body hash or canonical form",
            Reject::EventId => "event id",
            Reject::Signature => "Ed25519 signature",
            Reject::GrantMissing => "grant missing",
            Reject::NotBound => "event not bound to grant",
            Reject::Scope => "grant scope",
            Reject::GrantInconsistent => "grant terms differ from the signed message",
            Reject::GrantSignature => "grant wallet signature",
            Reject::GrantHost => "grant signed on a host not taken here",
            Reject::GrantExpired => "grant expired",
            Reject::Revoked => "grant revoked",
        }
    }
}

impl std::fmt::Display for Reject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Reject::Decode(field) | Reject::TooLarge(field) => {
                write!(f, "{}: {field}", self.name())
            }
            _ => f.write_str(self.name()),
        }
    }
}

/// How far a grant was checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GrantCheck {
    /// The wallet's own ECDSA signature recovers to the grant's wallet.
    Verified,
    /// Not the wallet's ECDSA signature: only a contract wallet (EIP-1271)
    /// could have signed it, which needs a finalized Ethereum read.
    Unverifiable,
    Invalid,
}

/// Decode bounds for events from untrusted sources (relays, peers). They are
/// sanity limits that keep a decoder's work bounded, not protocol rules: the
/// defaults sit far above anything 6529.io accepts today.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_body_bytes: usize,
    pub max_refs: usize,
    pub max_string_bytes: usize,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits { max_body_bytes: 1 << 20, max_refs: 16, max_string_bytes: 1024 }
    }
}

/// An event that passed [`check_event`], decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckedEvent {
    pub id: B32,
    pub kind: Kind,
    pub fields: Fields,
    /// The canonical body exactly as hashed, or `None` without one.
    pub body: Option<String>,
    pub signature: [u8; 64],
    pub grant: GrantCheck,
    /// The grant's expiry, epoch milliseconds.
    pub grant_expires_at: i64,
}

/// The grant message commits to exactly the key, scopes, expiry and (for a
/// sign-in grant) host stored.
fn grant_consistent(g: &GrantProof) -> bool {
    if g.message.starts_with('{') {
        let Some(app) = AppGrant::parse_message(&g.message) else {
            return false;
        };
        return same(&hex::encode_0x(&app.digest()), &g.id)
            && app.origin == g.domain
            && g.chain_id == 1
            && same(&eth::lower(&app.wallet), &g.wallet)
            && same(&hex::encode_0x(&app.device_key), &g.device_key)
            && app.scopes == g.scopes
            && app.expires_at_seconds * 1000 == g.expires_at;
    }
    if !same(&hex::encode_0x(&eth::eip191_hash(g.message.as_bytes())), &g.id) {
        return false;
    }
    let Some(p) = grant::parse_signin_grant(&g.message) else {
        return false;
    };
    same(&p.domain, &g.domain)
        && p.chain_id == g.chain_id
        && same(&p.address, &g.wallet)
        && same(&hex::encode_0x(&p.terms.device_key), &g.device_key)
        && p.terms.scopes == g.scopes
        && p.terms.expires_at_seconds * 1000 == g.expires_at
}

/// Whether `domains` take the grant's host: an app grant is tied to none;
/// a sign-in grant names the host it was signed on.
fn host_taken(g: &GrantProof, domains: &AppDomains) -> bool {
    g.message.starts_with('{') || grant::parse_signin_grant(&g.message).is_some_and(|p| domains.contains(&p.domain))
}

/// Checks a grant proof: its stored terms against the signed message, then
/// the wallet's signature over it (EIP-191 for sign-in grants, EIP-712 for
/// app grants). Sign-in grants count on the built-in app hosts only.
pub fn check_grant(g: &GrantProof) -> GrantCheck {
    check_grant_with(g, &AppDomains::builtin())
}

/// [`check_grant`], with sign-in grants counting on any of `domains`.
pub fn check_grant_with(g: &GrantProof, domains: &AppDomains) -> GrantCheck {
    grant_status(g, domains).unwrap_or(GrantCheck::Invalid)
}

/// [`check_grant_with`] with the reason when the grant does not count: its
/// stored terms are not the signed ones ([`Reject::GrantInconsistent`]), the
/// wallet's signature does not verify ([`Reject::GrantSignature`]), or the
/// grant is sound but signed on a host `domains` do not take
/// ([`Reject::GrantHost`]). `Ok` is [`GrantCheck::Verified`] or
/// [`GrantCheck::Unverifiable`].
///
/// # Errors
///
/// The reason, as above.
pub fn grant_status(g: &GrantProof, domains: &AppDomains) -> Result<GrantCheck, Reject> {
    if !grant_consistent(g) {
        return Err(Reject::GrantInconsistent);
    }
    match wallet_signature(g) {
        GrantCheck::Invalid => Err(Reject::GrantSignature),
        _ if !host_taken(g, domains) => Err(Reject::GrantHost),
        check => Ok(check),
    }
}

/// The wallet's signature over a consistent grant.
fn wallet_signature(g: &GrantProof) -> GrantCheck {
    let Some(sig) = hex::decode(&g.wallet_signature).filter(|_| g.wallet_signature.starts_with("0x")) else {
        return GrantCheck::Invalid;
    };
    let digest = if g.message.starts_with('{') {
        AppGrant::parse_message(&g.message).map(|a| a.digest())
    } else {
        Some(eth::eip191_hash(g.message.as_bytes()))
    };
    let recovered = digest.and_then(|d| eth::recover_prehash(&d, &sig));
    match recovered {
        Some(a) if same(&eth::lower(&a), &g.wallet) => GrantCheck::Verified,
        // Not the wallet's own ECDSA signature: only a contract wallet
        // (EIP-1271) could have signed it, which needs Ethereum.
        _ if g.chain_id == 1 => GrantCheck::Unverifiable,
        _ => GrantCheck::Invalid,
    }
}

/// The checks the web's verifier makes on one event against its grant:
/// binding to the grant, scope, body commitment, id and signature.
fn verify_event(e: &SignedEvent, g: &GrantProof) -> Result<(Kind, Fields, [u8; 64]), Reject> {
    let kind = Kind::from_u16(e.kind).ok_or(Reject::UnknownKind)?;
    if e.key_type != event::ED25519_KEY_TYPE {
        return Err(Reject::KeyType);
    }
    if !(same(&e.auth_ref, &g.id) && same(&e.device_key, &g.device_key) && same(&e.author, &g.wallet)) {
        return Err(Reject::NotBound);
    }
    if !g.scopes.iter().any(|s| s == kind.scope()) {
        return Err(Reject::Scope);
    }
    let body_hash = hex::decode_fixed::<32>(&e.body_hash).ok_or(Reject::Decode("body_hash"))?;
    let device_key = hex::decode_fixed::<32>(&e.device_key).ok_or(Reject::Decode("device_key"))?;
    let auth_ref = hex::decode_fixed::<32>(&e.auth_ref).ok_or(Reject::Decode("auth_ref"))?;
    let author = eth::parse_address(&e.author).ok_or(Reject::Decode("author"))?;
    let sig = hex::decode(&e.signature).ok_or(Reject::Decode("signature"))?;
    if !event::body_matches(e.body.as_deref(), &body_hash, e.body_size) {
        return Err(Reject::Body);
    }
    let fields = Fields {
        kind: e.kind,
        kind_version: e.kind_version,
        wave: e.wave.clone(),
        author,
        key_type: e.key_type,
        device_key,
        auth_ref,
        seq: e.seq,
        anchor: e.anchor,
        claimed_time: e.claimed_time,
        refs: e.refs.clone(),
        body_hash,
        body_size: e.body_size,
    };
    let id = fields.event_id();
    if !same(&hex::encode_0x(&id), &e.id) {
        return Err(Reject::EventId);
    }
    let sig: [u8; 64] = sig.try_into().map_err(|_| Reject::Signature)?;
    if !event::verify_signature(&device_key, &id, &sig) {
        return Err(Reject::Signature);
    }
    Ok((kind, fields, sig))
}

fn check_sizes(e: &SignedEvent, limits: &Limits) -> Result<(), Reject> {
    let big = |s: &str| s.len() > limits.max_string_bytes;
    if e.body.as_ref().is_some_and(|b| b.len() > limits.max_body_bytes) || e.body_size as usize > limits.max_body_bytes
    {
        return Err(Reject::TooLarge("body"));
    }
    if e.refs.len() > limits.max_refs || e.refs.iter().any(|r| big(r)) {
        return Err(Reject::TooLarge("refs"));
    }
    if big(&e.wave) {
        return Err(Reject::TooLarge("wave"));
    }
    for (name, v) in [
        ("id", &e.id),
        ("author", &e.author),
        ("device_key", &e.device_key),
        ("auth_ref", &e.auth_ref),
        ("body_hash", &e.body_hash),
        ("signature", &e.signature),
    ] {
        if v.len() > 132 {
            return Err(Reject::TooLarge(name));
        }
    }
    Ok(())
}

/// Checks one event as a relay or a desktop core does before it trusts it
/// (R16 section 6, steps 1 to 3), with the reason when it fails:
///
/// 1. decode bounds;
/// 2. the kind and its version, the body commitment, the id (recomputed
///    from the fields) and the Ed25519 signature over it;
/// 3. the grant named by `authRef`: its binding to the event, its scope,
///    its stored terms against the signed message, the wallet's signature,
///    its expiry and any revocation, both at the event's claimed time.
///
/// A grant that only a contract wallet could have signed passes with
/// [`GrantCheck::Unverifiable`]: the caller decides, with an Ethereum read,
/// whether to trust it. Rights, quotas and kind rules (steps 4 to 7) need
/// state this function does not have; in M1 6529.io's acceptance stands in.
/// Sign-in grants count on the built-in app hosts only.
pub fn check_event(e: &SignedEvent, grants: &[GrantProof], limits: &Limits) -> Result<CheckedEvent, Reject> {
    check_event_with(e, grants, limits, &AppDomains::builtin())
}

/// [`check_event`], with sign-in grants counting on any of `domains`.
pub fn check_event_with(
    e: &SignedEvent,
    grants: &[GrantProof],
    limits: &Limits,
    domains: &AppDomains,
) -> Result<CheckedEvent, Reject> {
    check_sizes(e, limits)?;
    if Kind::from_u16(e.kind).is_none() {
        return Err(Reject::UnknownKind);
    }
    if e.kind_version != event::KIND_VERSION {
        return Err(Reject::UnknownKindVersion);
    }
    let g = grants.iter().find(|g| same(&g.id, &e.auth_ref)).ok_or(Reject::GrantMissing)?;
    let (kind, fields, signature) = verify_event(e, g)?;
    let grant = grant_status(g, domains)?;
    let at = i64::try_from(e.claimed_time).unwrap_or(i64::MAX);
    if at >= g.expires_at {
        return Err(Reject::GrantExpired);
    }
    if g.revoked_at.is_some_and(|r| at > r) {
        return Err(Reject::Revoked);
    }
    Ok(CheckedEvent {
        id: fields.event_id(),
        kind,
        fields,
        body: e.body.clone(),
        signature,
        grant,
        grant_expires_at: g.expires_at,
    })
}

/// Verifies a drop's signed events (`GET /drops/{id}/signed-events`), as the
/// web's `verify-signed-events.ts` does, so both show the same badge.
/// `expected` names the drop, wave and author wallets the reader opened;
/// events of anything else do not count. Sign-in grants count on the
/// built-in app hosts only.
pub fn verify_drop(data: &DropSignedEvents, expected: Option<(&str, &str, &[String])>) -> Verdict {
    verify_drop_with(data, expected, &AppDomains::builtin())
}

/// [`verify_drop`], with sign-in grants counting on any of `domains`.
pub fn verify_drop_with(
    data: &DropSignedEvents,
    expected: Option<(&str, &str, &[String])>,
    domains: &AppDomains,
) -> Verdict {
    if let Some((drop_id, _, _)) = expected
        && !same(&data.drop_id, drop_id)
    {
        return Verdict::Invalid("events of another drop");
    }
    let content = |e: &&SignedEvent| e.kind == Kind::Post as u16 || e.kind == Kind::Edit as u16;
    if !data.events.iter().any(|e| content(&e)) {
        return Verdict::Unsigned;
    }
    let mut verified: Vec<(&SignedEvent, &GrantProof, GrantCheck)> = Vec::new();
    for e in data.events.iter().filter(content) {
        let Some(g) = data.grants.iter().find(|g| same(&g.id, &e.auth_ref)) else {
            continue;
        };
        let check = check_grant_with(g, domains);
        let belongs =
            expected.is_none_or(|(_, wave, wallets)| same(&e.wave, wave) && wallets.iter().any(|w| same(w, &e.author)));
        if check != GrantCheck::Invalid && belongs && verify_event(e, g).is_ok() {
            verified.push((e, g, check));
        }
    }
    let current = data.current_event_id.as_ref().map(|id| verified.iter().find(|(e, _, _)| same(&e.id, id)));
    let shown = match current {
        // The server says the current content is signed, but that event does
        // not verify: never fall back to an older signed version.
        Some(None) => return Verdict::Invalid("the current event does not verify"),
        Some(Some(v)) => Some(v),
        None => verified.last(),
    };
    match shown {
        None => Verdict::Invalid("no event verifies"),
        Some((_, _, GrantCheck::Unverifiable)) => Verdict::Unverifiable,
        Some((e, g, _)) => Verdict::Signed {
            event_id: e.id.clone(),
            wallet: g.wallet.clone(),
            device_key: g.device_key.clone(),
            grant_expires_at: g.expires_at,
            current_content_signed: current.is_some(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    // Test-only keys: Hardhat account 0 and RFC 8032 test 1 (public vectors).
    const WALLET_KEY: &str = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
    const DEVICE_SEED: &str = "0x9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";
    const WAVE: &str = "4a1e0e2c-7a7d-4b38-9c0b-2f1d6d1c9a10";

    fn fixture() -> DropSignedEvents {
        let wallet = k256::ecdsa::SigningKey::from_slice(&hex::decode(WALLET_KEY).unwrap()).unwrap();
        let address = eth::address_of(wallet.verifying_key());
        let device = SigningKey::from_bytes(&hex::decode_fixed::<32>(DEVICE_SEED).unwrap());
        let app = AppGrant {
            version: 1,
            wallet: address,
            device_key: device.verifying_key().to_bytes(),
            scopes: grant::DEFAULT_SCOPES.map(String::from).to_vec(),
            mls: None,
            issued_at_seconds: 1_792_324_800,
            expires_at_seconds: 1_807_876_800,
            origin: "6529 Desktop".into(),
        };
        let (sig, recid) = wallet.sign_prehash_recoverable(&app.digest()).unwrap();
        let mut sig65 = sig.to_bytes().to_vec();
        sig65.push(27 + recid.to_byte());
        let body = "{\"parts\":[{\"content\":\"gm\"}],\"wave_id\":\"4a1e0e2c-7a7d-4b38-9c0b-2f1d6d1c9a10\"}";
        let (body_hash, body_size) = event::body_commitment(Some(body));
        let fields = Fields {
            kind: 1,
            kind_version: 1,
            wave: WAVE.into(),
            author: address,
            key_type: 2,
            device_key: app.device_key,
            auth_ref: app.digest(),
            seq: 1_792_324_900_000,
            anchor: 0,
            claimed_time: 1_792_324_900_000,
            refs: vec![],
            body_hash,
            body_size,
        };
        let id = fields.event_id();
        DropSignedEvents {
            drop_id: "d1".into(),
            current_event_id: Some(hex::encode_0x(&id)),
            events: vec![SignedEvent {
                id: hex::encode_0x(&id),
                kind: 1,
                kind_version: 1,
                wave: WAVE.into(),
                author: eth::lower(&address),
                key_type: 2,
                device_key: hex::encode_0x(&app.device_key),
                auth_ref: hex::encode_0x(&app.digest()),
                seq: fields.seq,
                anchor: 0,
                claimed_time: fields.claimed_time,
                refs: vec![],
                body: Some(body.into()),
                body_hash: hex::encode_0x(&body_hash),
                body_size,
                signature: hex::encode_0x(&device.sign(&id).to_bytes()),
            }],
            grants: vec![GrantProof {
                id: hex::encode_0x(&app.digest()),
                message: app.message_text(),
                wallet_signature: hex::encode_0x(&sig65),
                chain_id: 1,
                wallet: eth::lower(&address),
                device_key: hex::encode_0x(&app.device_key),
                scopes: app.scopes.clone(),
                domain: "6529 Desktop".into(),
                expires_at: app.expires_at_seconds * 1000,
                revoked_at: None,
            }],
        }
    }

    #[test]
    fn a_signed_drop_verifies() {
        let data = fixture();
        let wallets = vec![data.grants[0].wallet.clone()];
        let v = verify_drop(&data, Some(("d1", WAVE, &wallets)));
        assert!(matches!(v, Verdict::Signed { current_content_signed: true, .. }), "{v:?}");
    }

    #[test]
    fn tampering_is_caught() {
        let mut body = fixture();
        body.events[0].body = Some(body.events[0].body.clone().unwrap().replace("gm", "gn"));
        assert!(matches!(verify_drop(&body, None), Verdict::Invalid(_)));

        let mut sig = fixture();
        sig.events[0].seq += 1; // the id no longer matches the fields
        assert!(matches!(verify_drop(&sig, None), Verdict::Invalid(_)));

        let mut grant = fixture();
        grant.grants[0].scopes = vec!["post".into()]; // stored terms differ from the signed ones
        assert!(matches!(verify_drop(&grant, None), Verdict::Invalid(_)));

        let mut wallet = fixture();
        let mut s = hex::decode(&wallet.grants[0].wallet_signature).unwrap();
        s[10] ^= 1;
        wallet.grants[0].wallet_signature = hex::encode_0x(&s);
        assert_eq!(verify_drop(&wallet, None), Verdict::Unverifiable, "only EIP-1271 could explain it");

        let other = fixture();
        let wallets = vec!["0x0000000000000000000000000000000000000001".to_string()];
        assert!(matches!(verify_drop(&other, Some(("d1", WAVE, &wallets))), Verdict::Invalid(_)));
        assert!(matches!(verify_drop(&other, Some(("d2", WAVE, &wallets))), Verdict::Invalid(_)));
    }

    #[test]
    fn unsigned_drops() {
        let mut d = fixture();
        d.events.clear();
        assert_eq!(verify_drop(&d, None), Verdict::Unsigned);
    }
    #[test]
    fn check_event_names_the_reason() {
        let limits = Limits::default();
        let ok = fixture();
        let checked = check_event(&ok.events[0], &ok.grants, &limits).expect("verifies");
        assert_eq!(checked.kind, Kind::Post);
        assert_eq!(checked.grant, GrantCheck::Verified);
        assert_eq!(hex::encode_0x(&checked.id), ok.events[0].id);

        let reason = |f: &dyn Fn(&mut DropSignedEvents)| {
            let mut d = fixture();
            f(&mut d);
            check_event(&d.events[0], &d.grants, &limits).unwrap_err()
        };
        assert_eq!(reason(&|d| d.events[0].body = Some("{\"x\":1}".into())), Reject::Body);
        assert_eq!(
            reason(&|d| d.events[0].body = Some(d.events[0].body.clone().unwrap().replace(':', ": "))),
            Reject::Body,
            "a non-canonical body never matches"
        );
        assert_eq!(reason(&|d| d.events[0].seq += 1), Reject::EventId);
        assert_eq!(
            reason(&|d| {
                let mut s = hex::decode(&d.events[0].signature).unwrap();
                s[0] ^= 1;
                d.events[0].signature = hex::encode_0x(&s);
            }),
            Reject::Signature
        );
        assert_eq!(
            reason(&|d| d.events[0].kind = 5),
            Reject::UnknownKind,
            "5 to 8 are no kind; 9 to 12 are the families"
        );
        assert_eq!(reason(&|d| d.events[0].kind_version = 2), Reject::UnknownKindVersion);
        assert_eq!(reason(&|d| d.events[0].key_type = 5), Reject::KeyType);
        assert_eq!(reason(&|d| d.grants.clear()), Reject::GrantMissing);
        assert_eq!(
            reason(&|d| d.events[0].author = "0x0000000000000000000000000000000000000001".into()),
            Reject::NotBound
        );
        assert_eq!(reason(&|d| d.grants[0].scopes = vec!["react".into()]), Reject::Scope);
        assert_eq!(reason(&|d| d.grants[0].scopes.push("vote".into())), Reject::GrantInconsistent);
        assert_eq!(
            reason(&|d| d.grants[0].expires_at = d.events[0].claimed_time as i64),
            Reject::GrantInconsistent,
            "the stored expiry must be the signed one"
        );
        assert_eq!(reason(&|d| d.grants[0].revoked_at = Some(d.events[0].claimed_time as i64 - 1)), Reject::Revoked);
        assert_eq!(reason(&|d| d.events[0].refs = vec!["r".into(); 17]), Reject::TooLarge("refs"));
        assert_eq!(
            reason(&|d| d.events[0].device_key = "0xzz".into()),
            Reject::NotBound,
            "binding is checked before decoding, as the web does"
        );

        // Revoked after signing: still valid.
        let mut later = fixture();
        later.grants[0].revoked_at = Some(later.events[0].claimed_time as i64 + 1);
        assert!(check_event(&later.events[0], &later.grants, &limits).is_ok());

        // Only a contract wallet could have signed the grant: passes, flagged.
        let mut safe = fixture();
        let mut s = hex::decode(&safe.grants[0].wallet_signature).unwrap();
        s[10] ^= 1;
        safe.grants[0].wallet_signature = hex::encode_0x(&s);
        assert_eq!(check_event(&safe.events[0], &safe.grants, &limits).unwrap().grant, GrantCheck::Unverifiable);
    }

    /// The fixture's event under a sign-in grant (ERC-4361, signed with
    /// `personal_sign`) for `host` instead of its app grant.
    fn signin_fixture(host: &str) -> DropSignedEvents {
        let wallet = k256::ecdsa::SigningKey::from_slice(&hex::decode(WALLET_KEY).unwrap()).unwrap();
        let address = eth::address_of(wallet.verifying_key());
        let device = SigningKey::from_bytes(&hex::decode_fixed::<32>(DEVICE_SEED).unwrap());
        let terms = grant::Terms {
            device_key: device.verifying_key().to_bytes(),
            scopes: grant::DEFAULT_SCOPES.map(String::from).to_vec(),
            expires_at_seconds: 1_807_876_800,
        };
        let message = format!(
            "{host} wants you to sign in with your Ethereum account:\n{}\n\n{}\n\nURI: https://{host}\nVersion: 1\nChain ID: 1\nNonce: abcdef0123456789\nIssued At: 2026-10-12T12:00:00.000Z\nResources:\n- {}",
            eth::checksum(&address),
            grant::signin_statement(&terms),
            grant::device_grant_urn(&terms)
        );
        let grant_id = eth::eip191_hash(message.as_bytes());
        let (sig, recid) = wallet.sign_prehash_recoverable(&grant_id).unwrap();
        let mut sig65 = sig.to_bytes().to_vec();
        sig65.push(27 + recid.to_byte());
        let mut d = fixture();
        let e = &mut d.events[0];
        e.auth_ref = hex::encode_0x(&grant_id);
        let fields = Fields {
            kind: e.kind,
            kind_version: e.kind_version,
            wave: e.wave.clone(),
            author: address,
            key_type: e.key_type,
            device_key: terms.device_key,
            auth_ref: grant_id,
            seq: e.seq,
            anchor: e.anchor,
            claimed_time: e.claimed_time,
            refs: e.refs.clone(),
            body_hash: hex::decode_fixed::<32>(&e.body_hash).unwrap(),
            body_size: e.body_size,
        };
        let id = fields.event_id();
        e.id = hex::encode_0x(&id);
        e.signature = hex::encode_0x(&device.sign(&id).to_bytes());
        d.current_event_id = Some(e.id.clone());
        d.grants = vec![GrantProof {
            id: hex::encode_0x(&grant_id),
            message,
            wallet_signature: hex::encode_0x(&sig65),
            chain_id: 1,
            wallet: eth::lower(&address),
            device_key: hex::encode_0x(&terms.device_key),
            scopes: terms.scopes.clone(),
            domain: host.into(),
            expires_at: terms.expires_at_seconds * 1000,
            revoked_at: None,
        }];
        d
    }

    /// A sign-in grant counts on the app's own host; on another host only
    /// where the verifier's configuration names that host.
    #[test]
    fn signin_grants_count_on_the_app_host_and_configured_hosts() {
        let limits = Limits::default();
        let own = signin_fixture("6529.io");
        assert_eq!(check_grant(&own.grants[0]), GrantCheck::Verified);
        assert_eq!(check_event(&own.events[0], &own.grants, &limits).unwrap().grant, GrantCheck::Verified);
        assert!(matches!(verify_drop(&own, None), Verdict::Signed { current_content_signed: true, .. }));

        let other = signin_fixture("app.example");
        assert_eq!(check_grant(&other.grants[0]), GrantCheck::Invalid);
        assert_eq!(grant_status(&other.grants[0], &AppDomains::builtin()), Err(Reject::GrantHost));
        assert_eq!(
            check_event(&other.events[0], &other.grants, &limits).unwrap_err(),
            Reject::GrantHost,
            "a sound grant on a host not taken here: its own reason, not a broken grant"
        );
        assert!(matches!(verify_drop(&other, None), Verdict::Invalid(_)));

        let configured = AppDomains::with_extra(&["app.example"]).unwrap();
        assert_eq!(check_grant_with(&other.grants[0], &configured), GrantCheck::Verified);
        let checked = check_event_with(&other.events[0], &other.grants, &limits, &configured).unwrap();
        assert_eq!(checked.grant, GrantCheck::Verified);
        assert!(matches!(verify_drop_with(&other, None, &configured), Verdict::Signed { .. }));
        assert_eq!(check_grant_with(&own.grants[0], &configured), GrantCheck::Verified, "the app's host stays");
        assert_eq!(grant_status(&other.grants[0], &configured), Ok(GrantCheck::Verified));

        // A third host, configured nowhere: refused by both.
        let third = signin_fixture("other.example");
        for domains in [AppDomains::builtin(), configured.clone()] {
            assert_eq!(check_grant_with(&third.grants[0], &domains), GrantCheck::Invalid);
            assert_eq!(grant_status(&third.grants[0], &domains), Err(Reject::GrantHost));
            assert_eq!(
                check_event_with(&third.events[0], &third.grants, &limits, &domains).unwrap_err(),
                Reject::GrantHost
            );
        }

        // The stored domain must be the signed one, configured or not.
        let mut moved = signin_fixture("app.example");
        moved.grants[0].domain = "6529.io".into();
        assert_eq!(check_grant_with(&moved.grants[0], &configured), GrantCheck::Invalid);
        assert_eq!(grant_status(&moved.grants[0], &configured), Err(Reject::GrantInconsistent));
        // A broken grant on a host not taken here is reported as broken.
        let mut broken = signin_fixture("app.example");
        broken.grants[0].scopes.push("vote".into());
        assert_eq!(grant_status(&broken.grants[0], &AppDomains::builtin()), Err(Reject::GrantInconsistent));
        // Only a contract wallet could have signed it: the host still decides.
        let mut contract = signin_fixture("app.example");
        contract.grants[0].wallet_signature = "0x00".into();
        assert_eq!(grant_status(&contract.grants[0], &AppDomains::builtin()), Err(Reject::GrantHost));
        assert_eq!(grant_status(&contract.grants[0], &configured), Ok(GrantCheck::Unverifiable));
    }

    #[test]
    fn expiry_is_checked_at_the_claimed_time() {
        // A fixture whose event is signed after its grant expired.
        let mut d = fixture();
        d.events[0].claimed_time = 1_807_876_800_000;
        // Re-sign so only the expiry is wrong.
        let device = SigningKey::from_bytes(&hex::decode_fixed::<32>(DEVICE_SEED).unwrap());
        let e = &mut d.events[0];
        let fields = Fields {
            kind: e.kind,
            kind_version: e.kind_version,
            wave: e.wave.clone(),
            author: eth::parse_address(&e.author).unwrap(),
            key_type: e.key_type,
            device_key: hex::decode_fixed::<32>(&e.device_key).unwrap(),
            auth_ref: hex::decode_fixed::<32>(&e.auth_ref).unwrap(),
            seq: e.seq,
            anchor: e.anchor,
            claimed_time: e.claimed_time,
            refs: e.refs.clone(),
            body_hash: hex::decode_fixed::<32>(&e.body_hash).unwrap(),
            body_size: e.body_size,
        };
        let id = fields.event_id();
        e.id = hex::encode_0x(&id);
        e.signature = hex::encode_0x(&device.sign(&id).to_bytes());
        assert_eq!(check_event(&d.events[0], &d.grants, &Limits::default()).unwrap_err(), Reject::GrantExpired);
        // The web's drop verdict does not look at expiry; neither does ours.
        d.current_event_id = Some(d.events[0].id.clone());
        assert!(matches!(verify_drop(&d, None), Verdict::Signed { .. }));
    }
}
