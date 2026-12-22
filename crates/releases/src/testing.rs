//! Co-signed release lists for tests (`docs/releases-feed.md`, section
//! 3.5), with the Cargo feature `test-utils`: only dev-dependencies turn it
//! on, and nothing here changes what a build trusts ([`crate::TRUSTED`]).
//!
//! Every list a release takes carries a post-quantum co-signature. Tests
//! make theirs with the test key, [`crate::TEST_FEED_PQ_KEY`]: ML-DSA-87
//! from the public seed [`PQ_SEED`], never 6529's. A test signs the
//! co-signed list with its own ECDSA key as before, and checks it with
//! [`trust`] of that key: `co_signed(&feed.canonical())`, then the
//! signature over those bytes.

use crate::pq::{self, PqKey, ML_DSA_87, ML_DSA_87_SIGNATURE_BYTES};
use crate::{Trust, TEST_FEED_PQ_KEY, TEST_FEED_PQ_KEY_ID};
use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, ML_DSA_87_SIGNING};
use base64::Engine as _;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};

/// The test key's key-generation seed, as `vectors/pq-cosign.json` gives
/// it. Public: a co-signature with it proves nothing.
pub const PQ_SEED: [u8; 32] = [0x65; 32];

/// The test key, as a key a co-signature may be made with.
pub const PQ_KEY: PqKey<'static> =
    PqKey { algorithm: ML_DSA_87, id: TEST_FEED_PQ_KEY_ID, public_key: &TEST_FEED_PQ_KEY };

/// [`PQ_KEY`] alone: the co-signature keys a test trusts.
pub const PQ_KEYS: &[PqKey<'static>] = &[PQ_KEY];

/// What a test trusts: its own ECDSA keys, and the test key for the
/// co-signature.
pub fn trust(ecdsa: &[[u8; 65]]) -> Trust<'_> {
    Trust { ecdsa, pq: PQ_KEYS, ..crate::TRUSTED }
}

/// Replays of old releases exercise the installer rules in force then.
/// These fixtures still require both signatures. A test-feed build uses
/// the same release floor as every other executable.
pub fn historical_trust(ecdsa: &[[u8; 65]]) -> Trust<'_> {
    Trust { first_enforcing: "0.1.0-rc.1", ..trust(ecdsa) }
}

/// The test key pair, made once from [`PQ_SEED`].
fn key_pair() -> &'static PqdsaKeyPair {
    static PAIR: OnceLock<PqdsaKeyPair> = OnceLock::new();
    PAIR.get_or_init(|| match PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &PQ_SEED) {
        Ok(pair) => pair,
        Err(e) => panic!("the test key from its seed: {e}"),
    })
}

/// The test key's public key, as aws-lc-rs makes it from [`PQ_SEED`].
pub fn public_key() -> &'static [u8] {
    key_pair().public_key().as_ref()
}

/// Each message's signature, as [`sign`] first made it.
type Made = Mutex<HashMap<Vec<u8>, Vec<u8>>>;

/// The test key's signature of `message`. ML-DSA signs with fresh
/// randomness, so each message's first signature is kept and given again:
/// a list co-signed twice in one test run has the same bytes, as a list
/// signed twice with the tests' ECDSA keys does.
pub fn sign(message: &[u8]) -> Vec<u8> {
    static MADE: OnceLock<Made> = OnceLock::new();
    let made = MADE.get_or_init(Mutex::default);
    if let Some(sig) = made.lock().unwrap_or_else(|p| p.into_inner()).get(message) {
        return sig.clone();
    }
    let mut sig = vec![0u8; ML_DSA_87_SIGNATURE_BYTES];
    match key_pair().sign(message, &mut sig) {
        Ok(n) => sig.truncate(n),
        Err(e) => panic!("the test key's signature: {e}"),
    }
    made.lock().unwrap_or_else(|p| p.into_inner()).entry(message.to_vec()).or_insert(sig).clone()
}

/// One entry of the member: `signature` by the key whose id is `key`.
pub fn entry(key: &str, signature: &[u8]) -> String {
    format!(
        "{{\"algorithm\":\"{ML_DSA_87}\",\"key\":\"{key}\",\"signature\":\"{}\"}}",
        base64::engine::general_purpose::STANDARD.encode(signature)
    )
}

/// `body` (a list without the member, ending `}` and maybe a line break)
/// with the member holding `entries` (JSON objects, comma separated) put
/// last, as the producer writes it.
pub fn with_member(body: &[u8], entries: &str) -> Vec<u8> {
    let end = body.strip_suffix(b"\n").unwrap_or(body);
    let mut out = end.strip_suffix(b"}").unwrap_or(end).to_vec();
    out.extend_from_slice(format!(",\"{}\":[{entries}]}}", pq::FIELD).as_bytes());
    out.extend_from_slice(&body[end.len()..]);
    out
}

/// `body` co-signed with the test key: its signature of
/// [`pq::signed_message`]`(body)` in the member, put last.
pub fn co_signed(body: &[u8]) -> Vec<u8> {
    with_member(body, &entry(TEST_FEED_PQ_KEY_ID, &sign(&pq::signed_message(body))))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The seed gives the test key: the one built into test-feed builds,
    /// whose id the vectors and the producers' dry runs name. Must fail: a
    /// key file, a seed or an id that drifted from the others.
    #[test]
    fn the_seed_gives_the_test_key_and_its_id() {
        assert_eq!(public_key(), TEST_FEED_PQ_KEY.as_slice());
        assert_eq!(TEST_FEED_PQ_KEY_ID, "0x1424d792f069405597873acf4f2970d2e8812501");
        assert_eq!(format!("0x{}", crate::hex(&keys::keccak256(public_key())[..20])), TEST_FEED_PQ_KEY_ID);
        let v: serde_json::Value = serde_json::from_str(include_str!("../vectors/pq-cosign.json")).unwrap();
        assert_eq!(v["test_key_seed"], crate::hex(&PQ_SEED));
        assert_eq!(v["public_key"], crate::hex(public_key()));
        assert_eq!(v["key_id"], TEST_FEED_PQ_KEY_ID);
        assert_ne!(TEST_FEED_PQ_KEY_ID, pq::RELEASES_PQ_KEY_ID);
    }

    /// A co-signed list verifies with the test key, its body is what was
    /// signed, and the same body gives the same bytes again.
    #[test]
    fn a_co_signed_list_verifies_with_the_test_key() {
        let body = b"{\"format\":1,\"sequence\":7}\n";
        let json = co_signed(body);
        assert!(json.ends_with(b"]}\n"));
        assert_eq!(pq::split(&json).unwrap().unwrap().0, body);
        assert_eq!(pq::check(&json, PQ_KEYS), crate::PqCheck::Verified(vec![TEST_FEED_PQ_KEY_ID.to_string()]));
        assert_eq!(co_signed(body), json);
        assert_eq!(pq::check(&json, crate::PQ_KEYS), crate::PqCheck::Unknown, "not 6529's key");
        let no_break = co_signed(b"{\"format\":1}");
        assert!(no_break.ends_with(b"]}"));
        assert!(pq::require(&no_break, trust(&[]).pq).is_ok());
    }
}
