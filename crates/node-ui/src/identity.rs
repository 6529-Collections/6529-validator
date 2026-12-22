//! The page's proof that it is this install's validator (B130).
//!
//! The app and `validator` find the page through `run/api.json`, which
//! names its address and an admin token that each run makes anew. Before
//! either sends that token, opens the page or acts on an answer, it asks
//! `GET /api/v1/identity?challenge=<64 hex digits>` with a fresh random
//! challenge and no token. The page answers `{"proof": <64 hex digits>}`,
//! HMAC-SHA256 of the challenge keyed with the token. Only the program that
//! wrote this install's `run/api.json` can give it, so another program on
//! the port (one that took it after the validator stopped) is found out,
//! and its page is never opened as the validator's. The challenge is new
//! each time, so an answer seen once is worth nothing later.
//!
//! The app has its own copy of [`proof`] (crates/app, `api.rs`), checked
//! against this one in its tests.

use hmac::{Hmac, Mac};
use sha2::Sha256;

/// The route, under the API's address.
pub const PATH: &str = "/api/v1/identity";

/// What the HMAC covers before the challenge, so the token keys nothing
/// else by accident.
const DOMAIN: &[u8] = b"6529 validator identity v1\n";

/// Whether `c` is a challenge: 64 lower-case hex digits.
pub fn challenge_ok(c: &str) -> bool {
    c.len() == 64 && c.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A fresh challenge: 32 random bytes as 64 hex digits.
pub fn new_challenge() -> String {
    crate::auth::random_token()
}

/// The proof for `challenge` from the holder of `token`: HMAC-SHA256 as 64
/// lower-case hex digits.
pub fn proof(token: &str, challenge: &str) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(token.as_bytes()).expect("HMAC takes a key of any length");
    mac.update(DOMAIN);
    mac.update(challenge.as_bytes());
    mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

/// Checks the page's answer `body` to `challenge` for the holder of
/// `token`.
///
/// # Errors
///
/// The words for the log: the answer is not a proof, or not this one.
pub fn check(status: u16, body: &[u8], token: &str, challenge: &str) -> Result<(), String> {
    if status != 200 {
        return Err(format!("its identity answer was {status}, not this validator's"));
    }
    let given = serde_json::from_slice::<serde_json::Value>(body)
        .ok()
        .and_then(|v| v.get("proof").and_then(|p| p.as_str()).map(str::to_string))
        .ok_or("its identity answer holds no proof")?;
    if crate::auth::same(&given, &proof(token, challenge)) {
        Ok(())
    } else {
        Err("its identity answer is not this validator's".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// RFC 4231, test case 2, through the same construction: the HMAC is
    /// SHA-256's.
    #[test]
    fn the_hmac_is_rfc_4231s() {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(b"Jefe").unwrap();
        mac.update(b"what do ya want for nothing?");
        let hex: String = mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    #[test]
    fn a_proof_is_the_tokens_and_the_challenges() {
        let c = new_challenge();
        assert!(challenge_ok(&c), "{c}");
        assert_ne!(new_challenge(), c, "a new one each time");
        let p = proof("token-a", &c);
        assert_eq!(p.len(), 64);
        assert_eq!(p, proof("token-a", &c));
        assert_ne!(p, proof("token-b", &c), "another token");
        assert_ne!(p, proof("token-a", &new_challenge()), "another challenge");
        let body = serde_json::json!({ "proof": p }).to_string();
        assert!(check(200, body.as_bytes(), "token-a", &c).is_ok());
        assert!(check(200, body.as_bytes(), "token-b", &c).is_err());
        assert!(check(404, body.as_bytes(), "token-a", &c).is_err());
        assert!(check(200, b"<html>another program</html>", "token-a", &c).is_err());
        for bad in ["", "ab", &"g".repeat(64), &"A".repeat(64), &"a".repeat(65)] {
            assert!(!challenge_ok(bad), "{bad}");
        }
    }
}
