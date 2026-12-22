//! `releases.json.sig` and the check of the list's signature
//! (`docs/releases-feed.md`, "The signature").
//!
//! The file is one JSON object:
//!
//! ```json
//! {"format":1,"algorithm":"ecdsa-secp256k1-sha256",
//!  "key":"0xf005F32cb7Ecf25566B8Cf6685394e0cC694B832",
//!  "signature":"0x<r || s, 128 hex digits>"}
//! ```
//!
//! `key` is the signing key's Ethereum-style address, so a later release can
//! trust a successor key beside the current one; `signature` is ECDSA over
//! secp256k1 of [`crate::digest`] (AWS KMS `Sign`, `ECDSA_SHA_256`, message
//! type `DIGEST`), `s` in its low form as the producer writes it (a high `s`
//! is read too).

use crate::feed::Feed;
use crate::{digest, Error, Trust, MAX_SIG_BYTES};
use serde::{Deserialize, Serialize};

/// The algorithm's name in the file.
pub const ALGORITHM: &str = "ecdsa-secp256k1-sha256";

/// `releases.json.sig`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigFile {
    /// 1.
    pub format: u32,
    /// [`ALGORITHM`].
    pub algorithm: String,
    /// The signing key's address, `0x` and 40 hex digits (any case).
    pub key: String,
    /// `0x` and 128 hex digits: `r || s`.
    pub signature: String,
}

impl SigFile {
    /// The file for a signature by the key whose address is `key`.
    pub fn new(key: &str, signature: &[u8; 64]) -> Self {
        SigFile {
            format: 1,
            algorithm: ALGORITHM.into(),
            key: key.into(),
            signature: format!("0x{}", crate::hex(signature)),
        }
    }

    /// The file's bytes: compact JSON and a line break.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = serde_json::to_vec(self).unwrap_or_default();
        out.push(b'\n');
        out
    }

    /// Parses the file.
    ///
    /// # Errors
    ///
    /// Too large, not JSON of this shape, another format or algorithm.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_SIG_BYTES {
            return Err(Error::TooLarge("releases.json.sig"));
        }
        let s: SigFile =
            serde_json::from_slice(bytes).map_err(|e| Error::Malformed(format!("releases.json.sig: {e}")))?;
        if s.format != 1 {
            return Err(Error::Format(s.format));
        }
        if s.algorithm != ALGORITHM {
            return Err(Error::Malformed(format!("releases.json.sig: algorithm {:?}", s.algorithm)));
        }
        Ok(s)
    }

    /// `r || s`.
    fn signature(&self) -> Result<[u8; 64], Error> {
        let h = self.signature.strip_prefix("0x").unwrap_or("");
        let mut out = [0u8; 64];
        if h.len() != 128 {
            return Err(Error::Malformed("releases.json.sig: a signature is 0x and 128 hex digits".into()));
        }
        for (i, b) in out.iter_mut().enumerate() {
            *b = h
                .get(2 * i..2 * i + 2)
                .and_then(|x| u8::from_str_radix(x, 16).ok())
                .ok_or_else(|| Error::Malformed("releases.json.sig: a signature is hex".into()))?;
        }
        Ok(out)
    }
}

/// Checks `sig` (the bytes of `releases.json.sig`) over `json` (the bytes of
/// `releases.json`) with the trusted key its `key` names, then parses the
/// list and checks its rules, then checks its post-quantum co-signature
/// with `trust`'s keys for it ([`crate::pq::require`]).
///
/// The signature is checked before the list is read, over the bytes as
/// received: nothing of an unsigned list is ever parsed past its size. The
/// co-signature is checked last, so a list refused for it alone is one
/// 6529 signed that keeps the rules ([`Error::is_co_signature`]).
///
/// # Errors
///
/// Why the pair was refused: the key is not trusted, the signature does
/// not verify, the list breaks a rule, or its co-signature is missing or
/// doesn't verify.
pub fn verify(json: &[u8], sig: &[u8], trust: Trust<'_>) -> Result<Feed, Error> {
    if json.len() > crate::MAX_FEED_BYTES {
        return Err(Error::TooLarge("releases.json"));
    }
    let file = SigFile::parse(sig)?;
    let signature = file.signature()?;
    let key = trust
        .ecdsa
        .iter()
        .find(|k| {
            keys::eip712::address_of_sec1(&k[..]).is_ok_and(|a| a.to_string().eq_ignore_ascii_case(file.key.trim()))
        })
        .ok_or_else(|| Error::UnknownKey(file.key.clone()))?;
    keys::eip712::verify_prehash(&key[..], &digest(json), &signature).map_err(|_| Error::BadSignature)?;
    let feed = Feed::parse(json)?;
    crate::pq::require(json, trust.pq)?;
    Ok(feed)
}

/// Who signed a pair that [`verify`] accepted with [`crate::TRUSTED`],
/// for a line a person reads: `6529 (0xf005…)`, or in a test-feed build
/// `the test key (0x…)` when the file names it.
#[cfg_attr(not(feature = "test-feed"), allow(unused_variables))]
pub fn signed_by(sig: &[u8]) -> String {
    #[cfg(feature = "test-feed")]
    if SigFile::parse(sig).is_ok_and(|s| s.key.trim().eq_ignore_ascii_case(crate::TEST_FEED_KEY_ADDRESS)) {
        return format!("the test key ({})", crate::TEST_FEED_KEY_ADDRESS);
    }
    format!("6529 ({})", crate::RELEASES_KEY_ADDRESS)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::feed::tests::sample;
    use crate::testing::{co_signed, trust};

    /// A test signing key (never 6529's).
    pub const TEST_SECRET: [u8; 32] = [0x65; 32];

    pub fn test_key() -> [u8; 65] {
        keys::eip712::public_key_of_secret(&TEST_SECRET).unwrap()
    }

    /// `json` signed with `secret`, as the producer signs it.
    pub fn sign_with(secret: &[u8; 32], json: &[u8]) -> Vec<u8> {
        let sig = keys::eip712::sign_prehash(secret, &digest(json)).unwrap();
        let address = keys::eip712::address_of_secret(secret).unwrap().to_string();
        SigFile::new(&address, &sig).to_bytes()
    }

    /// The sample list, co-signed with the test key, as every list this
    /// release takes is.
    fn sample_json() -> Vec<u8> {
        co_signed(&sample().canonical())
    }

    #[test]
    fn a_signed_list_verifies_with_its_key() {
        let json = sample_json();
        let sig = sign_with(&TEST_SECRET, &json);
        assert_eq!(verify(&json, &sig, trust(&[test_key()])).unwrap(), sample());
        // With 6529's key beside it, the file's key picks the right one.
        assert!(verify(&json, &sig, trust(&[crate::RELEASES_KEY, test_key()])).is_ok());
    }

    /// Forward compatibility: a list signed with a top-level field this
    /// release doesn't know verifies, and reads with every field it knows
    /// intact, as rc.20 and rc.21 read rc.22's `backup_duty` (checked on
    /// their own code, 17 November). Must fail: `Feed` refusing unknown
    /// fields (`deny_unknown_fields`), so a later release's new field would
    /// cut every older node off its release list.
    #[test]
    fn a_list_with_a_field_this_release_doesnt_know_verifies_and_reads() {
        let text = String::from_utf8(sample().canonical()).unwrap();
        assert!(text.starts_with('{'));
        for field in ["\"future_field\":1", "\"future_object\":{\"a\":[1,2]}"] {
            let with = co_signed(format!("{{{field},{}", &text[1..]).as_bytes());
            let sig = sign_with(&TEST_SECRET, &with);
            assert_eq!(verify(&with, &sig, trust(&[test_key()])), Ok(sample()), "{field}");
        }
    }

    #[test]
    fn a_tampered_list_or_signature_is_refused() {
        let json = sample_json();
        let sig = sign_with(&TEST_SECRET, &json);
        let keys = [test_key()];
        // One byte of the list changed: still valid JSON, still a valid list.
        let tampered = String::from_utf8(json.clone()).unwrap().replace("\"sequence\":1", "\"sequence\":9");
        assert_eq!(verify(tampered.as_bytes(), &sig, trust(&keys)), Err(Error::BadSignature));
        // A space added: the bytes are what is signed, not the meaning.
        let mut spaced = json.clone();
        spaced.insert(1, b' ');
        assert_eq!(verify(&spaced, &sig, trust(&keys)), Err(Error::BadSignature));
        // The signature changed.
        let mut s = SigFile::parse(&sig).unwrap();
        let last = if s.signature.ends_with('0') { "1" } else { "0" };
        s.signature.replace_range(s.signature.len() - 1.., last);
        assert_eq!(verify(&json, &s.to_bytes(), trust(&keys)), Err(Error::BadSignature));
        // Garbage, the wrong algorithm, a short signature.
        assert!(matches!(verify(&json, b"{}", trust(&keys)), Err(Error::Malformed(_))));
        let mut alg = SigFile::parse(&sig).unwrap();
        alg.algorithm = "ed25519".into();
        assert!(matches!(verify(&json, &alg.to_bytes(), trust(&keys)), Err(Error::Malformed(_))));
        let mut short = SigFile::parse(&sig).unwrap();
        short.signature.truncate(20);
        assert!(matches!(verify(&json, &short.to_bytes(), trust(&keys)), Err(Error::Malformed(_))));
    }

    #[test]
    fn a_list_signed_by_another_key_is_refused() {
        let json = sample_json();
        let keys = [test_key()];
        // Signed by a key this build does not trust, naming itself.
        let other = sign_with(&[0x77; 32], &json);
        assert!(matches!(verify(&json, &other, trust(&keys)), Err(Error::UnknownKey(_))));
        assert!(matches!(verify(&json, &other, crate::TRUSTED), Err(Error::UnknownKey(_))));
        // Signed by another key but naming the trusted one.
        let mut lie = SigFile::parse(&other).unwrap();
        lie.key = keys::eip712::address_of_secret(&TEST_SECRET).unwrap().to_string();
        assert_eq!(verify(&json, &lie.to_bytes(), trust(&keys)), Err(Error::BadSignature));
        // The test key's list is refused by a release build: only 6529's
        // key is built in.
        let ours = sign_with(&TEST_SECRET, &json);
        assert!(matches!(verify(&json, &ours, crate::TRUSTED), Err(Error::UnknownKey(_))));
    }

    #[test]
    fn the_signer_is_named_by_the_key_the_file_names() {
        let named = |key: &str| SigFile::new(key, &[1; 64]).to_bytes();
        let ours = format!("6529 ({})", crate::RELEASES_KEY_ADDRESS);
        assert_eq!(signed_by(&named(&crate::RELEASES_KEY_ADDRESS.to_ascii_lowercase())), ours);
        #[cfg(feature = "test-feed")]
        assert_eq!(
            signed_by(&named(&crate::TEST_FEED_KEY_ADDRESS.to_ascii_lowercase())),
            format!("the test key ({})", crate::TEST_FEED_KEY_ADDRESS)
        );
    }

    #[test]
    fn the_key_s_address_is_matched_in_any_case() {
        let json = sample_json();
        let mut s = SigFile::parse(&sign_with(&TEST_SECRET, &json)).unwrap();
        s.key = s.key.to_ascii_lowercase();
        assert!(verify(&json, &s.to_bytes(), trust(&[test_key()])).is_ok());
    }
}
