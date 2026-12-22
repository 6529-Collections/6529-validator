//! The release list's post-quantum co-signature (`docs/releases-feed.md`,
//! section 3.5).
//!
//! 6529 signs each list twice. The ECDSA signature of [`crate::sig`] covers
//! the whole file. An ML-DSA-87 signature, made with a second key in AWS
//! KMS, travels inside the list as its last member:
//!
//! ```text
//! ...,"pq_signatures":[{"algorithm":"ml-dsa-87","key":"0x<key id>","signature":"<base64>"}]}
//! ```
//!
//! The ML-DSA signature covers `DOMAIN || 0x00 ||` the list without that
//! member ([`split`], [`signed_message`]). The ECDSA signature covers the
//! list with it. A release that doesn't know the member reads the list as
//! before and passes it on byte for byte, so the co-signature reaches every
//! validator.
//!
//! This release requires the co-signature: a list counts only when its
//! co-signature verifies with a trusted key ([`require`], which
//! [`crate::verify`] runs after the ECDSA check and the list's rules). A
//! list without one, or with one that doesn't verify, can't be read or is
//! by a key this release doesn't know, is refused as a whole.

use crate::Error;
use serde::Deserialize;

/// The member's name.
pub const FIELD: &str = "pq_signatures";

/// The algorithm's name in an entry: ML-DSA-87 (FIPS 204), pure, with an
/// empty context string.
pub const ML_DSA_87: &str = "ml-dsa-87";

/// The length of an ML-DSA-87 public key, in bytes.
pub const ML_DSA_87_PUBLIC_KEY_BYTES: usize = 2592;

/// The length of an ML-DSA-87 signature, in bytes.
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4627;

/// The most entries the member may hold.
pub const MAX_ENTRIES: usize = 8;

/// How the member starts. Its last occurrence in the list is where the
/// member starts.
const START: &[u8] = b",\"pq_signatures\":[";

/// The member's name in quotes: a list that holds it anywhere but at the
/// end has a member this check can't read.
const QUOTED: &[u8] = b"\"pq_signatures\"";

/// A key a co-signature may be made with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PqKey<'a> {
    /// The algorithm: [`ML_DSA_87`].
    pub algorithm: &'a str,
    /// The key's id, as an entry names it: `0x` and the first 20 bytes of
    /// keccak-256 of the public key, in hex.
    pub id: &'a str,
    /// The public key, raw.
    pub public_key: &'a [u8],
}

/// 6529's key for the co-signature: AWS KMS, alias
/// `alias/6529-validator-releases-pq`, key spec `ML_DSA_87`, made
/// 2026-12-06 in 6529's release-signing account. The private key never
/// leaves KMS. One AWS role may sign with it; the account's administrators
/// can't. The bytes are in `keys/releases-pq.ml-dsa-87.hex`.
pub const RELEASES_PQ_KEY: [u8; ML_DSA_87_PUBLIC_KEY_BYTES] =
    hex_key(include_str!("../keys/releases-pq.ml-dsa-87.hex"));

/// [`RELEASES_PQ_KEY`]'s id, as each list's entry names it.
pub const RELEASES_PQ_KEY_ID: &str = "0x620d6a5043f1b88b70fe111445d3d5858a061476";

/// 6529's keys for the co-signature, in this release: its one key. A later
/// release may add a successor before this one is retired. What a build
/// trusts is [`crate::TRUSTED_PQ_KEYS`]: these, and in a test-feed build the
/// test key too.
pub const PQ_KEYS: &[PqKey<'static>] =
    &[PqKey { algorithm: ML_DSA_87, id: RELEASES_PQ_KEY_ID, public_key: &RELEASES_PQ_KEY }];

/// What [`check`] found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PqCheck {
    /// The list has no co-signature.
    Absent,
    /// Every entry by a known key verifies. The keys' ids.
    Verified(Vec<String>),
    /// An entry by a known key doesn't verify: the list changed after it was
    /// co-signed, or the entry is broken. The keys' ids.
    Failed(Vec<String>),
    /// No entry is by a key and algorithm this release knows.
    Unknown,
    /// The member can't be read. Why.
    Malformed(String),
}

impl PqCheck {
    /// What the check found, as a clause for the log: "release list N: ...".
    pub fn words(&self) -> String {
        match self {
            PqCheck::Absent => "no post-quantum co-signature".into(),
            PqCheck::Verified(ids) => format!("post-quantum co-signature verified (key {})", ids.join(", ")),
            PqCheck::Failed(ids) => format!("post-quantum co-signature does not verify (key {})", ids.join(", ")),
            PqCheck::Unknown => "post-quantum co-signature by a key this release doesn't know".into(),
            PqCheck::Malformed(why) => format!("post-quantum co-signature can't be read ({why})"),
        }
    }

    /// Whether the log warns: the list has a co-signature that doesn't hold.
    pub fn warns(&self) -> bool {
        matches!(self, PqCheck::Failed(_) | PqCheck::Malformed(_))
    }
}

/// One entry of the member. Fields a later release adds are ignored.
#[derive(Deserialize)]
struct Entry {
    algorithm: String,
    key: String,
    signature: String,
}

/// Checks the co-signature of `json` (the bytes of `releases.json`) with
/// `keys`. Entries by other keys or algorithms are skipped.
///
/// The ECDSA signature is checked elsewhere ([`crate::verify`]). Whether a
/// list is taken is [`require`]'s.
pub fn check(json: &[u8], keys: &[PqKey<'_>]) -> PqCheck {
    let (body, array) = match split(json) {
        Ok(Some(parts)) => parts,
        Ok(None) => return PqCheck::Absent,
        Err(why) => return PqCheck::Malformed(why),
    };
    let entries: Vec<Entry> = match serde_json::from_slice(array) {
        Ok(e) => e,
        Err(e) => return PqCheck::Malformed(capped(&format!("{FIELD}: {e}"))),
    };
    if entries.is_empty() || entries.len() > MAX_ENTRIES {
        return PqCheck::Malformed(format!("{FIELD} holds {} entries, not 1 to {MAX_ENTRIES}", entries.len()));
    }
    let message = signed_message(&body);
    let (mut good, mut bad) = (Vec::new(), Vec::new());
    for e in &entries {
        let Some(key) = keys.iter().find(|k| k.algorithm == e.algorithm && k.id.eq_ignore_ascii_case(&e.key)) else {
            continue;
        };
        if verifies(key, &message, &e.signature) {
            good.push(key.id.to_string());
        } else {
            bad.push(key.id.to_string());
        }
    }
    if !bad.is_empty() {
        PqCheck::Failed(bad)
    } else if !good.is_empty() {
        PqCheck::Verified(good)
    } else {
        PqCheck::Unknown
    }
}

/// The rule of this release: `json`'s co-signature verifies with `keys`
/// ([`check`] finds [`PqCheck::Verified`]). Nothing else passes.
///
/// # Errors
///
/// The list has no co-signature, or one that doesn't verify, is by no key
/// in `keys`, or can't be read: each in words a holder can read.
pub fn require(json: &[u8], keys: &[PqKey<'_>]) -> Result<(), Error> {
    match check(json, keys) {
        PqCheck::Verified(_) => Ok(()),
        PqCheck::Absent => Err(Error::NoCoSignature),
        PqCheck::Failed(ids) => Err(Error::BadCoSignature(ids)),
        PqCheck::Unknown => Err(Error::UnknownCoSignatureKey),
        PqCheck::Malformed(why) => Err(Error::MalformedCoSignature(why)),
    }
}

/// A list cut at its member ([`split`]): the bytes the co-signature covers
/// (the list without the member) and the member's array, from `[` to `]`.
pub type Cut<'a> = (Vec<u8>, &'a [u8]);

/// The list cut at its member: the bytes the co-signature covers (the list
/// without the member) and the member's array, from `[` to `]`. `Ok(None)`
/// when the list has no member.
///
/// The member is the list's last: the list ends `]}`, and a line break may
/// follow. What the co-signature covers is the list with the member's bytes,
/// from its comma to its `]`, taken out.
///
/// # Errors
///
/// The member is there but isn't an array at the end of the list.
pub fn split(json: &[u8]) -> Result<Option<Cut<'_>>, String> {
    let Some(at) = json.windows(START.len()).rposition(|w| w == START) else {
        if json.windows(QUOTED.len()).any(|w| w == QUOTED) {
            return Err(format!("{FIELD} is not an array at the end of the list"));
        }
        return Ok(None);
    };
    let end = json.strip_suffix(b"\n").unwrap_or(json);
    if !end.ends_with(b"]}") {
        return Err(format!("{FIELD} is not the list's last member"));
    }
    // The list's final `}`, and the member's `[`.
    let close = end.len() - 1;
    let open = at + START.len() - 1;
    let (Some(array), Some(before), Some(after)) = (json.get(open..close), json.get(..at), json.get(close..)) else {
        return Err(format!("{FIELD} is not the list's last member"));
    };
    let mut body = Vec::with_capacity(before.len() + after.len());
    body.extend_from_slice(before);
    body.extend_from_slice(after);
    Ok(Some((body, array)))
}

/// The most characters of a reason the log says.
const MAX_REASON_CHARS: usize = 160;

/// `why`, cut to [`MAX_REASON_CHARS`] characters.
fn capped(why: &str) -> String {
    match why.char_indices().nth(MAX_REASON_CHARS) {
        Some((at, _)) => format!("{}...", &why[..at]),
        None => why.to_string(),
    }
}

/// What the co-signature is made over: `DOMAIN || 0x00 || body`, where
/// `body` is the list without its member ([`split`]). The same domain as
/// the ECDSA signature's ([`crate::DOMAIN`]).
pub fn signed_message(body: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(crate::DOMAIN.len() + 1 + body.len());
    m.extend_from_slice(crate::DOMAIN);
    m.push(0);
    m.extend_from_slice(body);
    m
}

/// Whether `signature` (base64, padded) is `key`'s signature of `message`.
fn verifies(key: &PqKey<'_>, message: &[u8], signature: &str) -> bool {
    use base64::Engine as _;
    let Ok(sig) = base64::engine::general_purpose::STANDARD.decode(signature) else {
        return false;
    };
    match key.algorithm {
        ML_DSA_87 => {
            sig.len() == ML_DSA_87_SIGNATURE_BYTES
                && key.public_key.len() == ML_DSA_87_PUBLIC_KEY_BYTES
                && aws_lc_rs::signature::UnparsedPublicKey::new(&aws_lc_rs::signature::ML_DSA_87, key.public_key)
                    .verify(message, &sig)
                    .is_ok()
        }
        _ => false,
    }
}

/// The key file's bytes, at build time: one line of lowercase hex, with or
/// without a line break after it.
pub(crate) const fn hex_key(text: &str) -> [u8; ML_DSA_87_PUBLIC_KEY_BYTES] {
    let b = text.as_bytes();
    let mut len = b.len();
    while len > 0 && (b[len - 1] == b'\n' || b[len - 1] == b'\r') {
        len -= 1;
    }
    assert!(len == 2 * ML_DSA_87_PUBLIC_KEY_BYTES, "the key file holds one ML-DSA-87 public key in hex");
    let mut out = [0u8; ML_DSA_87_PUBLIC_KEY_BYTES];
    let mut i = 0;
    while i < ML_DSA_87_PUBLIC_KEY_BYTES {
        out[i] = (nibble(b[2 * i]) << 4) | nibble(b[2 * i + 1]);
        i += 1;
    }
    out
}

/// One lowercase hex digit's value, at build time.
const fn nibble(c: u8) -> u8 {
    match c {
        b'0'..=b'9' => c - b'0',
        b'a'..=b'f' => c - b'a' + 10,
        _ => panic!("the key file holds lowercase hex"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::tests::sample;
    use crate::sig::tests::{sign_with, test_key, TEST_SECRET};
    use crate::testing::{co_signed, entry, sign, trust, with_member};
    use crate::{envelope, Feed, Held};

    #[derive(Deserialize)]
    struct Vectors {
        domain: String,
        algorithm: String,
        public_key: String,
        key_id: String,
        cases: Vec<Case>,
    }

    #[derive(Deserialize)]
    struct Case {
        name: String,
        expect: String,
        list: String,
    }

    fn vectors() -> Vectors {
        serde_json::from_str(include_str!("../vectors/pq-cosign.json")).unwrap()
    }

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }

    fn kind(c: &PqCheck) -> &'static str {
        match c {
            PqCheck::Absent => "absent",
            PqCheck::Verified(_) => "verified",
            PqCheck::Failed(_) => "failed",
            PqCheck::Unknown => "unknown",
            PqCheck::Malformed(_) => "malformed",
        }
    }

    /// Each vector gives its verdict with the vectors' test key, and only
    /// a verified one is taken. The vectors were made with OpenSSL
    /// (`vectors/make_pq_vectors.py`), so this also checks this code
    /// against another ML-DSA implementation.
    #[test]
    fn every_vector_gives_its_verdict() {
        let v = vectors();
        assert_eq!(v.domain.as_bytes(), crate::DOMAIN);
        assert_eq!(v.algorithm, ML_DSA_87);
        let pk = unhex(&v.public_key);
        assert_eq!(pk.len(), ML_DSA_87_PUBLIC_KEY_BYTES);
        let keys = [PqKey { algorithm: ML_DSA_87, id: &v.key_id, public_key: &pk }];
        assert_eq!(v.cases.len(), 23);
        let mut taken = Vec::new();
        for c in &v.cases {
            let got = check(c.list.as_bytes(), &keys);
            assert_eq!(kind(&got), c.expect, "{}: {got:?}", c.name);
            let rule = require(c.list.as_bytes(), &keys);
            let refusal = match &rule {
                Ok(()) => "verified",
                Err(Error::NoCoSignature) => "absent",
                Err(Error::BadCoSignature(_)) => "failed",
                Err(Error::UnknownCoSignatureKey) => "unknown",
                Err(Error::MalformedCoSignature(_)) => "malformed",
                Err(e) => panic!("{}: {e:?}", c.name),
            };
            assert_eq!(refusal, c.expect, "{}", c.name);
            assert!(rule.as_ref().err().is_none_or(Error::is_co_signature), "{}", c.name);
            if rule.is_ok() {
                taken.push(c.name.as_str());
            }
        }
        // Only these five are taken: every other verdict refuses the list.
        assert_eq!(
            taken,
            [
                "co-signed",
                "co-signed, no line break at the end",
                "the key id in capitals",
                "an unknown algorithm, then a good signature",
                "a real list, co-signed",
            ]
        );
    }

    /// A real list as 6529.io served it, co-signed by OpenSSL with the
    /// vectors' key, passes the whole check; changed after it was
    /// co-signed, it is refused for its co-signature alone.
    #[test]
    fn a_real_list_co_signed_by_openssl_is_taken_whole() {
        let v = vectors();
        let pk = unhex(&v.public_key);
        let pq = [PqKey { algorithm: ML_DSA_87, id: &v.key_id, public_key: &pk }];
        let ecdsa = [test_key()];
        let trust = crate::Trust { ecdsa: &ecdsa, pq: &pq, ..crate::TRUSTED };
        let list = |name: &str| v.cases.iter().find(|c| c.name == name).unwrap().list.as_bytes().to_vec();
        let good = list("a real list, co-signed");
        let held = Held::verify(&good, &sign_with(&TEST_SECRET, &good), trust).unwrap();
        assert!(held.feed.sequence > 0 && !held.feed.releases.is_empty());
        let changed = list("a real list, changed after it was co-signed");
        let refused = Held::verify(&changed, &sign_with(&TEST_SECRET, &changed), trust).unwrap_err();
        assert_eq!(refused, Error::BadCoSignature(vec![v.key_id.clone()]));
        assert!(refused.is_co_signature());
    }

    /// The test key's id is what the vectors say: keccak-256 of the key.
    #[test]
    fn a_key_id_is_keccak_of_the_key() {
        let v = vectors();
        let pk = unhex(&v.public_key);
        assert_eq!(format!("0x{}", crate::hex(&keys::keccak256(&pk)[..20])), v.key_id);
    }

    /// The built-in key is 6529's KMS key, and its id matches it.
    #[test]
    fn the_built_in_key_is_6529s_kms_key() {
        assert_eq!(format!("0x{}", crate::hex(&keys::keccak256(&RELEASES_PQ_KEY)[..20])), RELEASES_PQ_KEY_ID);
        assert_eq!(
            crate::hex(&<sha2::Sha256 as sha2::Digest>::digest(RELEASES_PQ_KEY)),
            "8d39ba689e376924413c2e22a8027de07325161f780420d49b5d7b2f08112cd7"
        );
        assert_eq!(PQ_KEYS.len(), 1);
        assert_eq!(PQ_KEYS[0].public_key, &RELEASES_PQ_KEY[..]);
        assert_eq!(PQ_KEYS[0].algorithm, ML_DSA_87);
    }

    /// A list co-signed by the vectors' test key isn't co-signed by 6529:
    /// the built-in keys don't know it, and a release build refuses it.
    #[test]
    fn the_test_key_is_not_6529s() {
        let v = vectors();
        let signed = v.cases.iter().find(|c| c.expect == "verified").unwrap();
        assert_eq!(check(signed.list.as_bytes(), PQ_KEYS), PqCheck::Unknown);
        #[cfg(not(feature = "test-feed"))]
        assert_eq!(require(signed.list.as_bytes(), crate::TRUSTED.pq), Err(Error::UnknownCoSignatureKey));
    }

    /// The member changes nothing else a release reads: the same list, the
    /// same ECDSA check, the same envelope. Releases before this one read it
    /// the same way, because a list's unknown fields are ignored.
    #[test]
    fn the_member_changes_nothing_else() {
        let body = sample().canonical();
        let json = co_signed(&body);
        assert_eq!(Feed::parse(&json).unwrap(), Feed::parse(&body).unwrap());
        let sig = sign_with(&TEST_SECRET, &json);
        let held = Held::verify(&json, &sig, trust(&[test_key()])).unwrap();
        assert_eq!(held.feed, sample());
        assert_eq!(held.json, json);
        let env = held.envelope();
        assert!(env.len() <= envelope::MAX_ENVELOPE_BYTES);
        assert_eq!(envelope::decode(&env).unwrap(), (json.as_slice(), sig.as_slice()));
        // What the co-signature covers is the list as it was before the
        // member went in.
        let (cut, array) = split(&json).unwrap().unwrap();
        assert_eq!(cut, body);
        assert!(array.starts_with(b"[{\"algorithm\":\"ml-dsa-87\"") && array.ends_with(b"\"}]"));
        // A signature of the right size (4,627 zero bytes) by 6529's key
        // that isn't 6529's.
        let zeros = with_member(&body, &entry(RELEASES_PQ_KEY_ID, &[0; ML_DSA_87_SIGNATURE_BYTES]));
        assert_eq!(check(&zeros, PQ_KEYS), PqCheck::Failed(vec![RELEASES_PQ_KEY_ID.to_string()]));
    }

    /// The rule: a list signed with a trusted ECDSA key counts only when its
    /// co-signature verifies with a trusted key. Without one, with one that
    /// fails, by a key this release doesn't know, or one that can't be read,
    /// it is refused, each in its own words. Must fail: a release that takes
    /// a list on its ECDSA signature alone, as releases before this one did.
    #[test]
    fn a_list_counts_only_with_a_co_signature_that_verifies() {
        let body = sample().canonical();
        let keys = [test_key()];
        let verify = |json: &[u8]| crate::verify(json, &sign_with(&TEST_SECRET, json), trust(&keys));
        assert_eq!(verify(&co_signed(&body)), Ok(sample()), "verified: taken");
        assert_eq!(verify(&body), Err(Error::NoCoSignature), "none");
        // The list's co-signature, moved onto a list with a higher sequence.
        let mut more = sample();
        more.sequence += 1;
        let signature = sign(&signed_message(&body));
        let moved = with_member(&more.canonical(), &entry(crate::TEST_FEED_PQ_KEY_ID, &signature));
        assert_eq!(verify(&moved), Err(Error::BadCoSignature(vec![crate::TEST_FEED_PQ_KEY_ID.to_string()])), "fails");
        let unknown = with_member(&body, &entry(&format!("0x{}", "5e".repeat(20)), &signature));
        assert_eq!(verify(&unknown), Err(Error::UnknownCoSignatureKey), "unknown key");
        let unreadable = with_member(&body, "{\"algorithm\":\"ml-dsa-87\"}");
        assert!(matches!(verify(&unreadable), Err(Error::MalformedCoSignature(_))), "malformed");
        // 6529's key alone, as a release build trusts, doesn't take the test
        // key's co-signature.
        let ours = crate::Trust { ecdsa: &keys, pq: PQ_KEYS, ..crate::TRUSTED };
        let json = co_signed(&body);
        assert_eq!(crate::verify(&json, &sign_with(&TEST_SECRET, &json), ours), Err(Error::UnknownCoSignatureKey));
        // Each in words a holder can read.
        for e in [
            Error::NoCoSignature,
            Error::BadCoSignature(vec!["0x1".into()]),
            Error::UnknownCoSignatureKey,
            Error::MalformedCoSignature("why".into()),
        ] {
            assert!(e.is_co_signature() && e.to_string().contains("post-quantum co-signature"), "{e}");
        }
        assert!(!Error::BadSignature.is_co_signature() && !Error::Invalid("x".into()).is_co_signature());
    }

    /// The co-signature is checked last: a list whose ECDSA signature fails,
    /// of a later format, or that breaks the list's rules, is refused for
    /// that, as before. Must fail: a gossiped list with a bad signature
    /// passing for one refused only for its co-signature.
    #[test]
    fn the_co_signature_is_checked_after_the_signature_and_the_rules() {
        let body = sample().canonical();
        let keys = [test_key()];
        let sig = sign_with(&TEST_SECRET, &body);
        let mut tampered = body.clone();
        tampered.insert(1, b' ');
        assert_eq!(crate::verify(&tampered, &sig, trust(&keys)), Err(Error::BadSignature));
        let later = String::from_utf8(body.clone()).unwrap().replacen("\"format\":1", "\"format\":2", 1);
        let later = later.as_bytes();
        assert_eq!(crate::verify(later, &sign_with(&TEST_SECRET, later), trust(&keys)), Err(Error::Format(2)));
        let mut broken = sample();
        broken.releases = vec![sample().releases[0].clone(), sample().releases[0].clone()];
        let broken = broken.canonical();
        let got = crate::verify(&broken, &sign_with(&TEST_SECRET, &broken), trust(&keys));
        assert!(matches!(got, Err(Error::Invalid(_))), "{got:?}");
    }

    #[test]
    fn a_list_without_a_member_is_absent_and_a_misplaced_one_is_malformed() {
        let body = sample().canonical();
        assert_eq!(split(&body).unwrap(), None);
        assert_eq!(check(&body, PQ_KEYS), PqCheck::Absent);
        let first = String::from_utf8(body.clone()).unwrap().replacen('{', "{\"pq_signatures\":{},", 1);
        assert!(matches!(check(first.as_bytes(), PQ_KEYS), PqCheck::Malformed(_)));
        let too_many = with_member(&body, &["{\"algorithm\":\"x\",\"key\":\"y\",\"signature\":\"z\"}"; 9].join(","));
        assert!(matches!(check(&too_many, PQ_KEYS), PqCheck::Malformed(_)));
    }

    #[test]
    fn a_long_reason_is_cut() {
        assert_eq!(capped("short"), "short");
        let long = "x".repeat(500);
        assert_eq!(capped(&long).chars().count(), MAX_REASON_CHARS + 3);
        assert_eq!(capped(&"é".repeat(200)).chars().count(), MAX_REASON_CHARS + 3);
    }

    #[test]
    fn only_a_failure_or_an_unreadable_member_warns() {
        assert!(!PqCheck::Absent.warns());
        assert!(!PqCheck::Verified(vec!["0x1".into()]).warns());
        assert!(!PqCheck::Unknown.warns());
        assert!(PqCheck::Failed(vec!["0x1".into()]).warns());
        assert!(PqCheck::Malformed("x".into()).warns());
        assert!(PqCheck::Verified(vec![RELEASES_PQ_KEY_ID.into()]).words().contains(RELEASES_PQ_KEY_ID));
    }
}
