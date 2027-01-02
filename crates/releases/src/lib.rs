//! The signed list of validator releases (`docs/releases-feed.md`).
//!
//! 6529 publishes one file, `releases.json`, that lists every release of the
//! validator, newest first, with its files' sizes and SHA-256s, and a
//! detached signature, `releases.json.sig`. A running validator reads the
//! list to tell its holder that a newer release is out. Reading it installs
//! nothing: with automatic updates on, the validator's separate updater
//! installs a release the list offers; otherwise the desktop app or the
//! holder installs it by hand.
//!
//! What a list is worth rests on the signature alone, never on the host that
//! serves it or its TLS certificate: the list is signed by a key that lives
//! in AWS KMS and cannot be exported ([`RELEASES_KEY`]), each release embeds
//! its public key, and [`verify`] checks the signature over
//! `SHA-256(`[`DOMAIN`]` || 0x00 || releases.json)`. The list's
//! [`Feed::sequence`] only grows, so a node that holds a list refuses an
//! older one: a stale copy cannot hide a newer release (see [`Held`]).
//!
//! The list also carries a post-quantum co-signature, made with a second
//! key in AWS KMS (ML-DSA-87) and checked by [`pq::check`]. A list counts
//! only when both verify: [`verify`] takes the keys for both as one
//! [`Trust`] ([`TRUSTED`] in a build), and refuses a list whose
//! co-signature is missing or doesn't verify.
//!
//! | Module | Contents |
//! | --- | --- |
//! | [`feed`] | [`Feed`], [`Release`], [`ReleaseFile`], [`UnsafeVersion`], [`RuleStart`]: the list's JSON and the rules every list obeys |
//! | [`sig`] | `releases.json.sig` and [`verify`] |
//! | [`version`] | [`Version`]: release numbers and their order, release candidates below their release |
//! | [`envelope`] | The list and its signature as one gossip message (topic `releases`) |
//! | [`notes`] | A release's full notes: the file [`notes::NOTES_FILE`] among its files, and [`notes::check`] |
//! | [`assess`] | [`assess()`]: what a running build makes of a list: the newest release for it, urgency, an unsafe version, a deadline; and whether it may install a release ([`may_install`]) or go back to one ([`may_go_back`]) |
//! | [`time`] | The UTC times and dates the list writes |
//! | [`pq`] | The post-quantum co-signature inside the list: [`pq::check`], what it found ([`PqCheck`]), and 6529's key ([`PQ_KEYS`]) |
//! | [`content`] | What `releases.json`'s `content` points at: the picture map ([`content::PictureMap`]), the block list ([`content::BlockList`]), their parts ([`content::ContentPointer`]) and raw CIDs |
//! | `testing` | Co-signed test lists for other crates' tests, with the Cargo feature `test-utils` |
//!
//! The crate is pure: it reads no file, clock or network. The node fetches
//! the list and keeps the newest one it has verified; the CLI does the same
//! for `validator update check`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod assess;
pub mod content;
pub mod envelope;
pub mod feed;
pub mod notes;
pub mod pq;
pub mod sig;
#[cfg(any(test, feature = "test-utils"))]
pub mod testing;
pub mod time;
pub mod version;

pub use assess::{
    assess, chain_floor, channel_of, may_go_back, may_install, meets_chain_floor, Assessment, Build, Urgent,
    CHAIN_FLOORS, RULE_19_FROM_DAY, RULE_20_FROM_DAY, RULE_21_FROM_DAY, TDH_AGREE_FROM_DAY, TDH_DAYS_FROM_DAY,
};
pub use feed::{BeaconCheckpoint, Feed, Release, ReleaseFile, RuleStart, UnsafeVersion};
pub use pq::{PqCheck, PqKey, PQ_KEYS};
pub use sig::{verify, SigFile};
pub use version::Version;

use sha2::Digest;

/// The domain the signature is made in: `SHA-256(DOMAIN || 0x00 ||
/// releases.json)` is what KMS signs. No other 6529 signature uses it, so
/// no other signed message can be passed off as a release list.
pub const DOMAIN: &[u8] = b"6529 Validator releases v1";

/// The list's format this crate reads. A list of another format is refused
/// as a whole; a later format means a later release reads it.
pub const FEED_FORMAT: u32 = 1;

/// Where the node looks for the list by default (`[update] url`).
pub const DEFAULT_URL: &str = "https://6529.io/validator/releases.json";

/// The page a holder downloads releases from, when the list names none.
pub const DOWNLOAD_PAGE: &str = "https://6529.io/validator";

/// The largest `releases.json` read or passed on: it must fit one gossip
/// message with its signature. The producer drops the oldest test releases
/// first when the list would grow past it.
pub const MAX_FEED_BYTES: usize = 56 * 1024;

/// The largest `releases.json.sig` read.
pub const MAX_SIG_BYTES: usize = 1024;

/// 6529's release-list key: AWS KMS, alias `alias/6529-validator-releases`,
/// key spec `ECC_SECG_P256K1`, usage `SIGN_VERIFY`, made 2026-11-01. The
/// private key never leaves KMS; only the account's administrators may use
/// it to sign. Uncompressed SEC1: `04 || x || y`.
pub const RELEASES_KEY: [u8; 65] = [
    0x04, 0x39, 0x82, 0x73, 0x93, 0xcf, 0x57, 0xca, 0x2b, 0x10, 0xd9, 0x4e, 0xbe, 0xa4, 0x8f, 0xcb, 0x70, 0xfd, 0x9c,
    0x30, 0x64, 0xc3, 0x69, 0x93, 0xa7, 0x5e, 0x69, 0xe7, 0x16, 0x9b, 0x79, 0x72, 0x2f, 0x36, 0xe0, 0x5b, 0x73, 0x54,
    0xa8, 0xc6, 0x88, 0x33, 0xa7, 0xfa, 0xa6, 0xe4, 0xba, 0xfe, 0xbb, 0xad, 0xc1, 0x8a, 0x13, 0xc1, 0xae, 0x5a, 0xc7,
    0xb8, 0x62, 0x95, 0x3e, 0xef, 0xd1, 0xb6, 0x5f,
];

/// [`RELEASES_KEY`] as an Ethereum-style address: what `releases.json.sig`
/// names in its `key` field.
pub const RELEASES_KEY_ADDRESS: &str = "0xf005F32cb7Ecf25566B8Cf6685394e0cC694B832";

/// The keys a list may be signed with, in this release: 6529's one key.
/// A later release may add a successor before the old key is retired.
#[cfg(not(feature = "test-feed"))]
pub const TRUSTED_KEYS: &[[u8; 65]] = &[RELEASES_KEY];

/// The keys a test-feed build trusts: 6529's, then the test key.
#[cfg(feature = "test-feed")]
pub const TRUSTED_KEYS: &[[u8; 65]] = &[RELEASES_KEY, TEST_FEED_KEY];

/// The keys a list's post-quantum co-signature may be made with, in this
/// release: 6529's ([`PQ_KEYS`]).
#[cfg(not(feature = "test-feed"))]
pub const TRUSTED_PQ_KEYS: &[PqKey<'static>] = PQ_KEYS;

/// The co-signature keys a test-feed build trusts: 6529's, then the test
/// key ([`TEST_FEED_PQ_KEY`]).
#[cfg(feature = "test-feed")]
pub const TRUSTED_PQ_KEYS: &[PqKey<'static>] = &[
    PqKey { algorithm: pq::ML_DSA_87, id: pq::RELEASES_PQ_KEY_ID, public_key: &pq::RELEASES_PQ_KEY },
    PqKey { algorithm: pq::ML_DSA_87, id: TEST_FEED_PQ_KEY_ID, public_key: &TEST_FEED_PQ_KEY },
];

/// The keys a list must be signed with to count: one of `ecdsa` for its
/// signature (`docs/releases-feed.md`, section 3.4) and one of `pq` for
/// its post-quantum co-signature (section 3.5). They travel together, so
/// no check of a list can leave the co-signature out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Trust<'a> {
    /// The signature's keys, uncompressed SEC1 ([`TRUSTED_KEYS`]).
    pub ecdsa: &'a [[u8; 65]],
    /// The co-signature's keys ([`TRUSTED_PQ_KEYS`]).
    pub pq: &'a [PqKey<'a>],
    /// The executable's minimum. Neither a saved record nor a list can lower it.
    first_enforcing: &'a str,
}

impl Trust<'_> {
    /// Whether this build can run an installer of `version`, including
    /// after a restart while recovering an older release.
    pub fn allows_release(self, version: &str) -> bool {
        matches!((Version::parse(version), Version::parse(self.first_enforcing)), (Ok(v), Ok(first)) if v >= first)
    }
}

/// What this release trusts: [`TRUSTED_KEYS`] and [`TRUSTED_PQ_KEYS`].
/// Every check of a list in a running build uses it; tests pass their own.
pub const TRUSTED: Trust<'static> =
    Trust { ecdsa: TRUSTED_KEYS, pq: TRUSTED_PQ_KEYS, first_enforcing: assess::FIRST_ENFORCING_RELEASE };

/// True in a build made with the Cargo feature `test-feed`: a validator for
/// testing automatic updates on real machines with test releases, which
/// trusts [`TEST_FEED_KEY`] beside 6529's key.
pub const TEST_FEED: bool = cfg!(feature = "test-feed");

/// The test release-list key, trusted only by a test-feed build.
/// tools/testfeed signs test lists with its secret, which is kept outside
/// every repository. Uncompressed SEC1: `04 || x || y`.
///
/// packaging/scripts/no_test_feed.py reads these bytes from this file and
/// fails a release folder whose programs hold them.
#[cfg(feature = "test-feed")]
pub const TEST_FEED_KEY: [u8; 65] = [
    0x04, 0xaf, 0x6b, 0x6f, 0x7a, 0x5a, 0x78, 0x2b, 0xa5, 0x16, 0xe8, 0x4a, 0x6b, 0x68, 0x87, 0x8a, 0x81, 0xad, 0x42,
    0xda, 0x20, 0xc3, 0xfa, 0x2c, 0xa4, 0x2b, 0x14, 0xe8, 0x44, 0xb5, 0x03, 0x3e, 0x73, 0xd1, 0xf0, 0xd3, 0x12, 0xfe,
    0x28, 0x1d, 0x70, 0x0a, 0xc1, 0x2c, 0x7a, 0x26, 0x84, 0x94, 0x23, 0xd4, 0x56, 0x97, 0x1e, 0xcd, 0xf0, 0xc2, 0x46,
    0x54, 0xd3, 0x33, 0xe7, 0x10, 0x2b, 0xa9, 0x1c,
];

/// [`TEST_FEED_KEY`] as an Ethereum-style address.
#[cfg(feature = "test-feed")]
pub const TEST_FEED_KEY_ADDRESS: &str = "0xD3D131F027C9784bB078A681be2D567eEf45E6d7";

/// The test key for the post-quantum co-signature, trusted only by a
/// test-feed build: ML-DSA-87 from the key-generation seed `[0x65; 32]`,
/// the key of the co-signature's test vectors (`vectors/pq-cosign.json`).
/// Its seed is public, so its co-signature proves nothing; a test list
/// counts because `TEST_FEED_KEY` signs it. tools/testfeed co-signs
/// test lists with it, and tests use it (the `test-utils` feature). The
/// bytes are in `keys/test-feed-pq.ml-dsa-87.hex`.
///
/// packaging/scripts/no_test_feed.py reads the file this names and fails a
/// release folder whose programs hold its bytes.
#[cfg(any(test, feature = "test-feed", feature = "test-utils"))]
pub const TEST_FEED_PQ_KEY: [u8; pq::ML_DSA_87_PUBLIC_KEY_BYTES] =
    pq::hex_key(include_str!("../keys/test-feed-pq.ml-dsa-87.hex"));

/// [`TEST_FEED_PQ_KEY`]'s id: `0x` and the first 20 bytes of keccak-256 of
/// the key.
#[cfg(any(test, feature = "test-feed", feature = "test-utils"))]
pub const TEST_FEED_PQ_KEY_ID: &str = "0x1424d792f069405597873acf4f2970d2e8812501";

/// The line a test-feed build prints under `validator --version`; the app
/// writes the same text first in its log (`validator_app::TEST_FEED_MARK`).
/// packaging/scripts/no_test_feed.py reads it from this file and fails a
/// release folder whose programs hold it.
#[cfg(feature = "test-feed")]
pub const TEST_FEED_MARK: &str = "6529 validator TEST-FEED build: trusts a test release key; never ship";

/// The line a test-feed build logs when its list comes from a local feed
/// ([`local_feed`]). packaging/scripts/no_test_feed.py reads it from this
/// file and fails a release folder whose programs hold it. The scan shows
/// that the mark is absent; that the code is absent rests on
/// `cfg(feature = "test-feed")` and the validator's compile-time check
/// that no dependency's `test-feed` is on in a release build.
#[cfg(feature = "test-feed")]
pub const LOCAL_FEED_MARK: &str = "6529 validator TEST-FEED local feed: plain http from this computer; never ship";

/// Whether `url` may be the list's address (`[update] url`): `https://`
/// and a host. A test-feed build also takes a local feed
/// ([`local_feed`]); a release build has none, and no other way to fetch
/// a list over plain http.
#[cfg_attr(
    not(feature = "test-feed"),
    doc = r#"

A release build has no local feed at all:

```compile_fail,E0425
let _ = releases::local_feed("http://127.0.0.1:8080/releases.json");
```
"#
)]
pub fn feed_url_ok(url: &str) -> bool {
    #[cfg(feature = "test-feed")]
    if local_feed(url) {
        return true;
    }
    url.strip_prefix("https://").is_some_and(|r| !r.is_empty() && !r.starts_with('/'))
}

/// A test-feed build's local feed: `http://127.0.0.1[:PORT]/PATH` or
/// `http://[::1][:PORT]/PATH`, so a test machine serves its test list and
/// files itself (tools/testfeed/serve.py), with no certificate and no
/// change to the machine's trusted roots. No other host, no user name,
/// and nothing else over plain http.
#[cfg(feature = "test-feed")]
pub fn local_feed(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else { return false };
    let (authority, path) = rest.split_at(rest.find(['/', '?', '#']).unwrap_or(rest.len()));
    let Some(port) = authority.strip_prefix("127.0.0.1").or_else(|| authority.strip_prefix("[::1]")) else {
        return false;
    };
    let port_ok = port.is_empty()
        || port.strip_prefix(':').is_some_and(|d| {
            !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()) && d.parse::<u16>().is_ok_and(|n| n > 0)
        });
    port_ok && path.starts_with('/')
}

/// What is signed: `SHA-256(DOMAIN || 0x00 || releases.json)`. The zero
/// byte ends the domain; JSON never holds one.
pub fn digest(feed: &[u8]) -> [u8; 32] {
    let mut h = sha2::Sha256::new();
    h.update(DOMAIN);
    h.update([0u8]);
    h.update(feed);
    h.finalize().into()
}

/// Lowercase hex of `bytes`, no prefix.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Why a list or its signature was refused, in words a holder can read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Larger than [`MAX_FEED_BYTES`] or [`MAX_SIG_BYTES`].
    TooLarge(&'static str),
    /// Not JSON of the expected shape.
    Malformed(String),
    /// Another format than [`FEED_FORMAT`].
    Format(u32),
    /// The signature names a key this release does not know.
    UnknownKey(String),
    /// The signature does not verify with the key it names.
    BadSignature,
    /// The list breaks a rule of `docs/releases-feed.md`.
    Invalid(String),
    /// The list has no post-quantum co-signature (`docs/releases-feed.md`,
    /// section 3.5), which this release requires.
    NoCoSignature,
    /// The list's co-signature by a key this release trusts doesn't verify.
    /// The keys' ids.
    BadCoSignature(Vec<String>),
    /// The list's co-signature is by no key this release trusts.
    UnknownCoSignatureKey,
    /// The list's co-signature can't be read. Why.
    MalformedCoSignature(String),
}

impl Error {
    /// Whether the list was refused for its post-quantum co-signature
    /// alone: its signature verified with a trusted key and the list keeps
    /// its rules. Releases before this one take and pass on such a list
    /// without checking the co-signature, so a peer that sends one is not
    /// at fault.
    pub fn is_co_signature(&self) -> bool {
        matches!(
            self,
            Error::NoCoSignature
                | Error::BadCoSignature(_)
                | Error::UnknownCoSignatureKey
                | Error::MalformedCoSignature(_)
        )
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::TooLarge(what) => write!(f, "{what} is larger than this release reads"),
            Error::Malformed(m) => write!(f, "not a release list: {m}"),
            Error::Format(n) => write!(f, "a release list of format {n}, which this release cannot read"),
            Error::UnknownKey(k) => write!(f, "signed by {k}, a key this release does not know"),
            Error::BadSignature => f.write_str("its signature is not 6529's"),
            Error::Invalid(m) => write!(f, "the release list breaks its rules: {m}"),
            Error::NoCoSignature => f.write_str("it carries no post-quantum co-signature, which this release requires"),
            Error::BadCoSignature(ids) => {
                write!(f, "its post-quantum co-signature doesn't verify (key {})", ids.join(", "))
            }
            Error::UnknownCoSignatureKey => {
                f.write_str("its post-quantum co-signature is by a key this release doesn't know")
            }
            Error::MalformedCoSignature(why) => write!(f, "its post-quantum co-signature can't be read ({why})"),
        }
    }
}

impl std::error::Error for Error {}

/// A list that verified, with the bytes it came from: what a node keeps and
/// passes on, and the sequence it will not go below.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Held {
    /// The parsed list.
    pub feed: Feed,
    /// `releases.json`, byte for byte as signed.
    pub json: Vec<u8>,
    /// `releases.json.sig`, byte for byte.
    pub sig: Vec<u8>,
}

impl Held {
    /// Verifies `json` and `sig` with `trust`, its co-signature too, and
    /// parses the list ([`verify`]).
    ///
    /// # Errors
    ///
    /// Why the pair was refused.
    pub fn verify(json: &[u8], sig: &[u8], trust: Trust<'_>) -> Result<Self, Error> {
        let feed = verify(json, sig, trust)?;
        Ok(Held { feed, json: json.to_vec(), sig: sig.to_vec() })
    }

    /// Checks both signatures and rejects future lists before they can
    /// raise the saved sequence. `now` is the local time in Unix seconds.
    ///
    /// # Errors
    ///
    /// Why the pair was refused, including a publication time too far ahead.
    pub fn verify_at(json: &[u8], sig: &[u8], trust: Trust<'_>, now: u64) -> Result<Self, Error> {
        let held = Self::verify(json, sig, trust)?;
        if !assess::published_by(&held.feed, now) {
            return Err(Error::Invalid("its publication time is more than five minutes ahead of this computer".into()));
        }
        Ok(held)
    }

    /// The list as one gossip message.
    pub fn envelope(&self) -> Vec<u8> {
        envelope::encode(&self.json, &self.sig)
    }

    /// How `other` compares with this list: the order of their sequences.
    pub fn compare(&self, other: &Held) -> std::cmp::Ordering {
        other.feed.sequence.cmp(&self.feed.sequence)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_built_in_key_is_6529s_kms_key() {
        let address = keys::eip712::address_of_sec1(&RELEASES_KEY).unwrap();
        assert_eq!(address.to_string().to_ascii_lowercase(), RELEASES_KEY_ADDRESS.to_ascii_lowercase());
        assert_eq!(TRUSTED_KEYS[0], RELEASES_KEY);
        #[cfg(not(feature = "test-feed"))]
        assert_eq!(TRUSTED_KEYS, &[RELEASES_KEY]);
        // The co-signature's keys travel with the signature's.
        assert_eq!(
            TRUSTED,
            Trust { ecdsa: TRUSTED_KEYS, pq: TRUSTED_PQ_KEYS, first_enforcing: assess::FIRST_ENFORCING_RELEASE }
        );
        assert!(!TRUSTED.allows_release("0.31.12"));
        assert!(!TRUSTED.allows_release("0.31.13-rc.1"));
        assert!(!TRUSTED.allows_release("unknown"));
        assert!(TRUSTED.allows_release("0.31.13"));
        assert_eq!(TRUSTED_PQ_KEYS[0], PQ_KEYS[0]);
    }

    /// The build every release ships: 6529's keys alone, and nothing that
    /// says test-feed.
    #[cfg(not(feature = "test-feed"))]
    #[test]
    fn a_default_build_trusts_no_test_key() {
        const { assert!(!TEST_FEED) };
        assert_eq!(TRUSTED_KEYS.len(), 1);
        assert_eq!(TRUSTED_PQ_KEYS, PQ_KEYS);
        assert_eq!(TRUSTED.pq.len(), 1);
        assert!(TRUSTED.pq.iter().all(|k| k.id != TEST_FEED_PQ_KEY_ID && k.public_key != TEST_FEED_PQ_KEY.as_slice()));
    }

    /// A release build takes the list over https only: never plain http,
    /// not even from this computer.
    #[cfg(not(feature = "test-feed"))]
    #[test]
    fn a_release_build_takes_no_local_feed() {
        for url in [
            "http://127.0.0.1:8080/releases.json",
            "http://127.0.0.1/releases.json",
            "http://[::1]:8080/releases.json",
            "http://localhost:8080/releases.json",
            "http://6529.io/validator/releases.json",
        ] {
            assert!(!feed_url_ok(url), "{url}");
        }
        assert!(feed_url_ok(DEFAULT_URL));
        assert!(feed_url_ok("https://127.0.0.1:8443/releases.json"), "https, as before");
        assert!(!feed_url_ok("https://") && !feed_url_ok("https:///x") && !feed_url_ok("ftp://h/x"));
    }

    /// A test-feed build also takes plain http from this computer, and from
    /// nowhere else.
    #[cfg(feature = "test-feed")]
    #[test]
    fn a_test_feed_build_takes_a_local_feed_only() {
        for url in [
            "http://127.0.0.1:8080/releases.json",
            "http://127.0.0.1/releases.json",
            "http://127.0.0.1:65535/feed/releases.json",
            "http://[::1]:8080/releases.json",
            "http://[::1]/download/0.1.0-rc.15/x.dmg",
        ] {
            assert!(local_feed(url) && feed_url_ok(url), "{url}");
        }
        for url in [
            "http://6529.io/validator/releases.json",
            "http://localhost:8080/releases.json",
            "http://192.0.2.1:8080/releases.json",
            "http://127.0.0.10:8080/releases.json",
            "http://127.0.0.1.example.com/releases.json",
            "http://user@127.0.0.1:8080/releases.json",
            "http://127.0.0.1@example.com/releases.json",
            "http://127.0.0.1:0/releases.json",
            "http://127.0.0.1:65536/releases.json",
            "http://127.0.0.1:/releases.json",
            "http://127.0.0.1:80x/releases.json",
            "http://127.0.0.1",
            "http://127.0.0.1?x",
            "http://[::2]:8080/releases.json",
            "HTTP://127.0.0.1:8080/releases.json",
            "https://127.0.0.1:8443/releases.json",
        ] {
            assert!(!local_feed(url), "{url}");
        }
        assert!(!feed_url_ok("http://6529.io/validator/releases.json"));
        assert!(feed_url_ok("https://127.0.0.1:8443/releases.json") && feed_url_ok(DEFAULT_URL));
        assert!(LOCAL_FEED_MARK.is_ascii() && !LOCAL_FEED_MARK.contains('\n'));
        assert!(LOCAL_FEED_MARK.contains("TEST-FEED") && LOCAL_FEED_MARK.contains("never ship"));
        assert_ne!(LOCAL_FEED_MARK, TEST_FEED_MARK);
    }

    #[cfg(feature = "test-feed")]
    #[test]
    fn a_test_feed_build_trusts_the_test_key_and_says_so() {
        const { assert!(TEST_FEED) };
        assert_eq!(TRUSTED_KEYS, &[RELEASES_KEY, TEST_FEED_KEY]);
        // The test co-signature key beside 6529's, so tools/testfeed's
        // lists count.
        assert_eq!(TRUSTED_PQ_KEYS.len(), 2);
        assert_eq!(TRUSTED_PQ_KEYS[0], PQ_KEYS[0]);
        assert_eq!(
            (TRUSTED_PQ_KEYS[1].id, TRUSTED_PQ_KEYS[1].public_key),
            (TEST_FEED_PQ_KEY_ID, TEST_FEED_PQ_KEY.as_slice())
        );
        let address = keys::eip712::address_of_sec1(&TEST_FEED_KEY).unwrap();
        assert_eq!(address.to_string().to_ascii_lowercase(), TEST_FEED_KEY_ADDRESS.to_ascii_lowercase());
        assert_ne!(TEST_FEED_KEY, RELEASES_KEY);
        // One plain ASCII line, so a byte search finds it in any program.
        assert!(TEST_FEED_MARK.is_ascii() && !TEST_FEED_MARK.contains('\n'));
        assert!(TEST_FEED_MARK.contains("TEST-FEED") && TEST_FEED_MARK.contains("never ship"));
    }

    #[test]
    fn the_digest_is_domain_separated() {
        let d = digest(b"{}");
        let mut plain = sha2::Sha256::new();
        plain.update(b"{}");
        let plain: [u8; 32] = plain.finalize().into();
        assert_ne!(d, plain);
        // The known value, as the ops script computes it with Python's
        // hashlib: sha256(b"6529 Validator releases v1\x00{}").
        assert_eq!(hex(&d), "517528c0e58f1bb7c8c5533a869aeb048d4edb5416279861cba714c0dd5b988a");
        assert_ne!(digest(b"{} "), d);
    }
}
