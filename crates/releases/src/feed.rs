//! `releases.json` (`docs/releases-feed.md`, "The list").
//!
//! Fields a reader does not know are ignored, so a later list can add some
//! and still be read by this release; a change that older readers must not
//! misread raises [`crate::FEED_FORMAT`] instead. Every rule below is
//! checked by [`Feed::parse`]: a list that breaks one is refused whole.

use crate::content::ContentPointers;
use crate::version::Version;
use crate::{time, Error, MAX_FEED_BYTES};
use serde::{Deserialize, Serialize};

/// Releases in one list, at most.
pub const MAX_RELEASES: usize = 256;
/// Files of one release, at most.
pub const MAX_FILES: usize = 64;
/// Characters of a release's notes, at most.
pub const MAX_NOTES: usize = 1000;
/// Characters of a reason (urgent, unsafe, deadline), at most.
pub const MAX_REASON: usize = 300;

/// The `normal` severity: the quiet notice.
pub const NORMAL: &str = "normal";
/// The `urgent` severity: a red banner on every page and an AL1 alert.
pub const URGENT: &str = "urgent";
/// The test channel: every release below 1.0, the 0.1.0 candidates and the
/// plain numbers from 0.27.0.
pub const TEST: &str = "test";
/// The stable channel.
pub const STABLE: &str = "stable";

/// The whole list.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Feed {
    /// [`crate::FEED_FORMAT`].
    pub format: u32,
    /// Grows by at least one with every list 6529 signs. A node never takes
    /// a list with a lower sequence than the one it holds.
    pub sequence: u64,
    /// When this list was signed, `YYYY-MM-DDTHH:MM:SSZ`.
    pub published: String,
    /// The page the releases are downloaded from (`https://`); absent:
    /// [`crate::DOWNLOAD_PAGE`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub download_page: Option<String>,
    /// The oldest version still supported. A build below it must move to a
    /// newer release before [`Feed::deadline`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_supported: Option<String>,
    /// When versions below [`Feed::min_supported`] stop being fit to run,
    /// `YYYY-MM-DDTHH:MM:SSZ`, such as `2026-12-15T00:00:00Z`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<String>,
    /// Why, in a sentence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_reason: Option<String>,
    /// Versions known to be unsafe to run, with the reason. 0.1 warns; what
    /// else it should do is the owner's open decision (see the node's
    /// `UNSAFE_RELEASE` alert). 6529.io's frozen cloud-init-v1.sh reads each
    /// entry's `version` and installs nothing when the newest is listed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsafe_versions: Vec<UnsafeVersion>,
    /// History checkpoints newer than the one a release carries (D156), in
    /// its text form (`cycle:cutoff number:historyRoot:historyCount:
    /// cycleRoot:rosterRoot`, `node_api::release::HistoryCheckpoint`). A
    /// joining validator on mainnet checks the network's history against
    /// them too. A line a node cannot read is ignored by it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub checkpoints: Vec<String>,
    /// A light-client checkpoint newer than the one a release carries: a
    /// fresh install starts its light client from the newer of the two, so
    /// it can start after the built-in one's weak-subjectivity period ends
    /// (about 15.7 days after it). Made the way the built-in one is
    /// (packaging/scripts/beacon_checkpoint.py feed: two beacon servers
    /// agree on it), and a beacon server confirms it when it is used. It
    /// installs nothing and pauses nothing (D155).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beacon_checkpoint: Option<BeaconCheckpoint>,
    /// The 6529 chain's backup duty (P61 8.2 from rule version 4): `false`
    /// tells every node that reads this list to make no backup blocks, the
    /// no-go after a release is out that forks nothing. Validity, the boost
    /// and the voter don't change. Absent: on, as every list before it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backup_duty: Option<bool>,
    /// The 6529 chain's rule versions and the UTC day each starts, chain by
    /// chain: from that day's first slot a release from 0.31.1 on that
    /// can't run the rule version stops following that chain and signs
    /// nothing on it until it is updated (`docs/releases-feed.md` 2.5).
    /// Absent, as in every list before it: no word on any chain, so no
    /// such stop starts. Older releases ignore it. A field that doesn't
    /// read, or breaks one of its rules, is read as absent by
    /// [`Feed::parse`], and the rest of the list counts as ever, its
    /// urgent releases and unsafe versions among them ([`rule_starts_error`]
    /// says why); [`Feed::check`] refuses it, for the list's makers.
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "rule_starts_or_none")]
    pub rule_starts: Vec<RuleStart>,
    /// Where the picture map and the block list are (`docs/releases-feed.md`
    /// 2.8, [`crate::content`]): each as its parts, raw IPFS blocks a node
    /// fetches through its own gateways. Absent, as in every list before
    /// it: the node keeps what it holds. Older releases ignore it. A field
    /// that doesn't read, or breaks one of its rules, is read as absent by
    /// [`Feed::parse`], and the rest of the list counts as ever
    /// ([`content_error`] says why); [`Feed::check`] refuses it, for the
    /// list's makers. 6529 writes it only in a list it signs for a release.
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "content_or_none")]
    pub content: Option<ContentPointers>,
    /// Every release, newest first. 6529.io's frozen cloud-init-v1.sh takes
    /// the first as the newest, with its `version` and `files`.
    pub releases: Vec<Release>,
}

/// Rule starts in one list, at most.
pub const MAX_RULE_STARTS: usize = 64;

/// One rule version of one 6529 chain, and the UTC day it starts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleStart {
    /// The chain's networkId, `0x` and 64 lowercase hex digits: its
    /// genesis's, as `crates/chain-node/release/schedule.json` names it.
    pub chain: String,
    /// The rule version, 2 or more (rule version 1 is the genesis's).
    pub rule_version: u32,
    /// The UTC day it starts, `YYYY-MM-DD`: the day a release's schedule
    /// gives its entry.
    pub day: String,
}

/// A finalized beacon block root at an epoch boundary, and its slot.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BeaconCheckpoint {
    /// `0x` and 64 lowercase hex digits.
    pub root: String,
    /// Its slot, a multiple of 32 (the first slot of its epoch).
    pub slot: u64,
}

impl BeaconCheckpoint {
    /// The root's 32 bytes (checked by [`Feed::parse`]).
    pub fn root_bytes(&self) -> Option<[u8; 32]> {
        hex32(&self.root)
    }
}

/// One release.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Release {
    /// `0.1.0-rc.5`, `0.1.1`.
    pub version: String,
    /// [`TEST`] or [`STABLE`]. A build on the test channel hears of both;
    /// a stable build only of stable releases. A release on a channel this
    /// build does not know is never offered to it.
    pub channel: String,
    /// [`NORMAL`] or [`URGENT`]; absent: normal. A value this build does not
    /// know reads as urgent, so a later, stronger word is never played down.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Why it is urgent, in a sentence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The day it was released, `YYYY-MM-DD`.
    pub date: String,
    /// The full commit it was built from (40 hex digits).
    pub commit: String,
    /// `softwareId`: keccak-256 of the release's `release.json` (P53 §7.5),
    /// `0x` and 64 hex digits. A running release build finds itself in the
    /// list by it, whatever version number its binary carries.
    pub software_id: String,
    /// What changed, in plain text, a few sentences.
    pub notes: String,
    /// The full notes (`https://`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes_url: Option<String>,
    /// The release's files, as `SHA256SUMS` lists them.
    pub files: Vec<ReleaseFile>,
}

/// One file of a release. 6529.io's frozen cloud-init-v1.sh picks the .deb
/// by `name` and checks it against `sha256`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseFile {
    /// Its name, no folders.
    pub name: String,
    /// Bytes.
    pub size: u64,
    /// SHA-256, 64 lowercase hex digits.
    pub sha256: String,
}

/// A version not to run.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsafeVersion {
    /// The version, exactly as a release in the list names it.
    pub version: String,
    /// Why, in a sentence.
    pub reason: String,
}

impl Release {
    /// The parsed version (checked by [`Feed::parse`]).
    pub fn version(&self) -> Version {
        Version::parse(&self.version).unwrap_or_else(|_| Version::parse("0.0.0").expect("a version"))
    }

    /// Urgent: [`URGENT`], or a severity this build does not know.
    pub fn is_urgent(&self) -> bool {
        self.severity.as_deref().is_some_and(|s| s != NORMAL)
    }

    /// The software ID's 32 bytes (checked by [`Feed::parse`]).
    pub fn software_id(&self) -> Option<[u8; 32]> {
        hex32(&self.software_id)
    }
}

/// `0x` and 64 hex digits.
pub fn hex32(s: &str) -> Option<[u8; 32]> {
    let h = s.strip_prefix("0x")?;
    if h.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

pub(crate) fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `rule_starts`' rules: at most [`MAX_RULE_STARTS`]; each chain a
/// networkId in lowercase hex, each rule version 2 or more, each day a date
/// from 1970 on; and, chain by chain in the list's order, each entry a later
/// rule version on a later day than the one before.
fn check_rule_starts(starts: &[RuleStart]) -> Result<(), Error> {
    let bad = |m: String| Err(Error::Invalid(format!("rule_starts: {m}")));
    if starts.len() > MAX_RULE_STARTS {
        return bad(format!("more than {MAX_RULE_STARTS}"));
    }
    let mut last: Vec<(&str, u32, i64)> = Vec::new();
    for r in starts {
        if hex32(&r.chain).is_none() || !is_hex(&r.chain[2..], 64) {
            return bad(format!("chain {:?} is 0x and 64 lowercase hex digits", r.chain));
        }
        if r.rule_version < 2 {
            return bad(format!("rule version {} is 2 or more", r.rule_version));
        }
        let Some(day) = time::parse_date(&r.day).filter(|d| u32::try_from(*d).is_ok()) else {
            return bad(format!("day {:?} is YYYY-MM-DD, from 1970 on", r.day));
        };
        match last.iter_mut().find(|(c, _, _)| *c == r.chain.as_str()) {
            Some((_, v, d)) if r.rule_version <= *v || day <= *d => {
                return bad(format!(
                    "rule version {} on {}: each chain's entries go up in rule version and in day",
                    r.rule_version, r.day
                ));
            }
            Some(prev) => *prev = (prev.0, r.rule_version, day),
            None => last.push((r.chain.as_str(), r.rule_version, day)),
        }
    }
    Ok(())
}

/// `rule_starts` as [`Feed::parse`] reads it: any value that isn't a list
/// of rule starts reads as none, so the field never costs a node the rest
/// of the list.
fn rule_starts_or_none<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<RuleStart>, D::Error> {
    let v = serde_json::Value::deserialize(d)?;
    Ok(serde_json::from_value(v).unwrap_or_default())
}

/// Why the list `json` carries a `rule_starts` that [`Feed::parse`] reads
/// as none: it doesn't read as a list of rule starts, or it breaks a rule
/// of [`Feed::check`]. `None` when it has no such field, the field reads,
/// or `json` isn't a list. A node logs it; the makers' check refuses it.
pub fn rule_starts_error(json: &[u8]) -> Option<String> {
    let head: serde_json::Value = serde_json::from_slice(json).ok()?;
    let field = head.get("rule_starts")?;
    let starts: Vec<RuleStart> = match serde_json::from_value(field.clone()) {
        Ok(s) => s,
        Err(e) => return Some(format!("rule_starts isn't a list of {{chain, rule_version, day}}: {e}")),
    };
    check_rule_starts(&starts).err().map(|e| match e {
        Error::Invalid(m) => m,
        e => e.to_string(),
    })
}

/// `content` as [`Feed::parse`] reads it: any value that doesn't read as
/// the pointers reads as absent, so the field never costs a node the rest
/// of the list.
fn content_or_none<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<ContentPointers>, D::Error> {
    let v = serde_json::Value::deserialize(d)?;
    Ok(serde_json::from_value(v).ok())
}

/// Why the list `json` carries a `content` that [`Feed::parse`] reads as
/// absent: it doesn't read as the pointers, or it breaks one of their rules
/// ([`ContentPointers::check`]). `None` when it has no such field, the
/// field reads, or `json` isn't a list. A node logs it; the makers' check
/// refuses it.
pub fn content_error(json: &[u8]) -> Option<String> {
    let head: serde_json::Value = serde_json::from_slice(json).ok()?;
    let field = head.get("content")?;
    let pointers: ContentPointers = match serde_json::from_value(field.clone()) {
        Ok(p) => p,
        Err(e) => return Some(format!("content isn't {{pictures, block_list}}, each {{bytes, sha256, parts}}: {e}")),
    };
    pointers.check().err().map(|e| format!("content: {e}"))
}

/// Plain text a page or a terminal can show as it is: no control
/// characters but line breaks (`multiline`), at most `max` characters.
fn plain(s: &str, max: usize, multiline: bool) -> bool {
    s.chars().count() <= max && s.chars().all(|c| !c.is_control() || (multiline && c == '\n'))
}

fn https(s: &str) -> bool {
    s.len() <= 512
        && s.strip_prefix("https://").is_some_and(|r| !r.is_empty() && !r.starts_with('/'))
        && plain(s, 512, false)
        && !s.contains(char::is_whitespace)
}

impl Feed {
    /// Parses `releases.json` and checks every rule.
    ///
    /// # Errors
    ///
    /// The first rule it breaks.
    pub fn parse(json: &[u8]) -> Result<Self, Error> {
        if json.len() > MAX_FEED_BYTES {
            return Err(Error::TooLarge("releases.json"));
        }
        // The format first, so a later list reads as "a later format", not
        // as malformed.
        let head: serde_json::Value = serde_json::from_slice(json).map_err(|e| Error::Malformed(e.to_string()))?;
        match head.get("format").and_then(serde_json::Value::as_u64) {
            Some(f) if f == u64::from(crate::FEED_FORMAT) => {}
            Some(f) => return Err(Error::Format(u32::try_from(f).unwrap_or(u32::MAX))),
            None => return Err(Error::Malformed("no format".into())),
        }
        let mut feed: Feed = serde_json::from_value(head).map_err(|e| Error::Malformed(e.to_string()))?;
        // Rule starts that break a rule are read as none: a node keeps the
        // rest of the list, its urgent releases and unsafe versions among
        // them, rather than refuse it whole for a field it can do without.
        if check_rule_starts(&feed.rule_starts).is_err() {
            feed.rule_starts.clear();
        }
        // The same for the content pointers: a node goes on with the map and
        // the block list it holds.
        if feed.content.as_ref().is_some_and(|c| c.check().is_err()) {
            feed.content = None;
        }
        feed.check()?;
        Ok(feed)
    }

    /// The rules of `docs/releases-feed.md`.
    ///
    /// # Errors
    ///
    /// The first rule broken.
    pub fn check(&self) -> Result<(), Error> {
        let bad = |m: String| Err(Error::Invalid(m));
        if self.sequence == 0 {
            return bad("sequence starts at 1".into());
        }
        if time::parse_utc(&self.published).is_none() {
            return bad(format!("published {:?} is not YYYY-MM-DDTHH:MM:SSZ", self.published));
        }
        if let Some(p) = &self.download_page {
            if !https(p) {
                return bad("download_page is not an https:// address".into());
            }
        }
        if let Some(m) = &self.min_supported {
            Version::parse(m).map_err(|e| Error::Invalid(format!("min_supported: {e}")))?;
        }
        match (&self.deadline, &self.min_supported) {
            (Some(d), Some(_)) if time::parse_utc(d).is_some() => {}
            (Some(d), Some(_)) => return bad(format!("deadline {d:?} is not YYYY-MM-DDTHH:MM:SSZ")),
            (Some(_), None) => return bad("a deadline needs min_supported".into()),
            (None, _) => {}
        }
        if let Some(r) = &self.deadline_reason {
            if !plain(r, MAX_REASON, false) {
                return bad("deadline_reason: one line of at most 300 characters".into());
            }
        }
        if let Some(c) = &self.beacon_checkpoint {
            if c.root_bytes().is_none() || !is_hex(&c.root[2..], 64) {
                return bad("beacon_checkpoint.root is 0x and 64 lowercase hex digits".into());
            }
            if c.slot == 0 || c.slot % 32 != 0 {
                return bad(format!("beacon_checkpoint.slot {} is not the first slot of an epoch", c.slot));
            }
        }
        if self.releases.len() > MAX_RELEASES {
            return bad(format!("more than {MAX_RELEASES} releases"));
        }
        let mut seen: Vec<Version> = Vec::new();
        let mut ids: Vec<&str> = Vec::new();
        for r in &self.releases {
            let what = |m: &str| Error::Invalid(format!("release {:?}: {m}", r.version));
            let v = Version::parse(&r.version).map_err(Error::Invalid)?;
            if seen.contains(&v) {
                return Err(what("listed twice"));
            }
            if seen.last().is_some_and(|prev| *prev < v) {
                return Err(what("releases are listed newest first"));
            }
            seen.push(v);
            if r.channel.is_empty() || r.channel.len() > 16 || !r.channel.bytes().all(|b| b.is_ascii_lowercase()) {
                return Err(what("channel is a short lowercase word (test, stable)"));
            }
            if let Some(s) = &r.severity {
                if s.is_empty() || s.len() > 16 || !s.bytes().all(|b| b.is_ascii_lowercase()) {
                    return Err(what("severity is a short lowercase word (normal, urgent)"));
                }
            }
            if let Some(reason) = &r.reason {
                if !plain(reason, MAX_REASON, false) {
                    return Err(what("reason: one line of at most 300 characters"));
                }
            }
            if time::parse_date(&r.date).is_none() {
                return Err(what("date is YYYY-MM-DD"));
            }
            if !is_hex(&r.commit, 40) {
                return Err(what("commit is 40 lowercase hex digits"));
            }
            if r.software_id().is_none() || !is_hex(&r.software_id[2..], 64) {
                return Err(what("software_id is 0x and 64 lowercase hex digits"));
            }
            if ids.contains(&r.software_id.as_str()) {
                return Err(what("its software_id is another release's"));
            }
            ids.push(&r.software_id);
            if r.notes.trim().is_empty() || !plain(&r.notes, MAX_NOTES, true) {
                return Err(what("notes: plain text, at most 1,000 characters"));
            }
            if r.notes_url.as_deref().is_some_and(|u| !https(u)) {
                return Err(what("notes_url is not an https:// address"));
            }
            if r.files.is_empty() || r.files.len() > MAX_FILES {
                return Err(what("1 to 64 files"));
            }
            let mut names: Vec<&str> = Vec::new();
            for f in &r.files {
                let ok_name = !f.name.is_empty()
                    && f.name.len() <= 128
                    && !f.name.starts_with('.')
                    && f.name.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b));
                if !ok_name {
                    return Err(what(&format!("file name {:?}", f.name)));
                }
                if names.contains(&f.name.as_str()) {
                    return Err(what(&format!("{} is listed twice", f.name)));
                }
                names.push(&f.name);
                if !is_hex(&f.sha256, 64) {
                    return Err(what(&format!("{}: sha256 is 64 lowercase hex digits", f.name)));
                }
            }
        }
        for u in &self.unsafe_versions {
            Version::parse(&u.version).map_err(|e| Error::Invalid(format!("unsafe_versions: {e}")))?;
            if u.reason.trim().is_empty() || !plain(&u.reason, MAX_REASON, false) {
                return bad(format!("unsafe_versions {}: a reason of one line, at most 300 characters", u.version));
            }
        }
        if let Some(c) = &self.content {
            c.check().map_err(|e| Error::Invalid(format!("content: {e}")))?;
        }
        check_rule_starts(&self.rule_starts)
    }

    /// The rule starts the list gives the chain of networkId `chain`: each
    /// rule version with its UTC day, in days since 1970-01-01, in the
    /// list's order. Empty when it names none for that chain. (Checked by
    /// [`Feed::parse`]; an entry that wouldn't read is left out.)
    pub fn rule_starts_of(&self, chain: &[u8; 32]) -> Vec<(u32, u32)> {
        self.rule_starts
            .iter()
            .filter(|r| hex32(&r.chain).as_ref() == Some(chain))
            .filter_map(|r| Some((r.rule_version, u32::try_from(time::parse_date(&r.day)?).ok()?)))
            .collect()
    }

    /// The canonical bytes 6529 signs: JSON with no space between tokens,
    /// object keys in the order of this crate's types, strings escaped only
    /// where JSON requires it, and a final line break. The producer writes
    /// exactly these bytes; a reader verifies whatever bytes it was given
    /// and never re-encodes them.
    pub fn canonical(&self) -> Vec<u8> {
        let mut out = serde_json::to_vec(self).unwrap_or_default();
        out.push(b'\n');
        out
    }

    /// The deadline as Unix seconds.
    pub fn deadline_unix(&self) -> Option<u64> {
        self.deadline.as_deref().and_then(time::parse_utc)
    }

    /// The download page.
    pub fn download_page(&self) -> &str {
        self.download_page.as_deref().unwrap_or(crate::DOWNLOAD_PAGE)
    }

    /// Whether the list leaves the chain's backup duty on (P61 8.2): only
    /// an explicit `backup_duty: false` turns it off.
    pub fn backup_duty(&self) -> bool {
        self.backup_duty != Some(false)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A list like 6529's first: rc.5 on the test channel, the fork horizon
    /// as the deadline.
    pub fn sample() -> Feed {
        Feed {
            format: 1,
            sequence: 1,
            published: "2026-11-02T12:00:00Z".into(),
            download_page: Some("https://6529.io/validator".into()),
            min_supported: Some("0.1.1".into()),
            deadline: Some("2026-12-01T00:00:00Z".into()),
            deadline_reason: Some("0.1.0 can't read Ethereum's blocks after its December upgrade.".into()),
            unsafe_versions: vec![],
            checkpoints: vec![],
            beacon_checkpoint: None,
            backup_duty: None,
            rule_starts: vec![],
            content: None,
            releases: vec![release("0.1.0-rc.5", TEST, 5)],
        }
    }

    /// A chain's networkId as the list writes it, `n` in every byte.
    fn chain(n: u8) -> String {
        format!("0x{}", crate::hex(&[n; 32]))
    }

    fn start(chain_n: u8, rule_version: u32, day: &str) -> RuleStart {
        RuleStart { chain: chain(chain_n), rule_version, day: day.into() }
    }

    /// `n` rule starts of chain 1, rule versions 2 up, a day apart from
    /// 2027-01-01.
    fn rule_starts_up(n: usize) -> Vec<RuleStart> {
        (0..n as u64)
            .map(|i| RuleStart {
                chain: chain(1),
                rule_version: 2 + i as u32,
                day: crate::time::format_utc(1_798_761_600 + 86_400 * i)[..10].to_string(),
            })
            .collect()
    }

    /// The rule starts (0.31.1): absent, as in every list before it, they
    /// leave the canonical bytes as they were and name nothing; given, they
    /// are signed with the list, between `backup_duty` and `releases`, and
    /// each chain reads only its own entries, days since 1970-01-01. The
    /// mutant "every chain's entries", a reader that ignores `chain`, gives
    /// chain 2 the entry of chain 1 and fails here.
    #[test]
    fn a_list_starts_rule_versions_chain_by_chain() {
        let f = sample();
        assert!(!String::from_utf8(f.canonical()).unwrap().contains("rule_starts"));
        assert!(f.rule_starts_of(&[1; 32]).is_empty());
        let mut with = sample();
        with.rule_starts = vec![start(1, 6, "2026-11-30"), start(2, 2, "2026-12-03"), start(1, 7, "2026-12-01")];
        let text = String::from_utf8(with.canonical()).unwrap();
        let at = |k: &str| text.find(k).unwrap();
        assert!(at("\"rule_starts\":[{\"chain\":") < at("\"releases\":"), "{text}");
        assert!(text.contains("\"rule_version\":6,\"day\":\"2026-11-30\""), "{text}");
        let back = Feed::parse(text.as_bytes()).unwrap();
        assert_eq!(back, with);
        assert_eq!(back.rule_starts_of(&[1; 32]), vec![(6, 20_787), (7, 20_788)]);
        assert_eq!(back.rule_starts_of(&[2; 32]), vec![(2, 20_790)]);
        assert!(back.rule_starts_of(&[3; 32]).is_empty());
    }

    /// The backup duty's switch (P61 8.2): absent, as in every list before
    /// it, reads as on and leaves the canonical bytes as they were; false
    /// turns it off and is signed with the list; true is on.
    #[test]
    fn a_list_turns_the_backup_duty_off_only_by_saying_so() {
        let f = sample();
        assert!(f.backup_duty());
        let bytes = f.canonical();
        assert!(!String::from_utf8(bytes.clone()).unwrap().contains("backup_duty"));
        let mut off = f.clone();
        off.backup_duty = Some(false);
        let text = String::from_utf8(off.canonical()).unwrap();
        assert!(text.contains("\"backup_duty\":false"), "{text}");
        let back = Feed::parse(text.as_bytes()).unwrap();
        assert_eq!((back.backup_duty, back.backup_duty()), (Some(false), false));
        let on = Feed { backup_duty: Some(true), ..f.clone() };
        assert!(on.backup_duty());
        // An older list's bytes, with no such field, read as on.
        assert_eq!(Feed::parse(&bytes).unwrap().backup_duty, None);
    }

    pub fn release(version: &str, channel: &str, n: u8) -> Release {
        Release {
            version: version.into(),
            channel: channel.into(),
            severity: None,
            reason: None,
            date: "2026-11-02".into(),
            commit: "a10aa4e53aa578d58335ba89d258bedd46b5c81f".into(),
            software_id: format!("0x{}", crate::hex(&[n; 32])),
            notes: "Faster joining over Tor.\nThe update check.".into(),
            notes_url: Some(format!("https://6529.io/validator/releases#{version}")),
            files: vec![ReleaseFile {
                name: format!("6529-Validator-{version}-x64.msi"),
                size: 30_000_000,
                sha256: crate::hex(&[n.wrapping_add(1); 32]),
            }],
        }
    }

    #[test]
    fn a_list_round_trips_through_its_canonical_bytes() {
        let f = sample();
        let bytes = f.canonical();
        assert!(bytes.ends_with(b"}\n"));
        assert_eq!(Feed::parse(&bytes).unwrap(), f);
        // Keys in the types' order, compact.
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.starts_with("{\"format\":1,\"sequence\":1,\"published\":\"2026-11-02T12:00:00Z\","), "{text}");
        assert!(!text.contains("unsafe_versions"), "an empty list is left out");
        assert!(!text.contains("checkpoints"), "an empty list is left out");
    }

    /// B8: the list may carry a light-client checkpoint newer than a
    /// release's own; a list without one (every one before rc.7) reads as
    /// none, and one that is not a root at an epoch's first slot is refused.
    #[test]
    fn a_list_carries_a_beacon_checkpoint() {
        let mut f = sample();
        let root = format!("0x{}", "ab".repeat(32));
        f.beacon_checkpoint = Some(BeaconCheckpoint { root: root.clone(), slot: 15_650_016 });
        let bytes = f.canonical();
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.contains(&format!("\"beacon_checkpoint\":{{\"root\":\"{root}\",\"slot\":15650016}}")), "{text}");
        let back = Feed::parse(&bytes).unwrap();
        assert_eq!(back.beacon_checkpoint.as_ref().unwrap().root_bytes(), Some([0xab; 32]));
        assert_eq!(Feed::parse(&sample().canonical()).unwrap().beacon_checkpoint, None);
        assert!(!String::from_utf8(sample().canonical()).unwrap().contains("beacon_checkpoint"));
        for (root, slot) in [
            (root.clone(), 15_650_017),
            (root.clone(), 0),
            (root.to_uppercase().replace("0X", "0x"), 15_650_016),
            ("0x12".to_string(), 15_650_016),
            (root.replace("0x", ""), 15_650_016),
        ] {
            let mut bad = sample();
            bad.beacon_checkpoint = Some(BeaconCheckpoint { root, slot });
            assert!(matches!(Feed::parse(&bad.canonical()), Err(Error::Invalid(_))), "{:?}", bad.beacon_checkpoint);
        }
    }

    /// D156: the list may carry history checkpoints newer than a release's
    /// own; a list without them (every one before D156) reads as none.
    #[test]
    fn a_list_carries_history_checkpoints() {
        let mut f = sample();
        let cp = format!("20760:26330000:0x{}:418000:0x{}:0x{}", "1".repeat(64), "2".repeat(64), "3".repeat(64));
        f.checkpoints = vec![cp.clone()];
        let bytes = f.canonical();
        assert_eq!(Feed::parse(&bytes).unwrap().checkpoints, vec![cp]);
        let text = String::from_utf8(bytes).unwrap();
        assert!(text.contains("\"checkpoints\":[\"20760:"), "{text}");
        assert!(Feed::parse(&sample().canonical()).unwrap().checkpoints.is_empty());
    }

    #[test]
    fn unknown_fields_are_ignored_and_another_format_is_refused() {
        let mut v: serde_json::Value = serde_json::from_slice(&sample().canonical()).unwrap();
        v["mirrors"] = serde_json::json!(["https://example.org"]);
        v["releases"][0]["signature_bundle"] = serde_json::json!("later");
        assert!(Feed::parse(&serde_json::to_vec(&v).unwrap()).is_ok());
        v["format"] = serde_json::json!(2);
        assert_eq!(Feed::parse(&serde_json::to_vec(&v).unwrap()), Err(Error::Format(2)));
        assert!(matches!(Feed::parse(b"not json"), Err(Error::Malformed(_))));
        assert!(matches!(Feed::parse(&vec![b' '; MAX_FEED_BYTES + 1]), Err(Error::TooLarge(_))));
    }

    #[test]
    fn every_rule_is_checked() {
        type Break = (&'static str, Box<dyn Fn(&mut Feed)>);
        let breaks: Vec<Break> = vec![
            ("sequence 0", Box::new(|f| f.sequence = 0)),
            ("published", Box::new(|f| f.published = "2026-11-02".into())),
            ("download page", Box::new(|f| f.download_page = Some("http://6529.io/validator".into()))),
            ("min_supported", Box::new(|f| f.min_supported = Some("next".into()))),
            ("deadline", Box::new(|f| f.deadline = Some("1 Dec".into()))),
            ("deadline without min", Box::new(|f| f.min_supported = None)),
            (
                "twice",
                Box::new(|f| {
                    let again = f.releases[0].clone();
                    f.releases.push(again);
                }),
            ),
            ("order", Box::new(|f| f.releases.push(release("0.1.1", STABLE, 9)))),
            ("channel", Box::new(|f| f.releases[0].channel = "Test".into())),
            ("severity", Box::new(|f| f.releases[0].severity = Some(String::new()))),
            ("reason", Box::new(|f| f.releases[0].reason = Some("two\nlines".into()))),
            ("date", Box::new(|f| f.releases[0].date = "2 Nov".into())),
            ("commit", Box::new(|f| f.releases[0].commit = "a10aa4e".into())),
            ("software id", Box::new(|f| f.releases[0].software_id = "0x12".into())),
            ("software id case", Box::new(|f| f.releases[0].software_id = format!("0x{}", "AB".repeat(32)))),
            ("notes", Box::new(|f| f.releases[0].notes = "a\u{1b}[31m red".into())),
            ("empty notes", Box::new(|f| f.releases[0].notes = " ".into())),
            ("long notes", Box::new(|f| f.releases[0].notes = "x".repeat(MAX_NOTES + 1))),
            ("notes url", Box::new(|f| f.releases[0].notes_url = Some("javascript:alert(1)".into()))),
            ("no files", Box::new(|f| f.releases[0].files.clear())),
            ("file name", Box::new(|f| f.releases[0].files[0].name = "../x".into())),
            (
                "file twice",
                Box::new(|f| {
                    let again = f.releases[0].files[0].clone();
                    f.releases[0].files.push(again);
                }),
            ),
            ("sha256", Box::new(|f| f.releases[0].files[0].sha256 = "00".into())),
            (
                "unsafe version",
                Box::new(|f| f.unsafe_versions.push(UnsafeVersion { version: "x".into(), reason: "r".into() })),
            ),
            (
                "unsafe reason",
                Box::new(|f| f.unsafe_versions.push(UnsafeVersion { version: "0.1.0".into(), reason: String::new() })),
            ),
        ];
        for (name, b) in breaks {
            let mut f = sample();
            b(&mut f);
            assert!(matches!(Feed::parse(&f.canonical()), Err(Error::Invalid(_))), "{name}");
        }
        let mut two = sample();
        two.releases.insert(0, release("0.1.1", STABLE, 9));
        assert!(Feed::parse(&two.canonical()).is_ok());
    }

    /// A list for its rule starts' sake: the urgent release and the unsafe
    /// version a node must not miss.
    fn with_an_urgent_release() -> Feed {
        let mut f = sample();
        let mut urgent = release("0.1.1", STABLE, 9);
        urgent.severity = Some(URGENT.into());
        urgent.reason = Some("It stops at the rule change.".into());
        f.releases.insert(0, urgent);
        f.unsafe_versions = vec![UnsafeVersion { version: "0.1.0-rc.5".into(), reason: "It signs a fork.".into() }];
        f
    }

    /// `rule_starts`' rules: the makers' check refuses each break, and a
    /// node reads the list with the field as none, the rest of it whole:
    /// the urgent release and the unsafe version still count, and
    /// `rule_starts_error` says why. Each chain's order is its own; up to
    /// the bound is fine. The mutant "a broken rule_starts refuses the
    /// list", Feed::parse refusing it whole, fails here.
    #[test]
    fn a_broken_rule_starts_is_refused_by_the_check_and_read_as_none() {
        type Break = (&'static str, Box<dyn Fn(&mut Feed)>);
        let breaks: Vec<Break> = vec![
            (
                "rule start chain",
                Box::new(|f| f.rule_starts.push(RuleStart { chain: "0x12".into(), ..start(1, 6, "2026-11-30") })),
            ),
            (
                "rule start chain case",
                Box::new(|f| {
                    f.rule_starts.push(RuleStart {
                        chain: chain(0xab).to_uppercase().replace("0X", "0x"),
                        ..start(1, 6, "2026-11-30")
                    })
                }),
            ),
            ("rule version 1", Box::new(|f| f.rule_starts.push(start(1, 1, "2026-11-13")))),
            ("rule start day", Box::new(|f| f.rule_starts.push(start(1, 6, "30 Nov")))),
            ("rule start before 1970", Box::new(|f| f.rule_starts.push(start(1, 6, "1969-12-31")))),
            (
                "rule version twice",
                Box::new(|f| f.rule_starts.extend([start(1, 6, "2026-11-30"), start(1, 6, "2026-12-01")])),
            ),
            (
                "rule versions down",
                Box::new(|f| f.rule_starts.extend([start(1, 7, "2026-11-30"), start(1, 6, "2026-12-01")])),
            ),
            (
                "rule days down",
                Box::new(|f| f.rule_starts.extend([start(1, 6, "2026-12-01"), start(1, 7, "2026-11-30")])),
            ),
            (
                "two rule versions on one day",
                Box::new(|f| f.rule_starts.extend([start(1, 6, "2026-11-30"), start(1, 7, "2026-11-30")])),
            ),
            ("too many rule starts", Box::new(|f| f.rule_starts = rule_starts_up(MAX_RULE_STARTS + 1))),
        ];
        for (name, b) in breaks {
            let mut f = with_an_urgent_release();
            b(&mut f);
            assert!(matches!(f.check(), Err(Error::Invalid(_))), "the makers' check: {name}");
            let bytes = f.canonical();
            let read = Feed::parse(&bytes).unwrap_or_else(|e| panic!("{name}: the list refused whole: {e}"));
            assert!(read.rule_starts.is_empty(), "{name}: read as none");
            assert_eq!(
                (read.releases, read.unsafe_versions),
                (f.releases.clone(), f.unsafe_versions.clone()),
                "{name}"
            );
            assert!(rule_starts_error(&bytes).is_some_and(|e| e.starts_with("rule_starts: ")), "{name}");
        }
        // A field that isn't a list of rule starts at all.
        let text = String::from_utf8(with_an_urgent_release().canonical()).unwrap();
        for field in [
            "\"rule_starts\":7",
            "\"rule_starts\":{\"chain\":1}",
            "\"rule_starts\":[{\"chain\":\"0x11\",\"rule_version\":\"six\",\"day\":\"2026-11-30\"}]",
        ] {
            let bytes = format!("{{{field},{}", &text[1..]).into_bytes();
            let read = Feed::parse(&bytes).unwrap_or_else(|e| panic!("{field}: the list refused whole: {e}"));
            assert!(read.rule_starts.is_empty() && read.releases[0].is_urgent(), "{field}");
            assert_eq!(read.unsafe_versions.len(), 1, "{field}");
            assert!(rule_starts_error(&bytes).is_some_and(|e| e.contains("isn't a list")), "{field}");
        }
        // Good ones read, and say nothing.
        let mut ok = with_an_urgent_release();
        ok.rule_starts = vec![start(1, 6, "2026-11-30"), start(2, 2, "2026-11-01"), start(1, 9, "2026-12-07")];
        assert_eq!(Feed::parse(&ok.canonical()).unwrap(), ok);
        assert_eq!(rule_starts_error(&ok.canonical()), None);
        ok.rule_starts = rule_starts_up(MAX_RULE_STARTS);
        assert_eq!(Feed::parse(&ok.canonical()).unwrap().rule_starts.len(), MAX_RULE_STARTS);
        assert_eq!(rule_starts_error(&sample().canonical()), None, "no field");
    }

    /// A made-up file's pointer: one part.
    fn pointer(file: &[u8]) -> crate::content::ContentPointer {
        use sha2::Digest;
        crate::content::ContentPointer {
            bytes: file.len() as u64,
            sha256: crate::hex(&sha2::Sha256::digest(file)),
            parts: vec![crate::content::cid_text(&crate::content::cid_of(file))],
        }
    }

    /// Both signatures cover the original content, even when a validator
    /// reads it as absent. The urgent release and unsafe version still count.
    #[test]
    fn both_signatures_cover_the_content_even_when_a_node_ignores_it() {
        use crate::sig::tests::{sign_with, test_key, TEST_SECRET};
        use crate::testing::{co_signed, trust};
        let keys = [test_key()];
        let check = |json: &[u8]| crate::Held::verify(json, &sign_with(&TEST_SECRET, json), trust(&keys));
        let mut feed = with_an_urgent_release();
        feed.content =
            Some(ContentPointers { pictures: Some(pointer(b"a map")), block_list: Some(pointer(b"a list\n")) });
        let body = feed.canonical();
        let json = co_signed(&body);
        let (covered, _) = crate::pq::split(&json).unwrap().unwrap();
        assert_eq!(covered, body);
        assert_eq!(check(&json).unwrap().feed, feed);
        assert_eq!(check(&body).unwrap_err(), Error::NoCoSignature);

        // Even a fresh ECDSA signature cannot put another field after the co-signature.
        let text = std::str::from_utf8(&json).unwrap().strip_suffix("}\n").unwrap();
        let misplaced = format!("{text},\"later\":1}}\n");
        assert!(matches!(check(misplaced.as_bytes()), Err(Error::MalformedCoSignature(_))));

        // One bad pointer and one field of the wrong type. Each list verifies
        // with both signatures made over it, and keeps the exact signed bytes.
        feed.content.as_mut().unwrap().pictures.as_mut().unwrap().bytes = 0;
        let mut wrong_type = serde_json::to_value(&feed).unwrap();
        wrong_type["content"] = serde_json::json!(7);
        for broken in [feed.canonical(), serde_json::to_vec(&wrong_type).unwrap()] {
            let signed = co_signed(&broken);
            let held = check(&signed).unwrap();
            assert_eq!(held.feed, with_an_urgent_release());
            assert_eq!(held.json, signed);
            assert!(content_error(&signed).is_some());
            assert_eq!(check(&broken).unwrap_err(), Error::NoCoSignature);
        }

        // A change to the pointers alone needs both signatures again.
        let tampered = String::from_utf8(json.clone()).unwrap().replacen("\"bytes\":5", "\"bytes\":0", 1);
        let sig = sign_with(&TEST_SECRET, &json);
        assert_eq!(crate::verify(tampered.as_bytes(), &sig, trust(&keys)), Err(Error::BadSignature));
        assert!(matches!(check(tampered.as_bytes()), Err(Error::BadCoSignature(_))));
    }

    /// `content`'s rules: the makers' check refuses each break, and a node
    /// reads the list with the field as absent, the rest of it whole: the
    /// urgent release and the unsafe version still count, and
    /// `content_error` says why. The mutant "a broken content refuses the
    /// list", Feed::parse checking it like the rest, fails here.
    #[test]
    fn a_broken_content_is_refused_by_the_check_and_read_as_absent() {
        type Break = (&'static str, Box<dyn Fn(&mut ContentPointers)>);
        let breaks: Vec<Break> = vec![
            ("no bytes", Box::new(|c| c.pictures.as_mut().unwrap().bytes = 0)),
            ("a short sha256", Box::new(|c| c.block_list.as_mut().unwrap().sha256.truncate(10))),
            ("a part too many", Box::new(|c| c.pictures.as_mut().unwrap().parts.push("bafkrei".into()))),
            ("a part that isn't a CID", Box::new(|c| c.block_list.as_mut().unwrap().parts[0] = "Qm".into())),
            ("a block list past 8 MiB", Box::new(|c| c.block_list.as_mut().unwrap().bytes = (8 << 20) + 1)),
        ];
        let good = ContentPointers { pictures: Some(pointer(b"a map")), block_list: Some(pointer(b"a list\n")) };
        for (name, b) in breaks {
            let mut f = with_an_urgent_release();
            let mut c = good.clone();
            b(&mut c);
            f.content = Some(c);
            let refused = matches!(f.check(), Err(Error::Invalid(m)) if m.starts_with("content: "));
            assert!(refused, "the makers' check: {name}");
            let bytes = f.canonical();
            let read = Feed::parse(&bytes).unwrap_or_else(|e| panic!("{name}: the list refused whole: {e}"));
            assert_eq!(read.content, None, "{name}: read as absent");
            assert!(read.releases[0].is_urgent(), "{name}");
            assert_eq!(
                (read.releases, read.unsafe_versions),
                (f.releases.clone(), f.unsafe_versions.clone()),
                "{name}"
            );
            assert!(content_error(&bytes).is_some_and(|e| e.starts_with("content: ")), "{name}");
        }
        // A field that isn't the pointers at all.
        let text = String::from_utf8(with_an_urgent_release().canonical()).unwrap();
        for field in [
            "\"content\":7",
            "\"content\":null",
            "\"content\":[1]",
            "\"content\":{\"pictures\":{\"bytes\":\"many\",\"sha256\":\"\",\"parts\":[]}}",
            "\"content\":{\"block_list\":{\"bytes\":-1,\"sha256\":\"\",\"parts\":[]}}",
        ] {
            let bytes = format!("{{{field},{}", &text[1..]).into_bytes();
            let read = Feed::parse(&bytes).unwrap_or_else(|e| panic!("{field}: the list refused whole: {e}"));
            assert!(read.content.is_none() && read.releases[0].is_urgent(), "{field}");
            assert_eq!(read.unsafe_versions.len(), 1, "{field}");
            assert!(content_error(&bytes).is_some_and(|e| e.contains("isn't {pictures")), "{field}");
        }
        // Good ones read, and say nothing; so does a list without one, or
        // with only one of the two.
        let mut ok = with_an_urgent_release();
        ok.content = Some(good.clone());
        assert_eq!(Feed::parse(&ok.canonical()).unwrap(), ok);
        assert_eq!(content_error(&ok.canonical()), None);
        ok.content = Some(ContentPointers { pictures: None, ..good });
        assert_eq!(Feed::parse(&ok.canonical()).unwrap(), ok);
        assert_eq!(content_error(&sample().canonical()), None, "no field");
        assert_eq!(Feed::parse(&sample().canonical()).unwrap().content, None);
        // A field a later list adds inside it is ignored.
        let later = String::from_utf8(ok.canonical()).unwrap().replace("\"content\":{", "\"content\":{\"later\":1,");
        assert_eq!(Feed::parse(later.as_bytes()).unwrap().content, ok.content);
    }

    #[test]
    fn severities_this_build_does_not_know_read_as_urgent() {
        let mut r = release("0.1.1", STABLE, 1);
        assert!(!r.is_urgent());
        r.severity = Some(NORMAL.into());
        assert!(!r.is_urgent());
        r.severity = Some(URGENT.into());
        assert!(r.is_urgent());
        r.severity = Some("critical".into());
        assert!(r.is_urgent());
    }
}
