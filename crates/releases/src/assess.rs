//! What a running build makes of a list (`docs/releases-feed.md`, "What a
//! validator does with it").
//!
//! **Which build am I.** Every release candidate of 0.1.0 is compiled as
//! `0.1.0`, so the version in the binary cannot tell rc.5 from rc.6. A
//! release build is found in the list by its software ID instead: the
//! keccak-256 of the `release.json` beside it, which the release's entry
//! carries. Its entry gives its real version and channel. A development
//! build, or a release build the list does not name yet, goes by the
//! version compiled in and its channel ([`channel_of`]): the test channel
//! for a test release (a pre-release, or any release below 1.0.0, so the
//! plain numbers from 0.27.0 too), else the stable channel.
//!
//! **What it is offered.** A build on the test channel hears of test and
//! stable releases; a stable build of stable releases only. The newest
//! release offered is the latest; it is newer when its version is above the
//! build's. An urgent release anywhere above the build makes the update
//! urgent, even when a later normal release followed it.

use crate::feed::{Feed, Release, STABLE, TEST};
use crate::version::Version;

/// The running build.
#[derive(Clone, Copy, Debug)]
pub struct Build<'a> {
    /// The software ID of a release build (the release manifest beside the
    /// binary lists it); `None` for a development build.
    pub software_id: Option<[u8; 32]>,
    /// The version compiled in (`0.1.0`).
    pub version: &'a str,
}

/// An urgent release above the build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Urgent {
    /// Its version.
    pub version: String,
    /// Why, as the list says.
    pub reason: Option<String>,
}

/// What a list says to one build.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assessment {
    /// The build's version as the list names it (`0.1.0-rc.5`), or the one
    /// compiled in when the list does not name the build.
    pub current: String,
    /// The list names this build (by its software ID).
    pub listed: bool,
    /// `test` or `stable`: the releases this build hears of besides stable.
    pub channel: String,
    /// The newest release offered to this build.
    pub latest: Option<Release>,
    /// The latest is above this build.
    pub newer: bool,
    /// The newest urgent release above this build.
    pub urgent: Option<Urgent>,
    /// This build's version is listed unsafe: why.
    pub unsafe_reason: Option<String>,
    /// This build is below the list's `min_supported`: the time to have
    /// moved by (Unix seconds).
    pub deadline_unix: Option<u64>,
}

pub use service_sm::update::Verdict;

impl Assessment {
    /// What the list says to this build: Urgent when this build is listed
    /// unsafe or a newer release is urgent, Available when a newer one is
    /// out, else Current ([`Verdict::of`]).
    pub fn verdict(&self) -> Verdict {
        Verdict::of(self.unsafe_reason.is_some(), self.urgent.is_some(), self.newer)
    }
}

/// The oldest release that follows mainnet's chain, from each switch on
/// (the network D168): from cycle day `day`, a release before `release`
/// follows a chain that no longer counts. Go back never goes below the
/// floor of the day. A later switch adds its line:
/// - [`TDH_DAYS_FROM_DAY`]: the 6529 chain takes in TDH days from its
///   switch slot that day (`keys::provisional::TDH_DAYS_FROM_MS`, chain-node
///   `tdh_from`), and a release before rc.21 stops following at the first
///   block that applies one. The floor holds from the day's start, a few
///   hours early, so no update goes back across the switch.
/// - [`TDH_AGREE_FROM_DAY`]: rule version 5 applies TDH days by
///   attestation from that day's 00:00 UTC, and a release before rc.25
///   stops following at its first block.
/// - [Rule 19](RULE_19_FROM_DAY): on Chain 1, 0.31.18 is the first
///   release that follows the chain from slot 110880.
/// - [Rule 20](RULE_20_FROM_DAY): from slot 133920, follow Chain 1
///   with 0.31.21 or later.
/// - [Rule 21](RULE_21_FROM_DAY): from slot 148320, follow Chain 1
///   with 0.31.22 or later.
pub const CHAIN_FLOORS: &[(u32, &str)] = &[
    (keys::provisional::FIRST_SIGNED_DAY_2, "0.1.0-rc.9"),
    (TDH_DAYS_FROM_DAY, "0.1.0-rc.21"),
    (TDH_AGREE_FROM_DAY, "0.1.0-rc.25"),
    (RULE_19_FROM_DAY, "0.31.18"),
    (RULE_20_FROM_DAY, "0.31.21"),
    (RULE_21_FROM_DAY, "0.31.22"),
];

/// The day of the 6529 chain's switch to TDH days.
pub const TDH_DAYS_FROM_DAY: u32 = (keys::provisional::TDH_DAYS_FROM_MS / 86_400_000) as u32;

/// The day rule version 5 activates on mainnet's chain: Tue 24 Nov 2026,
/// whose 00:00 UTC is 1,795,478,400,000 ms (20,781 x 86,400,000). The
/// release lane must confirm at the cut that it equals rule version 5's
/// activation day in the cut's chain schedule (its entry's activation time
/// divided by 86,400,000), and change it here if the entry moved.
pub const TDH_AGREE_FROM_DAY: u32 = 20_781;

/// Chain 1, 22 December 2026 at 00:00 UTC. The updater's tests check
/// this against the rule 19 entry in the carried schedule.
pub const RULE_19_FROM_DAY: u32 = 20_809;

/// Chain 1, 30 December 2026 at 00:00 UTC. The updater checks the
/// switch day against rule 20 in the carried schedule in its tests.
pub const RULE_20_FROM_DAY: u32 = 20_817;

/// Chain 1, 4 January 2027 at 00:00 UTC. The updater tests this
/// against the Rule 21 entry in the carried schedule.
pub const RULE_21_FROM_DAY: u32 = 20_822;

/// The floor of cycle day `day` on mainnet ([`CHAIN_FLOORS`]), if any.
pub fn chain_floor(day: u32) -> Option<&'static str> {
    CHAIN_FLOORS.iter().rev().find(|(from, _)| day >= *from).map(|(_, release)| *release)
}

/// Enforce the chain's minimum for executable files on every network.
/// The validator can write the network setting. It cannot lower this floor.
pub fn meets_chain_floor(version: &str, day: u32) -> bool {
    let Ok(v) = Version::parse(version) else { return false };
    chain_floor(day).is_none_or(|floor| Version::parse(floor).is_ok_and(|min| v >= min))
}

/// Whether Update now may install `version` by itself, by `feed`: never a
/// version the list marks unsafe, nor one below its `min_supported`: such
/// a release is offered only through the download page. The validator's
/// page and the desktop app apply the same rule.
pub fn may_install(feed: &Feed, version: &str) -> bool {
    let Ok(v) = Version::parse(version) else { return false };
    !feed.unsafe_versions.iter().any(|u| Version::parse(&u.version).is_ok_and(|x| x == v))
        && feed.min_supported.as_deref().is_none_or(|m| Version::parse(m).is_ok_and(|m| v >= m))
}

/// The first release that requires both signatures. At the cut, check
/// this against the first enforcing build. Keep it fixed after that.
/// A newer release may go back to that one, never across it.
pub const FIRST_ENFORCING_RELEASE: &str = "0.31.13";

/// How old a list may be for an install or a way back.
pub const LIST_FRESH_DAYS: u64 = 30;

/// The publisher's clock can be up to five minutes ahead of this one.
pub const CLOCK_SKEW: u64 = 300;

/// Whether a signed list is already due at `now` (Unix seconds).
pub fn published_by(feed: &Feed, now: u64) -> bool {
    crate::time::parse_utc(&feed.published).is_some_and(|t| t <= now.saturating_add(CLOCK_SKEW))
}

/// Whether the list is recent enough to install or go back at `now`
/// (Unix seconds). A stale list still keeps its sequence and warnings.
pub fn fresh_for_install(feed: &Feed, now: u64) -> bool {
    published_by(feed, now)
        && crate::time::parse_utc(&feed.published)
            .is_some_and(|published| now.saturating_sub(published) <= LIST_FRESH_DAYS * 86_400)
}

/// Whether a computer running `current` may go back to `version` (the
/// release it ran before its last update), by `feed`: listed, not
/// `current`, not listed unsafe, not below `min_supported`, and, on
/// mainnet, not below the oldest release that follows the chain of `day`
/// ([`chain_floor`]). The validator's page, the updater and the desktop
/// app apply the same rule.
pub fn may_go_back(feed: &Feed, version: &str, current: &str, day: u32, mainnet: bool) -> bool {
    let Ok(v) = Version::parse(version) else { return false };
    let at_least = |floor: &str| Version::parse(floor).is_ok_and(|f| v >= f);
    let Ok(leaving) = Version::parse(current) else { return false };
    let Ok(first) = Version::parse(FIRST_ENFORCING_RELEASE) else { return false };
    v < leaving
        && (leaving < first || v >= first)
        && feed.releases.iter().any(|r| r.version == version)
        && !feed
            .unsafe_versions
            .iter()
            .any(|u| u.version == version || Version::parse(&u.version).is_ok_and(|x| x == v))
        && feed.min_supported.as_deref().is_none_or(at_least)
        && (!mainnet || chain_floor(day).is_none_or(at_least))
}

/// The channel of a build the list doesn't name, by the version compiled
/// in: [`TEST`] for a test release ([`Version::is_test`]: a pre-release,
/// or any release below 1.0.0), else [`STABLE`], as for a version that
/// can't be read. Every release below 1.0 is listed on the test channel,
/// the plain numbers from 0.27.0 too.
pub fn channel_of(version: &str) -> &'static str {
    if Version::parse(version).is_ok_and(|v| v.is_test()) {
        TEST
    } else {
        STABLE
    }
}

/// What `feed` says to `build`.
pub fn assess(feed: &Feed, build: &Build<'_>) -> Assessment {
    let own = build.software_id.and_then(|id| feed.releases.iter().find(|r| r.software_id() == Some(id)));
    let (current, channel, listed) = match own {
        Some(r) => (r.version.clone(), r.channel.clone(), true),
        None => (build.version.to_string(), channel_of(build.version).to_string(), false),
    };
    let cur = Version::parse(&current).ok();
    let above = |r: &Release| cur.as_ref().is_none_or(|c| r.version() > *c);
    let offered: Vec<&Release> = feed.releases.iter().filter(|r| r.channel == STABLE || r.channel == channel).collect();
    let latest = offered.iter().max_by_key(|r| r.version()).map(|r| (*r).clone());
    let newer = latest.as_ref().is_some_and(above);
    let urgent = offered
        .iter()
        .filter(|r| r.is_urgent() && above(r))
        .max_by_key(|r| r.version())
        .map(|r| Urgent { version: r.version.clone(), reason: r.reason.clone() });
    let unsafe_reason = feed
        .unsafe_versions
        .iter()
        .find(|u| Version::parse(&u.version).ok().zip(cur.as_ref()).is_some_and(|(a, b)| a == *b))
        .map(|u| u.reason.clone());
    let below_min = feed.min_supported.as_deref().and_then(|m| Version::parse(m).ok()).zip(cur.as_ref());
    let deadline_unix = below_min.filter(|(min, c)| *c < min).and_then(|_| feed.deadline_unix());
    Assessment { current, listed, channel, latest, newer, urgent, unsafe_reason, deadline_unix }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::feed::tests::{release, sample};
    use crate::feed::{UnsafeVersion, URGENT as URGENT_WORD};

    fn id(n: u8) -> Option<[u8; 32]> {
        Some([n; 32])
    }

    #[test]
    fn a_release_build_finds_itself_by_its_software_id() {
        let mut f = sample();
        f.releases.insert(0, release("0.1.0-rc.6", TEST, 6));
        // rc.5's binary says 0.1.0, as every 0.1.0 candidate does.
        let a = assess(&f, &Build { software_id: id(5), version: "0.1.0" });
        assert_eq!((a.current.as_str(), a.listed, a.channel.as_str()), ("0.1.0-rc.5", true, TEST));
        assert_eq!(a.latest.as_ref().map(|r| r.version.as_str()), Some("0.1.0-rc.6"));
        assert!(a.newer);
        assert_eq!(a.verdict(), Verdict::Available);
        // rc.6 itself is current.
        let b = assess(&f, &Build { software_id: id(6), version: "0.1.0" });
        assert_eq!((b.current.as_str(), b.newer, b.verdict()), ("0.1.0-rc.6", false, Verdict::Current));
        assert_eq!(b.latest.unwrap().version, "0.1.0-rc.6");
    }

    #[test]
    fn a_development_build_from_1_0_hears_of_stable_releases_only() {
        let mut f = sample();
        // 1.0.0 compiled from source: not listed, a stable build; rc.5 is a
        // test release.
        let a = assess(&f, &Build { software_id: None, version: "1.0.0" });
        assert_eq!((a.current.as_str(), a.listed, a.channel.as_str()), ("1.0.0", false, STABLE));
        assert_eq!(a.latest, None, "test releases are not offered to a stable build");
        assert_eq!(a.verdict(), Verdict::Current);
        f.releases.insert(0, release("1.0.1", STABLE, 7));
        let b = assess(&f, &Build { software_id: None, version: "1.0.0" });
        assert!(b.newer);
        assert_eq!(b.latest.unwrap().version, "1.0.1");
        // An unknown software ID is a development build too.
        let c = assess(&f, &Build { software_id: id(99), version: "1.0.0" });
        assert!(!c.listed && c.newer);
    }

    /// Every release below 1.0 is a test release, listed on the test
    /// channel, the plain numbers from 0.27.0 too: a build the list doesn't
    /// name goes by that channel, so an unlisted 0.27.0 hears of a test
    /// 0.28.0.
    #[test]
    fn an_unlisted_build_below_1_0_hears_of_test_releases() {
        let mut f = sample();
        f.releases.insert(0, release("0.28.0", TEST, 28));
        for v in ["0.27.0", "0.1.0", "0.1.0-rc.4"] {
            let a = assess(&f, &Build { software_id: None, version: v });
            assert_eq!((a.listed, a.channel.as_str()), (false, TEST), "{v}");
            assert_eq!(a.latest.as_ref().map(|r| r.version.as_str()), Some("0.28.0"), "{v}");
            assert!(a.newer, "{v}");
        }
        assert_eq!((channel_of("0.27.0"), channel_of("0.1.0-rc.4")), (TEST, TEST));
        assert_eq!((channel_of("1.0.0"), channel_of("development")), (STABLE, STABLE));
    }

    #[test]
    fn a_test_build_hears_of_stable_releases_too() {
        let mut f = sample();
        f.releases.insert(0, release("0.1.0", STABLE, 8));
        let a = assess(&f, &Build { software_id: id(5), version: "0.1.0" });
        assert!(a.newer, "0.1.0 is above 0.1.0-rc.5");
        assert_eq!(a.latest.unwrap().version, "0.1.0");
        // A stable build is not offered a later test release.
        f.releases.insert(0, release("0.1.1-rc.1", TEST, 9));
        let b = assess(&f, &Build { software_id: id(8), version: "0.1.0" });
        assert_eq!((b.channel.as_str(), b.newer), (STABLE, false));
        // A channel this build does not know is never offered.
        f.releases.insert(0, release("0.2.0", "nightly", 10));
        let c = assess(&f, &Build { software_id: id(5), version: "0.1.0" });
        assert_eq!(c.latest.unwrap().version, "0.1.1-rc.1");
    }

    #[test]
    fn an_urgent_release_above_the_build_makes_the_update_urgent() {
        let mut f = sample();
        let mut fix = release("0.1.0-rc.6", TEST, 6);
        fix.severity = Some(URGENT_WORD.into());
        fix.reason = Some("Fixes a crash when Tor restarts.".into());
        f.releases.insert(0, fix);
        f.releases.insert(0, release("0.1.0-rc.7", TEST, 7));
        let a = assess(&f, &Build { software_id: id(5), version: "0.1.0" });
        assert_eq!(a.latest.as_ref().unwrap().version, "0.1.0-rc.7");
        assert_eq!(
            a.urgent,
            Some(Urgent { version: "0.1.0-rc.6".into(), reason: Some("Fixes a crash when Tor restarts.".into()) })
        );
        assert_eq!(a.verdict(), Verdict::Urgent);
        // A build at or past the urgent release: normal again.
        let b = assess(&f, &Build { software_id: id(6), version: "0.1.0" });
        assert_eq!((b.urgent.clone(), b.verdict()), (None, Verdict::Available));
    }

    #[test]
    fn an_unsafe_version_is_urgent_even_with_nothing_newer() {
        let mut f = sample();
        f.unsafe_versions.push(UnsafeVersion { version: "0.1.0-rc.5".into(), reason: "Signs the wrong day.".into() });
        let a = assess(&f, &Build { software_id: id(5), version: "0.1.0" });
        assert_eq!(a.unsafe_reason.as_deref(), Some("Signs the wrong day."));
        assert!(!a.newer);
        assert_eq!(a.verdict(), Verdict::Urgent);
        // Another version is not affected.
        let b = assess(&f, &Build { software_id: None, version: "0.1.0" });
        assert_eq!(b.unsafe_reason, None);
    }

    #[test]
    fn a_build_below_min_supported_gets_the_deadline() {
        let f = sample();
        let a = assess(&f, &Build { software_id: id(5), version: "0.1.0" });
        assert_eq!(a.deadline_unix, Some(1_796_083_200), "0.1.0-rc.5 is below 0.1.1");
        let mut g = sample();
        g.min_supported = Some("0.1.0-rc.5".into());
        assert_eq!(assess(&g, &Build { software_id: id(5), version: "0.1.0" }).deadline_unix, None);
        g.min_supported = None;
        g.deadline = None;
        assert_eq!(assess(&g, &Build { software_id: id(5), version: "0.1.0" }).deadline_unix, None);
    }

    #[test]
    fn going_back_keeps_the_co_signature_required() {
        let mut list = sample();
        list.min_supported = None;
        list.releases = vec![release("0.31.13", TEST, 3), release("0.31.12", TEST, 2)];
        assert_eq!(FIRST_ENFORCING_RELEASE, "0.31.13");
        for mainnet in [true, false] {
            assert!(!may_go_back(&list, "0.31.12", "0.31.13", 0, mainnet));
            assert!(!may_go_back(&list, "0.31.12", "0.31.14", 0, mainnet));
            assert!(!may_go_back(&list, "0.31.12", "unknown", 0, mainnet));
            assert!(may_go_back(&list, "0.31.13", "0.31.14", 0, mainnet));
            assert!(!may_go_back(&list, "0.31.13", "0.31.12", 0, mainnet));
        }
        let last = crate::time::parse_utc(&list.published).unwrap() + LIST_FRESH_DAYS * 86_400;
        assert!(fresh_for_install(&list, last));
        assert!(!fresh_for_install(&list, last + 1));
        let published = crate::time::parse_utc(&list.published).unwrap();
        assert!(fresh_for_install(&list, published - 300));
        assert!(!fresh_for_install(&list, published - 301));
    }

    #[test]
    fn update_rule19_chain_floor_and_signed_minimum_apply_independently() {
        let mut f = sample();
        f.min_supported = None;
        f.releases = vec![release("0.31.18", TEST, 18), release("0.31.17", TEST, 17)];
        let day = RULE_19_FROM_DAY;
        assert!(meets_chain_floor("0.31.17", day - 1));
        assert!(!meets_chain_floor("0.31.18-rc.1", day));
        assert!(meets_chain_floor("0.31.18", day));
        assert!(!meets_chain_floor("invalid", day));
        assert!(may_go_back(&f, "0.31.17", "0.31.18", day - 1, true));
        assert!(!may_go_back(&f, "0.31.17", "0.31.18", day, true));
        assert!(may_go_back(&f, "0.31.17", "0.31.18", day, false));
        for network in [true, false] {
            assert!(may_go_back(&f, "0.31.18", "0.31.19", day, network));
        }
        f.min_supported = Some("0.31.19".into());
        assert!(!may_install(&f, "0.31.18"));
        for network in [true, false] {
            assert!(!may_go_back(&f, "0.31.18", "0.31.19", day, network));
        }
    }

    #[test]
    fn update_rule20_chain_floor_keeps_the_signed_minimum_independent() {
        check_signed_minimum(RULE_20_FROM_DAY, "0.31.20", "0.31.21", "0.31.22");
    }

    #[test]
    fn update_rule21_chain_floor_keeps_the_signed_minimum_independent() {
        check_signed_minimum(RULE_21_FROM_DAY, "0.31.21", "0.31.22", "0.31.23");
    }

    fn check_signed_minimum(day: u32, old: &str, floor: &str, next: &str) {
        let mut f = sample();
        f.min_supported = None;
        f.releases = vec![release(floor, TEST, 2), release(old, TEST, 1)];
        assert!(meets_chain_floor(old, day - 1));
        assert!(!meets_chain_floor(old, day));
        assert!(!meets_chain_floor(&format!("{floor}-rc.1"), day));
        assert!(meets_chain_floor(floor, day));
        assert!(may_go_back(&f, old, floor, day - 1, true));
        assert!(!may_go_back(&f, old, floor, day, true));
        assert!(may_go_back(&f, floor, next, day, true));
        f.min_supported = Some(next.into());
        for network in [true, false] {
            assert!(!may_go_back(&f, floor, next, day, network));
        }
    }

    #[test]
    fn install_and_go_back_follow_the_lists_rules() {
        let mut f = sample();
        f.min_supported = None;
        f.releases.insert(0, release("0.1.0-rc.6", TEST, 6));
        assert!(may_install(&f, "0.1.0-rc.6") && !may_install(&f, "not a version"));
        assert!(may_go_back(&f, "0.1.0-rc.5", "0.1.0-rc.6", 0, true));
        // Never to itself, nor to a release the list doesn't name.
        assert!(!may_go_back(&f, "0.1.0-rc.6", "0.1.0-rc.6", 0, true));
        assert!(!may_go_back(&f, "0.1.0-rc.4", "0.1.0-rc.6", 0, true));
        // Below min_supported: neither.
        f.min_supported = Some("0.1.0-rc.6".into());
        assert!(!may_go_back(&f, "0.1.0-rc.5", "0.1.0-rc.6", 0, true));
        f.min_supported = Some("0.1.0-rc.7".into());
        assert!(!may_install(&f, "0.1.0-rc.6"));
        f.min_supported = None;
        // Listed unsafe: neither.
        f.unsafe_versions.push(UnsafeVersion { version: "0.1.0-rc.5".into(), reason: "Signs the wrong day.".into() });
        f.unsafe_versions.push(UnsafeVersion { version: "0.1.0-rc.6".into(), reason: "Signs the wrong day.".into() });
        assert!(!may_go_back(&f, "0.1.0-rc.5", "0.1.0-rc.6", 0, true));
        assert!(!may_install(&f, "0.1.0-rc.6"));
        // The chain's floor, on mainnet, from its day on.
        let day = keys::provisional::FIRST_SIGNED_DAY_2;
        assert_eq!(
            (chain_floor(day - 1), chain_floor(day), chain_floor(TDH_DAYS_FROM_DAY - 1)),
            (None, Some("0.1.0-rc.9"), Some("0.1.0-rc.9"))
        );
        // The switch to TDH days: from its day on, nothing below rc.21.
        let x = TDH_DAYS_FROM_DAY;
        assert_eq!((chain_floor(x), chain_floor(TDH_AGREE_FROM_DAY - 1)), (Some("0.1.0-rc.21"), Some("0.1.0-rc.21")));
        // Rule version 5: from its day on, nothing below rc.25.
        let y = TDH_AGREE_FROM_DAY;
        let z = RULE_19_FROM_DAY;
        assert_eq!((chain_floor(y), chain_floor(z - 1)), (Some("0.1.0-rc.25"), Some("0.1.0-rc.25")));
        let rule20 = RULE_20_FROM_DAY;
        assert_eq!((chain_floor(z), chain_floor(rule20 - 1)), (Some("0.31.18"), Some("0.31.18")));
        let rule21 = RULE_21_FROM_DAY;
        assert_eq!((chain_floor(rule20), chain_floor(rule21 - 1)), (Some("0.31.21"), Some("0.31.21")));
        assert_eq!((chain_floor(rule21), chain_floor(rule21 + 9000)), (Some("0.31.22"), Some("0.31.22")));
        assert!(CHAIN_FLOORS.windows(2).all(|w| w[0].0 < w[1].0), "in day order");
        f.unsafe_versions.clear();
        assert!(may_go_back(&f, "0.1.0-rc.5", "0.1.0-rc.6", day - 1, true));
        assert!(!may_go_back(&f, "0.1.0-rc.5", "0.1.0-rc.6", day, true));
        assert!(may_go_back(&f, "0.1.0-rc.5", "0.1.0-rc.6", day, false));
        let channel = f.releases[0].channel.clone();
        f.releases.push(release("0.1.0-rc.20", &channel, 20));
        assert!(may_go_back(&f, "0.1.0-rc.20", "0.1.0-rc.21", x - 1, true), "the day before the switch");
        assert!(!may_go_back(&f, "0.1.0-rc.20", "0.1.0-rc.21", x, true), "not across it");
        f.releases.push(release("0.1.0-rc.24", &channel, 24));
        assert!(may_go_back(&f, "0.1.0-rc.24", "0.1.0-rc.25", y - 1, true), "the day before rule version 5");
        assert!(!may_go_back(&f, "0.1.0-rc.24", "0.1.0-rc.25", y, true), "not from its day");
        assert!(may_go_back(&f, "0.1.0-rc.24", "0.1.0-rc.25", y, false), "a devnet has no floor");
    }

    /// Rule version 5's day is Tue 24 Nov 2026: its 00:00 UTC in days.
    #[test]
    fn rule_version_5s_day_is_tuesday_24_november() {
        assert_eq!(u64::from(TDH_AGREE_FROM_DAY) * 86_400_000, 1_795_478_400_000);
    }
}
