//! `validator awards` and the 6529 chain's lines in `validator status`, on
//! fixed API JSON (tests/fixtures/awards): rule version 1 (1/91 a day) and
//! rule version 3 (equal parts over 90 days), a chain that stopped, one
//! catching up, one not final, one with no peers, an account off the
//! roster, not on it yet and back on it, a payout of several days, the
//! validator not running, and `--json` passed through unchanged. The
//! fixtures' today is Mon 23 Nov 2026 (day 20780); their totals add up as
//! the node's do.

use super::*;
use crate::api_client::tests::{answer, serve_routes};
use serde_json::{json, Value};

const CHAIN_RV1: &str = include_str!("../../tests/fixtures/awards/chain_rv1.json");
const CHAIN_RV3: &str = include_str!("../../tests/fixtures/awards/chain_rv3.json");
const AWARDS_RV1: &str = include_str!("../../tests/fixtures/awards/awards_rv1.json");
const AWARDS_RV3: &str = include_str!("../../tests/fixtures/awards/awards_rv3.json");
const DAYS: &str = include_str!("../../tests/fixtures/awards/days.json");
const ME: &str = include_str!("../../tests/fixtures/awards/me.json");

/// Mon 23 Nov 2026, 14:30 UTC.
const NOW: u64 = 20_780 * 86_400 + 14 * 3600 + 30 * 60;
const TODAY: u32 = 20_780;
const DAY: u64 = 86_400_000;

fn v(s: &str) -> Value {
    serde_json::from_str(s).expect("a fixture")
}

fn chain_of(chain: Value, awards: Option<Value>, days: Option<Value>, me: Option<Value>) -> Chain {
    Chain {
        view: serde_json::from_value(chain).expect("a ChainView"),
        awards: awards
            .map_or(Awards::NoAccount, |a| Awards::Here(Box::new(serde_json::from_value(a).expect("awards")))),
        days: days.map(|d| serde_json::from_value::<AwardDays>(d).expect("days").days),
        me: me.map(|m| serde_json::from_value(m).expect("me")),
    }
}

fn rv3() -> Chain {
    chain_of(v(CHAIN_RV3), Some(v(AWARDS_RV3)), Some(v(DAYS)), Some(v(ME)))
}

fn rv1() -> Chain {
    chain_of(v(CHAIN_RV1), Some(v(AWARDS_RV1)), Some(v(DAYS)), Some(v(ME)))
}

/// The rule version 3 chain in another state.
fn rv3_in(state: &str, change: impl FnOnce(&mut Value)) -> Chain {
    let mut c = v(CHAIN_RV3);
    c["state"] = json!(state);
    change(&mut c);
    chain_of(c, Some(v(AWARDS_RV3)), Some(v(DAYS)), Some(v(ME)))
}

/// Rule version 3's awards, changed.
fn rv3_with(change: impl FnOnce(&mut Value)) -> Chain {
    let mut a = v(AWARDS_RV3);
    change(&mut a);
    chain_of(v(CHAIN_RV3), Some(a), Some(v(DAYS)), Some(v(ME)))
}

/// Off the roster: the best-effort walk pays its days, about a week on.
fn off_roster(a: &mut Value) {
    a["next_payout"] = json!({ "day": 20787, "date": "2026-11-30", "time": 20_787 * DAY + 240_000,
                               "amount": "10205990000000000000000", "first_day": 20780, "last_day": 20786,
                               "expected": true });
    a["roster"] =
        json!({ "on": false, "since_day": null, "last_vote_day": 20771, "left_day": 20779, "rejoined_day": null });
    a["today"] = json!({ "day": 20780, "date": "2026-11-23", "blocks": 0, "votes": 0, "estimate": "0",
                         "settles_at": 20_781 * DAY + 240_000 });
}

/// A payout that pays several days together, tomorrow.
fn several_days(a: &mut Value) {
    a["next_payout"]["first_day"] = json!(20_776);
    a["next_payout"]["last_day"] = json!(20_779);
    a["next_payout"]["amount"] = json!("4993910000000000000000");
}

/// Nothing in the words asks the holder to spend or send, or points
/// anywhere but this computer.
fn plain(text: &str) {
    for word in ["Send", " send", "6529.io", "http", "!", "reward"] {
        assert!(!text.contains(word), "{word:?} in:\n{text}");
    }
}

#[test]
fn amounts_are_rounded_down_to_the_cent_with_separators() {
    assert_eq!(amount_text(Amount(1_089_123_184_500_000_000_000_000), 18, 2), "1,089,123.18");
    assert_eq!(amount_text(Amount(999_999_999_999_999_999), 18, 2), "0.99", "never more than there is");
    assert_eq!(amount_text(Amount(0), 18, 2), "0.00");
    assert_eq!(amount_text(Amount(92_180_990_000_000_000_000_000), 18, 0), "92,180");
    assert_eq!(amount_text(Amount(1_234), 2, 2), "12.34");
    assert_eq!(amount_text(Amount(u128::MAX), 18, 2), "340,282,366,920,938,463,463.37");
    assert_eq!(cents_text(118_347_383), "1,183,473.83");
    assert_eq!(cents_text(5), "0.05");
}

/// The brief's line: today so far, what is vesting, and the node's next
/// payout, never one the command line works out.
#[test]
fn the_status_row_says_today_what_is_vesting_and_the_next_payout() {
    assert_eq!(
        status_row(&rv3(), NOW),
        "following; today 29 blocks and 1,716 votes, about 7,915.62 earned so far; 124,594.79 vesting, next payout \
         1,457.85, tomorrow after 00:04 UTC"
    );
    assert_eq!(
        status_row(&rv1(), NOW),
        "following; today 31 blocks and 248 votes, about 9,831.22 earned so far; 124,594.79 vesting, next payout \
         1,369.17, tomorrow after 00:04 UTC"
    );
    // No block today: its votes alone, as the page.
    let one = rv3_with(|a| {
        a["today"]["blocks"] = json!(0);
        a["today"]["votes"] = json!(1);
    });
    assert!(status_row(&one, NOW).starts_with("following; today 1 vote, about 7,915.62"), "{}", status_row(&one, NOW));
    // Several days paid together.
    assert!(status_row(&rv3_with(several_days), NOW)
        .ends_with("; 124,594.79 vesting, next payout 4,993.91 for Thu 19 to Sun 22 Nov, tomorrow after 00:04 UTC"));
}

/// The payout's moment: later today, under way, late, unknown, and in this
/// computer's time beside UTC when the holder chose it.
#[test]
fn the_next_payout_says_when() {
    let at = |day: u32, time: u64| {
        rv3_with(|a| {
            a["next_payout"]["day"] = json!(day);
            a["next_payout"]["time"] = json!(time);
        })
    };
    let later = at(TODAY, u64::from(TODAY) * DAY + 15 * 3_600_000);
    assert!(status_row(&later, NOW).ends_with(", next payout 1,457.85, today after 15:00 UTC"));
    let under_way = at(TODAY, u64::from(TODAY) * DAY + 240_000);
    assert!(status_row(&under_way, NOW).ends_with(", next payout 1,457.85, today, under way since 00:04 UTC"));
    let late = at(TODAY - 1, u64::from(TODAY - 1) * DAY + 240_000);
    assert!(status_row(&late, NOW).ends_with(", next payout 1,457.85, due Sun 22 Nov after 00:04 UTC, still coming"));
    // A node that couldn't say the settle's time: the day alone, the same
    // way.
    let unknown = at(TODAY + 1, 0);
    assert!(status_row(&unknown, NOW).ends_with(", next payout 1,457.85, tomorrow"));
    assert!(status_row(&at(TODAY, 0), NOW).ends_with(", next payout 1,457.85, today"));
    assert!(status_row(&at(TODAY - 1, 0), NOW).ends_with(", next payout 1,457.85, due Sun 22 Nov, still coming"));
    common::TEST_OFFSET.with(|c| c.set(Some(3600)));
    common::set_local_time(true);
    let local = status_row(&rv3(), NOW);
    common::set_local_time(false);
    common::TEST_OFFSET.with(|c| c.set(Some(0)));
    assert!(local.ends_with(", next payout 1,457.85, tomorrow after 01:04 your time (00:04 UTC)"), "{local}");
}

/// Stopped, catching up, not final, no peers, before the start, off: each
/// said for what it is, and the figures only while blocks come.
#[test]
fn the_status_row_says_the_chains_state_honestly() {
    let stopped = rv3_in("stopped", |c| c["reason"] = json!("release_too_old"));
    assert_eq!(status_row(&stopped, NOW), "stopped, because this release can't follow its blocks");
    let catching =
        rv3_in("catching_up", |c| c["catch_up"] = json!({ "have": 1200, "target": 4710, "seconds_left": 95 }));
    assert_eq!(status_row(&catching, NOW), "catching up, block 1,200 of about 4,710, about 2 min left");
    let no_rate =
        rv3_in("catching_up", |c| c["catch_up"] = json!({ "have": 1200, "target": 4710, "seconds_left": null }));
    assert_eq!(status_row(&no_rate, NOW), "catching up, block 1,200 of about 4,710");
    let stalled =
        rv3_in("stalled", |c| c["finalized"]["time"] = json!(u64::from(TODAY) * DAY + (12 * 60 + 10) * 60_000));
    assert!(
        status_row(&stalled, NOW).starts_with("following, not final since 12:10 UTC; today 29 blocks"),
        "{}",
        status_row(&stalled, NOW)
    );
    // Not final since yesterday: the day is said too.
    let long = rv3_in("stalled", |c| c["finalized"]["time"] = json!(u64::from(TODAY - 1) * DAY + 23 * 3_600_000));
    assert!(status_row(&long, NOW).starts_with("following, not final since Sun 22 Nov, 23:00 UTC;"));
    let never = rv3_in("stalled", |c| c["finalized"] = Value::Null);
    assert!(status_row(&never, NOW).starts_with("following, nothing final yet;"));
    let alone = rv3_in("no_peers", |_| {});
    assert!(
        status_row(&alone, NOW)
            .starts_with("no other validator on the chain is connected; newest block at 14:29 UTC; today 29 blocks"),
        "{}",
        status_row(&alone, NOW)
    );
    let before = rv3_in("before_start", |c| c["head"] = Value::Null);
    assert_eq!(status_row(&before, NOW), "starts Fri 13 Nov at 12:00 UTC");
    let unset = rv3_in("before_start", |c| c["start_time"] = Value::Null);
    assert_eq!(status_row(&unset, NOW), "not started");
    let config = rv3_in("off", |c| c["reason"] = json!("config"));
    assert_eq!(status_row(&config, NOW), "turned off in config.toml");
    let error = rv3_in("off", |c| c["reason"] = json!("error"));
    assert_eq!(status_row(&error, NOW), "off after an error");
}

/// No account, not read yet, a key the chain doesn't name, an excluded
/// account, one off the roster (whose payout is the walk's estimate), and
/// one not on it yet.
#[test]
fn the_status_row_says_where_this_computer_stands() {
    let none = chain_of(v(CHAIN_RV3), None, None, None);
    assert_eq!(status_row(&none, NOW), "following; no account on it for this computer yet");
    let unread = Chain { awards: Awards::NotRead, ..none.clone() };
    assert_eq!(status_row(&unread, NOW), "following; its awards aren't read yet");
    let unknown = Chain { awards: Awards::Unknown, ..none };
    assert_eq!(status_row(&unknown, NOW), "following");
    let watcher = rv3_with(|a| a["role"] = json!("watcher"));
    assert_eq!(status_row(&watcher, NOW), "following; none of this computer's keys votes on it");
    let excluded = rv3_with(|a| a["role"] = json!("excluded"));
    assert_eq!(status_row(&excluded, NOW), "following; this account is excluded after a chain fault");
    assert_eq!(
        status_row(&rv3_with(off_roster), NOW),
        "following; off the roster, so it earns nothing today; 124,594.79 vesting, next payout about 10,205, \
         expected around Mon 30 Nov"
    );
    assert_eq!(status_row(&rv3_with(new_account), NOW), "following; not on its roster yet");
}

/// Authorized, not on the roster yet: nothing earned, never voted.
fn new_account(a: &mut Value) {
    a["roster"] =
        json!({ "on": false, "since_day": null, "last_vote_day": null, "left_day": null, "rejoined_day": null });
    a["next_payout"] = Value::Null;
    a.as_object_mut().unwrap().remove("projection");
    a["vesting"] = json!("0");
    a["spendable"] = json!("0");
    a["today"] = json!({ "day": 20780, "date": "2026-11-23", "blocks": 0, "votes": 0, "estimate": "0",
                         "settles_at": 20_781 * DAY + 240_000 });
    for k in ["earned", "released", "fees_earned", "received", "sent", "fees_paid", "forfeited"] {
        a["totals"][k] = json!("0");
    }
}

/// `--verbose`: the blocks, the rules in force and coming, today, the
/// balances, the next payout, the day all of it is released (rule version
/// 3 only, from the node's schedule) and this computer's chain keys.
#[test]
fn the_verbose_section_rule_version_3() {
    assert_eq!(
        status_section(&rv3(), NOW),
        vec![
            "6529 chain: following",
            "  Currency: $fake6529, a test currency.",
            "  Newest block 4,710 (slot 4,721) at 14:29 UTC; final up to block 4,694 (slot 4,704), made at 14:21 UTC.",
            "  Rule version 3 in force; no rule change scheduled.",
            "  Today, Mon 23 Nov, so far: 29 blocks and 1,716 votes, about 7,915.62 $fake6529 earned.",
            "  To spend 4,112.01; vesting 124,594.79.",
            "  Next payout: 1,457.85, tomorrow after 00:04 UTC.",
            "  All of what's vesting now is released by Wed 17 Feb, if nothing more is earned.",
            "  Each award is released in equal parts over 90 days, one part each day at 00:04 UTC.",
            "  Chain keys on this computer: 9f3a2c71 (for 0x7b2c…9d10).",
            "  For each day: validator awards",
        ]
    );
}

/// The safe block (rc.26): between the newest block and the final one, in
/// `validator status --verbose` and on `validator awards`' first line. At
/// the final block, as in the fixtures, it adds nothing, and a node before
/// rc.26 names none.
#[test]
fn the_safe_block_between_the_newest_and_the_final_one() {
    let root = "0x5c1e00000000000000000000000000000000000000000000000000000000e2e2";
    let safe = rv3_in("live", |c| {
        c["safe"] = json!({ "height": 4702, "slot": 4712, "time": 1_795_443_900_000_u64, "root": root, "epoch": 589 });
        c["safe_after_ms"] = json!(360_000);
    });
    assert_eq!(
        status_section(&safe, NOW)[2],
        "  Newest block 4,710 (slot 4,721) at 14:29 UTC; safe up to block 4,702 (slot 4,712); final up to block \
         4,694 (slot 4,704), made at 14:21 UTC."
    );
    assert!(render(&safe, NOW).starts_with(
        "6529 chain: following; newest block 4,710 at 14:29 UTC, safe up to block 4,702, final up to block 4,694.\n"
    ));
    // At the final block: nothing more to say.
    let level = rv3_in("live", |c| {
        c["safe"] = json!({ "height": 4694, "slot": 4704, "time": 1_795_443_660_000_u64, "root": root, "epoch": 588 });
    });
    // A node before rc.26 names none: the same words.
    let before = rv3_in("live", |c| {
        let o = c.as_object_mut().unwrap();
        o.remove("safe");
        o.remove("safe_after_ms");
    });
    for c in [&level, &before] {
        assert_eq!(status_section(c, NOW), status_section(&rv3(), NOW));
        assert_eq!(render(c, NOW), render(&rv3(), NOW));
        assert!(!render(c, NOW).contains("safe up to"));
    }
}

/// Rule version 1: 1/91 a day, no end date (the node gives no schedule and
/// the command line works none out), and the change to equal parts named
/// with its day while it is coming.
#[test]
fn the_verbose_section_rule_version_1() {
    let s = status_section(&rv1(), NOW);
    assert_eq!(
        s[3],
        "  Rule version 1 in force; rule version 3 from Thu 26 Nov at 00:00 UTC. This release has those rules."
    );
    assert!(s.contains(&"  Next payout: 1,369.17, tomorrow after 00:04 UTC.".to_string()), "{s:#?}");
    assert!(s.contains(
        &"  Each award joins what's vesting. Every day at 00:04 UTC, 1/91 of what's vesting is released, rounded up. \
           About 63% of an award is released after 3 months."
            .to_string()
    ));
    assert!(s.contains(
        &"  From Thu 26 Nov, what's vesting then and each new award are released in equal parts over 90 days."
            .to_string()
    ));
    assert!(!s.iter().any(|l| l.contains("released by")), "{s:#?}");
    // Rule version 3's words never say 1/91.
    assert!(!status_section(&rv3(), NOW).iter().any(|l| l.contains("1/9")));
}

/// The other states, the roles, a fault, Tor, and a chain that runs no
/// blocks here: each line where it belongs.
#[test]
fn the_verbose_section_in_other_states() {
    let stopped = status_section(&rv3_in("stopped", |c| c["reason"] = json!("release_too_old")), NOW);
    assert_eq!(stopped[0], "6529 chain: stopped, because this release can't follow its blocks");
    assert_eq!(
        stopped[1],
        "  Daily TDH signing goes on while this release still reads Ethereum. validator update check looks for a \
         release that follows the chain."
    );
    assert!(!stopped.iter().any(|l| l.contains("To spend") || l.contains("For each day")), "{stopped:#?}");
    let watcher = status_section(&rv3_with(|a| a["role"] = json!("watcher")), NOW);
    assert!(watcher.contains(
        &"  None of this computer's keys votes for this account on the chain; these figures come from its keys on \
           other computers. The page's Keys tab shows which keys the chain names for it."
            .to_string()
    ));
    let incident = json!({ "day": 20779, "date": "2026-11-22", "kind": "double_vote", "evidence_height": 4580,
                           "key": "9f3a2c71" });
    let fault = status_section(&rv3_with(|a| a["incident"] = incident), NOW);
    assert!(fault
        .contains(&"  The chain recorded a double vote by key 9f3a2c71 on Sun 22 Nov, in block 4,580.".to_string()));
    let mut tor = v(CHAIN_RV3);
    tor["proposes"] = json!(false);
    tor["proposes_why"] = json!("tor_no_padding");
    let tor = status_section(&chain_of(tor, Some(v(AWARDS_RV3)), None, None), NOW);
    assert!(tor.contains(
        &"  This validator only votes for now, and makes no blocks: over Tor, a block's size could show which \
           computer made it."
            .to_string()
    ));
    let none = status_section(&chain_of(v(CHAIN_RV3), None, None, None), NOW);
    assert!(none.contains(&format!("  {NO_ACCOUNT}")));
    assert!(!none.iter().any(|l| l.starts_with("  Chain keys")), "no keys asked for");
    // A computer with no chain key at all: why it has no account, once.
    let keyless = status_section(&chain_of(v(CHAIN_RV3), None, None, Some(json!({ "keys": [], "wallet": null }))), NOW);
    assert!(keyless.contains(&format!("  {NO_KEY}")), "{keyless:#?}");
    assert!(!keyless.iter().any(|l| l.contains(NO_ACCOUNT) || l == "  No chain key on this computer."));
    // The awards' answer couldn't be read: said, not left out.
    let unknown = Chain { awards: Awards::Unknown, ..rv3() };
    assert!(status_section(&unknown, NOW).contains(&format!("  {UNKNOWN}")));
}

/// Under vestRule 2 a node that gives no schedule (before rc.18) gives a
/// next payout by rule version 1's arithmetic: none is shown, as the page
/// shows "—".
#[test]
fn no_schedule_from_the_node_shows_no_next_payout() {
    let c = rv3_with(|a| {
        a.as_object_mut().unwrap().remove("projection");
    });
    assert_eq!(
        status_row(&c, NOW),
        "following; today 29 blocks and 1,716 votes, about 7,915.62 earned so far; 124,594.79 vesting"
    );
    let s = status_section(&c, NOW);
    assert!(s.contains(&format!("  {NO_SCHEDULE}")), "{s:#?}");
    assert!(!s.iter().any(|l| l.contains("Next payout") || l.contains("released by")));
    assert!(render(&c, NOW).contains(&format!("\n{NO_SCHEDULE}\n")));
}

/// `validator awards` on rule version 3's figures, in full: the ledger's
/// lines add up as shown, as the page's.
#[test]
fn awards_rule_version_3() {
    let text = render(&rv3(), NOW);
    assert_eq!(
        text,
        "6529 chain: following; newest block 4,710 at 14:29 UTC, final up to block 4,694.\n\
         Awards for 0x7b2c00000000000000000000000000000000009d10, in $fake6529, a test currency.\n\
         \n\
         Today, Mon 23 Nov, so far: 29 blocks and 1,716 votes, about 7,915.62 earned. Today's award starts \
         vesting tomorrow after 00:04 UTC.\n\
         \n\
         The last 7 days:\n\
         \x20 Day            Earned  For blocks  For votes  Released  Still vesting\n\
         \x20 Sun 22 Nov  13,482.84    6,612.00   6,870.84  1,308.05     124,594.79\n\
         \x20 Sat 21 Nov  12,904.51    6,320.00   6,584.51  1,164.67     112,420.00\n\
         \x20 Fri 20 Nov   9,120.00    3,900.00   5,220.00  1,063.33     100,680.16\n\
         \n\
         Since Fri 13 Nov:\n\
         \x20   Earned         131,207.24\n\
         \x20 - Still vesting  124,594.79\n\
         \x20 = Released         6,612.45\n\
         \x20 + Fees earned          0.41\n\
         \x20 - Sent             2,500.00\n\
         \x20 - Fees paid            0.85\n\
         \x20 = To spend         4,112.01\n\
         Next payout: 1,457.85, tomorrow after 00:04 UTC.\n\
         All of what's vesting now is released by Wed 17 Feb, if nothing more is earned.\n\
         \n\
         Each award is released in equal parts over 90 days, one part each day at 00:04 UTC.\n\
         For one day in detail: validator awards --day 2026-11-22\n"
    );
    plain(&text);
}

#[test]
fn awards_rule_version_1() {
    let text = render(&rv1(), NOW);
    assert!(text.contains("Today, Mon 23 Nov, so far: 31 blocks and 248 votes, about 9,831.22 earned."), "{text}");
    assert!(text.contains("\nNext payout: 1,369.17, tomorrow after 00:04 UTC.\n"), "{text}");
    assert!(text.contains("1/91 of what's vesting is released, rounded up."), "{text}");
    assert!(text.contains("From Thu 26 Nov, what's vesting then and each new award are released in equal parts"));
    assert!(!text.contains("released by"), "no end date under rule version 1: {text}");
    plain(&text);
}

/// The node's totals that don't add up: each line on its own, without the
/// signs, as the page.
#[test]
fn a_ledger_that_does_not_add_up_shows_each_line() {
    let text = render(&rv3_with(|a| a["totals"]["earned"] = json!("1308660000000000000000000")), NOW);
    assert!(
        text.contains("\nSince Fri 13 Nov:\n  Earned         1,308,660.00\n  Still vesting    124,594.79\n"),
        "{text}"
    );
    assert!(!text.contains("= Released"), "{text}");
}

/// Everything sent: nothing to spend while fees earned are above 0. The
/// lines still add up with their signs, as on the page, which gives up only
/// when released would read below zero.
#[test]
fn a_ledger_with_nothing_to_spend_keeps_its_signs() {
    let text = render(
        &rv3_with(|a| {
            a["spendable"] = json!("0");
            a["totals"]["sent"] = json!("6612013400000000000000");
        }),
        NOW,
    );
    for line in ["  = Released         6,612.45", "  - Sent             6,612.01", "  = To spend             0.00"] {
        assert!(text.contains(&format!("\n{line}\n")), "{line}\n---\n{text}");
    }
}

/// The other states say what they are and show no figures, as the page.
#[test]
fn awards_in_the_other_states() {
    let stopped = rv3_in("stopped", |c| c["reason"] = json!("release_too_old"));
    assert_eq!(
        render(&stopped, NOW),
        "6529 chain: stopped, because this release can't follow its blocks.\nDaily TDH signing goes on while this \
         release still reads Ethereum. validator update check looks for a release that follows the chain.\n"
    );
    let mut catching =
        rv3_in("catching_up", |c| c["catch_up"] = json!({ "have": 1200, "target": 4710, "seconds_left": 95 }));
    catching.awards = Awards::NotRead;
    assert_eq!(
        render(&catching, NOW),
        "6529 chain: catching up, block 1,200 of about 4,710, about 2 min left.\nThe awards show once this computer \
         has the latest blocks.\n"
    );
    let stalled =
        rv3_in("stalled", |c| c["finalized"]["time"] = json!(u64::from(TODAY) * DAY + (12 * 60 + 10) * 60_000));
    assert!(render(&stalled, NOW).starts_with(
        "6529 chain: following, not final since 12:10 UTC; newest block 4,710 at 14:29 UTC, final up to block \
         4,694.\nAwards for"
    ));
    let none = chain_of(v(CHAIN_RV3), None, None, None);
    assert!(render(&none, NOW).ends_with(&format!("{NO_ACCOUNT}\n")));
    let unread = Chain { awards: Awards::NotRead, ..none };
    assert!(render(&unread, NOW).ends_with(&format!("{NOT_READ}\n")));
    // The days not read yet (503): said so, never "none".
    let mut no_days = rv3();
    no_days.days = None;
    assert!(
        render(&no_days, NOW).contains("The last 7 days:\n  The chain hasn't read them yet. Try again in a minute.\n")
    );
    assert_eq!(
        render_day(&no_days, 20_779, NOW).unwrap(),
        "The chain hasn't read this validator's days yet. Try again in a minute.\n"
    );
}

/// Off the roster: why, today's nothing, the days not settled yet, and the
/// walk's estimate rounded as the page rounds it.
#[test]
fn awards_off_the_roster() {
    let text = render(&rv3_with(off_roster), NOW);
    for line in [
        "This validator last voted on Sat 14 Nov and left the roster on Sun 22 Nov. The chain pays accounts off it \
         a few at a time, every few days and at most a week apart. Nothing is lost.",
        "Today, Mon 23 Nov: off the roster, so this validator earns nothing.",
        "Not settled yet: the days since Mon 23 Nov, paid together around Mon 30 Nov.",
        "Next payout: about 10,205, expected around Mon 30 Nov.",
    ] {
        assert!(text.contains(&format!("{line}\n")), "{line}\n---\n{text}");
    }
    plain(&text);
}

/// Not on the roster yet: never "off" it, and nothing to pay.
#[test]
fn awards_before_the_first_roster_day() {
    let c = rv3_with(new_account);
    let text = render(&c, NOW);
    assert!(text.contains("\nThis validator isn't on the chain's roster yet. It earns from the day its key joins.\n"));
    assert!(!text.contains("off the roster") && !text.contains("Today, ") && !text.contains("Next payout"), "{text}");
    assert!(text.contains("\n  = To spend       0.00\n"), "{text}");
    assert_eq!(
        render_day(&c, TODAY, NOW).unwrap(),
        "Mon 23 Nov 2026, today so far, in $fake6529:\n  Not on the chain's roster yet, so this validator earns \
         nothing today.\n"
    );
    // No day listed yet: no command to a day that has none.
    let mut fresh = v(AWARDS_RV3);
    new_account(&mut fresh);
    let empty = chain_of(v(CHAIN_RV3), Some(fresh), Some(json!({ "account": "0x", "days": [] })), None);
    let text = render(&empty, NOW);
    assert!(text.contains("The last 7 days:\n  None has settled yet.\n") && !text.contains("For one day"), "{text}");
}

/// A payout of several days: on the roster after a rejoin, the days it
/// holds aren't settled yet.
#[test]
fn awards_back_on_the_roster() {
    let c = rv3_with(|a| {
        several_days(a);
        a["roster"]["since_day"] = json!(20_778);
    });
    let text = render(&c, NOW);
    for line in [
        "This validator is back on the roster and earning from Sat 21 Nov.",
        "Not settled yet: Thu 19 to Sun 22 Nov, paid together tomorrow.",
        "Next payout: 4,993.91 for Thu 19 to Sun 22 Nov, tomorrow after 00:04 UTC.",
    ] {
        assert!(text.contains(&format!("{line}\n")), "{line}\n---\n{text}");
    }
}

/// The roles, a fault, Tor, an old currency's day and a day not final yet.
#[test]
fn awards_name_what_the_node_says() {
    let excluded = render(&rv3_with(|a| a["role"] = json!("excluded")), NOW);
    assert!(excluded.contains("\nThis account is excluded after a chain fault.\n"), "{excluded}");
    let watcher = render(&rv3_with(|a| a["role"] = json!("watcher")), NOW);
    assert!(watcher.contains("\nNone of this computer's keys votes for this account on the chain"), "{watcher}");
    let fault = render(
        &rv3_with(|a| {
            a["incident"] = json!({ "day": 20779, "date": "2026-11-22", "kind": "surround_vote",
                                    "evidence_height": 4580, "key": "9f3a2c71" })
        }),
        NOW,
    );
    assert!(fault.contains("\nThe chain recorded a surround vote by key 9f3a2c71 on Sun 22 Nov, in block 4,580.\n"));
    let mut tor = v(CHAIN_RV3);
    tor["proposes"] = json!(false);
    tor["proposes_why"] = json!("tor_no_padding");
    let tor = render(&chain_of(tor, Some(v(AWARDS_RV3)), Some(v(DAYS)), None), NOW);
    assert!(tor.contains("UTC.\nThis validator only votes for now, and makes no blocks: over Tor"), "{tor}");
    // After the switch: the days in $fake6529 say so, and one not final yet.
    let mut after = v(CHAIN_RV3);
    after["currency"]["symbol"] = json!("$6529");
    after["currency"]["test"] = json!(false);
    let mut days = v(DAYS);
    days["days"][0]["final"] = json!(false);
    let after = render(&chain_of(after, Some(v(AWARDS_RV3)), Some(days), None), NOW);
    assert!(after.contains("Awards for 0x7b2c00000000000000000000000000000000009d10, in $6529.\n"), "{after}");
    assert!(after.contains("   124,594.79  in $fake6529  not final yet\n"), "{after}");
    assert!(after.contains("   112,420.00  in $fake6529\n"), "{after}");
}

/// A test currency's schedule stops at the switch: what is released before
/// it, and what is deleted then, adding up to the vesting shown.
#[test]
fn awards_before_the_switch() {
    let mut c = v(CHAIN_RV3);
    c["switch"] = json!({ "day": 20819, "date": "2027-01-01", "to_symbol": "$6529" });
    let mut a = v(AWARDS_RV3);
    a["projection"]["released"] = json!(["1457858300000000000000", "2915716600000000000000", "4373574900000000000000"]);
    let text = render(&chain_of(c, Some(a), Some(v(DAYS)), None), NOW);
    assert!(text.contains("\nOn Fri 1 Jan 2027 all $fake6529 is deleted, both the balance and what's still vesting.\n"));
    assert!(
        text.contains(
            "\n4,373.57 of what's vesting now is released by Thu 26 Nov. The rest, 120,221.22, is deleted on Fri 1 \
             Jan with every $fake6529 balance.\n"
        ),
        "{text}"
    );
    // A payout on or after the switch's day is never shown.
    let mut c = v(CHAIN_RV3);
    c["switch"] = json!({ "day": 20781, "date": "2026-11-24", "to_symbol": "$6529" });
    let gone = chain_of(c, Some(v(AWARDS_RV3)), Some(v(DAYS)), None);
    assert!(!render(&gone, NOW).contains("Next payout"));
    assert!(status_row(&gone, NOW).ends_with("; 124,594.79 vesting"));
}

/// `--day`: a settled day, today so far, a day not settled yet, one still
/// to come, one before the chain, one with no award.
#[test]
fn one_day_in_detail() {
    assert_eq!(
        render_day(&rv3(), 20_779, NOW).unwrap(),
        "Sun 22 Nov 2026, in $fake6529:\n\
         \x20 Award            13,482.84: 6,612.00 for blocks, 6,870.84 for votes\n\
         \x20 Blocks made      42\n\
         \x20 Started vesting  Mon 23 Nov, in block 4,612 (final)\n\
         \x20 Released         1,308.05 that day\n\
         \x20 Fees earned      0.03\n\
         \x20 Still vesting    124,594.79 after that day\n\
         This computer ran the validator all that day.\n"
    );
    let sat = render_day(&rv3(), 20_778, NOW).unwrap();
    assert!(sat.ends_with("This computer wasn't running the validator for 2 h 5 min that day.\n"), "{sat}");
    let fri = render_day(&rv3(), 20_777, NOW).unwrap();
    assert!(fri.contains("\n  Blocks made      not known for this day\n"), "{fri}");
    assert!(!fri.contains("This computer"), "the node's record of running doesn't cover it: {fri}");
    // A day that paid nothing names no block's day.
    let mut days = v(DAYS);
    days["days"][0]["paid_day"] = Value::Null;
    days["days"][0]["final"] = json!(false);
    let unpaid = chain_of(v(CHAIN_RV3), Some(v(AWARDS_RV3)), Some(days), None);
    assert!(render_day(&unpaid, 20_779, NOW)
        .unwrap()
        .contains("\n  Started vesting  in block 4,612 (not final yet)\n"));
    assert_eq!(
        render_day(&rv3(), TODAY, NOW).unwrap(),
        "Mon 23 Nov 2026, today so far, in $fake6529:\n\
         \x20 Blocks made      29\n\
         \x20 Votes            1,716\n\
         \x20 Earned so far    about 7,915.62\n\
         \x20 Starts vesting   tomorrow after 00:04 UTC, when the day settles\n"
    );
    assert_eq!(
        render_day(&rv3_with(off_roster), TODAY, NOW).unwrap(),
        "Mon 23 Nov 2026, today so far, in $fake6529:\n  Off the roster, so this validator earns nothing today.\n"
    );
    let ahead = render_day(&rv3(), TODAY + 1, NOW).unwrap_err();
    assert_eq!(ahead.code, crate::cli::exit::USAGE);
    assert_eq!(ahead.msg, "--day: Tue 24 Nov 2026 hasn't come yet");
    let missing = render_day(&rv3(), 20_776, NOW).unwrap_err();
    assert_eq!(
        (missing.code, missing.msg.as_str()),
        (crate::cli::exit::FAILED, "this validator holds no award for Thu 19 Nov 2026")
    );
    let early = render_day(&rv3(), 20_765, NOW).unwrap_err();
    assert_eq!(early.msg, "Sun 8 Nov 2026 is before the 6529 chain's first day, Fri 13 Nov 2026");
    let rebuilt = render_day(&rv3_with(|a| a["totals_from_day"] = json!(20_775)), 20_772, NOW).unwrap_err();
    assert_eq!(
        rebuilt.msg,
        "Sun 15 Nov 2026 is before this validator's records of the 6529 chain, which start on Wed 18 Nov 2026"
    );
    // A day the next payout holds, not settled yet.
    assert_eq!(
        render_day(&rv3_with(several_days), 20_776, NOW).unwrap(),
        "Thu 19 Nov 2026: not settled yet. Its release comes with the next payout, on Tue 24 Nov.\n"
    );
    let stopped = rv3_in("stopped", |_| {});
    assert_eq!(
        render_day(&stopped, 20_779, NOW).unwrap(),
        "6529 chain: stopped, because this release can't follow its blocks.\nDaily TDH signing goes on while this \
         release still reads Ethereum. validator update check looks for a release that follows the chain.\n"
    );
}

/// `--json`: each route's body as the node sent it, byte for byte, in one
/// object; null where the node had none to give; indented exactly as
/// serde_json indents, with the node's key order.
#[test]
fn json_passes_the_bodies_through_unchanged() {
    let typed_chain: ChainView = serde_json::from_str(CHAIN_RV3).unwrap();
    let typed_awards: AwardsView = serde_json::from_str(AWARDS_RV3).unwrap();
    let typed_days: AwardDays = serde_json::from_str(DAYS).unwrap();
    // As the node sends them: its types, compact.
    let bodies = Bodies {
        chain: Some(serde_json::to_vec(&typed_chain).unwrap()),
        awards: Some(serde_json::to_vec(&typed_awards).unwrap()),
        days: Some(serde_json::to_vec(&typed_days).unwrap()),
        me: None,
    };
    let text = |b: &Option<Vec<u8>>| String::from_utf8(b.clone().unwrap()).unwrap();
    let line = json_text(&bodies, true);
    assert!(!line.contains('\n'));
    assert!(line.starts_with(&format!("{{\"chain\":{}", text(&bodies.chain))));
    assert!(line.contains(&format!("\"awards\":{},", text(&bodies.awards))));
    assert!(line.ends_with(&format!("\"days\":{},\"me\":null}}", text(&bodies.days))));
    let back = v(&line);
    assert_eq!(back["chain"], v(CHAIN_RV3));
    assert_eq!(back["awards"], v(AWARDS_RV3));
    assert_eq!(back["days"], v(DAYS));
    assert_eq!(back["me"], Value::Null);
    // Indented: serde_json's own layout of the same values, in the node's
    // order (its types' field order, not sorted).
    #[derive(serde::Serialize)]
    struct All<'a> {
        chain: &'a ChainView,
        awards: &'a AwardsView,
        days: &'a AwardDays,
        me: Option<&'a ChainMe>,
    }
    let all = All { chain: &typed_chain, awards: &typed_awards, days: &typed_days, me: None };
    assert_eq!(json_text(&bodies, false), serde_json::to_string_pretty(&all).unwrap());
    // A body sent with spaces in it still prints on one line, unchanged
    // inside its strings.
    let spaced =
        Bodies { me: Some(br#"{ "keys" : [ ], "wallet" : "a, {b}: [c] \" d" }"#.to_vec()), ..Bodies::default() };
    assert_eq!(
        json_text(&spaced, true),
        r#"{"chain":null,"awards":null,"days":null,"me":{"keys":[],"wallet":"a, {b}: [c] \" d"}}"#
    );
    assert_eq!(v(&json_text(&spaced, false))["me"]["wallet"], json!("a, {b}: [c] \" d"));
    assert_eq!(json_text(&Bodies::default(), true), r#"{"chain":null,"awards":null,"days":null,"me":null}"#);
}

/// The routes asked, the days' range, and the bodies kept byte for byte; a
/// 404 and a 503 from the awards, and no chain at all.
#[test]
fn read_asks_the_chain_routes_and_keeps_their_bodies() {
    let compact = |s: &str| serde_json::to_string(&v(s)).unwrap();
    let (chain, awards, days, me) = (compact(CHAIN_RV3), compact(AWARDS_RV3), compact(DAYS), compact(ME));
    let (url, rx) = serve_routes(
        "tok",
        vec![
            ("/api/v1/chain".into(), answer(200, &chain)),
            ("/api/v1/awards".into(), answer(200, &awards)),
            ("/api/v1/awards/days?from=20773&to=20780".into(), answer(200, &days)),
            ("/api/v1/chain/me".into(), answer(200, &me)),
        ],
    );
    let api = Api::new(&url, "tok").unwrap();
    let (c, b) = read(&api, DaysAsked::LastWeek, true, NOW).unwrap().expect("a chain");
    assert_eq!(c.days.as_ref().map(Vec::len), Some(3));
    assert!(c.me.is_some());
    assert_eq!(b.chain.as_deref(), Some(chain.as_bytes()));
    assert_eq!(b.awards.as_deref(), Some(awards.as_bytes()));
    assert_eq!(b.days.as_deref(), Some(days.as_bytes()));
    assert_eq!(b.me.as_deref(), Some(me.as_bytes()));
    let asked: Vec<String> = rx.try_iter().collect();
    assert_eq!(
        asked,
        [
            "GET /api/v1/chain HTTP/1.1",
            "GET /api/v1/awards HTTP/1.1",
            "GET /api/v1/awards/days?from=20773&to=20780 HTTP/1.1",
            "GET /api/v1/chain/me HTTP/1.1"
        ]
    );

    // One day, and no keys asked for.
    let (url, rx) = serve_routes(
        "tok",
        vec![
            ("/api/v1/chain".into(), answer(200, &chain)),
            ("/api/v1/awards".into(), answer(200, &awards)),
            ("/api/v1/awards/days?from=20779&to=20779".into(), answer(200, &days)),
        ],
    );
    let (_, b) = read(&Api::new(&url, "tok").unwrap(), DaysAsked::One(20_779), false, NOW).unwrap().unwrap();
    assert!(b.me.is_none());
    assert_eq!(rx.try_iter().count(), 3);

    // The awards not read yet (503), or no account (404): no days asked.
    for (status, unread) in [(503, true), (404, false)] {
        let (url, rx) = serve_routes(
            "tok",
            vec![
                ("/api/v1/chain".into(), answer(200, &chain)),
                ("/api/v1/awards".into(), answer(status, r#"{"error":"x"}"#)),
            ],
        );
        let (c, b) = read(&Api::new(&url, "tok").unwrap(), DaysAsked::LastWeek, false, NOW).unwrap().unwrap();
        assert_eq!(matches!(c.awards, Awards::NotRead), unread);
        assert_eq!(matches!(c.awards, Awards::NoAccount), !unread);
        assert!(b.awards.is_none() && b.days.is_none() && c.days.is_none());
        assert_eq!(rx.try_iter().count(), 2);
    }

    // The keys failing leave the figures be.
    let (url, _rx) = serve_routes(
        "tok",
        vec![
            ("/api/v1/chain".into(), answer(200, &chain)),
            ("/api/v1/awards".into(), answer(200, &awards)),
            ("/api/v1/chain/me".into(), answer(500, r#"{"error":"broken"}"#)),
        ],
    );
    let (c, b) = read(&Api::new(&url, "tok").unwrap(), DaysAsked::None, true, NOW).unwrap().unwrap();
    assert!(matches!(c.awards, Awards::Here(_)) && c.me.is_none() && b.me.is_none());

    // No chain on this computer.
    let (url, _rx) = serve_routes("tok", vec![]);
    assert!(read(&Api::new(&url, "tok").unwrap(), DaysAsked::LastWeek, true, NOW).unwrap().is_none());
    // Another error stops it.
    let (url, _rx) = serve_routes("tok", vec![("/api/v1/chain".into(), answer(500, r#"{"error":"broken"}"#))]);
    assert_eq!(
        read(&Api::new(&url, "tok").unwrap(), DaysAsked::None, false, NOW).unwrap_err(),
        ApiError::Status(500, "broken".into())
    );
}

/// `validator status` keeps the chain's own view when another route fails,
/// so its row and the rule changes coming still show.
#[test]
fn status_reads_the_chain_alone_when_the_awards_fail() {
    let chain = serde_json::to_string(&v(CHAIN_RV1)).unwrap();
    let (url, _rx) = serve_routes(
        "tok",
        vec![
            ("/api/v1/chain".into(), answer(200, &chain)),
            ("/api/v1/awards".into(), answer(500, r#"{"error":"broken"}"#)),
        ],
    );
    let c = for_status(&Api::new(&url, "tok").unwrap(), false, NOW).expect("an answer").expect("a chain");
    assert!(matches!(c.awards, Awards::Unknown));
    assert_eq!(status_row(&c, NOW), "following");
    assert_eq!(c.view.pending.len(), 1);
    let (url, _rx) = serve_routes("tok", vec![]);
    assert!(for_status(&Api::new(&url, "tok").unwrap(), false, NOW).expect("an answer").is_none());
}

/// Exit 3 when the validator isn't running, as `validator status`: no
/// run/api.json, or nothing at the address it names; with --json too.
#[test]
fn a_validator_that_isnt_running_exits_3() {
    let d = std::env::temp_dir().join(format!("validator-awards-off-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("run")).unwrap();
    let data = DataDir::new(&d);
    let f = once(&Parsed::default(), &data, None, false).unwrap_err();
    assert_eq!(f.code, crate::cli::exit::WAITING);
    assert!(f.msg.starts_with("the validator isn't running. Open 6529 Validator to start it"), "{}", f.msg);
    let json = Parsed { switches: vec!["--json".into()], ..Parsed::default() };
    assert_eq!(once(&json, &data, Some(20_779), false).unwrap_err().code, crate::cli::exit::WAITING);
    // A file left by a validator that stopped: nothing answers there.
    let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", gone.local_addr().unwrap());
    drop(gone);
    let f = node_api::paths::ApiFile { url, token: "t".into(), pid: 1 };
    std::fs::write(data.api_file(), serde_json::to_vec(&f).unwrap()).unwrap();
    assert_eq!(once(&json, &data, None, true).unwrap_err().code, crate::cli::exit::WAITING);
    let _ = std::fs::remove_dir_all(&d);
}

/// The whole command against a running validator: plain, JSON, and a day
/// with no award (exit 1, as `validator status --day` for a day it has no
/// record of).
#[test]
fn the_command_reads_a_running_validator() {
    let compact = |s: &str| serde_json::to_string(&v(s)).unwrap();
    let today = u32::try_from(common::unix_now() / 86_400).unwrap();
    let mut chain = v(CHAIN_RV3);
    chain["head"]["time"] = json!(u64::from(today) * DAY);
    let mut awards = v(AWARDS_RV3);
    awards["today"]["day"] = json!(today);
    awards["next_payout"] = Value::Null;
    let from = today - LAST_DAYS;
    let d = std::env::temp_dir().join(format!("validator-awards-on-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("run")).unwrap();
    let data = DataDir::new(&d);
    let serve = |days_route: String, days_body: String| {
        let (url, rx) = serve_routes(
            "tok",
            vec![
                ("/api/v1/chain".to_string(), answer(200, &chain.to_string())),
                ("/api/v1/awards".to_string(), answer(200, &awards.to_string())),
                ("/api/v1/chain/me".to_string(), answer(200, &compact(ME))),
                (days_route, answer(200, &days_body)),
            ],
        );
        let f = node_api::paths::ApiFile { url, token: "tok".into(), pid: 1 };
        std::fs::write(data.api_file(), serde_json::to_vec(&f).unwrap()).unwrap();
        rx
    };
    let week = format!("/api/v1/awards/days?from={from}&to={today}");
    let rx = serve(week.clone(), compact(DAYS));
    once(&Parsed::default(), &data, None, false).unwrap();
    let asked: Vec<String> = rx.try_iter().collect();
    assert!(asked.iter().any(|l| l.contains(&week)), "{asked:?}");
    assert!(!asked.iter().any(|l| l.contains("/chain/me")), "the words name no keys: {asked:?}");
    let json = Parsed { switches: vec!["--json".into()], ..Parsed::default() };
    let rx = serve(week, compact(DAYS));
    once(&json, &data, None, true).unwrap();
    assert!(rx.try_iter().any(|l| l.contains("/chain/me")));
    let day = today - 1;
    let _rx = serve(format!("/api/v1/awards/days?from={day}&to={day}"), r#"{"account":"0x","days":[]}"#.into());
    assert_eq!(once(&Parsed::default(), &data, Some(day), false).unwrap_err().code, crate::cli::exit::FAILED);
    let _ = std::fs::remove_dir_all(&d);
}

/// `validator status`: the chain's row beside the others, before Update,
/// and the section before the alerts; without the chain, as before.
#[test]
fn status_shows_the_chain() {
    use crate::status::{render_full, render_lean, render_lean_with, Source};
    let s = crate::status::tests::sample();
    let row = status_row(&rv3(), NOW);
    let lean = render_lean_with(&s, &Source::Live, None, Some(&row));
    assert!(lean.contains(&format!("\n  {:<15} {row}\n", "6529 chain")), "{lean}");
    assert!(!render_lean(&s, &Source::Live, None).contains("6529 chain "));
    let full = render_full(&s, &Source::Live, None, &status_section(&rv3(), NOW));
    assert!(
        full.contains("\n\n6529 chain: following\n  Currency: $fake6529, a test currency.\n  Newest block"),
        "{full}"
    );
    plain(&status_section(&rv3(), NOW).join("\n"));
    plain(&row);
}
