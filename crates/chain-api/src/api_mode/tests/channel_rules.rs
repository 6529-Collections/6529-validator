//! `GET /v1/channel-rules`: 6529 AI's paid channels' deposits and
//! lifetimes (P61 "6529 AI's paid channels: rule version 15") in the rule
//! set at the read's next slot, with `at=head` the one a CHANNEL_OPEN sent
//! now meets and by default the one after the finalized block, for the
//! screen that opens a channel: `null` before rule version 15, row 15's
//! entry values under it, and a later rule version's own values from the
//! slot its entry is in force.

use super::*;
use chain_tx::ai_channels::{check_open, ChannelOpen};
use chain_tx::codes::{Reject, FIELD_BOUND};
use chain_tx::header::TxHeader;
use chain_tx::params::{CH_MAX_LIFETIME, CH_MIN_DEPOSIT};

const DAY_MS: u64 = 86_400_000;
const ONE: u128 = 1_000_000_000_000_000_000;

/// The views of `state()` under `rules` at every slot: the head at slot
/// 12, the finalized block at slot 10.
fn views_under(rules: Rules) -> Views {
    let entries = vec![Entry::new(1, Rules::v1(NID).params(), 0, T0)];
    views_with(&state(), None, Schedule::new(entries, NID).map_rule_sets(move |_| rules.clone()))
}

/// The views of `state()` with rule version 15's channels from slot 0 and
/// `later` from slot `from` on, its schedule's entry 2.
fn views_from(later: Rules, from: u64) -> Views {
    let channels = Rules::ai_channels_preview(NID);
    let t = T0 + from * u64::from(channels.slot_ms);
    let entries = vec![Entry::new(1, Rules::v1(NID).params(), 0, T0), Entry::new(2, vec![], from, t)];
    let sets = move |r: &Rules| if r.version < 2 { channels.clone() } else { later.clone() };
    views_with(&state(), None, Schedule::new(entries, NID).map_rule_sets(sets))
}

/// `GET /v1/channel-rules?at={at}` on `views`: its `data`.
fn read(name: &str, views: Views, at: &str) -> J {
    let hub = Hub::open(&dir(name)).unwrap();
    hub.set_views(views);
    hub.add_tdh(TdhHeld::of(&held_lists(), TDH_DAY).unwrap());
    ok(&hub, &format!("/v1/channel-rules?at={at}"))["data"].clone()
}

/// Row 15's entry values: 0.1 to 10 $fake6529, an hour to 90 days, and a
/// day's grace.
fn entry_values() -> J {
    json!({
        "minDeposit": "100000000000000000",
        "maxDeposit": "10000000000000000000",
        "minLifetimeMs": 3_600_000,
        "maxLifetimeMs": 90 * DAY_MS,
        "graceMs": DAY_MS,
    })
}

/// Rule version 15's channels with a later rule version's entry, as its
/// params set them: CH_MIN_DEPOSIT one $fake6529 and CH_MAX_LIFETIME 30
/// days.
fn later() -> Rules {
    let channels = Rules::ai_channels_preview(NID);
    let mut r = Rules { version: channels.version + 1, ..channels };
    let p = [(CH_MIN_DEPOSIT, ONE.to_be_bytes().to_vec()), (CH_MAX_LIFETIME, (30 * DAY_MS).to_be_bytes().to_vec())];
    assert!(r.apply_params(&p).is_ok(), "the later entry's params apply");
    r
}

/// The later rule version's values: its own minimum deposit and longest
/// lifetime, row 15's for the rest.
fn later_values() -> J {
    json!({
        "minDeposit": ONE.to_string(),
        "maxDeposit": "10000000000000000000",
        "minLifetimeMs": 3_600_000,
        "maxLifetimeMs": 30 * DAY_MS,
        "graceMs": DAY_MS,
    })
}

/// No channels under rule version 14, so `null`; row 15's entry values
/// under rule version 15, at the head and at the finalized block; and a
/// rule set's own values where it holds others.
#[test]
fn the_channel_rules_read_gives_the_rule_sets_deposits_and_lifetimes() {
    let channels = Rules::ai_channels_preview(NID);
    let last = chain_tx::ai_channels::RULE_VERSION - 1;
    let mut before = channels.clone();
    before.define(chain_tx::versions::definition(last).unwrap());
    let before = Rules { version: last, ..before };
    assert!(!before.ai_channels(), "rule version 14 runs no channels");
    assert!(read("channel-rules-rv14", views_under(before), "head").is_null());
    for at in ["head", "finalized"] {
        let got = read(&format!("channel-rules-rv15-{at}"), views_under(channels.clone()), at);
        assert_eq!(got, entry_values(), "{at}");
    }
    let own = Rules { ch_min_deposit: 1, ch_max_deposit: 5 * ONE, ch_grace: 2 * DAY_MS, ..channels };
    assert_eq!(
        read("channel-rules-own", views_under(own), "head"),
        json!({
            "minDeposit": "1",
            "maxDeposit": (5 * ONE).to_string(),
            "minLifetimeMs": 3_600_000,
            "maxLifetimeMs": 90 * DAY_MS,
            "graceMs": 2 * DAY_MS,
        })
    );
}

/// A later rule version's values show from the slot its entry is in
/// force: with `at=head` once a CHANNEL_OPEN sent now meets them, by
/// default only once the finalized block is the slot before. With entry 2
/// at slot 13, the head at slot 12 reads them, its next slot 13, and the
/// finalized block at slot 10 still reads row 15's, its next slot 11. With
/// entry 2 at slot 14 both read row 15's. Step 6 holds the deposits the
/// read gives: one base unit below `minDeposit` and above `maxDeposit` are
/// refused (0x0109 naming field 2), at them not.
#[test]
fn a_later_rule_versions_values_show_from_the_slot_it_is_in_force() {
    assert_eq!(read("channel-rules-at-13-head", views_from(later(), 13), "head"), later_values());
    assert_eq!(read("channel-rules-at-13-final", views_from(later(), 13), "finalized"), entry_values());
    assert_eq!(read("channel-rules-at-14-head", views_from(later(), 14), "head"), entry_values());

    let got = read("channel-rules-step-6", views_from(later(), 13), "head");
    let amount = |k: &str| got[k].as_str().unwrap().parse::<u128>().unwrap();
    let (min, max) = (amount("minDeposit"), amount("maxDeposit"));
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(&[0xC3; 20]);
    let mut provider = [0u8; 32];
    provider[12..].copy_from_slice(&[0xB2; 20]);
    let h = TxHeader { key_id: address_word(&wallet(1)), ..TxHeader::default() };
    let open = |amount: u128| ChannelOpen { provider, amount, expires_at: 1, key_type: 1, key: word };
    let r = later();
    for edge in [min, max] {
        assert_eq!(check_open(&open(edge), &h, &r), Ok(()), "{edge}");
    }
    for refused in [min - 1, max + 1] {
        assert_eq!(check_open(&open(refused), &h, &r), Err(Reject::field(FIELD_BOUND, 2, 0)), "{refused}");
    }
}
