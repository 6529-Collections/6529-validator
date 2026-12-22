//! The shell of OTHER_KEY_STOPPED (`node_api::other_keys`, rc.27): what this
//! computer knows of its account's keys on other computers, as Keys' account
//! keys know it (`api.rs`), and the alert raised and cleared from it.
//!
//! The keys are [`crate::account::other_keys`]'s, the list Keys shows. The
//! days each signed are Keys': [`crate::members::known_days`] (a day's FINAL
//! STRONG certificate here, and the record of who signed). The days each
//! missed are the record's ([`crate::books::Settings::signers_missed`]):
//! those whose roster held it and whose final certificate lacks it, kept
//! across restarts as the signers are, so they outlast the cycles in
//! memory. A day the evidence book voids the key's votes for (its double
//! vote, whose bar starts the next day) is neither. Whether a key counts
//! now is today's roster, so the pass waits
//! until this computer has resolved it: before then a key's standing is its
//! grants' alone, with no bar, exclusion or TDH, and nothing is raised or
//! cleared on it.
//!
//! The pass runs at most once a minute (protocol time), and at once after a
//! start.

use crate::core::{day_of, Core};
use node_api::hex::{h32, key_code, parse32};
use node_api::other_keys::{Held, OtherKey, OTHER_KEY_STOPPED};
use node_api::sm::alerts::id_of;
use node_api::status::STANDING_AUTHORIZED;
use node_api::types::AlertKey;
use std::collections::BTreeSet;

/// How often the pass runs, in protocol seconds.
pub const EVERY_SECS: u64 = 60;

/// The account's keys on other computers as the alert reads them; empty
/// for an account on one computer.
pub fn inputs(core: &Core, today: u32) -> Vec<OtherKey> {
    let keys = crate::account::other_keys(core, today);
    if keys.is_empty() {
        return Vec::new();
    }
    let (live, _) = crate::members::known_days(core, today.saturating_add(1));
    let book = &core.settings;
    let excl = &core.exclusions.book;
    // 0.31.7, the family pack: with two or more accounts here, the account
    // each key serves (the one holding the wallet whose authorization lists
    // it), by its short address, so the words say whose it is.
    let here = crate::account::accounts_here(core, today);
    let account_of = |wallet: &str| {
        here.iter().find(|a| a.wallets.iter().any(|w| w.to_string().eq_ignore_ascii_case(wallet))).map(|a| {
            let s = a.address.to_string();
            format!("{}…{}", &s[..6], &s[s.len() - 4..])
        })
    };
    keys.into_iter()
        .map(|(kid, pubkey)| {
            let id = h32(&kid);
            let mut signed: BTreeSet<u32> = book.signers.get(&id).cloned().unwrap_or_default();
            signed.extend(live.iter().filter(|(_, s)| s.contains(&kid)).map(|(d, _)| *d));
            let mut missed = book.signers_missed.get(&id).cloned().unwrap_or_default();
            // A day the evidence book voids the key's votes for (a double
            // vote: protocol exclusion.rs) is neither signed nor missed.
            signed.retain(|d| !excl.is_void(*d, &kid));
            missed.retain(|d| !excl.is_void(*d, &kid));
            let st = crate::standing::standing(core, today, &kid);
            let wallet = st.authz.as_ref().map(|a| a.wallet.to_string()).unwrap_or_default();
            OtherKey {
                key_id: kid,
                code: key_code(&pubkey),
                account: account_of(&wallet),
                wallet,
                counts: st.standing == STANDING_AUTHORIZED,
                signed,
                missed,
            }
        })
        .collect()
}

/// The OTHER_KEY_STOPPED alerts held, with the keys each names.
fn held(core: &Core) -> Vec<Held> {
    core.alerts
        .by_id
        .values()
        .filter(|a| a.code == OTHER_KEY_STOPPED)
        .filter_map(|a| {
            let keys =
                a.subjects.iter().filter_map(|s| AlertKey::parse(s)).filter_map(|k| parse32(&k.key_id).ok()).collect();
            Some(Held { day: a.cycle_day?, keys })
        })
        .collect()
}

/// The pass ([`node_api::other_keys::plan`]): clears the alerts that end
/// or name other keys now, and raises each alert to raise, its keys as its
/// subjects ([`AlertKey`], served as the alert's `keys`). Once a minute,
/// and only on today's resolved roster.
pub fn alerts(core: &mut Core) {
    if core.other_keys_at != 0 && core.now < core.other_keys_at.saturating_add(EVERY_SECS) {
        return;
    }
    core.other_keys_at = core.now.max(1);
    let today = day_of(core.now);
    if core.cycles.get(&today).and_then(|c| c.resolved.as_ref()).is_none() {
        return;
    }
    let keys = inputs(core, today);
    let held = held(core);
    if keys.is_empty() && held.is_empty() {
        return;
    }
    let plan = node_api::other_keys::plan(&keys, &held);
    for day in plan.clear {
        core.clear_alert(&id_of(OTHER_KEY_STOPPED, Some(day)));
    }
    for a in plan.raise {
        for (kid, _, wallet) in &a.keys {
            let subject = AlertKey { key_id: h32(kid), wallet: wallet.clone() }.subject();
            core.alert_about(node_api::other_keys::LEVEL, OTHER_KEY_STOPPED, Some(a.day), &subject, a.words.clone());
        }
        // Each key it names is saved with it (the book saves a new alert
        // with its first subject only).
        core.dirty.alerts = true;
    }
}
