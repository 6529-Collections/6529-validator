//! OTHER_KEY_STOPPED (rc.27): an alert on each of an account's computers
//! when one of the account's keys on another computer, not one of this
//! computer's own, stops signing. Its code, level and words are here, for
//! the validator that raises it, `validator status` and the page; [`plan`]
//! says what the node raises and clears, from what this computer knows of
//! each such key ([`OtherKey`]) and the alerts it holds ([`Held`]).
//!
//! **What is known here** is what Keys knows (rc.26): who signed a day,
//! from a day's FINAL STRONG certificate this computer holds and the record
//! of who signed, kept across restarts; and the record's misses, the days
//! whose roster held the key and whose final certificate lacks its
//! signature. Any other day is not known here, and never a miss; nor is a
//! day the evidence book voids the key's votes for (its double vote).
//!
//! **The rule.** A key stopped when it counts for the account now (on
//! today's roster), signed day L, the newest day it is known to have
//! signed, and missed D, the first day after L it is known to have missed;
//! every day between them is unknown here, or one its roster didn't hold
//! it. Its alert is about L, and says the key hasn't signed since L: the
//! keys that stopped after one same day are one alert, which names each.
//! A key that stays stopped stays in its one alert, however many days pass.
//! On a small network a stopped computer can carry so much of the weight
//! that no day after its stop is STRONG; then no day after L is known here,
//! and no alert comes. That is the rule: an unknown day is never a miss.
//!
//! **It ends only on something known**: a newer day the key signed, the
//! key no longer on today's roster, or the key gone from the account's
//! keys (left, retired, replaced). L or D merely ceasing to be known (the
//! record keeps 45 days) ends nothing. When one of an alert's keys ends
//! and another doesn't, or another key stops after the same day, the alert
//! is cleared and raised again with the keys it names now: its id is
//! `OTHER_KEY_STOPPED:<L>`, one per day by the alerts machine's id shape
//! (`crate::sm::alerts::id_of`), so it can't name keys one at a time.
//!
//! It is AL2, a Holder alert that needs the holder while open
//! ([`crate::alerts::spec`]): kept across restarts, and ended by the node
//! once the holder's step (the computer back, or its key taken out) shows.

use crate::types::AlertLevel;
use std::collections::{BTreeMap, BTreeSet};

/// The code.
pub const OTHER_KEY_STOPPED: &str = "OTHER_KEY_STOPPED";

/// Its level.
pub const LEVEL: AlertLevel = AlertLevel::AL2;

/// A keyId.
pub type KeyId = [u8; 32];

/// What this computer knows of one of its account's keys on another
/// computer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OtherKey {
    /// Its keyId.
    pub key_id: KeyId,
    /// What the words call it: its key code (`c10ad001`).
    pub code: String,
    /// The wallet whose authorization lists it (`0x` hex), as the alert's
    /// keys name it.
    pub wallet: String,
    /// 0.31.7, the family pack: the address of the account it serves
    /// (`0x1234…cdef`), where this computer signs for two or more accounts,
    /// so the words say whose it is; `None` with one account, whose words
    /// stay as rc.27's.
    pub account: Option<String>,
    /// It counts for the account now: today's roster holds it.
    pub counts: bool,
    /// The days this computer knows it signed.
    pub signed: BTreeSet<u32>,
    /// The days this computer knows its roster held it and it didn't sign.
    pub missed: BTreeSet<u32>,
}

/// An OTHER_KEY_STOPPED alert the node holds: its day L and its keys.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Held {
    /// L.
    pub day: u32,
    /// The keys it names.
    pub keys: BTreeSet<KeyId>,
}

/// One alert to raise: the keys that haven't signed since `day`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stopped {
    /// L, the newest day they are known to have signed.
    pub day: u32,
    /// Each key, as `(keyId, code, wallet)`, by code.
    pub keys: Vec<(KeyId, String, String)>,
    /// The words.
    pub words: String,
}

/// What the pass does: clear these days' alerts, then raise these.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    /// The days whose alert ends, or is raised again with other keys.
    pub clear: Vec<u32>,
    /// The alerts to raise.
    pub raise: Vec<Stopped>,
}

/// `k`'s stop by the module's rule, as `(L, D)`; `None` while it signs, or
/// while this computer can't tell.
pub fn stopped(k: &OtherKey) -> Option<(u32, u32)> {
    if !k.counts {
        return None;
    }
    let last = *k.signed.last()?;
    let day = *k.missed.range(last.checked_add(1)?..).next()?;
    Some((last, day))
}

/// Whether a held alert about `day` still holds for `k`: nothing known
/// ends it (a newer day signed, off today's roster).
fn holds(k: &OtherKey, day: u32) -> bool {
    k.counts && k.signed.range(day.saturating_add(1)..).next().is_none()
}

/// What to clear and raise, from the account's keys on other computers
/// and the alerts held: each held alert keeps the keys nothing known ended
/// (a key no longer among `keys` has left the account); each other key
/// that stopped joins the alert of its L.
pub fn plan(keys: &[OtherKey], held: &[Held]) -> Plan {
    let by_id: BTreeMap<&KeyId, &OtherKey> = keys.iter().map(|k| (&k.key_id, k)).collect();
    let mut want: BTreeMap<u32, BTreeSet<KeyId>> = BTreeMap::new();
    let mut named: BTreeSet<KeyId> = BTreeSet::new();
    for h in held {
        for id in &h.keys {
            if by_id.get(id).is_some_and(|k| holds(k, h.day)) {
                want.entry(h.day).or_default().insert(*id);
                named.insert(*id);
            }
        }
    }
    for k in keys.iter().filter(|k| !named.contains(&k.key_id)) {
        if let Some((last, _)) = stopped(k) {
            want.entry(last).or_default().insert(k.key_id);
        }
    }
    let had: BTreeMap<u32, &BTreeSet<KeyId>> = held.iter().map(|h| (h.day, &h.keys)).collect();
    let clear = held.iter().filter(|h| want.get(&h.day) != Some(&h.keys)).map(|h| h.day).collect();
    let raise = want
        .into_iter()
        .filter(|(day, ids)| had.get(day).copied() != Some(ids))
        .map(|(day, ids)| {
            let mut ks: Vec<&OtherKey> = ids.iter().filter_map(|id| by_id.get(id).copied()).collect();
            ks.sort_by(|a, b| a.code.cmp(&b.code).then(a.key_id.cmp(&b.key_id)));
            let labels = labels(&ks);
            let codes: Vec<&str> = labels.iter().map(String::as_str).collect();
            Stopped {
                day,
                keys: ks.iter().map(|k| (k.key_id, k.code.clone(), k.wallet.clone())).collect(),
                words: words(&codes, day),
            }
        })
        .collect();
    Plan { clear, raise }
}

/// What the words call each key: its code, and on a computer with two or
/// more accounts the account it serves (0.31.7): "c10ad001 for 0x5e12…a83c";
/// keys all of one account name it once, after the last.
fn labels(ks: &[&OtherKey]) -> Vec<String> {
    let first = ks.first().and_then(|k| k.account.as_ref());
    let one = ks.iter().all(|k| k.account.as_ref() == first);
    let last = ks.len().saturating_sub(1);
    ks.iter()
        .enumerate()
        .map(|(i, k)| match &k.account {
            Some(a) if !one || i == last => format!("{} for {a}", k.code),
            _ => k.code.clone(),
        })
        .collect()
}

/// "Sun 22 Nov" for a day.
pub fn short_date(day: u32) -> String {
    let full = crate::updates::date_words(day);
    match full.rsplit_once(' ') {
        Some((d, _year)) => d.to_string(),
        None => full,
    }
}

/// The words: "Your validator c10ad001 on another computer hasn't signed
/// since Sun 22 Nov." Several keys of one day together: "Your validators a
/// and b on other computers haven't signed since Sun 22 Nov."
pub fn words(codes: &[&str], since: u32) -> String {
    let day = short_date(since);
    match codes {
        [one] => format!("Your validator {one} on another computer hasn't signed since {day}."),
        _ => format!("Your validators {} on other computers haven't signed since {day}.", and_list(codes)),
    }
}

/// Where the holder sees each key's computer.
const WHERE: &str = "The Keys page shows where";

/// `validator status`'s step for the alert, from the node's [`words`]:
/// "Check that the computer running c10ad001 is on and its validator is
/// running. The Keys page shows where it runs."
pub fn step(message: &str) -> String {
    let named = |prefix: &str, end: &str| Some(message.strip_prefix(prefix)?.split_once(end)?.0.to_string());
    if let Some(one) = named("Your validator ", " on another computer") {
        return format!("Check that the computer running {one} is on and its validator is running. {WHERE} it runs.");
    }
    if let Some(many) = named("Your validators ", " on other computers") {
        let what = format!("the computers running {many} are on and their validators are running");
        return format!("Check that {what}. {WHERE} they run.");
    }
    format!("Check that your other computers are on and their validators are running. {WHERE} they run.")
}

/// `a`, `a and b`, `a, b and c`.
fn and_list(items: &[&str]) -> String {
    match items {
        [] => String::new(),
        [one] => (*one).to_string(),
        [rest @ .., last] => format!("{} and {last}", rest.join(", ")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mon 23 Nov 2026 (`date_words`).
    const D: u32 = 20_780;

    fn key(n: u8, signed: &[u32], missed: &[u32]) -> OtherKey {
        OtherKey {
            key_id: [n; 32],
            code: format!("c0de00{n:02x}"),
            wallet: format!("0x{}", "ab".repeat(20)),
            account: None,
            counts: true,
            signed: signed.iter().copied().collect(),
            missed: missed.iter().copied().collect(),
        }
    }

    fn held(day: u32, ids: &[u8]) -> Held {
        Held { day, keys: ids.iter().map(|n| [*n; 32]).collect() }
    }

    /// Signed D - 1, missed D: stopped after D - 1, in the brief's words.
    #[test]
    fn a_key_that_signed_a_day_and_missed_the_next_has_stopped() {
        let k = key(1, &[D - 2, D - 1], &[D]);
        assert_eq!(stopped(&k), Some((D - 1, D)));
        let p = plan(&[k], &[]);
        assert!(p.clear.is_empty());
        assert_eq!(p.raise.len(), 1);
        assert_eq!(p.raise[0].day, D - 1);
        assert_eq!(p.raise[0].keys, vec![([1; 32], "c0de0001".to_string(), format!("0x{}", "ab".repeat(20)))]);
        assert_eq!(p.raise[0].words, "Your validator c0de0001 on another computer hasn't signed since Sun 22 Nov.");
        // Held already, as it is: nothing to do.
        assert_eq!(plan(&[key(1, &[D - 1], &[D])], &[held(D - 1, &[1])]), Plan::default());
    }

    /// A day not known here, or whose roster didn't hold the key, is never
    /// a miss: the stop is the first day after L known missed, the days
    /// between unknown (the judge's ruling, rc.27: a weak day doesn't hide a
    /// real stop). Nothing known missed after L: nothing.
    #[test]
    fn the_stop_is_the_first_day_after_the_last_signature_known_missed() {
        assert_eq!(stopped(&key(1, &[D - 3], &[D])), Some((D - 3, D)), "D - 2 and D - 1 unknown");
        assert_eq!(stopped(&key(1, &[D - 1], &[])), None, "D not known: never a miss");
        assert_eq!(stopped(&key(1, &[D - 1, D], &[D - 2])), None, "it signs");
        assert_eq!(stopped(&key(1, &[], &[D - 1, D])), None, "never known to have signed");
        // A miss before its newest signature isn't its stop.
        assert_eq!(stopped(&key(1, &[D - 3, D - 1], &[D - 2, D])), Some((D - 1, D)));
    }

    /// A key that doesn't count now (off today's roster: left, barred, its
    /// account without TDH or excluded) never raises.
    #[test]
    fn a_key_that_doesnt_count_never_raises() {
        let mut k = key(1, &[D - 1], &[D]);
        k.counts = false;
        assert_eq!(stopped(&k), None);
        assert!(plan(&[k], &[]).raise.is_empty());
    }

    /// A key stopped long ago that still counts: one alert, about its last
    /// day signed, never one a day since.
    #[test]
    fn a_key_stopped_long_ago_is_one_alert_about_its_last_day_signed() {
        let missed: Vec<u32> = (D - 19..=D).collect();
        let p = plan(&[key(1, &[D - 21, D - 20], &missed)], &[]);
        assert_eq!(p.raise.iter().map(|s| s.day).collect::<Vec<_>>(), vec![D - 20]);
        assert_eq!(p.raise[0].words, "Your validator c0de0001 on another computer hasn't signed since Tue 3 Nov.");
    }

    /// Ends only on what is known: a newer day signed, off today's roster,
    /// or gone from the account's keys. Its days merely ceasing to be known
    /// (the record drops them after 45 days) keep it.
    #[test]
    fn a_held_alert_ends_only_on_what_is_known() {
        let h = [held(D - 1, &[1])];
        // L and D no longer known: kept, and no second alert.
        assert_eq!(plan(&[key(1, &[], &[])], &h), Plan::default());
        assert_eq!(plan(&[key(1, &[D - 30], &[D - 29])], &h), Plan::default(), "an older stop isn't raised beside it");
        // A newer signature: it ends, and a new stop after it is raised.
        assert_eq!(plan(&[key(1, &[D + 2], &[])], &h), Plan { clear: vec![D - 1], raise: vec![] });
        let p = plan(&[key(1, &[D + 2], &[D + 3])], &h);
        assert_eq!((p.clear, p.raise.iter().map(|s| s.day).collect::<Vec<_>>()), (vec![D - 1], vec![D + 2]));
        // Off today's roster: it ends.
        let mut off = key(1, &[D - 1], &[D]);
        off.counts = false;
        assert_eq!(plan(&[off], &h), Plan { clear: vec![D - 1], raise: vec![] });
        // Gone from the account's keys: it ends.
        assert_eq!(plan(&[], &h), Plan { clear: vec![D - 1], raise: vec![] });
    }

    /// Two keys that stopped after one day: one alert naming both, plainly.
    /// When one signs again the alert is raised again naming the other
    /// (its id is one per day), and a third that stops after the same day
    /// joins it the same way.
    #[test]
    fn keys_that_stopped_after_one_day_are_one_alert_naming_each() {
        let keys = [key(2, &[D - 1], &[D]), key(1, &[D - 1], &[D]), key(3, &[D - 2], &[D - 1]), key(4, &[D], &[])];
        let p = plan(&keys, &[]);
        assert_eq!(p.raise.iter().map(|x| x.day).collect::<Vec<_>>(), vec![D - 2, D - 1]);
        assert_eq!(p.raise[0].words, "Your validator c0de0003 on another computer hasn't signed since Sat 21 Nov.");
        assert_eq!(p.raise[1].keys.iter().map(|k| k.1.as_str()).collect::<Vec<_>>(), vec!["c0de0001", "c0de0002"]);
        assert_eq!(
            p.raise[1].words,
            "Your validators c0de0001 and c0de0002 on other computers haven't signed since Sun 22 Nov."
        );
        // Key 1 signs again: the alert of D - 1 is raised again naming key 2.
        let h = [held(D - 1, &[1, 2])];
        let p = plan(&[key(1, &[D + 1], &[]), key(2, &[D - 1], &[D])], &h);
        assert_eq!(p.clear, vec![D - 1]);
        assert_eq!(p.raise.len(), 1);
        assert_eq!(p.raise[0].words, "Your validator c0de0002 on another computer hasn't signed since Sun 22 Nov.");
        // Key 5 stops after the same day: it joins the alert.
        let p = plan(&[key(1, &[D - 1], &[D]), key(5, &[D - 1], &[D + 1])], &[held(D - 1, &[1])]);
        assert_eq!((p.clear, p.raise.len()), (vec![D - 1], 1));
        assert_eq!(p.raise[0].keys.len(), 2);
        assert_eq!(
            words(&["a", "b", "c"], D),
            "Your validators a, b and c on other computers haven't signed since Mon 23 Nov."
        );
    }

    /// 0.31.7: on a computer with two or more accounts the words say whose
    /// key it is, by the account's short address; keys of one account name
    /// it once. With one account (`account` None) they are rc.27's.
    #[test]
    fn with_two_accounts_the_words_name_each_keys_account() {
        let of = |n: u8, a: &str| OtherKey { account: Some(a.to_string()), ..key(n, &[D - 1], &[D]) };
        let p = plan(&[of(1, "0x5e12…a83c")], &[]);
        assert_eq!(
            p.raise[0].words,
            "Your validator c0de0001 for 0x5e12…a83c on another computer hasn't signed since Sun 22 Nov."
        );
        let p = plan(&[of(1, "0x5e12…a83c"), of(2, "0x5e12…a83c")], &[]);
        assert_eq!(
            p.raise[0].words,
            "Your validators c0de0001 and c0de0002 for 0x5e12…a83c on other computers haven't signed since Sun 22 Nov."
        );
        let p = plan(&[of(1, "0x5e12…a83c"), of(2, "0x7a3f…c91e")], &[]);
        assert_eq!(
            p.raise[0].words,
            "Your validators c0de0001 for 0x5e12…a83c and c0de0002 for 0x7a3f…c91e on other computers haven't signed since \
             Sun 22 Nov."
        );
        // The CLI's step names them the same way.
        assert_eq!(
            step(&plan(&[of(1, "0x5e12…a83c")], &[]).raise[0].words),
            "Check that the computer running c0de0001 for 0x5e12…a83c is on and its validator is running. The Keys page \
             shows where it runs."
        );
        // One account: rc.27's words, byte for byte.
        let p = plan(&[key(1, &[D - 1], &[D])], &[]);
        assert_eq!(p.raise[0].words, "Your validator c0de0001 on another computer hasn't signed since Sun 22 Nov.");
    }

    /// The words stay short: 12 for one key, the date without its year.
    #[test]
    fn the_words_are_short() {
        assert_eq!(words(&["c0de0001"], D).split_whitespace().count(), 12);
        assert_eq!(short_date(D), "Mon 23 Nov");
    }

    /// `validator status`'s step names the computers by their keys, from
    /// the node's words.
    #[test]
    fn the_step_names_the_computers() {
        assert_eq!(
            step(&words(&["c0de0001"], D)),
            "Check that the computer running c0de0001 is on and its validator is running. The Keys page shows \
             where it runs."
        );
        assert_eq!(
            step(&words(&["a", "b"], D)),
            "Check that the computers running a and b are on and their validators are running. The Keys page \
             shows where they run."
        );
        assert!(step("").starts_with("Check that your other computers are on"));
    }
}
