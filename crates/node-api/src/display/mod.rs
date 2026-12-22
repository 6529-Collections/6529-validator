//! The states the page, `validator status` and the tray show, decided once
//! from the status (inventory area D, Appendix B). Before, each reader
//! rebuilt them from raw fields and free text, and they disagreed: "is Tor
//! in use" was tested about 75 ways, "is the history held" six.
//!
//! Every function here is pure: no I/O, no clock read. The node calls
//! [`fill`] on each status it serves; the fake node calls it too, so the
//! pictures show what a real node sends. Rust readers call the accessors on
//! [`StatusSnapshot`] ([`StatusSnapshot::tor_use`],
//! [`StatusSnapshot::history_held`]), which read the field and, for a status
//! from an older node without it, apply the rule that node applied.
//!
//! These are classifiers over one snapshot, not machines: they hold no
//! state, so a restart loses nothing. Input that contradicts itself still
//! gets a defined value; [`fill`] returns what it found and the node logs
//! each kind once a run. It raises no alert: the holder can't act on it.

mod day;
mod tor_use;

pub use day::{day, key_rank, DayIn, DayState, DayView, MAINNET_FIRST_DAY};
pub use tor_use::{tor_use, tor_use_with_peers, TorUse, CARRIES, HOLDER_CAN_ACT, STUCK};

use crate::status::StatusSnapshot;

/// Status input that contradicts itself. The value shown stays defined; the
/// node logs each kind once a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Contradiction {
    /// Tor is off in the settings, yet its state is not `OFF`.
    TorStateWhileOff,
    /// Tor's state is none of `OFF`, `BOOTSTRAPPING`, `READY`, `BLOCKED`.
    TorStateUnknown,
    /// Tor is `READY` while the network check says offline or sign-in.
    TorNetworkStateWhileReady,
    /// The history is held, yet a stage toward it is still named.
    HistoryHeldWithStage,
}

impl Contradiction {
    /// The log line's words.
    pub fn words(self) -> &'static str {
        match self {
            Contradiction::TorStateWhileOff => "Tor is off in the settings but its state is not OFF; shown as off",
            Contradiction::TorStateUnknown => "Tor's state is not one the status names; shown as connecting",
            Contradiction::TorNetworkStateWhileReady => {
                "Tor is READY while the network check says offline or sign-in; shown as ready"
            }
            Contradiction::HistoryHeldWithStage => "the history is held while a stage toward it is named",
        }
    }
}

/// Writes every field this module owns into `s`, from `s` alone, and
/// returns what in `s` contradicts itself.
pub fn fill(s: &mut StatusSnapshot) -> Vec<Contradiction> {
    let mut found = Vec::new();
    let t = &s.tor;
    if !t.enabled && t.state != "OFF" && !t.state.is_empty() {
        found.push(Contradiction::TorStateWhileOff);
    }
    if !matches!(t.state.as_str(), "OFF" | "BOOTSTRAPPING" | "READY" | "BLOCKED" | "") {
        found.push(Contradiction::TorStateUnknown);
    }
    if t.enabled && t.state == "READY" && t.network_state.is_some() {
        found.push(Contradiction::TorNetworkStateWhileReady);
    }
    if s.data.history_held == Some(true) && s.data.history_stage.is_some() {
        found.push(Contradiction::HistoryHeldWithStage);
    }
    s.tor.r#use = Some(tor_use_with_peers(&s.tor, &s.mode, s.net.peers));
    found
}

/// Today's state ([`day`]) from the three views the API serves, its keys
/// ordered as every reader orders them. `None` only if a view doesn't
/// serialize, which a view never fails to.
pub fn day_of(
    status: &StatusSnapshot,
    network: Option<&crate::status::NetworkView>,
    keys: Option<&crate::status::KeysView>,
) -> Option<DayView> {
    // An older node's status has no tor.use: the same rule on its Tor view.
    let mut status_json = serde_json::to_value(status).ok()?;
    if status.tor.r#use.is_none() {
        status_json["tor"]["use"] = serde_json::to_value(status.tor_use()).ok()?;
    }
    let mut i = DayIn::from_json(
        status_json,
        network.and_then(|n| serde_json::to_value(n).ok()),
        keys.and_then(|k| serde_json::to_value(k).ok()),
    )
    .ok()?;
    i.order_keys();
    Some(day(&i))
}

/// This computer's current key for `account`: the first by [`key_rank`],
/// as the day, the page and the CLI order them, among the keys that serve
/// that account (0.31.7, [`crate::status::KeyView::account`]), else among
/// those that serve none yet. With `account` `None`, or a status that names
/// no key's account (one account here, an older build), among all of them.
/// One definition for the CLI, the day and the page (views.js keyOf).
pub fn current_key<'a>(
    keys: &'a [crate::status::KeyView],
    account: Option<&str>,
) -> Option<&'a crate::status::KeyView> {
    let first = |pick: &dyn Fn(&crate::status::KeyView) -> bool| {
        keys.iter()
            .enumerate()
            .filter(|(_, k)| pick(k))
            .min_by_key(|(i, k)| {
                key_rank(&k.standing, k.granted_for.is_some(), k.unlisted, Some(k.key.created_unix), *i)
            })
            .map(|(_, k)| k)
    };
    let named = keys.iter().any(|k| k.account.is_some());
    let Some(a) = account.filter(|_| named) else { return first(&|_| true) };
    let theirs = first(&|k| k.account.as_deref().is_some_and(|x| x.eq_ignore_ascii_case(a)));
    theirs.or_else(|| first(&|k| k.account.is_none()))
}

/// 0.31.7, the family pack: the status as one of this computer's accounts
/// sees it (the page's `scoped`, the CLI's `--account`): its keys only, its
/// current one first, and on the first account the keys no account is
/// named for yet; it as the status's account, with its record and its day;
/// each day's key outcomes of those keys only. `None` for an address that isn't
/// one of [`StatusSnapshot::accounts`] (with one account there is no list:
/// the status is that account's already).
pub fn scoped(s: &StatusSnapshot, address: &str) -> Option<StatusSnapshot> {
    // The account the address goes by, or any of its wallets: `--account`
    // names the account a wallet is in, as the page matches.
    let is = |w: &String| w.eq_ignore_ascii_case(address);
    let a =
        s.accounts.iter().find(|a| is(&a.address)).or_else(|| s.accounts.iter().find(|a| a.wallets.iter().any(is)))?;
    let mut out = s.clone();
    let key = |id: &String| s.keys.iter().find(|k| k.key.key_id.eq_ignore_ascii_case(id)).cloned();
    out.keys = a.keys.iter().filter_map(key).collect();
    // The first account also holds the keys no account is named for yet (a
    // fresh key), as its record counts their days: every key is in a view.
    if s.accounts.first().is_some_and(|f| f.address.eq_ignore_ascii_case(&a.address)) {
        out.keys.extend(s.keys.iter().filter(|k| k.account.is_none()).cloned());
    }
    let ids: Vec<String> = out.keys.iter().map(|k| k.key.key_id.clone()).collect();
    let ours = |id: &str| ids.iter().any(|k| k.eq_ignore_ascii_case(id));
    for r in &mut out.cycles {
        r.keys.retain(|o| ours(&o.key_id));
    }
    let mut view = a.clone();
    view.keys = Vec::new();
    out.record = view.record.take();
    out.day = view.day.take();
    out.account = Some(view);
    Some(out)
}

/// Writes each of [`StatusSnapshot::accounts`]' day ([`day_of`] of the
/// status as it sees it, [`scoped`]): the node, once it has built the
/// network and keys views.
pub fn fill_account_days(
    s: &mut StatusSnapshot,
    network: Option<&crate::status::NetworkView>,
    keys: Option<&crate::status::KeysView>,
) {
    let days: Vec<Option<DayView>> =
        s.accounts.iter().map(|a| scoped(s, &a.address).and_then(|one| day_of(&one, network, keys))).collect();
    for (a, d) in s.accounts.iter_mut().zip(days) {
        a.day = d;
    }
}

impl StatusSnapshot {
    /// What Tor is doing for this computer now: the node's `tor.use`, or
    /// for an older node's status the rule it applied ([`tor_use`], without
    /// the peers).
    pub fn tor_use(&self) -> TorUse {
        self.tor.r#use.unwrap_or_else(|| tor_use(&self.tor, &self.mode))
    }

    /// Whether this computer holds the network's history and has checked
    /// it: the node's `data.history_held`, or for an older node's status
    /// the setup step it still lists.
    pub fn history_held(&self) -> bool {
        self.data.history_held.unwrap_or_else(|| self.setup_pending.iter().all(|p| p != "HISTORY"))
    }
}

#[cfg(test)]
mod tests;
