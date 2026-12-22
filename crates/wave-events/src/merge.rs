//! Merge rules: how a set of valid events becomes one drop's state, as pure
//! functions. They follow the network P33 section 3.5 and the owner's C10
//! (an edit resets endorsements), on today's v1 interim events (D111):
//!
//! ```text
//! version(r)   = argmax over {root} + {EDIT e: e.refs[0] = r, e.author = root.author}
//!                by (t(e), eventId)
//! hidden(r)    = some TOMBSTONE by root.author on r          (remove wins, permanent)
//! reaction(p)  = argmax over {REACT by p on r} by (t(e), eventId); shown if on
//! counted(p)   = reaction(p) is on, and it binds to version(r)          (C10)
//! display      = (t(e), eventId)
//! ```
//!
//! Differences from P33, all because of what v1 events carry:
//!
//! - **Targets are drop ids.** A v1 `EDIT`, `TOMBSTONE` or `REACT` names the
//!   server's drop UUID in `refs[0]`, not an event id, and a `TOMBSTONE`
//!   hides the whole drop.
//! - **No version number.** A v1 `EDIT` carries no version, so versions are
//!   ordered by `(t(e), eventId)`: one author's own clock orders their own
//!   edits, which is all P33 allows `claimedTime` to order.
//! - **One reaction per principal.** 6529.io keeps one reaction per profile
//!   and drop, and `{"on":false}` names none, so the latest `REACT` by a
//!   principal is their reaction, whatever it names.
//! - **Version binding is by time.** A v1 `REACT` does not name the version
//!   it endorses, so it binds to the current version when it comes after it
//!   in `(t(e), eventId)`. Clocks of different principals can differ (6529.io
//!   accepts up to 10 minutes), so this is approximate at the edges; Δ14's v2
//!   `REACT` names the version's event id and makes it exact. Until then
//!   6529.io's own state (it deletes reactions on edit) is authoritative.
//! - **`t(e)` is `claimedTime`.** v1 events have anchor 0; 6529.io rejects
//!   claimed times more than 10 minutes off its clock, so the accepted
//!   claimed time is the effective time (R16 section 5).

use crate::event::Kind;
use crate::verify::CheckedEvent;
use crate::{Address, B32};
use std::collections::BTreeMap;

/// A reaction event's body.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reaction {
    /// `{"on":true,"reaction":R}`.
    On(String),
    /// `{"on":false}`: the principal's reaction is removed.
    Off,
}

impl Reaction {
    /// Reads a v1 `REACT` body (canonical JSON).
    pub fn parse(body: &str) -> Option<Reaction> {
        let v: serde_json::Value = serde_json::from_str(body).ok()?;
        match v.get("on")?.as_bool()? {
            true => Some(Reaction::On(v.get("reaction")?.as_str()?.to_string())),
            false => Some(Reaction::Off),
        }
    }
}

/// The parts of an event the merge rules read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MergeEvent {
    pub id: B32,
    pub kind: Kind,
    pub author: Address,
    pub claimed_time: u64,
    pub anchor: u64,
    pub refs: Vec<String>,
    /// For `REACT` only; `None` when the body is not a reaction.
    pub reaction: Option<Reaction>,
}

impl MergeEvent {
    pub fn from_checked(e: &CheckedEvent) -> MergeEvent {
        MergeEvent {
            id: e.id,
            kind: e.kind,
            author: e.fields.author,
            claimed_time: e.fields.claimed_time,
            anchor: e.fields.anchor,
            refs: e.fields.refs.clone(),
            reaction: match e.kind {
                Kind::React => e.body.as_deref().and_then(Reaction::parse),
                _ => None,
            },
        }
    }
}

/// `t(e)`, the effective time in milliseconds. For v1 (anchor 0) it is the
/// claimed time as 6529.io accepted it. v2's clamp to the anchor's time
/// window (P33 section 3.6) needs finalized headers and arrives with v2.
pub fn effective_time(e: &MergeEvent) -> u64 {
    e.claimed_time
}

/// The display and sync order of events: `(t(e), eventId)` (P33 section 3.6,
/// R16 section 5). Every client computes the same order from the events
/// alone, so a relay cannot reorder a view.
pub fn order_key(e: &MergeEvent) -> (u64, B32) {
    (effective_time(e), e.id)
}

/// Why an event had no effect on the drop.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ignored {
    /// It names another drop.
    OtherTarget,
    /// A second `POST` for the drop; the earliest is the root.
    ExtraRoot,
    /// An `EDIT` or `TOMBSTONE` by someone other than the drop's author.
    NotAuthor,
    /// Neither a root event nor a hint says who the author is.
    UnknownAuthor,
    /// A `REACT` whose body is not a reaction.
    BadReaction,
}

/// A drop's state after merging its events.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DropState {
    /// The `POST` event: the drop's stable id once ids are event ids.
    pub root: Option<B32>,
    pub author: Option<Address>,
    /// The current version: the root or the winning `EDIT`.
    pub version: Option<B32>,
    /// Tombstoned by its author. Permanent: no later edit revives it.
    pub hidden: bool,
    /// Reactions that count on the current version, by reaction, with the
    /// principals in byte order.
    pub reactions: BTreeMap<String, Vec<Address>>,
    /// Reactions that are on but endorse an earlier version (C10).
    pub stale_reactions: usize,
    /// Events that had no effect, and why.
    pub ignored: Vec<(B32, Ignored)>,
}

impl DropState {
    /// How many principals' reactions count on the current version.
    pub fn reaction_count(&self) -> usize {
        self.reactions.values().map(Vec::len).sum()
    }
}

/// Merges the valid events of one drop. `author_hint` is the drop's author
/// wallet when it is known from elsewhere (a drop posted unsigned and then
/// edited with a device key has no root event); a root event wins over it.
/// The result does not depend on the order of `events`.
pub fn merge_drop(drop_id: &str, author_hint: Option<Address>, events: &[MergeEvent]) -> DropState {
    let mut s = DropState::default();
    let targets_drop = |e: &MergeEvent| e.refs.first().is_some_and(|r| r.eq_ignore_ascii_case(drop_id));
    let mut posts: Vec<&MergeEvent> = events.iter().filter(|e| e.kind == Kind::Post).collect();
    posts.sort_by_key(|e| order_key(e));
    if let Some(root) = posts.first() {
        s.root = Some(root.id);
        s.author = Some(root.author);
        s.ignored.extend(posts[1..].iter().map(|e| (e.id, Ignored::ExtraRoot)));
    } else {
        s.author = author_hint;
    }

    let mut version: Option<(u64, B32)> = posts.first().map(|e| order_key(e));
    let mut reactions: BTreeMap<Address, (&MergeEvent, (u64, B32))> = BTreeMap::new();
    for e in events.iter().filter(|e| e.kind != Kind::Post) {
        if !targets_drop(e) {
            s.ignored.push((e.id, Ignored::OtherTarget));
            continue;
        }
        match e.kind {
            Kind::Edit | Kind::Tombstone => match s.author {
                None => s.ignored.push((e.id, Ignored::UnknownAuthor)),
                Some(a) if a != e.author => s.ignored.push((e.id, Ignored::NotAuthor)),
                Some(_) if e.kind == Kind::Tombstone => s.hidden = true,
                Some(_) => {
                    let k = order_key(e);
                    if version.is_none_or(|v| k > v) {
                        version = Some(k);
                    }
                }
            },
            Kind::React => {
                if e.reaction.is_none() {
                    s.ignored.push((e.id, Ignored::BadReaction));
                    continue;
                }
                let k = order_key(e);
                let latest = reactions.entry(e.author).or_insert((e, k));
                if k > latest.1 {
                    *latest = (e, k);
                }
            }
            // A drop's merge ignores the relay families' kinds.
            Kind::Post | Kind::Record | Kind::Sealed | Kind::Log | Kind::Del => {}
        }
    }
    s.version = version.map(|(_, id)| id);

    for (principal, (e, k)) in reactions {
        let Some(Reaction::On(name)) = &e.reaction else {
            continue;
        };
        // C10: only a reaction made after the current version endorses it.
        if version.is_none_or(|v| k > v) {
            s.reactions.entry(name.clone()).or_default().push(principal);
        } else {
            s.stale_reactions += 1;
        }
    }
    s.ignored.sort();
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> B32 {
        let mut b = [0u8; 32];
        b[31] = n;
        b
    }

    fn who(n: u8) -> Address {
        [n; 20]
    }

    fn ev(n: u8, kind: Kind, author: u8, t: u64, target: &str) -> MergeEvent {
        MergeEvent {
            id: id(n),
            kind,
            author: who(author),
            claimed_time: t,
            anchor: 0,
            refs: if kind == Kind::Post { vec![] } else { vec![target.into()] },
            reaction: None,
        }
    }

    fn react(n: u8, author: u8, t: u64, r: Option<&str>) -> MergeEvent {
        MergeEvent {
            reaction: Some(r.map_or(Reaction::Off, |r| Reaction::On(r.into()))),
            ..ev(n, Kind::React, author, t, "d")
        }
    }

    #[test]
    fn an_edit_resets_reactions_and_later_ones_count() {
        let events = vec![
            ev(1, Kind::Post, 1, 100, "d"),
            react(2, 2, 110, Some(":+1:")),
            react(3, 3, 120, Some(":fire:")),
            ev(4, Kind::Edit, 1, 130, "d"),
            react(5, 3, 140, Some(":+1:")),
        ];
        let s = merge_drop("d", None, &events);
        assert_eq!(s.root, Some(id(1)));
        assert_eq!(s.version, Some(id(4)));
        assert_eq!(s.reactions.get(":+1:"), Some(&vec![who(3)]));
        assert_eq!(s.reaction_count(), 1);
        assert_eq!(s.stale_reactions, 1, "principal 2 endorsed the old version");
        // The order of the input does not matter.
        let mut rev = events.clone();
        rev.reverse();
        assert_eq!(merge_drop("d", None, &rev), s);
    }

    #[test]
    fn a_tombstone_is_permanent_and_only_the_author_edits() {
        let s = merge_drop(
            "d",
            None,
            &[
                ev(1, Kind::Post, 1, 100, "d"),
                ev(2, Kind::Tombstone, 1, 110, "d"),
                ev(3, Kind::Edit, 1, 120, "d"),
                ev(4, Kind::Edit, 9, 130, "d"),
                ev(5, Kind::Tombstone, 9, 140, "D"),
                ev(6, Kind::Edit, 1, 150, "other"),
            ],
        );
        assert!(s.hidden);
        assert_eq!(s.version, Some(id(3)));
        assert_eq!(
            s.ignored,
            vec![(id(4), Ignored::NotAuthor), (id(5), Ignored::NotAuthor), (id(6), Ignored::OtherTarget)]
        );
    }

    #[test]
    fn ties_break_by_event_id_and_off_removes() {
        let s = merge_drop(
            "d",
            None,
            &[
                ev(1, Kind::Post, 1, 100, "d"),
                ev(3, Kind::Edit, 1, 200, "d"),
                ev(2, Kind::Edit, 1, 200, "d"),
                react(4, 2, 300, Some(":a:")),
                react(5, 2, 300, None),
                react(7, 3, 300, Some(":b:")),
                react(6, 3, 300, None),
            ],
        );
        assert_eq!(s.version, Some(id(3)), "same time: the higher id wins");
        assert_eq!(s.reactions.get(":b:"), Some(&vec![who(3)]));
        assert_eq!(s.reaction_count(), 1, "principal 2's latest is off");
    }

    #[test]
    fn without_a_root_the_hint_names_the_author() {
        let events = [ev(2, Kind::Edit, 1, 200, "d"), ev(3, Kind::Edit, 2, 300, "d")];
        let none = merge_drop("d", None, &events);
        assert_eq!(none.version, None);
        assert_eq!(none.ignored.len(), 2);
        let hinted = merge_drop("d", Some(who(1)), &events);
        assert_eq!(hinted.version, Some(id(2)));
        assert_eq!(hinted.ignored, vec![(id(3), Ignored::NotAuthor)]);
    }

    #[test]
    fn reaction_bodies() {
        assert_eq!(Reaction::parse(r#"{"on":true,"reaction":":+1:"}"#), Some(Reaction::On(":+1:".into())));
        assert_eq!(Reaction::parse(r#"{"on":false}"#), Some(Reaction::Off));
        assert_eq!(Reaction::parse(r#"{"on":true}"#), None);
        assert_eq!(Reaction::parse("[]"), None);
        let mut bad = react(2, 2, 1, None);
        bad.reaction = None;
        let s = merge_drop("d", None, &[ev(1, Kind::Post, 1, 0, "d"), bad]);
        assert_eq!(s.ignored, vec![(id(2), Ignored::BadReaction)]);
    }
}
