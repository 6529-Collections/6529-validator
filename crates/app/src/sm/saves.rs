//! The page's saves in the app's window (rc.10): each save answered once,
//! to the press that made it.
//!
//! The page makes each file it saves as a `blob:` address of its own, so
//! the address names the press. The web view says when a save starts and
//! when it ends; the app tells the page `window.appSaved(ok, name, url)`.
//! Up to rc.10 the page matched answers to presses in order, so one save
//! that never ended (a Mac's permission prompt nobody answered) gave every
//! later press the answer of the one before it.
//!
//! [`step`] is pure; `main.rs` is the shell: the web view's handlers send
//! its events, and it says [`Effect::Tell`] to the page.
//!
//! The Lean model (`lean/validator`, [`MACHINE`]) writes its cases as JSON
//! in serde's form of these types: `{"pending": {URL: {"path", "generation"}},
//! "answered": [URL]}` for the state; `{"Started": {"url", "allowed", "path",
//! "generation"}}`, `{"Completed": {"url", "ok", "path"}}` and
//! `{"WebViewGone": {"generation"}}` for the events; `{"Tell": {"url", "ok",
//! "name"}}` and `{"Log": TEXT}` for the effects. A path that is absent is
//! `null`; paths use `/`.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::path::Path;

/// The machine's name in `vectors/sm/`.
pub const MACHINE: &str = "saves";

/// How many answered addresses are remembered, so a second answer for one
/// is dropped.
pub const ANSWERED_KEPT: usize = 32;

/// A save under way.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    /// Where it goes, as the start said (macOS says it only there).
    pub path: Option<String>,
    /// The web view it started in.
    pub generation: u64,
}

/// The saves.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saves {
    /// Under way, by address.
    pub pending: BTreeMap<String, Pending>,
    /// The last addresses answered, oldest first.
    pub answered: VecDeque<String>,
}

/// What the web view says.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Event {
    /// A save of `url` started; `allowed` when it is the page's own file.
    Started {
        /// The save's address.
        url: String,
        /// The page's own file (window::may_save).
        allowed: bool,
        /// Where it goes.
        path: Option<String>,
        /// The web view's generation.
        generation: u64,
    },
    /// The save of `url` ended.
    Completed {
        /// The save's address.
        url: String,
        /// Saved.
        ok: bool,
        /// Where it went, when the web view says (Windows).
        path: Option<String>,
    },
    /// The web view of `generation` is gone: its saves are not coming back.
    WebViewGone {
        /// Its generation.
        generation: u64,
    },
}

/// What the shell does.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Effect {
    /// Tell the page how the save of `url` ended, and the file's name.
    Tell {
        /// The save's address.
        url: String,
        /// Saved.
        ok: bool,
        /// The file's name as saved (`grant (2).json`).
        name: Option<String>,
    },
    /// A line for the app's log.
    Log(String),
}

fn answer(s: &mut Saves, url: String, ok: bool, name: Option<String>, fx: &mut Vec<Effect>) {
    s.answered.push_back(url.clone());
    while s.answered.len() > ANSWERED_KEPT {
        s.answered.pop_front();
    }
    fx.push(Effect::Tell { url, ok, name });
}

/// One step.
pub fn step(mut s: Saves, e: Event) -> (Saves, Vec<Effect>) {
    let mut fx = Vec::new();
    match e {
        Event::Started { url, allowed: false, .. } => {
            fx.push(Effect::Log("download refused: not the page's own file".into()));
            if !s.answered.contains(&url) {
                answer(&mut s, url, false, None, &mut fx);
            }
        }
        Event::Started { url, allowed: true, path, generation } => {
            s.pending.insert(url, Pending { path, generation });
        }
        Event::Completed { url, ok, path } => {
            if s.answered.contains(&url) {
                fx.push(Effect::Log("a save answered already ended again; the page was told once".into()));
                return (s, fx);
            }
            let started = s.pending.remove(&url);
            let to = path.or(started.and_then(|p| p.path));
            let name = to.as_deref().and_then(|p| Path::new(p).file_name()).map(|n| n.to_string_lossy().into_owned());
            fx.push(Effect::Log(match (ok, &to) {
                (true, Some(p)) => format!("saved {p}"),
                (true, None) => "saved a file".into(),
                _ => "a download didn't finish".into(),
            }));
            answer(&mut s, url, ok, name, &mut fx);
        }
        Event::WebViewGone { generation } => {
            let before = s.pending.len();
            s.pending.retain(|_, p| p.generation != generation);
            let gone = before - s.pending.len();
            if gone > 0 {
                fx.push(Effect::Log(format!("{gone} save(s) under way went with the web view")));
            }
        }
    }
    (s, fx)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn started(url: &str, path: &str) -> Event {
        Event::Started { url: url.into(), allowed: true, path: Some(path.into()), generation: 1 }
    }

    fn ended(url: &str, ok: bool) -> Event {
        Event::Completed { url: url.into(), ok, path: None }
    }

    fn tells(fx: &[Effect]) -> Vec<(String, bool, Option<String>)> {
        fx.iter()
            .filter_map(|f| match f {
                Effect::Tell { url, ok, name } => Some((url.clone(), *ok, name.clone())),
                _ => None,
            })
            .collect()
    }

    fn run(events: Vec<Event>) -> (Saves, Vec<Effect>) {
        events.into_iter().fold((Saves::default(), vec![]), |(s, mut all), e| {
            let (s, fx) = step(s, e);
            all.extend(fx);
            (s, all)
        })
    }

    #[test]
    fn each_answer_names_its_own_save() {
        let (_, fx) = run(vec![
            started("blob:a", "/Downloads/grant.json"),
            started("blob:b", "/Downloads/grant (2).json"),
            ended("blob:b", true),
            ended("blob:a", false),
        ]);
        assert_eq!(
            tells(&fx),
            vec![
                ("blob:b".into(), true, Some("grant (2).json".into())),
                ("blob:a".into(), false, Some("grant.json".into()))
            ]
        );
    }

    /// A save that never ends (a Mac's permission prompt nobody answered)
    /// no longer takes the next save's answer.
    #[test]
    fn a_save_that_never_ends_takes_nothing_from_the_next() {
        let (s, fx) = run(vec![started("blob:a", "/D/a.json"), started("blob:b", "/D/b.json"), ended("blob:b", true)]);
        assert_eq!(tells(&fx), vec![("blob:b".into(), true, Some("b.json".into()))]);
        assert!(s.pending.contains_key("blob:a"));
    }

    /// A refused save is answered once, for its own address, even when the
    /// web view also ends it.
    #[test]
    fn a_refused_save_is_answered_once() {
        let refused = Event::Started { url: "blob:x".into(), allowed: false, path: None, generation: 1 };
        let (_, fx) = run(vec![started("blob:a", "/D/a.json"), refused, ended("blob:x", false), ended("blob:a", true)]);
        assert_eq!(tells(&fx), vec![("blob:x".into(), false, None), ("blob:a".into(), true, Some("a.json".into()))]);
    }

    #[test]
    fn a_new_web_view_drops_the_old_ones_saves() {
        let (s, fx) = run(vec![started("blob:a", "/D/a.json"), Event::WebViewGone { generation: 1 }]);
        assert!(s.pending.is_empty());
        assert!(fx.iter().any(|f| matches!(f, Effect::Log(l) if l.contains("went with the web view"))));
    }

    /// The JSON the Lean model's cases use: serde's form of the types, as
    /// the module says. A change here changes the vectors' format.
    #[test]
    fn the_vectors_json_form() {
        let mut s = Saves::default();
        s.pending.insert("blob:a".into(), Pending { path: Some("/D/a.json".into()), generation: 2 });
        s.answered.push_back("blob:b".into());
        assert_eq!(
            serde_json::to_value(&s).unwrap(),
            serde_json::json!({"pending": {"blob:a": {"path": "/D/a.json", "generation": 2}}, "answered": ["blob:b"]})
        );
        let events = [
            (
                started("blob:a", "/D/a.json"),
                serde_json::json!({"Started": {"url": "blob:a", "allowed": true, "path": "/D/a.json", "generation": 1}}),
            ),
            (ended("blob:a", true), serde_json::json!({"Completed": {"url": "blob:a", "ok": true, "path": null}})),
            (Event::WebViewGone { generation: 3 }, serde_json::json!({"WebViewGone": {"generation": 3}})),
        ];
        for (e, j) in events {
            assert_eq!(serde_json::to_value(&e).unwrap(), j);
            assert_eq!(serde_json::from_value::<Event>(j).unwrap(), e);
        }
        let fx = [Effect::Tell { url: "blob:a".into(), ok: false, name: None }, Effect::Log("saved /D/a.json".into())];
        assert_eq!(
            serde_json::to_value(fx).unwrap(),
            serde_json::json!([{"Tell": {"url": "blob:a", "ok": false, "name": null}}, {"Log": "saved /D/a.json"}])
        );
        assert_eq!(MACHINE, "saves");
    }

    #[test]
    fn the_answered_list_stays_short() {
        let events = (0..100).flat_map(|i| [started(&format!("blob:{i}"), "/D/f"), ended(&format!("blob:{i}"), true)]);
        let (s, fx) = run(events.collect());
        assert_eq!(tells(&fx).len(), 100);
        assert_eq!(s.answered.len(), ANSWERED_KEPT);
        assert!(s.pending.is_empty());
    }
}
