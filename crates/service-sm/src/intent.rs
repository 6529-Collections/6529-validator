//! The holder's Stop: a stopped validator stays stopped, after a restart
//! of the computer, an install, an upgrade or a repair, until the holder
//! starts it again. Someone who moves a key to another computer must not
//! find the old one signing again: one key on two machines signs twice.
//!
//! The state is kept in the data folder as two files, which every
//! installer reads ([`STOPPED_FILE`], [`NEW_FILE`]):
//!
//! | State | Files | Meaning |
//! | --- | --- | --- |
//! | [`Intent::Run`] | neither | the validator runs, and starts with the machine |
//! | [`Intent::New`] | `service-new` | installed before `validator init`, so not started yet; or, for the .deb, removed while it ran, so installing it again starts it |
//! | [`Intent::Stopped`] | `service-stopped` | the holder stopped it; nothing but Start runs it |
//!
//! [`step`] is total: every event is defined in every state. A command
//! the machine understood but can't carry out (Start on a data folder with
//! no `config.toml`) answers with [`Effect::Refuse`].
//!
//! The order of the effects is the order of the steps, and it keeps one
//! rule at every step: a service set not to start always has one of the
//! two files beside it. Otherwise the next install would take it for an
//! older release's Stop ([`Event::Install`]'s `legacy_stop`). So a file is
//! written before the service is set not to start, a Start sets it to start
//! before it takes the files off, and a service installed for the first
//! time keeps [`NEW_FILE`] until it has started.

use serde::{Deserialize, Serialize};

/// The file in the data folder that keeps the holder's Stop.
pub const STOPPED_FILE: &str = "service-stopped";

/// The file in the data folder that says the service was installed before
/// `validator init`, or (.deb) removed while it ran.
pub const NEW_FILE: &str = "service-new";

/// What [`STOPPED_FILE`] says to someone who opens it.
pub const STOPPED_TEXT: &str = "The holder stopped this validator (Stop, or validator service stop). It stays stopped \
     through restarts, upgrades and installs until Start or validator service start removes this file.\n";

/// The holder's intent for the service.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Intent {
    /// Neither file: it runs, and starts with the machine.
    #[default]
    Run,
    /// [`NEW_FILE`]: installed before `validator init`, or removed by the
    /// .deb while it ran.
    New,
    /// [`STOPPED_FILE`]: the holder stopped it.
    Stopped,
}

/// What happens to the service.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Event {
    /// `validator service stop`, or Stop in the app. `installed`: a
    /// service is installed to stop.
    Stop {
        /// A service is installed.
        installed: bool,
    },
    /// `validator service start`, or Start in the app.
    Start {
        /// The data folder holds `config.toml`.
        configured: bool,
    },
    /// `validator service restart`, or Restart in the app.
    Restart {
        /// The data folder holds `config.toml`.
        configured: bool,
    },
    /// `validator service install`, which every installer and upgrade
    /// runs. `legacy_stop`: the service is installed, set not to start and
    /// not running, with neither file: how a release before rc.8 kept the
    /// holder's Stop.
    Install {
        /// The data folder holds `config.toml`.
        configured: bool,
        /// A Stop kept only in the service manager.
        legacy_stop: bool,
        /// The service is already installed.
        exists: bool,
    },
    /// `validator service uninstall`: the service goes, the data folder and
    /// its files stay.
    Uninstall,
    /// The .deb's package is removed. `was_enabled`: its unit was set to
    /// start with the machine.
    PackageRemoved {
        /// The unit was enabled.
        was_enabled: bool,
    },
}

/// What a step asks the shell to do, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Effect {
    /// Write [`STOPPED_FILE`] ([`STOPPED_TEXT`]).
    WriteStopped,
    /// Remove [`STOPPED_FILE`].
    RemoveStopped,
    /// Write [`NEW_FILE`].
    WriteNew,
    /// Remove [`NEW_FILE`].
    RemoveNew,
    /// Set the service to start with the machine.
    SetToStart,
    /// Start it now. A Start sets it to start with the machine first and
    /// takes the files off before it starts it, so a Start that fails half
    /// way leaves either the Stop as it was (on file, and the guards hold
    /// the node) or a validator set to start: never a service set not to
    /// start with no file, which an install could take for an older
    /// release's Stop.
    StartNow,
    /// Set the service not to start with the machine (stop it now when
    /// asked to). `hold`: the holder's Stop, which on Windows is the start
    /// type `disabled`, so Windows itself refuses every start; otherwise
    /// `demand`, which `validator service install` starts once the folder
    /// is set up.
    Disable {
        /// The holder's Stop.
        hold: bool,
    },
    /// Say so.
    Note(Note),
    /// Carry out nothing, and say why.
    Refuse(Refusal),
}

/// What the shell says after the step.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Note {
    /// Started, and starts with the machine.
    Started,
    /// Stopped, until Start.
    Stopped,
    /// The holder stopped it; the install leaves it stopped.
    StaysStopped,
    /// Installed; it starts once `validator init` has set the folder up.
    NeedsInit,
    /// No service is installed, so nothing was stopped.
    NothingToStop,
}

/// Why a command was not carried out.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Refusal {
    /// The data folder holds no `config.toml`.
    NotConfigured,
}

/// Which of the two files the data folder holds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Files {
    /// [`STOPPED_FILE`].
    pub stopped: bool,
    /// [`NEW_FILE`].
    pub new: bool,
}

/// The intent the files keep. Both files: [`Intent::Stopped`] (the Stop
/// wins): an install over a folder `init` left unfinished, with the Stop
/// on file, writes `service-new` beside it.
pub fn read(f: Files) -> Intent {
    if f.stopped {
        Intent::Stopped
    } else if f.new {
        Intent::New
    } else {
        Intent::Run
    }
}

/// The files that keep `s`: [`read`]`(`[`persist`]`(s)) == s`.
pub fn persist(s: Intent) -> Files {
    Files { stopped: s == Intent::Stopped, new: s == Intent::New }
}

/// What the status and the app show of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct View {
    /// The service starts with the machine.
    pub starts_with_machine: bool,
    /// The holder stopped it.
    pub stopped_by_holder: bool,
}

/// [`View`] of `s`.
pub fn view(s: Intent) -> View {
    View { starts_with_machine: s == Intent::Run, stopped_by_holder: s == Intent::Stopped }
}

/// The next intent, and what the shell does, in order.
pub fn step(s: Intent, e: Event) -> (Intent, Vec<Effect>) {
    use Effect::*;
    match e {
        // On file first, so every install and upgrade after this leaves it
        // stopped, even when stopping the service fails.
        Event::Stop { installed: true } => {
            (Intent::Stopped, vec![WriteStopped, Disable { hold: true }, Note(self::Note::Stopped)])
        }
        Event::Stop { installed: false } => (s, vec![Note(self::Note::NothingToStop)]),
        Event::Start { configured: true } | Event::Restart { configured: true } => {
            (Intent::Run, vec![SetToStart, RemoveStopped, RemoveNew, StartNow, Note(self::Note::Started)])
        }
        Event::Start { configured: false } | Event::Restart { configured: false } => {
            (s, vec![Refuse(Refusal::NotConfigured)])
        }
        Event::Install { configured: false, .. } => match s {
            // The Stop wins: written beside it, the new file changes nothing.
            Intent::Stopped => (s, vec![WriteNew, Disable { hold: true }, Note(self::Note::NeedsInit)]),
            Intent::Run | Intent::New => {
                (Intent::New, vec![WriteNew, Disable { hold: false }, Note(self::Note::NeedsInit)])
            }
        },
        Event::Install { configured: true, legacy_stop, exists } => match s {
            Intent::Stopped => (s, vec![Disable { hold: true }, Note(self::Note::StaysStopped)]),
            Intent::Run if legacy_stop => {
                (Intent::Stopped, vec![WriteStopped, Disable { hold: true }, Note(self::Note::StaysStopped)])
            }
            // Installed for the first time: new until it has started, so a
            // plan cut half way is not taken for a Stop.
            Intent::Run if !exists => (s, vec![WriteNew, SetToStart, StartNow, RemoveNew, Note(self::Note::Started)]),
            Intent::Run => (s, vec![SetToStart, StartNow, Note(self::Note::Started)]),
            // A service set not to start beside the new file waits for
            // `init`; it is no Stop.
            Intent::New => (Intent::Run, vec![SetToStart, StartNow, RemoveNew, Note(self::Note::Started)]),
        },
        Event::Uninstall => (s, Vec::new()),
        Event::PackageRemoved { was_enabled } => match s {
            Intent::Run if was_enabled => (Intent::New, vec![WriteNew]),
            _ => (s, Vec::new()),
        },
    }
}

/// Every event, for tests and vectors: the 17 classes.
pub fn every_event() -> Vec<Event> {
    let mut v = Vec::new();
    for b in [false, true] {
        v.push(Event::Stop { installed: b });
        v.push(Event::Start { configured: b });
        v.push(Event::Restart { configured: b });
        v.push(Event::PackageRemoved { was_enabled: b });
        for l in [false, true] {
            for x in [false, true] {
                v.push(Event::Install { configured: b, legacy_stop: l, exists: x });
            }
        }
    }
    v.push(Event::Uninstall);
    v
}

/// Every state.
pub const EVERY_INTENT: [Intent; 3] = [Intent::Run, Intent::New, Intent::Stopped];

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn starts(fx: &[Effect]) -> bool {
        fx.contains(&Effect::StartNow)
    }

    #[test]
    fn a_stop_is_on_file_before_the_service_stops() {
        for s in EVERY_INTENT {
            let (to, fx) = step(s, Event::Stop { installed: true });
            assert_eq!(to, Intent::Stopped);
            assert_eq!(fx[0], Effect::WriteStopped, "{s:?}: on file first");
            assert_eq!(fx[1], Effect::Disable { hold: true });
        }
    }

    #[test]
    fn no_install_starts_a_stopped_validator() {
        for configured in [false, true] {
            for legacy_stop in [false, true] {
                let (to, fx) = step(Intent::Stopped, Event::Install { configured, legacy_stop, exists: true });
                assert_eq!(to, Intent::Stopped);
                assert!(!starts(&fx));
                assert!(fx.contains(&Effect::Disable { hold: true }), "Windows refuses every start");
            }
        }
    }

    #[test]
    fn a_stop_kept_only_by_the_service_manager_goes_on_file() {
        let (to, fx) = step(Intent::Run, Event::Install { configured: true, legacy_stop: true, exists: true });
        assert_eq!(to, Intent::Stopped);
        assert_eq!(fx, vec![Effect::WriteStopped, Effect::Disable { hold: true }, Effect::Note(Note::StaysStopped)]);
        // Beside the new file, a service set not to start waits for init.
        let (to, fx) = step(Intent::New, Event::Install { configured: true, legacy_stop: true, exists: true });
        assert_eq!(to, Intent::Run);
        assert!(starts(&fx));
    }

    #[test]
    fn start_and_restart_need_a_set_up_folder() {
        for s in EVERY_INTENT {
            for e in [Event::Start { configured: false }, Event::Restart { configured: false }] {
                assert_eq!(step(s, e), (s, vec![Effect::Refuse(Refusal::NotConfigured)]));
            }
            for e in [Event::Start { configured: true }, Event::Restart { configured: true }] {
                let (to, fx) = step(s, e);
                assert_eq!(to, Intent::Run);
                assert_eq!(
                    &fx[..4],
                    &[Effect::SetToStart, Effect::RemoveStopped, Effect::RemoveNew, Effect::StartNow],
                    "set to start, then off file, then started"
                );
            }
        }
    }

    #[test]
    fn an_install_before_init_waits_for_it() {
        let (to, fx) = step(Intent::Run, Event::Install { configured: false, legacy_stop: false, exists: false });
        assert_eq!(to, Intent::New);
        assert_eq!(fx, vec![Effect::WriteNew, Effect::Disable { hold: false }, Effect::Note(Note::NeedsInit)]);
        let (to, fx) = step(Intent::New, Event::Install { configured: true, legacy_stop: false, exists: true });
        assert_eq!((to, starts(&fx)), (Intent::Run, true));
    }

    #[test]
    fn the_deb_removed_while_running_starts_when_installed_again() {
        assert_eq!(
            step(Intent::Run, Event::PackageRemoved { was_enabled: true }),
            (Intent::New, vec![Effect::WriteNew])
        );
        assert_eq!(step(Intent::Stopped, Event::PackageRemoved { was_enabled: true }), (Intent::Stopped, vec![]));
        assert_eq!(step(Intent::Run, Event::PackageRemoved { was_enabled: false }), (Intent::Run, vec![]));
    }

    #[test]
    fn the_files_keep_the_intent_and_the_stop_wins() {
        for s in EVERY_INTENT {
            assert_eq!(read(persist(s)), s);
        }
        assert_eq!(read(Files { stopped: true, new: true }), Intent::Stopped);
        assert_eq!(view(Intent::Stopped), View { starts_with_machine: false, stopped_by_holder: true });
    }

    #[test]
    fn every_pair_is_defined() {
        assert_eq!(every_event().len(), 17);
        for s in EVERY_INTENT {
            for e in every_event() {
                let (to, fx) = step(s, e);
                // Exactly one of: it starts, it is set not to start, or it
                // changes nothing on the machine.
                let enables = fx.iter().filter(|f| **f == Effect::StartNow).count();
                assert_eq!(enables, fx.iter().filter(|f| **f == Effect::SetToStart).count(), "{s:?} {e:?}");
                let disables = fx.iter().filter(|f| matches!(f, Effect::Disable { .. })).count();
                assert!(enables + disables <= 1, "{s:?} {e:?}: {fx:?}");
                if enables == 1 {
                    assert_eq!(to, Intent::Run);
                    let set = fx.iter().position(|f| *f == Effect::SetToStart);
                    let now = fx.iter().position(|f| *f == Effect::StartNow);
                    assert!(set < now, "{s:?} {e:?}: set to start before it starts");
                    if let Some(off) = fx.iter().position(|f| *f == Effect::RemoveStopped) {
                        assert!(set.unwrap() < off && off < now.unwrap(), "{s:?} {e:?}: {fx:?}");
                    }
                }
                if let Some(d) = fx.iter().position(|f| matches!(f, Effect::Disable { .. })) {
                    let filed_before = s != Intent::Run
                        || fx[..d].iter().any(|f| matches!(f, Effect::WriteNew | Effect::WriteStopped));
                    assert!(filed_before, "{s:?} {e:?}: set not to start with no file beside it: {fx:?}");
                }
                if to == Intent::Stopped && disables == 1 {
                    assert!(fx.contains(&Effect::Disable { hold: true }), "{s:?} {e:?}: a Stop holds");
                }
            }
        }
    }

    /// INTERFACES.md's table, row by row, written out by hand: the check
    /// that does not come from `step` itself.
    #[test]
    fn the_table_as_written() {
        use Effect::*;
        use Intent::{New, Run, Stopped};
        let n = Effect::Note;
        let started = vec![SetToStart, RemoveStopped, RemoveNew, StartNow, n(self::Note::Started)];
        let refused = vec![Refuse(Refusal::NotConfigured)];
        for s in EVERY_INTENT {
            let stop = vec![WriteStopped, Disable { hold: true }, n(self::Note::Stopped)];
            assert_eq!(step(s, Event::Stop { installed: true }), (Stopped, stop));
            assert_eq!(step(s, Event::Stop { installed: false }), (s, vec![n(self::Note::NothingToStop)]));
            assert_eq!(step(s, Event::Start { configured: true }), (Run, started.clone()));
            assert_eq!(step(s, Event::Restart { configured: true }), (Run, started.clone()));
            assert_eq!(step(s, Event::Start { configured: false }), (s, refused.clone()));
            assert_eq!(step(s, Event::Restart { configured: false }), (s, refused.clone()));
            assert_eq!(step(s, Event::Uninstall), (s, vec![]));
        }
        let needs_init = |hold| vec![WriteNew, Disable { hold }, n(self::Note::NeedsInit)];
        for l in [false, true] {
            assert_eq!(
                step(Run, Event::Install { configured: false, legacy_stop: l, exists: true }),
                (New, needs_init(false))
            );
            assert_eq!(
                step(New, Event::Install { configured: false, legacy_stop: l, exists: true }),
                (New, needs_init(false))
            );
            assert_eq!(
                step(Stopped, Event::Install { configured: false, legacy_stop: l, exists: true }),
                (Stopped, needs_init(true))
            );
            assert_eq!(
                step(New, Event::Install { configured: true, legacy_stop: l, exists: true }),
                (Run, vec![SetToStart, StartNow, RemoveNew, n(self::Note::Started)])
            );
            assert_eq!(
                step(Stopped, Event::Install { configured: true, legacy_stop: l, exists: true }),
                (Stopped, vec![Disable { hold: true }, n(self::Note::StaysStopped)])
            );
        }
        assert_eq!(
            step(Run, Event::Install { configured: true, legacy_stop: false, exists: true }),
            (Run, vec![SetToStart, StartNow, n(self::Note::Started)])
        );
        assert_eq!(
            step(Run, Event::Install { configured: true, legacy_stop: false, exists: false }),
            (Run, vec![WriteNew, SetToStart, StartNow, RemoveNew, n(self::Note::Started)])
        );
        assert_eq!(
            step(Run, Event::Install { configured: true, legacy_stop: true, exists: true }),
            (Stopped, vec![WriteStopped, Disable { hold: true }, n(self::Note::StaysStopped)])
        );
        assert_eq!(step(Run, Event::PackageRemoved { was_enabled: true }), (New, vec![WriteNew]));
        for (s, w) in [(Run, false), (New, false), (New, true), (Stopped, false), (Stopped, true)] {
            assert_eq!(step(s, Event::PackageRemoved { was_enabled: w }), (s, vec![]));
        }
    }

    #[test]
    fn the_json_is_serdes_own() {
        assert_eq!(serde_json::to_string(&Intent::Stopped).unwrap(), r#""Stopped""#);
        assert_eq!(serde_json::to_string(&Event::Stop { installed: true }).unwrap(), r#"{"Stop":{"installed":true}}"#);
        assert_eq!(serde_json::to_string(&Effect::Disable { hold: true }).unwrap(), r#"{"Disable":{"hold":true}}"#);
        assert_eq!(serde_json::to_string(&Effect::Note(Note::StaysStopped)).unwrap(), r#"{"Note":"StaysStopped"}"#);
        assert_eq!(serde_json::to_string(&Event::Uninstall).unwrap(), r#""Uninstall""#);
    }

    fn any_event() -> impl Strategy<Value = Event> {
        let all = every_event();
        (0..all.len()).prop_map(move |i| all[i])
    }

    proptest! {
        /// After a Stop, no sequence of events without Start or Restart
        /// asks the service to start, and the files keep the Stop.
        #[test]
        fn stop_is_sticky(start in 0usize..3, events in proptest::collection::vec(any_event(), 0..40)) {
            let (mut s, _) = step(EVERY_INTENT[start], Event::Stop { installed: true });
            for e in events {
                if matches!(e, Event::Start { .. } | Event::Restart { .. }) {
                    continue;
                }
                let (to, fx) = step(s, e);
                prop_assert!(!starts(&fx), "{:?} after Stop: {:?}", e, fx);
                prop_assert_eq!(to, Intent::Stopped);
                s = read(persist(to));
            }
        }

        /// After Start, every install and upgrade starts it, until a Stop.
        #[test]
        fn start_is_sticky(events in proptest::collection::vec(any_event(), 0..40)) {
            let (mut s, _) = step(Intent::Stopped, Event::Start { configured: true });
            for e in events {
                // A Stop, or one kept only by the service manager (set not
                // to start from outside), ends what Start asked for.
                if matches!(e, Event::Stop { installed: true } | Event::Install { legacy_stop: true, .. }) {
                    break;
                }
                let (to, fx) = step(s, e);
                if let Event::Install { configured: true, legacy_stop: false, .. } = e {
                    prop_assert!(starts(&fx), "{:?} from {:?}: {:?}", e, s, fx);
                }
                s = read(persist(to));
            }
        }

        /// A restart (the files read again) at any point loses nothing.
        #[test]
        fn a_restart_loses_nothing(start in 0usize..3, events in proptest::collection::vec(any_event(), 0..40)) {
            let mut s = EVERY_INTENT[start];
            for e in events {
                let (to, _) = step(s, e);
                prop_assert_eq!(read(persist(to)), to);
                s = to;
            }
        }
    }
}

/// The vectors in `vectors/sm/intent/table.json`, written by the Lean model
/// of this machine (lean/validator, `Validator.ServiceIntent`): every state
/// with every event, the files read and their round trip, and the view.
/// This test builds the same cases in Rust and needs them byte for byte.
#[cfg(test)]
mod vectors {
    use super::*;
    use serde_json::{json, Value};

    const PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../vectors/sm/intent/table.json");

    fn cases() -> Value {
        let mut cases = Vec::new();
        for s in EVERY_INTENT {
            for e in every_event() {
                let (to, fx) = step(s, e);
                let id = format!("{}+{}", serde_json::to_string(&s).unwrap(), serde_json::to_string(&e).unwrap())
                    .replace('"', "");
                cases.push(json!({"id": id, "kind": "step", "cfg": {}, "state": s, "event": e, "now": 0,
                                  "expect": {"state": to, "effects": fx}}));
            }
            cases.push(json!({"id": format!("restart/{s:?}"), "kind": "restart", "cfg": {}, "state": s,
                              "expect": {"state": read(persist(s))}}));
            cases.push(json!({"id": format!("view/{s:?}"), "kind": "view", "cfg": {}, "state": s, "now": 0,
                              "expect": {"view": view(s)}}));
        }
        // The files as read, both together included (the Stop wins): a
        // read() that looked at service-new first passed every other case.
        for (stopped, new) in [(false, false), (false, true), (true, false), (true, true)] {
            let f = Files { stopped, new };
            let id = match (stopped, new) {
                (false, false) => "read/none",
                (false, true) => "read/new",
                (true, false) => "read/stopped",
                (true, true) => "read/stopped+new",
            };
            cases.push(json!({"id": id, "kind": "read", "cfg": {}, "files": f, "expect": {"state": read(f)}}));
        }
        json!({"format": "6529-sm-vectors/1", "machine": "intent", "cases": cases})
    }

    /// The Lean model's file is what this table gives: every case, byte for
    /// byte (the lean lane writes it: `lake exe sm-vectors`).
    #[test]
    fn the_vectors_are_the_table() {
        let want = serde_json::to_string_pretty(&cases()).unwrap() + "\n";
        let have = std::fs::read_to_string(PATH).expect("vectors/sm/intent/table.json, the Lean model's");
        assert_eq!(have.replace("\r\n", "\n"), want, "the Rust table and the Lean model's vectors differ: fix the one that is wrong (the lean lane writes the file)");
    }

    /// Each case, read back and run, the way the lean lane's files are.
    #[test]
    fn each_case_runs() {
        let text = std::fs::read_to_string(PATH).expect("vectors/sm/intent/table.json, the Lean model's");
        let v: Value = serde_json::from_str(&text).unwrap();
        let cases = v["cases"].as_array().expect("cases");
        assert!(!cases.is_empty(), "the Lean model wrote no cases");
        assert_eq!(cases.len(), 3 * 17 + 3 * 2 + 4);
        assert!(cases.iter().any(|c| c["id"] == "read/stopped+new" && c["expect"]["state"] == "Stopped"));
        for c in cases {
            let state = || serde_json::from_value::<Intent>(c["state"].clone()).unwrap();
            match c["kind"].as_str().unwrap() {
                "read" => {
                    let f: Files = serde_json::from_value(c["files"].clone()).unwrap();
                    assert_eq!(json!({"state": read(f)}), c["expect"], "{}", c["id"]);
                }
                "step" => {
                    let s = state();
                    let e: Event = serde_json::from_value(c["event"].clone()).unwrap();
                    let (to, fx) = step(s, e);
                    assert_eq!(json!({"state": to, "effects": fx}), c["expect"], "{}", c["id"]);
                }
                "restart" => assert_eq!(json!({"state": read(persist(state()))}), c["expect"]),
                "view" => assert_eq!(json!({"view": view(state())}), c["expect"]),
                k => panic!("kind {k}"),
            }
        }
    }
}
