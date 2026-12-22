//! The service's and the update's state machines, as pure data and pure
//! functions: no I/O, no clock, no locks. The validator, the node, node-ui
//! and the desktop app share them; serde is the only dependency, so the app
//! keeps its small dependency graph. node-api re-exports them as
//! `node_api::sm::intent` and `node_api::sm::update`.
//!
//! | Module | Machine |
//! | --- | --- |
//! | [`intent`] | The holder's Stop: a stopped validator stays stopped through every install, upgrade and restart, until Start |
//! | [`update`] | The update: the verdict on the held release list, and the states Update now's download reports |
//! | [`auto`] | Automatic updates: the updater's install, its watch of the new release, and the way back |
//!
//! Each machine has a `step(state, event, ..) -> (state, effects)` that its
//! shell calls, and the shell performs the effects in the order given.

pub mod auto;
pub mod intent;
pub mod update;
