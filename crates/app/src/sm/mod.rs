//! The app's state machines: each a pure `step` from a state and an event
//! to the next state and what to do, tested on every platform. `main.rs`
//! is their shell.

pub mod saves;
pub mod window;
