//! The data source's state machines: each a pure `step` and `view`, with its
//! shell in [`crate::source`].

pub mod history;
pub mod light;
pub mod poll;
