//! Errors shared by every port.

use std::fmt;

/// A part that its lane has not built yet. Every stub of the skeleton
/// returns it, and `validator` prints "not yet" for it, so a missing part
/// is never mistaken for a result.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NotYet(pub &'static str);

impl fmt::Display for NotYet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "not yet: {}", self.0)
    }
}

impl std::error::Error for NotYet {}

/// What a port call can fail with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PortError {
    /// The part is not built yet (the skeleton's stubs).
    NotYet(&'static str),
    /// Try again later: a server, a peer or the disk did not answer. Never
    /// read as an empty answer (P27 §6.1).
    Unavailable(String),
    /// The input or the request is invalid, and retrying will not help.
    Invalid(String),
    /// Refused by a rule (a double vote, a closed window, a paused node).
    Refused(String),
    /// Local I/O.
    Io(String),
}

impl PortError {
    /// Whether retrying later may succeed.
    pub fn is_transient(&self) -> bool {
        matches!(self, PortError::Unavailable(_) | PortError::Io(_))
    }
}

impl fmt::Display for PortError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PortError::NotYet(what) => write!(f, "not yet: {what}"),
            PortError::Unavailable(m) => write!(f, "unavailable: {m}"),
            PortError::Invalid(m) => write!(f, "invalid: {m}"),
            PortError::Refused(m) => write!(f, "refused: {m}"),
            PortError::Io(m) => write!(f, "i/o: {m}"),
        }
    }
}

impl std::error::Error for PortError {}

impl From<NotYet> for PortError {
    fn from(n: NotYet) -> Self {
        PortError::NotYet(n.0)
    }
}

impl From<std::io::Error> for PortError {
    fn from(e: std::io::Error) -> Self {
        PortError::Io(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_yet_reads_as_not_yet() {
        assert_eq!(PortError::from(NotYet("run")).to_string(), "not yet: run");
        assert!(!PortError::NotYet("x").is_transient());
        assert!(PortError::Unavailable("x".into()).is_transient());
    }
}
