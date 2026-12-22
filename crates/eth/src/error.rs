//! The crate's one error type.
//!
//! Every error is a reason not to use data, never a value: under P27 §6.1 a
//! failed or missing read is UNAVAILABLE, and it never becomes zero events,
//! a zero balance, a default floor or "unchanged". The variants say whose
//! fault it is, so a caller can tell a server to drop (a bad answer or a
//! failed check) from a state of Ethereum to wait for (WAITING) and from an
//! input that has no TDH v1.4 result at all (INPUT_INVALID).

use core::fmt;

/// Why a read, a check, a scan or a cycle input was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The transport failed after its retries: a timeout, a refused
    /// connection, an HTTP status that is not 200.
    Transport {
        /// The endpoint's name.
        endpoint: String,
        /// What failed.
        reason: String,
    },
    /// The server answered the call with a JSON-RPC error object.
    Rpc {
        /// The endpoint's name.
        endpoint: String,
        /// The method called.
        method: String,
        /// The JSON-RPC error code.
        code: i64,
        /// The server's message.
        message: String,
    },
    /// The answer is not what the method returns: not JSON, a missing
    /// result, a batch with missing or repeated ids, a value of the wrong
    /// shape. The server's fault.
    BadAnswer {
        /// The endpoint's name.
        endpoint: String,
        /// What was wrong.
        reason: String,
    },
    /// A check of `ethverify` refused a server's data. Unless
    /// [`Error::is_schema_pause`], it is UNAVAILABLE from that server only.
    Verify {
        /// The endpoint that supplied the data, if one did.
        endpoint: Option<String>,
        /// The failed check.
        error: ethverify::Error,
    },
    /// The light client refused a bootstrap or an update.
    LightClient {
        /// The endpoint that supplied the data, if one did.
        endpoint: Option<String>,
        /// The failed check.
        error: lightclient::Error,
    },
    /// No configured server supplied data that passed the checks:
    /// UNAVAILABLE (P27 §6.1). The node does not sign.
    Unavailable {
        /// What was asked for.
        what: String,
        /// Each server's failure, in the order tried.
        attempts: Vec<String>,
    },
    /// Ethereum has not finalized what the step needs, such as B_N + 1
    /// (P26 §4.2, P53 §2): WAITING, with the reason. Not a failure; retry
    /// once the anchor advances.
    Waiting(String),
    /// The canonical input breaks a TDH v1.4 rule (a malformed or duplicated
    /// log, P26 §3.1-§3.2, §6.1): the cycle has no result and the node
    /// publishes no vote.
    InputInvalid(String),
    /// The local store failed or holds data that does not check.
    Store(String),
    /// The caller's configuration or arguments break a rule.
    Config(String),
}

impl Error {
    /// True when an authenticated header, receipt or transaction has a
    /// format the schema registry does not know: UNKNOWN_FORMAT, the start
    /// of a schema pause (P27 §2.5 rule 4). No other server can help.
    #[must_use]
    pub fn is_schema_pause(&self) -> bool {
        matches!(self, Error::Verify { error, .. } if error.is_unknown_format())
    }

    /// True for [`Error::Waiting`].
    #[must_use]
    pub fn is_waiting(&self) -> bool {
        matches!(self, Error::Waiting(_))
    }

    pub(crate) fn verify(endpoint: Option<&str>, error: ethverify::Error) -> Self {
        Error::Verify { endpoint: endpoint.map(str::to_string), error }
    }

    pub(crate) fn bad(endpoint: &str, reason: impl Into<String>) -> Self {
        Error::BadAnswer { endpoint: endpoint.to_string(), reason: reason.into() }
    }

    pub(crate) fn store(reason: impl Into<String>) -> Self {
        Error::Store(reason.into())
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Transport { endpoint, reason } => write!(f, "{endpoint}: transport: {reason}"),
            Error::Rpc { endpoint, method, code, message } => {
                write!(f, "{endpoint}: {method} returned error {code}: {message}")
            }
            Error::BadAnswer { endpoint, reason } => write!(f, "{endpoint}: bad answer: {reason}"),
            Error::Verify { endpoint: Some(e), error } => write!(f, "{e}: check failed: {error}"),
            Error::Verify { endpoint: None, error } => write!(f, "check failed: {error}"),
            Error::LightClient { endpoint: Some(e), error } => write!(f, "{e}: light client: {error}"),
            Error::LightClient { endpoint: None, error } => write!(f, "light client: {error}"),
            Error::Unavailable { what, attempts } => {
                write!(f, "UNAVAILABLE: {what}")?;
                for a in attempts {
                    write!(f, "; {a}")?;
                }
                Ok(())
            }
            Error::Waiting(r) => write!(f, "WAITING: {r}"),
            Error::InputInvalid(r) => write!(f, "INPUT_INVALID: {r}"),
            Error::Store(r) => write!(f, "store: {r}"),
            Error::Config(r) => write!(f, "configuration: {r}"),
        }
    }
}

impl std::error::Error for Error {}

/// The crate's result type.
pub type Result<T> = core::result::Result<T, Error>;
