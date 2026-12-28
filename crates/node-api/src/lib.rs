//! The interfaces the validator node shares across crates.
//! See `docs/node/ARCHITECTURE.md` for how they fit together.
//! P53 refers to the validator rules.
//!
//! | Module | Contents |
//! | --- | --- |
//! | [`network`] | [`NetworkParams`]: mainnet (`6529-validator-1`) and devnets, each with its own NETWORK_ID and registryDomain |
//! | [`clock`] | [`Clock`]: protocol time; [`SystemClock`], the accelerated [`DevnetClock`], [`ManualClock`] for tests |
//! | [`config`] | `config.toml`: every section, its defaults per mode, validation |
//! | [`paths`] | [`DataDir`]: the data directory's layout |
//! | [`devnet`] | [`DevnetGenesis`]: the file every node of one devnet shares; fault injection |
//! | [`types`] | Shared values: cycle states, cutoffs, source evidence, the dual-run report, weights, computed cycles, alerts, keys |
//! | [`gate`] | [`SignableRoot`]: the only value a vote can be signed over |
//! | [`sync`] | The typed sync requests and answers, and their wire schema IDs |
//! | [`ports`] | The traits between the parts: [`Store`], [`Signer`], [`DataSource`], [`Compute`], [`Network`] with [`InboundValidator`] and [`SyncServer`], [`HistoryPeers`], [`Comparator`], [`StatusApi`] |
//! | [`progress`] | `run/progress.json`: a running validator's start steps, what it does now, restarts and its last events in plain words |
//! | [`proxy`] | A proxy for Tor: the form `[tor] proxy` takes, and this computer's own proxy setting as Tor would use it |
//! | [`status`] | The JSON of the local API (`/api/v1/...`) and of `validator status --json` |
//! | [`chain`] | The local API's chain JSON: the chain's state, awards, transfers and their drafts, and the chain authorization |
//! | [`content`] | Identities' profile documents and pictures from IPFS: fetched through public gateways, checked against their CIDs, kept in a cache, kept out by the block list |
//! | [`docs`] | The node's document store: its holder's profile statements' and profile documents, by commitment and CID |
//! | [`display`] | The states every screen and `validator status` show, decided once from the status: what Tor is doing, whether the history is held |
//! | [`ring`] | A day's roster by account, for the certificate ring's popups: weights, the limit, the results each signed |
//! | [`release`] | The trust anchors each release ships for mainnet: a beacon checkpoint, a known history |
//! | [`install`] | "Update now": which release file this install takes, where the node keeps it checked, the record the app reads |
//! | [`sm`] | What every state machine's shell shares: the report of an illegal move ([`sm::illegal`]) and the transition log |
//!
//! Ports are synchronous and `Send + Sync`. An implementation that needs an
//! async runtime (the network, the UI server, Tor) owns its runtime; no port
//! method is ever called from inside a tokio runtime's worker.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod alerts;
// The chain JSON's field names are the contract itself: every type and
// every field with a rule of its own has a doc, the rest are named as the
// page reads them.
#[allow(missing_docs)]
pub mod chain;
pub mod chain_off;
pub mod clock;
pub mod config;
pub mod content;
pub mod devnet;
pub mod diagnose;
pub mod display;
pub mod docs;
mod error;
pub mod gate;
pub mod hex;
pub mod install;
pub mod network;
pub mod other_keys;
pub mod paths;
pub mod ports;
pub mod progress;
pub mod proxy;
pub mod release;
pub mod ring;
pub mod sm;
pub mod status;
pub mod sync;
pub mod tdh_alerts;
pub mod torspeed;
pub mod types;
pub mod updates;
pub mod winreg;

pub use clock::{Clock, ClockHealth, DevnetClock, ManualClock, SystemClock};
pub use config::{Config, Mode, Validated};
pub use devnet::{DevnetChampionKeys, DevnetFaults, DevnetGenesis};
pub use error::{NotYet, PortError};
pub use gate::{GateError, SignableRoot};
pub use network::{NetworkKind, NetworkParams};
pub use paths::DataDir;
pub use ports::{
    Comparator, Compute, ConfirmError, DataSource, HistoryPeers, InboundValidator, Network, Signer, StatusApi, Store,
    SyncServer,
};

/// The release's full name, as its tag and the signed release list name it,
/// numbered below 1.0 (D137): `0.1.0-rc.5`, a candidate of Cargo's 0.1.0,
/// up to rc.26, then a plain number that is Cargo's version, `0.27.0` for
/// rc.27 and `0.28.0` after it. Every screen, `validator --version` and the
/// status show it (language round 3: the page said "0.1.0" where every
/// other screen said "0.1.0-rc.5"). Set it to the release's name when the
/// release is cut; it is [`VERSION`] or a candidate of it.
pub const RELEASE: &str = "0.31.21";

/// The version Cargo builds, which the archives, the installers and
/// `release.json` carry: `0.1.0` for every candidate up to rc.26, the
/// release's own number from 0.27.0 on.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The TDH rule the release computes (P26 §10, D137).
pub const RULE_VERSION: &str = tdh_core::RULE_VERSION;

/// The fork horizon this release falls back to, Unix seconds
/// (`eth::scan::MAINNET_HORIZON`, 2027-01-15 00:00 UTC from 0.1.0-rc.25):
/// what [`EthHorizon`] gives where no rule set in force runs the Ethereum
/// input, and before the node has read its schedule. The status carries the
/// horizon in force for tools (`StatusSnapshot::update_by_unix`); people see
/// it only in the `UPDATE_DEADLINE` alert, from 48 hours before it, once a
/// newer release is listed (`updates::desired`).
pub const UPDATE_BY_UNIX: u64 = eth::scan::MAINNET_HORIZON;

/// What gives the Ethereum fork horizon in force at a time: Unix seconds
/// in, the horizon in Unix seconds out ([`EthHorizon::set`]).
pub type HorizonAt = std::sync::Arc<dyn Fn(u64) -> u64 + Send + Sync>;

/// The Ethereum fork horizon in force, one value for every reader: the
/// light client and the scan (node-compute's `EthSource`), the daily TDH's
/// checks, the status and the update alerts (node). The node gives it the
/// 6529 chain's schedule once it has read it (node's `eth_horizon`): the
/// rule set in force at a time sets it (ethKnownUntil). Until then, and
/// with no schedule, [`UPDATE_BY_UNIX`].
#[derive(Clone, Default)]
pub struct EthHorizon(std::sync::Arc<std::sync::RwLock<Option<HorizonAt>>>);

impl EthHorizon {
    /// The horizon in force at Unix time `now`.
    pub fn at(&self, now: u64) -> u64 {
        let reader = self.0.read().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        reader.map_or(UPDATE_BY_UNIX, |f| f(now))
    }

    /// From now on the horizon is `reader`'s, for every clone of this one.
    pub fn set(&self, reader: HorizonAt) {
        *self.0.write().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(reader);
    }
}

impl std::fmt::Debug for EthHorizon {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let set = self.0.read().is_ok_and(|r| r.is_some());
        f.debug_struct("EthHorizon").field("set", &set).finish()
    }
}

/// A 32-byte value: a hash, a root, a keyId, a cid.
pub type B32 = [u8; 32];

#[cfg(test)]
mod tests {
    #[test]
    fn release_is_below_one_and_computes_tdh_v1_4() {
        assert!(super::RELEASE.starts_with("0."));
        assert_eq!(super::RULE_VERSION, "tdh-v1.4");
    }

    /// The release's name is Cargo's version (`0.27.0`), or a candidate of
    /// it (`0.1.0-rc.5`), so the files' names and the screens agree.
    #[test]
    fn release_names_a_candidate_of_the_built_version() {
        let rest = super::RELEASE.strip_prefix(super::VERSION).expect("RELEASE starts with VERSION");
        assert!(rest.is_empty() || rest.strip_prefix("-rc.").is_some_and(|n| n.parse::<u32>().is_ok()), "{rest}");
    }
}
