//! The data directory (ARCHITECTURE.md, "Data directory").
//!
//! ```text
//! <data>/
//!   config.toml               the configuration (node-api::config)
//!   mode-auto                 the cloud provider `validator init` chose data-center mode for, when it chose by itself
//!   node.lock                 one node process per data directory (OS lock)
//!   keys/<keyId>.json         a key's public record: pubkey, account, label
//!   keys/<keyId>.keystore.json  its EIP-2335 keystore
//!   keys/session/<keyId>.keystore.json  the session key's keystore: its Ed25519 seed and public key (key type 2)
//!   secrets/password          the keystores' password (0600; configurable)
//!   signer/                   keys::signer::SignerState: one record and lock per key
//!   grants/<account>-<authVersion>.json  grants drafted here, before and after the wallet signs
//!   node/                     the node's Store (cycles, objects, rosters, weights, books)
//!   eth/                      the eth crate's Store and the light client's state
//!   tor/state, tor/cache      Arti's state and cache
//!   p2p/identity.key          the stable peer identity (rack)
//!   compare/<day>/            fetched uploads (by hash) and the comparison's result
//!   docs/<id>.doc             the holder's off-chain documents, by commitment or CID (node-api::docs)
//!   logs/validator.log        the log file; past 8 MiB it becomes logs/validator.old.log
//!   ui/port.json              this install's own port for the page and API, chosen at random once (B130)
//!   run/api.json              the local API's address and admin token (0600): where the app and the CLI find the page
//!   run/status.json           the latest status snapshot, for `validator status` offline
//!   run/memory.json           the last two days' memory peaks, the validator's and the machine's (rc.27)
//!   run/app-version           the release the macOS app last started (its launcher restarts the agent when it changes)
//!   update/releases.envelope  the newest signed release list this node verified, with its signature
//!   devnet/wallet.key         a devnet's test wallet secret (devnets only)
//! ```

use crate::hex::h32;
use crate::B32;
use std::path::{Path, PathBuf};

/// The environment variable that names the data directory.
pub const ENV_DATA_DIR: &str = "VALIDATOR_DATA_DIR";

/// The directory name under the platform's data directory.
pub const APP_DIR: &str = "6529-validator";

/// [`DataDir::mode_auto`]'s file name.
pub const MODE_AUTO_FILE: &str = "mode-auto";

/// A data directory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataDir {
    root: PathBuf,
}

impl DataDir {
    /// The data directory at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        DataDir { root: root.into() }
    }

    /// `--data-dir`, else `VALIDATOR_DATA_DIR`, else the platform default:
    /// `$XDG_DATA_HOME/6529-validator` or `~/.local/share/6529-validator`
    /// on Linux and other Unix, `~/Library/Application Support/6529-validator`
    /// on macOS, `%LOCALAPPDATA%\6529-validator` on Windows. A service
    /// passes `--data-dir` (`/var/lib/6529-validator`, packaging).
    pub fn resolve(flag: Option<&Path>) -> Self {
        if let Some(p) = flag {
            return DataDir::new(p);
        }
        if let Some(p) = std::env::var_os(ENV_DATA_DIR).filter(|v| !v.is_empty()) {
            return DataDir::new(PathBuf::from(p));
        }
        DataDir::new(Self::platform_default())
    }

    /// The platform default (see [`DataDir::resolve`]).
    pub fn platform_default() -> PathBuf {
        let env = |k: &str| std::env::var_os(k).filter(|v| !v.is_empty()).map(PathBuf::from);
        if cfg!(windows) {
            return env("LOCALAPPDATA").unwrap_or_else(|| PathBuf::from(".")).join(APP_DIR);
        }
        if cfg!(target_os = "macos") {
            if let Some(h) = env("HOME") {
                return h.join("Library").join("Application Support").join(APP_DIR);
            }
        }
        if let Some(x) = env("XDG_DATA_HOME") {
            return x.join(APP_DIR);
        }
        env("HOME").unwrap_or_else(|| PathBuf::from(".")).join(".local").join("share").join(APP_DIR)
    }

    /// The root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// `config.toml`.
    pub fn config(&self) -> PathBuf {
        self.root.join("config.toml")
    }

    /// `node.lock`.
    pub fn lock(&self) -> PathBuf {
        self.root.join("node.lock")
    }

    /// `keys/`.
    pub fn keys(&self) -> PathBuf {
        self.root.join("keys")
    }

    /// `keys/<keyId>.json` (hex without `0x`).
    pub fn key_record(&self, key_id: &B32) -> PathBuf {
        self.keys().join(format!("{}.json", bare(key_id)))
    }

    /// `keys/<keyId>.keystore.json`.
    pub fn keystore(&self, key_id: &B32) -> PathBuf {
        self.keys().join(format!("{}.keystore.json", bare(key_id)))
    }

    /// `keys/session/`, the folder of the node's session key's keystore,
    /// `<keyId>.keystore.json` (key type 2).
    pub fn session_keys(&self) -> PathBuf {
        self.keys().join("session")
    }

    /// The password file: `keys.password_file`, under the root if relative.
    pub fn password(&self, configured: &Path) -> PathBuf {
        if configured.is_absolute() {
            configured.to_path_buf()
        } else {
            self.root.join(configured)
        }
    }

    /// `signer/`, the directory of `keys::signer::SignerState`.
    pub fn signer(&self) -> PathBuf {
        self.root.join("signer")
    }

    /// `grants/`.
    pub fn grants(&self) -> PathBuf {
        self.root.join("grants")
    }

    /// `grants/<account>-<authVersion>.json`.
    pub fn grant_draft(&self, account: &keys::Address, auth_version: u64) -> PathBuf {
        self.grants().join(format!("{account}-{auth_version}.json"))
    }

    /// `node/`: the node's Store.
    pub fn store(&self) -> PathBuf {
        self.root.join("node")
    }

    /// `node/chain`: the ID of the newest chain this data directory has run
    /// (D168), written once the node has dropped the chain before it. A
    /// folder that ran chain 2 never runs chain 1 again.
    pub fn chain_file(&self) -> PathBuf {
        self.store().join("chain")
    }

    /// `eth/`: the eth crate's store.
    pub fn eth(&self) -> PathBuf {
        self.root.join("eth")
    }

    /// `tor/state`.
    pub fn tor_state(&self) -> PathBuf {
        self.root.join("tor").join("state")
    }

    /// `tor/cache`.
    pub fn tor_cache(&self) -> PathBuf {
        self.root.join("tor").join("cache")
    }

    /// `p2p/identity.key`.
    pub fn p2p_identity(&self) -> PathBuf {
        self.root.join("p2p").join("identity.key")
    }

    /// `geo/`: location databases an operator fetched with the geo crate's
    /// `scripts/fetch_data.py` (D126), read before the release's own, which
    /// every installer puts in `geo/` beside the program.
    pub fn geo(&self) -> PathBuf {
        self.root.join("geo")
    }

    /// `compare/<day>/`.
    pub fn compare(&self, day: u32) -> PathBuf {
        self.root.join("compare").join(day.to_string())
    }

    /// `docs/`: the node's document store ([`crate::docs::DocStore`]), its
    /// holder's profile statements' documents and profile documents.
    pub fn docs(&self) -> PathBuf {
        self.root.join("docs")
    }

    /// `logs/`.
    pub fn logs(&self) -> PathBuf {
        self.root.join("logs")
    }

    /// `mode-auto`: one line, the cloud provider whose firmware made
    /// `validator init` choose data-center mode by itself (rc.26, `--mode
    /// auto`), such as `Amazon EC2`, for the page to say so and offer the
    /// way back. Only that choice writes it; the holder's own choice of a
    /// mode (the page's switch on Welcome or This computer, `validator init
    /// --mode`) and a start in home mode remove it. A file beside
    /// config.toml, never a key in it: config.toml refuses keys it doesn't
    /// know, and an older release the automatic updater goes back to would
    /// then refuse to start.
    pub fn mode_auto(&self) -> PathBuf {
        self.root.join(MODE_AUTO_FILE)
    }

    /// `ui/port.json`: this install's own port for the page and the local
    /// API (B130), chosen at random once and kept across restarts and
    /// upgrades; `node_ui::port` reads and writes it.
    pub fn ui_port(&self) -> PathBuf {
        self.root.join("ui").join("port.json")
    }

    /// `run/api.json`.
    pub fn api_file(&self) -> PathBuf {
        self.root.join("run").join("api.json")
    }

    /// `run/memory.json`: the last two UTC days' memory peaks, the
    /// validator's and the machine's, kept across restarts (rc.27, node
    /// `memory`), so a validator stopped for want of memory still shows
    /// what it reached.
    pub fn memory_file(&self) -> PathBuf {
        self.root.join("run").join("memory.json")
    }

    /// `update/`: the newest signed release list this node verified,
    /// `releases.envelope`: `releases.json` and `releases.json.sig` as
    /// 6529.io serves them, in one file replaced in one step
    /// (`docs/releases-feed.md`, 4.3). Its sequence is the floor the node
    /// never goes below.
    pub fn update(&self) -> PathBuf {
        self.root.join("update")
    }

    /// `run/progress.json` (crate::progress).
    pub fn progress_file(&self) -> PathBuf {
        self.root.join("run").join("progress.json")
    }

    /// `run/status.json`.
    pub fn status_file(&self) -> PathBuf {
        self.root.join("run").join("status.json")
    }

    /// `devnet/wallet.key`.
    pub fn devnet_wallet(&self) -> PathBuf {
        self.root.join("devnet").join("wallet.key")
    }
}

fn bare(b: &B32) -> String {
    h32(b).trim_start_matches("0x").to_string()
}

/// `run/api.json`: how the CLI reaches a running node's local API.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ApiFile {
    /// The address the page listens on, `http://127.0.0.1:PORT`.
    pub url: String,
    /// The admin bearer token for `POST /api/v1/control/...` from the CLI.
    pub token: String,
    /// The node's process id.
    pub pid: u32,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout() {
        let d = DataDir::new("/data");
        let k = [0xab; 32];
        assert_eq!(d.config(), Path::new("/data/config.toml"));
        assert_eq!(d.mode_auto(), Path::new("/data/mode-auto"));
        assert!(d.keystore(&k).ends_with(format!("{}.keystore.json", "ab".repeat(32))));
        assert_eq!(d.session_keys(), Path::new("/data/keys/session"));
        assert_eq!(d.password(Path::new("secrets/password")), Path::new("/data/secrets/password"));
        assert_eq!(d.compare(20_740), Path::new("/data/compare/20740"));
        assert_eq!(d.docs(), Path::new("/data/docs"));
        let a = keys::Address([0x11; 20]);
        assert!(d.grant_draft(&a, 3).to_string_lossy().ends_with("-3.json"));
        assert_eq!(DataDir::resolve(Some(Path::new("/x"))).root(), Path::new("/x"));
        assert!(DataDir::platform_default().ends_with(APP_DIR));
    }
}
