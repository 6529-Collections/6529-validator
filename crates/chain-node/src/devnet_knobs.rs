//! A devnet's knobs for rule version 5's activation devnet (the devnet
//! lane's cases A3 to A6): files a test harness writes into a node's data
//! folder while the node runs, read where the node decides. A node installs
//! the folder once at its start, and only on a devnet whose NETWORK_ID is
//! not mainnet's ([`install`]); everywhere else nothing is installed and
//! every read gives the release's behaviour.
//!
//! The folder is `<data dir>/devnet/knobs/`. Each knob is one file:
//! - `block-compute`: while it exists, the devnet's replay holds back
//!   every cycle's B_N + 1 finality, so the daily path computes nothing
//!   (node-compute's replay reads it);
//! - `block-lists`: while it exists, every `chain-tdh-lists` request the
//!   node sends fails at once, so it can fetch no TDH day's lists
//!   ([`lists_blocked`]);
//! - `attest-withhold`, `attest-abstain`, `attest-twice`: day numbers, one
//!   a line, read by [`attest`] each time the attest duty asks.
//!
//! The files are read again at every call: a missing file, or one that
//! doesn't read, is no knob.

use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};

use chain_tx::hash::B32;

use crate::driver::inbox::Peer;
use crate::engine::daily::chunks;
use crate::sync::{SyncNet, SyncPeer};

/// The knobs' folder, once installed.
static DIR: OnceLock<PathBuf> = OnceLock::new();

/// The folder's name under the node's data folder.
pub const KNOBS_DIR: &str = "devnet/knobs";
/// While this file exists, the devnet's replay computes no day.
pub const BLOCK_COMPUTE: &str = "block-compute";
/// While this file exists, no `chain-tdh-lists` request goes out.
pub const BLOCK_LISTS: &str = "block-lists";
/// The days this node signs no attestation for, in any round.
pub const ATTEST_WITHHOLD: &str = "attest-withhold";
/// The days this node signs ABSTAIN for instead of its root.
pub const ATTEST_ABSTAIN: &str = "attest-abstain";
/// The days this node signs a second root for, in the round of its first.
pub const ATTEST_TWICE: &str = "attest-twice";

/// The knobs' folder for the data folder `data_dir`.
pub fn knobs_dir(data_dir: &Path) -> PathBuf {
    data_dir.join(KNOBS_DIR)
}

/// Installs the knobs' folder for this process. The caller installs it
/// only on a devnet whose NETWORK_ID is not mainnet's. A second call
/// changes nothing.
pub fn install(dir: PathBuf) {
    if DIR.set(dir.clone()).is_ok() {
        tracing::warn!("devnet: this node reads the devnet knobs in {}", dir.display());
    }
}

/// The installed folder, if any.
fn dir() -> Option<&'static Path> {
    DIR.get().map(PathBuf::as_path)
}

/// What the attest duty does for a day ([`attest`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttestKnob {
    /// As the release does: the root it computed, or ABSTAIN when it can't.
    Sign,
    /// Nothing for the day, in any round: neither a root nor ABSTAIN.
    Withhold,
    /// ABSTAIN for the day, in place of its root.
    Abstain,
    /// Its root as usual; once that attestation is in a block on its head,
    /// a second attestation of the same (day, round) with another root,
    /// past the signer's one-root record, gossiped as any is.
    Twice,
}

/// Whether file `name` in the knobs' folder lists `day`.
fn lists_day(dir: &Path, name: &str, day: u32) -> bool {
    std::fs::read_to_string(dir.join(name))
        .map(|t| t.split_whitespace().any(|w| w.parse::<u32>() == Ok(day)))
        .unwrap_or(false)
}

/// What the attest duty does for `day`: [`AttestKnob::Sign`] unless the
/// knobs are installed and a file names the day. `attest-withhold` wins
/// over `attest-abstain`, which wins over `attest-twice`.
pub fn attest(day: u32) -> AttestKnob {
    attest_in(dir(), day)
}

fn attest_in(dir: Option<&Path>, day: u32) -> AttestKnob {
    let Some(d) = dir else { return AttestKnob::Sign };
    if lists_day(d, ATTEST_WITHHOLD, day) {
        AttestKnob::Withhold
    } else if lists_day(d, ATTEST_ABSTAIN, day) {
        AttestKnob::Abstain
    } else if lists_day(d, ATTEST_TWICE, day) {
        AttestKnob::Twice
    } else {
        AttestKnob::Sign
    }
}

/// Whether the node's `chain-tdh-lists` requests fail now: the knobs are
/// installed and `block-lists` exists.
pub fn lists_blocked() -> bool {
    dir().is_some_and(|d| d.join(BLOCK_LISTS).exists())
}

/// Sync's network with the `block-lists` knob: while it holds, a
/// `chain-tdh-lists` request goes to no peer and fails at once (as one to
/// [`Peer::Own`] does), so the node holds no TDH day's lists it can't
/// compute itself. Every other request, and every request once the file is
/// gone, goes to the network as it is. The node gives sync this wrapper
/// only on a devnet.
pub struct KnobbedSync(pub Arc<dyn SyncNet>);

impl SyncNet for KnobbedSync {
    fn status(&self, peer: &Peer) -> u64 {
        self.0.status(peer)
    }

    fn blocks_by_range(&self, peer: &Peer, from_slot: u64, count: u16) -> u64 {
        self.0.blocks_by_range(peer, from_slot, count)
    }

    fn blocks_by_root(&self, peer: &Peer, roots: Vec<B32>) -> u64 {
        self.0.blocks_by_root(peer, roots)
    }

    fn tdh_chunk(&self, peer: &Peer, request: [u8; chunks::REQUEST_LEN]) -> u64 {
        if lists_blocked() {
            self.0.tdh_chunk(&Peer::Own, request)
        } else {
            self.0.tdh_chunk(peer, request)
        }
    }

    fn penalize(&self, peer: &Peer, why: &str) {
        self.0.penalize(peer, why);
    }

    fn rested(&self, peer: &Peer, minutes: u64, why: &str) {
        self.0.rested(peer, minutes, why);
    }

    fn asked_again(&self, peer: &Peer) {
        self.0.asked_again(peer);
    }

    fn peers(&self) -> Vec<SyncPeer> {
        self.0.peers()
    }
}

/// The second root a [`AttestKnob::Twice`] node signs for a day whose
/// root is `root`: its first byte's low bit flipped, a root no lists stand
/// behind, told from the first by the devnet log's 8-byte roots.
pub fn second_root(root: &[u8; 32]) -> [u8; 32] {
    let mut r = *root;
    r[0] ^= 1;
    r
}

/// The line a [`AttestKnob::Twice`] node logs when it sends its second
/// root, which the devnet harness reads.
pub fn twice_line(day: u32, round: u32) -> String {
    format!("devnet: signed a second root for day {day} round {round}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("devnet-knobs-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn no_folder_is_the_release() {
        assert_eq!(attest_in(None, 7), AttestKnob::Sign);
    }

    #[test]
    fn each_file_names_its_days() {
        let d = tmp("days");
        assert_eq!(attest_in(Some(&d), 7), AttestKnob::Sign, "no file");
        std::fs::write(d.join(ATTEST_TWICE), "7\n9\n").unwrap();
        assert_eq!(attest_in(Some(&d), 7), AttestKnob::Twice);
        assert_eq!(attest_in(Some(&d), 8), AttestKnob::Sign);
        std::fs::write(d.join(ATTEST_ABSTAIN), "7").unwrap();
        assert_eq!(attest_in(Some(&d), 7), AttestKnob::Abstain, "abstain before twice");
        std::fs::write(d.join(ATTEST_WITHHOLD), " 7 ").unwrap();
        assert_eq!(attest_in(Some(&d), 7), AttestKnob::Withhold, "withhold before both");
        assert_eq!(attest_in(Some(&d), 9), AttestKnob::Twice);
        std::fs::write(d.join(ATTEST_WITHHOLD), "x").unwrap();
        assert_eq!(attest_in(Some(&d), 7), AttestKnob::Abstain, "a line that isn't a day names none");
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_second_root_differs_in_its_first_byte() {
        let r = [5u8; 32];
        let s = second_root(&r);
        assert_ne!(s[..8], r[..8], "the log's 8-byte roots tell them apart");
        assert_eq!(s[1..], r[1..]);
        assert_eq!(second_root(&s), r);
    }
}
