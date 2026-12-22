//! What each release ships as trust anchors for mainnet (security review
//! M1 and H7, D156): the beacon checkpoint a node with no light-client state
//! of its own starts from, a known history that the network's agreement
//! must extend before a joining node takes it (D130), and the history
//! checkpoint a joining node checks the network's history against
//! ([`HistoryCheckpoint`], set at build time by the release pipeline).
//!
//! Both are facts of Ethereum checked when the release was cut, from more
//! than one source, and both age: the checkpoint is good for the
//! weak-subjectivity period (about 15 days), the pinned history for as long
//! as its cycle is older than the cycle a joining node agrees on. Each
//! release ships new ones; `[ethereum] checkpoint` overrides the first.

use crate::B32;

/// A finalized beacon block root a fresh node's light client starts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseCheckpoint {
    /// The beacon block root, `0x` and 64 hex digits.
    pub root: &'static str,
    /// Its slot (at an epoch boundary).
    pub slot: u64,
}

/// This release's checkpoint (security review M1): the finalized beacon block
/// root of epoch 497,435 (slot 15,917,920, 2026-12-21 07:44 UTC). When the
/// release was cut, 6529 and Lodestar reported it finalized and canonical and
/// served the same light-client bootstrap for it
/// (packaging/scripts/beacon_checkpoint.py write), and `eth`'s light client
/// followed it to the latest finality (crates/eth/tests/live.rs with
/// `ETH_CHECKPOINT`). It is good for the weak-subjectivity period, 3,532
/// epochs: a fresh node can start from it until 2027-01-06 00:35 UTC. A node
/// with no saved light-client state starts here unless `[ethereum]
/// checkpoint` names another root; one beacon server must still confirm it
/// (the binary vouches for the root; the confirmation catches a release cut
/// on another chain).
pub const RELEASE_CHECKPOINT: Option<ReleaseCheckpoint> = Some(ReleaseCheckpoint {
    root: "0xe34d204a66735a19a357d8b811c58e0f57de6e80804085d5b3faf0bce65e5b66",
    slot: 15_917_920,
});

/// Mainnet's beacon genesis (Unix seconds), as the light client has it.
pub const BEACON_GENESIS_UNIX: u64 = 1_606_824_023;
/// The weak-subjectivity period the light client enforces, in epochs
/// (lightclient `MAINNET_WEAK_SUBJECTIVITY_PERIOD`): a light client with no
/// state of its own can start from a checkpoint until this many epochs
/// after it.
pub const WEAK_SUBJECTIVITY_EPOCHS: u64 = 3_532;
const SECONDS_PER_SLOT: u64 = 12;
const SLOTS_PER_EPOCH: u64 = 32;

/// The last second (Unix) at which a light client with no state of its own
/// can start from a checkpoint at `slot`: the end of the last epoch inside
/// the weak-subjectivity period (lightclient `check_weak_subjectivity`;
/// packaging/scripts/beacon_checkpoint.py `last_start`).
pub fn checkpoint_last_start(slot: u64) -> u64 {
    let epoch = slot / SLOTS_PER_EPOCH;
    let end = epoch.saturating_add(WEAK_SUBJECTIVITY_EPOCHS + 1).saturating_mul(SLOTS_PER_EPOCH * SECONDS_PER_SLOT);
    BEACON_GENESIS_UNIX.saturating_add(end).saturating_sub(1)
}

impl ReleaseCheckpoint {
    /// The last second a fresh node can start from it
    /// ([`checkpoint_last_start`]).
    pub fn last_start_unix(&self) -> u64 {
        checkpoint_last_start(self.slot)
    }
}

/// The history of the log-source contracts through one cycle's B_N: the
/// `historyRoot` and `historyCount` of P53 §4.6.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryPin {
    /// The cycle.
    pub cycle_day: u32,
    /// B_N's number.
    pub cutoff_number: u64,
    /// `historyRoot` through B_N.
    pub history_root: B32,
    /// `historyCount` through B_N.
    pub history_count: u64,
}

impl HistoryPin {
    /// Whether an agreed history of cycle `day` (through block
    /// `cutoff_number`, `count` leaves, `root`) can extend this pin: the same
    /// cycle has the same history; a later one has at least as many leaves
    /// (the data source checks the bundle's prefix against the pin). An
    /// earlier cycle cannot be checked against it and is refused.
    ///
    /// # Errors
    ///
    /// Why the agreement does not fit the pin, in plain words.
    pub fn admits(&self, day: u32, cutoff_number: u64, root: &B32, count: u64) -> Result<(), String> {
        if day < self.cycle_day || cutoff_number < self.cutoff_number {
            return Err(format!(
                "the network's agreed history is of cycle {day}, older than this release's known history of \
                 cycle {}: waiting for a later STRONG cycle",
                self.cycle_day
            ));
        }
        if day == self.cycle_day && (*root != self.history_root || count != self.history_count) {
            return Err(format!(
                "the network's agreed history of cycle {day} is not the one this release knows: {} leaves, not {}",
                count, self.history_count
            ));
        }
        if count < self.history_count {
            return Err(format!(
                "the network's agreed history of cycle {day} has {count} leaves, fewer than the {} this release \
                 knows through cycle {}",
                self.history_count, self.cycle_day
            ));
        }
        Ok(())
    }
}

/// The history this release knows (security review H7): cycle 20,757
/// (2026-10-31), checked from A_N's deployment against an own synced
/// Ethereum node by the full check of 2026-10-31 (`crates/eth/README.md`,
/// "The full check, 2026-10-31"), and equal to the daily job's for the same
/// cycle. A joining node takes the network's agreed history only when its
/// bundle's leaves through this B_N hash to this root.
pub const RELEASE_HISTORY: Option<HistoryPin> = Some(HistoryPin {
    cycle_day: 20_757,
    cutoff_number: 26_309_019,
    history_root: [
        0x5d, 0x02, 0xf0, 0xa6, 0x72, 0xc5, 0xf7, 0xba, 0xc2, 0xb9, 0xe8, 0xba, 0xf5, 0xe1, 0x36, 0x9b, 0x32, 0x8b,
        0xf7, 0x83, 0xc1, 0x24, 0xbb, 0xcc, 0xec, 0x33, 0x38, 0x12, 0xab, 0x80, 0xf8, 0x76,
    ],
    history_count: 417_044,
});

/// This release's history checkpoint (D156), as `history-checkpoint.txt`
/// beside this crate's `Cargo.toml` holds it at build time: the network's
/// agreed history of one recent cycle, its STRONG root and its FINAL
/// certificate's roster, in [`HistoryCheckpoint::parse`]'s form on its own
/// line (lines starting with `#` are comments). The release pipeline writes
/// it from its own node (`packaging/scripts/history_checkpoint.py`) and
/// commits it with the release, so a rebuild from the tag embeds the same
/// one; a tag without one fails the release workflow. A build that is not a
/// release has none, and on mainnet then takes no history from the network.
/// A newer checkpoint comes in the signed release list (D155) without a new
/// build.
pub const HISTORY_CHECKPOINT_TEXT: &str = include_str!("../history-checkpoint.txt");

/// The checkpoint line of a `history-checkpoint.txt` (the first line that is
/// not blank and not a `#` comment), `None` when it has none.
pub fn checkpoint_line(text: &str) -> Option<&str> {
    text.lines().map(str::trim).find(|l| !l.is_empty() && !l.starts_with('#'))
}

/// A history checkpoint: the prefix pin and what the certificates chain
/// from (`protocol::checkpoint`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HistoryCheckpoint {
    /// The history through the cycle's B_N, which every later history
    /// extends (the data source checks the bundle's prefix).
    pub pin: HistoryPin,
    /// The cycle's STRONG root.
    pub cycle_root: B32,
    /// The roster of its FINAL certificate.
    pub roster_root: B32,
}

impl HistoryCheckpoint {
    /// Reads `<cycle>:<cutoff number>:<historyRoot>:<historyCount>:<cycleRoot>:<rosterRoot>`
    /// (roots `0x` and 64 hex digits).
    ///
    /// # Errors
    ///
    /// Which field is wrong.
    pub fn parse(text: &str) -> Result<Self, String> {
        let f: Vec<&str> = text.trim().split(':').collect();
        let [day, cutoff, root, count, cycle_root, roster_root] = f.as_slice() else {
            return Err(format!("a history checkpoint has 6 fields separated by ':', not {}", f.len()));
        };
        let num = |s: &str, what: &str| s.parse::<u64>().map_err(|e| format!("{what} {s:?}: {e}"));
        let hash = |s: &str, what: &str| crate::hex::parse32(s).map_err(|e| format!("{what} {s:?}: {e}"));
        let cycle_day = u32::try_from(num(day, "cycle")?).map_err(|_| format!("cycle {day:?}: too large"))?;
        Ok(HistoryCheckpoint {
            pin: HistoryPin {
                cycle_day,
                cutoff_number: num(cutoff, "cutoff number")?,
                history_root: hash(root, "historyRoot")?,
                history_count: num(count, "historyCount")?,
            },
            cycle_root: hash(cycle_root, "cycle root")?,
            roster_root: hash(roster_root, "roster root")?,
        })
    }

    /// The checkpoint `protocol::checkpoint` checks against.
    pub fn checkpoint(&self) -> protocol::checkpoint::Checkpoint {
        protocol::checkpoint::Checkpoint {
            cycle_day: self.pin.cycle_day,
            cycle_root: self.cycle_root,
            roster_root: self.roster_root,
            history: protocol::messages::History { root: self.pin.history_root, count: self.pin.history_count },
        }
    }
}

impl std::fmt::Display for HistoryCheckpoint {
    /// The form [`HistoryCheckpoint::parse`] reads.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}:{}:{}:{}:{}",
            self.pin.cycle_day,
            self.pin.cutoff_number,
            crate::hex::h32(&self.pin.history_root),
            self.pin.history_count,
            crate::hex::h32(&self.cycle_root),
            crate::hex::h32(&self.roster_root)
        )
    }
}

/// This build's history checkpoint ([`HISTORY_CHECKPOINT_TEXT`]), `None`
/// without one. A malformed one fails this crate's own test
/// (`the_build_s_checkpoint_parses`) and the release workflow, so a build
/// never ships one it ignores.
pub fn history_checkpoint() -> Option<HistoryCheckpoint> {
    checkpoint_line(HISTORY_CHECKPOINT_TEXT).and_then(|t| HistoryCheckpoint::parse(t).ok())
}

/// This release's 6529 chain checkpoint (CHAIN-SPEC 2.7, hook 9), as
/// `chain-checkpoint.txt` beside this crate's `Cargo.toml` holds it at
/// build time: the chain's recent finalized checkpoint, in
/// [`ChainCheckpoint::parse`]'s form on its own line. The release pipeline
/// writes it at the cut from its own node
/// (`packaging/scripts/chain_checkpoint.py`, which reads the file as this
/// does). A build that is not a release has none, and its chain starts as
/// before: from the anchor, with no checkpoint to walk down from.
pub const CHAIN_CHECKPOINT_TEXT: &str = include_str!("../chain-checkpoint.txt");

/// A release's 6529 chain checkpoint: the chain's finalized checkpoint at
/// the cut, `networkId:epoch:slot:root:tdhDay:time`. A new validator walks
/// the chain down from its block, takes the TDH days at or below its slot
/// as old days (their lists fetched and checked against the items), and
/// restarts a store it finds too old from it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainCheckpoint {
    /// The chain it is a checkpoint of: a node on another chain ignores it.
    pub network_id: B32,
    /// The checkpoint's epoch.
    pub epoch: u64,
    /// The checkpoint block's slot: the last block at or before the
    /// epoch's first slot.
    pub slot: u64,
    /// The checkpoint block's root.
    pub root: B32,
    /// The latest TDH day the chain had applied at that block, at least
    /// (the cut's estimate is a lower bound).
    pub tdh_day: u32,
    /// The block's slot start, Unix ms.
    pub time_ms: u64,
}

impl ChainCheckpoint {
    /// Reads `networkId:epoch:slot:root:tdhDay:time` as
    /// `chain_checkpoint.py check` takes it: printable ASCII only, six
    /// fields, decimals with no leading zero that fit (`tdhDay` u32, the
    /// rest u64), and `networkId` and `root` `0x` with 64 lowercase hex
    /// digits.
    ///
    /// # Errors
    ///
    /// Which field is wrong.
    pub fn parse(text: &str) -> Result<Self, String> {
        let text = text.trim();
        if let Some(c) = text.chars().find(|c| !(' '..='~').contains(c)) {
            return Err(format!("a character that isn't printable ASCII: {c:?}"));
        }
        let f: Vec<&str> = text.split(':').collect();
        let [nid, epoch, slot, root, day, time] = f.as_slice() else {
            return Err(format!("a chain checkpoint has 6 fields separated by ':', not {}", f.len()));
        };
        let num = |s: &str, what: &str| {
            let plain = !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && (s == "0" || !s.starts_with('0'));
            if !plain {
                return Err(format!("{what} {s:?}: not a decimal with no leading zero"));
            }
            s.parse::<u64>().map_err(|e| format!("{what} {s:?}: {e}"))
        };
        let hash = |s: &str, what: &str| {
            let low =
                s.len() == 66 && s.starts_with("0x") && s[2..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            if !low {
                return Err(format!("{what} {s:?}: not 0x and 64 lowercase hex digits"));
            }
            crate::hex::parse32(s).map_err(|e| format!("{what} {s:?}: {e}"))
        };
        Ok(ChainCheckpoint {
            network_id: hash(nid, "networkId")?,
            epoch: num(epoch, "epoch")?,
            slot: num(slot, "slot")?,
            root: hash(root, "root")?,
            tdh_day: u32::try_from(num(day, "tdhDay")?).map_err(|_| format!("tdhDay {day:?}: too large"))?,
            time_ms: num(time, "time")?,
        })
    }
}

impl std::fmt::Display for ChainCheckpoint {
    /// The form [`ChainCheckpoint::parse`] reads.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{}:{}:{}:{}:{}",
            crate::hex::h32(&self.network_id),
            self.epoch,
            self.slot,
            crate::hex::h32(&self.root),
            self.tdh_day,
            self.time_ms
        )
    }
}

/// This build's chain checkpoint ([`CHAIN_CHECKPOINT_TEXT`]), `None`
/// without one. A malformed one fails this crate's own test and the
/// release workflow, so a build never ships one it ignores.
pub fn chain_checkpoint() -> Option<ChainCheckpoint> {
    chain_checkpoint_read().and_then(Result::ok)
}

/// This build's chain checkpoint line, read: `None` without one, and why
/// it doesn't read when it doesn't, for the node's log.
pub fn chain_checkpoint_read() -> Option<Result<ChainCheckpoint, String>> {
    checkpoint_line(CHAIN_CHECKPOINT_TEXT).map(ChainCheckpoint::parse)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A chain checkpoint reads as chain_checkpoint.py checks it, and
    /// writes back the same line.
    #[test]
    fn a_chain_checkpoint_reads_and_writes_back() {
        let line = format!("0x{}:3039:24312:0x{}:20771:1794700000000", "f2".repeat(32), "ab".repeat(32));
        let c = ChainCheckpoint::parse(&line).unwrap();
        assert_eq!((c.epoch, c.slot, c.tdh_day, c.time_ms), (3039, 24312, 20771, 1_794_700_000_000));
        assert_eq!((c.network_id, c.root), ([0xf2; 32], [0xab; 32]));
        assert_eq!(c.to_string(), line);
        let bad = |l: String, why: &str| {
            let e = ChainCheckpoint::parse(&l).unwrap_err();
            assert!(e.contains(why), "{l}: {e}");
        };
        bad(line.replace(":20771:", ":020771:"), "leading zero");
        bad(line.replace(":20771:", ":4294967296:"), "too large");
        bad(line.replacen("0xf2", "0xF2", 1), "lowercase");
        bad(format!("{line}:1"), "not 7");
        bad(line.replace(':', "\u{2028}"), "printable");
    }

    /// The build's chain checkpoint file reads: no line (a build that isn't
    /// a release), or one that parses.
    #[test]
    fn the_build_s_chain_checkpoint_parses() {
        if let Some(line) = checkpoint_line(CHAIN_CHECKPOINT_TEXT) {
            ChainCheckpoint::parse(line).unwrap();
        }
    }

    #[test]
    fn the_checkpoint_is_a_root_at_an_epoch_boundary() {
        let c = RELEASE_CHECKPOINT.unwrap();
        assert!(crate::hex::parse32(c.root).is_ok(), "{}", c.root);
        assert_eq!(c.slot % 32, 0);
    }

    /// The last start of rc.6's checkpoint is the one its comment and the
    /// tester list give: 2026-11-19 22:33 UTC (beacon_checkpoint.py's
    /// arithmetic: epoch 486,841, plus 3,532 epochs, to that epoch's end).
    #[test]
    fn a_checkpoint_is_good_for_the_weak_subjectivity_period() {
        assert_eq!(checkpoint_last_start(15_578_912), 1_795_127_638);
        assert_eq!(checkpoint_last_start(15_578_912 + 31), 1_795_127_638, "the same epoch");
        assert_eq!(checkpoint_last_start(15_578_912 + 32), 1_795_127_638 + 384, "the next one");
        assert_eq!(checkpoint_last_start(u64::MAX), u64::MAX - 1, "no overflow");
    }

    /// B8: CI fails while this release's light-client checkpoint has fewer
    /// than three days left, before fresh installs stop being able to
    /// start from it. The fix: `python3 packaging/scripts/beacon_checkpoint.py
    /// write` and commit release.rs (the next release); for releases already
    /// out, a newer `beacon_checkpoint` in the signed release list
    /// (docs/releases-feed.md).
    #[test]
    fn the_release_checkpoint_is_not_about_to_expire() {
        const DAYS_LEFT_AT_LEAST: u64 = 3;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let c = RELEASE_CHECKPOINT.expect("a mainnet release carries a checkpoint");
        let last = c.last_start_unix();
        assert!(
            last >= now + DAYS_LEFT_AT_LEAST * 86_400,
            "the light-client checkpoint (slot {}) lets a fresh install start only until Unix {last}, fewer than \
             {DAYS_LEFT_AT_LEAST} days from now ({now}): run python3 packaging/scripts/beacon_checkpoint.py write, \
             commit crates/node-api/src/release.rs, and publish a newer beacon_checkpoint in the signed release list",
            c.slot
        );
    }

    #[test]
    fn a_history_checkpoint_reads_its_six_fields() {
        let h = "0x5d02f0a672c5f7bac2b9e8baf5e1369b328bf783c124bbccec333812ab80f876";
        let r = format!("0x{}", "ab".repeat(32));
        let t = format!("20757:26309019:{h}:417044:{r}:{r}");
        let c = HistoryCheckpoint::parse(&t).unwrap();
        assert_eq!(c.pin, RELEASE_HISTORY.unwrap());
        assert_eq!((c.cycle_root, c.roster_root), ([0xab; 32], [0xab; 32]));
        assert_eq!(HistoryCheckpoint::parse(&c.to_string()).unwrap(), c, "{c}");
        let p = c.checkpoint();
        assert_eq!((p.cycle_day, p.history.count, p.history.root), (20_757, 417_044, c.pin.history_root));
        for bad in [
            String::new(),
            format!("20757:26309019:{h}:417044:{r}"),
            format!("x:26309019:{h}:417044:{r}:{r}"),
            format!("20757:26309019:0x12:417044:{r}:{r}"),
            format!("4294967296:26309019:{h}:417044:{r}:{r}"),
        ] {
            assert!(HistoryCheckpoint::parse(&bad).is_err(), "{bad}");
        }
    }

    /// The release pipeline writes `history-checkpoint.txt`; a build with a
    /// line it cannot read fails here, before it ships.
    #[test]
    fn the_build_s_checkpoint_parses() {
        match checkpoint_line(HISTORY_CHECKPOINT_TEXT) {
            Some(t) => {
                HistoryCheckpoint::parse(t).unwrap();
                assert!(history_checkpoint().is_some());
            }
            None => assert!(history_checkpoint().is_none()),
        }
        assert_eq!(checkpoint_line("# a comment\n\n  1:2:3  \n4"), Some("1:2:3"));
        assert_eq!(checkpoint_line("# only comments\n"), None);
    }

    #[test]
    fn a_pin_admits_its_own_history_and_later_ones() {
        let p = RELEASE_HISTORY.unwrap();
        assert_eq!(
            crate::hex::h32(&p.history_root),
            "0x5d02f0a672c5f7bac2b9e8baf5e1369b328bf783c124bbccec333812ab80f876"
        );
        let (d, n, r, c) = (p.cycle_day, p.cutoff_number, p.history_root, p.history_count);
        assert!(p.admits(d, n, &r, c).is_ok());
        assert!(p.admits(d + 3, n + 21_600, &[7; 32], c + 500).is_ok(), "the prefix is the data source's to check");
        assert!(p.admits(d, n, &[7; 32], c).is_err(), "the same cycle, another root");
        assert!(p.admits(d, n, &r, c + 1).is_err());
        assert!(p.admits(d - 1, n - 7_200, &r, c - 100).is_err(), "older than the pin");
        assert!(p.admits(d + 1, n + 7_200, &r, c - 1).is_err(), "fewer leaves than the pin");
    }
}
