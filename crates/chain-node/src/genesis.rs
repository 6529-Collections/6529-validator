//! The chain's genesis (P61 2.7, 3.5 and 4.7): the files a node builds its
//! anchor from, and the schedule and anchor it builds from them.
//!
//! **A release.** The release build compiles its genesis files in
//! ([`SLOT`], build.rs): `network-id`, `roster` and `schedule` from the
//! folder `GENESIS_SLOT_DIR` names, outside the tree, since the roster
//! holds real wallet addresses. The tree commits only `genesis.hashes`
//! (the keccak256 of `roster` and of `schedule`, and `genesisFilesRoot`),
//! and the build fails when the files don't match it. At start the node
//! checks the compiled-in bytes against the hashes again, and the start
//! check holds the files to the committed `genesisFilesRoot` ([`release`]):
//! a mismatch leaves the chain off with a code, and the daily path runs as
//! ever. A release built without the files ships the chain dormant
//! ([`NO_GENESIS`]).
//!
//! **The chain's own NETWORK_ID.** `network-id` names it: the chain's ID,
//! not the daily network's, which keeps its own. Every chain signature and
//! digest binds the chain's ([`Genesis::network_id`]).
//!
//! **A devnet** reads whole files from the folder `validator devnet init`
//! writes ([`load_dir`]): `network-id`, `roster` and `schedule`; a chain
//! ID equal to the daily network's is refused.
//!
//! The files are named as 4.7 names them: `roster` (8.1's RosterFile),
//! `schedule` (a ScheduleFile holding entry 0 alone) and, for a first rule
//! version with identities, `reservations`. Rule version 1's genesis has
//! the first two alone.
//!
//! **The schedule a node runs** (P61 3.3) is the release's: its
//! ScheduleFile, entry 0 and every later entry it knows, joined with the
//! genesis's entry 0 by the core's `node_schedule`, which refuses a file
//! whose entry 0 isn't the genesis's, a placeholder, or a schedule 3.4
//! refuses ([`GenesisError::Schedule`], the chain off with
//! CHAIN_SCHEDULE_INVALID). A release's is compiled in
//! (`release_schedule::CARRIED`); a devnet's folder may hold one,
//! `release-schedule` ([`RELEASE_SCHEDULE`]), and without it a devnet runs
//! entry 0 alone. The genesis files themselves keep entry 0 alone, so the
//! anchor is the same whatever entries a release appends. Every part of the
//! node reads this one schedule ([`Genesis::schedule`]): the engine, the
//! duties, the vote check and the API.
//!
//! **The start check** (8.1) runs on the files at every start, before
//! the anchor (`anchor::build_pinned`): a release's files held to its
//! committed `genesisFilesRoot`, a devnet's to their own root, then the
//! first account's wallet signature under the node's registry domain. Its
//! token and the genesis seats go with the anchor (`Anchor::start`), and
//! the engine keeps them for the node's life. On a restart the engine
//! also holds the store to the same files: its genesisMix must be the
//! anchor's (`Engine::open`). A refusal leaves the chain off, naming
//! 0x2C27 GENESIS_FILES or check 4's code.
//!
//! **Left out.** A release also carries `left-out` ([`left_out`]): the
//! wallets the first roster leaves out, each with why, so a holder left
//! out sees the reason ([`Genesis::left_out`]). It isn't part of the
//! anchor. Its hash is in `genesis.hashes` (`leftOut`), the build checks
//! it, and a file that doesn't read stops the start, as a bad roster does.
//! A devnet's folder may hold one.

use std::io::Read;
use std::path::{Path, PathBuf};

use chain_block::anchor::{self, Anchor, AnchorFault, GenesisFiles, RESERVATIONS, ROSTER, SCHEDULE};
use chain_exec::consensus::auth::{AnchorRefused, GenesisPin};
use chain_exec::consensus::Bls;
use chain_tx::hash::{keccak256, B32};
use chain_tx::schedule::{decode_schedule_file, Schedule};

use chain_tx::schedule::node_schedule;

pub mod left_out;

pub use left_out::{LeftOut, LeftOutError, LeftOutFile, Reason, LEFT_OUT};

/// The file naming the chain's NETWORK_ID: 0x and 64 hex digits, one line.
pub const NETWORK_ID_FILE: &str = "network-id";

/// The file of a release's genesis hashes ([`Hashes`]).
pub const HASHES_FILE: &str = "genesis.hashes";

/// A devnet's release ScheduleFile, beside its genesis files: entry 0 and
/// the later entries its nodes run, as a release's `schedule.bin` is
/// (`validator devnet init --chain --rule-day`). A release before rc.18
/// reads entry 0 alone and leaves it be.
pub const RELEASE_SCHEDULE: &str = "release-schedule";

/// A release's genesis files, compiled in.
#[derive(Clone, Copy, Debug)]
pub struct Slot {
    /// `network-id`'s text: the chain's NETWORK_ID.
    pub network_id: &'static str,
    pub roster: &'static [u8],
    pub schedule: &'static [u8],
    /// `left-out`: the wallets the first roster leaves out, and why.
    pub left_out: &'static [u8],
    /// `genesis.hashes`' text, when the tree commits it.
    pub hashes: Option<&'static str>,
    /// The imports' files, `(name, bytes)`, such as `identities`, the
    /// Identities v1 file a release whose schedule sets `importFileHash`
    /// carries (P61 1.14, 4.7): each checked against the schedule's hash at
    /// the start check, not against genesis.hashes.
    pub imports: &'static [(&'static str, &'static [u8])],
}

#[cfg(all(genesis_slot, genesis_hashes))]
const COMMITTED: Option<&str> = Some(include_str!("../genesis/genesis.hashes"));
#[cfg(all(genesis_slot, not(genesis_hashes)))]
const COMMITTED: Option<&str> = None;

/// This release's genesis files, from the folder build.rs found them in.
#[cfg(genesis_slot)]
pub const SLOT: Option<Slot> = Some(Slot {
    network_id: include_str!(concat!(env!("CHAIN_GENESIS_SLOT"), "/network-id")),
    roster: include_bytes!(concat!(env!("CHAIN_GENESIS_SLOT"), "/roster")),
    schedule: include_bytes!(concat!(env!("CHAIN_GENESIS_SLOT"), "/schedule")),
    left_out: include_bytes!(concat!(env!("CHAIN_GENESIS_SLOT"), "/left-out")),
    hashes: COMMITTED,
    imports: carried_imports::IMPORTS_CARRIED,
});

/// The imports' files the genesis slot's folder holds (build.rs).
#[cfg_attr(not(genesis_slot), allow(dead_code))]
mod carried_imports {
    include!(concat!(env!("OUT_DIR"), "/imports.rs"));
}

/// This release carries no genesis files, so the chain ships dormant.
#[cfg(not(genesis_slot))]
pub const SLOT: Option<Slot> = None;

/// Why the chain is off on a release that carries no genesis: the
/// status's words.
pub const NO_GENESIS: &str = "no genesis in this release";

/// The most bytes this node reads of one genesis file. A RosterFile of
/// rule version 1's largest roster is far smaller; a file past this is not
/// a genesis file.
pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// The Identities v1 file's name beside the genesis files (P61 1.14, 4.7):
/// a release's in its genesis slot, a devnet's in its folder.
pub const IDENTITIES: &str = "identities";

/// The imports' files (`slot_check::IMPORT_FILES`), `identities` and
/// `waves` among them.
pub const IMPORT_FILES: [&str; 2] = crate::slot_check::IMPORT_FILES;

/// The most bytes an identities file may hold, 256 MiB (P61 4.7 rule 1;
/// chain-exec's `import::identities::MAX_FILE_BYTES`). A node reads one
/// byte more at most, and its start check refuses a longer file as broken,
/// 0x2C27 field 5, before it hashes it. The rehearsal file is 10 to 40 MB.
pub const MAX_IDENTITIES_BYTES: u64 = chain_exec::import::identities::MAX_FILE_BYTES;

/// The most bytes a waves file may hold, 64 MiB (P61 4.7's waves rule 1;
/// chain-tx's `waves_file::WAVES_FILE_MAX_BYTES`). As the identities file:
/// a node reads one byte more at most, and its start check refuses a
/// longer file as broken, 0x2C27 field 7, before it hashes it. The
/// rehearsal file is about 3.7 MB.
pub const MAX_WAVES_BYTES: u64 = chain_tx::waves_file::WAVES_FILE_MAX_BYTES;

/// What a node builds from its genesis files.
#[derive(Debug)]
pub struct Genesis {
    /// The schedule this node runs: the release's ScheduleFile over the
    /// genesis's entry 0 (`node_schedule`, P61 3.3), or entry 0 alone for
    /// a devnet folder without one.
    pub schedule: Schedule,
    pub anchor: Anchor,
    /// The wallets the first roster leaves out, and why: a release's
    /// `left-out`, read once. `None` for a devnet without one.
    pub left_out: Option<LeftOutFile>,
}

impl Genesis {
    /// Why the first roster left `wallet` out, on which TDH day; `None`
    /// when it didn't, or no `left-out` came with the genesis.
    pub fn left_out(&self, wallet: &[u8; 20]) -> Option<LeftOut> {
        self.left_out.as_ref()?.get(wallet)
    }

    /// `chainActivationId` (P61 3.5): the anchor block's root.
    pub fn activation_id(&self) -> &B32 {
        &self.anchor.chain_activation_id
    }

    /// The chain's NETWORK_ID, its own and not the daily network's: every
    /// chain signature and digest binds it.
    pub fn network_id(&self) -> &B32 {
        &self.anchor.header.network_id
    }

    /// The chain's tag, the first 8 bytes of `chainActivationId`: its
    /// topics and protocols carry it (P61 3.5), and so does its store's
    /// folder.
    pub fn tag(&self) -> [u8; 8] {
        let mut t = [0; 8];
        t.copy_from_slice(&self.activation_id()[..8]);
        t
    }

    /// The tag as 16 lowercase hex digits.
    pub fn tag_hex(&self) -> String {
        hex(&self.tag())
    }

    /// The engine's store under `chain_dir` (the node's `<data>/chain`):
    /// `<chain_dir>/<tag>`, so a different anchor never shares a store with
    /// this one (ENGINE.md 9).
    pub fn store_dir(&self, chain_dir: &Path) -> PathBuf {
        chain_dir.join(self.tag_hex())
    }

    /// T0: entry 0's activation time, in Unix milliseconds.
    pub fn activation_ms(&self) -> u64 {
        self.anchor.entry0.activation_time_ms
    }
}

/// A release's genesis hashes, as `genesis.hashes` writes them: exactly one
/// `name 0x<64 hex digits>` line each for `roster`, `schedule`, `leftOut`
/// (the keccak256 of each file), `genesisFilesRoot` (the anchor's) and
/// `networkId` (the chain's NETWORK_ID itself, as `network-id` names it),
/// in any order, and no other; blank lines and `#` comments aside. The
/// build checks the same lines (src/slot_check.rs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hashes {
    /// keccak256 of the file `schedule`.
    pub schedule: B32,
    /// keccak256 of the file `roster`.
    pub roster: B32,
    /// keccak256 of the file `left-out`.
    pub left_out: B32,
    /// The anchor's `genesisFilesRoot` (4.7).
    pub genesis_files_root: B32,
    /// The chain's NETWORK_ID itself, as `network-id` names it.
    pub network_id: B32,
}

impl Hashes {
    pub fn parse(text: &str) -> Result<Hashes, GenesisError> {
        let bad = |why: &str| GenesisError::Hashes(why.to_string());
        let (mut schedule, mut roster, mut root, mut left_out, mut network_id) = (None, None, None, None, None);
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            let (name, value) = line.split_once(char::is_whitespace).ok_or_else(|| bad(line))?;
            let v = value.trim().strip_prefix("0x").and_then(chain_tx::hash::unhex32).ok_or_else(|| bad(line))?;
            let slot = match name {
                "schedule" => &mut schedule,
                "roster" => &mut roster,
                "leftOut" => &mut left_out,
                "genesisFilesRoot" => &mut root,
                "networkId" => &mut network_id,
                _ => return Err(bad(line)),
            };
            if slot.replace(v).is_some() {
                return Err(bad(line));
            }
        }
        match (schedule, roster, left_out, root, network_id) {
            (Some(schedule), Some(roster), Some(left_out), Some(genesis_files_root), Some(network_id)) => {
                Ok(Hashes { schedule, roster, left_out, genesis_files_root, network_id })
            }
            _ => Err(bad("roster, schedule, leftOut, genesisFilesRoot and networkId are each needed once")),
        }
    }

    /// The text `parse` reads, in the order the release command writes.
    pub fn encode(&self) -> String {
        format!(
            "roster 0x{}\nschedule 0x{}\nleftOut 0x{}\ngenesisFilesRoot 0x{}\nnetworkId 0x{}\n",
            hex(&self.roster),
            hex(&self.schedule),
            hex(&self.left_out),
            hex(&self.genesis_files_root),
            hex(&self.network_id)
        )
    }
}

/// Why no genesis could be read or built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GenesisError {
    /// A file the genesis needs isn't there.
    Missing { file: &'static str, path: PathBuf },
    /// A file couldn't be read.
    Read { file: &'static str, path: PathBuf, why: String },
    /// A file is larger than [`MAX_FILE_BYTES`].
    TooLarge { file: &'static str, path: PathBuf },
    /// `network-id` names no NETWORK_ID that reads.
    NetworkId(String),
    /// The release's ScheduleFile, over the genesis's entry 0, gives no
    /// schedule the node can run: it doesn't decode, its entry 0 isn't the
    /// genesis's, an entry is a placeholder, or 3.4 refuses it. The core's
    /// words, each fault.
    Schedule(Vec<String>),
    /// The chain's ID is its daily network's: the chain has its own.
    SameAsDaily,
    /// A release's chain ID is no chain launch's, `6529-chain-k` for k
    /// from 1 to [`CHAIN_K_MAX`] (P61 1.1).
    NotAChain(B32),
    /// `genesis.hashes` doesn't read.
    Hashes(String),
    /// A file isn't the one the release committed: its hash differs.
    Changed { file: &'static str, path: PathBuf },
    /// The files don't build an anchor (P61 2.7, 4.7).
    Anchor(AnchorFault),
    /// `left-out` doesn't read.
    LeftOut(LeftOutError),
    /// A 6529-chain-k chain, the main network's, given another
    /// registryDomain than the main family's: it anchors only under that
    /// one (P53 3.1).
    Domain { network_id: B32, registry_domain: B32 },
    /// The schedule sets an import's file hash (`importFileHash` for
    /// `identities`) and the release holds no file with that keccak256, or
    /// one that breaks the kind's rules (P61 1.14): 0x2C27 GENESIS_FILES,
    /// field 4 or 5.
    Imports(chain_exec::import::FileRefused),
}

impl GenesisError {
    /// The start check or the anchor refused a genesis account's wallet
    /// signature or one of its keys' possession proofs (8.1's checks 4 and
    /// 5: 0x0201 field 9, 0x2C12 field 7): what a node given another
    /// network's registryDomain than the roster was signed under sees, a v1
    /// roster's chain authorizations from rc.18 as a v2's daily grants, as
    /// a bad file would.
    pub fn grant_signature_refused(&self) -> bool {
        use chain_exec::consensus::auth::AnchorRefused;
        use chain_tx::codes::{AUTH_POP, BAD_SIGNATURE};
        match self {
            GenesisError::Anchor(AnchorFault::Refused(AnchorRefused::Account { reject, .. })) => {
                let field = reject.detail >> 16;
                (reject.code == BAD_SIGNATURE && field == 9) || (reject.code == AUTH_POP && field == 7)
            }
            _ => false,
        }
    }

    /// The start check's 0x2C27 GENESIS_FILES field, when it refused the
    /// files (8.1): 1 no roster file, 2 the files not the release's
    /// genesis by its pin, 3 a roster file of no account.
    pub fn genesis_files_field(&self) -> Option<u32> {
        match self {
            GenesisError::Anchor(AnchorFault::Refused(AnchorRefused::GenesisFiles { field })) => Some(*field),
            GenesisError::Imports(r) => Some(r.field()),
            _ => None,
        }
    }

    /// The status code of a chain this error leaves off.
    pub fn code(&self) -> &'static str {
        match self {
            GenesisError::Missing { .. } | GenesisError::Read { .. } | GenesisError::TooLarge { .. } => {
                "CHAIN_GENESIS_MISSING"
            }
            GenesisError::Changed { .. } => "CHAIN_GENESIS_CHANGED",
            GenesisError::Schedule(_) => "CHAIN_SCHEDULE_INVALID",
            // A missing roster file (0x2C27 field 1) is found as Missing
            // before the start check runs.
            _ if self.genesis_files_field() == Some(2) => "CHAIN_GENESIS_CHANGED",
            _ => "CHAIN_GENESIS_INVALID",
        }
    }
}

impl core::fmt::Display for GenesisError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            GenesisError::Missing { file, path } => write!(f, "the genesis file {file} isn't at {}", path.display()),
            GenesisError::Read { file, path, why } => {
                write!(f, "the genesis file {file} at {} doesn't read: {why}", path.display())
            }
            GenesisError::TooLarge { file, path } => {
                write!(f, "the genesis file {file} at {} is over {MAX_FILE_BYTES} bytes", path.display())
            }
            GenesisError::NetworkId(s) => write!(f, "the genesis's network-id names no NETWORK_ID that reads: {s:?}"),
            GenesisError::Schedule(why) => {
                write!(f, "this release's rule schedule can't run on its genesis: {}", why.join("; "))
            }
            GenesisError::SameAsDaily => f.write_str("the chain's NETWORK_ID is the daily network's; it has its own"),
            GenesisError::NotAChain(id) => {
                write!(f, "the release's chain NETWORK_ID 0x{}... is no 6529-chain-k launch's", hex(&id[..4]))
            }
            GenesisError::Hashes(s) => write!(f, "the release's genesis.hashes doesn't read: {s:?}"),
            GenesisError::Changed { file, path } => {
                write!(f, "the genesis file {file} at {} isn't the one this release carries", path.display())
            }
            GenesisError::Anchor(AnchorFault::Refused(AnchorRefused::GenesisFiles { field })) => {
                let why = match field {
                    1 => "no roster file",
                    2 => "the files are not this release's genesis",
                    3 => "a roster file with no account",
                    _ => "a field the start check doesn't give",
                };
                write!(f, "the start check refused the genesis files: 0x2C27 GENESIS_FILES field {field}, {why}")
            }
            GenesisError::Anchor(a) => write!(f, "the genesis files don't build an anchor: {a:?}"),
            GenesisError::LeftOut(e) => write!(f, "the genesis file {LEFT_OUT} doesn't read: {e}"),
            GenesisError::Imports(r) => {
                write!(f, "the start check refused an import's file: 0x2C27 GENESIS_FILES field {}, {r}", r.field())
            }
            GenesisError::Domain { network_id, registry_domain } => write!(
                f,
                "the 6529 chain 0x{}... anchors only under the main network's registryDomain, not 0x{}...",
                hex(&network_id[..4]),
                hex(&registry_domain[..4])
            ),
        }
    }
}

impl From<AnchorFault> for GenesisError {
    fn from(a: AnchorFault) -> GenesisError {
        GenesisError::Anchor(a)
    }
}

/// What a release build starts from.
#[derive(Debug)]
pub enum Found {
    /// The release carries no genesis: the chain is off, for this reason.
    Off(&'static str),
    Genesis(Box<Genesis>),
}

/// The genesis of network `network_id` from the files given. `bls` checks
/// the genesis authorizations' keys and possession proofs, and
/// `registry_domain` is the network family's, which a v1 roster's chain
/// authorizations and a v2 roster's daily grants are signed under
/// (`anchor::build`): the node gives its own network's. A 6529-chain-k
/// chain, the main network's, takes only the main family's
/// ([`GenesisError::Domain`]).
///
/// The start check holds the files to their own root: a devnet's folder
/// has no other pin. A release's are held to its committed root
/// ([`release`]).
pub fn from_files(
    network_id: &B32,
    registry_domain: &B32,
    files: &GenesisFiles<'_>,
    bls: &dyn Bls,
) -> Result<Genesis, GenesisError> {
    let own = GenesisPin::FilesRoot(files.root()?);
    from_files_pinned(network_id, registry_domain, files, own, bls)
}

/// [`from_files`], the start check holding the files to `pin`.
fn from_files_pinned(
    network_id: &B32,
    registry_domain: &B32,
    files: &GenesisFiles<'_>,
    pin: GenesisPin,
    bls: &dyn Bls,
) -> Result<Genesis, GenesisError> {
    if chain_k(network_id).is_some() && *registry_domain != chain_tx::consensus::registry_domain() {
        return Err(GenesisError::Domain { network_id: *network_id, registry_domain: *registry_domain });
    }
    let anchor = anchor::build_pinned(network_id, registry_domain, files, pin, bls)?;
    let schedule = Schedule::new(vec![anchor.entry0.clone()], *network_id);
    Ok(Genesis { schedule, anchor, left_out: None })
}

/// The highest chain launch `k` a release's genesis may name.
pub const CHAIN_K_MAX: u32 = 1_024;

/// The launch `k` whose `6529-chain-k` NETWORK_ID is `id`, if one from 1
/// to [`CHAIN_K_MAX`] is (`chain_block::genesis::chain_network_id`).
pub fn chain_k(id: &B32) -> Option<u32> {
    (1..=CHAIN_K_MAX).find(|k| chain_block::genesis::chain_network_id(*k).as_ref() == Some(id))
}

/// The genesis a release build starts from: the files compiled into it,
/// checked against the committed hashes, under the chain's NETWORK_ID;
/// off when it carries none ([`NO_GENESIS`]). The chain's ID must be a
/// chain launch's (`6529-chain-k`, any k, so a relaunch ships new files
/// without a code change) and never `daily`, the daily network's. Its
/// roster's signatures are checked under `registry_domain`, the daily
/// network's.
pub fn release(bls: &dyn Bls, daily: &B32, registry_domain: &B32) -> Result<Found, GenesisError> {
    let later = crate::release_schedule::CARRIED;
    release_from(SLOT, later, bls, daily, registry_domain, &|id| chain_k(id).is_some())
}

/// [`release`] of `slot`, the release's ScheduleFile `later`.
fn release_from(
    slot: Option<Slot>,
    later: &[u8],
    bls: &dyn Bls,
    daily: &B32,
    registry_domain: &B32,
    is_chain: &dyn Fn(&B32) -> bool,
) -> Result<Found, GenesisError> {
    let Some(s) = slot else { return Ok(Found::Off(NO_GENESIS)) };
    let network_id = network_id_of(s.network_id)?;
    if &network_id == daily {
        return Err(GenesisError::SameAsDaily);
    }
    if !is_chain(&network_id) {
        return Err(GenesisError::NotAChain(network_id));
    }
    let hashes = s.hashes.map(Hashes::parse).transpose()?;
    if hashes.is_some_and(|h| h.network_id != network_id) {
        return Err(GenesisError::Changed { file: NETWORK_ID_FILE, path: PathBuf::from(NETWORK_ID_FILE) });
    }
    if let Some(h) = &hashes {
        let files =
            [(ROSTER, s.roster, h.roster), (SCHEDULE, s.schedule, h.schedule), (LEFT_OUT, s.left_out, h.left_out)];
        for (file, bytes, want) in files {
            if keccak256(bytes) != want {
                return Err(GenesisError::Changed { file, path: PathBuf::from(file) });
            }
        }
    }
    let left_out = LeftOutFile::parse(s.left_out).map_err(GenesisError::LeftOut)?;
    let files = GenesisFiles { reservations: None, roster: s.roster, schedule: s.schedule };
    // The start check's pin: the committed genesisFilesRoot, or the files'
    // own for a build without genesis.hashes.
    let pin = match &hashes {
        Some(h) => h.genesis_files_root,
        None => files.root()?,
    };
    let mut g = from_files_pinned(&network_id, registry_domain, &files, GenesisPin::FilesRoot(pin), bls)?;
    g.left_out = Some(left_out);
    g.schedule = run_schedule(&g, later)?;
    imports(&mut g, s.imports)?;
    Ok(Found::Genesis(Box::new(g)))
}

/// The schedule `g`'s node runs: the release ScheduleFile `file` over the
/// genesis's entry 0 (`node_schedule`). Every node of a release runs the
/// same one, so a placeholder or an entry 0 of another genesis leaves the
/// chain off rather than running a schedule of its own.
pub fn run_schedule(g: &Genesis, file: &[u8]) -> Result<Schedule, GenesisError> {
    let entries = decode_schedule_file(file)
        .map_err(|e| GenesisError::Schedule(vec![format!("the release's schedule file doesn't decode: {e:?}")]))?;
    node_schedule(&entries, &[], &g.anchor.entry0, *g.network_id()).map_err(GenesisError::Schedule)
}

/// The hashes of this build's compiled-in genesis files and the
/// genesisFilesRoot they build: what `validator --version --json` says
/// (`chain_genesis`), so the release can check that the program it signs
/// carries the slot genesis.hashes commits. `None` for a build without the
/// files, or files that don't read.
pub fn carried() -> Option<Hashes> {
    SLOT.as_ref().and_then(hashes_of)
}

fn hashes_of(s: &Slot) -> Option<Hashes> {
    let named: [(&str, &[u8]); 2] = [(ROSTER, s.roster), (SCHEDULE, s.schedule)];
    Some(Hashes {
        roster: keccak256(s.roster),
        schedule: keccak256(s.schedule),
        left_out: keccak256(s.left_out),
        genesis_files_root: chain_state::anchor::genesis_files_root(&named).ok()?,
        network_id: network_id_of(s.network_id).ok()?,
    })
}

/// A `network-id` file's NETWORK_ID: 0x and 64 hex digits, on one line.
fn network_id_of(text: &str) -> Result<B32, GenesisError> {
    let text = text.trim();
    text.strip_prefix("0x")
        .and_then(chain_tx::hash::unhex32)
        .ok_or_else(|| GenesisError::NetworkId(text.chars().take(80).collect()))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A devnet's genesis, from the files in `dir`: `network-id` (the chain's
/// NETWORK_ID, which must not be `daily`, the daily network's), `roster`
/// and `schedule`, and `reservations` and `left-out` if they're there.
/// Its roster's signatures are checked under `registry_domain`, the daily
/// network's. With `release-schedule` there, its nodes run that file's
/// entries over entry 0 ([`run_schedule`]); without, entry 0 alone.
pub fn load_dir(dir: &Path, daily: &B32, registry_domain: &B32, bls: &dyn Bls) -> Result<Genesis, GenesisError> {
    load_dir_capped(dir, daily, registry_domain, bls, MAX_FILE_BYTES)
}

fn load_dir_capped(
    dir: &Path,
    daily: &B32,
    registry_domain: &B32,
    bls: &dyn Bls,
    cap: u64,
) -> Result<Genesis, GenesisError> {
    let nid = read_file(dir, NETWORK_ID_FILE, cap)?.ok_or_else(|| missing(dir, NETWORK_ID_FILE))?;
    let network_id = network_id_of(&String::from_utf8_lossy(&nid))?;
    if &network_id == daily {
        return Err(GenesisError::SameAsDaily);
    }
    let roster = read_file(dir, ROSTER, cap)?.ok_or_else(|| missing(dir, ROSTER))?;
    let schedule = read_file(dir, SCHEDULE, cap)?.ok_or_else(|| missing(dir, SCHEDULE))?;
    let reservations = read_file(dir, RESERVATIONS, cap)?;
    let left_out =
        read_file(dir, LEFT_OUT, cap)?.map(|b| LeftOutFile::parse(&b).map_err(GenesisError::LeftOut)).transpose()?;
    let later = read_file(dir, RELEASE_SCHEDULE, cap)?;
    let files = GenesisFiles { reservations: reservations.as_deref(), roster: &roster, schedule: &schedule };
    let mut g = from_files(&network_id, registry_domain, &files, bls)?;
    g.left_out = left_out;
    if let Some(later) = later {
        g.schedule = run_schedule(&g, &later)?;
    }
    // An import file with a byte rule (4.7's rule 1: the identities' 256
    // MiB, the waves file's 64 MiB) is read to one byte past its cap and
    // never refused here: the start check refuses a longer one as broken
    // (0x2C27 field 5 or 7) when the schedule names its kind, and leaves it
    // unread when not. A kind with no byte rule (none now) is refused here
    // past the identities' bound, as too large to load.
    let mut read = Vec::new();
    for k in chain_exec::import::kinds().iter().filter(|k| !k.per_hash_files()) {
        let b = match k.max_file_bytes() {
            Some(most) => read_upto(dir, k.file_name(), most)?,
            None => read_file(dir, k.file_name(), MAX_IDENTITIES_BYTES)?,
        };
        if let Some(b) = b {
            read.push((k.file_name(), b));
        }
    }
    // P61 "Handle corrections: rule version 13": the
    // file of each handleFixFileHash the schedule names, `handleFixes-` and
    // its hash, when the folder holds it. A schedule that names none reads
    // none; the start check holds each to its hash and its rules, and needs
    // one only by the node's starting state.
    let named = handle_fix_files(dir, &g.schedule)?;
    let mut files: Vec<(&str, &[u8])> = read.iter().map(|(f, b)| (*f, &b[..])).collect();
    files.extend(named.iter().map(|(n, b)| (n.as_str(), &b[..])));
    imports(&mut g, &files)?;
    Ok(g)
}

/// The names of the handle fixes files `sched` names (P61 "Handle
/// corrections: rule version 13", 4.7): each distinct non-zero
/// handleFixFileHash an entry sets, `handleFixes-` and the hash in 64
/// lowercase hex digits, in entry order.
pub fn handle_fix_names(sched: &Schedule) -> Vec<String> {
    let key = chain_tx::params::HANDLE_FIX_FILE_HASH;
    let mut out: Vec<String> = Vec::new();
    for i in 0..sched.entries().len() {
        let h = chain_exec::import::hash_at(sched, i, key);
        let name = chain_tx::handle_fix::file_name(&h);
        if h != chain_tx::hash::ZERO32 && !out.contains(&name) {
            out.push(name);
        }
    }
    out
}

/// The handle fixes files a devnet folder `dir` holds for `sched` (P61
/// "Handle corrections: rule version 13"): for each hash it names
/// (`handle_fix_names`), the file of that name, if there, read to one byte
/// past the longest Handle fixes v1 file (`chain_tx::handle_fix::
/// MAX_FILE_BYTES`): a longer one then hashes to another hash than its
/// name's, and the start check refuses it with field 8, only when needed.
/// No other file of the folder is read.
fn handle_fix_files(dir: &Path, sched: &Schedule) -> Result<Vec<(String, Vec<u8>)>, GenesisError> {
    let mut out = Vec::new();
    for name in handle_fix_names(sched) {
        if let Some(b) = read_named(dir, &name, chain_tx::handle_fix::MAX_FILE_BYTES)? {
            out.push((name, b));
        }
    }
    Ok(out)
}

/// A handle fixes file `name` in `dir`, read to one byte past `cap`, so a
/// file over the cap comes back `cap + 1` bytes long; `None` if it isn't
/// there. Its errors name the files' kind, `handleFixes`.
fn read_named(dir: &Path, name: &str, cap: u64) -> Result<Option<Vec<u8>>, GenesisError> {
    let file = chain_exec::import::handle_fix::FILE;
    // The release build carries the same names (build.rs).
    if !crate::slot_check::is_handle_fix_name(name) {
        return Ok(None);
    }
    let path = dir.join(name);
    let read = |why: std::io::Error| GenesisError::Read { file, path: path.clone(), why: why.to_string() };
    let f = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(read(e)),
    };
    let mut bytes = Vec::new();
    f.take(cap.saturating_add(1)).read_to_end(&mut bytes).map_err(read)?;
    Ok(Some(bytes))
}

/// The start check's part for the imports' files (P61 1.14): for each kind
/// whose file hash the schedule `g` runs sets non-zero (`importFileHash`
/// for `identities`), `files` must hold its file with that keccak256,
/// passing the kind's rules, and the plans join the start check's token
/// (`VerifiedGenesis::imports`), which slot processing and system work
/// read. A kind no entry names has its file left unread.
pub fn imports(g: &mut Genesis, files: &[(&str, &[u8])]) -> Result<(), GenesisError> {
    g.anchor.start.imports = chain_exec::import::verify_files(&g.schedule, files).map_err(GenesisError::Imports)?;
    Ok(())
}

/// `imports` for the identities file alone, `None` when the release
/// carries none.
pub fn identities(g: &mut Genesis, file: Option<&[u8]>) -> Result<(), GenesisError> {
    let files: Vec<(&str, &[u8])> = file.map(|b| (IDENTITIES, b)).into_iter().collect();
    imports(g, &files)
}

fn missing(dir: &Path, file: &'static str) -> GenesisError {
    GenesisError::Missing { file, path: dir.join(file) }
}

/// The file `name` in `dir`, at most `cap` bytes; `None` if it isn't there.
fn read_file(dir: &Path, name: &'static str, cap: u64) -> Result<Option<Vec<u8>>, GenesisError> {
    let bytes = read_upto(dir, name, cap)?;
    if bytes.as_ref().is_some_and(|b| b.len() as u64 > cap) {
        return Err(GenesisError::TooLarge { file: name, path: dir.join(name) });
    }
    Ok(bytes)
}

/// The file `name` in `dir`, read to one byte past `cap`, so a file over
/// the cap comes back `cap + 1` bytes long and one at it whole; `None` if
/// it isn't there.
fn read_upto(dir: &Path, name: &'static str, cap: u64) -> Result<Option<Vec<u8>>, GenesisError> {
    let path = dir.join(name);
    let read = |why: std::io::Error| GenesisError::Read { file: name, path: path.clone(), why: why.to_string() };
    let f = match std::fs::File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(read(e)),
    };
    let mut bytes = Vec::new();
    f.take(cap + 1).read_to_end(&mut bytes).map_err(read)?;
    Ok(Some(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chain_block::testing::{self, Keyed, NID};
    use chain_tx::schedule::{decode_schedule_file, encode_schedule_file};

    /// The daily network's ID in these tests: not the chain's.
    const DAILY: B32 = [0xd1; 32];

    /// The main family's registryDomain, the 6529 chain's.
    fn main_rd() -> B32 {
        chain_tx::consensus::registry_domain()
    }

    /// The 6529 chain, a 6529-chain-k launch's NETWORK_ID, anchors only
    /// under the main family's registryDomain: given another, a devnet's for
    /// one, a node refuses it before it builds the anchor. A devnet's chain
    /// takes its own.
    #[test]
    fn the_main_chain_takes_only_the_main_registry_domain() {
        let other = [0xdd; 32];
        let files = GenesisFiles { reservations: None, roster: &[], schedule: &[] };
        for k in [1, 2, CHAIN_K_MAX] {
            let nid = chain_block::genesis::chain_network_id(k).unwrap();
            let e = from_files(&nid, &other, &files, &Keyed).unwrap_err();
            assert_eq!(e, GenesisError::Domain { network_id: nid, registry_domain: other }, "k {k}");
            assert_eq!(e.code(), "CHAIN_GENESIS_INVALID");
            assert!(e.to_string().contains("only under the main network's registryDomain"), "{e}");
            // Under the main family's it goes on to the anchor, which these
            // empty files fail.
            assert!(matches!(from_files(&nid, &main_rd(), &files, &Keyed), Err(GenesisError::Anchor(_))), "k {k}");
        }
        // The test chain's NETWORK_ID is no launch's: another domain reaches
        // the anchor.
        assert!(matches!(from_files(&NID, &other, &files, &Keyed), Err(GenesisError::Anchor(_))));
    }

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let d = std::env::temp_dir().join(format!("chain-node-genesis-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            Dir(d)
        }

        fn write(&self, name: &str, bytes: &[u8]) {
            std::fs::write(self.0.join(name), bytes).unwrap();
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn schedule_file() -> Vec<u8> {
        encode_schedule_file(&testing::sched(vec![]).entries()[..1]).unwrap()
    }

    /// The test chain's `left-out`: two wallets, with why.
    fn left_out_file() -> Vec<u8> {
        LeftOutFile::new(testing::N0 - 1, vec![([0x0a; 20], Reason::NoLeaf), ([0x0b; 20], Reason::PooledKey)])
            .unwrap()
            .encode()
    }

    fn nid_text(nid: &B32) -> String {
        format!("0x{}\n", hex(nid))
    }

    /// A devnet folder with the test chain's files under its own ID.
    fn written(name: &str) -> Dir {
        let d = Dir::new(name);
        d.write(NETWORK_ID_FILE, nid_text(&NID).as_bytes());
        d.write(ROSTER, &testing::roster_file());
        d.write(SCHEDULE, &schedule_file());
        d
    }

    /// The test chain's committed hashes.
    fn hashes() -> Hashes {
        let anchor = testing::genesis(&testing::sched(vec![]));
        Hashes {
            schedule: keccak256(&schedule_file()),
            roster: keccak256(&testing::roster_file()),
            left_out: keccak256(&left_out_file()),
            genesis_files_root: anchor.genesis_files_root,
            network_id: NID,
        }
    }

    /// The test chain's ID stands in for a launch's in these tests.
    fn test_chain(id: &B32) -> bool {
        id == &NID
    }

    fn release_test(slot: Slot) -> Result<Found, GenesisError> {
        release_with(slot, &schedule_file())
    }

    /// [`release_test`] with the release's ScheduleFile `later`.
    fn release_with(slot: Slot, later: &[u8]) -> Result<Found, GenesisError> {
        release_from(Some(slot), later, &Keyed, &DAILY, &main_rd(), &test_chain)
    }

    /// The test chain's release ScheduleFile: entry 0, then rule version
    /// 2's entry at the start of day `day`, a placeholder for `None`.
    fn release_file(day: Option<u32>) -> Vec<u8> {
        let e0 = testing::sched(vec![]).entries()[0].clone();
        let rv2 = chain_tx::schedule::rule_entry(&Schedule::new(vec![e0.clone()], NID), 2, day).unwrap();
        encode_schedule_file(&[e0, rv2]).unwrap()
    }

    fn slot(hashes: Option<Hashes>) -> Slot {
        let leak = |b: Vec<u8>| -> &'static [u8] { Box::leak(b.into_boxed_slice()) };
        Slot {
            network_id: Box::leak(nid_text(&NID).into_boxed_str()),
            roster: leak(testing::roster_file()),
            schedule: leak(schedule_file()),
            left_out: leak(left_out_file()),
            hashes: hashes.map(|h| &*Box::leak(h.encode().into_boxed_str())),
            imports: &[],
        }
    }

    /// P61 2.7 and 4.7: a devnet's files build the anchor every node builds
    /// from the same files, under the chain's own NETWORK_ID.
    #[test]
    fn a_devnet_folder_builds_the_anchor_of_its_files() {
        let d = written("same");
        let g = load_dir(&d.0, &DAILY, &main_rd(), &Keyed).unwrap();
        let want = testing::genesis(&testing::sched(vec![]));
        assert_eq!(g.anchor.root, want.root);
        assert_eq!(g.activation_id(), &want.chain_activation_id);
        assert_eq!(g.anchor.genesis_files_root, want.genesis_files_root);
        assert_eq!(g.schedule.entries(), &testing::sched(vec![]).entries()[..1]);
        assert_eq!(g.activation_ms(), testing::T0);
        assert_eq!(g.network_id(), &NID);
    }

    /// E, from rc.18: a devnet's first roster is signed in its family's
    /// registry domain, the one its nodes are given, which the start check
    /// verifies and the anchor keeps for every later AUTH check. Given the
    /// main family's, the node refuses it at the start check's check 4
    /// (0x0201, field 9), as it does a main-salt roster given the devnet's:
    /// rc.16 checked a v1 roster under the main salt on every network.
    #[test]
    fn a_devnet_roster_is_checked_in_its_familys_domain() {
        let devnet = [0x5d; 32];
        let d = written("family-domain");
        d.write(ROSTER, &testing::roster_file_in(&devnet));
        let g = load_dir(&d.0, &DAILY, &devnet, &Keyed).unwrap();
        assert_eq!(g.anchor.start.domain.domain(), &devnet);
        assert_eq!(g.anchor.start.seats.seats().len(), 6);
        let e = load_dir(&d.0, &DAILY, &main_rd(), &Keyed).unwrap_err();
        assert!(e.grant_signature_refused(), "{e:?}");
        assert_eq!((e.code(), e.genesis_files_field()), ("CHAIN_GENESIS_INVALID", None));
        d.write(ROSTER, &testing::roster_file());
        assert!(load_dir(&d.0, &DAILY, &devnet, &Keyed).unwrap_err().grant_signature_refused());
        assert_eq!(load_dir(&d.0, &DAILY, &main_rd(), &Keyed).unwrap().anchor.start.domain.domain(), &main_rd());
    }

    /// The start check's 0x2C27 refusals name their code and field, each
    /// with the status code of what it found: an empty roster file is
    /// field 3, an invalid genesis.
    #[test]
    fn the_start_checks_refusals_name_0x2c27() {
        use chain_tx::consensus::{RosterFile, ROSTER_AUTHORIZATIONS};
        let d = written("empty-roster");
        let empty = RosterFile { version: ROSTER_AUTHORIZATIONS, tdh_day: testing::N0 - 1, accounts: vec![] };
        d.write(ROSTER, &empty.encode().unwrap());
        let e = load_dir(&d.0, &DAILY, &main_rd(), &Keyed).unwrap_err();
        assert_eq!((e.genesis_files_field(), e.code()), (Some(3), "CHAIN_GENESIS_INVALID"), "{e:?}");
        assert!(e.to_string().contains("0x2C27 GENESIS_FILES field 3, a roster file with no account"), "{e}");
    }

    /// The chain has its own NETWORK_ID: a devnet whose chain ID is its
    /// daily network's is refused, and so is one with no network-id.
    #[test]
    fn a_chain_id_is_its_own() {
        let d = written("own-id");
        assert_eq!(load_dir(&d.0, &NID, &main_rd(), &Keyed).unwrap_err(), GenesisError::SameAsDaily);
        std::fs::remove_file(d.0.join(NETWORK_ID_FILE)).unwrap();
        assert!(matches!(
            load_dir(&d.0, &DAILY, &main_rd(), &Keyed),
            Err(GenesisError::Missing { file: NETWORK_ID_FILE, .. })
        ));
        for bad in ["", "0x12", "07070707", "0xzz"] {
            d.write(NETWORK_ID_FILE, bad.as_bytes());
            assert!(matches!(load_dir(&d.0, &DAILY, &main_rd(), &Keyed), Err(GenesisError::NetworkId(_))), "{bad:?}");
        }
    }

    /// P61 3.5: the tag is the first 8 bytes of `chainActivationId`, and
    /// the store's folder is named by it.
    #[test]
    fn the_tag_and_the_store_folder_come_from_the_activation_id() {
        let d = written("tag");
        let g = load_dir(&d.0, &DAILY, &main_rd(), &Keyed).unwrap();
        assert_eq!(&g.tag()[..], &g.activation_id()[..8]);
        let hex = hex(&g.activation_id()[..8]);
        assert_eq!(g.tag_hex(), hex);
        assert_eq!(g.store_dir(Path::new("data/chain")), Path::new("data/chain").join(hex));
    }

    /// A release built without genesis files starts no chain, and says
    /// why; this build has none.
    #[test]
    fn a_release_without_genesis_leaves_the_chain_off() {
        assert!(SLOT.is_none(), "this build carries no genesis");
        match release(&Keyed, &DAILY, &main_rd()).unwrap() {
            Found::Off(why) => assert_eq!(why, NO_GENESIS),
            Found::Genesis(_) => panic!("a release without genesis started a chain"),
        }
    }

    /// A release's compiled-in files, matching the committed hashes or
    /// with none committed, build the devnet folder's anchor.
    #[test]
    fn the_compiled_in_files_build_the_committed_anchor() {
        for h in [Some(hashes()), None] {
            let Found::Genesis(g) = release_test(slot(h)).unwrap() else { panic!("no genesis") };
            assert_eq!(g.anchor.root, testing::genesis(&testing::sched(vec![])).root);
            assert_eq!(g.network_id(), &NID);
        }
    }

    /// Compiled-in bytes that don't match the committed hashes, or files
    /// that build another genesisFilesRoot, leave the chain off with a
    /// code: a tampered roster starts no chain.
    #[test]
    fn a_tampered_roster_leaves_the_chain_off() {
        let mut s = slot(Some(hashes()));
        let mut roster = testing::roster_file();
        *roster.last_mut().unwrap() ^= 1;
        s.roster = Box::leak(roster.into_boxed_slice());
        let e = release_test(s).unwrap_err();
        assert!(matches!(e, GenesisError::Changed { file: ROSTER, .. }), "{e:?}");
        assert_eq!(e.code(), "CHAIN_GENESIS_CHANGED");
        // Files whose root isn't the committed one: the start check's
        // 0x2C27 field 2, before any signature.
        let other = Hashes { genesis_files_root: [9; 32], ..hashes() };
        let e = release_test(slot(Some(other))).unwrap_err();
        assert_eq!(e, GenesisError::Anchor(AnchorFault::Refused(AnchorRefused::GenesisFiles { field: 2 })));
        assert_eq!((e.genesis_files_field(), e.code()), (Some(2), "CHAIN_GENESIS_CHANGED"));
        assert!(e.to_string().contains("0x2C27 GENESIS_FILES field 2"), "{e}");
        let other = Hashes { network_id: [9; 32], ..hashes() };
        assert!(matches!(
            release_test(slot(Some(other))).unwrap_err(),
            GenesisError::Changed { file: NETWORK_ID_FILE, .. }
        ));
    }

    /// The chain's ID is a launch's: any 6529-chain-k, chain-1 being
    /// 0xf2da1673...dedf; never the daily network's, and nothing else.
    #[test]
    fn a_release_takes_any_chain_launch_and_never_the_daily_id() {
        let one = chain_block::genesis::chain_network_id(1).unwrap();
        let want = chain_tx::hash::unhex32("f2da16732d8b1807cf341522824d9942be9c3d21def66ac1ee79610191c7dedf").unwrap();
        assert_eq!(one, want, "6529-chain-1's NETWORK_ID");
        assert_eq!(chain_k(&one), Some(1));
        let two = chain_block::genesis::chain_network_id(2).unwrap();
        assert_eq!(chain_k(&two), Some(2), "a relaunch's ID is taken");
        assert_eq!(chain_k(&[3; 32]), None);
        assert_eq!(chain_k(&DAILY), None);
    }

    /// The mutant the core's review asked for: a genesis built with the
    /// daily network's ID is refused before anything is built; one whose
    /// ID is no launch's is refused too.
    #[test]
    fn a_genesis_under_the_daily_id_is_refused() {
        let daily = Slot { network_id: Box::leak(nid_text(&DAILY).into_boxed_str()), ..slot(None) };
        assert_eq!(release_test(daily).unwrap_err(), GenesisError::SameAsDaily);
        let real = |id: &B32| chain_k(id).is_some();
        let e = release_from(Some(slot(None)), &schedule_file(), &Keyed, &DAILY, &main_rd(), &real).unwrap_err();
        assert_eq!(e, GenesisError::NotAChain(NID));
        assert_eq!(e.code(), "CHAIN_GENESIS_INVALID");
    }

    /// genesis.hashes reads as it is written, each name once.
    #[test]
    fn the_hashes_read_as_written() {
        let h = hashes();
        assert_eq!(Hashes::parse(&h.encode()).unwrap(), h);
        assert_eq!(Hashes::parse(&format!("# the cut\n\n{}", h.encode())).unwrap(), h);
        for bad in ["", "schedule 0x00", &format!("{}roster 0x{}\n", h.encode(), hex(&[1; 32])), "size 0x00"] {
            assert!(matches!(Hashes::parse(bad), Err(GenesisError::Hashes(_))), "{bad:?}");
        }
    }

    /// 4.7: the roster and the schedule are required; the error names the
    /// file that isn't there.
    #[test]
    fn a_missing_file_is_named() {
        for gone in [ROSTER, SCHEDULE] {
            let d = written(&format!("missing-{gone}"));
            std::fs::remove_file(d.0.join(gone)).unwrap();
            match load_dir(&d.0, &DAILY, &main_rd(), &Keyed) {
                Err(GenesisError::Missing { file, path }) => {
                    assert_eq!(file, gone);
                    assert_eq!(path, d.0.join(gone));
                }
                other => panic!("{gone}: {other:?}"),
            }
        }
    }

    /// A file past the cap is refused before it's decoded; one at the cap
    /// is read.
    #[test]
    fn a_file_over_the_cap_is_refused() {
        let d = written("cap");
        let at = (testing::roster_file().len() as u64).max(schedule_file().len() as u64);
        assert!(load_dir_capped(&d.0, &DAILY, &main_rd(), &Keyed, at).is_ok());
        match load_dir_capped(&d.0, &DAILY, &main_rd(), &Keyed, at - 1) {
            Err(GenesisError::TooLarge { .. }) => {}
            other => panic!("{other:?}"),
        }
    }

    /// 4.7: rule version 1's genesis has no reservations file; one that's
    /// there must decode, and a broken one builds no anchor.
    #[test]
    fn a_broken_reservations_file_builds_no_anchor() {
        let d = written("reservations");
        d.write(RESERVATIONS, &[0xff, 0x01]);
        match load_dir(&d.0, &DAILY, &main_rd(), &Keyed) {
            Err(GenesisError::Anchor(AnchorFault::Reservations(_))) => {}
            other => panic!("{other:?}"),
        }
    }

    /// 3.4 and 2.7: a schedule file that isn't entry 0 alone builds no
    /// anchor, and the error says so.
    #[test]
    fn a_schedule_of_two_entries_builds_no_anchor() {
        let d = written("two-entries");
        let two = testing::test_clock(110);
        d.write(SCHEDULE, &encode_schedule_file(two.entries()).unwrap());
        match load_dir(&d.0, &DAILY, &main_rd(), &Keyed) {
            Err(GenesisError::Anchor(AnchorFault::Schedule(why))) => assert!(why.contains("entry 0 alone"), "{why}"),
            other => panic!("{other:?}"),
        }
    }

    /// The files bind the chain's network: the same files under another
    /// chain ID build another anchor, or none.
    #[test]
    fn another_chain_id_builds_another_anchor() {
        let d = written("network");
        let ours = load_dir(&d.0, &DAILY, &main_rd(), &Keyed).unwrap();
        d.write(NETWORK_ID_FILE, nid_text(&[8; 32]).as_bytes());
        match load_dir(&d.0, &DAILY, &main_rd(), &Keyed) {
            Ok(other) => assert_ne!(other.anchor.root, ours.anchor.root),
            Err(GenesisError::Anchor(_)) => {}
            Err(e) => panic!("{e}"),
        }
    }

    /// A release's `left-out` is read once, at the start: each wallet it
    /// names is found with why and the roster's TDH day, and a wallet it
    /// doesn't name isn't.
    #[test]
    fn a_releases_left_out_wallets_are_found_with_why() {
        let Found::Genesis(g) = release_test(slot(Some(hashes()))).unwrap() else { panic!("no genesis") };
        assert_eq!(
            g.left_out(&[0x0b; 20]),
            Some(LeftOut { reason: Reason::PooledKey, tdh_day: chain_block::testing::N0 - 1 })
        );
        assert_eq!(g.left_out(&[0x0a; 20]).map(|l| l.reason), Some(Reason::NoLeaf));
        assert_eq!(g.left_out(&[0x0c; 20]), None);
    }

    /// A `left-out` that isn't the committed one leaves the chain off with
    /// CHAIN_GENESIS_CHANGED; one that doesn't read, with no hash to hold
    /// it, stops the start as a bad roster does.
    #[test]
    fn a_tampered_or_unreadable_left_out_stops_the_start() {
        let mut s = slot(Some(hashes()));
        let mut bytes = left_out_file();
        *bytes.last_mut().unwrap() = Reason::Tie.code();
        s.left_out = Box::leak(bytes.into_boxed_slice());
        let e = release_test(s).unwrap_err();
        assert!(matches!(e, GenesisError::Changed { file: LEFT_OUT, .. }), "{e:?}");
        assert_eq!(e.code(), "CHAIN_GENESIS_CHANGED");
        let mut s = slot(None);
        let mut bytes = left_out_file();
        bytes[1] = 2;
        s.left_out = Box::leak(bytes.into_boxed_slice());
        let e = release_test(s).unwrap_err();
        assert_eq!(e, GenesisError::LeftOut(LeftOutError::Version(2)));
        assert_eq!(e.code(), "CHAIN_GENESIS_INVALID");
    }

    /// A devnet's folder may hold `left-out`; without it nobody is left
    /// out, and one that doesn't read is refused.
    #[test]
    fn a_devnet_reads_its_left_out_when_there() {
        let d = written("left-out");
        assert!(load_dir(&d.0, &DAILY, &main_rd(), &Keyed).unwrap().left_out.is_none());
        d.write(LEFT_OUT, &left_out_file());
        let g = load_dir(&d.0, &DAILY, &main_rd(), &Keyed).unwrap();
        assert_eq!(g.left_out(&[0x0a; 20]).map(|l| l.reason), Some(Reason::NoLeaf));
        d.write(LEFT_OUT, &left_out_file()[..12]);
        assert!(matches!(
            load_dir(&d.0, &DAILY, &main_rd(), &Keyed),
            Err(GenesisError::LeftOut(LeftOutError::Length { .. }))
        ));
    }

    /// genesis.hashes needs its leftOut line.
    #[test]
    fn the_hashes_need_left_out() {
        let text = hashes().encode().lines().filter(|l| !l.starts_with("leftOut")).collect::<Vec<_>>().join("\n");
        assert!(matches!(Hashes::parse(&text), Err(GenesisError::Hashes(_))));
    }

    /// build.rs's check (src/slot_check.rs, which the build runs): a slot
    /// of the four files genesis.hashes commits passes. Each file that
    /// differs fails the build by name; network-id against networkId.
    #[test]
    fn the_build_refuses_files_genesis_hashes_doesnt_commit() {
        use crate::slot_check::check;
        let k = |b: &[u8]| hex(&keccak256(b));
        let d = written("build-check");
        d.write(LEFT_OUT, &left_out_file());
        let h = hashes().encode();
        assert_eq!(check(&d.0, Some(&h), true, &k), Ok(true));
        assert_eq!(check(&d.0, Some(&h), false, &k), Ok(true));
        for (file, good) in [(ROSTER, testing::roster_file()), (SCHEDULE, schedule_file()), (LEFT_OUT, left_out_file())]
        {
            let mut bad = good.clone();
            *bad.last_mut().unwrap() ^= 1;
            d.write(file, &bad);
            let e = check(&d.0, Some(&h), true, &k).unwrap_err();
            assert!(e.contains(&format!("isn't the {file} genesis.hashes commits")), "{e}");
            d.write(file, &good);
        }
        d.write(NETWORK_ID_FILE, nid_text(&[8; 32]).as_bytes());
        let e = check(&d.0, Some(&h), true, &k).unwrap_err();
        assert!(e.contains("isn't the NETWORK_ID genesis.hashes commits (networkId)"), "{e}");
    }

    /// The review's F1 and F2: files compile in only with genesis.hashes;
    /// some but not all stop the build; none ship the chain dormant, except
    /// under GENESIS_REQUIRED, the release's, where they stop it too.
    #[test]
    fn a_release_build_needs_the_whole_slot_and_its_hashes() {
        use crate::slot_check::check;
        let k = |b: &[u8]| hex(&keccak256(b));
        let h = hashes().encode();
        let d = written("build-required");
        let e = check(&d.0, Some(&h), false, &k).unwrap_err();
        assert!(e.contains("but not all of"), "three files without left-out: {e}");
        d.write(LEFT_OUT, &left_out_file());
        let e = check(&d.0, None, false, &k).unwrap_err();
        assert!(e.contains("commits no genesis.hashes"), "files with no hashes, dev build too: {e}");
        let empty = Dir::new("build-required-empty");
        assert_eq!(check(&empty.0, Some(&h), false, &k), Ok(false), "a dev build may ship the chain dormant");
        assert_eq!(check(&empty.0, None, false, &k), Ok(false));
        for hashes in [Some(h.as_str()), None] {
            let e = check(&empty.0, hashes, true, &k).unwrap_err();
            assert!(e.starts_with("GENESIS_REQUIRED is set"), "{e}");
        }
    }

    /// The review's F3: genesis.hashes names exactly the slot's lines, each
    /// once: none missing, none unknown, none twice.
    #[test]
    fn genesis_hashes_names_exactly_the_slots_lines() {
        use crate::slot_check::{check, lines, LINES};
        let k = |b: &[u8]| hex(&keccak256(b));
        let h = hashes().encode();
        assert_eq!(lines(&h), Ok(()));
        let d = written("build-lines");
        d.write(LEFT_OUT, &left_out_file());
        for drop in LINES {
            let text: String =
                h.lines().filter(|l| !l.starts_with(&format!("{drop} "))).map(|l| format!("{l}\n")).collect();
            assert_eq!(lines(&text), Err(format!("genesis.hashes has no {drop} line")));
            assert!(check(&d.0, Some(&text), true, &k).is_err());
            assert!(matches!(Hashes::parse(&text), Err(GenesisError::Hashes(_))), "the start refuses it too: {drop}");
        }
        let extra = format!("{h}reservations 0x{}\n", hex(&[1; 32]));
        assert_eq!(lines(&extra), Err("genesis.hashes names reservations, which no slot file is".into()));
        let twice = format!("{h}roster 0x{}\n", hex(&[1; 32]));
        assert_eq!(lines(&twice), Err("genesis.hashes names roster twice".into()));
        assert!(lines(&h.replace("0x", "0x0")).is_err(), "65 hex digits");
    }

    /// P61 3.3: the node runs its release's ScheduleFile over the
    /// genesis's entry 0, one schedule. Rule version 2's entry is in force
    /// from its day's first slot, and the anchor is the same as with entry
    /// 0 alone. The mutant "entry ignored", a node that runs entry 0 alone
    /// (`g.schedule` left as the anchor's), fails here.
    #[test]
    fn a_release_runs_its_later_entries_over_the_genesis_entry() {
        let day = testing::N0 + 1;
        let Found::Genesis(g) = release_with(slot(Some(hashes())), &release_file(Some(day))).unwrap() else {
            panic!("no genesis")
        };
        assert_eq!(g.anchor.root, testing::genesis(&testing::sched(vec![])).root, "the anchor is entry 0's");
        assert_eq!(g.schedule.entries().len(), 2);
        let at = g.schedule.entries()[1].activation_slot;
        assert_eq!(g.schedule.slot_start_ms(at), Some(u64::from(day) * chain_tx::rules::DAY_MS));
        assert_eq!(g.schedule.rules_at(at - 1).map(|r| r.version), Some(1));
        assert_eq!(g.schedule.rules_at(at).map(|r| r.version), Some(2));
        assert_eq!(g.schedule.pending(at - 1).len(), 1, "coming");
        assert!(g.schedule.pending(at).is_empty(), "in force");
    }

    /// Rule version 3's entry after rule version 2's, the core's: a node
    /// starts on a release that carries it exactly when the core takes the
    /// schedule (`node_schedule`), else the chain is off with the core's
    /// words. The test chain's day is too short for rule version 3's
    /// proposer window, so the core refuses it here; the main chain's
    /// release takes it (release_schedule's cut test, on rc.17's real
    /// entry 0).
    #[test]
    fn a_release_with_rule_version_3_runs_it_as_the_core_says() {
        let (d2, d3) = (testing::N0 + 1, testing::N0 + 2);
        let e0 = testing::sched(vec![]).entries()[0].clone();
        let rv2 = chain_tx::schedule::rule_entry(&Schedule::new(vec![e0.clone()], NID), 2, Some(d2)).unwrap();
        let rv3 =
            chain_tx::schedule::rule_entry(&Schedule::new(vec![e0.clone(), rv2.clone()], NID), 3, Some(d3)).unwrap();
        let entries = [e0.clone(), rv2, rv3];
        let core = chain_tx::schedule::node_schedule(&entries, &[], &e0, NID).unwrap_err();
        assert_eq!(
            core,
            ["entry 2: the proposer window within a day: (voteInclusionEpochs + proposerWindowEpochs + 1) epochs \
              at most a day (8.2)"]
        );
        let e = release_with(slot(Some(hashes())), &encode_schedule_file(&entries).unwrap()).unwrap_err();
        assert_eq!((e.code(), e), ("CHAIN_SCHEDULE_INVALID", GenesisError::Schedule(core)));
    }

    /// A release whose ScheduleFile holds a placeholder, an entry 0 of
    /// another genesis, or bytes that don't decode leaves the chain off with
    /// CHAIN_SCHEDULE_INVALID and the core's words: no node runs a schedule
    /// of its own.
    #[test]
    fn a_release_schedule_the_node_cant_run_leaves_the_chain_off() {
        let e = release_with(slot(Some(hashes())), &release_file(None)).unwrap_err();
        assert_eq!(e, GenesisError::Schedule(vec![chain_tx::schedule::placeholder_fault(1)]));
        assert_eq!(e.code(), "CHAIN_SCHEDULE_INVALID");
        assert!(e.to_string().contains("entry 1: a placeholder (no activation day given)"), "{e}");
        let mut other = decode_schedule_file(&release_file(Some(testing::N0 + 1))).unwrap();
        other[0].activation_time_ms += 1;
        let e = release_with(slot(Some(hashes())), &encode_schedule_file(&other).unwrap()).unwrap_err();
        assert!(
            matches!(&e, GenesisError::Schedule(w) if w.iter().any(|w| w.contains("not the genesis entry"))),
            "{e:?}"
        );
        let e = release_with(slot(Some(hashes())), &[0x41, 0x11, 0, 1]).unwrap_err();
        assert!(matches!(&e, GenesisError::Schedule(w) if w[0].contains("doesn't decode")), "{e:?}");
    }

    /// A devnet's folder: with `release-schedule`, its nodes run its
    /// entries; without, entry 0 alone; one that can't run is refused.
    #[test]
    fn a_devnet_runs_its_release_schedule_when_its_folder_has_one() {
        let d = written("release-schedule");
        assert_eq!(load_dir(&d.0, &DAILY, &main_rd(), &Keyed).unwrap().schedule.entries().len(), 1);
        d.write(RELEASE_SCHEDULE, &release_file(Some(testing::N0 + 1)));
        let g = load_dir(&d.0, &DAILY, &main_rd(), &Keyed).unwrap();
        assert_eq!(g.schedule.entries().iter().map(|e| e.rule_version).collect::<Vec<_>>(), vec![1, 2]);
        d.write(RELEASE_SCHEDULE, &release_file(None));
        let e = load_dir(&d.0, &DAILY, &main_rd(), &Keyed).unwrap_err();
        assert_eq!(e.code(), "CHAIN_SCHEDULE_INVALID");
    }

    /// What `validator --version --json` says of this build's slot: the
    /// files' hashes and the genesisFilesRoot they build, which the release
    /// checks against genesis.hashes. This build carries none; the test
    /// chain's slot gives its committed hashes, root included.
    #[test]
    fn a_slots_carried_hashes_are_its_genesis_hashes() {
        assert_eq!(carried(), None, "this build carries no genesis");
        assert_eq!(hashes_of(&slot(None)), Some(hashes()));
    }

    /// A small Identities v1 file: one identity of two wallets, no
    /// profile.
    fn identities_file() -> Vec<u8> {
        use chain_tx::identities::{IdentitiesFile, IdentityEntry};
        let (a, b) = ([0x10; 20], [0x11; 20]);
        let e = IdentityEntry { wallets: vec![a, b], primary: a, ..IdentityEntry::default() };
        IdentitiesFile { identities: vec![e], ..IdentitiesFile::default() }.with_counts().encode()
    }

    /// `g`'s schedule with an entry at epoch 10 that sets
    /// `importFileHash` to `hash`, as rc.27's row-6 entry will. Built
    /// unchecked: rule version 1 doesn't register the key.
    fn with_import(g: &mut Genesis, hash: &B32) {
        use chain_tx::schedule::Entry;
        let e0 = g.schedule.entries()[0].clone();
        let r = g.schedule.rules(0).unwrap().clone();
        let x = 10 * u64::from(r.slots_per_epoch);
        let ms = e0.activation_time_ms + x * u64::from(r.slot_ms);
        let e1 = Entry::new(r.version, vec![(chain_exec::import::IMPORT_FILE_HASH, hash.to_vec())], x, ms);
        g.schedule = Schedule::new(vec![e0, e1], NID);
    }

    /// `g`'s schedule with entries at epochs 10, 20, ... that set
    /// handleFixFileHash to each of `hashes` in turn, a stand-in for row
    /// 13's entries. Built unchecked: rule version 1 doesn't register the
    /// key.
    fn with_handle_fixes(g: &Genesis, hashes: &[B32]) -> Schedule {
        use chain_tx::schedule::Entry;
        let e0 = g.schedule.entries()[0].clone();
        let r = g.schedule.rules(0).unwrap().clone();
        let mut es = vec![e0.clone()];
        for (i, h) in hashes.iter().enumerate() {
            let x = 10 * (i as u64 + 1) * u64::from(r.slots_per_epoch);
            let ms = e0.activation_time_ms + x * u64::from(r.slot_ms);
            es.push(Entry::new(r.version, vec![(chain_tx::params::HANDLE_FIX_FILE_HASH, h.to_vec())], x, ms));
        }
        Schedule::new(es, NID)
    }

    fn handle_fix_file(handle: &str) -> Vec<u8> {
        use chain_tx::handle_fix::{encode, HandleFix};
        encode(&[HandleFix { principal: [0x31; 32], handle: handle.into() }])
    }

    /// P61 "Handle corrections: rule version 13": a devnet folder's loader
    /// reads `handleFixes-` and a hash only for the hashes its schedule
    /// names, each to one byte past the longest file; a file the schedule
    /// does not name is never read, and a folder of none reads none. The
    /// start check then needs, from the anchor, each named file: a missing
    /// one is refused with field 8, and so is an over-long one, read to one
    /// byte past the bound, whose bytes hash to another hash.
    #[test]
    fn the_loader_reads_the_handle_fixes_files_the_schedule_names() {
        use chain_tx::handle_fix::{file_name, MAX_FILE_BYTES};
        let d = written("handle-fixes");
        let g = load_dir(&d.0, &DAILY, &main_rd(), &Keyed).unwrap();
        let (a, b) = (handle_fix_file("fix_one"), handle_fix_file("fix_two"));
        let (ha, hb, missing) = (keccak256(&a), keccak256(&b), [0xcc; 32]);
        let over = vec![0u8; MAX_FILE_BYTES as usize + 9];
        let ho = keccak256(b"an over-long stand-in");
        d.write(&file_name(&ha), &a);
        d.write(&file_name(&hb), &b);
        d.write(&file_name(&ho), &over);
        assert!(handle_fix_files(&d.0, &g.schedule).unwrap().is_empty(), "no hash named, none read");
        let sched = with_handle_fixes(&g, &[ha, missing, ho]);
        let read = handle_fix_files(&d.0, &sched).unwrap();
        let got: Vec<(String, usize)> = read.iter().map(|(n, b)| (n.clone(), b.len())).collect();
        assert_eq!(got, vec![(file_name(&ha), a.len()), (file_name(&ho), MAX_FILE_BYTES as usize + 1)]);
        let files: Vec<(&str, &[u8])> = read.iter().map(|(n, b)| (n.as_str(), &b[..])).collect();
        let imports = chain_exec::import::verify_files(&sched, &files).unwrap();
        let r = chain_exec::import::check_started_at(&g.anchor.state, &imports, 0).unwrap().unwrap();
        assert_eq!(r.field(), 8, "the missing one, before the over-long one: {r}");
        let sched = with_handle_fixes(&g, &[ha, ho]);
        let read = handle_fix_files(&d.0, &sched).unwrap();
        let files: Vec<(&str, &[u8])> = read.iter().map(|(n, b)| (n.as_str(), &b[..])).collect();
        let imports = chain_exec::import::verify_files(&sched, &files).unwrap();
        let r = chain_exec::import::check_started_at(&g.anchor.state, &imports, 0).unwrap().unwrap();
        assert_eq!(r.field(), 8, "{r}");
        let cut = keccak256(&read[1].1);
        assert!(matches!(&r, chain_exec::import::FileRefused::Missing { got: Some(g), .. } if *g == cut), "{r}");
        let sched = with_handle_fixes(&g, &[ha]);
        let read = handle_fix_files(&d.0, &sched).unwrap();
        let files: Vec<(&str, &[u8])> = read.iter().map(|(n, b)| (n.as_str(), &b[..])).collect();
        let imports = chain_exec::import::verify_files(&sched, &files).unwrap();
        assert_eq!(chain_exec::import::check_started_at(&g.anchor.state, &imports, 0), Ok(None));
    }

    /// The release build's own reading of a handle fixes file
    /// (`slot_check::handle_fix_rules_fault`) is chain-tx's
    /// (`handle_fix::read`), on every file of the vectors' startCheck group
    /// and more; and the build embeds a slot's `handleFixes-` files
    /// (`slot_check::handle_fix_files`) only when each one's name is its
    /// keccak256 and it is a Handle fixes v1 file, else it stops.
    #[test]
    fn the_release_build_checks_each_handle_fixes_file() {
        use crate::slot_check::{handle_fix_files, handle_fix_rules_fault};
        use chain_tx::handle_fix::{encode, file_name, read, HandleFix};
        let fix = |p: u8, h: &str| HandleFix { principal: [p; 32], handle: h.into() };
        let good = encode(&[fix(1, "fix_one"), fix(2, "fix_two")]);
        let mut cases: Vec<Vec<u8>> = vec![
            good.clone(),
            encode(&[]),
            encode(&[fix(2, "fix_one"), fix(1, "fix_two")]),
            encode(&[fix(1, "fix_one"), fix(1, "fix_two")]),
            encode(&[fix(1, "fix_one"), fix(2, "fix_one")]),
            encode(&[fix(1, "Fix_one")]),
            encode(&[fix(1, "fx")]),
            encode(&[fix(1, "fix_one_far_long")]),
            encode(&[fix(1, "abc"), fix(2, "a_b_c_d_e_f_g_h")]),
            vec![],
            vec![0x41, 0x1e],
            good[..good.len() - 1].to_vec(),
            [&good[..], &[0u8][..]].concat(),
            [&[0x41, 0x1d][..], &good[2..]].concat(),
            [&good[..4], &(65_537u32).to_be_bytes()[..]].concat(),
            [&good[..4], &0u32.to_be_bytes()[..], &[1][..]].concat(),
        ];
        let mut bad_utf8 = encode(&[fix(1, "fix")]);
        let last = bad_utf8.len() - 1;
        bad_utf8[last] = 0xff;
        cases.push(bad_utf8);
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../chain-tx/vectors/spec/vectors-handle-fix.json");
        let v: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        for c in v["startCheck"].as_array().unwrap() {
            if let Some(b) = c["bytes"].as_str() {
                cases.push(chain_tx::hash::unhex(b).unwrap());
            }
        }
        for b in &cases {
            assert_eq!(handle_fix_rules_fault(b).is_some(), read(b).is_err(), "0x{}", hex(b));
        }
        assert_eq!(handle_fix_rules_fault(&good), None);
        // The slot's files.
        let d = Dir::new("handle-fixes-slot");
        let keccak_hex = |b: &[u8]| hex(&keccak256(b));
        assert_eq!(handle_fix_files(&d.0, &keccak_hex), Ok(vec![]), "none");
        let name = file_name(&keccak256(&good));
        d.write(&name, &good);
        d.write(ROSTER, b"not a handle fixes file");
        assert_eq!(handle_fix_files(&d.0, &keccak_hex), Ok(vec![name.clone()]));
        let refused = |n: &str, bytes: &[u8], why: &str| {
            d.write(n, bytes);
            let e = handle_fix_files(&d.0, &keccak_hex).unwrap_err();
            assert!(e.contains(why), "{n}: {e}");
            std::fs::remove_file(d.0.join(n)).unwrap();
        };
        refused(&file_name(&[7; 32]), &good, "not the hash its name gives");
        let empty = encode(&[]);
        refused(&file_name(&keccak256(&empty)), &empty, "breaks Handle fixes v1");
        refused("handleFixes-ABC", &good, "64 lowercase hex");
        assert_eq!(handle_fix_files(&d.0, &keccak_hex), Ok(vec![name]));
    }

    /// The release build's name rule (`slot_check::is_handle_fix_name`)
    /// is chain-tx's (`handle_fix::hash_of_name`): `handleFixes-` and 64
    /// lowercase hex digits.
    #[test]
    fn the_handle_fixes_name_rule_is_chain_txs() {
        let good = chain_tx::handle_fix::file_name(&[0xab; 32]);
        let names = [
            good.clone(),
            format!("handleFixes-{}", "0".repeat(64)),
            format!("handleFixes-{}", "AB".repeat(32)),
            format!("handleFixes-{}", "ab".repeat(31)),
            format!("handleFixes-{}0", "ab".repeat(32)),
            format!("handleFixes-0x{}", "ab".repeat(31)),
            format!("handleFixes-{}", "gg".repeat(32)),
            format!("handlefixes-{}", "ab".repeat(32)),
            "handleFixes-".to_string(),
            IDENTITIES.to_string(),
        ];
        for n in &names {
            let release = crate::slot_check::is_handle_fix_name(n);
            assert_eq!(release, chain_tx::handle_fix::hash_of_name(n).is_some(), "{n}");
        }
        assert!(crate::slot_check::is_handle_fix_name(&good));
    }

    /// P61 1.14: a schedule that sets `importFileHash` needs the release's
    /// `identities` with that hash and 4.7's rules, else 0x2C27 field 4 or
    /// 5; the plan joins the start check's token. A devnet folder holds the
    /// file as `identities`.
    #[test]
    fn the_start_check_holds_the_identities_file_to_the_schedules_hash() {
        let d = written("identities");
        let mut g = load_dir(&d.0, &DAILY, &main_rd(), &Keyed).unwrap();
        assert!(g.anchor.start.imports.is_empty(), "no hash, no plan");
        let file = identities_file();
        let hash = keccak256(&file);
        with_import(&mut g, &hash);
        // No file, or another: left to the node's starting state (the
        // identity lead's ruling, 22 Nov). The anchor's state has no import,
        // so the engine refuses it there, 0x2C27 field 4.
        identities(&mut g, None).unwrap();
        let un = g.anchor.start.imports.unfiled().to_vec();
        assert_eq!(un, vec![chain_exec::import::Unfiled { kind: 1, want: hash, got: None, too_long: false }]);
        let e = chain_exec::import::check_started(&g.anchor.state, &g.anchor.start.imports).unwrap().unwrap();
        assert_eq!(e.field(), 4);
        let mut other = file.clone();
        other.push(0);
        identities(&mut g, Some(&other)).unwrap();
        assert_eq!(g.anchor.start.imports.unfiled()[0].got, Some(keccak256(&other)));
        identities(&mut g, Some(&file)).unwrap();
        assert!(g.anchor.start.imports.unfiled().is_empty());
        assert_eq!(chain_exec::import::check_started(&g.anchor.state, &g.anchor.start.imports), Ok(None));
        let plan = g.anchor.start.imports.identities().cloned().expect("the plan");
        assert_eq!((plan.file_hash(), plan.count()), (hash, 2), "one identity and the end");
        // A file with the schedule's hash that breaks 4.7's rule 2.
        use chain_tx::identities::{IdentitiesFile, IdentityEntry};
        let e =
            IdentityEntry { wallets: vec![[0x11; 20], [0x10; 20]], primary: [0x10; 20], ..IdentityEntry::default() };
        let broken = IdentitiesFile { identities: vec![e], ..IdentitiesFile::default() }.with_counts().encode();
        with_import(&mut g, &keccak256(&broken));
        let e = identities(&mut g, Some(&broken)).unwrap_err();
        assert_eq!(e.genesis_files_field(), Some(5), "{e}");
        // A devnet folder's `identities`: read, and held to the hash. Its
        // release-schedule can't set the key until rule version 6 is
        // defined, so the folder's file is read and found unasked for.
        d.write(IDENTITIES, &file);
        let g = load_dir(&d.0, &DAILY, &main_rd(), &Keyed).unwrap();
        assert!(g.anchor.start.imports.is_empty(), "a file no schedule names is not read");
    }

    /// The coordinator's carry ruling (rc29 GATES): a release whose
    /// schedule sets `wavesImportFileHash` carries the identities file too,
    /// since the start check holds the waves file to it (4.7 rules 2 and
    /// 3). With the waves file alone, or beside another identities file,
    /// the node refuses to start, 0x2C27 field 7, naming the identities
    /// file the schedule wants; with both, both plans join the token.
    #[test]
    fn a_waves_release_needs_the_identities_file() {
        use chain_tx::waves_file::{Header, WavesFile, MAIN_OUT};
        let d = written("waves-carry");
        let mut g = load_dir(&d.0, &DAILY, &main_rd(), &Keyed).unwrap();
        let ids = identities_file();
        let ih = keccak256(&ids);
        // Frozen at the genesis time T0 itself, so 4.7's rule 11 holds.
        let t0 = g.schedule.entries()[0].activation_time_ms;
        let header = Header { freeze_ms: t0, identities_file_hash: ih, main_stage: MAIN_OUT, ..Header::default() };
        let waves = WavesFile { header, ..WavesFile::default() }.with_counts().encode();
        let params = vec![
            (chain_exec::import::IMPORT_FILE_HASH, ih.to_vec()),
            (chain_exec::import::waves::WAVES_IMPORT_FILE_HASH, keccak256(&waves).to_vec()),
        ];
        with_params(&mut g, params);
        let want = format!("importFileHash is {}", chain_tx::hash::hex(&ih));
        let e = imports(&mut g, &[("waves", &waves[..])]).unwrap_err();
        assert_eq!(e.genesis_files_field(), Some(7), "{e}");
        assert!(e.to_string().contains(&want) && e.to_string().ends_with("the release carries none"), "{e}");
        let mut other = ids.clone();
        other.push(0);
        let e = imports(&mut g, &[(IDENTITIES, &other[..]), ("waves", &waves[..])]).unwrap_err();
        assert_eq!(e.genesis_files_field(), Some(7), "{e}");
        assert!(e.to_string().contains(&want), "{e}");
        imports(&mut g, &[(IDENTITIES, &ids[..]), ("waves", &waves[..])]).unwrap();
        let i = &g.anchor.start.imports;
        assert!(i.identities().is_some() && i.waves().is_some() && i.unfiled().is_empty());
    }

    /// `g`'s schedule with an entry at epoch 10 that sets `params`, built
    /// unchecked as `with_import` builds it.
    fn with_params(g: &mut Genesis, params: Vec<(u16, Vec<u8>)>) {
        use chain_tx::schedule::Entry;
        let e0 = g.schedule.entries()[0].clone();
        let r = g.schedule.rules(0).unwrap().clone();
        let x = 10 * u64::from(r.slots_per_epoch);
        let ms = e0.activation_time_ms + x * u64::from(r.slot_ms);
        g.schedule = Schedule::new(vec![e0, Entry::new(r.version, params, x, ms)], NID);
    }

    /// 4.7 rule 1: a devnet folder's `identities` one byte over 256 MiB
    /// isn't refused for its size when the folder is read; it is read to
    /// one byte past the cap and never hashed, and the start check leaves
    /// it to the starting state, which refuses it as broken, 0x2C27 field
    /// 5, while the import has not completed.
    #[test]
    fn an_identities_file_over_256_mib_is_broken() {
        let d = written("identities-cap");
        let f = std::fs::File::create(d.0.join(IDENTITIES)).unwrap();
        f.set_len(MAX_IDENTITIES_BYTES + 1).unwrap();
        drop(f);
        let mut g = load_dir(&d.0, &DAILY, &main_rd(), &Keyed).expect("not refused for its size");
        let b = read_upto(&d.0, IDENTITIES, MAX_IDENTITIES_BYTES).unwrap().unwrap();
        assert_eq!(b.len() as u64, MAX_IDENTITIES_BYTES + 1);
        with_import(&mut g, &[7; 32]);
        identities(&mut g, Some(&b)).unwrap();
        drop(b);
        let un = g.anchor.start.imports.unfiled().to_vec();
        assert_eq!(un, vec![chain_exec::import::Unfiled { kind: 1, want: [7; 32], got: None, too_long: true }]);
        let e = chain_exec::import::check_started(&g.anchor.state, &g.anchor.start.imports).unwrap().unwrap();
        assert_eq!((e.field(), e.reject().code), (5, chain_tx::codes::GENESIS_FILES), "{e}");
    }

    /// The node's import files are chain-exec's kinds' files, in order,
    /// each with its 4.7 rule 1 cap, which the load reads to one byte past.
    #[test]
    fn the_import_files_are_the_kinds() {
        let names: Vec<&str> =
            chain_exec::import::kinds().iter().filter(|k| !k.per_hash_files()).map(|k| k.file_name()).collect();
        assert_eq!(names, IMPORT_FILES);
        assert_eq!(IMPORT_FILES, [IDENTITIES, "waves"]);
        let caps: Vec<Option<u64>> =
            chain_exec::import::kinds().iter().filter(|k| !k.per_hash_files()).map(|k| k.max_file_bytes()).collect();
        assert_eq!(caps, [Some(MAX_IDENTITIES_BYTES), Some(MAX_WAVES_BYTES)]);
        assert_eq!((MAX_IDENTITIES_BYTES, MAX_WAVES_BYTES), (256 << 20, 64 << 20));
    }
}
