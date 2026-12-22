//! D156: the history a joining node takes from the network is the history of
//! a checkpoint, never decided by counting who serves it.
//!
//! A checkpoint is the network's agreed history of one recent cycle: its
//! `historyRoot` and `historyCount`, its STRONG root, and the roster its
//! FINAL certificate was made on. The signed release carries one (a
//! build-time constant from the release pipeline), the signed release list
//! (D155) carries newer ones, and an operator may set one of their own.
//! Any peer may serve the history; one peer is enough.
//!
//! - **The checkpoint's own cycle** ([`at_checkpoint`]): a FINAL
//!   certificate of the checkpoint's root on the checkpoint's roster, which
//!   verifies and is STRONG. The history is the checkpoint's, and it is the
//!   only history a node takes from the network.
//! - **A later cycle**: nothing is taken from peers. A vote signs
//!   `(NETWORK_ID, N, cycleRoot, sourceClass)` and nothing about the roster
//!   (P53 §6.6), so a day's signatures cannot carry a roster's weights
//!   forward: the same aggregate verifies on a Roster object with the same
//!   keys in the same order and other weights (AGREE-01, rc.8). A node
//!   computes every day after the checkpoint itself, from Ethereum: its own
//!   TDH, and its rosters from grants that wallets signed and votes that keys
//!   signed. [`endorse`] checks a later day's FINAL certificate against the
//!   checkpoint's own roster, never a later one: the keys of that roster
//!   that signed it, void keys left out, hold more than two thirds of its
//!   `W` (P53 §9.2's STRONG threshold, in integers). The chain at connect
//!   (B93) shows such days, weighed with the checkpoint's roster
//!   ([`endorsed_weight`]), and takes nothing from them.
//! - **An earlier cycle** has no checkpoint to check it against and is
//!   refused.
//!
//! A forged roster cannot enter: the checkpoint names its roster by root,
//! and no later Roster object is ever trusted, so neither other keys nor the
//! same keys with other weights weigh anything here. A peer can withhold, not
//! forge: the node asks another. What a node trusts is the release it
//! installed (the code is open and builds reproducibly, so anyone can
//! compare the checkpoint with a full check of their own), and from the
//! checkpoint on, its own computation.

use crate::certificate::{verify_with_peer_roster, CertError, Level, Verified};
use crate::exclusion::ExclusionBook;
use crate::grants::GrantBook;
use crate::messages::{flags, Certificate, History, Roster};
use crate::reports::{reported_history, AgreedHistory, Served};
use keys::B32;
use std::collections::BTreeMap;
use std::fmt;

/// The network's agreed history of one cycle, as a release, the release
/// list or the operator gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// The cycle.
    pub cycle_day: u32,
    /// `historyRoot` and `historyCount` through its B_N.
    pub history: History,
    /// Its STRONG root.
    pub cycle_root: B32,
    /// The roster its FINAL certificate was made on.
    pub roster_root: B32,
}

/// The newest day the checkpoint's roster endorsed, or the checkpoint's own.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainEnd {
    pub cycle_day: u32,
    pub cycle_root: B32,
    pub roster_root: B32,
}

/// One day after the checkpoint: a FINAL certificate and the Roster object
/// it names, as a peer served them. The Roster object only says which key
/// each bit is; its weights are never read here.
#[derive(Clone, Copy, Debug)]
pub struct Step<'a> {
    pub certificate: &'a Certificate,
    pub roster: &'a Roster,
}

/// Why a cycle does not fit the checkpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainError {
    /// No peer served the checkpoint cycle's roster.
    NoStartRoster,
    /// The roster given for the checkpoint's cycle is not the one it names.
    StartRoster,
    /// A certificate that is not FINAL.
    NotFinal(u32),
    /// A certificate whose roster is not the Roster object given with it.
    RosterMismatch(u32),
    /// A certificate that does not verify against its roster.
    Verify(u32, CertError),
    /// A certificate that is not STRONG on its own roster.
    NotStrong(u32),
    /// The keys of the checkpoint's roster that signed hold this much of its
    /// `W`, not more than two thirds.
    Endorsement { day: u32, signed: u64, w: u64 },
    /// No FINAL certificate of the expected root, on the checkpoint's
    /// roster, that verifies and is STRONG.
    NoCertificate(u32),
    /// The keys of the checkpoint's own cycle reported another history
    /// than the checkpoint's: the network's history is not the release's.
    Differs(u32),
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainError::NoStartRoster => f.write_str("no peer served the roster of the checkpoint's cycle"),
            ChainError::StartRoster => f.write_str("the roster given for the checkpoint's cycle is not its roster"),
            ChainError::NotFinal(d) => write!(f, "cycle {d}'s certificate is not final"),
            ChainError::RosterMismatch(d) => write!(f, "cycle {d}'s certificate names another roster"),
            ChainError::Verify(d, e) => write!(f, "cycle {d}'s certificate does not verify: {e}"),
            ChainError::NotStrong(d) => write!(f, "cycle {d}'s certificate is not STRONG"),
            ChainError::Endorsement { day, signed, w } => write!(
                f,
                "cycle {day}'s certificate is signed by {signed} of the {w} weight of the checkpoint's roster, \
                 not more than two thirds"
            ),
            ChainError::NoCertificate(d) => {
                write!(f, "no peer served a final STRONG certificate of cycle {d} on the checkpoint's roster")
            }
            ChainError::Differs(d) => write!(
                f,
                "the network's history of cycle {d} is not the one this node's checkpoint holds: the keys that \
                 signed it reported another"
            ),
        }
    }
}

impl std::error::Error for ChainError {}

/// The weight on `checkpoint_roster` of the keys `signers` lists for cycle
/// `day`, void keys left out. Keys the roster does not list weigh nothing:
/// a weight comes only from the checkpoint's roster, never from the Roster
/// object a signer's certificate came with.
pub fn endorsed_weight<'k>(
    checkpoint_roster: &Roster,
    day: u32,
    signers: impl IntoIterator<Item = &'k B32>,
    exclusions: &ExclusionBook,
) -> u64 {
    let by_key: BTreeMap<&B32, u64> = checkpoint_roster.entries.iter().map(|e| (&e.key_id, e.weight)).collect();
    signers
        .into_iter()
        .filter(|k| !exclusions.is_void(day, k))
        .filter_map(|k| by_key.get(k))
        .fold(0u64, |a, w| a.saturating_add(*w))
}

/// `step`'s certificate checked on its own: FINAL, against the Roster object
/// given with it (every set key proven by a grant in `grants`), STRONG.
///
/// It is checked on the object's entries, which its root pins, at the
/// certificate's own `weightBasis`. Neither basis is under the root or any
/// signature: the object's is the serving peer's word, the certificate's
/// its assembler's, and no weight comes from either (the entries carry the
/// weights). Checked at the object's basis, as before rc.26, one peer
/// serving the checkpoint's entries on another basis made every other
/// peer's certificate fail, since the walk checks them all against the
/// first such object, and the joiner refused its checkpoint.
fn final_strong(step: Step<'_>, grants: &GrantBook, network_id: &B32) -> Result<Verified, ChainError> {
    let (cert, roster) = (step.certificate, step.roster);
    let day = cert.cycle_day;
    if !cert.has(flags::FINAL) {
        return Err(ChainError::NotFinal(day));
    }
    match roster.root() {
        Ok((root, _)) if root == cert.roster_root && roster.cycle_day == day => {}
        _ => return Err(ChainError::RosterMismatch(day)),
    }
    let on_basis;
    let roster = if roster.weight_basis == cert.weight_basis {
        roster
    } else {
        on_basis = Roster { weight_basis: cert.weight_basis, ..roster.clone() };
        &on_basis
    };
    let v = verify_with_peer_roster(cert, roster, grants, network_id).map_err(|e| ChainError::Verify(day, e))?;
    if v.level != Level::Strong {
        return Err(ChainError::NotStrong(day));
    }
    Ok(v)
}

/// A day the checkpoint's roster endorses: `step`'s certificate is FINAL,
/// verifies against the Roster object given with it (every set key proven
/// by a grant in `grants`) and is STRONG there, and the keys of
/// `checkpoint_roster` that signed it, void keys left out, hold more than
/// two thirds of `checkpoint_roster`'s `W`.
///
/// `checkpoint_roster` is the checkpoint's own Roster object
/// ([`is_checkpoint_roster`]), and stays the one every later day is checked
/// against: `step`'s Roster object is never trusted in its place. Its
/// signatures cover the day's root and nothing about that roster, so they
/// would verify on the same keys with any weights.
///
/// # Errors
///
/// Which check failed.
pub fn endorse(
    checkpoint_roster: &Roster,
    step: Step<'_>,
    grants: &GrantBook,
    exclusions: &ExclusionBook,
    network_id: &B32,
) -> Result<Verified, ChainError> {
    let v = final_strong(step, grants, network_id)?;
    let (_, w) = checkpoint_roster.root().map_err(|_| ChainError::StartRoster)?;
    let signed = endorsed_weight(checkpoint_roster, v.cycle_day, &v.signers, exclusions);
    if 3 * u128::from(signed) <= 2 * u128::from(w) {
        return Err(ChainError::Endorsement { day: v.cycle_day, signed, w });
    }
    Ok(v)
}

/// Whether `roster` is the checkpoint cycle's roster.
pub fn is_checkpoint_roster(checkpoint: &Checkpoint, roster: &Roster) -> bool {
    roster.cycle_day == checkpoint.cycle_day && roster.root().is_ok_and(|(root, _)| root == checkpoint.roster_root)
}

/// The FINAL certificates of `day` that `served` holds on `roster`, of
/// `root`, that verify and are STRONG, and how many peers served one.
fn certified_on(
    day: u32,
    served: &[Served],
    roster: &Roster,
    root: &B32,
    grants: &GrantBook,
    network_id: &B32,
) -> usize {
    served
        .iter()
        .filter(|s| {
            s.certificates.iter().filter(|c| c.cycle_day == day && c.root(network_id) == *root).any(|c| {
                final_strong(Step { certificate: c, roster }, grants, network_id).is_ok_and(|v| v.cycle_root == *root)
            })
        })
        .count()
}

/// The checkpoint's own cycle: its history, once one peer of `served`
/// serves a FINAL certificate of its root on its roster (the Roster object
/// from any peer, which must hash to the checkpoint's `roster_root`) that
/// verifies and is STRONG. When the CycleReports served give a history that
/// keys holding more than two thirds of the roster's weight reported, it
/// must be the checkpoint's: otherwise the network's history is another
/// than the release's, and the node says so before it takes a bundle (the
/// bundle is checked against the checkpoint's history all the same).
/// Returns the agreement and that roster.
///
/// # Errors
///
/// No peer served the roster or such a certificate, or the reports name
/// another history.
pub fn at_checkpoint(
    checkpoint: &Checkpoint,
    served: &[Served],
    grants: &GrantBook,
    exclusions: &ExclusionBook,
    network_id: &B32,
) -> Result<(AgreedHistory, Roster), ChainError> {
    let day = checkpoint.cycle_day;
    let roster = served
        .iter()
        .flat_map(|s| &s.rosters)
        .find(|r| is_checkpoint_roster(checkpoint, r))
        .ok_or(ChainError::NoStartRoster)?;
    let peers = certified_on(day, served, roster, &checkpoint.cycle_root, grants, network_id);
    if peers == 0 {
        return Err(ChainError::NoCertificate(day));
    }
    let (_, w) = roster.root().map_err(|_| ChainError::StartRoster)?;
    if reported_history(day, roster, w, &checkpoint.cycle_root, served, exclusions, network_id)
        .is_some_and(|h| h != checkpoint.history)
    {
        return Err(ChainError::Differs(day));
    }
    let agreed = AgreedHistory {
        cycle_day: day,
        history: checkpoint.history,
        cycle_root: checkpoint.cycle_root,
        roster_root: checkpoint.roster_root,
        peers_agreed: peers,
        peers_asked: served.len(),
    };
    Ok((agreed, roster.clone()))
}
