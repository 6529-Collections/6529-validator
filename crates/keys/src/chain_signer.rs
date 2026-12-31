//! Chain signer records (P61 §8.6, hook 8): a validator key never signs two
//! proposals for one slot, two chain votes that conflict under Casper FFG
//! (P61 §8.5), or two roots for one TDH day in one round (rule version 5),
//! across crashes, restarts, two processes on one data folder and two
//! releases.
//!
//! One [`ChainSigner`] per key and network. Each request computes its digest
//! itself, from the fields it checks, so the slot or epochs checked are the
//! ones signed. Under the key's lock it reads the record file, decides,
//! writes the record durably, and only then signs:
//!
//! - [`ChainSigner::sign_proposal`]: proposals go by slot, EIP-3076's block
//!   rule. A slot below the highest slot signed is refused, and so is that
//!   slot with another `proposalDigest`. The same digest again is a resend.
//! - [`ChainSigner::sign_vote`]: votes go by EIP-3076's rule as P61 §8.6
//!   states it. A source epoch below the highest source signed is refused.
//!   So is a target epoch at or below the highest target signed, unless it
//!   is the same `voteDigest` at that target (a resend). Before anything is
//!   read, a vote whose source epoch is not below its target epoch is
//!   refused, unless both are 0 (P61 §8.3 check 3), so it is refused on a
//!   folder of any form and writes nothing. Together these rule out a double
//!   vote (two digests for one target epoch) and a surround vote (one vote's
//!   source below the other's and its target above).
//! - [`ChainSigner::sign_randao`]: a reveal is deterministic, one per key
//!   and epoch, so it reads and writes no record. It still takes the lock,
//!   and refuses while the key is stopped, as every request does.
//! - [`ChainSigner::sign_rejoin`]: a rejoin (rule version 2's AUTH kind 3)
//!   signs its own tag's digest, never a proposal's or a vote's, so it too
//!   reads and writes no record, under the lock and refused while stopped.
//! - [`ChainSigner::sign_eth_head`]: an Ethereum head attestation (rule
//!   version 13's ETH_HEAD_ATTEST) signs its own tag's digest and, as a
//!   rejoin, reads and writes no record: two roots of one key for one
//!   (number, round) are no incident, and the chain counts the key once.
//! - [`ChainSigner::sign_attest`]: a TDH attestation (rule version 5's
//!   TDH_ATTEST) goes by day and round, one root per key for each. The
//!   first attestation of a day in a round is recorded, and the same one
//!   again is a resend. An ABSTAIN (`agreeRoot` 0) gives way to a root
//!   once, when the node finishes computing the day. Anything else there
//!   is refused: another root, the same root with another source class, or
//!   ABSTAIN after a root. Attestations keep a record file of their own
//!   (below).
//!
//! **Each request reads the file.** Two signers on one folder, in one
//! process or in two, see each other's records. Live signers also remember
//! the highest records seen in this process. A missing or older record
//! then stops its signing duties. Memory never replaces a disk read.
//! A write carries the part it does not change from the record it read.
//!
//! **A resend writes its record again**, durably, before it signs, as the
//! daily records do. A write whose rename went through but whose flush
//! failed returns an error and signs nothing, and leaves the record in the
//! operating system's cache only; without the second write, a power loss
//! after the resend could bring back an older record that allows another
//! digest. A crash between the write and the send leaves a record that
//! allows the same digest again, and BLS signing is deterministic, so the
//! resend is the same signature.
//!
//! **The lock and the write** (`crate::durable`): the key's chain records
//! have a lock of their own, `<keyId>.chain.lock`, which no daily request
//! takes, so a chain request, however long its writes take, never holds
//! the key's daily vote. The write is the daily records' durable replace.
//!
//! **A key seen signing elsewhere.** While the node has the key stopped
//! (`<keyId>.stopped`, [`crate::signer::SignerState::stop`]) it signs
//! nothing here, reveals included. Each request reads the stop file
//! under the chain lock before it signs, and
//! [`crate::signer::SignerState::stop`] writes it under the daily lock
//! alone, so the daily driver never waits on a chain request: no chain
//! request starts after the stop file is written, and one already past
//! its check may finish its one signature.
//! [`crate::signer::SignerState::settle_stop`], off the driver, waits for
//! the chain lock, after which none completes; the stop's state reads
//! `Stopping` until then and `Stopped` after. The holder resumes it with
//! [`ChainSigner::resume_round`], which first raises the key's records: the
//! other machine may have signed up to now, and these records do not know
//! what. On the network it resumes from, nothing at or below the current
//! slot, target epoch or round signs again, and no source below the epoch
//! before it. [`ChainSigner::resume`], which has no round, closes the
//! attestations only through the highest round their record holds. The
//! key's records of any other network are closed: the stop file is per
//! key, the clock that would give that network's floor is not here, so the
//! key signs nothing more there from this folder. Closing is
//! permanent: a later resume from that network floors a record already
//! at the top, and a floor never lowers a record, so the network stays
//! closed. The way back on that network is a new key, never deleting the
//! record, which would let the key sign again what the other machine may
//! have signed. The daily resume
//! ([`crate::signer::SignerState::resume`]) refuses a key with a chain
//! record, so the stop goes only after its records are raised.
//!
//! **The file** is `<keyId>.<network>.chain.signer` in the signer
//! directory, where `<network>` is the first 8 bytes of the NETWORK_ID in
//! hex: `<keyId>.25e6b17a932ef0ac.chain.signer` on `6529-validator-2`. The
//! name follows the NETWORK_ID alone, which every digest here binds, so a
//! network has one record whatever its chain is called, and a new network
//! (a devnet started again from new genesis files) starts a record of its
//! own. The record holds the whole NETWORK_ID; a file holding another one
//! is unreadable and refuses. The name is never a daily record's
//! (`<keyId>.signer`, `<keyId>.<tag>.signer`), whose tag has no `.`. A key
//! with no record file at startup may be new. Another folder may have
//! signed with it, though (a copied
//! `keys/` without `signer/`), so the node writes the key's start floor
//! before it signs ([`ChainSigner::start_floor`]), as it does for a record
//! older than what the chain shows the key signed (a restored backup).
//!
//! **Forms.** The file holds a version, the form of its record. This
//! release reads and writes form 1 ([`FORM`]). A file of another version
//! refuses every proposal and vote and is never overwritten
//! ([`ChainSignerError::UnknownForm`]), so an older release never signs
//! past a newer one's record. A later form keeps the first two lines and
//! the last, the check line, which is read first: a damaged file is
//! [`ChainSignerError::Unreadable`], never taken for a newer form, and
//! refuses too. This module never deletes a record, and both errors tell
//! the operator not to: without its record the key could sign twice.
//!
//! Form 1 is text, one field per line, closed by a `keccak256` check line,
//! so damage reads as unreadable and never as a lower slot or epoch:
//!
//! ```text
//! 6529 validator chain signer record
//! version 1
//! keyId 0x<64 hex>
//! networkId 0x<64 hex>
//! proposal <highest slot> 0x<proposalDigest signed there> | proposal <slot> none | proposal none
//! vote <highest source> <highest target> 0x<voteDigest signed at that target> | vote <source> <target> none | vote none
//! check 0x<keccak256 of the lines above, each with its newline>
//! ```
//!
//! A part with `none` for its digest is a floor ([`ChainSigner::resume`]):
//! nothing at its slot or target signs, not even a resend.
//!
//! **The attest file** is `<keyId>.<network>.chain.attest`, beside the
//! chain record and under the same lock. It is a file of its own so that
//! the chain record stays form 1, which an older release still reads after
//! a downgrade; that release never opens the attest file. Its form 1
//! ([`ATTEST_FORM`]) keeps the chain record's rules: the version on the
//! second line, the check line last and read first, one encoding only, a
//! damaged file unreadable and a newer form never overwritten. Either
//! refuses every attestation, and leaves proposals and votes as they were:
//!
//! ```text
//! 6529 validator chain attest record
//! version 1
//! keyId 0x<64 hex>
//! networkId 0x<64 hex>
//! floor <round> | floor none
//! attest <day> <round> 0x<agreeRoot> <sourceClass>
//! check 0x<keccak256 of the lines above, each with its newline>
//! ```
//!
//! It has one `attest` line for each day signed in a round above the
//! floor, sorted by round and then day, with `agreeRoot` 0 for ABSTAIN.
//! Nothing at or below the floor signs, not even a resend. Nor does a round
//! two or more below the highest one recorded: proposers include only
//! attestations of the block's own round. Each write raises the floor to
//! two rounds below the highest and drops the lines at or below it, so the
//! file holds two rounds at most, and a round holds at most
//! [`MAX_DAYS_PER_ROUND`] days.
//!
//! Not here: `node.lock`, which decides which process leads (P61 §8.6),
//! and moving a key's records between machines. Both are the engine's.
//! A key whose records didn't come with it, or came from an older copy,
//! gets the start floor ([`ChainSigner::start_floor`]): chain-node's
//! `driver::start_floor` reads the chain to decide, and writes it before
//! the key signs.

use crate::bls::{SecretKey, Signature};
use crate::digests::{
    chain_proposal_digest, chain_randao_digest, chain_rejoin_digest, chain_vote_digest, eth_attest_digest,
    tdh_attest_digest, ChainVote,
};
use crate::durable::{self, ChainLock};
use crate::signer::{SignerError, SignerState};
use crate::{hex, keccak256, B32};
use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, Weak};

const MAGIC: &str = "6529 validator chain signer record";
const EXTENSION: &str = "chain.signer";
const ATTEST_MAGIC: &str = "6529 validator chain attest record";
const ATTEST_EXTENSION: &str = "chain.attest";

/// The record form this release reads and writes.
pub const FORM: u64 = 1;

/// The attest record form this release reads and writes.
pub const ATTEST_FORM: u64 = 1;

/// The most days one key attests in one round. A round's window holds at
/// most 8 pending days, so this bound is never met in use; it keeps a bug
/// from growing the attest file without end.
pub const MAX_DAYS_PER_ROUND: usize = 64;

/// The proposal part of a record: the highest slot signed and the
/// `proposalDigest` signed there; no digest for a floor, which allows
/// nothing at its slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProposalRecord {
    pub slot: u64,
    pub digest: Option<B32>,
}

/// The vote part of a record: the highest source epoch signed, the highest
/// target epoch signed, and the `voteDigest` signed at that target; no
/// digest for a floor, which allows nothing at its target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VoteRecord {
    pub source: u64,
    pub target: u64,
    pub digest: Option<B32>,
}

/// One key's record on one network. Each part is `None` until the key's
/// first proposal or vote there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainRecord {
    pub key_id: B32,
    pub network_id: B32,
    pub proposal: Option<ProposalRecord>,
    pub vote: Option<VoteRecord>,
}

/// One key's attestation of TDH day `day` in `round`, the UTC day of the
/// block that includes it (rule version 5's TDH_ATTEST). `agree_root` is
/// [`crate::digests::tdh_agree_root`], or 32 zero bytes for ABSTAIN.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TdhAttestation {
    pub day: u32,
    pub round: u32,
    pub agree_root: B32,
    pub source_class: u8,
}

impl TdhAttestation {
    /// Whether this is ABSTAIN: `agreeRoot` 0, signed by a node that can't
    /// compute the day.
    pub fn is_abstain(&self) -> bool {
        self.agree_root == [0; 32]
    }

    /// Its `attestDigest` on the network whose NETWORK_ID is `network_id`.
    pub fn digest(&self, network_id: &B32) -> B32 {
        tdh_attest_digest(network_id, self.day, self.round, &self.agree_root, self.source_class)
    }
}

/// One key's attest record on one network: the floor, the round through
/// which nothing attests, and the attestations signed in the rounds above
/// it, sorted by round and then day.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttestRecord {
    pub key_id: B32,
    pub network_id: B32,
    pub floor: Option<u32>,
    pub attestations: Vec<TdhAttestation>,
}

/// What [`ChainSigner::start_floor`] wrote: each record as it is on disk
/// after it, `None` for a part it wasn't asked to floor.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Floored {
    pub chain: Option<ChainRecord>,
    pub attest: Option<AttestRecord>,
}

/// What a record allows for a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Above the record: record it, then sign.
    Advance,
    /// What the record holds at its top, again: write the record again,
    /// durably, then sign.
    Resend,
}

/// Why the record refuses a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// A slot below the highest slot signed.
    SlotBelow { signed: u64, requested: u64 },
    /// The highest slot signed, with another `proposalDigest`.
    OtherProposal { slot: u64 },
    /// A vote whose source epoch is not below its target epoch, and the two
    /// are not both 0 (P61 §8.3 check 3).
    Checkpoints { source: u64, target: u64 },
    /// A source epoch below the highest source signed.
    SourceBelow { signed: u64, requested: u64 },
    /// A target epoch at or below the highest target signed, and not the
    /// same vote at that target.
    TargetNotAbove { signed: u64, requested: u64 },
    /// A round at or below the attest record's floor.
    RoundClosed { floor: u32, requested: u32 },
    /// A round two or more below the highest round the attest record holds.
    RoundBelow { highest: u32, requested: u32 },
    /// A day this key already attested in the round, with another root or
    /// source class, or ABSTAIN after a root.
    OtherAttestation { day: u32, round: u32 },
    /// A new day in a round that already holds [`MAX_DAYS_PER_ROUND`].
    TooManyDays { round: u32 },
    /// A devnet's second root ([`ChainSigner::sign_attest_second_devnet`])
    /// for a (day, round) whose record holds no other root.
    NoFirstRoot { day: u32, round: u32 },
    /// A devnet's second root on a network that isn't a devnet's: the
    /// daily networks' and the chains' this release knows
    /// ([`is_production_network`]).
    NotADevnet,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refusal::SlotBelow { signed, requested } => {
                write!(f, "slot {requested} is below slot {signed}, the highest this key proposed for")
            }
            Refusal::OtherProposal { slot } => write!(f, "this key already proposed another block for slot {slot}"),
            Refusal::Checkpoints { source, target } => {
                write!(f, "a vote's source epoch {source} must be below its target epoch {target}, or both 0")
            }
            Refusal::SourceBelow { signed, requested } => {
                write!(f, "source epoch {requested} is below source epoch {signed}, the highest this key voted from")
            }
            Refusal::TargetNotAbove { signed, requested } => write!(
                f,
                "target epoch {requested} is at or below target epoch {signed}, the highest this key voted for, \
                 and not the same vote"
            ),
            Refusal::RoundClosed { floor, requested } => {
                write!(
                    f,
                    "round {requested} is at or below round {floor}, through which this key's attestations are closed"
                )
            }
            Refusal::RoundBelow { highest, requested } => {
                write!(f, "round {requested} is two or more below round {highest}, the highest this key attested in")
            }
            Refusal::OtherAttestation { day, round } => {
                write!(f, "this key already signed another attestation of day {day} in round {round}")
            }
            Refusal::NotADevnet => f.write_str("a second root signs on a devnet's network only"),
            Refusal::NoFirstRoot { day, round } => write!(
                f,
                "a devnet's second root for day {day} in round {round} needs a first root recorded there, another one"
            ),
            Refusal::TooManyDays { round } => {
                write!(
                    f,
                    "this key already attested {MAX_DAYS_PER_ROUND} days in round {round}, the most a round holds"
                )
            }
        }
    }
}

/// Why a signature was refused. Nothing was signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ChainSignerError {
    /// The record refuses the request.
    Refused(Refusal),
    /// The record file is of a form this release does not know, written by
    /// a newer release. It is left as it is.
    UnknownForm { version: u64 },
    /// A previously observed record is absent during a locked operation.
    Missing { record: &'static str },
    /// The record file, or the key's stop file, exists but cannot be read,
    /// does not check, or is another key's or network's.
    Unreadable(String),
    /// The key was seen signing on another machine
    /// ([`crate::signer::SignerState::stop`]); `seen_cycle` is the highest
    /// daily cycle it was seen to sign.
    Stopped { seen_cycle: u32 },
    /// Opening, locking, writing or flushing failed.
    Io(String),
}

impl fmt::Display for ChainSignerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChainSignerError::Refused(r) => write!(f, "refused: {r}"),
            ChainSignerError::Missing { record } => {
                write!(f, "the {record} record is missing. Signing paused. Check the signer folder")
            }
            ChainSignerError::UnknownForm { version } => write!(
                f,
                "the chain signer record is of form {version}, which this release does not know: a newer \
                 release wrote it, so this one signs nothing. Update the validator; do not delete the file, \
                 or the key could sign twice"
            ),
            ChainSignerError::Unreadable(s) => write!(
                f,
                "chain signer record unreadable ({s}), so the key signs nothing on this network. Do not \
                 delete the file, or the key could sign twice"
            ),
            ChainSignerError::Stopped { seen_cycle } => {
                write!(f, "stopped: the key was seen signing cycle {seen_cycle} on another machine")
            }
            ChainSignerError::Io(s) => write!(f, "chain signer record write failed: {s}"),
        }
    }
}

impl std::error::Error for ChainSignerError {}

fn io_err(e: std::io::Error) -> ChainSignerError {
    ChainSignerError::Io(e.to_string())
}

/// The first block chain's NETWORK_ID (P61 1.1, `6529-chain-1`), as
/// chain-tx's `ids::NETWORK_ID_CHAIN_1` has it; a test checks the two.
const NETWORK_ID_CHAIN_1: B32 = [
    0xf2, 0xda, 0x16, 0x73, 0x2d, 0x8b, 0x18, 0x07, 0xcf, 0x34, 0x15, 0x22, 0x82, 0x4d, 0x99, 0x42, 0xbe, 0x9c, 0x3d,
    0x21, 0xde, 0xf6, 0x6a, 0xc1, 0xee, 0x79, 0x61, 0x01, 0x91, 0xc7, 0xde, 0xdf,
];

/// Whether `network_id` is a network this release runs for real: the
/// daily networks `6529-validator-1` and `-2` (the chain runs on the
/// second's NETWORK_ID today) and the first block chain's. A devnet's
/// second root ([`ChainSigner::sign_attest_second_devnet`]) never signs
/// on one of them, whatever asks.
pub fn is_production_network(network_id: &B32) -> bool {
    *network_id == crate::provisional::network_id()
        || *network_id == crate::provisional::network_id_2()
        || *network_id == NETWORK_ID_CHAIN_1
}

/// The proposal rule on a record's proposal part, without I/O. No record
/// allows any proposal; a floor allows nothing at its slot.
pub fn decide_proposal(record: Option<&ProposalRecord>, slot: u64, digest: &B32) -> Result<Decision, Refusal> {
    let Some(r) = record else { return Ok(Decision::Advance) };
    if slot > r.slot {
        Ok(Decision::Advance)
    } else if slot < r.slot {
        Err(Refusal::SlotBelow { signed: r.slot, requested: slot })
    } else if r.digest == Some(*digest) {
        Ok(Decision::Resend)
    } else {
        Err(Refusal::OtherProposal { slot })
    }
}

/// P61 §8.3 check 3 on a vote's own checkpoints: its source epoch is below
/// its target epoch, or both are 0. It needs no record, so
/// [`ChainSigner::sign_vote`] makes it before it reads the folder.
pub fn check_checkpoints(source: u64, target: u64) -> Result<(), Refusal> {
    if source < target || (source == 0 && target == 0) {
        Ok(())
    } else {
        Err(Refusal::Checkpoints { source, target })
    }
}

/// The vote rule on a record's vote part, without I/O: the vote's own
/// checkpoints first ([`check_checkpoints`]), then the highest source, then
/// the highest target. No record allows any vote whose checkpoints pass; a
/// floor allows nothing at its target.
pub fn decide_vote(record: Option<&VoteRecord>, source: u64, target: u64, digest: &B32) -> Result<Decision, Refusal> {
    check_checkpoints(source, target)?;
    let Some(r) = record else { return Ok(Decision::Advance) };
    if source < r.source {
        Err(Refusal::SourceBelow { signed: r.source, requested: source })
    } else if target > r.target {
        Ok(Decision::Advance)
    } else if target == r.target && r.digest == Some(*digest) {
        Ok(Decision::Resend)
    } else {
        Err(Refusal::TargetNotAbove { signed: r.target, requested: target })
    }
}

/// The attestation rule on a key's attest record, without I/O (rule
/// version 5: one root per key per day and round). A round at or below the
/// floor is refused, and so is a round two or more below the highest round
/// recorded. Then the day's attestation in that round decides: none allows
/// the request, unless the round already holds [`MAX_DAYS_PER_ROUND`] days;
/// the same attestation is a resend; a root over an ABSTAIN is allowed, and
/// the root replaces it; anything else is refused, ABSTAIN after a root
/// too.
pub fn decide_attest(record: &AttestRecord, a: &TdhAttestation) -> Result<Decision, Refusal> {
    if let Some(floor) = record.floor.filter(|f| a.round <= *f) {
        return Err(Refusal::RoundClosed { floor, requested: a.round });
    }
    if let Some(highest) = record.highest_round().filter(|h| u64::from(a.round) + 2 <= u64::from(*h)) {
        return Err(Refusal::RoundBelow { highest, requested: a.round });
    }
    match record.get(a.day, a.round) {
        None if record.days_in(a.round) >= MAX_DAYS_PER_ROUND => Err(Refusal::TooManyDays { round: a.round }),
        None => Ok(Decision::Advance),
        Some(signed) if signed == a => Ok(Decision::Resend),
        Some(signed) if signed.is_abstain() && !a.is_abstain() => Ok(Decision::Advance),
        Some(_) => Err(Refusal::OtherAttestation { day: a.day, round: a.round }),
    }
}

impl AttestRecord {
    /// A record with no floor and no attestation: what a key with no attest
    /// file has.
    pub fn empty(key_id: B32, network_id: B32) -> Self {
        AttestRecord { key_id, network_id, floor: None, attestations: Vec::new() }
    }

    /// The highest round of the attestations recorded; `None` with none.
    pub fn highest_round(&self) -> Option<u32> {
        self.attestations.iter().map(|a| a.round).max()
    }

    /// The attestation recorded for `day` in `round`.
    pub fn get(&self, day: u32, round: u32) -> Option<&TdhAttestation> {
        self.attestations.iter().find(|a| a.day == day && a.round == round)
    }

    /// How many days are recorded in `round`.
    pub fn days_in(&self, round: u32) -> usize {
        self.attestations.iter().filter(|a| a.round == round).count()
    }

    /// The record closed through `round`: its floor raised to `round`, unless
    /// it is there already, and the attestations at or below the floor
    /// dropped. Nothing at or below it signs again, not even the same
    /// attestation; what is above it stays, roots too.
    pub fn floored(&self, round: u32) -> AttestRecord {
        let floor = self.floor.map_or(round, |f| f.max(round));
        let attestations = self.attestations.iter().filter(|a| a.round > floor).copied().collect();
        AttestRecord { floor: Some(floor), attestations, ..*self }
    }

    /// The record a request writes once [`decide_attest`] allows it: on an
    /// advance, `a` added, in place of an ABSTAIN of its day and round.
    /// Then the floor is raised to two rounds below the highest round
    /// recorded, when there is one, so the record holds two rounds at most.
    pub fn signed(&self, a: &TdhAttestation, decision: Decision) -> AttestRecord {
        let mut rec = self.clone();
        if decision == Decision::Advance {
            rec.attestations.retain(|e| (e.day, e.round) != (a.day, a.round));
            rec.attestations.push(*a);
            rec.attestations.sort_by_key(|e| (e.round, e.day));
        }
        match rec.highest_round() {
            Some(top) if top >= 2 => rec.floored(top - 2),
            _ => rec,
        }
    }

    /// The file's bytes, form 1, the attestations sorted by round and then
    /// day.
    pub fn encode(&self) -> String {
        let floor = self.floor.map_or("none".to_string(), |f| f.to_string());
        let mut body = format!(
            "{ATTEST_MAGIC}\nversion {ATTEST_FORM}\nkeyId {}\nnetworkId {}\nfloor {floor}\n",
            hex::encode0x(&self.key_id),
            hex::encode0x(&self.network_id)
        );
        let mut sorted: Vec<&TdhAttestation> = self.attestations.iter().collect();
        sorted.sort_by_key(|a| (a.round, a.day));
        for a in sorted {
            body.push_str(&format!(
                "attest {} {} {} {}\n",
                a.day,
                a.round,
                hex::encode0x(&a.agree_root),
                a.source_class
            ));
        }
        format!("{}check {}\n", body, hex::encode0x(&keccak256(body.as_bytes())))
    }

    /// Parse and check the file's bytes as [`ChainRecord::decode`] does: the
    /// check line first, then the form, then the exact form 1. The
    /// attestations must be in order, each day once in its round, above the
    /// floor, and no round over [`MAX_DAYS_PER_ROUND`] days; anything else is
    /// unreadable.
    pub fn decode(text: &str) -> Result<Self, ChainSignerError> {
        let bad = |s: &str| ChainSignerError::Unreadable(s.into());
        let lines = checked_lines(text, ATTEST_MAGIC, ATTEST_FORM, "not a chain attest record")?;
        if lines.len() < 5 {
            return Err(bad("not a form 1 attest record"));
        }
        let b32 = |s: &str| hex::decode_fixed::<32>(s).map_err(|e| bad(&e));
        let num = |s: &str, name: &str| s.parse::<u32>().map_err(|_| bad(name));
        let key_id = b32(&field(lines[2], "keyId")?)?;
        let network_id = b32(&field(lines[3], "networkId")?)?;
        let floor = match field(lines[4], "floor")?.as_str() {
            "none" => None,
            f => Some(num(f, "floor")?),
        };
        let mut attestations = Vec::with_capacity(lines.len() - 5);
        for line in &lines[5..] {
            let a = field(line, "attest")?;
            let a = match a.split(' ').collect::<Vec<_>>()[..] {
                [day, round, root, class] => TdhAttestation {
                    day: num(day, "attest day")?,
                    round: num(round, "attest round")?,
                    agree_root: b32(root)?,
                    source_class: class.parse::<u8>().map_err(|_| bad("attest source class"))?,
                },
                _ => return Err(bad("attest")),
            };
            attestations.push(a);
        }
        if attestations.windows(2).any(|w| (w[0].round, w[0].day) >= (w[1].round, w[1].day)) {
            return Err(bad("attestations out of order, or a day twice in a round"));
        }
        if let (Some(floor), Some(first)) = (floor, attestations.first()) {
            if first.round <= floor {
                return Err(bad("an attestation at or below the floor"));
            }
        }
        // Sorted, so a round's days are one run.
        let mut run = (None, 0);
        for a in &attestations {
            run = if run.0 == Some(a.round) { (run.0, run.1 + 1) } else { (Some(a.round), 1) };
            if run.1 > MAX_DAYS_PER_ROUND {
                return Err(bad("more days in a round than a round holds"));
            }
        }
        let rec = AttestRecord { key_id, network_id, floor, attestations };
        // Exactly one encoding: what was read must be what would be written.
        if rec.encode() != text {
            return Err(bad("non-canonical chain attest record"));
        }
        Ok(rec)
    }
}

/// The value of the line `<name> <value>`.
fn field(line: &str, name: &str) -> Result<String, ChainSignerError> {
    line.strip_prefix(name)
        .and_then(|r| r.strip_prefix(' '))
        .map(str::to_string)
        .ok_or_else(|| ChainSignerError::Unreadable(format!("expected {name}")))
}

/// The lines of a record file, without its check line, once they check and
/// name `magic` and `form`. The check line comes first, the last line of
/// every form: a file it does not match is unreadable, however its version
/// line reads. Then the form: a checked file whose first two lines name
/// another version is [`ChainSignerError::UnknownForm`], whatever else it
/// holds. A file that does not end in a line, or whose first line is not
/// `magic`, is unreadable as `not_this`.
fn checked_lines<'a>(text: &'a str, magic: &str, form: u64, not_this: &str) -> Result<Vec<&'a str>, ChainSignerError> {
    let bad = |s: &str| ChainSignerError::Unreadable(s.into());
    let mut lines: Vec<&str> = text.split_terminator('\n').collect();
    let Some(&last) = lines.last().filter(|_| text.ends_with('\n')) else {
        return Err(bad(not_this));
    };
    let check = hex::decode_fixed::<32>(&field(last, "check")?).map_err(|e| bad(&e))?;
    if check != keccak256(&text.as_bytes()[..text.len() - last.len() - 1]) {
        return Err(bad("check line does not match"));
    }
    if lines.first() != Some(&magic) {
        return Err(bad(not_this));
    }
    let version = lines.get(1).and_then(|l| l.strip_prefix("version ")).ok_or_else(|| bad("no version"))?;
    let version: u64 = version.parse().map_err(|_| bad("version"))?;
    if version != form {
        return Err(ChainSignerError::UnknownForm { version });
    }
    lines.pop();
    Ok(lines)
}

impl ChainRecord {
    /// A record with neither part: what a key with no record file has.
    pub fn empty(key_id: B32, network_id: B32) -> Self {
        ChainRecord { key_id, network_id, proposal: None, vote: None }
    }

    /// The file's bytes, form 1.
    pub fn encode(&self) -> String {
        let digest = |d: &Option<B32>| d.as_ref().map_or("none".to_string(), |d| hex::encode0x(d));
        let proposal = match &self.proposal {
            Some(p) => format!("{} {}", p.slot, digest(&p.digest)),
            None => "none".into(),
        };
        let vote = match &self.vote {
            Some(v) => format!("{} {} {}", v.source, v.target, digest(&v.digest)),
            None => "none".into(),
        };
        let body = format!(
            "{MAGIC}\nversion {FORM}\nkeyId {}\nnetworkId {}\nproposal {proposal}\nvote {vote}\n",
            hex::encode0x(&self.key_id),
            hex::encode0x(&self.network_id)
        );
        format!("{}check {}\n", body, hex::encode0x(&keccak256(body.as_bytes())))
    }

    /// Parse and check the file's bytes. The check line comes first, the
    /// last line of every form: a file it does not match is unreadable,
    /// however its version line reads. Then the form: a checked file whose
    /// first two lines name another version is
    /// [`ChainSignerError::UnknownForm`], whatever else it holds. Anything
    /// but the exact form 1 is unreadable.
    pub fn decode(text: &str) -> Result<Self, ChainSignerError> {
        let bad = |s: &str| ChainSignerError::Unreadable(s.into());
        let lines = checked_lines(text, MAGIC, FORM, "not a chain signer record")?;
        if lines.len() != 6 {
            return Err(bad("not a form 1 record"));
        }
        let b32 = |s: &str| hex::decode_fixed::<32>(s).map_err(|e| bad(&e));
        let digest = |s: &str| if s == "none" { Ok(None) } else { b32(s).map(Some) };
        let num = |s: &str, name: &str| s.parse::<u64>().map_err(|_| bad(name));
        let key_id = b32(&field(lines[2], "keyId")?)?;
        let network_id = b32(&field(lines[3], "networkId")?)?;
        let p = field(lines[4], "proposal")?;
        let proposal = match p.split(' ').collect::<Vec<_>>()[..] {
            ["none"] => None,
            [slot, d] => Some(ProposalRecord { slot: num(slot, "proposal slot")?, digest: digest(d)? }),
            _ => return Err(bad("proposal")),
        };
        let v = field(lines[5], "vote")?;
        let vote = match v.split(' ').collect::<Vec<_>>()[..] {
            ["none"] => None,
            [source, target, d] => Some(VoteRecord {
                source: num(source, "vote source")?,
                target: num(target, "vote target")?,
                digest: digest(d)?,
            }),
            _ => return Err(bad("vote")),
        };
        let rec = ChainRecord { key_id, network_id, proposal, vote };
        // Exactly one encoding: what was read must be what would be written.
        if rec.encode() != text {
            return Err(bad("non-canonical chain signer record"));
        }
        Ok(rec)
    }
}

/// The floor of a resume ([`ChainSigner::resume`]), without I/O: `rec`
/// raised so that it allows no proposal at or below `slot`, no vote with a
/// target at or below `epoch`, and no vote with a source below `epoch - 1`
/// (0 at epoch 0). A vote that passes check 3 has its source below its
/// target, so a vote the other machine signed with a target at or below
/// `epoch` has its source at or below `epoch - 1`, and no later vote with a
/// source at or above that surrounds it. What `rec` already holds above the
/// floor stays, its digests too; nothing is lowered. A proposal at `slot`
/// itself, or a vote at target `epoch` itself, loses its digest: the other
/// machine may have signed another there, so not even the same message
/// signs again (the Lean model's floor, resume_no_double_proposal and
/// resume_no_conflict).
pub fn floor(rec: &ChainRecord, slot: u64, epoch: u64) -> ChainRecord {
    floor_from(rec, &ChainFloor::at(slot, epoch))
}

/// The chain part of a floor: no proposal at or below `slot`, no vote with
/// a target at or below `epoch`, and no vote with a source below `source`.
/// A resume's ([`ChainFloor::at`]) has `source` `epoch - 1`. The start
/// floor's ([`ChainSigner::start_floor`]) has it 0 on a chain that has
/// justified nothing past genesis, as its node reads it once caught up:
/// every vote there has source 0, so a later vote with source 0 surrounds
/// none of them, and the target part still refuses a second vote at any
/// target up to `epoch`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainFloor {
    pub slot: u64,
    pub epoch: u64,
    pub source: u64,
}

impl ChainFloor {
    /// The floor of `slot` and `epoch` with the source part `epoch - 1`
    /// (0 at epoch 0): [`floor`]'s.
    pub fn at(slot: u64, epoch: u64) -> ChainFloor {
        ChainFloor { slot, epoch, source: epoch.saturating_sub(1) }
    }
}

/// [`floor`] with the source part `f.source`: `rec` raised so that it
/// allows no proposal at or below `f.slot`, no vote with a target at or
/// below `f.epoch`, and no vote with a source below `f.source`. Nothing is
/// lowered, the record's own source included; a proposal at `f.slot` or a
/// vote at target `f.epoch` loses its digest, as [`floor`]'s does.
pub fn floor_from(rec: &ChainRecord, f: &ChainFloor) -> ChainRecord {
    let (slot, epoch, source) = (f.slot, f.epoch, f.source);
    let proposal = match rec.proposal {
        Some(p) if p.slot > slot => p,
        _ => ProposalRecord { slot, digest: None },
    };
    let vote = match rec.vote {
        Some(v) if v.target > epoch => VoteRecord { source: v.source.max(source), ..v },
        Some(v) => VoteRecord { source: v.source.max(source), target: epoch, digest: None },
        None => VoteRecord { source, target: epoch, digest: None },
    };
    ChainRecord { proposal: Some(proposal), vote: Some(vote), ..*rec }
}

/// The chain signer records of `key_id` in `dir`: every
/// `<keyId>.<...>.chain.signer` there, whatever network it names. Never an
/// attest record.
pub(crate) fn record_paths(dir: &Path, key_id: &B32) -> std::io::Result<Vec<PathBuf>> {
    key_files(dir, key_id, EXTENSION)
}

/// The attest records of `key_id` in `dir`: every
/// `<keyId>.<...>.chain.attest` there, whatever network it names.
pub(crate) fn attest_paths(dir: &Path, key_id: &B32) -> std::io::Result<Vec<PathBuf>> {
    key_files(dir, key_id, ATTEST_EXTENSION)
}

/// Every `<keyId>.<...>.<extension>` of `key_id` in `dir`, sorted.
fn key_files(dir: &Path, key_id: &B32, extension: &str) -> std::io::Result<Vec<PathBuf>> {
    let prefix = format!("{}.", hex::encode(key_id));
    let suffix = format!(".{extension}");
    let mut out = Vec::new();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name();
        // Every record name is ASCII; anything else is not a record.
        let Some(name) = name.to_str() else { continue };
        if name.len() > prefix.len() + suffix.len() && name.starts_with(&prefix) && name.ends_with(&suffix) {
            out.push(e.path());
        }
    }
    out.sort();
    Ok(out)
}

/// The record file of `key_id` on `network_id` in `dir`.
fn record_path(dir: &Path, key_id: &B32, network_id: &B32) -> PathBuf {
    dir.join(format!("{}.{}.{}", hex::encode(key_id), hex::encode(&network_id[..8]), EXTENSION))
}

/// The attest record file of `key_id` on `network_id` in `dir`.
fn attest_path(dir: &Path, key_id: &B32, network_id: &B32) -> PathBuf {
    dir.join(format!("{}.{}.{}", hex::encode(key_id), hex::encode(&network_id[..8]), ATTEST_EXTENSION))
}

/// An unreadable attest record, named as the attest record, so the error
/// isn't taken for the chain record's.
fn attest_unreadable(e: ChainSignerError) -> ChainSignerError {
    match e {
        ChainSignerError::Unreadable(s) => ChainSignerError::Unreadable(format!("the attest record: {s}")),
        e => e,
    }
}

/// Observations for one folder and key, separated by the full network ID.
/// A signer may be opened more than once. Share the observations until the
/// last handle closes, then startup protection applies again.
#[derive(Debug, Default)]
struct HighWater {
    chain: BTreeMap<B32, ChainRecord>,
    attest: BTreeMap<B32, AttestRecord>,
}

impl HighWater {
    fn shared(dir: &Path, key_id: &B32) -> Result<Arc<Mutex<Self>>, ChainSignerError> {
        static LIVE: Mutex<BTreeMap<PathBuf, Weak<Mutex<HighWater>>>> = Mutex::new(BTreeMap::new());
        let path = durable::chain_lock_path(&dir.canonicalize().map_err(io_err)?, key_id);
        let mut live = LIVE.lock().map_err(|_| ChainSignerError::Io("signer registry unavailable".into()))?;
        live.retain(|_, w| w.strong_count() > 0);
        if let Some(marks) = live.get(&path).and_then(Weak::upgrade) {
            return Ok(marks);
        }
        let marks = Arc::new(Mutex::new(Self::default()));
        live.insert(path, Arc::downgrade(&marks));
        Ok(marks)
    }

    fn observe_chain(&mut self, rec: &ChainRecord) -> Result<(), ChainSignerError> {
        if let Some(old) = self.chain.get(&rec.network_id) {
            // At equal height a floor may close a digest, never reopen it.
            let proposal_ok = old.proposal.is_none_or(|p| {
                rec.proposal.is_some_and(|n| {
                    n.slot > p.slot || (n.slot == p.slot && (n.digest.is_none() || n.digest == p.digest))
                })
            });
            let vote_ok = old.vote.is_none_or(|v| {
                rec.vote.is_some_and(|n| {
                    n.source >= v.source
                        && (n.target > v.target
                            || (n.target == v.target && (n.digest.is_none() || n.digest == v.digest)))
                })
            });
            if !proposal_ok || !vote_ok {
                return Err(ChainSignerError::Unreadable("the chain record went backwards or changed".into()));
            }
        }
        self.chain.insert(rec.network_id, *rec);
        Ok(())
    }

    fn observe_attest(&mut self, rec: &AttestRecord) -> Result<(), ChainSignerError> {
        if let Some(old) = self.attest.get(&rec.network_id) {
            // A raised floor retires old entries. Above it every entry
            // remains, except that one root may replace an abstention.
            let retained = |a: &TdhAttestation| {
                rec.floor.is_some_and(|f| f >= a.round)
                    || rec.get(a.day, a.round).is_some_and(|n| n == a || (a.is_abstain() && !n.is_abstain()))
            };
            if rec.floor < old.floor || !old.attestations.iter().all(retained) {
                return Err(ChainSignerError::Unreadable("the attest record went backwards or changed".into()));
            }
        }
        self.attest.insert(rec.network_id, rec.clone());
        Ok(())
    }
}

/// One validator key's signer for one network: its proposals, votes, RANDAO
/// reveals, rejoins and TDH attestations, each under the key's lock, with
/// the record on disk before a proposal, vote or attestation signature
/// leaves this module.
#[derive(Debug)]
pub struct ChainSigner {
    dir: PathBuf,
    sk: SecretKey,
    key_id: B32,
    network_id: B32,
    /// The folder's daily signer state, read only for the key's stop file.
    daily: SignerState,
    high_water: Arc<Mutex<HighWater>>,
}

impl ChainSigner {
    /// The signer of `sk` on the network whose NETWORK_ID is `network_id`,
    /// with its record in `dir`, the data folder's `signer/` directory,
    /// which must exist.
    pub fn open(dir: impl Into<PathBuf>, sk: SecretKey, network_id: B32) -> Result<Self, ChainSignerError> {
        let dir = dir.into();
        let daily = SignerState::open(&dir, network_id).map_err(|e| ChainSignerError::Io(e.to_string()))?;
        let key_id = sk.public_key().key_id();
        let high_water = HighWater::shared(&dir, &key_id)?;
        let signer = ChainSigner { dir, sk, key_id, network_id, daily, high_water };
        // Remember existing valid records before the first duty. A bad
        // file still reports its error on its own path only, as before.
        let _ = signer.load();
        let _ = signer.load_attest();
        Ok(signer)
    }

    fn marks(&self) -> Result<MutexGuard<'_, HighWater>, ChainSignerError> {
        self.high_water.lock().map_err(|_| ChainSignerError::Io("signer history unavailable".into()))
    }

    pub fn key_id(&self) -> &B32 {
        &self.key_id
    }

    pub fn network_id(&self) -> &B32 {
        &self.network_id
    }

    /// The record file, `<keyId>.<first 8 bytes of NETWORK_ID>.chain.signer`.
    pub fn path(&self) -> PathBuf {
        record_path(&self.dir, &self.key_id, &self.network_id)
    }

    /// The attest record file,
    /// `<keyId>.<first 8 bytes of NETWORK_ID>.chain.attest`.
    pub fn attest_path(&self) -> PathBuf {
        attest_path(&self.dir, &self.key_id, &self.network_id)
    }

    /// The key's chain lock file, `<keyId>.chain.lock`: its chain records'
    /// of every network, never the daily records' (`<keyId>.lock`).
    pub fn lock_path(&self) -> PathBuf {
        durable::chain_lock_path(&self.dir, &self.key_id)
    }

    /// The record on disk; `None` when there is no record file. Records are
    /// replaced by an atomic rename, so a read without the lock sees one
    /// whole record; every decision to sign reads it under the lock.
    pub fn load(&self) -> Result<Option<ChainRecord>, ChainSignerError> {
        let text = match fs::read_to_string(self.path()) {
            Ok(t) => t,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(ChainSignerError::Unreadable(e.to_string())),
        };
        let rec = ChainRecord::decode(&text)?;
        if rec.key_id != self.key_id {
            return Err(ChainSignerError::Unreadable("keyId does not match the file name".into()));
        }
        if rec.network_id != self.network_id {
            return Err(ChainSignerError::Unreadable(format!(
                "the record is for network {}, not {}",
                hex::encode0x(&rec.network_id),
                hex::encode0x(&self.network_id)
            )));
        }
        self.marks()?.observe_chain(&rec)?;
        Ok(Some(rec))
    }

    /// The attest record on disk; `None` when there is no attest file. Like
    /// [`ChainSigner::load`], a read without the lock sees one whole
    /// record, and every decision to sign reads it under the lock.
    pub fn load_attest(&self) -> Result<Option<AttestRecord>, ChainSignerError> {
        let text = match fs::read_to_string(self.attest_path()) {
            Ok(t) => t,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(attest_unreadable(ChainSignerError::Unreadable(e.to_string()))),
        };
        let rec = AttestRecord::decode(&text).map_err(attest_unreadable)?;
        if rec.key_id != self.key_id {
            return Err(attest_unreadable(ChainSignerError::Unreadable("keyId does not match the file name".into())));
        }
        if rec.network_id != self.network_id {
            return Err(attest_unreadable(ChainSignerError::Unreadable(format!(
                "the record is for network {}, not {}",
                hex::encode0x(&rec.network_id),
                hex::encode0x(&self.network_id)
            ))));
        }
        self.marks()?.observe_attest(&rec)?;
        Ok(Some(rec))
    }

    /// Sign the proposal of the block `block_root` for `slot` (P61 §2.3):
    /// compute `proposalDigest` under this signer's network, check it
    /// against the record under the key's lock, and put the record on disk
    /// durably before signing.
    pub fn sign_proposal(&self, slot: u64, block_root: &B32) -> Result<Signature, ChainSignerError> {
        let digest = chain_proposal_digest(&self.network_id, slot, block_root);
        let lock = self.lock()?;
        let read = self.read_locked(&lock)?;
        let write = match decide_proposal(read.proposal.as_ref(), slot, &digest).map_err(ChainSignerError::Refused)? {
            Decision::Advance => ChainRecord { proposal: Some(ProposalRecord { slot, digest: Some(digest) }), ..read },
            Decision::Resend => read,
        };
        self.write(&lock, &write)?;
        let sig = self.sk.sign_digest(&digest);
        drop(lock);
        Ok(sig)
    }

    /// Sign the chain vote `vote` (P61 §8.3): refuse it if its checkpoints
    /// fail check 3, before anything is read; else compute `voteDigest`
    /// under this signer's network, check it against the record under the
    /// key's lock, and put the record on disk durably before signing.
    pub fn sign_vote(&self, vote: &ChainVote) -> Result<Signature, ChainSignerError> {
        let (source, target) = (vote.source.epoch, vote.target.epoch);
        check_checkpoints(source, target).map_err(ChainSignerError::Refused)?;
        let digest = chain_vote_digest(&self.network_id, vote);
        let lock = self.lock()?;
        let read = self.read_locked(&lock)?;
        let write = match decide_vote(read.vote.as_ref(), source, target, &digest).map_err(ChainSignerError::Refused)? {
            Decision::Advance => {
                ChainRecord { vote: Some(VoteRecord { source, target, digest: Some(digest) }), ..read }
            }
            Decision::Resend => read,
        };
        self.write(&lock, &write)?;
        let sig = self.sk.sign_digest(&digest);
        drop(lock);
        Ok(sig)
    }

    /// Sign the RANDAO reveal for `epoch` (P61 §2.3): `randaoDigest(epoch)`
    /// under this signer's network. A reveal is deterministic, one per key
    /// and epoch, so it reads and writes no record and signs whatever the
    /// record holds. It runs under the key's lock all the same, and refuses
    /// while the key is stopped.
    pub fn sign_randao(&self, epoch: u64) -> Result<Signature, ChainSignerError> {
        let digest = chain_randao_digest(&self.network_id, epoch);
        let lock = self.lock()?;
        self.check_not_stopped(&lock)?;
        let sig = self.sk.sign_digest(&digest);
        drop(lock);
        Ok(sig)
    }

    /// Sign this key's rejoin of `account` on `day` (P61 8.1, rule version
    /// 2's AUTH kind 3): `rejoinDigest(account, day)` under this signer's
    /// network, by the vote's DST. Like a reveal it reads and writes no
    /// record: its tag keeps it apart from every proposal and vote, so it
    /// can never be a second one, and one signature a day and account is
    /// all a rejoin takes. It runs under the key's lock all the same, and
    /// refuses while the key is stopped.
    pub fn sign_rejoin(&self, account: &B32, day: u32) -> Result<Signature, ChainSignerError> {
        let digest = chain_rejoin_digest(&self.network_id, account, day);
        let lock = self.lock()?;
        self.check_not_stopped(&lock)?;
        let sig = self.sk.sign_digest(&digest);
        drop(lock);
        Ok(sig)
    }

    /// Sign this key's attestation of a finalized Ethereum block (rule
    /// version 13's ETH_HEAD_ATTEST): `ethAttestDigest(chainId, round,
    /// attestRoot, sourceClass)` under this signer's network, by the vote's
    /// DST. Like a rejoin it reads and writes no record: two roots of one
    /// key for one (number, round) are no 8.5 incident, and the chain
    /// counts a key once a (number, round) whichever root it signed, so the
    /// node's duty keeps its one root a (number, round) in memory. It runs
    /// under the key's lock all the same, and refuses while the key is
    /// stopped.
    pub fn sign_eth_head(
        &self,
        chain_id: u64,
        round: u32,
        attest_root: &B32,
        source_class: u8,
    ) -> Result<Signature, ChainSignerError> {
        let digest = eth_attest_digest(&self.network_id, chain_id, round, attest_root, source_class);
        let lock = self.lock()?;
        self.check_not_stopped(&lock)?;
        let sig = self.sk.sign_digest(&digest);
        drop(lock);
        Ok(sig)
    }

    /// Sign the TDH attestation `a` (rule version 5's TDH_ATTEST): compute
    /// `attestDigest` under this signer's network, check `a` against the
    /// key's attest record under the key's lock ([`decide_attest`]), and
    /// put the record on disk durably before signing. A resend writes the
    /// record again too, as a vote's does.
    pub fn sign_attest(&self, a: &TdhAttestation) -> Result<Signature, ChainSignerError> {
        let digest = a.digest(&self.network_id);
        let lock = self.lock()?;
        let read = self.read_attest_locked(&lock)?;
        let decision = decide_attest(&read, a).map_err(ChainSignerError::Refused)?;
        self.write_attest(&lock, &read.signed(a, decision))?;
        let sig = self.sk.sign_digest(&digest);
        drop(lock);
        Ok(sig)
    }

    /// A devnet's equivocation case only (chain-node's `devnet_knobs`,
    /// `attest-twice`): `a`, a second root for a (day, round) whose record
    /// holds another root, signed past the one-root rule and recorded
    /// nowhere, so a devnet can show the network refusing it. It refuses
    /// ABSTAIN, a (day, round) whose record holds no root or `a`'s own, and
    /// any request while the key is stopped; it never writes the record.
    /// The node's ring calls it only for a day a devnet's knob names, and
    /// the knobs are installed only on a devnet whose NETWORK_ID is not
    /// mainnet's: no other path reaches it.
    pub fn sign_attest_second_devnet(&self, a: &TdhAttestation) -> Result<Signature, ChainSignerError> {
        if is_production_network(&self.network_id) {
            return Err(ChainSignerError::Refused(Refusal::NotADevnet));
        }
        let digest = a.digest(&self.network_id);
        let lock = self.lock()?;
        let read = self.read_attest_locked(&lock)?;
        let first = read.get(a.day, a.round).filter(|f| !f.is_abstain() && f.agree_root != a.agree_root);
        if a.is_abstain() || first.is_none() {
            return Err(ChainSignerError::Refused(Refusal::NoFirstRoot { day: a.day, round: a.round }));
        }
        let sig = self.sk.sign_digest(&digest);
        drop(lock);
        Ok(sig)
    }

    /// The holder's resume of a key stopped as seen signing elsewhere, from
    /// this network, with `daily` the daily signer state of the chain the
    /// node runs, in this folder. `slot` and `epoch` are the current ones
    /// on this network's clock, or later ones for a margin.
    ///
    /// Under both of the key's locks, the daily one first (no other holder
    /// takes both, so the order can't deadlock), and in this order:
    /// 1. this network's record is raised to [`floor`]`(slot, epoch)`, and
    ///    the key's record of every other network is closed,
    ///    [`floor`]`(u64::MAX, u64::MAX)`, so it signs nothing more there.
    ///    This network's attest record is closed through the highest round
    ///    it holds, and the key's attest record of every other network
    ///    through the last round, `u32::MAX` ([`AttestRecord::floored`]).
    ///    Each is written durably, also when it is already there: an earlier
    ///    resume's write may be in the operating system's cache only. A
    ///    record that does not read, or is of a newer form, stops the resume
    ///    before anything is written;
    /// 2. the daily resume raises the daily record and removes the stop
    ///    file.
    ///
    /// A failure or a crash before the stop file goes leaves the key
    /// stopped, and a second resume finishes. Returns the daily resume's
    /// cycle; `None`, and nothing changed, when the key is not stopped.
    ///
    /// The other machine may have attested in a round above the highest
    /// one this record holds, so a caller that knows the current round uses
    /// [`ChainSigner::resume_round`] instead.
    pub fn resume(&self, daily: &SignerState, slot: u64, epoch: u64) -> Result<Option<u32>, ChainSignerError> {
        self.resume_at(daily, slot, epoch, None)
    }

    /// [`ChainSigner::resume`], with this network's attest record closed
    /// through `round` as well: the current round, the UTC day of `slot`,
    /// or a later one for a margin. Nothing at or below it attests again,
    /// not even the same attestation, since the other machine may have
    /// signed another root there. The floor is written even when the key
    /// has no attest file yet, so that it holds.
    pub fn resume_round(
        &self,
        daily: &SignerState,
        slot: u64,
        epoch: u64,
        round: u32,
    ) -> Result<Option<u32>, ChainSignerError> {
        self.resume_at(daily, slot, epoch, Some(round))
    }

    /// The start floor: what the node writes for this key before it signs
    /// anything on this network, when its record here is missing or older
    /// than what the chain shows the key signed (the node's rule, P61 8.6;
    /// chain-node's `driver::start_floor` decides). Another copy of the
    /// key's folder may have signed up to now, and this record does not
    /// know what.
    ///
    /// - `chain`: this network's chain record raised to it
    ///   ([`floor_from`]), an empty one when there is no file. Its source
    ///   part is [`ChainFloor::at`]'s, `epoch - 1`, but on a chain that
    ///   has justified nothing past genesis, where the node gives 0.
    /// - `round`: this network's attest record closed through it
    ///   ([`AttestRecord::floored`]), an empty one when there is no file.
    ///
    /// Under the key's chain lock, each part asked for is read before
    /// either is written, and written durably, also when it holds the
    /// floor already: the attest record first, then the chain record, so a
    /// failure or a crash between the two leaves the chain record as it
    /// was and the next start floors both again. A part that does not
    /// read, or is of a newer form, refuses with nothing written. A part not
    /// asked for is not read.
    /// Unlike a resume, it reads no stop file and leaves it, the daily
    /// record and the key's records of other networks as they are: a
    /// stopped key stays stopped, with its records floored. A floor never
    /// lowers a record, so a later resume composes with it. Returns the
    /// records written.
    pub fn start_floor(&self, chain: Option<ChainFloor>, round: Option<u32>) -> Result<Floored, ChainSignerError> {
        let lock = self.lock()?;
        let chain = match chain {
            Some(f) => {
                let own = self.chain_locked(&lock)?;
                Some(floor_from(&own, &f))
            }
            None => None,
        };
        let attest = match round {
            Some(round) => Some(self.attest_locked(&lock)?.unwrap_or_else(|| self.empty_attest()).floored(round)),
            None => None,
        };
        // The attest record first: a failure or a crash between the two
        // leaves the chain record as it was, missing or older, so the next
        // start floor's decision floors it again with the round already
        // closed. The other order could leave the chain record floored, no
        // longer older, beside an attest record with its round open.
        if let Some(rec) = &attest {
            self.write_attest(&lock, rec)?;
        }
        if let Some(rec) = &chain {
            self.write(&lock, rec)?;
        }
        drop(lock);
        Ok(Floored { chain, attest })
    }

    /// [`ChainSigner::resume`] and [`ChainSigner::resume_round`]: `round`
    /// closes this network's attest record through it; without it the
    /// record closes through the highest round it holds.
    fn resume_at(
        &self,
        daily: &SignerState,
        slot: u64,
        epoch: u64,
        round: Option<u32>,
    ) -> Result<Option<u32>, ChainSignerError> {
        if daily.lock_path_for(&self.key_id) != durable::lock_path(&self.dir, &self.key_id) {
            return Err(ChainSignerError::Io("the daily signer state must be this folder's".into()));
        }
        let daily_lock = durable::lock(&self.dir, &self.key_id).map_err(io_err)?;
        let lock = self.lock()?;
        match self.check_not_stopped(&lock) {
            Ok(()) => return Ok(None),
            Err(ChainSignerError::Stopped { .. }) => {}
            Err(e) => return Err(e),
        }
        // Every record is read before any is written.
        let own = self.chain_locked(&lock)?;
        let mut chains = vec![floor(&own, slot, epoch)];
        for path in record_paths(&self.dir, &self.key_id).map_err(io_err)? {
            if path != self.path() {
                let other = self.load_other(&path)?;
                chains.push(floor(&other, u64::MAX, u64::MAX));
            }
        }
        let own_attest = match (self.attest_locked(&lock)?, round) {
            (rec, Some(round)) => Some(rec.unwrap_or_else(|| self.empty_attest()).floored(round)),
            (Some(rec), None) => Some(match rec.highest_round() {
                Some(highest) => rec.floored(highest),
                None => rec,
            }),
            (None, None) => None,
        };
        let mut attestations: Vec<_> = own_attest.into_iter().collect();
        for path in attest_paths(&self.dir, &self.key_id).map_err(io_err)? {
            if path != self.attest_path() {
                let other = self.load_other_attest(&path)?;
                attestations.push(other.floored(u32::MAX));
            }
        }
        // Directory enumeration alone cannot report a missing record on
        // another network. Keep the stop until all known records are here.
        {
            let marks = self.marks()?;
            if marks.chain.keys().any(|id| !chains.iter().any(|r| &r.network_id == id)) {
                return Err(ChainSignerError::Missing { record: "chain" });
            }
            if marks.attest.keys().any(|id| !attestations.iter().any(|r| &r.network_id == id)) {
                return Err(ChainSignerError::Missing { record: "attest" });
            }
        }
        for rec in &chains {
            self.write(&lock, rec)?;
        }
        for rec in &attestations {
            self.write_attest(&lock, rec)?;
        }
        daily.resume_locked(&daily_lock, &self.key_id).map_err(|e| match e {
            SignerError::Unreadable(s) => ChainSignerError::Unreadable(s),
            e => ChainSignerError::Io(e.to_string()),
        })
    }

    /// This key's record of another network, at `path`: it must read, be
    /// this key's, and be named for the network it holds.
    fn load_other(&self, path: &Path) -> Result<ChainRecord, ChainSignerError> {
        let text = fs::read_to_string(path).map_err(|e| ChainSignerError::Unreadable(e.to_string()))?;
        let rec = ChainRecord::decode(&text)?;
        if rec.key_id != self.key_id || record_path(&self.dir, &self.key_id, &rec.network_id) != path {
            return Err(ChainSignerError::Unreadable(format!(
                "{} is not this key's record of the network it names",
                path.display()
            )));
        }
        self.marks()?.observe_chain(&rec)?;
        Ok(rec)
    }

    /// This key's attest record of another network, at `path`: it must
    /// read, be this key's, and be named for the network it holds.
    fn load_other_attest(&self, path: &Path) -> Result<AttestRecord, ChainSignerError> {
        let text =
            fs::read_to_string(path).map_err(|e| attest_unreadable(ChainSignerError::Unreadable(e.to_string())))?;
        let rec = AttestRecord::decode(&text).map_err(attest_unreadable)?;
        if rec.key_id != self.key_id || attest_path(&self.dir, &self.key_id, &rec.network_id) != path {
            return Err(ChainSignerError::Unreadable(format!(
                "{} is not this key's attest record of the network it names",
                path.display()
            )));
        }
        self.marks()?.observe_attest(&rec)?;
        Ok(rec)
    }

    /// Take the key's chain lock, waiting for any other holder.
    fn lock(&self) -> Result<ChainLock, ChainSignerError> {
        durable::chain_lock(&self.dir, &self.key_id).map_err(io_err)
    }

    /// Refuse while the key's stop file exists; a damaged one still stops.
    fn check_not_stopped(&self, _lock: &ChainLock) -> Result<(), ChainSignerError> {
        match self.daily.stopped(&self.key_id) {
            Ok(None) => Ok(()),
            Ok(Some(seen_cycle)) => Err(ChainSignerError::Stopped { seen_cycle }),
            Err(SignerError::Unreadable(s)) => Err(ChainSignerError::Unreadable(s)),
            Err(e) => Err(ChainSignerError::Io(e.to_string())),
        }
    }

    /// Absence is valid only before the first record. A diagnostic load
    /// can still report absence without clearing the remembered record.
    fn chain_locked(&self, _lock: &ChainLock) -> Result<ChainRecord, ChainSignerError> {
        match self.load()? {
            Some(rec) => Ok(rec),
            None if self.marks()?.chain.contains_key(&self.network_id) => {
                Err(ChainSignerError::Missing { record: "chain" })
            }
            None => Ok(ChainRecord::empty(self.key_id, self.network_id)),
        }
    }

    fn attest_locked(&self, _lock: &ChainLock) -> Result<Option<AttestRecord>, ChainSignerError> {
        let read = self.load_attest()?;
        if read.is_none() && self.marks()?.attest.contains_key(&self.network_id) {
            return Err(ChainSignerError::Missing { record: "attest" });
        }
        Ok(read)
    }

    fn empty_attest(&self) -> AttestRecord {
        AttestRecord::empty(self.key_id, self.network_id)
    }

    /// Read the chain record and check the stop file before signing.
    fn read_locked(&self, lock: &ChainLock) -> Result<ChainRecord, ChainSignerError> {
        let read = self.chain_locked(lock)?;
        self.check_not_stopped(lock)?;
        Ok(read)
    }

    /// Durable replace of the record, with the key's chain lock held.
    fn write(&self, lock: &ChainLock, rec: &ChainRecord) -> Result<(), ChainSignerError> {
        let path = record_path(&self.dir, &self.key_id, &rec.network_id);
        durable::write_text(lock, &self.dir, &self.key_id, &path, &rec.encode()).map_err(io_err)?;
        self.marks()?.observe_chain(rec)
    }

    /// Read the attest record and check the stop file before signing.
    fn read_attest_locked(&self, lock: &ChainLock) -> Result<AttestRecord, ChainSignerError> {
        let read = self.attest_locked(lock)?;
        self.check_not_stopped(lock)?;
        Ok(read.unwrap_or_else(|| self.empty_attest()))
    }

    /// Durable replace of the attest record, with the key's chain lock held.
    fn write_attest(&self, lock: &ChainLock, rec: &AttestRecord) -> Result<(), ChainSignerError> {
        let path = attest_path(&self.dir, &self.key_id, &rec.network_id);
        durable::write_text(lock, &self.dir, &self.key_id, &path, &rec.encode()).map_err(io_err)?;
        self.marks()?.observe_attest(rec)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::digests::ChainCheckpoint;
    use crate::durable::flush;
    use crate::signer::StopState;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    static N: AtomicU64 = AtomicU64::new(0);

    const NID: B32 = [0x6a; 32];
    const NID2: B32 = [0x6b; 32];
    /// The daily records' chain tag, for the tests beside them.
    const CHAIN: &str = "6529-validator-2";

    /// A fresh directory under the system temp directory.
    fn temp_dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "keys-chain-signer-test-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::SeqCst)
        ));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn sk(n: u8) -> SecretKey {
        SecretKey::from_ikm(&[n; 32]).unwrap()
    }

    fn signer(dir: &Path) -> ChainSigner {
        ChainSigner::open(dir, sk(42), NID).unwrap()
    }

    fn root(label: &str) -> B32 {
        keccak256(label.as_bytes())
    }

    /// A vote from `source` to `target`; `label` makes the rest of it (the
    /// head), so two labels are two messages for the same checkpoints.
    fn vote(source: u64, target: u64, label: &str) -> ChainVote {
        ChainVote {
            slot: target.saturating_mul(16).saturating_add(3),
            head: root(label),
            source: ChainCheckpoint { epoch: source, root: root(&format!("cp {source}")) },
            target: ChainCheckpoint { epoch: target, root: root(&format!("cp {target}")) },
            roster_root: root("roster"),
        }
    }

    /// A file of a later form `version`: the first two lines, what that form
    /// holds, and the check line every form ends with.
    fn newer_form(version: u64, body: &str) -> String {
        let text = format!("{MAGIC}\nversion {version}\n{body}");
        format!("{text}check {}\n", hex::encode0x(&keccak256(text.as_bytes())))
    }

    fn refused(r: Result<Signature, ChainSignerError>) -> Refusal {
        match r {
            Err(ChainSignerError::Refused(x)) => x,
            other => panic!("not a refusal: {other:?}"),
        }
    }

    /// A TDH day and the round after it, as a node attests them in use.
    const DAY: u32 = 20_780;
    const ROUND: u32 = 20_781;

    /// An attestation of `day` in `round`: `label` makes its agreeRoot, and
    /// the empty label is ABSTAIN.
    fn attest(day: u32, round: u32, label: &str, class: u8) -> TdhAttestation {
        let agree_root = if label.is_empty() { [0; 32] } else { root(label) };
        TdhAttestation { day, round, agree_root, source_class: class }
    }

    /// An attest file of form `version` whose check line matches: the first
    /// two lines, then `body`.
    fn attest_file(version: u64, body: &str) -> String {
        let text = format!("{ATTEST_MAGIC}\nversion {version}\n{body}");
        format!("{text}check {}\n", hex::encode0x(&keccak256(text.as_bytes())))
    }

    #[test]
    fn initialized_records_are_required_until_restored() {
        let dir = temp_dir();
        let s = signer(&dir);
        let other = signer(&dir);
        let records = s.start_floor(Some(ChainFloor::at(9, 3)), Some(ROUND)).unwrap();
        fs::remove_file(s.path()).unwrap();
        let missing = ChainSignerError::Missing { record: "chain" };
        assert_eq!(other.sign_proposal(10, &root("next")), Err(missing.clone()));
        assert_eq!(s.sign_vote(&vote(3, 4, "next")), Err(missing.clone()));
        assert_eq!(s.start_floor(Some(ChainFloor::at(11, 4)), None), Err(missing));
        assert!(!s.path().exists());
        fs::write(s.path(), records.chain.unwrap().encode()).unwrap();
        other.sign_vote(&vote(3, 4, "next")).unwrap();
        drop(other);
        drop(s);

        // A newly opened handle remembers the existing attest floor even
        // if the record is unavailable at its first signing duty.
        let s = signer(&dir);
        fs::remove_file(s.attest_path()).unwrap();
        let next = attest(DAY + 1, ROUND + 1, "next", 1);
        let missing = ChainSignerError::Missing { record: "attest" };
        assert_eq!(s.sign_attest(&next), Err(missing.clone()));
        assert_eq!(s.start_floor(None, Some(ROUND + 1)), Err(missing));
        assert!(!s.attest_path().exists());
        fs::write(s.attest_path(), records.attest.unwrap().encode()).unwrap();
        s.sign_attest(&next).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chain_progress_keeps_both_parts_and_closed_digests() {
        let mut marks = HighWater::default();
        let initial = ChainRecord {
            proposal: Some(ProposalRecord { slot: 10, digest: Some([1; 32]) }),
            vote: Some(VoteRecord { source: 2, target: 5, digest: Some([2; 32]) }),
            ..ChainRecord::empty([3; 32], NID)
        };
        marks.observe_chain(&initial).unwrap();
        let closed = floor(&initial, 10, 5);
        marks.observe_chain(&closed).unwrap();
        let earlier_source = VoteRecord { source: 2, target: 6, digest: None };
        for old in [
            ChainRecord { proposal: None, ..closed },
            ChainRecord { vote: None, ..closed },
            ChainRecord { proposal: initial.proposal, ..closed },
            ChainRecord { vote: Some(earlier_source), ..closed },
            floor(&ChainRecord::empty([3; 32], NID), 9, 6),
        ] {
            assert!(matches!(marks.observe_chain(&old), Err(ChainSignerError::Unreadable(_))));
            assert_eq!(marks.chain[&NID], closed);
        }
        marks.observe_chain(&floor(&closed, 11, 6)).unwrap();
    }

    #[test]
    fn attest_progress_keeps_entries_until_their_round_closes() {
        let mut marks = HighWater::default();
        let blank = AttestRecord::empty([3; 32], NID);
        let waiting = blank.signed(&attest(DAY, ROUND, "", 1), Decision::Advance);
        let ready = waiting.signed(&attest(DAY, ROUND, "done", 1), Decision::Advance);
        marks.observe_attest(&waiting).unwrap();
        marks.observe_attest(&ready).unwrap();
        assert!(marks.observe_attest(&waiting).is_err());
        assert!(marks.observe_attest(&blank.floored(ROUND - 1)).is_err());
        let closed = ready.floored(ROUND);
        marks.observe_attest(&closed).unwrap();
        assert!(marks.observe_attest(&ready).is_err());
        assert_eq!(marks.attest[&NID], closed);
    }

    #[test]
    fn resume_requires_known_records_on_other_networks() {
        let dir = temp_dir();
        let s = signer(&dir);
        let other = ChainSigner::open(&dir, sk(42), NID2).unwrap();
        let daily = SignerState::open(&dir, NID).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        other.start_floor(None, Some(ROUND)).unwrap();
        daily.stop(s.key_id(), 6).unwrap();
        fs::remove_file(other.attest_path()).unwrap();
        assert_eq!(s.resume_round(&daily, 9, 3, ROUND), Err(ChainSignerError::Missing { record: "attest" }));
        assert_eq!(daily.stopped(s.key_id()), Ok(Some(6)));
        assert!(!s.path().exists());
        assert!(!s.attest_path().exists());
        let _ = fs::remove_dir_all(&dir);
    }

    /// P61 §8.6's two rules on a record, every branch.
    #[test]
    fn rules_without_io() {
        let p = ProposalRecord { slot: 10, digest: Some([5; 32]) };
        assert_eq!(decide_proposal(None, 0, &[1; 32]), Ok(Decision::Advance));
        assert_eq!(decide_proposal(Some(&p), 11, &[6; 32]), Ok(Decision::Advance));
        assert_eq!(decide_proposal(Some(&p), 10, &[5; 32]), Ok(Decision::Resend));
        assert_eq!(decide_proposal(Some(&p), 10, &[6; 32]), Err(Refusal::OtherProposal { slot: 10 }));
        assert_eq!(decide_proposal(Some(&p), 9, &[5; 32]), Err(Refusal::SlotBelow { signed: 10, requested: 9 }));

        let v = VoteRecord { source: 4, target: 6, digest: Some([5; 32]) };
        assert_eq!(decide_vote(None, 1, 2, &[1; 32]), Ok(Decision::Advance));
        assert_eq!(decide_vote(None, 0, 0, &[1; 32]), Ok(Decision::Advance));
        assert_eq!(decide_vote(Some(&v), 4, 7, &[6; 32]), Ok(Decision::Advance));
        assert_eq!(decide_vote(Some(&v), 5, 7, &[6; 32]), Ok(Decision::Advance));
        assert_eq!(decide_vote(Some(&v), 4, 6, &[5; 32]), Ok(Decision::Resend));
        // The same digest below the top target is no resend.
        assert_eq!(decide_vote(Some(&v), 4, 5, &[5; 32]), Err(Refusal::TargetNotAbove { signed: 6, requested: 5 }));
        assert_eq!(decide_vote(Some(&v), 4, 6, &[6; 32]), Err(Refusal::TargetNotAbove { signed: 6, requested: 6 }));
        assert_eq!(decide_vote(Some(&v), 5, 6, &[6; 32]), Err(Refusal::TargetNotAbove { signed: 6, requested: 6 }));
        assert_eq!(decide_vote(Some(&v), 4, 5, &[6; 32]), Err(Refusal::TargetNotAbove { signed: 6, requested: 5 }));
        assert_eq!(decide_vote(Some(&v), 3, 7, &[6; 32]), Err(Refusal::SourceBelow { signed: 4, requested: 3 }));
        // The source comes first: below it, even the recorded digest's
        // target is refused.
        assert_eq!(decide_vote(Some(&v), 3, 6, &[5; 32]), Err(Refusal::SourceBelow { signed: 4, requested: 3 }));
        // P61 §8.3 check 3, before the record.
        assert_eq!(decide_vote(None, 5, 5, &[1; 32]), Err(Refusal::Checkpoints { source: 5, target: 5 }));
        assert_eq!(decide_vote(None, 6, 5, &[1; 32]), Err(Refusal::Checkpoints { source: 6, target: 5 }));
        assert_eq!(decide_vote(Some(&v), 8, 7, &[1; 32]), Err(Refusal::Checkpoints { source: 8, target: 7 }));
        // A floor allows nothing at its top, not even a resend.
        let pf = ProposalRecord { digest: None, ..p };
        assert_eq!(decide_proposal(Some(&pf), 10, &[5; 32]), Err(Refusal::OtherProposal { slot: 10 }));
        assert_eq!(decide_proposal(Some(&pf), 11, &[5; 32]), Ok(Decision::Advance));
        let vf = VoteRecord { digest: None, ..v };
        assert_eq!(decide_vote(Some(&vf), 4, 6, &[5; 32]), Err(Refusal::TargetNotAbove { signed: 6, requested: 6 }));
        assert_eq!(decide_vote(Some(&vf), 4, 7, &[5; 32]), Ok(Decision::Advance));
    }

    /// P61 §8.6, proposals by slot: one `proposalDigest` a slot, the same
    /// one again, a later slot; never a lower slot; across a restart.
    #[test]
    fn a_proposal_signs_once_a_slot() {
        let dir = temp_dir();
        let s = signer(&dir);
        let pk = sk(42).public_key();
        let (a, b) = (root("a"), root("b"));
        let first = s.sign_proposal(6, &a).unwrap();
        let d = chain_proposal_digest(&NID, 6, &a);
        assert!(pk.verify(&d, &first));
        assert_eq!(s.load().unwrap().unwrap().proposal, Some(ProposalRecord { slot: 6, digest: Some(d) }));
        // A resend is allowed and is the same signature.
        assert_eq!(s.sign_proposal(6, &a).unwrap(), first);
        // Another block for the slot, and a lower slot, are refused.
        assert_eq!(refused(s.sign_proposal(6, &b)), Refusal::OtherProposal { slot: 6 });
        assert_eq!(refused(s.sign_proposal(5, &b)), Refusal::SlotBelow { signed: 6, requested: 5 });
        assert_eq!(refused(s.sign_proposal(5, &a)), Refusal::SlotBelow { signed: 6, requested: 5 });
        // A later slot advances; the slot before it is then closed.
        s.sign_proposal(9, &b).unwrap();
        assert_eq!(refused(s.sign_proposal(6, &a)), Refusal::SlotBelow { signed: 9, requested: 6 });
        // The record outlives the signer.
        drop(s);
        let s = signer(&dir);
        assert_eq!(refused(s.sign_proposal(9, &a)), Refusal::OtherProposal { slot: 9 });
        assert!(s.sign_proposal(9, &b).is_ok());
        // One record file, no temporary file left, and the chain lock file.
        let mut names: Vec<String> =
            fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().into_owned()).collect();
        names.sort();
        let k = hex::encode(s.key_id());
        assert_eq!(names, vec![format!("{k}.6a6a6a6a6a6a6a6a.chain.signer"), format!("{k}.chain.lock")]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// P61 §8.6, votes by EIP-3076's rule: a double vote (another vote for
    /// the highest target, or for a lower one) is refused, and a resend is
    /// the same signature.
    #[test]
    fn a_double_vote_is_refused() {
        let dir = temp_dir();
        let s = signer(&dir);
        let first = s.sign_vote(&vote(2, 4, "x")).unwrap();
        assert!(sk(42).public_key().verify(&chain_vote_digest(&NID, &vote(2, 4, "x")), &first));
        assert_eq!(s.sign_vote(&vote(2, 4, "x")).unwrap(), first);
        assert_eq!(refused(s.sign_vote(&vote(2, 4, "y"))), Refusal::TargetNotAbove { signed: 4, requested: 4 });
        assert_eq!(refused(s.sign_vote(&vote(3, 4, "x"))), Refusal::TargetNotAbove { signed: 4, requested: 4 });
        s.sign_vote(&vote(2, 6, "x")).unwrap();
        assert_eq!(refused(s.sign_vote(&vote(2, 5, "z"))), Refusal::TargetNotAbove { signed: 6, requested: 5 });
        // Another vote for the earlier target 4, with a source at the
        // highest: refused, since 4 is below 6.
        assert_eq!(refused(s.sign_vote(&vote(2, 4, "y"))), Refusal::TargetNotAbove { signed: 6, requested: 4 });
        let _ = fs::remove_dir_all(&dir);
    }

    /// P61 §8.5's surround vote, both ways: a vote whose source is below a
    /// signed vote's and whose target is above it, and a vote inside a
    /// signed one.
    #[test]
    fn a_surround_vote_is_refused_both_ways() {
        let dir = temp_dir();
        let s = signer(&dir);
        s.sign_vote(&vote(3, 5, "x")).unwrap();
        // Surrounds (3, 5): source 2 below 3, target 6 above 5.
        assert_eq!(refused(s.sign_vote(&vote(2, 6, "x"))), Refusal::SourceBelow { signed: 3, requested: 2 });
        let s2 = ChainSigner::open(&dir, sk(43), NID).unwrap();
        s2.sign_vote(&vote(1, 8, "x")).unwrap();
        // Surrounded by (1, 8): source 2 above 1, target 7 below 8.
        assert_eq!(refused(s2.sign_vote(&vote(2, 7, "x"))), Refusal::TargetNotAbove { signed: 8, requested: 7 });
        let _ = fs::remove_dir_all(&dir);
    }

    /// The votes the rule allows: a later target with the source equal to
    /// the highest source, a later target with a higher source, and from an
    /// empty record any vote whose checkpoints are in order.
    #[test]
    fn later_votes_sign() {
        let dir = temp_dir();
        let s = signer(&dir);
        s.sign_vote(&vote(0, 0, "x")).unwrap();
        s.sign_vote(&vote(0, 1, "x")).unwrap();
        s.sign_vote(&vote(0, 2, "x")).unwrap();
        s.sign_vote(&vote(2, 3, "x")).unwrap();
        s.sign_vote(&vote(2, 9, "y")).unwrap();
        let rec = s.load().unwrap().unwrap().vote.unwrap();
        assert_eq!((rec.source, rec.target, rec.digest), (2, 9, Some(chain_vote_digest(&NID, &vote(2, 9, "y")))));
        let _ = fs::remove_dir_all(&dir);
    }

    /// P61 §8.3 check 3, as the Lean model makes it: a source epoch above the
    /// target's is refused, and an equal one unless both are 0, on an empty
    /// record too, before the folder is read; nothing is written.
    #[test]
    fn a_vote_whose_source_is_not_below_its_target_is_refused() {
        let dir = temp_dir();
        let s = signer(&dir);
        assert_eq!(refused(s.sign_vote(&vote(5, 5, "x"))), Refusal::Checkpoints { source: 5, target: 5 });
        assert_eq!(refused(s.sign_vote(&vote(6, 5, "x"))), Refusal::Checkpoints { source: 6, target: 5 });
        assert_eq!(refused(s.sign_vote(&vote(1, 0, "x"))), Refusal::Checkpoints { source: 1, target: 0 });
        assert_eq!(s.load().unwrap(), None);
        // The anchor's epoch: both 0 (P61 §8.8's vote).
        s.sign_vote(&vote(0, 0, "x")).unwrap();
        // On a record: a source equal to the target is refused before the
        // record's rules, which source and target 7 would pass.
        assert_eq!(refused(s.sign_vote(&vote(7, 7, "x"))), Refusal::Checkpoints { source: 7, target: 7 });
        // Before anything is read: the same refusal on a folder of a newer
        // form, with a damaged record, and with the key stopped, and the
        // folder is left as it was.
        for (file, what) in [(newer_form(2, ""), "a newer form"), ("damaged".to_string(), "damage")] {
            fs::write(s.path(), &file).unwrap();
            assert_eq!(refused(s.sign_vote(&vote(3, 2, "x"))), Refusal::Checkpoints { source: 3, target: 2 }, "{what}");
            assert_eq!(fs::read_to_string(s.path()).unwrap(), file);
        }
        fs::remove_file(s.path()).unwrap();
        SignerState::open(&dir, NID).unwrap().stop(s.key_id(), 9).unwrap();
        assert_eq!(refused(s.sign_vote(&vote(3, 2, "x"))), Refusal::Checkpoints { source: 3, target: 2 });
        assert_eq!(s.load().unwrap(), None);
        let _ = fs::remove_dir_all(&dir);
    }

    /// P61 §8.6's record before the signature, through a failed flush: a write whose
    /// rename went through but whose flush failed signs nothing, and leaves
    /// the record visible but not durable. The same request again is a
    /// resend: it must write the record durably before it signs, or a power
    /// loss brings back the empty record and a second digest of the slot
    /// signs. For a proposal and a vote.
    #[test]
    fn a_resend_after_a_failed_flush_survives_a_power_loss() {
        let dir = temp_dir();
        let s = signer(&dir);
        flush::fail_next();
        assert!(matches!(s.sign_proposal(6, &root("a")), Err(ChainSignerError::Io(_))));
        assert_eq!(s.load().unwrap().unwrap().proposal.unwrap().slot, 6, "in the cache only");
        let first = s.sign_proposal(6, &root("a")).unwrap();
        flush::fail_next();
        assert!(matches!(s.sign_vote(&vote(2, 4, "x")), Err(ChainSignerError::Io(_))));
        let first_vote = s.sign_vote(&vote(2, 4, "x")).unwrap();
        flush::power_loss(&dir);
        // Only what reached the disk, and no signer in memory.
        drop(s);
        let s = signer(&dir);
        assert_eq!(
            refused(s.sign_proposal(6, &root("b"))),
            Refusal::OtherProposal { slot: 6 },
            "a second proposal for slot 6 was signed after the power loss"
        );
        assert_eq!(
            refused(s.sign_vote(&vote(2, 4, "y"))),
            Refusal::TargetNotAbove { signed: 4, requested: 4 },
            "a second vote for target 4 was signed after the power loss"
        );
        assert_eq!(s.sign_proposal(6, &root("a")).unwrap(), first);
        assert_eq!(s.sign_vote(&vote(2, 4, "x")).unwrap(), first_vote);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Without the resend, a failed flush leaves nothing durable and
    /// released nothing: after a power loss the slot may be signed once,
    /// with any digest.
    #[test]
    fn a_failed_flush_alone_releases_nothing() {
        let dir = temp_dir();
        let s = signer(&dir);
        flush::fail_next();
        assert!(matches!(s.sign_proposal(6, &root("a")), Err(ChainSignerError::Io(_))));
        flush::power_loss(&dir);
        assert_eq!(s.load().unwrap(), None);
        s.sign_proposal(6, &root("b")).unwrap();
        assert_eq!(refused(s.sign_proposal(6, &root("a"))), Refusal::OtherProposal { slot: 6 });
        let _ = fs::remove_dir_all(&dir);
    }

    /// A resend whose own rewrite fails signs nothing, and nor does an
    /// advance whose write fails.
    #[test]
    fn a_failed_write_signs_nothing() {
        let dir = temp_dir();
        let s = signer(&dir);
        s.sign_vote(&vote(1, 2, "x")).unwrap();
        flush::fail_next();
        assert!(matches!(s.sign_vote(&vote(1, 2, "x")), Err(ChainSignerError::Io(_))));
        flush::fail_next();
        assert!(matches!(s.sign_proposal(3, &root("a")), Err(ChainSignerError::Io(_))));
        flush::fail_next();
        assert!(matches!(s.sign_proposal(3, &root("a")), Err(ChainSignerError::Io(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Every write, an advance or a resend, flushes what makes its rename
    /// durable before it returns; a reveal and a refusal write nothing.
    #[test]
    fn every_write_flushes_its_rename() {
        let dir = temp_dir();
        let s = signer(&dir);
        let p = s.path();
        s.sign_proposal(1, &root("a")).unwrap();
        assert_eq!(flush::synced(&p), 1, "an advance's rename was not flushed");
        s.sign_proposal(1, &root("a")).unwrap();
        assert_eq!(flush::synced(&p), 2, "a resend's rename was not flushed");
        s.sign_vote(&vote(0, 1, "x")).unwrap();
        s.sign_vote(&vote(0, 1, "x")).unwrap();
        assert_eq!(flush::synced(&p), 4);
        s.sign_randao(3).unwrap();
        assert_eq!(flush::synced(&p), 4, "a reveal wrote");
        assert!(s.sign_proposal(0, &root("a")).is_err());
        assert_eq!(flush::synced(&p), 4, "a refusal wrote");
        let _ = fs::remove_dir_all(&dir);
    }

    /// P61 §8.6, two processes on one folder: each request reads the record file under
    /// the lock. Signer `b` has read the record before `a` writes; a copy
    /// kept in memory would let `b` sign a second proposal for slot 6 and a
    /// second vote for target 3.
    #[test]
    fn each_request_reads_the_file() {
        let dir = temp_dir();
        let a = signer(&dir);
        let b = signer(&dir);
        b.sign_proposal(5, &root("b5")).unwrap();
        b.sign_vote(&vote(1, 2, "b")).unwrap();
        a.sign_proposal(6, &root("a6")).unwrap();
        a.sign_vote(&vote(2, 3, "a")).unwrap();
        assert_eq!(refused(b.sign_proposal(6, &root("b6"))), Refusal::OtherProposal { slot: 6 });
        assert_eq!(refused(b.sign_vote(&vote(2, 3, "b"))), Refusal::TargetNotAbove { signed: 3, requested: 3 });
        assert_eq!(refused(b.sign_vote(&vote(1, 3, "b"))), Refusal::SourceBelow { signed: 2, requested: 1 });
        let _ = fs::remove_dir_all(&dir);
    }

    /// P61 §8.6, one record for proposals and votes: a write carries the other part from the
    /// record it read. A vote's write keeps the proposal part, and a
    /// proposal's the vote part; dropping either would reopen it.
    #[test]
    fn a_write_carries_the_other_part() {
        let dir = temp_dir();
        let a = signer(&dir);
        let b = signer(&dir);
        a.sign_proposal(10, &root("p")).unwrap();
        b.sign_vote(&vote(1, 2, "x")).unwrap();
        assert_eq!(refused(a.sign_proposal(10, &root("q"))), Refusal::OtherProposal { slot: 10 });
        assert_eq!(refused(a.sign_proposal(9, &root("q"))), Refusal::SlotBelow { signed: 10, requested: 9 });
        b.sign_proposal(11, &root("p")).unwrap();
        assert_eq!(refused(a.sign_vote(&vote(1, 2, "y"))), Refusal::TargetNotAbove { signed: 2, requested: 2 });
        assert_eq!(refused(a.sign_vote(&vote(0, 3, "y"))), Refusal::SourceBelow { signed: 1, requested: 0 });
        let rec = a.load().unwrap().unwrap();
        assert_eq!(
            rec.proposal,
            Some(ProposalRecord { slot: 11, digest: Some(chain_proposal_digest(&NID, 11, &root("p"))) })
        );
        assert_eq!(
            rec.vote,
            Some(VoteRecord { source: 1, target: 2, digest: Some(chain_vote_digest(&NID, &vote(1, 2, "x"))) })
        );
        // A resend of either part keeps the other too.
        b.sign_vote(&vote(1, 2, "x")).unwrap();
        b.sign_proposal(11, &root("p")).unwrap();
        assert_eq!(a.load().unwrap().unwrap(), rec);
        let _ = fs::remove_dir_all(&dir);
    }

    /// P61 §8.6, two releases on one folder: a record of a form this release
    /// does not know refuses every proposal and vote, even a request that
    /// would advance it, and is never overwritten, so an older release never
    /// signs past a newer one. The check line is read first, so a damaged
    /// version line is unreadable, never a newer form.
    #[test]
    fn an_unknown_form_refuses_and_is_never_overwritten() {
        let dir = temp_dir();
        let s = signer(&dir);
        for (newer, version) in [
            (newer_form(2, "whatever form 2 holds\n"), 2),
            (newer_form(u64::MAX, ""), u64::MAX),
            (newer_form(2, &format!("{}\n", "x".repeat(100_000))), 2),
        ] {
            fs::write(s.path(), &newer).unwrap();
            let unknown = ChainSignerError::UnknownForm { version };
            assert_eq!(s.load(), Err(unknown.clone()));
            assert_eq!(s.sign_proposal(u64::MAX, &root("a")), Err(unknown.clone()));
            assert_eq!(s.sign_vote(&vote(u64::MAX - 1, u64::MAX, "a")), Err(unknown.clone()));
            assert_eq!(fs::read_to_string(s.path()).unwrap(), newer, "the newer record was touched");
        }
        // A form 1 record whose version line was damaged, and a newer form
        // whose check line does not match: unreadable, not a newer form.
        fs::remove_file(s.path()).unwrap();
        s.sign_proposal(1, &root("a")).unwrap();
        let text = fs::read_to_string(s.path()).unwrap();
        let unchecked = format!("{MAGIC}\nversion 2\ncheck 0x{}\n", "00".repeat(32));
        for damaged in [text.replace("version 1", "version 7"), unchecked] {
            fs::write(s.path(), &damaged).unwrap();
            assert!(matches!(s.load(), Err(ChainSignerError::Unreadable(_))), "{damaged:?}");
            assert!(matches!(s.sign_proposal(2, &root("a")), Err(ChainSignerError::Unreadable(_))));
            assert_eq!(fs::read_to_string(s.path()).unwrap(), damaged);
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// P61 §8.6, a reveal is deterministic and needs no record: it reads
    /// none, so it signs with a newer form present, a damaged record, or
    /// another network's record in the file, and is the same signature as
    /// on an empty folder. Like every request, it refuses while the key is
    /// stopped.
    #[test]
    fn a_reveal_reads_no_record() {
        let clean = temp_dir();
        let want = signer(&clean).sign_randao(17).unwrap();
        assert!(sk(42).public_key().verify(&chain_randao_digest(&NID, 17), &want));
        let dir = temp_dir();
        let s = signer(&dir);
        let other = ChainRecord::empty(*s.key_id(), NID2).encode();
        for (file, what) in
            [(other, "another network's record"), (newer_form(2, ""), "a newer form"), ("damaged".into(), "damage")]
        {
            fs::write(s.path(), &file).unwrap();
            assert!(s.sign_proposal(2, &root("a")).is_err(), "{what}");
            assert_eq!(s.sign_randao(17).unwrap(), want, "{what}");
        }
        fs::remove_file(s.path()).unwrap();
        // Another epoch is another reveal; the network binds it.
        assert_ne!(s.sign_randao(18).unwrap(), want);
        assert_ne!(ChainSigner::open(&dir, sk(42), NID2).unwrap().sign_randao(17).unwrap(), want);
        SignerState::open(&dir, NID).unwrap().stop(s.key_id(), 9).unwrap();
        assert_eq!(s.sign_randao(17), Err(ChainSignerError::Stopped { seen_cycle: 9 }));
        let _ = fs::remove_dir_all(&clean);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A rejoin (P61 8.1, rule version 2's AUTH kind 3) signs its own
    /// digest and reads no record, as a reveal: the same signature beside a
    /// damaged record or another network's, and none of the key's records
    /// written, so its proposals and votes go on as before. Another day,
    /// account or network is another digest. It refuses while the key is
    /// stopped.
    #[test]
    fn a_rejoin_reads_and_writes_no_record() {
        let clean = temp_dir();
        let account = [0xab; 32];
        let want = signer(&clean).sign_rejoin(&account, 20_770).unwrap();
        assert!(sk(42).public_key().verify(&chain_rejoin_digest(&NID, &account, 20_770), &want));
        assert!(!signer(&clean).path().exists(), "no record written");
        let dir = temp_dir();
        let s = signer(&dir);
        s.sign_proposal(5, &root("a")).unwrap();
        let before = fs::read_to_string(s.path()).unwrap();
        assert_eq!(s.sign_rejoin(&account, 20_770).unwrap(), want);
        assert_eq!(fs::read_to_string(s.path()).unwrap(), before, "the record as it was");
        assert!(s.sign_proposal(6, &root("b")).is_ok(), "the next slot's proposal signs");
        fs::write(s.path(), "damaged").unwrap();
        assert_eq!(s.sign_rejoin(&account, 20_770).unwrap(), want, "beside damage");
        fs::remove_file(s.path()).unwrap();
        assert_ne!(s.sign_rejoin(&account, 20_771).unwrap(), want, "another day");
        assert_ne!(s.sign_rejoin(&[0xac; 32], 20_770).unwrap(), want, "another account");
        assert_ne!(ChainSigner::open(&dir, sk(42), NID2).unwrap().sign_rejoin(&account, 20_770).unwrap(), want);
        SignerState::open(&dir, NID).unwrap().stop(s.key_id(), 9).unwrap();
        assert_eq!(s.sign_rejoin(&account, 20_770), Err(ChainSignerError::Stopped { seen_cycle: 9 }));
        let _ = fs::remove_dir_all(&clean);
        let _ = fs::remove_dir_all(&dir);
    }

    /// An Ethereum head attestation (rule version 13) signs
    /// `ethAttestDigest` and, as a rejoin, reads and writes no record: the
    /// same signature beside a damaged record, the record as it was, and
    /// another chain id, round, root, class or network another digest. It
    /// refuses while the key is stopped.
    #[test]
    fn an_eth_head_attestation_reads_and_writes_no_record() {
        let clean = temp_dir();
        let r = [0x5e; 32];
        let want = signer(&clean).sign_eth_head(1, 20_429, &r, 1).unwrap();
        assert!(sk(42).public_key().verify(&eth_attest_digest(&NID, 1, 20_429, &r, 1), &want));
        assert!(!signer(&clean).path().exists(), "no record written");
        let dir = temp_dir();
        let s = signer(&dir);
        s.sign_proposal(5, &root("a")).unwrap();
        let before = fs::read_to_string(s.path()).unwrap();
        assert_eq!(s.sign_eth_head(1, 20_429, &r, 1).unwrap(), want);
        assert_eq!(fs::read_to_string(s.path()).unwrap(), before, "the record as it was");
        assert!(s.sign_eth_head(1, 20_429, &[0x5f; 32], 1).is_ok(), "another root signs: the duty keeps one");
        fs::write(s.path(), "damaged").unwrap();
        assert_eq!(s.sign_eth_head(1, 20_429, &r, 1).unwrap(), want, "beside damage");
        fs::remove_file(s.path()).unwrap();
        for other in [
            s.sign_eth_head(17_000, 20_429, &r, 1).unwrap(),
            s.sign_eth_head(1, 20_430, &r, 1).unwrap(),
            s.sign_eth_head(1, 20_429, &r, 2).unwrap(),
            ChainSigner::open(&dir, sk(42), NID2).unwrap().sign_eth_head(1, 20_429, &r, 1).unwrap(),
        ] {
            assert_ne!(other, want);
        }
        SignerState::open(&dir, NID).unwrap().stop(s.key_id(), 9).unwrap();
        assert_eq!(s.sign_eth_head(1, 20_429, &r, 1), Err(ChainSignerError::Stopped { seen_cycle: 9 }));
        let _ = fs::remove_dir_all(&clean);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A damaged record refuses: a slot lowered by hand breaks the check
    /// line, a truncated or empty file is unreadable, and so is another
    /// key's record under this key's name. None of them is overwritten.
    #[test]
    fn a_damaged_record_refuses() {
        let dir = temp_dir();
        let s = signer(&dir);
        s.sign_proposal(60, &root("a")).unwrap();
        let text = fs::read_to_string(s.path()).unwrap();
        let lowered = text.replace("proposal 60 ", "proposal 20 ");
        assert_ne!(lowered, text);
        for damaged in [lowered, text[..text.len() / 2].to_string(), String::new(), format!("\u{feff}{text}")] {
            fs::write(s.path(), &damaged).unwrap();
            assert!(matches!(s.sign_proposal(61, &root("b")), Err(ChainSignerError::Unreadable(_))));
            assert!(matches!(s.sign_vote(&vote(1, 2, "b")), Err(ChainSignerError::Unreadable(_))));
            assert_eq!(fs::read_to_string(s.path()).unwrap(), damaged);
        }
        let k2 = ChainRecord::empty(sk(43).public_key().key_id(), NID);
        fs::write(s.path(), k2.encode()).unwrap();
        assert!(matches!(s.sign_proposal(61, &root("b")), Err(ChainSignerError::Unreadable(_))));
        let _ = fs::remove_dir_all(&dir);
    }

    /// One record per key and NETWORK_ID, named by the NETWORK_ID alone,
    /// which every digest binds: two signers of one network share one file,
    /// two networks keep two that never touch, and a file holding another
    /// network's record refuses and is left as it is.
    #[test]
    fn one_record_per_network() {
        let dir = temp_dir();
        let one = signer(&dir);
        let again = ChainSigner::open(&dir, sk(42), NID).unwrap();
        let two = ChainSigner::open(&dir, sk(42), NID2).unwrap();
        assert_eq!(again.path(), one.path());
        assert_ne!(two.path(), one.path());
        let k = hex::encode(one.key_id());
        assert_eq!(one.path(), dir.join(format!("{k}.6a6a6a6a6a6a6a6a.chain.signer")));
        assert_eq!(two.path(), dir.join(format!("{k}.6b6b6b6b6b6b6b6b.chain.signer")));
        one.sign_vote(&vote(1, 2, "x")).unwrap();
        assert_eq!(refused(again.sign_vote(&vote(1, 2, "y"))), Refusal::TargetNotAbove { signed: 2, requested: 2 });
        // The other network's votes are other messages, in another file.
        two.sign_vote(&vote(1, 2, "y")).unwrap();
        assert_eq!(refused(one.sign_vote(&vote(1, 2, "y"))), Refusal::TargetNotAbove { signed: 2, requested: 2 });
        // A record of network 2 under network 1's name: unreadable.
        let text = fs::read_to_string(two.path()).unwrap();
        fs::write(one.path(), &text).unwrap();
        assert!(matches!(one.sign_vote(&vote(1, 3, "x")), Err(ChainSignerError::Unreadable(_))));
        assert_eq!(fs::read_to_string(one.path()).unwrap(), text);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn encoding_round_trip() {
        let k = [1; 32];
        let empty = ChainRecord::empty(k, NID);
        for rec in [
            empty,
            ChainRecord {
                key_id: k,
                network_id: NID,
                proposal: Some(ProposalRecord { slot: u64::MAX, digest: Some([2; 32]) }),
                vote: Some(VoteRecord { source: 0, target: u64::MAX, digest: Some([3; 32]) }),
            },
            ChainRecord { vote: Some(VoteRecord { source: 7, target: 9, digest: Some([3; 32]) }), ..empty },
            floor(&empty, 5, 3),
        ] {
            assert_eq!(ChainRecord::decode(&rec.encode()).unwrap(), rec);
        }
        let t = ChainRecord { proposal: Some(ProposalRecord { slot: 7, digest: Some([2; 32]) }), ..empty }.encode();
        assert!(floor(&empty, 5, 3).encode().contains("\nproposal 5 none\nvote 2 3 none\n"));
        assert!(t.starts_with("6529 validator chain signer record\nversion 1\nkeyId 0x0101"));
        // Only the one encoding reads: no other spelling of a number or of
        // the version, no extra line, no carriage returns.
        for other in [
            t.replace("proposal 7 ", "proposal 07 "),
            t.replace("proposal 7 ", "proposal +7 "),
            t.replace("version 1", "version 01"),
            t.replace("version 1", "version x"),
            format!("{t}\n"),
            t.replace('\n', "\r\n"),
        ] {
            assert!(matches!(ChainRecord::decode(&other), Err(ChainSignerError::Unreadable(_))), "{other:?}");
        }
        // A daily record is not a chain record.
        let daily = crate::signer::SignerRecord { key_id: k, cycle: 7, digest: None }.encode();
        assert!(matches!(ChainRecord::decode(&daily), Err(ChainSignerError::Unreadable(_))));
    }

    /// A key stopped as seen signing elsewhere signs no proposal or vote,
    /// and a damaged stop file still stops; after the holder's resume it
    /// signs again.
    #[test]
    fn a_stopped_key_signs_no_proposal_or_vote() {
        let dir = temp_dir();
        let s = signer(&dir);
        let daily = SignerState::open(&dir, NID).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        daily.stop(s.key_id(), 12).unwrap();
        assert_eq!(s.sign_proposal(1, &root("a")), Err(ChainSignerError::Stopped { seen_cycle: 12 }));
        assert_eq!(s.sign_vote(&vote(1, 2, "x")), Err(ChainSignerError::Stopped { seen_cycle: 12 }));
        assert_eq!(s.sign_randao(1), Err(ChainSignerError::Stopped { seen_cycle: 12 }));
        assert_eq!(s.load().unwrap(), None, "a stopped key's request wrote");
        fs::write(daily.stop_path_for(s.key_id()), "damaged").unwrap();
        assert!(matches!(s.sign_proposal(1, &root("a")), Err(ChainSignerError::Unreadable(_))));
        assert!(matches!(s.sign_randao(1), Err(ChainSignerError::Unreadable(_))));
        daily.stop(s.key_id(), 12).unwrap();
        assert_eq!(s.resume(&daily, 0, 0), Ok(Some(12)));
        assert!(s.sign_proposal(1, &root("a")).is_ok());
        assert!(s.sign_vote(&vote(1, 2, "x")).is_ok());
        assert!(s.sign_randao(1).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    /// A resume raises the record to the current slot and epoch before the
    /// stop file goes. The key ran on another machine too, which may have
    /// proposed slot 8 and voted 2 to 3 there, above anything this record
    /// holds. After the resume at slot 9 and epoch 3, nothing at or below
    /// them signs: another block for slot 8, slot 9 itself, another vote
    /// for target 3, or a vote whose source is below 2, which could
    /// surround a vote there. Without the floor each of them would sign.
    #[test]
    fn a_resume_raises_the_record_to_the_current_slot_and_epoch() {
        let dir = temp_dir();
        let s = signer(&dir);
        let daily = SignerState::open_tagged(&dir, NID, CHAIN).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        s.sign_proposal(5, &root("here")).unwrap();
        s.sign_vote(&vote(1, 2, "here")).unwrap();
        // Seen elsewhere: stopped, then resumed by the holder.
        daily.stop(s.key_id(), 6).unwrap();
        assert_eq!(s.resume(&daily, 9, 3), Ok(Some(6)));
        assert_eq!(daily.stopped(s.key_id()), Ok(None));
        assert_eq!(daily.load(s.key_id()).unwrap().cycle, 6, "the daily resume ran");
        let rec = s.load().unwrap().unwrap();
        assert_eq!(rec.proposal, Some(ProposalRecord { slot: 9, digest: None }));
        assert_eq!(rec.vote, Some(VoteRecord { source: 2, target: 3, digest: None }));
        assert_eq!(refused(s.sign_proposal(8, &root("here"))), Refusal::SlotBelow { signed: 9, requested: 8 });
        assert_eq!(refused(s.sign_proposal(9, &root("here"))), Refusal::OtherProposal { slot: 9 });
        assert_eq!(refused(s.sign_vote(&vote(2, 3, "here"))), Refusal::TargetNotAbove { signed: 3, requested: 3 });
        assert_eq!(refused(s.sign_vote(&vote(1, 4, "here"))), Refusal::SourceBelow { signed: 2, requested: 1 });
        // Above the floor it signs again.
        s.sign_proposal(10, &root("here")).unwrap();
        s.sign_vote(&vote(2, 4, "here")).unwrap();
        // Not stopped: a resume changes nothing.
        let before = s.load().unwrap();
        assert_eq!(s.resume(&daily, 100, 50), Ok(None));
        assert_eq!(s.load().unwrap(), before);
        // Another folder's daily state is refused.
        let other = temp_dir();
        assert!(matches!(s.resume(&SignerState::open(&other, NID).unwrap(), 1, 1), Err(ChainSignerError::Io(_))));
        let _ = fs::remove_dir_all(&other);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A resume at the slot and epoch the record already holds signs nothing
    /// there again, not even the same proposal or vote: the other machine
    /// may have signed another block at that slot, or another vote at that
    /// target, and this machine's own may never have left (a crash after
    /// its write). Above them it signs. Without the floor's strict rule the
    /// two resends here would sign.
    #[test]
    fn a_resume_at_the_records_own_slot_and_epoch_signs_nothing_there() {
        let dir = temp_dir();
        let s = signer(&dir);
        let daily = SignerState::open(&dir, NID).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        s.sign_proposal(9, &root("here")).unwrap();
        s.sign_vote(&vote(2, 3, "here")).unwrap();
        daily.stop(s.key_id(), 5).unwrap();
        assert_eq!(s.resume(&daily, 9, 3), Ok(Some(5)));
        let rec = s.load().unwrap().unwrap();
        assert_eq!(rec.proposal, Some(ProposalRecord { slot: 9, digest: None }));
        assert_eq!(rec.vote, Some(VoteRecord { source: 2, target: 3, digest: None }));
        assert_eq!(refused(s.sign_proposal(9, &root("here"))), Refusal::OtherProposal { slot: 9 });
        assert_eq!(refused(s.sign_vote(&vote(2, 3, "here"))), Refusal::TargetNotAbove { signed: 3, requested: 3 });
        s.sign_proposal(10, &root("here")).unwrap();
        s.sign_vote(&vote(2, 4, "here")).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    /// The floor never lowers what the record holds above it, and keeps its
    /// digests there; a resend of a vote or proposal above the floor still
    /// signs. At the record's own slot and target the digests go. A resume
    /// whose floor write fails after its rename leaves the key stopped, and
    /// the second resume writes it durably.
    #[test]
    fn a_floor_keeps_what_is_above_it() {
        let r = ChainRecord {
            proposal: Some(ProposalRecord { slot: 20, digest: Some([1; 32]) }),
            vote: Some(VoteRecord { source: 6, target: 8, digest: Some([2; 32]) }),
            ..ChainRecord::empty([3; 32], NID)
        };
        assert_eq!(floor(&r, 9, 3), r);
        assert_eq!(floor(&r, 19, 7), r);
        // At the record's own slot and target, its digests go.
        let at = floor(&r, 20, 8);
        assert_eq!(at.proposal, Some(ProposalRecord { slot: 20, digest: None }));
        assert_eq!(at.vote, Some(VoteRecord { source: 7, target: 8, digest: None }));
        let f = floor(&r, 21, 9);
        assert_eq!(f.proposal, Some(ProposalRecord { slot: 21, digest: None }));
        assert_eq!(f.vote, Some(VoteRecord { source: 8, target: 9, digest: None }));
        // A source raised under a target already above the epoch.
        let low = ChainRecord { vote: Some(VoteRecord { source: 1, target: 8, digest: Some([2; 32]) }), ..r };
        assert_eq!(floor(&low, 0, 5).vote, Some(VoteRecord { source: 4, target: 8, digest: Some([2; 32]) }));
        assert_eq!(
            floor(&ChainRecord::empty([3; 32], NID), 0, 0).vote,
            Some(VoteRecord { source: 0, target: 0, digest: None })
        );

        let dir = temp_dir();
        let s = signer(&dir);
        let daily = SignerState::open(&dir, NID).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        let sig = s.sign_vote(&vote(3, 7, "x")).unwrap();
        daily.stop(s.key_id(), 5).unwrap();
        flush::fail_next();
        assert!(matches!(s.resume(&daily, 2, 4), Err(ChainSignerError::Io(_))));
        assert_eq!(s.sign_vote(&vote(3, 7, "x")), Err(ChainSignerError::Stopped { seen_cycle: 5 }));
        assert_eq!(s.resume(&daily, 2, 4), Ok(Some(5)));
        flush::power_loss(&dir);
        assert_eq!(s.load().unwrap().unwrap().proposal, Some(ProposalRecord { slot: 2, digest: None }));
        assert_eq!(s.sign_vote(&vote(3, 7, "x")).unwrap(), sig, "its own resend above the floor");
        assert!(s.sign_proposal(2, &root("a")).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    /// The resume's order: every floor is on disk before the stop file
    /// goes. When only the write of this network's floor fails, or only the
    /// write closing another network's record, the resume fails and the key
    /// stays stopped with its daily record as it was, so nothing signs over
    /// a record without its floor. A second resume finishes.
    #[test]
    fn a_failed_floor_write_leaves_the_key_stopped() {
        let dir = temp_dir();
        let s = signer(&dir);
        let two = ChainSigner::open(&dir, sk(42), NID2).unwrap();
        let daily = SignerState::open_tagged(&dir, NID, CHAIN).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        s.sign_proposal(5, &root("a")).unwrap();
        two.sign_proposal(5, &root("a")).unwrap();
        daily.stop(s.key_id(), 6).unwrap();
        for failing in [s.path(), two.path()] {
            flush::fail_next_of(&failing);
            assert!(matches!(s.resume(&daily, 9, 3), Err(ChainSignerError::Io(_))), "{}", failing.display());
            assert_eq!(daily.stopped(s.key_id()), Ok(Some(6)), "the stop went before every floor was on disk");
            assert_eq!(daily.load(s.key_id()).unwrap().cycle, 4, "the daily record was raised");
            assert_eq!(s.sign_proposal(10, &root("b")), Err(ChainSignerError::Stopped { seen_cycle: 6 }));
            assert_eq!(two.sign_proposal(10, &root("b")), Err(ChainSignerError::Stopped { seen_cycle: 6 }));
        }
        assert_eq!(s.resume(&daily, 9, 3), Ok(Some(6)));
        assert_eq!(daily.stopped(s.key_id()), Ok(None));
        assert_eq!(s.load().unwrap().unwrap().proposal, Some(ProposalRecord { slot: 9, digest: None }));
        let _ = fs::remove_dir_all(&dir);
    }

    /// The stop file is the key's, on every network, so a resume closes the
    /// key's record of every network but the one it resumes from: the other
    /// machine may have signed anything there, and this folder has no clock
    /// for that network's floor. Without the closing, network 2's record
    /// would sign a later slot at once. A record of any network that does
    /// not read, is of a newer form, or holds another network than its name
    /// says stops the resume before anything is written.
    #[test]
    fn a_resume_closes_the_records_of_other_networks() {
        let dir = temp_dir();
        let s = signer(&dir);
        let two = ChainSigner::open(&dir, sk(42), NID2).unwrap();
        let daily = SignerState::open_tagged(&dir, NID, CHAIN).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        s.sign_proposal(5, &root("a")).unwrap();
        two.sign_proposal(5, &root("a")).unwrap();
        two.sign_vote(&vote(1, 2, "x")).unwrap();
        daily.stop(s.key_id(), 6).unwrap();
        let (own, good) = (fs::read_to_string(s.path()).unwrap(), fs::read_to_string(two.path()).unwrap());
        for bad in [newer_form(2, ""), "damaged".to_string(), ChainRecord::empty(*s.key_id(), NID).encode()] {
            fs::write(two.path(), &bad).unwrap();
            assert!(s.resume(&daily, 9, 3).is_err(), "{bad:?}");
            assert_eq!(daily.stopped(s.key_id()), Ok(Some(6)));
            assert_eq!(fs::read_to_string(s.path()).unwrap(), own, "a floor was written before every record was read");
            assert_eq!(fs::read_to_string(two.path()).unwrap(), bad);
        }
        fs::write(two.path(), &good).unwrap();
        assert_eq!(s.resume(&daily, 9, 3), Ok(Some(6)));
        let closed = two.load().unwrap().unwrap();
        assert_eq!(closed.proposal, Some(ProposalRecord { slot: u64::MAX, digest: None }));
        assert_eq!(closed.vote, Some(VoteRecord { source: u64::MAX - 1, target: u64::MAX, digest: None }));
        assert!(matches!(two.sign_proposal(6, &root("b")), Err(ChainSignerError::Refused(_))));
        assert!(matches!(two.sign_proposal(u64::MAX, &root("b")), Err(ChainSignerError::Refused(_))));
        assert!(matches!(two.sign_vote(&vote(2, 3, "y")), Err(ChainSignerError::Refused(_))));
        // The network it resumed from signs above its floor.
        s.sign_proposal(10, &root("b")).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    /// The daily resume refuses a key with a chain record, and changes
    /// nothing, so only the chain signer's resume, which raises the chain
    /// records first, lifts that key's stop. A key with no chain record
    /// resumes there as before, and a key not stopped has nothing to resume.
    #[test]
    fn the_daily_resume_refuses_a_key_with_chain_records() {
        let dir = temp_dir();
        let s = signer(&dir);
        let daily = SignerState::open_tagged(&dir, NID, CHAIN).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        s.sign_vote(&vote(1, 2, "x")).unwrap();
        daily.stop(s.key_id(), 6).unwrap();
        let rec = fs::read_to_string(s.path()).unwrap();
        assert!(matches!(daily.resume(s.key_id()), Err(SignerError::Io(_))));
        assert_eq!(daily.stopped(s.key_id()), Ok(Some(6)));
        assert_eq!(daily.load(s.key_id()).unwrap().cycle, 4);
        assert_eq!(fs::read_to_string(s.path()).unwrap(), rec);
        assert_eq!(s.resume(&daily, 3, 2), Ok(Some(6)));
        assert_eq!(daily.resume(s.key_id()), Ok(None));
        let k2 = sk(43).public_key().key_id();
        daily.create_empty(&k2, 4).unwrap();
        daily.stop(&k2, 6).unwrap();
        assert_eq!(daily.resume(&k2), Ok(Some(6)));
        let _ = fs::remove_dir_all(&dir);
    }

    /// The start floor on a folder with no record (a key copied without its
    /// `signer/`): the chain record is `floor(empty, S, E)` and the attest
    /// record's floor is R. Then, where the other copy may have signed,
    /// nothing signs: a proposal at S, a vote at target E, a vote whose
    /// source is below E - 1, an attestation in round R. Above them the key
    /// signs. Without the floor each refused request here would sign.
    #[test]
    fn a_start_floor_on_a_folder_with_no_record() {
        const S: u64 = 40;
        const E: u64 = 5;
        const R: u32 = ROUND;
        let dir = temp_dir();
        let s = signer(&dir);
        assert_eq!((s.load().unwrap(), s.load_attest().unwrap()), (None, None));
        let f = s.start_floor(Some(ChainFloor::at(S, E)), Some(R)).unwrap();
        let chain = floor(&ChainRecord::empty(*s.key_id(), NID), S, E);
        assert_eq!(chain.proposal, Some(ProposalRecord { slot: S, digest: None }));
        assert_eq!(chain.vote, Some(VoteRecord { source: E - 1, target: E, digest: None }));
        assert_eq!(s.load().unwrap(), Some(chain));
        let attest = s.load_attest().unwrap().unwrap();
        assert_eq!((attest.floor, attest.attestations.len()), (Some(R), 0));
        assert_eq!(f, Floored { chain: Some(chain), attest: Some(attest) }, "it returns what it wrote");
        // At the floor nothing signs.
        assert_eq!(refused(s.sign_proposal(S, &root("a"))), Refusal::OtherProposal { slot: S });
        assert_eq!(refused(s.sign_proposal(S - 1, &root("a"))), Refusal::SlotBelow { signed: S, requested: S - 1 });
        assert_eq!(refused(s.sign_vote(&vote(E - 1, E, "a"))), Refusal::TargetNotAbove { signed: E, requested: E });
        assert_eq!(
            refused(s.sign_vote(&vote(E - 2, E + 1, "a"))),
            Refusal::SourceBelow { signed: E - 1, requested: E - 2 }
        );
        assert_eq!(refused(s.sign_attest(&attest_of(DAY, R, "a"))), Refusal::RoundClosed { floor: R, requested: R });
        // Above it the key signs.
        s.sign_proposal(S + 1, &root("a")).unwrap();
        s.sign_vote(&vote(E - 1, E + 1, "a")).unwrap();
        s.sign_attest(&attest_of(DAY, R + 1, "a")).unwrap();
        // Asked for one part, it writes that part alone.
        let fresh = temp_dir();
        let g = signer(&fresh);
        assert_eq!(g.start_floor(Some(ChainFloor::at(S, E)), None).unwrap().attest, None);
        assert!(g.path().exists() && !g.attest_path().exists());
        assert_eq!(g.start_floor(None, Some(R)).unwrap().chain, None);
        assert!(g.attest_path().exists());
        let _ = fs::remove_dir_all(&fresh);
        let _ = fs::remove_dir_all(&dir);
    }

    fn attest_of(day: u32, round: u32, label: &str) -> TdhAttestation {
        attest(day, round, label, 1)
    }

    /// The start floor on a chain that has justified nothing past genesis
    /// (source part 0): a vote with source 0 above the target floor signs,
    /// which [`ChainFloor::at`]'s source part `E - 1` would refuse, so a
    /// key that starts late on a new chain can still help justify it.
    /// Every target and slot at or below the floor is refused as before.
    /// A record's own higher source is never lowered.
    #[test]
    fn a_start_floor_before_any_justification_keeps_source_zero() {
        const S: u64 = 40;
        const E: u64 = 5;
        assert_eq!(ChainFloor::at(S, E), ChainFloor { slot: S, epoch: E, source: E - 1 });
        let genesis = ChainFloor { slot: S, epoch: E, source: 0 };
        let dir = temp_dir();
        let s = signer(&dir);
        let rec = s.start_floor(Some(genesis), None).unwrap().chain.unwrap();
        assert_eq!(rec.vote, Some(VoteRecord { source: 0, target: E, digest: None }));
        assert_eq!(rec.proposal, Some(ProposalRecord { slot: S, digest: None }));
        assert_eq!(refused(s.sign_vote(&vote(0, E, "a"))), Refusal::TargetNotAbove { signed: E, requested: E });
        assert_eq!(refused(s.sign_proposal(S, &root("a"))), Refusal::OtherProposal { slot: S });
        s.sign_vote(&vote(0, E + 1, "a")).unwrap();
        // The full floor refuses that vote.
        let full = temp_dir();
        let f = signer(&full);
        f.start_floor(Some(ChainFloor::at(S, E)), None).unwrap();
        assert_eq!(refused(f.sign_vote(&vote(0, E + 1, "a"))), Refusal::SourceBelow { signed: E - 1, requested: 0 });
        // A record that voted from source 3 keeps it.
        let held = ChainRecord { vote: Some(VoteRecord { source: 3, target: 4, digest: None }), ..rec };
        assert_eq!(floor_from(&held, &genesis).vote, Some(VoteRecord { source: 3, target: E, digest: None }));
        let _ = fs::remove_dir_all(&full);
        let _ = fs::remove_dir_all(&dir);
    }

    /// The start floor on records already above it lowers nothing: what
    /// they hold above it stays, digests too, so a resend there signs the
    /// same signature. An attest record keeps its attestations above the
    /// round. A floor at the records' own slot and target takes their
    /// digests, as a resume's does. It writes durably each time.
    #[test]
    fn a_start_floor_keeps_what_is_above_it() {
        let dir = temp_dir();
        let s = signer(&dir);
        let p = s.sign_proposal(20, &root("p")).unwrap();
        let v = s.sign_vote(&vote(6, 8, "v")).unwrap();
        let above = attest_of(DAY, ROUND + 3, "t");
        let t = s.sign_attest(&above).unwrap();
        let before = s.load().unwrap().unwrap();
        let f = s.start_floor(Some(ChainFloor::at(9, 3)), Some(ROUND)).unwrap();
        assert_eq!(f.chain, Some(before), "nothing lowered, the digests kept");
        assert_eq!(s.load().unwrap(), Some(before));
        // Its own write left the floor two rounds below the highest, above
        // the start floor's round: not lowered.
        let a = s.load_attest().unwrap().unwrap();
        assert_eq!((a.floor, a.attestations), (Some(ROUND + 1), vec![above]));
        assert_eq!(s.sign_proposal(20, &root("p")).unwrap(), p, "its own resend above the floor");
        assert_eq!(s.sign_vote(&vote(6, 8, "v")).unwrap(), v);
        assert_eq!(s.sign_attest(&above).unwrap(), t);
        // At the records' own slot and target, the digests go.
        flush::fail_next();
        assert!(matches!(s.start_floor(Some(ChainFloor::at(20, 8)), None), Err(ChainSignerError::Io(_))));
        assert_eq!(
            s.start_floor(Some(ChainFloor::at(20, 8)), None).unwrap().chain.unwrap().proposal.unwrap().digest,
            None
        );
        flush::power_loss(&dir);
        let rec = s.load().unwrap().unwrap();
        assert_eq!(rec.proposal, Some(ProposalRecord { slot: 20, digest: None }));
        assert_eq!(rec.vote, Some(VoteRecord { source: 7, target: 8, digest: None }));
        assert_eq!(refused(s.sign_proposal(20, &root("p"))), Refusal::OtherProposal { slot: 20 });
        let _ = fs::remove_dir_all(&dir);
    }

    /// The attest record is written first. When its write fails, the chain
    /// record is left as it was, missing here; after a crash between the
    /// two writes (the chain record's flush fails, then power is lost), the
    /// attest record holds its floor and the chain record is as it was. In
    /// both, the next start finds the chain record missing and floors it
    /// again, the round already closed (chain-node's start floor decides
    /// so). Must fail: the chain record written first, which a failure
    /// would leave floored beside an open round.
    #[test]
    fn a_start_floor_writes_the_attest_record_first() {
        let dir = temp_dir();
        let s = signer(&dir);
        flush::fail_next_of(&s.attest_path());
        assert!(matches!(s.start_floor(Some(ChainFloor::at(9, 3)), Some(ROUND)), Err(ChainSignerError::Io(_))));
        assert!(!s.path().exists(), "the chain record was written before the attest record");
        let fresh = temp_dir();
        let t = signer(&fresh);
        flush::fail_next_of(&t.path());
        assert!(matches!(t.start_floor(Some(ChainFloor::at(9, 3)), Some(ROUND)), Err(ChainSignerError::Io(_))));
        flush::power_loss(&fresh);
        assert_eq!(t.load().unwrap(), None, "the crash left the chain record as it was");
        assert_eq!(t.load_attest().unwrap().unwrap().floor, Some(ROUND), "the round closed first");
        // The next start floors both: the round stays closed.
        t.start_floor(Some(ChainFloor::at(10, 3)), Some(ROUND)).unwrap();
        assert_eq!(t.load().unwrap().unwrap().proposal, Some(ProposalRecord { slot: 10, digest: None }));
        let r = refused(t.sign_attest(&attest_of(DAY, ROUND, "a")));
        assert_eq!(r, Refusal::RoundClosed { floor: ROUND, requested: ROUND });
        let _ = fs::remove_dir_all(&fresh);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A record that doesn't read, or is of a newer form, refuses the start
    /// floor with nothing written, the other part included: the key signs
    /// nothing there anyway, and its file is never overwritten. A part not
    /// asked for is not read, so a damaged attest record doesn't hold a
    /// chain floor back.
    #[test]
    fn a_start_floor_on_a_damaged_or_newer_record_writes_nothing() {
        let dir = temp_dir();
        let s = signer(&dir);
        for bad in [newer_form(2, ""), "damaged".to_string()] {
            fs::write(s.path(), &bad).unwrap();
            let _ = fs::remove_file(s.attest_path());
            assert!(s.start_floor(Some(ChainFloor::at(9, 3)), Some(ROUND)).is_err(), "{bad:?}");
            assert_eq!(fs::read_to_string(s.path()).unwrap(), bad);
            assert!(!s.attest_path().exists(), "the attest floor went before the chain record read");
        }
        assert!(matches!(s.start_floor(Some(ChainFloor::at(9, 3)), None), Err(ChainSignerError::Unreadable(_))));
        fs::write(s.path(), newer_form(2, "")).unwrap();
        assert_eq!(s.start_floor(Some(ChainFloor::at(9, 3)), None), Err(ChainSignerError::UnknownForm { version: 2 }));
        let _ = fs::remove_file(s.path());
        for bad in [attest_file(2, ""), "damaged".to_string()] {
            fs::write(s.attest_path(), &bad).unwrap();
            assert!(s.start_floor(Some(ChainFloor::at(9, 3)), Some(ROUND)).is_err(), "{bad:?}");
            assert!(!s.path().exists(), "the chain floor went before the attest record read");
            assert_eq!(fs::read_to_string(s.attest_path()).unwrap(), bad);
        }
        // The chain floor alone doesn't read the attest record.
        s.start_floor(Some(ChainFloor::at(9, 3)), None).unwrap();
        assert_eq!(s.load().unwrap().unwrap().proposal, Some(ProposalRecord { slot: 9, digest: None }));
        let _ = fs::remove_dir_all(&dir);
    }

    /// A stopped key gets the start floor too, and stays stopped: the floor
    /// only refuses more. The holder's resume lifts the stop, and the
    /// records stay at or above both floors, whichever is higher.
    #[test]
    fn a_stopped_key_gets_the_start_floor_and_stays_stopped() {
        let dir = temp_dir();
        let s = signer(&dir);
        let daily = SignerState::open_tagged(&dir, NID, CHAIN).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        daily.stop(s.key_id(), 12).unwrap();
        let stop = fs::read(daily.stop_path_for(s.key_id())).unwrap();
        s.start_floor(Some(ChainFloor::at(9, 3)), Some(ROUND)).unwrap();
        assert_eq!(fs::read(daily.stop_path_for(s.key_id())).unwrap(), stop, "the stop file as it was");
        assert_eq!(daily.load(s.key_id()).unwrap().cycle, 4, "the daily record as it was");
        assert_eq!(s.sign_vote(&vote(3, 4, "x")), Err(ChainSignerError::Stopped { seen_cycle: 12 }));
        // A resume below the start floor lowers nothing.
        assert_eq!(s.resume_round(&daily, 5, 2, ROUND - 1), Ok(Some(12)));
        let rec = s.load().unwrap().unwrap();
        assert_eq!(rec.proposal, Some(ProposalRecord { slot: 9, digest: None }));
        assert_eq!(rec.vote, Some(VoteRecord { source: 2, target: 3, digest: None }));
        assert_eq!(s.load_attest().unwrap().unwrap().floor, Some(ROUND));
        // One above it raises the records again.
        daily.stop(s.key_id(), 13).unwrap();
        assert_eq!(s.resume_round(&daily, 12, 4, ROUND + 1), Ok(Some(13)));
        let rec = s.load().unwrap().unwrap();
        assert_eq!(rec.proposal, Some(ProposalRecord { slot: 12, digest: None }));
        assert_eq!(rec.vote, Some(VoteRecord { source: 3, target: 4, digest: None }));
        assert_eq!(s.load_attest().unwrap().unwrap().floor, Some(ROUND + 1));
        s.sign_vote(&vote(3, 5, "x")).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    /// After a start floor the key has chain records, so the daily resume
    /// refuses it and points to the chain signer's, which raises them
    /// first.
    #[test]
    fn the_daily_resume_refuses_a_key_after_its_start_floor() {
        let dir = temp_dir();
        let s = signer(&dir);
        let daily = SignerState::open_tagged(&dir, NID, CHAIN).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        s.start_floor(Some(ChainFloor::at(9, 3)), Some(ROUND)).unwrap();
        daily.stop(s.key_id(), 6).unwrap();
        match daily.resume(s.key_id()) {
            Err(SignerError::Io(why)) => assert!(why.contains("resume it through the chain signer"), "{why}"),
            other => panic!("the daily resume went through: {other:?}"),
        }
        assert_eq!(daily.stopped(s.key_id()), Ok(Some(6)));
        assert_eq!(s.resume_round(&daily, 10, 4, ROUND), Ok(Some(6)));
        assert_eq!(daily.stopped(s.key_id()), Ok(None));
        let _ = fs::remove_dir_all(&dir);
    }

    /// The chain records have a lock of their own, `<keyId>.chain.lock`: a
    /// chain request waits while it is held, and goes on once it is
    /// released, and the daily lock, `<keyId>.lock`, holds no chain request.
    #[test]
    fn the_chain_records_have_their_own_lock() {
        let dir = temp_dir();
        let s = signer(&dir);
        let daily = SignerState::open(&dir, NID).unwrap();
        assert_eq!(s.lock_path(), dir.join(format!("{}.chain.lock", hex::encode(s.key_id()))));
        assert_ne!(s.lock_path(), daily.lock_path_for(s.key_id()));
        for request in 0..4 {
            let run = |d: PathBuf, tx: std::sync::mpsc::Sender<()>| {
                std::thread::spawn(move || {
                    let s = signer(&d);
                    let r = match request {
                        0 => s.sign_proposal(1 + request, &root("a")),
                        1 => s.sign_vote(&vote(1, 2, "x")),
                        2 => s.sign_randao(1),
                        _ => s.sign_attest(&attest(DAY, ROUND, "a", 1)),
                    };
                    tx.send(()).unwrap();
                    r
                })
            };
            // Under the chain lock: it waits.
            let held = durable::chain_lock(&dir, s.key_id()).unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let h = run(dir.clone(), tx);
            assert!(rx.recv_timeout(Duration::from_millis(300)).is_err(), "request {request} ran under the chain lock");
            drop(held);
            h.join().unwrap().unwrap();
            // Under the daily lock: it goes on.
            let held = durable::lock(&dir, s.key_id()).unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let h = run(dir.clone(), tx);
            assert!(rx.recv_timeout(Duration::from_secs(10)).is_ok(), "request {request} waited on the daily lock");
            drop(held);
            h.join().unwrap().unwrap();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// Day 1 (the node review's H2): a chain signer stalled with its lock
    /// held, as a write that hangs leaves it, never holds the daily vote,
    /// which signs within its bound, as often as it is asked. The chain's
    /// own requests wait meanwhile, and go on once the stall ends.
    #[test]
    fn a_stalled_chain_signer_never_holds_the_daily_vote() {
        const BOUND: Duration = Duration::from_secs(5);
        let dir = temp_dir();
        let s = signer(&dir);
        let daily = SignerState::open(&dir, NID).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        let stalled = durable::chain_lock(&dir, s.key_id()).unwrap();
        let (chain_tx, chain_rx) = std::sync::mpsc::channel();
        let d = dir.clone();
        let chain = std::thread::spawn(move || {
            let r = signer(&d).sign_vote(&vote(1, 2, "x"));
            chain_tx.send(()).unwrap();
            r
        });
        for day in 5..8u32 {
            let (tx, rx) = std::sync::mpsc::channel();
            let d = dir.clone();
            let h = std::thread::spawn(move || {
                let r = SignerState::open(&d, NID).unwrap().sign_vote(
                    &sk(42),
                    day,
                    &root(&format!("day {day}")),
                    crate::digests::SourceClass::OwnNode,
                );
                tx.send(()).unwrap();
                r
            });
            let signed = rx.recv_timeout(BOUND);
            if signed.is_err() {
                // Let the waiting thread end before the test fails.
                drop(stalled);
                let _ = h.join();
                let _ = chain.join();
                panic!("the daily vote of day {day} waited past {BOUND:?} on the stalled chain signer");
            }
            h.join().unwrap().unwrap();
        }
        assert!(chain_rx.try_recv().is_err(), "the chain request waits for the stalled holder");
        drop(stalled);
        chain.join().unwrap().unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    /// The node review's keylock M1, gate check 8's bound: one key's stop
    /// while that key's chain write is stalled for good (its chain lock
    /// held) never holds the daily driver. On one thread, as the driver
    /// runs them, the stop returns and another key's daily vote signs,
    /// within 5 s; the stopped key's stop reads `Stopping`; its settle,
    /// off the driver, waits for the stall and then reads `Stopped`.
    #[test]
    fn a_stop_during_a_stalled_chain_write_never_holds_the_daily_driver() {
        const BOUND: Duration = Duration::from_secs(5);
        let dir = temp_dir();
        let s = signer(&dir);
        let other = sk(43);
        let daily = Arc::new(SignerState::open(&dir, NID).unwrap());
        daily.create_empty(s.key_id(), 4).unwrap();
        daily.create_empty(&other.public_key().key_id(), 4).unwrap();
        let stalled = durable::chain_lock(&dir, s.key_id()).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let (d, key) = (daily.clone(), *s.key_id());
        let driver = std::thread::spawn(move || {
            d.stop(&key, 9).unwrap();
            let v = d.sign_vote(&other, 5, &root("day 5"), crate::digests::SourceClass::OwnNode);
            tx.send(()).unwrap();
            v
        });
        if rx.recv_timeout(BOUND).is_err() {
            // Let the waiting thread end before the test fails.
            drop(stalled);
            let _ = driver.join();
            panic!("the stop held the daily driver past {BOUND:?} on the stalled chain write");
        }
        driver.join().unwrap().unwrap();
        assert_eq!(daily.stop_state(s.key_id()), Ok(Some(StopState::Stopping { seen_cycle: 9 })));
        let (d, key) = (daily.clone(), *s.key_id());
        let settle = std::thread::spawn(move || d.settle_stop(&key));
        std::thread::sleep(Duration::from_millis(300));
        assert!(!settle.is_finished(), "the settle waits for the chain write under way");
        assert_eq!(daily.stop_state(s.key_id()), Ok(Some(StopState::Stopping { seen_cycle: 9 })));
        drop(stalled);
        assert_eq!(settle.join().unwrap(), Ok(Some(9)));
        assert_eq!(daily.stop_state(s.key_id()), Ok(Some(StopState::Stopped { seen_cycle: 9 })));
        let _ = fs::remove_dir_all(&dir);
    }

    /// No chain signature starts after the stop file is written: a chain
    /// request that begins after the stop refuses, each kind, and so does
    /// the key's daily vote; the stop's state is `Stopping` until settled,
    /// `Stopped` after, and `Stopping` again when a higher cycle raises it.
    #[test]
    fn a_chain_request_that_begins_after_the_stop_file_refuses() {
        let dir = temp_dir();
        let s = signer(&dir);
        let daily = SignerState::open(&dir, NID).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        assert_eq!(daily.stop_state(s.key_id()), Ok(None));
        daily.stop(s.key_id(), 9).unwrap();
        assert!(matches!(s.sign_proposal(1, &root("a")), Err(ChainSignerError::Stopped { seen_cycle: 9 })));
        assert!(matches!(s.sign_vote(&vote(1, 2, "x")), Err(ChainSignerError::Stopped { seen_cycle: 9 })));
        assert!(matches!(s.sign_randao(1), Err(ChainSignerError::Stopped { seen_cycle: 9 })));
        assert!(matches!(s.sign_attest(&attest(DAY, ROUND, "a", 1)), Err(ChainSignerError::Stopped { seen_cycle: 9 })));
        assert!(matches!(
            daily.sign_vote(&sk(42), 10, &root("d"), crate::digests::SourceClass::OwnNode),
            Err(SignerError::Stopped { seen_cycle: 9 })
        ));
        assert_eq!(daily.stop_state(s.key_id()), Ok(Some(StopState::Stopping { seen_cycle: 9 })));
        assert_eq!(daily.settle_stop(s.key_id()), Ok(Some(9)));
        assert_eq!(daily.stop_state(s.key_id()), Ok(Some(StopState::Stopped { seen_cycle: 9 })));
        daily.stop(s.key_id(), 12).unwrap();
        assert_eq!(daily.stop_state(s.key_id()), Ok(Some(StopState::Stopping { seen_cycle: 12 })));
        assert_eq!(daily.settle_stop(s.key_id()), Ok(Some(12)));
        assert_eq!(s.resume(&daily, 30, 3), Ok(Some(12)));
        assert_eq!(daily.stop_state(s.key_id()), Ok(None));
        assert_eq!(daily.settle_stop(s.key_id()), Ok(None), "nothing to settle after the resume");
        let _ = fs::remove_dir_all(&dir);
    }

    /// An unreadable stop file stops the key all the same, and settles:
    /// the chain refuses on it, and once the settle holds the chain lock
    /// the stop reads `Stopped` (cycle 0, unknown), never `Stopping` for
    /// good.
    #[test]
    fn an_unreadable_stop_file_settles() {
        let dir = temp_dir();
        let s = signer(&dir);
        let daily = SignerState::open(&dir, NID).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        fs::write(daily.stop_path_for(s.key_id()), "not a stop").unwrap();
        assert!(s.sign_vote(&vote(1, 2, "x")).is_err(), "the chain refuses on an unreadable stop");
        assert_eq!(daily.stop_state(s.key_id()), Ok(Some(StopState::Stopping { seen_cycle: 0 })));
        assert_eq!(daily.settle_stop(s.key_id()), Ok(Some(0)));
        assert_eq!(daily.stop_state(s.key_id()), Ok(Some(StopState::Stopped { seen_cycle: 0 })));
        let _ = fs::remove_dir_all(&dir);
    }

    /// The holder's resume takes both locks, the daily one first: while
    /// another holds the daily lock it has taken nothing, so the chain lock
    /// is free; while another holds the chain lock it holds the daily one,
    /// and waits. Then it finishes.
    #[test]
    fn resume_takes_the_daily_lock_then_the_chain_lock() {
        let dir = temp_dir();
        let s = signer(&dir);
        let daily = SignerState::open(&dir, NID).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        s.sign_vote(&vote(1, 2, "x")).unwrap();
        let free = |path: PathBuf| {
            let f = fs::OpenOptions::new().read(true).write(true).open(path).unwrap();
            f.try_lock().is_ok()
        };
        let resume = |d: PathBuf| {
            std::thread::spawn(move || {
                let s = signer(&d);
                s.resume(&SignerState::open(&d, NID).unwrap(), 30, 3)
            })
        };
        // The daily lock held: resume waits, holding nothing.
        daily.stop(s.key_id(), 6).unwrap();
        let held = durable::lock(&dir, s.key_id()).unwrap();
        let h = resume(dir.clone());
        std::thread::sleep(Duration::from_millis(300));
        assert!(!h.is_finished(), "resume ran under another's daily lock");
        assert!(free(s.lock_path()), "resume took the chain lock before the daily one");
        drop(held);
        assert_eq!(h.join().unwrap(), Ok(Some(6)));
        // The chain lock held: resume holds the daily lock, and waits.
        daily.stop(s.key_id(), 7).unwrap();
        let held = durable::chain_lock(&dir, s.key_id()).unwrap();
        let h = resume(dir.clone());
        let daily_lock = daily.lock_path_for(s.key_id());
        let end = std::time::Instant::now() + Duration::from_secs(10);
        while free(daily_lock.clone()) && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(!free(daily_lock.clone()), "resume holds the daily lock while it waits for the chain lock");
        assert!(!h.is_finished());
        drop(held);
        assert_eq!(h.join().unwrap(), Ok(Some(7)));
        // A child process this test binary spawns (the process tests) can
        // hold a copy of the lock's file description for a moment after the
        // resume thread closes it, until the child execs: wait it out.
        let end = std::time::Instant::now() + Duration::from_secs(10);
        while !(free(daily_lock.clone()) && free(s.lock_path())) && std::time::Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(free(daily_lock) && free(s.lock_path()), "both locks released");
        let _ = fs::remove_dir_all(&dir);
    }

    /// No two holders wait on each other: resumes (both locks, the daily
    /// one first), stops with their settles (the daily lock, then the chain
    /// lock alone), chain requests and daily votes on one key, from threads
    /// at once, all finish.
    #[test]
    fn resumes_stops_and_both_signers_together_never_deadlock() {
        let dir = temp_dir();
        let s = signer(&dir);
        SignerState::open(&dir, NID).unwrap().create_empty(s.key_id(), 4).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let mut threads = Vec::new();
        for role in 0..4u32 {
            let (d, tx) = (dir.clone(), tx.clone());
            threads.push(std::thread::spawn(move || {
                let s = signer(&d);
                let daily = SignerState::open(&d, NID).unwrap();
                for i in 0..40u32 {
                    // Refusals are expected (stopped keys, raised floors);
                    // only finishing counts.
                    let _ = match role {
                        0 => s.resume(&daily, 100 + u64::from(i), 10 + u64::from(i)).map(|_| ()),
                        1 => daily
                            .stop(s.key_id(), 5 + i)
                            .and_then(|_| daily.settle_stop(s.key_id()))
                            .map(|_| ())
                            .map_err(|e| ChainSignerError::Io(e.to_string())),
                        2 => s.sign_vote(&vote(u64::from(i), u64::from(i) + 1, "v")).map(|_| ()),
                        _ => daily
                            .sign_vote(&sk(42), 5 + i, &root("d"), crate::digests::SourceClass::OwnNode)
                            .map(|_| ())
                            .map_err(|e| ChainSignerError::Io(e.to_string())),
                    };
                }
                tx.send(role).unwrap();
            }));
        }
        drop(tx);
        for _ in 0..4 {
            rx.recv_timeout(Duration::from_secs(60)).expect("every thread finishes: no deadlock");
        }
        for t in threads {
            t.join().unwrap();
        }
        let _ = fs::remove_dir_all(&dir);
    }

    /// The chain's records and the daily ones live side by side and never
    /// touch each other: a chain request leaves the daily record, and a
    /// daily vote the chain record.
    #[test]
    fn the_daily_record_is_untouched() {
        let dir = temp_dir();
        let s = signer(&dir);
        let daily = SignerState::open_tagged(&dir, NID, CHAIN).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        let before = fs::read_to_string(daily.path_for(s.key_id())).unwrap();
        s.sign_vote(&vote(1, 2, "x")).unwrap();
        s.sign_proposal(3, &root("a")).unwrap();
        assert_eq!(fs::read_to_string(daily.path_for(s.key_id())).unwrap(), before);
        let chain = fs::read_to_string(s.path()).unwrap();
        daily.sign_vote(&sk(42), 5, &root("day"), crate::digests::SourceClass::OwnNode).unwrap();
        assert_eq!(fs::read_to_string(s.path()).unwrap(), chain);
        assert_ne!(daily.path_for(s.key_id()), s.path());
        let _ = fs::remove_dir_all(&dir);
    }

    /// The digest checked is the digest signed: each is computed from the
    /// request's own fields under the signer's network.
    #[test]
    fn the_signed_digest_is_the_recorded_one() {
        let dir = temp_dir();
        let s = signer(&dir);
        let pk = sk(42).public_key();
        let sig = s.sign_proposal(5, &root("a")).unwrap();
        let rec = s.load().unwrap().unwrap().proposal.unwrap();
        assert_eq!(rec.digest, Some(chain_proposal_digest(&NID, 5, &root("a"))));
        assert!(pk.verify(&rec.digest.unwrap(), &sig));
        assert!(!pk.verify(&chain_proposal_digest(&NID, 6, &root("a")), &sig));
        assert!(!pk.verify(&chain_proposal_digest(&NID2, 5, &root("a")), &sig));
        let v = vote(1, 2, "x");
        let sig = s.sign_vote(&v).unwrap();
        let rec = s.load().unwrap().unwrap().vote.unwrap();
        assert_eq!((rec.source, rec.target, rec.digest), (1, 2, Some(chain_vote_digest(&NID, &v))));
        assert!(pk.verify(&rec.digest.unwrap(), &sig));
        assert!(!pk.verify(&chain_vote_digest(&NID2, &v), &sig));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_needs_the_folder() {
        let dir = temp_dir();
        assert!(matches!(ChainSigner::open(dir.join("missing"), sk(1), NID), Err(ChainSignerError::Io(_))));
        assert!(ChainSigner::open(&dir, sk(1), NID).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    /// Rule version 5's attestation rule on a record, every branch: one
    /// root per day and round, the same one again a resend, ABSTAIN giving
    /// way to a root once, the floor, the rounds below the top, and the
    /// bound on days in a round.
    #[test]
    fn attest_rules_without_io() {
        use Decision::{Advance, Resend};
        let empty = AttestRecord::empty([1; 32], NID);
        let other = Err(Refusal::OtherAttestation { day: DAY, round: ROUND });
        let a = attest(DAY, ROUND, "r1", 1);
        assert_eq!(decide_attest(&empty, &a), Ok(Advance));
        let rec = empty.signed(&a, Advance);
        assert_eq!(rec.attestations, vec![a]);
        assert_eq!(decide_attest(&rec, &a), Ok(Resend));
        assert_eq!(decide_attest(&rec, &attest(DAY, ROUND, "r2", 1)), other, "another root");
        assert_eq!(decide_attest(&rec, &attest(DAY, ROUND, "r1", 2)), other, "another class");
        assert_eq!(decide_attest(&rec, &attest(DAY, ROUND, "", 1)), other, "ABSTAIN after a root");
        assert_eq!(decide_attest(&rec, &attest(DAY - 1, ROUND, "r2", 1)), Ok(Advance), "another day");
        assert_eq!(decide_attest(&rec, &attest(DAY, ROUND + 1, "r2", 1)), Ok(Advance), "the next round");
        assert_eq!(decide_attest(&rec, &attest(DAY, ROUND - 1, "r2", 1)), Ok(Advance), "one round below");
        // Two rounds below the top: the write's floor already closes it, and
        // on a record without that floor the top alone refuses it.
        assert_eq!(rec.floor, Some(ROUND - 2));
        assert_eq!(
            decide_attest(&rec, &attest(DAY, ROUND - 2, "r2", 1)),
            Err(Refusal::RoundClosed { floor: ROUND - 2, requested: ROUND - 2 })
        );
        let unfloored = AttestRecord { floor: None, ..rec.clone() };
        assert_eq!(
            decide_attest(&unfloored, &attest(DAY, ROUND - 2, "r2", 1)),
            Err(Refusal::RoundBelow { highest: ROUND, requested: ROUND - 2 })
        );
        assert_eq!(decide_attest(&unfloored, &attest(DAY, ROUND - 1, "r2", 1)), Ok(Advance));

        // ABSTAIN, then a root once; then neither another root nor ABSTAIN.
        let ab = attest(DAY, ROUND, "", 2);
        let rec = empty.signed(&ab, Advance);
        assert_eq!(decide_attest(&rec, &ab), Ok(Resend));
        assert_eq!(decide_attest(&rec, &attest(DAY, ROUND, "", 1)), other, "ABSTAIN with another class");
        assert_eq!(decide_attest(&rec, &a), Ok(Advance));
        let rec = rec.signed(&a, Advance);
        assert_eq!(rec.attestations, vec![a], "the root replaced the ABSTAIN");
        assert_eq!(decide_attest(&rec, &a), Ok(Resend));
        assert_eq!(decide_attest(&rec, &attest(DAY, ROUND, "r2", 1)), other);
        assert_eq!(decide_attest(&rec, &ab), other);

        // The floor: nothing at or below it, not even a resend.
        let f = rec.floored(ROUND);
        assert_eq!((f.floor, f.attestations.len()), (Some(ROUND), 0));
        assert_eq!(decide_attest(&f, &a), Err(Refusal::RoundClosed { floor: ROUND, requested: ROUND }));
        assert_eq!(
            decide_attest(&f, &attest(DAY, ROUND - 5, "x", 1)),
            Err(Refusal::RoundClosed { floor: ROUND, requested: ROUND - 5 })
        );
        assert_eq!(decide_attest(&f, &attest(DAY, ROUND + 1, "x", 1)), Ok(Advance));
        let closed = empty.floored(u32::MAX);
        assert!(decide_attest(&closed, &attest(DAY, u32::MAX, "x", 1)).is_err());
        // The rounds below the top, near the end of the range.
        let top = empty.signed(&attest(DAY, u32::MAX, "x", 1), Advance);
        assert_eq!(decide_attest(&top, &attest(DAY, u32::MAX - 1, "x", 1)), Ok(Advance));
        assert_eq!(top.floor, Some(u32::MAX - 2));

        // At most MAX_DAYS_PER_ROUND days in a round: a new day past it is
        // refused; a resend, an ABSTAIN's root and another round go on.
        let mut full = empty.signed(&attest(0, 7, "", 1), Advance);
        for day in 1..MAX_DAYS_PER_ROUND as u32 {
            full = full.signed(&attest(day, 7, "x", 1), Advance);
        }
        assert_eq!(full.days_in(7), MAX_DAYS_PER_ROUND);
        let next = MAX_DAYS_PER_ROUND as u32;
        assert_eq!(decide_attest(&full, &attest(next, 7, "x", 1)), Err(Refusal::TooManyDays { round: 7 }));
        assert_eq!(decide_attest(&full, &attest(3, 7, "x", 1)), Ok(Resend));
        assert_eq!(decide_attest(&full, &attest(0, 7, "x", 1)), Ok(Advance));
        assert_eq!(decide_attest(&full, &attest(next, 8, "x", 1)), Ok(Advance));
    }

    /// Each write keeps two rounds at most: the floor goes to two rounds
    /// below the highest, and what is at or below it goes. A floor never
    /// lowers, and keeps what is above it, roots too.
    #[test]
    fn an_attest_record_holds_two_rounds_at_most() {
        use Decision::Advance;
        let empty = AttestRecord::empty([1; 32], NID);
        let low = empty.signed(&attest(0, 1, "a", 1), Advance);
        assert_eq!(low.floor, None, "no round below 0");
        let mut rec = empty.signed(&attest(9, 10, "a", 1), Advance);
        assert_eq!(rec.floor, Some(8));
        rec = rec.signed(&attest(10, 11, "a", 1), Advance);
        rec = rec.signed(&attest(9, 11, "a", 1), Advance);
        let rounds = |r: &AttestRecord| r.attestations.iter().map(|a| (a.day, a.round)).collect::<Vec<_>>();
        assert_eq!((rec.floor, rounds(&rec)), (Some(9), vec![(9, 10), (9, 11), (10, 11)]));
        rec = rec.signed(&attest(11, 12, "a", 1), Advance);
        assert_eq!((rec.floor, rounds(&rec)), (Some(10), vec![(9, 11), (10, 11), (11, 12)]));
        // A resend rewrites what it read.
        assert_eq!(rec.signed(&attest(9, 11, "a", 1), Decision::Resend), rec);
        // A floor below the record's own changes nothing; above, it drops.
        assert_eq!(rec.floored(3), rec);
        let f = rec.floored(11);
        assert_eq!((f.floor, rounds(&f)), (Some(11), vec![(11, 12)]));
        assert_eq!(f.get(11, 12), rec.get(11, 12), "the root above the floor stays");
    }

    #[test]
    fn attest_encoding_round_trip() {
        use Decision::Advance;
        let empty = AttestRecord::empty([1; 32], NID);
        let rec = empty
            .signed(&attest(DAY, ROUND, "r1", 1), Advance)
            .signed(&attest(DAY - 1, ROUND, "", 2), Advance)
            .signed(&attest(DAY, ROUND + 1, "r2", 2), Advance);
        for r in [empty.clone(), empty.floored(5), rec.clone(), rec.floored(u32::MAX), rec.floored(ROUND)] {
            assert_eq!(AttestRecord::decode(&r.encode()).unwrap(), r);
        }
        let t = rec.encode();
        assert!(t.starts_with("6529 validator chain attest record\nversion 1\nkeyId 0x0101"));
        let lines = format!(
            "\nfloor {}\nattest {} {ROUND} 0x{} 2\nattest {DAY} {ROUND} {} 1\nattest {DAY} {} {} 2\ncheck 0x",
            ROUND - 1,
            DAY - 1,
            "00".repeat(32),
            hex::encode0x(&root("r1")),
            ROUND + 1,
            hex::encode0x(&root("r2")),
        );
        assert!(t.contains(&lines), "{t}");
        assert!(empty.encode().contains("\nfloor none\ncheck 0x"));
        // Only the one encoding reads: no other spelling of a number or of
        // the version, no extra line, no carriage returns.
        // Each with its check line made again, so the spelling alone is what
        // fails.
        let recheck = |text: String| {
            let body = &text[..text.rfind("check ").unwrap()];
            format!("{body}check {}\n", hex::encode0x(&keccak256(body.as_bytes())))
        };
        let r1 = hex::encode0x(&root("r1"));
        for other in [
            t.replace(&format!("attest {DAY} {ROUND} "), &format!("attest 0{DAY} {ROUND} ")),
            t.replace(&format!("attest {DAY} {ROUND} "), &format!("attest +{DAY} {ROUND} ")),
            t.replace(&format!("attest {DAY} {ROUND} "), &format!("attest {DAY}  {ROUND} ")),
            t.replace(&format!("floor {}", ROUND - 1), &format!("floor 0{}", ROUND - 1)),
            t.replace("version 1", "version 01"),
            t.replace(&format!("{r1} 1\n"), &format!("{r1} 01\n")),
            t.replace(&r1, &format!("0x{}", hex::encode(&root("r1")).to_uppercase())),
        ] {
            assert_ne!(other, t);
            let other = recheck(other);
            assert!(matches!(AttestRecord::decode(&other), Err(ChainSignerError::Unreadable(_))), "{other:?}");
        }
        for other in [format!("{t}\n"), t.replace('\n', "\r\n"), t.replace("floor ", "floor  ")] {
            assert!(matches!(AttestRecord::decode(&other), Err(ChainSignerError::Unreadable(_))), "{other:?}");
        }
        // With a check line that matches: lines out of order, a day twice
        // in a round, a line at or below the floor, a class past a byte,
        // too many days in a round, a missing floor line.
        let head = format!("keyId {}\nnetworkId {}\n", hex::encode0x(&[1; 32]), hex::encode0x(&NID));
        let line = |day: u32, round: u32| format!("attest {day} {round} {} 1\n", hex::encode0x(&root("r")));
        let many: String = (0..=MAX_DAYS_PER_ROUND as u32).map(|d| line(d, 9)).collect();
        for body in [
            format!("{head}floor none\n{}{}", line(2, 9), line(1, 9)),
            format!("{head}floor none\n{}{}", line(1, 10), line(1, 9)),
            format!("{head}floor none\n{}{}", line(1, 9), line(1, 9)),
            format!("{head}floor 9\n{}", line(1, 9)),
            format!("{head}floor none\nattest 1 9 {} 256\n", hex::encode0x(&root("r"))),
            format!("{head}floor none\n{many}"),
            format!("{head}{}", line(1, 9)),
            head.clone(),
        ] {
            let file = attest_file(1, &body);
            assert!(matches!(AttestRecord::decode(&file), Err(ChainSignerError::Unreadable(_))), "{body}");
        }
        assert!(AttestRecord::decode(&attest_file(1, &format!("{head}floor none\n{}", line(1, 9)))).is_ok());
        // A chain record is not an attest record, nor the other way round.
        let chain = ChainRecord::empty([1; 32], NID).encode();
        assert!(matches!(AttestRecord::decode(&chain), Err(ChainSignerError::Unreadable(_))));
        assert!(matches!(ChainRecord::decode(&t), Err(ChainSignerError::Unreadable(_))));
    }

    /// Rule version 5, one root per key per day and round: the first
    /// attestation signs and is on disk, the same one again is the same
    /// signature, and another root, another class or ABSTAIN after the
    /// root are refused, across a reopen and from a second signer on the
    /// folder. Another day, another round and another key sign. The
    /// signature checks under `attestDigest` and under nothing else.
    #[test]
    fn an_attestation_signs_one_root_a_day_and_round() {
        let dir = temp_dir();
        let s = signer(&dir);
        let pk = sk(42).public_key();
        let a = attest(DAY, ROUND, "r1", 1);
        let first = s.sign_attest(&a).unwrap();
        let d = crate::digests::tdh_attest_digest(&NID, DAY, ROUND, &root("r1"), 1);
        assert_eq!(a.digest(&NID), d);
        assert!(pk.verify(&d, &first));
        assert!(!pk.verify(&crate::digests::tdh_attest_digest(&NID2, DAY, ROUND, &root("r1"), 1), &first));
        assert!(!pk.verify(&crate::digests::tdh_attest_digest(&NID, DAY, ROUND + 1, &root("r1"), 1), &first));
        assert_eq!(s.load_attest().unwrap().unwrap().attestations, vec![a]);
        assert_eq!(s.sign_attest(&a).unwrap(), first, "a resend is the same signature");
        let other = Refusal::OtherAttestation { day: DAY, round: ROUND };
        assert_eq!(refused(s.sign_attest(&attest(DAY, ROUND, "r2", 1))), other);
        assert_eq!(refused(s.sign_attest(&attest(DAY, ROUND, "r1", 2))), other);
        assert_eq!(refused(s.sign_attest(&attest(DAY, ROUND, "", 1))), other);
        // Another day in the round, and the day in the next round.
        s.sign_attest(&attest(DAY - 1, ROUND, "r0", 1)).unwrap();
        let next = s.sign_attest(&attest(DAY, ROUND + 1, "r2", 1)).unwrap();
        assert!(pk.verify(&crate::digests::tdh_attest_digest(&NID, DAY, ROUND + 1, &root("r2"), 1), &next));
        // The record outlives the signer, and a second signer reads it.
        drop(s);
        let s = signer(&dir);
        let again = signer(&dir);
        assert_eq!(refused(s.sign_attest(&attest(DAY, ROUND, "r2", 1))), other);
        assert_eq!(
            refused(again.sign_attest(&attest(DAY, ROUND + 1, "r1", 1))),
            Refusal::OtherAttestation { day: DAY, round: ROUND + 1 }
        );
        assert_eq!(again.sign_attest(&a).unwrap(), first);
        // Another key has a record of its own.
        assert!(ChainSigner::open(&dir, sk(43), NID).unwrap().sign_attest(&attest(DAY, ROUND, "r2", 1)).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    /// ABSTAIN, then a root, in one day and round: the node finished
    /// computing, and the root replaces the ABSTAIN once. Then no second
    /// root and no ABSTAIN, across a reopen.
    #[test]
    fn abstain_gives_way_to_one_root() {
        let dir = temp_dir();
        let s = signer(&dir);
        let pk = sk(42).public_key();
        let ab = attest(DAY, ROUND, "", 2);
        assert!(ab.is_abstain() && !attest(DAY, ROUND, "r1", 2).is_abstain());
        let sig = s.sign_attest(&ab).unwrap();
        assert!(pk.verify(&crate::digests::tdh_attest_digest(&NID, DAY, ROUND, &[0; 32], 2), &sig));
        assert_eq!(s.sign_attest(&ab).unwrap(), sig);
        let other = Refusal::OtherAttestation { day: DAY, round: ROUND };
        assert_eq!(refused(s.sign_attest(&attest(DAY, ROUND, "", 1))), other, "ABSTAIN with another class");
        let r1 = s.sign_attest(&attest(DAY, ROUND, "r1", 1)).unwrap();
        assert_eq!(s.load_attest().unwrap().unwrap().attestations, vec![attest(DAY, ROUND, "r1", 1)]);
        drop(s);
        let s = signer(&dir);
        assert_eq!(refused(s.sign_attest(&attest(DAY, ROUND, "r2", 1))), other);
        assert_eq!(refused(s.sign_attest(&ab)), other);
        assert_eq!(s.sign_attest(&attest(DAY, ROUND, "r1", 1)).unwrap(), r1);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Old rounds close as the rounds move on: once a round two above it is
    /// signed, a round is refused, a resend and a new day too, and its lines
    /// leave the file, which never holds more than two rounds. A round holds
    /// at most MAX_DAYS_PER_ROUND days.
    #[test]
    fn old_rounds_close_and_leave_the_file() {
        let dir = temp_dir();
        let s = signer(&dir);
        s.sign_attest(&attest(DAY - 1, ROUND - 1, "a", 1)).unwrap();
        s.sign_attest(&attest(DAY, ROUND, "b", 1)).unwrap();
        let old = format!("attest {} {} ", DAY - 1, ROUND - 1);
        assert!(fs::read_to_string(s.attest_path()).unwrap().contains(&old));
        s.sign_attest(&attest(DAY + 1, ROUND + 1, "c", 1)).unwrap();
        let rec = s.load_attest().unwrap().unwrap();
        assert_eq!(rec.floor, Some(ROUND - 1));
        assert_eq!(rec.attestations, vec![attest(DAY, ROUND, "b", 1), attest(DAY + 1, ROUND + 1, "c", 1)]);
        assert!(!fs::read_to_string(s.attest_path()).unwrap().contains(&old), "the old round's line stayed");
        let closed = Refusal::RoundClosed { floor: ROUND - 1, requested: ROUND - 1 };
        assert_eq!(refused(s.sign_attest(&attest(DAY - 1, ROUND - 1, "a", 1))), closed, "a resend");
        assert_eq!(refused(s.sign_attest(&attest(DAY - 5, ROUND - 1, "z", 1))), closed, "a new day");
        // One round below the top still signs.
        s.sign_attest(&attest(DAY + 1, ROUND, "d", 1)).unwrap();
        for round in ROUND + 2..ROUND + 30 {
            s.sign_attest(&attest(round - 1, round, "e", 1)).unwrap();
        }
        let rec = s.load_attest().unwrap().unwrap();
        assert_eq!(rec.floor, Some(ROUND + 27));
        assert_eq!(rec.attestations.len(), 2);
        // The bound on days in a round.
        let r = ROUND + 40;
        for day in 0..MAX_DAYS_PER_ROUND as u32 {
            s.sign_attest(&attest(DAY - day, r, "f", 1)).unwrap();
        }
        let past = attest(DAY - MAX_DAYS_PER_ROUND as u32, r, "f", 1);
        assert_eq!(refused(s.sign_attest(&past)), Refusal::TooManyDays { round: r });
        assert_eq!(s.load_attest().unwrap().unwrap().days_in(r), MAX_DAYS_PER_ROUND);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A damaged attest file refuses every attestation and is never
    /// overwritten: each one-byte change, an empty or cut file, another
    /// key's or another network's record under this name. Proposals and
    /// votes, in their own file, go on.
    #[test]
    fn a_damaged_attest_record_refuses_and_is_never_overwritten() {
        let dir = temp_dir();
        let s = signer(&dir);
        s.sign_attest(&attest(DAY, ROUND, "a", 1)).unwrap();
        let text = fs::read_to_string(s.attest_path()).unwrap();
        let mut damaged: Vec<String> = (0..text.len())
            .map(|i| {
                let mut b = text.clone().into_bytes();
                b[i] = if b[i] == b'0' { b'1' } else { b'0' };
                String::from_utf8(b).unwrap()
            })
            .collect();
        damaged.extend([String::new(), text[..text.len() / 2].to_string(), format!("\u{feff}{text}")]);
        damaged.push(AttestRecord::empty(sk(43).public_key().key_id(), NID).encode());
        damaged.push(AttestRecord::empty(*s.key_id(), NID2).encode());
        for bad in &damaged {
            fs::write(s.attest_path(), bad).unwrap();
            assert!(matches!(s.load_attest(), Err(ChainSignerError::Unreadable(_))), "{bad:?}");
            for a in [attest(DAY, ROUND, "a", 1), attest(DAY, ROUND + 1, "b", 1)] {
                assert!(matches!(s.sign_attest(&a), Err(ChainSignerError::Unreadable(_))), "{bad:?}");
            }
            assert_eq!(&fs::read_to_string(s.attest_path()).unwrap(), bad, "a damaged attest record was written");
        }
        assert!(s.sign_vote(&vote(1, 2, "x")).is_ok(), "a vote beside a damaged attest record");
        assert!(s.sign_proposal(3, &root("p")).is_ok());
        let _ = fs::remove_dir_all(&dir);
    }

    /// An attest record of a form this release does not know refuses every
    /// attestation, even one that would advance it, and is never
    /// overwritten. The check line is read first: a damaged version line
    /// is unreadable, never a newer form.
    #[test]
    fn an_unknown_attest_form_refuses_and_is_never_overwritten() {
        let dir = temp_dir();
        let s = signer(&dir);
        for (newer, version) in [
            (attest_file(2, "whatever form 2 holds\n"), 2),
            (attest_file(u64::MAX, ""), u64::MAX),
            (attest_file(0, ""), 0),
        ] {
            fs::write(s.attest_path(), &newer).unwrap();
            let unknown = ChainSignerError::UnknownForm { version };
            assert_eq!(s.load_attest(), Err(unknown.clone()));
            assert_eq!(s.sign_attest(&attest(DAY, u32::MAX, "a", 1)), Err(unknown.clone()));
            assert_eq!(fs::read_to_string(s.attest_path()).unwrap(), newer, "the newer record was touched");
        }
        fs::remove_file(s.attest_path()).unwrap();
        s.sign_attest(&attest(DAY, ROUND, "a", 1)).unwrap();
        let text = fs::read_to_string(s.attest_path()).unwrap();
        let damaged = text.replace("version 1", "version 7");
        fs::write(s.attest_path(), &damaged).unwrap();
        assert!(matches!(s.sign_attest(&attest(DAY, ROUND + 1, "a", 1)), Err(ChainSignerError::Unreadable(_))));
        assert_eq!(fs::read_to_string(s.attest_path()).unwrap(), damaged);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A stopped key signs no attestation and writes none; a damaged stop
    /// file stops it too. The resume with the round closes that round: the
    /// other machine may have signed another root there. The next round
    /// signs. The floor is written although the key had no attest file.
    #[test]
    fn a_stopped_key_attests_nothing_and_resume_round_closes_the_round() {
        let dir = temp_dir();
        let s = signer(&dir);
        let daily = SignerState::open_tagged(&dir, NID, CHAIN).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        daily.stop(s.key_id(), 12).unwrap();
        let a = attest(DAY, ROUND, "here", 1);
        assert_eq!(s.sign_attest(&a), Err(ChainSignerError::Stopped { seen_cycle: 12 }));
        assert_eq!(s.load_attest().unwrap(), None, "a stopped key's attestation wrote");
        fs::write(daily.stop_path_for(s.key_id()), "damaged").unwrap();
        assert!(matches!(s.sign_attest(&a), Err(ChainSignerError::Unreadable(_))));
        daily.stop(s.key_id(), 12).unwrap();
        assert_eq!(s.resume_round(&daily, 9, 3, ROUND), Ok(Some(12)));
        assert_eq!(daily.stopped(s.key_id()), Ok(None));
        assert_eq!(s.load_attest().unwrap().unwrap().floor, Some(ROUND));
        assert_eq!(refused(s.sign_attest(&a)), Refusal::RoundClosed { floor: ROUND, requested: ROUND });
        s.sign_attest(&attest(DAY, ROUND + 1, "here", 1)).unwrap();
        // The chain record was raised too, as by resume.
        assert_eq!(s.load().unwrap().unwrap().proposal, Some(ProposalRecord { slot: 9, digest: None }));
        // Not stopped: a resume changes nothing.
        let before = fs::read_to_string(s.attest_path()).unwrap();
        assert_eq!(s.resume_round(&daily, 100, 50, ROUND + 5), Ok(None));
        assert_eq!(fs::read_to_string(s.attest_path()).unwrap(), before);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A devnet's second root: only past a first, other root of the same
    /// (day, round); never ABSTAIN, never while stopped; the record stays
    /// as the first root left it, and the first root still resends.
    /// The production networks a second root never signs on.
    #[test]
    fn a_second_root_never_signs_on_a_production_network() {
        assert_eq!(NETWORK_ID_CHAIN_1, chain_tx::ids::NETWORK_ID_CHAIN_1);
        assert_eq!(crate::provisional::network_id_2(), chain_tx::ids::NETWORK_ID_VALIDATOR_2);
        for nid in [crate::provisional::network_id(), crate::provisional::network_id_2(), NETWORK_ID_CHAIN_1] {
            assert!(is_production_network(&nid));
            let dir = temp_dir();
            let s = ChainSigner::open(&dir, sk(42), nid).unwrap();
            let first = attest(DAY, ROUND, "first", 1);
            s.sign_attest(&first).unwrap();
            assert_eq!(refused(s.sign_attest_second_devnet(&attest(DAY, ROUND, "second", 1))), Refusal::NotADevnet);
            let _ = fs::remove_dir_all(&dir);
        }
        assert!(!is_production_network(&NID));
    }

    #[test]
    fn a_devnets_second_root_needs_a_first_and_writes_nothing() {
        let dir = temp_dir();
        let s = signer(&dir);
        let first = attest(DAY, ROUND, "first", 1);
        let second = attest(DAY, ROUND, "second", 1);
        assert_eq!(
            refused(s.sign_attest_second_devnet(&second)),
            Refusal::NoFirstRoot { day: DAY, round: ROUND },
            "no first root"
        );
        let sig1 = s.sign_attest(&first).unwrap();
        let before = fs::read_to_string(s.attest_path()).unwrap();
        assert_eq!(
            refused(s.sign_attest_second_devnet(&first)),
            Refusal::NoFirstRoot { day: DAY, round: ROUND },
            "the first root itself"
        );
        let sig2 = s.sign_attest_second_devnet(&second).unwrap();
        assert_ne!(sig1, sig2);
        assert_eq!(fs::read_to_string(s.attest_path()).unwrap(), before, "nothing written");
        assert_eq!(refused(s.sign_attest(&second)), Refusal::OtherAttestation { day: DAY, round: ROUND });
        assert_eq!(s.sign_attest(&first).unwrap(), sig1, "the first still resends");
        let abstain = TdhAttestation { agree_root: [0; 32], ..second };
        assert!(matches!(s.sign_attest_second_devnet(&abstain), Err(ChainSignerError::Refused(_))));
        let daily = SignerState::open_tagged(&dir, NID, CHAIN).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        daily.stop(s.key_id(), 12).unwrap();
        assert_eq!(s.sign_attest_second_devnet(&second), Err(ChainSignerError::Stopped { seen_cycle: 12 }));
        let _ = fs::remove_dir_all(&dir);
    }

    /// The key signed a root here in the current round, and was seen
    /// signing elsewhere. After the resume with that round, nothing in it
    /// signs, not even the same attestation, while what it holds above the
    /// round stays. Without the round, the plain resume closes only the
    /// highest round the record holds.
    #[test]
    fn a_resume_closes_the_rounds_the_other_machine_may_have_signed() {
        let dir = temp_dir();
        let s = signer(&dir);
        let daily = SignerState::open_tagged(&dir, NID, CHAIN).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        let here = attest(DAY, ROUND, "here", 1);
        s.sign_attest(&here).unwrap();
        let ahead = attest(DAY + 1, ROUND + 1, "ahead", 1);
        let ahead_sig = s.sign_attest(&ahead).unwrap();
        daily.stop(s.key_id(), 6).unwrap();
        assert_eq!(s.resume_round(&daily, 9, 3, ROUND), Ok(Some(6)));
        let rec = s.load_attest().unwrap().unwrap();
        assert_eq!((rec.floor, rec.attestations), (Some(ROUND), vec![ahead]));
        assert!(matches!(s.sign_attest(&here), Err(ChainSignerError::Refused(Refusal::RoundClosed { .. }))));
        assert_eq!(s.sign_attest(&ahead).unwrap(), ahead_sig, "its own resend above the floor");
        // The plain resume: through the highest round held, ROUND + 1.
        daily.stop(s.key_id(), 7).unwrap();
        assert_eq!(s.resume(&daily, 9, 3), Ok(Some(7)));
        let rec = s.load_attest().unwrap().unwrap();
        assert_eq!((rec.floor, rec.attestations.len()), (Some(ROUND + 1), 0));
        assert!(matches!(s.sign_attest(&ahead), Err(ChainSignerError::Refused(Refusal::RoundClosed { .. }))));
        s.sign_attest(&attest(DAY + 1, ROUND + 2, "next", 1)).unwrap();
        // The plain resume of a key with no attest file writes none.
        let fresh = temp_dir();
        let f = signer(&fresh);
        let fd = SignerState::open(&fresh, NID).unwrap();
        fd.create_empty(f.key_id(), 4).unwrap();
        fd.stop(f.key_id(), 6).unwrap();
        assert_eq!(f.resume(&fd, 9, 3), Ok(Some(6)));
        assert!(!f.attest_path().exists());
        let _ = fs::remove_dir_all(&fresh);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A resume closes the key's attest record of every other network for
    /// good, as it closes its chain records there. An attest record of any
    /// network that does not read, is of a newer form, or holds another
    /// network than its name says stops the resume before anything is
    /// written, and the key stays stopped.
    #[test]
    fn a_resume_closes_the_attest_records_of_other_networks() {
        let dir = temp_dir();
        let s = signer(&dir);
        let two = ChainSigner::open(&dir, sk(42), NID2).unwrap();
        let daily = SignerState::open_tagged(&dir, NID, CHAIN).unwrap();
        daily.create_empty(s.key_id(), 4).unwrap();
        s.sign_proposal(5, &root("a")).unwrap();
        s.sign_attest(&attest(DAY, ROUND, "a", 1)).unwrap();
        two.sign_attest(&attest(DAY, ROUND, "x", 1)).unwrap();
        daily.stop(s.key_id(), 6).unwrap();
        let own = (fs::read_to_string(s.path()).unwrap(), fs::read_to_string(s.attest_path()).unwrap());
        let good = fs::read_to_string(two.attest_path()).unwrap();
        for (path, bad) in [
            (two.attest_path(), attest_file(2, "")),
            (two.attest_path(), "damaged".to_string()),
            (two.attest_path(), AttestRecord::empty(*s.key_id(), NID).encode()),
            (s.attest_path(), "damaged".to_string()),
            (s.attest_path(), attest_file(2, "")),
        ] {
            let before = fs::read_to_string(&path).unwrap();
            fs::write(&path, &bad).unwrap();
            assert!(s.resume_round(&daily, 9, 3, ROUND + 1).is_err(), "{bad:?}");
            assert!(s.resume(&daily, 9, 3).is_err(), "{bad:?}");
            assert_eq!(daily.stopped(s.key_id()), Ok(Some(6)));
            assert_eq!(
                fs::read_to_string(s.path()).unwrap(),
                own.0,
                "a floor was written before every record was read"
            );
            assert_eq!(fs::read_to_string(&path).unwrap(), bad);
            fs::write(&path, before).unwrap();
        }
        assert_eq!(fs::read_to_string(s.attest_path()).unwrap(), own.1);
        assert_eq!(fs::read_to_string(two.attest_path()).unwrap(), good);
        assert_eq!(s.resume_round(&daily, 9, 3, ROUND + 1), Ok(Some(6)));
        let closed = two.load_attest().unwrap().unwrap();
        assert_eq!((closed.floor, closed.attestations.len()), (Some(u32::MAX), 0));
        assert!(matches!(two.sign_attest(&attest(DAY, ROUND + 5, "y", 1)), Err(ChainSignerError::Refused(_))));
        assert!(matches!(two.sign_attest(&attest(DAY, u32::MAX, "y", 1)), Err(ChainSignerError::Refused(_))));
        // The network it resumed from attests above its floor.
        s.sign_attest(&attest(DAY + 1, ROUND + 2, "b", 1)).unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    /// The attest file is its own: attestations leave the chain record as
    /// it was, still form 1 as an older release reads it, and proposals and
    /// votes leave the attest record. The chain records' listing, which
    /// the daily resume reads, never names the attest file.
    #[test]
    fn attestations_leave_the_chain_record_alone() {
        let dir = temp_dir();
        let s = signer(&dir);
        s.sign_proposal(5, &root("a")).unwrap();
        s.sign_vote(&vote(1, 2, "x")).unwrap();
        let chain = fs::read_to_string(s.path()).unwrap();
        s.sign_attest(&attest(DAY, ROUND, "a", 1)).unwrap();
        s.sign_attest(&attest(DAY, ROUND + 1, "b", 1)).unwrap();
        assert_eq!(fs::read_to_string(s.path()).unwrap(), chain);
        assert!(chain.starts_with("6529 validator chain signer record\nversion 1\n"));
        assert!(ChainRecord::decode(&chain).is_ok());
        let attested = fs::read_to_string(s.attest_path()).unwrap();
        s.sign_vote(&vote(1, 3, "x")).unwrap();
        s.sign_proposal(6, &root("a")).unwrap();
        s.sign_randao(4).unwrap();
        assert_eq!(fs::read_to_string(s.attest_path()).unwrap(), attested);
        let k = hex::encode(s.key_id());
        assert_eq!(s.attest_path(), dir.join(format!("{k}.6a6a6a6a6a6a6a6a.chain.attest")));
        assert_eq!(record_paths(&dir, s.key_id()).unwrap(), vec![s.path()]);
        assert_eq!(attest_paths(&dir, s.key_id()).unwrap(), vec![s.attest_path()]);
        let _ = fs::remove_dir_all(&dir);
    }

    /// Every attestation write, an advance or a resend, flushes what makes
    /// its rename durable before it signs; a refusal writes nothing. A
    /// write whose flush fails signs nothing, and the same request again
    /// writes the record durably before it signs.
    #[test]
    fn every_attestation_write_flushes_its_rename() {
        let dir = temp_dir();
        let s = signer(&dir);
        let p = s.attest_path();
        let a = attest(DAY, ROUND, "a", 1);
        let sig = s.sign_attest(&a).unwrap();
        assert_eq!(flush::synced(&p), 1, "an advance's rename was not flushed");
        assert_eq!(s.sign_attest(&a).unwrap(), sig);
        assert_eq!(flush::synced(&p), 2, "a resend's rename was not flushed");
        assert!(s.sign_attest(&attest(DAY, ROUND, "b", 1)).is_err());
        assert_eq!(flush::synced(&p), 2, "a refusal wrote");
        flush::fail_next();
        assert!(matches!(s.sign_attest(&a), Err(ChainSignerError::Io(_))), "a resend whose write failed signed");
        flush::fail_next();
        let b = attest(DAY, ROUND + 1, "b", 1);
        assert!(matches!(s.sign_attest(&b), Err(ChainSignerError::Io(_))), "an advance whose write failed signed");
        let synced = flush::synced(&p);
        let sig_b = s.sign_attest(&b).unwrap();
        assert_eq!(flush::synced(&p), synced + 1, "the resend after a failed flush was not flushed");
        assert!(sk(42).public_key().verify(&b.digest(&NID), &sig_b));
        let _ = fs::remove_dir_all(&dir);
    }

    /// Two signers on one folder, racing from a barrier, many times, each
    /// with another root for one day and round: exactly one is released,
    /// and the record holds it.
    #[test]
    fn two_signers_racing_release_one_attestation() {
        let base = temp_dir();
        for t in 0..60 {
            let dir = base.join(t.to_string());
            fs::create_dir_all(&dir).unwrap();
            let bar = std::sync::Arc::new(std::sync::Barrier::new(2));
            let hs: Vec<_> = ["A", "B"]
                .into_iter()
                .map(|label| {
                    let (dir, bar) = (dir.clone(), bar.clone());
                    std::thread::spawn(move || {
                        let s = signer(&dir);
                        bar.wait();
                        s.sign_attest(&attest(DAY, ROUND, label, 1)).ok().map(|_| label)
                    })
                })
                .collect();
            let won: Vec<_> = hs.into_iter().filter_map(|h| h.join().unwrap()).collect();
            assert_eq!(won.len(), 1, "trial {t}: {won:?}");
            let rec = signer(&dir).load_attest().unwrap().unwrap();
            assert_eq!(rec.attestations, vec![attest(DAY, ROUND, won[0], 1)]);
        }
        let _ = fs::remove_dir_all(&base);
    }

    /// splitmix64: a small deterministic generator, so a failing seed
    /// repeats.
    struct Rng(u64);

    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ (z >> 31)
        }

        fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }

    /// A request of the property test: a proposal of a slot and a block
    /// root's byte, or a vote's source and target epochs and its head's
    /// label.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum Req {
        Proposal(u64, u8),
        Vote(u64, u64, u8),
    }

    impl Req {
        /// Few slots, epochs and roots, so that requests often meet the
        /// record's top and each other.
        fn random(rng: &mut Rng) -> Req {
            if rng.below(2) == 0 {
                Req::Proposal(rng.below(3), rng.below(2) as u8)
            } else {
                // A target from the source to two above it: equal ones are
                // refused unless both are 0.
                let source = rng.below(3);
                Req::Vote(source, source + rng.below(3), rng.below(2) as u8)
            }
        }

        fn vote(&self) -> Option<ChainVote> {
            match *self {
                Req::Vote(source, target, label) => Some(vote(source, target, &label.to_string())),
                Req::Proposal(..) => None,
            }
        }

        /// The digest this request signs on `nid`.
        fn digest(&self, nid: &B32) -> B32 {
            match (*self, self.vote()) {
                (Req::Proposal(slot, r), _) => chain_proposal_digest(nid, slot, &[r; 32]),
                (_, Some(v)) => chain_vote_digest(nid, &v),
                _ => unreachable!(),
            }
        }

        fn sign(&self, s: &ChainSigner) -> Result<Signature, ChainSignerError> {
            match (*self, self.vote()) {
                (Req::Proposal(slot, r), _) => s.sign_proposal(slot, &[r; 32]),
                (_, Some(v)) => s.sign_vote(&v),
                _ => unreachable!(),
            }
        }
    }

    /// Two released signatures of one key on one chain conflict: two
    /// proposals for one slot, or two votes under Casper FFG's two
    /// conditions (P61 §8.5), the same target epoch or one surrounding the
    /// other. Two requests sign the same digest exactly when they are equal.
    fn conflict(a: &Req, b: &Req) -> bool {
        match (*a, *b) {
            (Req::Proposal(s, _), Req::Proposal(t, _)) => s == t && a != b,
            (Req::Vote(s1, t1, _), Req::Vote(s2, t2, _)) => {
                (t1 == t2 && a != b) || (s1 < s2 && t2 < t1) || (s2 < s1 && t1 < t2)
            }
            _ => false,
        }
    }

    /// The property: random proposal and vote requests by two processes on
    /// one folder, for two keys on two chains, never release two signatures
    /// that conflict. Between requests a process crashes (it drops its
    /// signers and reads the folder again), a request is cut after its
    /// write and before its signature leaves, a write's flush fails after
    /// its rename, and the power fails (every file goes back to its last
    /// durable contents, and every process starts again). A third of the
    /// requests ask again for the last one, as a node does after an error,
    /// and most are for one key on one chain, so they meet the record.
    #[test]
    fn random_requests_crashes_and_power_losses_never_sign_a_conflict() {
        const SEEDS: u64 = 40;
        const STEPS: usize = 60;
        let keys = [sk(1), sk(2)];
        let networks = [NID, NID2];
        let (mut signed, mut refused) = (0, 0);
        for seed in 0..SEEDS {
            let dir = temp_dir();
            let mut rng = Rng(seed);
            let mut processes: [std::collections::BTreeMap<(usize, usize), ChainSigner>; 2] = Default::default();
            let mut released: std::collections::BTreeMap<(usize, usize), Vec<Req>> = Default::default();
            let mut log: Vec<String> = Vec::new();
            let mut last: Option<(usize, usize, Req)> = None;
            for _ in 0..STEPS {
                let p = rng.below(2) as usize;
                match rng.below(20) {
                    0 => {
                        processes[p].clear();
                        log.push(format!("process {p} crashes"));
                        continue;
                    }
                    1 | 2 => {
                        flush::power_loss(&dir);
                        processes = Default::default();
                        log.push("power loss".into());
                        continue;
                    }
                    3..=5 => {
                        flush::fail_next();
                        log.push("the next write's flush fails".into());
                    }
                    _ => {}
                }
                let (k, c, req) = match last {
                    Some(l) if rng.below(3) == 0 => l,
                    _ if rng.below(5) == 0 => (rng.below(2) as usize, rng.below(2) as usize, Req::random(&mut rng)),
                    _ => (0, 0, Req::random(&mut rng)),
                };
                last = Some((k, c, req));
                let nid = networks[c];
                let s = processes[p]
                    .entry((k, c))
                    .or_insert_with(|| ChainSigner::open(&dir, keys[k].clone(), nid).unwrap());
                let result = req.sign(s);
                let cut = rng.below(8) == 0;
                log.push(format!(
                    "process {p}, key {k}, chain {c}: {req:?}: {}{}",
                    if result.is_ok() { "signed" } else { "not signed" },
                    if cut { ", cut before it left" } else { "" }
                ));
                if cut {
                    processes[p].clear();
                    continue;
                }
                let Ok(sig) = result else {
                    refused += 1;
                    continue;
                };
                signed += 1;
                assert!(keys[k].public_key().verify(&req.digest(&nid), &sig), "seed {seed}: {req:?}");
                if let Req::Vote(source, target, _) = req {
                    assert!(check_checkpoints(source, target).is_ok(), "seed {seed}: {req:?} fails check 3");
                }
                let mine = released.entry((k, c)).or_default();
                if let Some(x) = mine.iter().find(|x| conflict(x, &req)) {
                    panic!(
                        "seed {seed}: {req:?} conflicts with {x:?}, both signed:
{}",
                        log.join(
                            "
"
                        )
                    );
                }
                mine.push(req);
            }
            let _ = fs::remove_dir_all(&dir);
        }
        // Enough of both to mean something.
        assert!(signed > 300 && refused > 300, "{signed} signed, {refused} not");
    }

    /// Two signers on one folder, in two threads racing from a barrier, many
    /// times: one proposes slot 7 with block A and votes 2 to 5, the other
    /// proposes slot 7 with block B and votes 1 to 6, a surround. Exactly
    /// one proposal and one vote are released each time, and the record is
    /// what was released.
    #[test]
    fn two_signers_racing_release_one_proposal_and_one_vote() {
        let base = temp_dir();
        for t in 0..150 {
            let dir = base.join(t.to_string());
            fs::create_dir_all(&dir).unwrap();
            let bar = std::sync::Arc::new(std::sync::Barrier::new(2));
            let hs: Vec<_> = [("A", 2, 5), ("B", 1, 6)]
                .into_iter()
                .map(|(label, source, target)| {
                    let (dir, bar) = (dir.clone(), bar.clone());
                    std::thread::spawn(move || {
                        let s = signer(&dir);
                        bar.wait();
                        let p = s.sign_proposal(7, &root(label)).ok().map(|_| label);
                        let v = s.sign_vote(&vote(source, target, label)).ok().map(|_| (source, target, label));
                        (p, v)
                    })
                })
                .collect();
            let rs: Vec<_> = hs.into_iter().map(|h| h.join().unwrap()).collect();
            let ps: Vec<_> = rs.iter().filter_map(|r| r.0).collect();
            let vs: Vec<_> = rs.iter().filter_map(|r| r.1).collect();
            assert_eq!((ps.len(), vs.len()), (1, 1), "trial {t}: {rs:?}");
            let rec = signer(&dir).load().unwrap().unwrap();
            assert_eq!(rec.proposal.unwrap().digest, Some(chain_proposal_digest(&NID, 7, &root(ps[0]))));
            let (s, tg, l) = vs[0];
            assert_eq!(rec.vote.unwrap().digest, Some(chain_vote_digest(&NID, &vote(s, tg, l))));
        }
        let _ = fs::remove_dir_all(&base);
    }

    const CHILD_DIR: &str = "KEYS_CHAIN_SIGNER_CHILD_DIR";
    const CHILD_LABEL: &str = "KEYS_CHAIN_SIGNER_CHILD_LABEL";

    /// Each child's vote: 2 to 5, 1 to 6 (surrounds it) and 3 to 4 (inside
    /// it). Whichever signs first, the other two conflict with it.
    fn child_vote(label: &str) -> ChainVote {
        match label {
            "A" => vote(2, 5, label),
            "B" => vote(1, 6, label),
            _ => vote(3, 4, label),
        }
    }

    /// The child half of [`two_processes_release_one_proposal_and_one_vote`]:
    /// it acts only when the parent spawns this test binary with the
    /// environment set.
    #[test]
    fn chain_signer_child_process() {
        let (Some(dir), Ok(label)) = (std::env::var_os(CHILD_DIR), std::env::var(CHILD_LABEL)) else {
            return;
        };
        let dir = PathBuf::from(dir);
        let s = signer(&dir);
        // Ready, then wait for the parent's start signal, so the children
        // race.
        fs::write(dir.join(format!("ready-{label}")), b"ready").unwrap();
        let go = dir.join("go");
        let t0 = std::time::Instant::now();
        while !go.exists() {
            assert!(t0.elapsed().as_secs() < 60, "no start signal");
            std::thread::yield_now();
        }
        let line = |kind: &str, r: Result<Signature, ChainSignerError>| match r {
            Ok(sig) => format!("RESULT {kind} SIGNED {label} {}", hex::encode(sig.as_bytes())),
            Err(ChainSignerError::Refused(_)) => format!("RESULT {kind} REFUSED {label}"),
            Err(e) => format!("RESULT {kind} ERROR {label} {e}"),
        };
        println!("{}", line("P", s.sign_proposal(7, &root(&label))));
        println!("{}", line("V", s.sign_vote(&child_vote(&label))));
    }

    /// Three real processes (this test binary, spawned again) on one folder
    /// and one key, racing for slot 7 with three blocks and for three votes
    /// that conflict pairwise, many times: exactly one proposal and one vote
    /// are released each time, whatever the interleaving.
    #[test]
    fn two_processes_release_one_proposal_and_one_vote() {
        if std::env::var_os(CHILD_DIR).is_some() {
            return;
        }
        let exe = std::env::current_exe().unwrap();
        let base = temp_dir();
        let pk = sk(42).public_key();
        for t in 0..60 {
            let dir = base.join(t.to_string());
            fs::create_dir_all(&dir).unwrap();
            let children: Vec<_> = ["A", "B", "C"]
                .iter()
                .map(|label| {
                    std::process::Command::new(&exe)
                        .args(["--exact", "chain_signer::tests::chain_signer_child_process", "--nocapture"])
                        .args(["--test-threads=1"])
                        .env(CHILD_DIR, &dir)
                        .env(CHILD_LABEL, label)
                        .stdout(std::process::Stdio::piped())
                        .stderr(std::process::Stdio::null())
                        .spawn()
                        .unwrap()
                })
                .collect();
            // Every child has started and opened its signer before any
            // may sign.
            let t0 = std::time::Instant::now();
            while !["A", "B", "C"].iter().all(|l| dir.join(format!("ready-{l}")).exists()) {
                assert!(t0.elapsed().as_secs() < 60, "trial {t}: a child never got ready");
                std::thread::yield_now();
            }
            fs::write(dir.join("go"), b"go").unwrap();
            let mut signed = Vec::new();
            let mut refused = 0;
            for c in children {
                let out = c.wait_with_output().unwrap();
                assert!(out.status.success());
                let text = String::from_utf8(out.stdout).unwrap();
                // libtest may print the test's name on the same line first.
                for line in text.lines().filter_map(|l| l.find("RESULT ").map(|i| &l[i..])) {
                    let f: Vec<&str> = line.split(' ').collect();
                    match f[2] {
                        "SIGNED" => signed.push((f[1].to_string(), f[3].to_string(), f[4].to_string())),
                        "REFUSED" => refused += 1,
                        _ => panic!("trial {t}: {line}"),
                    }
                }
            }
            assert_eq!(signed.len() + refused, 6, "trial {t}: every child answered both requests");
            let rec = signer(&dir).load().unwrap().unwrap();
            for kind in ["P", "V"] {
                let mine: Vec<_> = signed.iter().filter(|s| s.0 == kind).collect();
                assert_eq!(mine.len(), 1, "trial {t}: {signed:?}");
                let (_, label, sig) = mine[0];
                let d = if kind == "P" {
                    chain_proposal_digest(&NID, 7, &root(label))
                } else {
                    chain_vote_digest(&NID, &child_vote(label))
                };
                let sig = Signature::from_bytes(&hex::decode(sig).unwrap()).unwrap();
                assert!(pk.verify(&d, &sig));
                let recorded = if kind == "P" { rec.proposal.unwrap().digest } else { rec.vote.unwrap().digest };
                assert_eq!(recorded, Some(d), "trial {t}: the record is what was released");
            }
        }
        let _ = fs::remove_dir_all(&base);
    }

    /// The attestation property: random requests by two processes on one
    /// folder never release, for one day and round, two roots, one root
    /// with two classes, two ABSTAINs, or ABSTAIN after a root: only an
    /// ABSTAIN, then at most one root. Between requests a process crashes
    /// (it drops its signer and reads the folder again), a request is cut
    /// after its write and before its signature leaves, a write's flush
    /// fails after its rename, and the rounds move on. A third of the
    /// requests ask again for the last one, as a node does after an error.
    #[test]
    fn random_attestations_and_crashes_never_sign_two_roots() {
        const SEEDS: u64 = 30;
        const STEPS: usize = 80;
        let pk = sk(42).public_key();
        let (mut signed, mut not_signed) = (0, 0);
        for seed in 0..SEEDS {
            let dir = temp_dir();
            let mut rng = Rng(1000 + seed);
            let mut processes: [Option<ChainSigner>; 2] = [None, None];
            let mut released: std::collections::BTreeMap<(u32, u32), Vec<TdhAttestation>> = Default::default();
            let mut log: Vec<String> = Vec::new();
            let mut last: Option<TdhAttestation> = None;
            let mut base = ROUND;
            for _ in 0..STEPS {
                let p = rng.below(2) as usize;
                match rng.below(20) {
                    0 => {
                        processes[p] = None;
                        log.push(format!("process {p} crashes"));
                        continue;
                    }
                    1..=3 => {
                        flush::fail_next();
                        log.push("the next write's flush fails".into());
                    }
                    4 => {
                        base += 1;
                        log.push(format!("the rounds move on to {base}"));
                    }
                    _ => {}
                }
                let req = match last {
                    Some(l) if rng.below(3) == 0 => l,
                    _ => {
                        let label = ["", "a", "b"][rng.below(3) as usize];
                        let (day, round) = (DAY + rng.below(2) as u32, base - 1 + rng.below(3) as u32);
                        attest(day, round, label, 1 + rng.below(2) as u8)
                    }
                };
                last = Some(req);
                let s = processes[p].get_or_insert_with(|| signer(&dir));
                let result = s.sign_attest(&req);
                let cut = rng.below(8) == 0;
                log.push(format!(
                    "process {p}: {req:?}: {}{}",
                    if result.is_ok() { "signed" } else { "not signed" },
                    if cut { ", cut before it left" } else { "" }
                ));
                if cut {
                    processes[p] = None;
                    continue;
                }
                let Ok(sig) = result else {
                    not_signed += 1;
                    continue;
                };
                signed += 1;
                assert!(pk.verify(&req.digest(&NID), &sig), "seed {seed}: {req:?}");
                let mine = released.entry((req.day, req.round)).or_default();
                let allowed = match mine.as_slice() {
                    [] => true,
                    [first] => first == &req || (first.is_abstain() && !req.is_abstain()),
                    // After the root, only the root again: never the ABSTAIN.
                    [_, root] => &req == root,
                    _ => false,
                };
                assert!(allowed, "seed {seed}: {req:?} released after {mine:?}:\n{}", log.join("\n"));
                if !mine.contains(&req) {
                    mine.push(req);
                }
            }
            let _ = fs::remove_dir_all(&dir);
        }
        // Enough of both to mean something.
        assert!(signed > 200 && not_signed > 200, "{signed} signed, {not_signed} not");
    }
}
