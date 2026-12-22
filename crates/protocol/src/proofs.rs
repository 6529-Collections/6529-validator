//! T proofs on the network (P53 §4.6, §8.2, §8.3; D119): when a TProof is
//! valid, which ones a node forwards on the `proofs` topic, and which ones it
//! serves on `/6529/validator/1/sync/proofs`.
//!
//! - [`check`]: a TProof is valid when its statement names this network,
//!   its `tdhRuleId` is the rule version the network runs for its cycle, its
//!   `cycleRoot` is the root of its own header, its `programVKey` is one
//!   published with a release of that program, and the proof verifies
//!   against that key with the statement as its public output. The proof
//!   systems (SP1 for program A, RISC Zero for program B) stay behind
//!   [`ProofVerifier`]: this crate has no I/O and no prover.
//! - [`ProofPool`]: a node forwards the first valid proof it holds for each
//!   cycle, program and statement apart from its anchor (the two anchor
//!   words differ by prover), and at most four proofs per peer per cycle
//!   [E]; the rest, and proofs naming a cycle after the receiver's or one
//!   it no longer keeps, are ignored before any proof is verified. A proof of a
//!   root other than the receiver's certificate is still forwarded, once,
//!   with an alarm: one of the two is wrong.
//! - [`ProofPool::serve`]: for a cycle, or a range of at most 64 [E], the
//!   first valid proof received per program, ascending cycleDay.
//!
//! Whether a certificate is then marked proven (both programs, equal
//! outputs apart from the anchor, the certificate's root, the chain to cycle
//! N-1) is decided over the statements the pool holds
//! ([`TStatement::same_output`], [`TStatement::follows`]).

use crate::messages::{Program, TProof, TStatement};
use crate::schema::{PROOFS_PER_PEER_PER_CYCLE, SYNC_PROOFS_CYCLES_MAX};
use crate::B32;
use std::collections::{BTreeMap, BTreeSet};

/// The proof systems, outside this crate: SP1 for program A, RISC Zero for
/// program B.
pub trait ProofVerifier {
    /// Whether `proof` verifies under `vkey`, a verifying key of `program`,
    /// with `statement` (800 bytes) as its public output.
    fn verify(&self, program: Program, vkey: &B32, statement: &[u8], proof: &[u8]) -> bool;
}

/// What a node checks a TProof against.
pub struct ProofRules<'a> {
    /// This network's NETWORK_ID (P53 §3.1).
    pub network_id: B32,
    /// The `tdhRuleId` the network runs for a cycle, when the node knows it.
    pub rule_id: &'a dyn Fn(u32) -> Option<B32>,
    /// The verifying keys published with the releases of each program
    /// (P53 §4.6, program identity).
    pub vkeys: &'a BTreeSet<(Program, B32)>,
    pub verifier: &'a dyn ProofVerifier,
}

/// Why a TProof is not valid for this node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofError {
    /// The statement names another network.
    OtherNetwork,
    /// The statement's `cycleRoot` is not the root of its own header, which
    /// no program emits.
    RootMismatch,
    /// The node does not know the rule version for the cycle, or the
    /// statement names another one: it may be a cycle ahead of the node,
    /// or a release the node does not run. Not the relayer's fault.
    OtherRule,
    /// No release of the program published this verifying key, as far as
    /// the node knows: perhaps a newer one. Not the relayer's fault.
    UnknownKey,
    /// The proof does not verify.
    Unproven,
}

impl ProofError {
    /// Whether relaying such a proof is a fault (gossip Reject, which costs
    /// the relayer score), rather than something the node cannot judge
    /// (gossip Ignore).
    pub fn is_fault(self) -> bool {
        matches!(self, ProofError::OtherNetwork | ProofError::RootMismatch | ProofError::Unproven)
    }
}

/// P53 §4.6: whether `p` is valid for this node. The cheap checks come
/// first; the proof is verified last.
pub fn check(p: &TProof, rules: &ProofRules<'_>) -> Result<(), ProofError> {
    let s = &p.statement;
    if s.network_id != rules.network_id {
        return Err(ProofError::OtherNetwork);
    }
    // P53 §4.2's cycle root, whatever root votes sign (VA1).
    if s.cycle_root != s.header().root(&rules.network_id) {
        return Err(ProofError::RootMismatch);
    }
    if (rules.rule_id)(s.cycle_day) != Some(s.tdh_rule_id) {
        return Err(ProofError::OtherRule);
    }
    if !rules.vkeys.contains(&(p.program, p.program_vkey)) {
        return Err(ProofError::UnknownKey);
    }
    if !rules.verifier.verify(p.program, &p.program_vkey, &s.to_bytes(), &p.proof) {
        return Err(ProofError::Unproven);
    }
    Ok(())
}

/// What became of a TProof a peer relayed ([`ProofPool::admit`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admission {
    /// Valid, and the first the node holds of its program and statement
    /// apart from the anchor: forward it (gossip Accept). `alarm` is set
    /// when its `cycleRoot` is not the root of the node's own certificate
    /// for the cycle: one of the two is wrong.
    Forward { alarm: bool },
    /// The node already holds a proof of this program and statement apart
    /// from the anchor: not forwarded, not verified (gossip Ignore).
    Duplicate,
    /// The peer relayed four proofs for this cycle already: ignored before
    /// any check (gossip Ignore).
    OverPeerLimit,
    /// It names a cycle after the receiver's current one, for which no
    /// proof can exist yet, or one before the cycles the pool still keeps
    /// ([`ProofPool::prune_before`]): ignored before any check or count
    /// (gossip Ignore), so cycles a peer makes up hold no state (the
    /// security review's proof of concept for the proof pool).
    OutOfRange,
    /// Not valid ([`ProofError::is_fault`] says Reject or Ignore).
    Invalid(ProofError),
}

/// A sync/proofs request: one cycleDay, or a range of at most
/// [`SYNC_PROOFS_CYCLES_MAX`] (P53 §8.3 [E]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProofRange {
    first: u32,
    last: u32,
}

impl ProofRange {
    /// `first..=last`; `None` when it is empty or longer than 64 cycles.
    pub fn new(first: u32, last: u32) -> Option<Self> {
        (first <= last && last - first < SYNC_PROOFS_CYCLES_MAX).then_some(ProofRange { first, last })
    }

    /// One cycle.
    pub fn one(cycle_day: u32) -> Self {
        ProofRange { first: cycle_day, last: cycle_day }
    }

    pub fn first(&self) -> u32 {
        self.first
    }

    pub fn last(&self) -> u32 {
        self.last
    }
}

/// The T proofs a node holds, keyed by peers of type `P` (a libp2p peer ID
/// in the node; this crate does no networking).
#[derive(Clone, Debug)]
pub struct ProofPool<P> {
    /// The first valid proof received per cycle and program: what
    /// sync/proofs serves.
    first: BTreeMap<(u32, Program), TProof>,
    /// Every valid proof forwarded, as (cycleDay, program, the statement's
    /// hash without its anchor).
    forwarded: BTreeSet<(u32, Program, B32)>,
    /// Proofs each peer relayed, per cycle.
    relayed: BTreeMap<(u32, P), u32>,
    /// The first cycle kept: the last [`ProofPool::prune_before`].
    floor: u32,
}

impl<P> Default for ProofPool<P> {
    fn default() -> Self {
        ProofPool { first: BTreeMap::new(), forwarded: BTreeSet::new(), relayed: BTreeMap::new(), floor: 0 }
    }
}

impl<P: Ord + Clone> ProofPool<P> {
    pub fn new() -> Self {
        Self::default()
    }

    /// P53 §8.2's forwarding rule for a proof `from` relayed, received in
    /// cycle `current`. `own_root` is the root of the node's own certificate
    /// for the proof's cycle, if it has one. `check` is [`check`] with the
    /// node's rules; it runs only for a proof of a cycle from the pool's
    /// floor to `current` ([`Admission::OutOfRange`] otherwise), under the
    /// peer's limit and not already held, so a flood of copies, or of
    /// made-up cycles, costs no verification and holds no state.
    pub fn admit(
        &mut self,
        from: &P,
        proof: TProof,
        current: u32,
        own_root: Option<B32>,
        check: impl FnOnce(&TProof) -> Result<(), ProofError>,
    ) -> Admission {
        if proof.cycle_day > current || proof.cycle_day < self.floor {
            return Admission::OutOfRange;
        }
        let n = self.relayed.entry((proof.cycle_day, from.clone())).or_insert(0);
        if *n >= PROOFS_PER_PEER_PER_CYCLE {
            return Admission::OverPeerLimit;
        }
        *n += 1;
        let key = (proof.cycle_day, proof.program, proof.statement.anchorless_hash());
        if self.forwarded.contains(&key) {
            return Admission::Duplicate;
        }
        if let Err(e) = check(&proof) {
            return Admission::Invalid(e);
        }
        self.forwarded.insert(key);
        let alarm = own_root.is_some_and(|r| r != proof.statement.cycle_root);
        self.first.entry((proof.cycle_day, proof.program)).or_insert(proof);
        Admission::Forward { alarm }
    }

    /// The first valid proof received for `cycle_day` from `program`.
    pub fn held(&self, cycle_day: u32, program: Program) -> Option<&TProof> {
        self.first.get(&(cycle_day, program))
    }

    /// The answer to a sync/proofs request (P53 §8.3): at most one proof per
    /// program and cycle, the first valid one received, ascending cycleDay
    /// (program A before program B).
    pub fn serve(&self, range: ProofRange) -> Vec<&TProof> {
        self.first.range((range.first, Program::A)..=(range.last, Program::B)).map(|(_, p)| p).collect()
    }

    /// Forget every cycle before `cycle_day`, and admit none from then on.
    /// The floor never moves back.
    pub fn prune_before(&mut self, cycle_day: u32) {
        self.floor = self.floor.max(cycle_day);
        let floor = self.floor;
        self.first.retain(|k, _| k.0 >= floor);
        self.forwarded.retain(|k| k.0 >= floor);
        self.relayed.retain(|k, _| k.0 >= floor);
    }
}

impl TStatement {
    /// P52 TP8's chaining: this statement, for cycle N, continues `prev`,
    /// the statement accepted for N-1. Its `prevCutNumber`, `prevCutHash`,
    /// `prevHistoryRoot` and `prevHistoryCount` are `prev`'s `cutNumber`,
    /// `cutHash`, `historyRoot` and `historyCount` (P53 §4.6).
    pub fn follows(&self, prev: &TStatement) -> bool {
        prev.cycle_day.checked_add(1) == Some(self.cycle_day)
            && self.prev_cut_number == prev.cut_number
            && self.prev_cut_hash == prev.cut_hash
            && self.prev_history_root == prev.history_root
            && self.prev_history_count == prev.history_count
    }
}
