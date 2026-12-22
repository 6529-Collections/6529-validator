//! This node's duties as one extension point (ENGINE.md 5): the key ring's
//! step, the planner, the start floor, the proposer, the voter, the joiner
//! and the attester, each a [`Duty`], behind the driver's one
//! [`DutyPort`], sharing the chain signers and each epoch's plan
//! ([`Shared`]), which the planner draws early in each pass.
//!
//! - The key ring's step ([`Duties::with_key_ring`],
//!   `crate::keyring::Reconcile`) runs first, once a slot: a key made on
//!   this computer while the node runs joins the signer held, so the start
//!   floor's step floors it before any duty signs with it, and a key gone
//!   from the ring leaves it. The planner, after it, draws the plans again
//!   when the own keys changed.
//! - Of the duties that sign, the proposer runs first, so a block lands by
//!   its stop time; then the voter; then the joiner (`super::joiner`), once
//!   a slot, this node's own joins and rejoins; then the attester
//!   (`super::attest`), the network's TDH attestations and this node's own
//!   (rule version 5). [`Duties`] is due when the proposer or the voter
//!   is.
//! - Nothing runs before the node has read each own key's chain record
//!   (`Inboxes::floor_loaded`, once at start). With the start floor wired
//!   ([`Duties::with_start_floor`], as the node does), each own key signs
//!   nothing until its start floor is written: [`Signer::key`] gives a
//!   stand-in that refuses every signature until then. The step runs
//!   after the planner in the first pass with a trusted clock and
//!   following, before every duty that signs, and writes the floor for a
//!   key whose record is missing or older than what the chain shows
//!   (`super::start_floor`; P61 8.6, the node's rule).
//! - Every signature comes from this node's one signer per own key
//!   ([`Signer`]), which writes its record before it returns a signature:
//!   a second proposal for a slot, or a double or surround vote, is
//!   refused by the record itself, across a restart too. So a node that
//!   proposes and votes in one slot signs each message once, whichever
//!   duty asks.
//! - A duty tells the other what it did through [`Shared`]: the proposer's
//!   own block for its slot, which the voter votes for in the same pass,
//!   without waiting a pass for the import's outcome.

use std::collections::BTreeMap;

use chain_tx::hash::B32;

use super::chain::Chain;
use super::ports::{Cx, DutyPort};
use crate::sm::forkchoice::ChainVote;

/// A signature, BLS over G2.
pub type Signature = [u8; 96];

/// Why a signer refused: below its floors, another digest for the slot, a
/// double or surround vote, a stopped key, or its file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignRefused(pub String);

/// One own key's attestation of a TDH day in a round (rule version 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttestSign {
    pub day: u32,
    pub round: u32,
    pub agree_root: B32,
    pub source_class: u8,
}

/// One own key's attestation of a finalized Ethereum block in a round
/// (rule version 13's ETH_HEAD_ATTEST): what `ethAttestDigest` signs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EthAttestSign {
    pub chain_id: u64,
    pub round: u32,
    pub attest_root: B32,
    pub source_class: u8,
}

/// One own key's chain signer, as the duties use it. The node implements
/// it over the keys crate's `ChainSigner`, whose calls take `&self` and
/// read and write their record on every request.
pub trait KeySigner: Send + Sync {
    fn key_id(&self) -> B32;

    /// `ChainSigner::sign_randao`: the epoch's randaoReveal, part of the
    /// block's header and so of its root. It reads no record.
    fn sign_randao(&self, epoch: u64) -> Result<Signature, SignRefused>;

    /// `ChainSigner::sign_proposal`: the record first, then the signature.
    fn sign_proposal(&self, slot: u64, block_root: &B32) -> Result<Signature, SignRefused>;

    /// `ChainSigner::sign_vote`: `decide_vote` against the record, the
    /// record, then the signature.
    fn sign_vote(&self, vote: &ChainVote) -> Result<Signature, SignRefused>;

    /// `ChainSigner::sign_rejoin`: the key's rejoin of `account` on `day`
    /// (rule version 2's AUTH kind 3). It reads and writes no record. A
    /// signer that makes none refuses.
    fn sign_rejoin(&self, account: &B32, day: u32) -> Result<Signature, SignRefused> {
        let _ = (account, day);
        Err(SignRefused("this signer makes no rejoin signature".into()))
    }

    /// `ChainSigner::sign_attest`: the key's attestation of a TDH day in a
    /// round (rule version 5), one root per day and round, the record
    /// first, then the signature. A signer that makes none refuses.
    fn sign_attest(&self, a: &AttestSign) -> Result<Signature, SignRefused> {
        let _ = a;
        Err(SignRefused("this signer makes no attestation".into()))
    }

    /// `ChainSigner::sign_eth_head`: the key's attestation of a finalized
    /// Ethereum block in a round (rule version 13). It reads and writes no
    /// record; the duty signs one root a (number, round). A signer that
    /// makes none refuses.
    fn sign_eth_head(&self, a: &EthAttestSign) -> Result<Signature, SignRefused> {
        let _ = a;
        Err(SignRefused("this signer makes no Ethereum head attestation".into()))
    }

    /// A devnet's equivocation case only (`crate::devnet_knobs`'s
    /// `attest-twice`): a second root for a (day, round) whose first root
    /// the key signed, past its one-root record
    /// (`ChainSigner::sign_attest_second_devnet`). Every signer refuses
    /// but the node's own on a day a devnet's knob names.
    fn sign_attest_second(&self, a: &AttestSign) -> Result<Signature, SignRefused> {
        let _ = a;
        Err(SignRefused("this signer makes no second root".into()))
    }

    /// The key's records on this network as they are on disk, for the
    /// start floor (`super::start_floor`): `Ok(None)` for a part with no
    /// file, `Err` for one that doesn't read or is of a newer form. By
    /// default none, which the start floor floors.
    fn records(&self) -> Records {
        Records { chain: Ok(None), attest: Ok(None) }
    }

    /// `ChainSigner::start_floor`: this network's chain record raised to
    /// the floor `chain`, and its attest record closed through `round`,
    /// each only when given, durably, before the key signs again. By
    /// default refused, so a signer that doesn't write the floor, a
    /// wrapper that doesn't pass it on among them, stays held rather than
    /// signing without it.
    fn start_floor(
        &self,
        chain: Option<keys::chain_signer::ChainFloor>,
        round: Option<u32>,
    ) -> Result<(), SignRefused> {
        let _ = (chain, round);
        Err(SignRefused("this signer writes no start floor".into()))
    }
}

/// One key's records on its network, as [`KeySigner::records`] reads them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Records {
    pub chain: Result<Option<keys::chain_signer::ChainRecord>, String>,
    pub attest: Result<Option<keys::chain_signer::AttestRecord>, String>,
}

/// Why a held key's stand-in refuses ([`Signer::hold_all`]).
pub const HELD: &str = "no signature before this computer writes the key's start floor";

/// A held key's stand-in: every signature refused, nothing read or written.
struct Held(B32);

impl KeySigner for Held {
    fn key_id(&self) -> B32 {
        self.0
    }
    fn sign_randao(&self, _: u64) -> Result<Signature, SignRefused> {
        Err(SignRefused(HELD.into()))
    }
    fn sign_proposal(&self, _: u64, _: &B32) -> Result<Signature, SignRefused> {
        Err(SignRefused(HELD.into()))
    }
    fn sign_vote(&self, _: &ChainVote) -> Result<Signature, SignRefused> {
        Err(SignRefused(HELD.into()))
    }
    fn sign_rejoin(&self, _: &B32, _: u32) -> Result<Signature, SignRefused> {
        Err(SignRefused(HELD.into()))
    }
    fn sign_attest(&self, _: &AttestSign) -> Result<Signature, SignRefused> {
        Err(SignRefused(HELD.into()))
    }
    fn sign_attest_second(&self, _: &AttestSign) -> Result<Signature, SignRefused> {
        Err(SignRefused(HELD.into()))
    }
    fn sign_eth_head(&self, _: &EthAttestSign) -> Result<Signature, SignRefused> {
        Err(SignRefused(HELD.into()))
    }
}

/// This node's signers, one per own key, by keyId, all on one network.
#[derive(Default)]
pub struct Signer {
    keys: BTreeMap<B32, Box<dyn KeySigner>>,
    /// Own keys whose start floor isn't written yet, each with its
    /// stand-in ([`Signer::hold_all`]).
    held: BTreeMap<B32, Held>,
    /// While every own key is held whatever its start floor, each key's
    /// stand-in ([`Signer::pause`]).
    paused: Option<BTreeMap<B32, Held>>,
}

impl Signer {
    pub fn new(keys: impl IntoIterator<Item = Box<dyn KeySigner>>) -> Signer {
        Signer { keys: keys.into_iter().map(|k| (k.key_id(), k)).collect(), held: BTreeMap::new(), paused: None }
    }

    /// The signer of own key `key_id`; for a held key, or any key while the
    /// signer is paused, its stand-in, which refuses every signature.
    pub fn key(&self, key_id: &B32) -> Option<&dyn KeySigner> {
        if let Some(p) = &self.paused {
            return p.get(key_id).map(|h| h as &dyn KeySigner);
        }
        if let Some(h) = self.held.get(key_id) {
            return Some(h);
        }
        self.keys.get(key_id).map(|k| k.as_ref())
    }

    /// While `on`, every own key, and each that joins meanwhile, gives the
    /// same stand-in a held key gives ([`Signer::key`]): nothing signs with
    /// any, whatever its start floor, which the start floor's step still
    /// writes. The node pauses its signer while it can't tell which of its
    /// keys the holder retired (`crate::keyring::Reconcile`). Off, each key
    /// signs again as its start floor allows.
    pub fn pause(&mut self, on: bool) {
        self.paused = on.then(|| self.keys.keys().map(|k| (*k, Held(*k))).collect());
    }

    /// Whether the signer is paused ([`Signer::pause`]).
    pub fn paused(&self) -> bool {
        self.paused.is_some()
    }

    /// The own keys, ascending, held ones too: the plans hold their seats
    /// and turns.
    pub fn key_ids(&self) -> impl Iterator<Item = &B32> {
        self.keys.keys()
    }

    /// Every own key held: until [`Signer::release`], [`Signer::key`] gives
    /// it as a stand-in that refuses every signature, so nothing signs with
    /// it before its start floor is written (`super::start_floor`).
    pub fn hold_all(&mut self) {
        self.held = self.keys.keys().map(|k| (*k, Held(*k))).collect();
    }

    /// The keys held, ascending.
    pub fn held(&self) -> impl Iterator<Item = &B32> {
        self.held.keys()
    }

    /// Key `key_id` signs again through its own signer.
    pub(crate) fn release(&mut self, key_id: &B32) {
        self.held.remove(key_id);
    }

    /// The signer of own key `key_id` itself, held or not: the start
    /// floor's read and write.
    pub(crate) fn own(&self, key_id: &B32) -> Option<&dyn KeySigner> {
        self.keys.get(key_id).map(|k| k.as_ref())
    }

    /// Own key `k`, one made while the node runs, joins held, as every key
    /// is at start ([`Signer::hold_all`]): its stand-in refuses every
    /// signature until the start floor's step has written its floor, or
    /// found it needs none, and released it (`crate::keyring::Reconcile`).
    /// A key already here is left as it is; `false` then.
    pub(crate) fn add_held(&mut self, k: Box<dyn KeySigner>) -> bool {
        let key_id = k.key_id();
        if self.keys.contains_key(&key_id) {
            return false;
        }
        self.held.insert(key_id, Held(key_id));
        if let Some(p) = self.paused.as_mut() {
            p.insert(key_id, Held(key_id));
        }
        self.keys.insert(key_id, k);
        true
    }

    /// Own key `key_id` leaves: nothing signs with it from now on, held or
    /// not. `false` when it wasn't here.
    pub(crate) fn remove(&mut self, key_id: &B32) -> bool {
        self.held.remove(key_id);
        if let Some(p) = self.paused.as_mut() {
            p.remove(key_id);
        }
        self.keys.remove(key_id).is_some()
    }
}

/// One own key's seat in a committee of a slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seat {
    pub slot: u64,
    pub committee: u32,
    /// Its position in the committee, and the committee's size.
    pub position: u32,
    pub size: u32,
    pub key_id: B32,
}

/// An epoch's duties as the head's view draws them: computed when the head
/// first reaches the epoch before, and drawn again when the head moves to a
/// branch where the epoch's seed or the day's roster differs.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Plan {
    pub epoch: u64,
    /// `seedMix(epoch)` and the roster root the draw read.
    pub seed: B32,
    pub roster_root: B32,
    /// The head chain's state's justified checkpoint at the epoch's first
    /// slot: a vote's source, which a block including the vote checks
    /// against its own `currJustified` (8.3's source rule).
    pub source: crate::sm::forkchoice::ChainCheckpoint,
    /// Each slot's proposer keyId, in slot order from the epoch's first.
    pub proposers: Vec<B32>,
    /// Each slot's backup keyId (8.2 from rule version 4), in slot order
    /// from the epoch's first; `None` for a slot with no backup.
    pub backups: Vec<Option<B32>>,
    /// This node's own slots to propose, with the key.
    pub own_proposals: Vec<(u64, B32)>,
    /// This node's own slots whose backup it is (8.2), with the key: the
    /// backup duty's turns.
    pub own_backups: Vec<(u64, B32)>,
    /// This node's own keys' committee seats.
    pub own_seats: Vec<Seat>,
}

/// What the two duties share.
#[derive(Default)]
pub struct Shared {
    pub signer: Signer,
    /// The plans held, by epoch.
    pub plans: BTreeMap<u64, Plan>,
    /// The last block the proposer built and imported, with its slot: the
    /// voter's to vote for in its slot without waiting for the import's
    /// outcome. A backup's block (8.2) is one too; from rule version 4 the
    /// voter votes it only at the deadline, as fork choice boosts it at
    /// rank 1.
    pub proposed: Option<(u64, B32)>,
    /// The TDH attestations this node holds (rule version 5): the
    /// attester's checked and own, the proposer's pick. Behind a lock only
    /// so the proposer, which reads `Shared` while it holds a key's
    /// signer, can pick from it: every duty runs on the driver's thread.
    pub attests: std::sync::Mutex<super::attest::AttestPool>,
    /// The Ethereum head attestations this node holds (rule version 13),
    /// shared with the proposer's pick as `attests` is.
    pub eth_attests: std::sync::Mutex<super::eth_attest::EthPool>,
    /// Own keys whose TDH attestations the start floor closed, each with
    /// the round it closed them through (`super::start_floor`): the
    /// attester says so for a day they don't attest.
    pub start_closed: BTreeMap<B32, u32>,
}

/// One of this node's duties.
pub trait Duty<C: Chain>: Send {
    /// Whether it is due at `now_ms` ([`DutyPort::due`]).
    fn due(&self, now_ms: u64) -> bool;

    /// Its work now, with what the duties share.
    fn run(&mut self, cx: &mut Cx<'_, C>, shared: &mut Shared);
}

/// The key ring's step, the planner, the start floor, the proposer, the
/// voter, the joiner and the attester behind the driver's one duties port,
/// in that order.
pub struct Duties<C: Chain> {
    /// Brings the signer's keys in line with the node's key ring once a
    /// slot ([`Duties::with_key_ring`]).
    key_ring: Option<Box<dyn Duty<C>>>,
    /// Fills [`Shared::plans`] (`super::planner::Planner`).
    pub planner: Option<Box<dyn Duty<C>>>,
    /// Writes each own key's start floor and lets it sign
    /// ([`Duties::with_start_floor`]).
    start_floor: Option<Box<dyn Duty<C>>>,
    pub proposer: Option<Box<dyn Duty<C>>>,
    pub voter: Option<Box<dyn Duty<C>>>,
    /// This node's own joins and rejoins (`super::joiner::Joiner`).
    pub joiner: Option<Box<dyn Duty<C>>>,
    /// The network's TDH attestations checked and this node's own signed
    /// (`super::attest::Attester`, rule version 5).
    pub attester: Option<Box<dyn Duty<C>>>,
    /// The network's Ethereum head attestations checked and this node's
    /// own signed (`super::eth_attest::EthAttester`, rule version 13).
    pub eth_attester: Option<Box<dyn Duty<C>>>,
    /// A devnet's champion signing service, where the devnet's genesis
    /// names a committee: the node's. It runs last, and no chain rule
    /// reads anything it does.
    pub champion_keys: Option<Box<dyn Duty<C>>>,
    pub shared: Shared,
}

impl<C: Chain> Duties<C> {
    pub fn new(shared: Shared) -> Duties<C> {
        Duties {
            key_ring: None,
            planner: None,
            start_floor: None,
            proposer: None,
            voter: None,
            joiner: None,
            attester: None,
            eth_attester: None,
            champion_keys: None,
            shared,
        }
    }

    /// The key ring's step (`crate::keyring::Reconcile`), as the node wires
    /// it beside [`Duties::with_start_floor`]: once a slot, first in the
    /// pass, a key the ring holds and the signer doesn't joins the signer
    /// held ([`Signer::add_held`]), so the start floor's step floors it
    /// before any duty signs with it, and a key the ring no longer holds
    /// leaves it ([`Signer::remove`]). The planner draws the plans again
    /// in the same pass when the own keys change.
    pub fn with_key_ring(&mut self, step: Box<dyn Duty<C>>) {
        self.key_ring = Some(step);
    }

    /// The start floor's step (`super::start_floor::StartFloor`), as the
    /// node wires it: every own key is held from now on, signing nothing
    /// ([`Signer::hold_all`]), until the step has written its floor or
    /// found it needs none, and released it. The step runs after the
    /// planner in each pass, before every duty that signs.
    pub fn with_start_floor(&mut self, step: Box<dyn Duty<C>>) {
        self.shared.signer.hold_all();
        self.start_floor = Some(step);
    }
}

impl<C: Chain> DutyPort<C> for Duties<C> {
    fn due(&self, now_ms: u64) -> bool {
        self.proposer.as_ref().is_some_and(|d| d.due(now_ms)) || self.voter.as_ref().is_some_and(|d| d.due(now_ms))
    }

    fn run(&mut self, cx: &mut Cx<'_, C>) {
        // Nothing runs before the node has read each own key's chain
        // record (Inboxes::floor_loaded).
        if !cx.signer_floor_loaded() {
            return;
        }
        // The own keys first, so the planner draws with a key added while
        // running and the start floor's step holds it from this pass on.
        if let Some(k) = self.key_ring.as_mut() {
            k.run(cx, &mut self.shared);
        }
        // A duty that halts the chain (Cx::halt) ends the pass's duties:
        // none after it signs or publishes before the driver stops.
        // The planner's time goes to the duties after it (`Cx::times`): the
        // proposer's turn line says where a turn's time went.
        if let Some(p) = self.planner.as_mut() {
            let t = std::time::Instant::now();
            p.run(cx, &mut self.shared);
            cx.set_plan_time(t.elapsed());
        }
        if cx.halted() {
            return;
        }
        // Each held key's start floor, before any duty signs with it; a key
        // still held signs nothing (Signer::key's stand-in).
        if let Some(f) = self.start_floor.as_mut() {
            f.run(cx, &mut self.shared);
        }
        if cx.halted() {
            return;
        }
        if let Some(p) = self.proposer.as_mut() {
            p.run(cx, &mut self.shared);
        }
        if cx.halted() {
            return;
        }
        if let Some(v) = self.voter.as_mut() {
            v.run(cx, &mut self.shared);
        }
        if cx.halted() {
            return;
        }
        if let Some(j) = self.joiner.as_mut() {
            j.run(cx, &mut self.shared);
        }
        if cx.halted() {
            return;
        }
        if let Some(a) = self.attester.as_mut() {
            a.run(cx, &mut self.shared);
        }
        if cx.halted() {
            return;
        }
        if let Some(e) = self.eth_attester.as_mut() {
            e.run(cx, &mut self.shared);
        }
        if cx.halted() {
            return;
        }
        if let Some(k) = self.champion_keys.as_mut() {
            k.run(cx, &mut self.shared);
        }
    }
}
