//! This node's chain keys, as the duties see them (ENGINE.md 5).
//!
//! The duties sign through [`keys::chain_signer::ChainSigner`] alone,
//! which writes each key's record durably before a proposal or vote
//! signature leaves it (P61 8.6). They never open a keystore: the node
//! does, and hands the engine a [`KeyRing`]. The duties' signer starts
//! with the keys the ring holds when the engine opens ([`duty_signer`]).
//! A key made on this computer while the engine runs is in the ring from
//! the next call on, and [`Reconcile`] brings it into the duties within a
//! slot, with no restart: held, so the start floor's step writes its start
//! floor first, by the same rules as for a key at start, before it signs
//! anything; the plans are drawn again with its seats and turns. A key
//! whose signer opens only later joins the same way, and a key the ring no
//! longer holds leaves the duties: one its holder retired among them, which
//! the ring never holds again ([`KeyRing::retired`]). A key that hasn't
//! started signing [`KEY_IDLE_MS`] after it could, the node following the
//! chain on a trusted clock, is named for the node's CHAIN_KEY_IDLE.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};

use chain_tx::hash::B32;
use keys::chain_signer::{ChainFloor, ChainSigner, ChainSignerError, TdhAttestation};
use keys::digests;

use crate::driver::chain::Chain;
use crate::driver::duties::{
    AttestSign, Duty, EthAttestSign, KeySigner, Records, Shared, SignRefused, Signature, Signer,
};
use crate::driver::ports::{Cx, Follow};
use crate::driver::start_floor::{FloorView, Idle, IdleWhy};
use crate::sm::forkchoice::ChainVote;

/// Why the ring couldn't give a key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyRingError {
    /// The key whose signer didn't open, when it's one key's.
    pub key_id: Option<B32>,
    pub why: String,
}

impl core::fmt::Display for KeyRingError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match &self.key_id {
            Some(k) => write!(f, "the chain signer of key {}: {}", keys::hex::encode0x(&k[..4]), self.why),
            None => f.write_str(&self.why),
        }
    }
}

impl std::error::Error for KeyRingError {}

impl From<ChainSignerError> for KeyRingError {
    fn from(e: ChainSignerError) -> KeyRingError {
        KeyRingError { key_id: None, why: e.to_string() }
    }
}

/// One key the ring holds.
#[derive(Clone, Debug)]
pub struct OwnKey {
    pub key_id: B32,
    /// Its BLS public key, as the roster lists it.
    pub pubkey: [u8; 48],
    pub signer: Arc<ChainSigner>,
}

/// This node's chain keys.
pub trait KeyRing: Send + Sync {
    /// The keys held now, in key ID order. A key whose signer doesn't open
    /// is left out and named in the errors, so one damaged record stops
    /// only its own key.
    fn keys(&self) -> (Vec<OwnKey>, Vec<KeyRingError>);

    /// The holder's resume of `key_id`, a key stopped as seen signing
    /// elsewhere (ENGINE.md 10, M2): its chain record is raised to the
    /// floor of `slot` and `epoch`, the current ones on the chain's clock,
    /// before the daily record is, so the key signs no chain duty at or
    /// below them. The daily resume's cycle; `None` when the key wasn't
    /// stopped.
    fn resume(&self, key_id: &B32, slot: u64, epoch: u64) -> Result<Option<u32>, KeyRingError>;

    /// [`KeyRing::resume`] that also closes the key's TDH attestations
    /// through `round`, the current UTC day (rule version 5): the other
    /// machine may have attested in it, so the key signs no root there
    /// again (`ChainSigner::resume_round`). By default the resume alone.
    fn resume_round(&self, key_id: &B32, slot: u64, epoch: u64, round: u32) -> Result<Option<u32>, KeyRingError> {
        let _ = round;
        self.resume(key_id, slot, epoch)
    }

    /// The keys its holder retired (`ControlCommand::RetireKey`), whether
    /// this computer's keystore still holds them or not: never among
    /// [`KeyRing::keys`], so no chain duty signs with one, from the next pass
    /// after the retirement on and after every start. Read at every pass
    /// ([`ring_retired`]), so it reads no keystore. By default none.
    fn retired(&self) -> Vec<B32> {
        Vec::new()
    }

    /// Whether this computer knows which of its keys the holder retired.
    /// It doesn't while its saved settings, which say so, couldn't be read
    /// and the holder hasn't resumed signing since: then the chain duties
    /// sign with none of its keys (`crate::driver::duties::Signer::pause`).
    /// By default it does.
    fn retired_known(&self) -> bool {
        true
    }

    /// Every key this computer holds or held: the ring's, those whose
    /// signer didn't open, and those its holder retired. A block made by
    /// one of them is this computer's own, whichever left the duties since
    /// (`crate::engine::daily::OwnDays::set_own`). By default the three
    /// above, as [`KeyRing::keys`] and [`KeyRing::retired`] give them.
    fn own_ids(&self) -> std::collections::BTreeSet<B32> {
        let (keys, errors) = self.keys();
        let mut ids: std::collections::BTreeSet<B32> = keys.iter().map(|k| k.key_id).collect();
        ids.extend(errors.iter().filter_map(|e| e.key_id));
        ids.extend(self.retired());
        ids
    }
}

/// The ring of a node with no keys: it follows the chain and signs
/// nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoKeys;

impl KeyRing for NoKeys {
    fn keys(&self) -> (Vec<OwnKey>, Vec<KeyRingError>) {
        (vec![], vec![])
    }

    fn resume(&self, key_id: &B32, _slot: u64, _epoch: u64) -> Result<Option<u32>, KeyRingError> {
        Err(KeyRingError { key_id: Some(*key_id), why: "this node holds no keys".into() })
    }
}

/// An own key's chain signer as the duties sign with it: each call is
/// [`ChainSigner`]'s, which writes the key's record before it gives a
/// proposal or vote signature.
#[derive(Clone, Debug)]
pub struct RingSigner(pub OwnKey);

impl KeySigner for RingSigner {
    fn key_id(&self) -> B32 {
        self.0.key_id
    }

    fn sign_randao(&self, epoch: u64) -> Result<Signature, SignRefused> {
        self.0.signer.sign_randao(epoch).map(|s| s.to_bytes()).map_err(refused)
    }

    fn sign_proposal(&self, slot: u64, block_root: &B32) -> Result<Signature, SignRefused> {
        self.0.signer.sign_proposal(slot, block_root).map(|s| s.to_bytes()).map_err(refused)
    }

    fn sign_vote(&self, vote: &ChainVote) -> Result<Signature, SignRefused> {
        let cp = |c: chain_tx::consensus::ChainCheckpoint| digests::ChainCheckpoint { epoch: c.epoch, root: c.root };
        let v = digests::ChainVote {
            slot: vote.slot,
            head: vote.head,
            source: cp(vote.source),
            target: cp(vote.target),
            roster_root: vote.roster_root,
        };
        self.0.signer.sign_vote(&v).map(|s| s.to_bytes()).map_err(refused)
    }

    fn sign_rejoin(&self, account: &B32, day: u32) -> Result<Signature, SignRefused> {
        self.0.signer.sign_rejoin(account, day).map(|s| s.to_bytes()).map_err(refused)
    }

    fn sign_attest(&self, a: &AttestSign) -> Result<Signature, SignRefused> {
        let t = TdhAttestation { day: a.day, round: a.round, agree_root: a.agree_root, source_class: a.source_class };
        self.0.signer.sign_attest(&t).map(|s| s.to_bytes()).map_err(refused)
    }

    /// Only on a day a devnet's `attest-twice` knob names
    /// (`crate::devnet_knobs`, installed on a devnet alone).
    fn sign_attest_second(&self, a: &AttestSign) -> Result<Signature, SignRefused> {
        if crate::devnet_knobs::attest(a.day) != crate::devnet_knobs::AttestKnob::Twice {
            return Err(SignRefused("a second root signs only on a day a devnet's attest-twice knob names".into()));
        }
        let t = TdhAttestation { day: a.day, round: a.round, agree_root: a.agree_root, source_class: a.source_class };
        self.0.signer.sign_attest_second_devnet(&t).map(|s| s.to_bytes()).map_err(refused)
    }

    fn sign_eth_head(&self, a: &EthAttestSign) -> Result<Signature, SignRefused> {
        self.0
            .signer
            .sign_eth_head(a.chain_id, a.round, &a.attest_root, a.source_class)
            .map(|s| s.to_bytes())
            .map_err(refused)
    }

    fn records(&self) -> Records {
        let s = &self.0.signer;
        Records { chain: s.load().map_err(|e| e.to_string()), attest: s.load_attest().map_err(|e| e.to_string()) }
    }

    fn start_floor(&self, chain: Option<ChainFloor>, round: Option<u32>) -> Result<(), SignRefused> {
        self.0.signer.start_floor(chain, round).map(|_| ()).map_err(refused)
    }
}

fn refused(e: ChainSignerError) -> SignRefused {
    SignRefused(e.to_string())
}

/// The duties' signer over the ring's keys now, with the keys that didn't
/// open named.
pub fn duty_signer(ring: &dyn KeyRing) -> (Signer, Vec<KeyRingError>) {
    let (keys, errors) = ring.keys();
    (Signer::new(keys.into_iter().map(|k| Box::new(RingSigner(k)) as Box<dyn KeySigner>)), errors)
}

/// What [`Reconcile`] reads of the ring each slot.
pub struct RingRead {
    /// Each key held now, as the duties sign with it.
    pub keys: Vec<Box<dyn KeySigner>>,
    /// The keys that didn't open.
    pub errors: Vec<KeyRingError>,
    /// The keys its holder retired ([`KeyRing::retired`]).
    pub retired: Vec<B32>,
    /// Whether this computer knows which keys those are
    /// ([`KeyRing::retired_known`]).
    pub retired_known: bool,
}

/// Where [`Reconcile`] reads the ring each slot.
pub type DutyKeys = Box<dyn Fn() -> RingRead + Send>;

/// Where [`Reconcile`] reads the retired keys alone, at every pass: those
/// the ring holds that its holder retired, `None` while not known
/// ([`KeyRing::retired_known`]).
pub type RetiredKeys = Box<dyn Fn() -> Option<Vec<B32>> + Send>;

/// [`RetiredKeys`] over `ring`.
pub fn ring_retired(ring: Arc<dyn KeyRing>) -> RetiredKeys {
    Box::new(move || ring.retired_known().then(|| ring.retired()))
}

/// [`DutyKeys`] over `ring`: each of its keys through its [`RingSigner`].
pub fn ring_keys(ring: Arc<dyn KeyRing>) -> DutyKeys {
    Box::new(move || {
        let (keys, errors) = ring.keys();
        let keys = keys.into_iter().map(|k| Box::new(RingSigner(k)) as Box<dyn KeySigner>).collect();
        RingRead { keys, errors, retired: ring.retired(), retired_known: ring.retired_known() }
    })
}

/// The line said once when key `key_id` joins the chain duties while the
/// node runs.
pub fn added_line(key_id: &B32) -> String {
    format!("chain: key {} added to the chain duties", keys::hex::encode0x(&key_id[..4]))
}

/// The line said when the chain duties stop signing because this computer
/// can't tell which of its keys the holder retired ([`KeyRing::retired_known`]).
pub const RETIRED_UNKNOWN_LINE: &str = "chain: this computer can't read its saved settings, which say which keys \
                                        are retired, so the chain duties sign with no key until the holder resumes \
                                        signing";

/// The line said when they sign again.
pub const RETIRED_KNOWN_LINE: &str = "chain: the retired keys are known again; the chain duties sign again";

/// The line said once when key `key_id` leaves the chain duties, its
/// holder having retired it while the node runs.
pub fn retired_line(key_id: &B32) -> String {
    format!("chain: key {} retired, left the chain duties", keys::hex::encode0x(&key_id[..4]))
}

/// The line said once when key `key_id` leaves the chain duties, gone from
/// this computer's keys while the node runs for another reason.
pub fn left_line(key_id: &B32) -> String {
    format!(
        "chain: key {} is no longer among this computer's keys, so it leaves the chain duties",
        keys::hex::encode0x(&key_id[..4])
    )
}

/// The key ring's step (`crate::driver::duties::Duties::with_key_ring`):
/// once a slot, first in the pass, the duties' signer is brought in line
/// with the ring; and at every pass, the retired keys alone
/// ([`Reconcile::with_retired`]), so a key retired within a slot signs
/// nothing more from the next pass on.
///
/// - **A key the ring holds and the signer doesn't** (one made on this
///   computer while the node runs, or one whose signer opens now and
///   didn't at start) joins the signer held ([`Signer::add_held`]). The
///   start floor's step, later in the same pass, then takes it as it takes
///   every key at start: the gate (a trusted clock, following the chain),
///   its records read, the chain's evidence read and tried again, the
///   launch window's source part, the floor written where it's due, and
///   only then the key released (`crate::driver::start_floor`). No duty
///   signs with it before. The planner, after this step, draws the current
///   epoch's plan and the next's again with it.
/// - **A key the signer holds and the ring doesn't** leaves the signer
///   ([`Signer::remove`]): nothing signs with it from then on, no vote,
///   block or TDH attestation, the start floor's step forgets it, and the
///   planner draws the plans again without it. A key its holder retired
///   leaves so ([`KeyRing::retired`], [`retired_line`]), at the first pass
///   after its retirement, before any duty of that pass signs; the
///   keystore has no other removal while the node runs, and the step keeps
///   the duties to the ring for any at its slot's read.
/// - **While this computer can't tell which keys the holder retired**
///   ([`KeyRing::retired_known`]: its saved settings unread), the signer is
///   paused ([`Signer::pause`]): every key gives the stand-in a held key
///   gives, so no vote, block, rejoin or TDH attestation signs, from the
///   first pass on. It is lifted at the read that knows them again, a
///   retired key already gone from the ring.
/// - **A key that didn't open** is said once for each reason, and tried at
///   each later slot.
/// - **A key that isn't signing**, held or with a signer that didn't open,
///   has its time counted in each pass while the gate is open (a trusted
///   clock, following the chain), and none while it is closed. Past
///   [`KEY_IDLE_MS`] the start floor's view names it in
///   [`FloorView::idle`], with why, for the node's CHAIN_KEY_IDLE; the
///   pass it signs or leaves, it no longer does. A key waiting for its
///   floor's source part counts nothing: CHAIN_KEY_WAITING says why.
pub struct Reconcile {
    keys: DutyKeys,
    /// The retired keys alone, read at every pass between the slots' reads.
    retired_each_pass: Option<RetiredKeys>,
    /// The slot of the last read.
    slot: Option<u64>,
    /// The ring's errors said, each once.
    said: BTreeSet<String>,
    /// The start floor's view, where the keys that aren't signing go.
    view: Option<Arc<Mutex<FloorView>>>,
    /// The keys whose signer didn't open at the last read, with why.
    unopened: BTreeMap<B32, String>,
    /// Each key's time not signing with the gate open.
    idle_ms: BTreeMap<B32, u64>,
    /// The clock at the last pass, when its gate was open: the next pass
    /// with the gate open counts from it.
    last_ms: Option<u64>,
    /// What the view names now.
    shown: Vec<Idle>,
}

/// How long an own key may sign nothing while the node follows the chain on
/// a trusted clock before the node says so (CHAIN_KEY_IDLE): past the
/// start floor's reads of the chain and their retries
/// ([`crate::driver::start_floor::READS`] every
/// [`crate::driver::start_floor::READ_AGAIN_MS`]), four slots of 30 s.
pub const KEY_IDLE_MS: u64 = 120_000;

impl Reconcile {
    pub fn new(keys: DutyKeys) -> Reconcile {
        Reconcile {
            keys,
            retired_each_pass: None,
            slot: None,
            said: BTreeSet::new(),
            view: None,
            unopened: BTreeMap::new(),
            idle_ms: BTreeMap::new(),
            last_ms: None,
            shown: Vec::new(),
        }
    }

    /// The retired keys read alone at every pass too, through `retired`
    /// ([`ring_retired`], as the node wires it): a key retired within a
    /// slot leaves the duties at the next pass, not at the next slot.
    pub fn with_retired(mut self, retired: RetiredKeys) -> Reconcile {
        self.retired_each_pass = Some(retired);
        self
    }

    /// The keys that aren't signing named in `view`, the start floor's
    /// ([`FloorView::idle`]).
    pub fn with_view(mut self, view: Arc<Mutex<FloorView>>) -> Reconcile {
        self.view = Some(view);
        self
    }

    /// The ring's errors said already, at the engine's start: not said
    /// again.
    pub fn with_said(mut self, errors: &[KeyRingError]) -> Reconcile {
        self.said.extend(errors.iter().map(ToString::to_string));
        self
    }
}

impl<C: Chain> Duty<C> for Reconcile {
    /// Never due on its own: it runs first in each pass.
    fn due(&self, _: u64) -> bool {
        false
    }

    fn run(&mut self, cx: &mut Cx<'_, C>, shared: &mut Shared) {
        if self.slot != Some(cx.now.slot) {
            self.slot = Some(cx.now.slot);
            self.read(shared);
        } else if let Some(f) = &self.retired_each_pass {
            let retired = f();
            apply_retired(retired.as_deref(), shared);
        }
        self.idle(cx, shared);
    }
}

/// The retired keys applied to the duties' signer: each of `retired` it
/// holds leaves it, said once as retired; with `None`, the retired keys not
/// known, the signer is paused ([`Signer::pause`]), and the pause lifted
/// once they are, each change said.
fn apply_retired(retired: Option<&[B32]>, shared: &mut Shared) {
    let retired_set: BTreeSet<&B32> = retired.unwrap_or_default().iter().collect();
    let gone: Vec<B32> = shared.signer.key_ids().filter(|k| retired_set.contains(k)).copied().collect();
    for key_id in gone {
        shared.signer.remove(&key_id);
        shared.start_closed.remove(&key_id);
        tracing::info!("{}", retired_line(&key_id));
    }
    let known = retired.is_some();
    if shared.signer.paused() == known {
        shared.signer.pause(!known);
        if known {
            tracing::info!("{RETIRED_KNOWN_LINE}");
        } else {
            tracing::warn!("{RETIRED_UNKNOWN_LINE}");
        }
    }
}

impl Reconcile {
    /// The ring read, and the signer brought in line with it.
    fn read(&mut self, shared: &mut Shared) {
        let RingRead { keys, errors, retired, retired_known } = (self.keys)();
        self.unopened = errors.iter().filter_map(|e| Some((e.key_id?, e.why.clone()))).collect();
        for e in errors {
            if self.said.insert(e.to_string()) {
                tracing::warn!("{e}");
            }
        }
        // The retired keys first: they leave, said as retired, and the
        // signer is paused while they aren't known.
        apply_retired(retired_known.then_some(retired.as_slice()), shared);
        let held: BTreeSet<B32> = keys.iter().map(|k| k.key_id()).collect();
        let gone: Vec<B32> = shared.signer.key_ids().filter(|k| !held.contains(*k)).copied().collect();
        for key_id in gone {
            shared.signer.remove(&key_id);
            shared.start_closed.remove(&key_id);
            tracing::warn!("{}", left_line(&key_id));
        }
        for k in keys {
            let key_id = k.key_id();
            if shared.signer.own(&key_id).is_some() {
                continue;
            }
            // As the node's start says of a key whose record doesn't read.
            if let Err(e) = &k.records().chain {
                tracing::warn!(
                    "chain key {}: its record doesn't read, so it signs nothing: {e}",
                    keys::hex::encode0x(&key_id[..4])
                );
            }
            if shared.signer.add_held(k) {
                tracing::info!("{}", added_line(&key_id));
            }
        }
    }

    /// The time of each key that isn't signing counted, and the view's
    /// list of those past [`KEY_IDLE_MS`] kept (the type's doc).
    fn idle<C: Chain>(&mut self, cx: &Cx<'_, C>, shared: &Shared) {
        let Some(view) = self.view.clone() else { return };
        let lock = || view.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        let open = cx.now.may_sign && *cx.following() == Follow::Following;
        let dt = match (open, self.last_ms) {
            (true, Some(t)) => cx.now.ms.saturating_sub(t),
            _ => 0,
        };
        self.last_ms = open.then_some(cx.now.ms);
        let mut out: BTreeMap<B32, IdleWhy> = BTreeMap::new();
        let held: Vec<B32> = shared.signer.held().copied().collect();
        if !held.is_empty() {
            let v = lock();
            for k in held.into_iter().filter(|k| !v.waiting.contains(k)) {
                let why = v.unwritten.iter().find(|(u, _)| *u == k).map(|(_, e)| IdleWhy::Unwritten(e.clone()));
                out.insert(k, why.unwrap_or(IdleWhy::Held));
            }
        }
        for (k, e) in &self.unopened {
            if shared.signer.own(k).is_none() {
                out.insert(*k, IdleWhy::Unopened(e.clone()));
            }
        }
        self.idle_ms.retain(|k, _| out.contains_key(k));
        let mut idle = Vec::new();
        for (key, why) in out {
            // A key first seen not signing counts from this pass on.
            let ms = match self.idle_ms.get_mut(&key) {
                Some(ms) => {
                    *ms = ms.saturating_add(dt);
                    *ms
                }
                None => {
                    self.idle_ms.insert(key, 0);
                    0
                }
            };
            if ms >= KEY_IDLE_MS {
                idle.push(Idle { key, why });
            }
        }
        if idle != self.shown {
            lock().idle = idle.clone();
            self.shown = idle;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A node without keys follows and signs nothing: its ring is empty
    /// and resumes no key.
    #[test]
    fn a_node_without_keys_signs_nothing() {
        let (keys, errors) = NoKeys.keys();
        assert!(keys.is_empty() && errors.is_empty());
        assert!(NoKeys.resume(&[1; 32], 10, 1).is_err());
    }

    #[test]
    fn an_error_names_its_key() {
        let e = KeyRingError { key_id: Some([0xab; 32]), why: "unreadable".into() };
        assert_eq!(e.to_string(), "the chain signer of key 0xabababab: unreadable");
    }

    struct Ring(Vec<OwnKey>);

    impl KeyRing for Ring {
        fn keys(&self) -> (Vec<OwnKey>, Vec<KeyRingError>) {
            (self.0.clone(), vec![])
        }
        fn resume(&self, _: &B32, _: u64, _: u64) -> Result<Option<u32>, KeyRingError> {
            Ok(None)
        }
    }

    /// The duties sign through the ring's chain signers: each key once in
    /// the signer, each signature checking under its digest, and the
    /// record refusing a second proposal for a slot. A rejoin checks under
    /// chain-tx's digest, the block's, and leaves the record as it was.
    #[test]
    fn the_duties_sign_through_the_records() {
        use keys::bls::{PublicKey, SecretKey, Signature as Sig};
        const NID: B32 = [4; 32];
        let dir = std::env::temp_dir().join(format!("chain-node-ring-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sk = SecretKey::from_ikm(&[9; 32]).unwrap();
        let pk = sk.public_key();
        let own = OwnKey {
            key_id: pk.key_id(),
            pubkey: pk.to_bytes(),
            signer: Arc::new(ChainSigner::open(&dir, sk, NID).unwrap()),
        };
        let (signer, errors) = duty_signer(&Ring(vec![own.clone()]));
        assert!(errors.is_empty());
        assert_eq!(signer.key_ids().collect::<Vec<_>>(), vec![&own.key_id]);
        let s = signer.key(&own.key_id).unwrap();
        let check = |digest: &B32, sig: &Signature| {
            let pk = PublicKey::from_bytes(&own.pubkey).unwrap();
            keys::bls::fast_aggregate_verify(&[&pk], digest, &Sig::from_bytes(sig).unwrap())
        };
        let r = s.sign_randao(3).unwrap();
        assert!(check(&digests::chain_randao_digest(&NID, 3), &r));
        let p = s.sign_proposal(100, &[1; 32]).unwrap();
        assert!(check(&digests::chain_proposal_digest(&NID, 100, &[1; 32]), &p));
        assert!(s.sign_proposal(100, &[2; 32]).is_err(), "a second block for the slot is refused");
        let cp = |epoch| chain_tx::consensus::ChainCheckpoint { epoch, root: [epoch as u8; 32] };
        let vote = ChainVote { slot: 101, head: [1; 32], source: cp(2), target: cp(3), roster_root: [5; 32] };
        let v = s.sign_vote(&vote).unwrap();
        let dv = digests::ChainVote {
            slot: 101,
            head: [1; 32],
            source: digests::ChainCheckpoint { epoch: 2, root: [2; 32] },
            target: digests::ChainCheckpoint { epoch: 3, root: [3; 32] },
            roster_root: [5; 32],
        };
        assert!(check(&digests::chain_vote_digest(&NID, &dv), &v));
        // A rejoin signs chain-tx's rejoinDigest, the one the block's
        // AUTH kind 3 checks (8.1), and writes no record.
        let record = std::fs::read(own.signer.path()).unwrap();
        let account = [0xab; 32];
        let r = s.sign_rejoin(&account, 20_770).unwrap();
        assert!(check(&chain_tx::consensus::rejoin_digest(&NID, &account, 20_770), &r));
        assert_eq!(
            digests::chain_rejoin_digest(&NID, &account, 20_770),
            chain_tx::consensus::rejoin_digest(&NID, &account, 20_770)
        );
        assert_eq!(std::fs::read(own.signer.path()).unwrap(), record, "no record written");
        // An attestation signs attestDigest, once per day and round: another
        // root there is refused, and the chain record stays as it was.
        let a = AttestSign { day: 20_780, round: 20_781, agree_root: [7; 32], source_class: 1 };
        let t = s.sign_attest(&a).unwrap();
        assert!(check(&digests::tdh_attest_digest(&NID, 20_780, 20_781, &[7; 32], 1), &t));
        assert_eq!(s.sign_attest(&a).unwrap(), t, "a resend is the same signature");
        assert!(s.sign_attest(&AttestSign { agree_root: [8; 32], ..a }).is_err(), "a second root is refused");
        // A devnet's second root: never without the attest-twice knob,
        // which no test of this crate's library installs.
        assert!(s.sign_attest_second(&AttestSign { agree_root: [8; 32], ..a }).is_err(), "no knob, no second root");
        assert_eq!(std::fs::read(own.signer.path()).unwrap(), record, "the chain record as it was");
        // An Ethereum head attestation (rule version 13) signs chain-tx's
        // ethAttestDigest and writes no record.
        let e = EthAttestSign { chain_id: 1, round: 20_781, attest_root: [9; 32], source_class: 2 };
        let h = s.sign_eth_head(&e).unwrap();
        assert!(check(&chain_tx::eth_input::attest_digest(&NID, 1, 20_781, &[9; 32], 2), &h));
        assert_eq!(std::fs::read(own.signer.path()).unwrap(), record, "no record written");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
