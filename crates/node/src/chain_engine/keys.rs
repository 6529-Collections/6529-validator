//! The engine's key ring over this computer's keystore (ENGINE.md 5): a
//! [`ChainSigner`] for each key the node holds, in the data folder's
//! `signer/` directory, where each key's lock and stop file are the daily
//! signer's too (P61 8.6). The daily signer opened the keystore and made
//! that folder; the ring only reads the keys it holds.
//!
//! A key the holder makes while the node runs is in the ring at the next
//! call. A key whose signer doesn't open is left out and named, so one
//! damaged record stops its own key alone. A key the holder retired
//! (`ControlCommand::RetireKey`) is left out from the next call on, and
//! after every start, as the node's retired set says ([`Retired`]): no
//! chain duty signs with it again.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard, RwLock};

use chain_node::keyring::{KeyRing, KeyRingError, OwnKey};
use keys::chain_signer::ChainSigner;
use node_api::B32;

use crate::signer::KeystoreSigner;

/// The keys this computer's holder retired, read live: the node's
/// (`Node::chain_retired`); `None` while it can't tell (its saved settings
/// unread, and signing not resumed since).
pub type RetiredFn = Arc<dyn Fn() -> Option<BTreeSet<B32>> + Send + Sync>;

/// Where [`ChainKeys`] reads the keys the holder retired: set once the node
/// runs (`ChainRun::set_retired`), before the engine opens. Until it is
/// set, the retired keys count as unknown, so the chain duties sign with no
/// key: a chain that begins with no source holds every key rather than
/// sign with one its holder retired.
pub type Retired = Arc<RwLock<Option<RetiredFn>>>;

/// The keys of `signer`, each with its chain signer on the chain's own
/// NETWORK_ID, which every chain signature binds (P61 2.3). The daily
/// network keeps its own ID; the chain signer shares only the key's
/// folder, its `<keyId>.lock` and its stop file with the daily signer.
pub struct ChainKeys {
    signer: Arc<KeystoreSigner>,
    network_id: B32,
    retired: Retired,
    /// Whether reading with no retired source was said (once).
    no_source_said: std::sync::atomic::AtomicBool,
    open: Mutex<BTreeMap<B32, OwnKey>>,
}

impl ChainKeys {
    /// The keys of `signer` on the chain whose NETWORK_ID is `network_id`,
    /// but those `retired` names.
    pub fn new(signer: Arc<KeystoreSigner>, network_id: B32, retired: Retired) -> ChainKeys {
        let no_source_said = std::sync::atomic::AtomicBool::new(false);
        ChainKeys { signer, network_id, retired, no_source_said, open: Mutex::new(BTreeMap::new()) }
    }

    fn open(&self) -> MutexGuard<'_, BTreeMap<B32, OwnKey>> {
        self.open.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The keys the holder retired, now; `None` while the node can't tell,
    /// or no source is set ([`Retired`]), said once.
    fn retired_now(&self) -> Option<BTreeSet<B32>> {
        let f = self.retired.read().unwrap_or_else(|p| p.into_inner()).clone();
        let Some(f) = f else {
            if !self.no_source_said.swap(true, std::sync::atomic::Ordering::Relaxed) {
                tracing::warn!(
                    "chain: the node gave the chain no list of its retired keys, so the chain duties sign with no key"
                );
            }
            return None;
        };
        f()
    }
}

impl KeyRing for ChainKeys {
    fn keys(&self) -> (Vec<OwnKey>, Vec<KeyRingError>) {
        // A retired key is held no more: it is left out, and never opened.
        // While the node can't tell which those are, none is left out: the
        // duties then sign with none (KeyRing::retired_known).
        let retired = self.retired_now().unwrap_or_default();
        let held: Vec<_> = self.signer.chain_secrets().into_iter().filter(|(id, _)| !retired.contains(id)).collect();
        let dir = self.signer.data().signer();
        let network_id = self.network_id;
        let mut open = self.open();
        // A key no longer held, or retired, leaves the ring.
        open.retain(|id, _| held.iter().any(|(h, _)| h == id));
        let mut errors = Vec::new();
        for (key_id, sk) in held {
            if open.contains_key(&key_id) {
                continue;
            }
            let pubkey = sk.public_key().to_bytes();
            match ChainSigner::open(&dir, sk, network_id) {
                Ok(s) => {
                    open.insert(key_id, OwnKey { key_id, pubkey, signer: Arc::new(s) });
                }
                Err(e) => errors.push(KeyRingError { key_id: Some(key_id), why: e.to_string() }),
            }
        }
        (open.values().cloned().collect(), errors)
    }

    fn resume(&self, key_id: &B32, slot: u64, epoch: u64) -> Result<Option<u32>, KeyRingError> {
        self.resume_on(key_id, slot, epoch, None)
    }

    fn resume_round(&self, key_id: &B32, slot: u64, epoch: u64, round: u32) -> Result<Option<u32>, KeyRingError> {
        self.resume_on(key_id, slot, epoch, Some(round))
    }

    fn retired(&self) -> Vec<B32> {
        // The node's set alone: read at every pass, it clones no secret.
        self.retired_now().unwrap_or_default().into_iter().collect()
    }

    fn retired_known(&self) -> bool {
        self.retired_now().is_some()
    }

    fn own_ids(&self) -> BTreeSet<B32> {
        let mut ids: BTreeSet<B32> = self.signer.chain_secrets().into_iter().map(|(id, _)| id).collect();
        ids.extend(self.retired_now().unwrap_or_default());
        ids
    }
}

impl ChainKeys {
    /// The resume of `key_id`, its attestations closed through `round`
    /// when given (`ChainSigner::resume_round`), else through the highest
    /// round its record holds.
    fn resume_on(&self, key_id: &B32, slot: u64, epoch: u64, round: Option<u32>) -> Result<Option<u32>, KeyRingError> {
        let (keys, errors) = self.keys();
        let Some(own) = keys.into_iter().find(|k| &k.key_id == key_id) else {
            return Err(errors
                .into_iter()
                .find(|e| e.key_id.as_ref() == Some(key_id))
                .unwrap_or(KeyRingError { key_id: Some(*key_id), why: "this computer doesn't hold the key".into() }));
        };
        // The key's chain lock first, alone, as the stop's second step takes
        // it: a slow chain write that holds it is waited out here. The chain
        // signer's resume then takes the daily lock and holds it while it
        // waits for the chain lock, and a stop of the key, on the driver,
        // takes the daily lock: it would wait for the chain write too. An
        // error here is dropped; the resume meets the same lock and says.
        let _ = node_api::Signer::settle_stop(&*self.signer, key_id);
        let daily = self.signer.daily_state();
        match round {
            Some(r) => own.signer.resume_round(daily, slot, epoch, r),
            None => own.signer.resume(daily, slot, epoch),
        }
        .map_err(|e| KeyRingError { key_id: Some(*key_id), why: e.to_string() })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keys::bls::SecretKey;
    use keys::digests::{ChainCheckpoint, ChainVote};
    use node_api::{DataDir, NetworkParams};

    struct Dir(std::path::PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn folder(name: &str) -> (Dir, DataDir) {
        let d = std::env::temp_dir().join(format!("node-chain-keys-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        (Dir(d.clone()), DataDir::new(d))
    }

    /// The chain's NETWORK_ID in these tests: not the daily network's.
    const CHAIN: B32 = [0xc4; 32];

    fn ring(data: &DataDir, secrets: Vec<SecretKey>) -> (Arc<KeystoreSigner>, ChainKeys) {
        let net = NetworkParams::devnet("chain-keys").unwrap();
        let s = Arc::new(KeystoreSigner::in_memory(data, &net, secrets).unwrap());
        (s.clone(), ChainKeys::new(s, CHAIN, none_retired()))
    }

    /// A retired source that names none.
    fn none_retired() -> Retired {
        let r = Retired::default();
        *r.write().unwrap() = Some(Arc::new(|| Some(BTreeSet::new())));
        r
    }

    fn vote(slot: u64, source: u64, target: u64) -> ChainVote {
        ChainVote {
            slot,
            head: [1; 32],
            source: ChainCheckpoint { epoch: source, root: [2; 32] },
            target: ChainCheckpoint { epoch: target, root: [3; 32] },
            roster_root: [4; 32],
        }
    }

    /// Each held key gets one chain signer, in the folder's `signer/`, on
    /// the node's network; the ring hands out the same signer each call.
    #[test]
    fn every_held_key_has_one_chain_signer() {
        let (_d, data) = folder("held");
        let a = SecretKey::from_ikm(&[1; 32]).unwrap();
        let b = SecretKey::from_ikm(&[2; 32]).unwrap();
        let (s, ring) = ring(&data, vec![a.clone(), b.clone()]);
        let (keys, errors) = ring.keys();
        assert!(errors.is_empty(), "{errors:?}");
        let mut want = vec![a.public_key().key_id(), b.public_key().key_id()];
        want.sort();
        assert_eq!(keys.iter().map(|k| k.key_id).collect::<Vec<_>>(), want);
        for k in &keys {
            assert_eq!(k.signer.network_id(), &CHAIN);
            assert_ne!(CHAIN, s.network().network_id, "the chain's ID is its own");
            assert!(k.signer.path().starts_with(data.signer()));
            assert_eq!(keys::bls::PublicKey::from_bytes(&k.pubkey).unwrap().key_id(), k.key_id);
        }
        let (again, _) = ring.keys();
        assert!(Arc::ptr_eq(&keys[0].signer, &again[0].signer), "one signer a key");
    }

    /// A retired key (the node's set, read live) is never in the ring:
    /// retired before the duties are made, as at a start, the duties'
    /// signer holds no signer for it and no chain vote is signed with it;
    /// retired while running, it is out of the ring at the next call, the
    /// key ring's step's read names it retired, and the step drops it.
    /// Must fail: a ring that reads no retired set, whose duties sign a
    /// chain vote with the retired key.
    #[test]
    fn a_retired_key_never_signs_a_chain_vote() {
        use chain_node::keyring::{duty_signer, ring_keys};
        let (_d, data) = folder("retired");
        let a = SecretKey::from_ikm(&[11; 32]).unwrap();
        let b = SecretKey::from_ikm(&[12; 32]).unwrap();
        let (ka, kb) = (a.public_key().key_id(), b.public_key().key_id());
        let net = NetworkParams::devnet("chain-keys").unwrap();
        let s = Arc::new(KeystoreSigner::in_memory(&data, &net, vec![a, b]).unwrap());
        let set: Arc<Mutex<BTreeSet<B32>>> = Arc::new(Mutex::new([kb].into()));
        let retired = Retired::default();
        let read = set.clone();
        *retired.write().unwrap() = Some(Arc::new(move || Some(read.lock().unwrap().clone())));
        let ring: Arc<dyn KeyRing> = Arc::new(ChainKeys::new(s, CHAIN, retired));
        // At a start: the duties hold key a alone.
        let (signer, errors) = duty_signer(&*ring);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(signer.key_ids().copied().collect::<Vec<_>>(), vec![ka]);
        let v = chain_node::sm::forkchoice::ChainVote {
            slot: 8,
            head: [1; 32],
            source: chain_tx::consensus::ChainCheckpoint { epoch: 0, root: [2; 32] },
            target: chain_tx::consensus::ChainCheckpoint { epoch: 1, root: [3; 32] },
            roster_root: [4; 32],
        };
        assert!(signer.key(&kb).map(|k| k.sign_vote(&v)).is_none(), "no signer, so no vote, for the retired key");
        assert!(signer.key(&ka).unwrap().sign_vote(&v).is_ok(), "the other key signs");
        assert_eq!(ring.retired(), vec![kb]);
        // Retired while running: out of the ring at the next call.
        set.lock().unwrap().insert(ka);
        assert!(ring.keys().0.is_empty(), "no key left");
        let mut both = vec![ka, kb];
        both.sort();
        assert_eq!(ring.retired(), both);
        let read = ring_keys(ring.clone())();
        assert!(read.keys.is_empty());
        assert_eq!(read.retired, both, "the step's read names both retired");
        assert!(read.retired_known);
    }

    /// While the node can't tell which keys are retired (its settings
    /// unread), the ring says so and leaves no key out: the key ring's
    /// step then pauses the duties' signer. Once the node knows, a retired
    /// key is left out as before.
    #[test]
    fn the_ring_says_when_the_retired_keys_are_unknown() {
        use chain_node::keyring::ring_keys;
        let (_d, data) = folder("retired-unknown");
        let a = SecretKey::from_ikm(&[13; 32]).unwrap();
        let b = SecretKey::from_ikm(&[14; 32]).unwrap();
        let kb = b.public_key().key_id();
        let net = NetworkParams::devnet("chain-keys").unwrap();
        let s = Arc::new(KeystoreSigner::in_memory(&data, &net, vec![a, b]).unwrap());
        let known: Arc<Mutex<Option<BTreeSet<B32>>>> = Arc::new(Mutex::new(None));
        let retired = Retired::default();
        let read = known.clone();
        *retired.write().unwrap() = Some(Arc::new(move || read.lock().unwrap().clone()));
        let ring: Arc<dyn KeyRing> = Arc::new(ChainKeys::new(s, CHAIN, retired));
        let r = ring_keys(ring.clone())();
        assert!(!r.retired_known, "unknown");
        assert_eq!(r.keys.len(), 2, "none left out: the step pauses them all");
        *known.lock().unwrap() = Some([kb].into());
        let r = ring_keys(ring.clone())();
        assert!(r.retired_known);
        assert_eq!((r.keys.len(), r.retired), (1, vec![kb]));
    }

    /// A ring whose node set no retired source (`ChainRun::set_retired`
    /// never called) fails closed: the retired keys count as unknown, so
    /// the key ring's step holds every key; set, it knows them.
    #[test]
    fn a_ring_with_no_retired_source_holds_every_key() {
        use chain_node::keyring::ring_keys;
        let (_d, data) = folder("no-source");
        let a = SecretKey::from_ikm(&[15; 32]).unwrap();
        let net = NetworkParams::devnet("chain-keys").unwrap();
        let s = Arc::new(KeystoreSigner::in_memory(&data, &net, vec![a]).unwrap());
        let retired = Retired::default();
        let ring: Arc<dyn KeyRing> = Arc::new(ChainKeys::new(s, CHAIN, retired.clone()));
        let r = ring_keys(ring.clone())();
        assert!(!r.retired_known, "no source: unknown, every key held");
        assert_eq!(r.keys.len(), 1);
        *retired.write().unwrap() = Some(Arc::new(|| Some(BTreeSet::new())));
        assert!(ring_keys(ring)().retired_known);
    }

    /// P61 8.6 through the ring: a vote the record refuses is refused,
    /// across two signers of one key in one folder, as across two processes.
    #[test]
    fn the_ring_signs_through_the_record() {
        let (_d, data) = folder("record");
        let a = SecretKey::from_ikm(&[3; 32]).unwrap();
        let (_s, one) = ring(&data, vec![a.clone()]);
        let (_s2, two) = ring(&data, vec![a]);
        let k1 = one.keys().0.remove(0);
        let k2 = two.keys().0.remove(0);
        k1.signer.sign_vote(&vote(8, 0, 1)).unwrap();
        // The same target epoch with another digest is a double vote.
        let mut other = vote(9, 0, 1);
        other.head = [9; 32];
        assert!(k2.signer.sign_vote(&other).is_err(), "the second signer reads the first's record");
    }

    /// A key that isn't held can't be resumed, and a held key that isn't
    /// stopped resumes nothing.
    #[test]
    fn resume_needs_a_held_stopped_key() {
        let (_d, data) = folder("resume");
        let a = SecretKey::from_ikm(&[4; 32]).unwrap();
        let (_s, ring) = ring(&data, vec![a.clone()]);
        assert!(ring.resume(&[7; 32], 10, 1).is_err());
        assert_eq!(ring.resume(&a.public_key().key_id(), 10, 1), Ok(None));
    }

    /// ENGINE.md 10, M2: resuming a key stopped as seen elsewhere raises its
    /// chain record to the floor of the slot and epoch given before the
    /// daily resume, so no chain vote at or below that epoch signs after.
    #[test]
    fn resume_raises_the_chain_record_first() {
        let (_d, data) = folder("floor");
        let a = SecretKey::from_ikm(&[5; 32]).unwrap();
        let key_id = a.public_key().key_id();
        let (s, ring) = ring(&data, vec![a]);
        s.daily_state().stop(&key_id, 3).unwrap();
        let k = ring.keys().0.remove(0);
        assert!(k.signer.sign_vote(&vote(100, 0, 4)).is_err(), "a stopped key signs nothing");
        assert!(ring.resume(&key_id, 200, 6).unwrap().is_some(), "the stopped key resumes");
        assert!(s.daily_state().stopped(&key_id).unwrap().is_none(), "the daily stop is gone");
        assert!(k.signer.sign_vote(&vote(150, 0, 5)).is_err(), "target epoch 5 is at or below the floor");
        assert!(k.signer.sign_vote(&vote(250, 6, 7)).is_ok(), "past the floor it signs");
    }

    /// Rule version 5: a resume with the round closes the key's TDH
    /// attestations through it, since the other machine may have attested
    /// there; the next round signs.
    #[test]
    fn resume_round_closes_the_rounds_attestations() {
        use keys::chain_signer::TdhAttestation;
        let (_d, data) = folder("round");
        let a = SecretKey::from_ikm(&[6; 32]).unwrap();
        let key_id = a.public_key().key_id();
        let (s, ring) = ring(&data, vec![a]);
        s.daily_state().stop(&key_id, 3).unwrap();
        assert!(ring.resume_round(&key_id, 200, 6, 20_781).unwrap().is_some(), "the stopped key resumes");
        let k = ring.keys().0.remove(0);
        let att = |round| TdhAttestation { day: 20_780, round, agree_root: [7; 32], source_class: 1 };
        assert!(k.signer.sign_attest(&att(20_781)).is_err(), "the round it resumed in is closed");
        assert!(k.signer.sign_attest(&att(20_782)).is_ok(), "the next round signs");
    }

    /// The chain signer runs on the chain's ID beside the daily signer on
    /// the daily ID: the two share the key's folder and its stop file, each
    /// record under its own lock (`<keyId>.chain.lock` beside the daily
    /// `<keyId>.lock`, so a stop never waits on a chain write), and a
    /// resume under the chain's ID raises the chain record and leaves it
    /// open, never closing it for the IDs' difference.
    #[test]
    fn resume_under_the_chain_id_keeps_the_record_open() {
        let (_d, data) = folder("two-ids");
        let a = SecretKey::from_ikm(&[6; 32]).unwrap();
        let key_id = a.public_key().key_id();
        let (s, ring) = ring(&data, vec![a]);
        assert_ne!(s.network().network_id, CHAIN, "two IDs");
        let k = ring.keys().0.remove(0);
        assert_eq!(k.signer.network_id(), &CHAIN);
        let daily_lock = s.daily_state().lock_path_for(&key_id);
        assert_ne!(k.signer.lock_path(), daily_lock, "the chain record has its own lock");
        assert_eq!(k.signer.lock_path().parent(), daily_lock.parent(), "in the key's folder");
        assert!(k.signer.sign_vote(&vote(20, 0, 1)).is_ok());
        s.daily_state().stop(&key_id, 4).unwrap();
        assert!(k.signer.sign_vote(&vote(40, 1, 2)).is_err(), "the daily stop file stops the chain signer");
        assert!(ring.resume(&key_id, 60, 3).unwrap().is_some());
        let rec = k.signer.load().unwrap().expect("the chain record is there");
        assert_eq!(rec.network_id, CHAIN, "the record stays on the chain's ID");
        for (slot, source, target) in [(100, 3, 4), (140, 4, 5)] {
            assert!(k.signer.sign_vote(&vote(slot, source, target)).is_ok(), "open past the floor: {slot}");
        }
    }

    /// The resume waits out a chain write that holds the key's chain lock
    /// before it takes the daily lock. A stop of the key meanwhile, which
    /// takes the daily lock on the driver, ends at once; the resume then
    /// lifts the stop, the later one included.
    #[test]
    fn a_resume_waiting_on_the_chain_lock_holds_no_stop() {
        use std::time::{Duration, Instant};
        let (_d, data) = folder("resume-waits");
        let a = SecretKey::from_ikm(&[7; 32]).unwrap();
        let key_id = a.public_key().key_id();
        let (s, ring) = ring(&data, vec![a]);
        let k = ring.keys().0.remove(0);
        s.daily_state().stop(&key_id, 3).unwrap();
        // A chain write under way: the key's chain lock, held.
        let held = std::fs::File::options()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(k.signer.lock_path())
            .unwrap();
        held.lock().unwrap();
        let ring = Arc::new(ring);
        let r = ring.clone();
        let resume = std::thread::spawn(move || r.resume(&key_id, 200, 6));
        std::thread::sleep(Duration::from_millis(200));
        assert!(!resume.is_finished(), "the resume waits for the chain lock");
        let st = s.clone();
        let stop = std::thread::spawn(move || node_api::Signer::stop_key(&*st, &key_id, 4));
        let end = Instant::now() + Duration::from_secs(2);
        while !stop.is_finished() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(10));
        }
        let in_time = stop.is_finished();
        drop(held);
        stop.join().unwrap().unwrap();
        assert!(in_time, "the stop waited for the chain write");
        assert_eq!(resume.join().unwrap(), Ok(Some(4)));
        assert!(s.daily_state().stopped(&key_id).unwrap().is_none(), "the stop is lifted");
    }
}
