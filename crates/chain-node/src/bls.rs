//! `keys::bls` behind chain-exec's [`Bls`]: the BLS a node gives the
//! anchor, the engine and the vote checks (P61 1.2, 8.1, 8.3, 8.5).
//!
//! It keeps the points of the head's set ([`KeyPoints`], up to its bound),
//! as 8.3's prices assume: "a node keeps the points". The engine's sync at
//! each new head (`NodeBls::sync_points`, `points::sync_head`) holds the
//! store to the keys of the head's kept rosters and live ForeignKeys; a
//! check decodes a key it doesn't find and keeps nothing. The fix's and
//! FAULTS' notices (`Bls::keep_roster`, `Bls::keep_foreign`) keep nothing
//! either: the next sync keeps those keys, off the block's path. A verdict
//! never depends on what is kept, only the speed.

use std::sync::{Mutex, MutexGuard};

use chain_exec::consensus::{points, Bls, Counted, RosterLists};
use chain_exec::ExecError;
use chain_state::state::StateView;
use chain_tx::schedule::Schedule;

use crate::driver::voter::SigSum;
use crate::engine::NodeBls;
use chain_tx::hash::B32;
use keys::bls::{self, KeyPoints, PublicKey, Signature};

/// BLS12-381 through the workspace's `keys` crate, keeping the points.
#[derive(Debug)]
pub struct KeysBls {
    points: Mutex<KeyPoints>,
}

impl Default for KeysBls {
    fn default() -> KeysBls {
        KeysBls::new()
    }
}

impl KeysBls {
    /// Keeping up to [`KeyPoints::LAUNCH_MAX`] points, the bound at the
    /// launch values.
    pub fn new() -> KeysBls {
        KeysBls::with_max(KeyPoints::LAUNCH_MAX)
    }

    /// Keeping up to `max` points ([`KeyPoints::bound`] for other rules).
    pub fn with_max(max: usize) -> KeysBls {
        KeysBls { points: Mutex::new(KeyPoints::new(max)) }
    }

    /// Keeps only the points whose key bytes `keep` is true for.
    pub fn retain(&self, keep: impl FnMut(&[u8; 48]) -> bool) {
        self.lock().retain(keep);
    }

    /// Points kept now.
    pub fn kept(&self) -> usize {
        self.lock().len()
    }

    /// Keys decoded so far: each kept key once.
    pub fn decoded(&self) -> u64 {
        self.lock().decoded()
    }

    fn lock(&self) -> MutexGuard<'_, KeyPoints> {
        self.points.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// `key`'s point: the kept one, or decoded now and not kept.
    fn point(&self, key: &[u8; 48]) -> Option<PublicKey> {
        self.lock().decode(key)
    }

    /// Each key's point with its count; `None` when a key doesn't decode.
    fn points(&self, keys: &[(&[u8; 48], u16)]) -> Option<Vec<(PublicKey, u16)>> {
        let mut p = self.lock();
        keys.iter().map(|(k, c)| Some((p.decode(k)?, *c))).collect()
    }
}

/// `KeyPoints` as the sync's store (`points::Store`).
struct Held<'a>(&'a mut KeyPoints);

impl points::Store for Held<'_> {
    fn holds(&self, key: &[u8; 48]) -> bool {
        self.0.get(key).is_some()
    }

    fn retain(&mut self, keep: &dyn Fn(&[u8; 48]) -> bool) {
        self.0.retain(|k| keep(k));
    }

    fn keep(&mut self, key: &[u8; 48]) -> bool {
        self.0.keep_bytes(key) == Some(true)
    }

    fn reserve(&mut self, max: usize) {
        self.0.raise_max(max);
    }
}

impl NodeBls for KeysBls {
    /// Holds the kept points to the head's set (`points::sync_head`), under
    /// the store's lock. The notices queue nothing here, so there is no
    /// queue to let go of.
    fn sync_points(
        &self,
        head: &dyn StateView,
        rosters: &dyn RosterLists,
        sched: &Schedule,
        slot: u64,
    ) -> Result<points::Synced, ExecError> {
        points::sync_head(&mut Held(&mut self.lock()), head, rosters, sched, slot)
    }
}

fn refs(pks: &[(PublicKey, u16)]) -> Vec<(&PublicKey, u16)> {
    pks.iter().map(|(k, c)| (k, *c)).collect()
}

impl Bls for KeysBls {
    fn decodes_pubkey(&self, pubkey: &[u8; 48]) -> bool {
        self.point(pubkey).is_some()
    }

    fn decodes_signature(&self, sig: &[u8; 96]) -> bool {
        Signature::from_bytes(sig).is_ok()
    }

    fn verify_pop(&self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96]) -> bool {
        match (self.point(pubkey), Signature::from_bytes(pop)) {
            (Some(k), Ok(p)) => k.verify_pop(digest, &p),
            _ => false,
        }
    }

    /// 8.3's check 7 in one call: the counted key sum, then one pairing. A
    /// count of 0 adds nothing; a sum of no keys verifies nothing.
    fn verify_counted(&self, digest: &B32, keys: &[(&[u8; 48], u16)], sig: &[u8; 96]) -> Counted {
        let Ok(sig) = Signature::from_bytes(sig) else {
            return Counted::Undecodable;
        };
        let Some(pks) = self.points(keys) else {
            return Counted::Fails;
        };
        if bls::verify_counted(digest, &refs(&pks), &sig) {
            Counted::Verifies
        } else {
            Counted::Fails
        }
    }

    fn key_sum(&self, start: Option<[u8; 48]>, keys: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        let pks = self.points(keys)?;
        bls::key_sum(start, &refs(&pks))
    }

    fn verify_sum(&self, digest: &B32, sum: &[u8; 48], sig: &[u8; 96]) -> Counted {
        let Ok(sig) = Signature::from_bytes(sig) else {
            return Counted::Undecodable;
        };
        if bls::verify_sum(digest, sum, &sig) {
            Counted::Verifies
        } else {
            Counted::Fails
        }
    }

    /// The fix's notice keeps nothing: the engine's sync after the head
    /// keeps a new roster's keys (`NodeBls::sync_points`).
    fn keep_roster(&self, _: &[[u8; 48]]) {}

    /// FAULTS' notice keeps nothing, as `keep_roster`.
    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}

/// The voter's sum of its own signatures for a committee: BLS addition,
/// `keys::bls::aggregate`. `None` when a signature doesn't decode or there
/// is none.
#[derive(Clone, Copy, Debug, Default)]
pub struct KeysSigSum;

impl SigSum for KeysSigSum {
    fn sum(&self, sigs: &[[u8; 96]]) -> Option<[u8; 96]> {
        let decoded: Vec<Signature> = sigs.iter().map(|s| Signature::from_bytes(s).ok()).collect::<Option<_>>()?;
        let refs: Vec<&Signature> = decoded.iter().collect();
        bls::aggregate(&refs).ok().map(|s| s.to_bytes())
    }
}

/// The proposer's sum of the pieces' signatures for a VOTES item: the
/// same BLS addition, `None` when one doesn't decode or the sum is at
/// infinity, which no decoder takes.
impl chain_block::votes::SigSum for KeysSigSum {
    fn sum(&self, sigs: &[&[u8; 96]]) -> Option<[u8; 96]> {
        let owned: Vec<[u8; 96]> = sigs.iter().map(|s| **s).collect();
        let sum = SigSum::sum(self, &owned)?;
        Signature::from_bytes(&sum).is_ok().then_some(sum)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use keys::bls::{aggregate, SecretKey};
    use keys::chain_signer::ChainSigner;
    use keys::digests::chain_randao_digest;

    const NID: B32 = [1; 32];

    struct Dir(std::path::PathBuf);

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dir(name: &str) -> Dir {
        let d = std::env::temp_dir().join(format!("chain-node-bls-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    fn key(i: u8) -> SecretKey {
        SecretKey::from_ikm(&[i; 32]).unwrap()
    }

    /// A key's RANDAO reveal for `epoch`: a signature of every key over one
    /// digest, `randaoDigest`, which keys' signing gives out only through a
    /// chain signer.
    fn reveal(d: &Dir, sk: &SecretKey, epoch: u64) -> Signature {
        ChainSigner::open(&d.0, sk.clone(), NID).unwrap().sign_randao(epoch).unwrap()
    }

    /// 8.3: one key's signature verifies counted once; the same piece
    /// counted twice is the signature added to itself.
    #[test]
    fn a_counted_sum_verifies_its_signature() {
        let bls = KeysBls::new();
        let d = dir("one");
        let a = key(1);
        let pk = a.public_key().to_bytes();
        let digest = chain_randao_digest(&NID, 3);
        let sig = reveal(&d, &a, 3);
        assert_eq!(bls.verify_counted(&digest, &[(&pk, 1)], &sig.to_bytes()), Counted::Verifies);
        let twice = aggregate(&[&sig, &sig]).unwrap();
        assert_eq!(bls.verify_counted(&digest, &[(&pk, 2)], &twice.to_bytes()), Counted::Verifies);
        assert_eq!(bls.verify_counted(&digest, &[(&pk, 1)], &twice.to_bytes()), Counted::Fails);
    }

    /// Two keys, each once; another digest or a key left out fails.
    #[test]
    fn a_sum_of_two_keys_checks_both() {
        let bls = KeysBls::new();
        let d = dir("two");
        let (a, b) = (key(2), key(3));
        let (pa, pb) = (a.public_key().to_bytes(), b.public_key().to_bytes());
        let digest = chain_randao_digest(&NID, 4);
        let agg = aggregate(&[&reveal(&d, &a, 4), &reveal(&d, &b, 4)]).unwrap().to_bytes();
        assert_eq!(bls.verify_counted(&digest, &[(&pa, 1), (&pb, 1)], &agg), Counted::Verifies);
        let other = chain_randao_digest(&NID, 5);
        assert_eq!(bls.verify_counted(&other, &[(&pa, 1), (&pb, 1)], &agg), Counted::Fails);
        assert_eq!(bls.verify_counted(&digest, &[(&pa, 1)], &agg), Counted::Fails);
    }

    /// 1.2: bytes that aren't a signature are Undecodable, apart from a
    /// signature that fails; no keys verify nothing.
    #[test]
    fn undecodable_bytes_and_no_keys() {
        let bls = KeysBls::new();
        let d = dir("none");
        let a = key(4);
        let pk = a.public_key().to_bytes();
        let digest = chain_randao_digest(&NID, 6);
        assert_eq!(bls.verify_counted(&digest, &[(&pk, 1)], &[0xff; 96]), Counted::Undecodable);
        assert!(!bls.decodes_signature(&[0xff; 96]));
        assert!(!bls.decodes_pubkey(&[0xff; 48]));
        assert!(bls.decodes_pubkey(&pk));
        let sig = reveal(&d, &a, 6).to_bytes();
        assert_eq!(bls.verify_counted(&digest, &[], &sig), Counted::Fails);
        assert_eq!(bls.verify_counted(&digest, &[(&pk, 0)], &sig), Counted::Fails);
    }

    /// 8.1: a key's chain possession proof checks under its own digest only.
    #[test]
    fn a_possession_proof_checks() {
        let bls = KeysBls::new();
        let a = key(9);
        let pk = a.public_key();
        let wallet = keys::Address([2; 20]);
        let pop = a.sign_chain_pop(&NID, &wallet).to_bytes();
        let digest = keys::digests::chain_pop_digest(&NID, &pk.key_id(), &wallet);
        assert!(bls.verify_pop(&digest, &pk.to_bytes(), &pop));
        assert!(!bls.verify_pop(&[0; 32], &pk.to_bytes(), &pop));
    }

    /// A sum built a piece at a time is the sum in one call, and one
    /// pairing checks a signature against it; the sum of no key verifies
    /// nothing.
    #[test]
    fn a_sum_a_piece_at_a_time_checks_as_one() {
        let bls = KeysBls::new();
        let d = dir("pieces");
        let (a, b, c) = (key(5), key(6), key(7));
        let (pa, pb, pc) = (a.public_key().to_bytes(), b.public_key().to_bytes(), c.public_key().to_bytes());
        let digest = chain_randao_digest(&NID, 8);
        let (ra, rb, rc) = (reveal(&d, &a, 8), reveal(&d, &b, 8), reveal(&d, &c, 8));
        let agg = aggregate(&[&ra, &rb, &rb, &rc]).unwrap().to_bytes();
        let first = bls.key_sum(None, &[(&pa, 1)]).unwrap();
        let both = bls.key_sum(Some(first), &[(&pb, 2), (&pc, 1)]).unwrap();
        assert_eq!(Some(both), bls.key_sum(None, &[(&pa, 1), (&pb, 2), (&pc, 1)]));
        assert_eq!(bls.verify_sum(&digest, &both, &agg), Counted::Verifies);
        assert_eq!(bls.verify_sum(&digest, &first, &agg), Counted::Fails);
        assert_eq!(bls.verify_sum(&digest, &both, &[0xff; 96]), Counted::Undecodable);
        let none = bls.key_sum(None, &[]).unwrap();
        assert_eq!(bls.verify_sum(&digest, &none, &agg), Counted::Fails);
        assert_eq!(bls.key_sum(None, &[(&pa, 1), (&[0xff; 48], 1)]), None);
    }

    /// A check keeps nothing: a key not kept is decoded at each check. The
    /// sync's store (`points::Store` over the points) keeps it once, so
    /// later checks decode nothing; retain lets it go. A store at its bound
    /// keeps nothing and still checks, decoding each time, and the sync's
    /// reserve raises the bound.
    #[test]
    fn points_are_kept_by_the_sync_alone_and_let_go() {
        use chain_exec::consensus::points::Store;
        let bls = KeysBls::new();
        let d = dir("kept");
        let a = key(10);
        let pk = a.public_key().to_bytes();
        let digest = chain_randao_digest(&NID, 9);
        let sig = reveal(&d, &a, 9).to_bytes();
        for _ in 0..3 {
            assert_eq!(bls.verify_counted(&digest, &[(&pk, 1)], &sig), Counted::Verifies);
        }
        assert_eq!((bls.kept(), bls.decoded()), (0, 3), "a check keeps nothing");
        bls.keep_roster(&[pk]);
        assert_eq!(bls.kept(), 0, "a notice keeps nothing");
        assert!(Held(&mut bls.lock()).keep(&pk), "the sync keeps it");
        assert!(Held(&mut bls.lock()).holds(&pk));
        assert_eq!(bls.verify_counted(&digest, &[(&pk, 1)], &sig), Counted::Verifies);
        assert_eq!((bls.kept(), bls.decoded()), (1, 4), "kept: no decode at the check");
        bls.retain(|_| false);
        assert_eq!(bls.kept(), 0);
        assert_eq!(bls.verify_counted(&digest, &[(&pk, 1)], &sig), Counted::Verifies);
        assert_eq!(bls.decoded(), 5);

        let full = KeysBls::with_max(0);
        assert!(!Held(&mut full.lock()).keep(&pk), "no room");
        assert_eq!(full.verify_counted(&digest, &[(&pk, 1)], &sig), Counted::Verifies);
        assert_eq!((full.kept(), full.decoded()), (0, 2));
        Held(&mut full.lock()).reserve(1);
        assert!(Held(&mut full.lock()).keep(&pk), "room after the reserve");
        assert_eq!(full.kept(), 1);
    }

    /// The voter's sum of two keys' signatures checks under both keys;
    /// no signature, or one that doesn't decode, sums to nothing.
    #[test]
    fn the_voters_sum_is_bls_addition() {
        let bls = KeysBls::new();
        let d = dir("sigsum");
        let (a, b) = (key(11), key(12));
        let (pa, pb) = (a.public_key().to_bytes(), b.public_key().to_bytes());
        let digest = chain_randao_digest(&NID, 12);
        let (ra, rb) = (reveal(&d, &a, 12).to_bytes(), reveal(&d, &b, 12).to_bytes());
        let sum = KeysSigSum.sum(&[ra, rb]).unwrap();
        assert_eq!(bls.verify_counted(&digest, &[(&pa, 1), (&pb, 1)], &sum), Counted::Verifies);
        assert_eq!(KeysSigSum.sum(&[]), None);
        assert_eq!(KeysSigSum.sum(&[ra, [0xff; 96]]), None);
    }
}
