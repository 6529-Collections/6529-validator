//! Real BLS for tests: execution's `Bls` through the workspace's `keys`
//! crate (`keys::bls`, blst 0.3.17), as a node gives it. Execution itself
//! takes no BLS library; the vote vectors' signatures verify here.
#![allow(dead_code)]

use chain_exec::consensus::{points, Bls, Counted, RosterLists};
use chain_state::state::StateView;
use chain_tx::hash::B32;
use chain_tx::schedule::Schedule;
use keys::bls::{self, PublicKey, Signature};

/// `keys::bls` behind execution's `Bls`. It decodes every key on every
/// call and keeps no point, which a test may (keeping is a node's,
/// `Bls`'s doc).
pub struct KeysBls;

impl Bls for KeysBls {
    fn decodes_pubkey(&self, pubkey: &[u8; 48]) -> bool {
        PublicKey::from_bytes(pubkey).is_ok()
    }

    fn decodes_signature(&self, sig: &[u8; 96]) -> bool {
        Signature::from_bytes(sig).is_ok()
    }

    fn verify_pop(&self, digest: &B32, pubkey: &[u8; 48], pop: &[u8; 96]) -> bool {
        match (PublicKey::from_bytes(pubkey), Signature::from_bytes(pop)) {
            (Ok(k), Ok(p)) => k.verify_pop(digest, &p),
            _ => false,
        }
    }

    /// The counted key sum `sum of count x pubkey` (8.3) is the sum of
    /// the keys each repeated by its count, so FastAggregateVerify over
    /// that list checks the signature against it. A key list that sums to
    /// infinity, or is empty, fails.
    fn verify_counted(&self, digest: &B32, keys: &[(&[u8; 48], u16)], sig: &[u8; 96]) -> Counted {
        let Ok(sig) = Signature::from_bytes(sig) else {
            return Counted::Undecodable;
        };
        let mut pks = Vec::new();
        for (k, c) in keys {
            let Ok(pk) = PublicKey::from_bytes(*k) else {
                return Counted::Fails;
            };
            pks.extend(std::iter::repeat_n(pk, usize::from(*c)));
        }
        let refs: Vec<&PublicKey> = pks.iter().collect();
        if bls::fast_aggregate_verify(&refs, digest, &sig) {
            Counted::Verifies
        } else {
            Counted::Fails
        }
    }

    fn key_sum(&self, start: Option<[u8; 48]>, keys: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        let mut pks = Vec::with_capacity(keys.len());
        for (k, c) in keys {
            pks.push((PublicKey::from_bytes(*k).ok()?, *c));
        }
        let refs: Vec<(&PublicKey, u16)> = pks.iter().map(|(k, c)| (k, *c)).collect();
        bls::key_sum(start, &refs)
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
    fn keep_roster(&self, _: &[[u8; 48]]) {}
    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}

/// `keys::bls` as a node gives it: its kept points (`.0`) hold the head's
/// set, which `sync` keeps after each new head (`points::sync_head`), and
/// nothing else. The notices (`keep_roster`, `keep_foreign`) only queue
/// their keys (`.1`), which the next sync drops; a block that executes
/// keeps nothing. Every check reads a kept point or decodes without
/// keeping (`KeyPoints::decode`); `decoded` counts the decodes.
pub struct KeptBls(pub std::cell::RefCell<bls::KeyPoints>, pub std::cell::RefCell<Vec<[u8; 48]>>);

/// The kept points as `points::sync` sees them.
struct Store<'a>(&'a mut bls::KeyPoints);

impl points::Store for Store<'_> {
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

impl KeptBls {
    pub fn new() -> KeptBls {
        KeptBls(
            std::cell::RefCell::new(bls::KeyPoints::new(bls::KeyPoints::LAUNCH_MAX)),
            std::cell::RefCell::new(Vec::new()),
        )
    }

    /// The node's sync after a new head at `slot`, whose post-state is
    /// `view`: the kept points become the head's set, and the queue goes.
    pub fn sync<V: StateView + ?Sized>(
        &self,
        view: &V,
        rosters: &dyn RosterLists,
        sched: &Schedule,
        slot: u64,
    ) -> points::Synced {
        self.1.borrow_mut().clear();
        points::sync_head(&mut Store(&mut self.0.borrow_mut()), view, rosters, sched, slot).unwrap()
    }

    fn point(&self, k: &[u8; 48]) -> Option<PublicKey> {
        self.0.borrow_mut().decode(k)
    }

    /// A notice's keys, queued for the next sync; none kept.
    fn queue(&self, keys: &[[u8; 48]]) {
        self.1.borrow_mut().extend_from_slice(keys);
    }

    fn points(&self, keys: &[(&[u8; 48], u16)]) -> Option<Vec<(PublicKey, u16)>> {
        keys.iter().map(|(k, c)| Some((self.point(k)?, *c))).collect()
    }
}

impl Bls for KeptBls {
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

    fn verify_counted(&self, digest: &B32, keys: &[(&[u8; 48], u16)], sig: &[u8; 96]) -> Counted {
        let Ok(sig) = Signature::from_bytes(sig) else {
            return Counted::Undecodable;
        };
        let Some(pks) = self.points(keys) else {
            return Counted::Fails;
        };
        let refs: Vec<(&PublicKey, u16)> = pks.iter().map(|(k, c)| (k, *c)).collect();
        if bls::verify_counted(digest, &refs, &sig) {
            Counted::Verifies
        } else {
            Counted::Fails
        }
    }

    fn key_sum(&self, start: Option<[u8; 48]>, keys: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        let pks = self.points(keys)?;
        let refs: Vec<(&PublicKey, u16)> = pks.iter().map(|(k, c)| (k, *c)).collect();
        bls::key_sum(start, &refs)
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

    fn keep_roster(&self, keys: &[[u8; 48]]) {
        self.queue(keys);
    }

    fn keep_foreign(&self, keys: &[[u8; 48]]) {
        self.queue(keys);
    }
}
