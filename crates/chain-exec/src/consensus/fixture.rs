//! Tests' fixture for section 8: the logs' clock from day N0, a roster of
//! twelve keys, and a state holding its records.

use chain_state::{keys, State};
use chain_tx::hash::B32;
use chain_tx::rules::{Rules, DAY_MS};
use chain_tx::schedule::{Entry, Schedule};

use std::collections::BTreeMap;

use super::{Bls, Counted, RosterEntry, RosterLists, RosterStore};
use crate::error::ExecError;
use crate::typed::{self, Checkpoint, RandaoMix, RandaoState, Roster, ValidatorAuth};

pub const N0: u32 = 20_769;
pub const NID: B32 = [7; 32];
pub const ROOT: B32 = [0xAA; 32];

/// The start check's genesis seats on `NID` (`auth::verify_genesis_grants`)
/// for a release whose genesis roster is one account, test wallet
/// "fixture genesis", signed in the main family and pinned by its own
/// root. The fixture's rule version 1 never reads them.
pub fn genesis() -> super::auth::GenesisSeats {
    use chain_tx::consensus::{Authorization, GenesisAccount, RosterFile, ROSTER_AUTHORIZATIONS};
    let w = chain_tx::testing::Wallet::from_seed(b"fixture genesis");
    let domain = chain_tx::consensus::registry_domain();
    let mut it = Authorization {
        wallet: w.address(),
        principal: [0; 32],
        auth_version: 1,
        ref_block_number: 0,
        ref_block_hash: [0; 32],
        machine_group: [0; 32],
        keys: vec![],
        limited_key: None,
        wallet_signature: [0; 65],
    };
    it.wallet_signature = w.sign(&it.digest(&NID, &domain));
    let file = RosterFile {
        version: ROSTER_AUTHORIZATIONS,
        tdh_day: 0,
        accounts: vec![GenesisAccount { auth: it, weight: 1 }],
    };
    let bytes = file.encode().unwrap();
    let files = [("roster", &bytes[..])];
    let pin = super::auth::GenesisPin::FilesRoot(chain_state::anchor::genesis_files_root(&files).unwrap());
    super::auth::verify_genesis_grants(&files, &NID, &domain, pin).unwrap().seats
}

/// Twelve keys of weights 10 to 21, two to an account.
pub struct Day(pub Vec<RosterEntry>);

impl RosterLists for Day {
    fn len(&self, _: u32) -> Result<u32, ExecError> {
        Ok(self.0.len() as u32)
    }
    fn entry(&self, _: u32, i: u32) -> Result<RosterEntry, ExecError> {
        Ok(self.0[i as usize])
    }
}

/// A node's roster lists, each under its day and root.
#[derive(Default)]
pub struct Store(pub BTreeMap<(u32, B32), Vec<RosterEntry>>);

impl RosterStore for Store {
    fn len(&self, day: u32, root: &B32) -> Result<Option<u32>, ExecError> {
        Ok(self.0.get(&(day, *root)).map(|l| l.len() as u32))
    }
    fn entry(&self, day: u32, root: &B32, i: u32) -> Result<RosterEntry, ExecError> {
        self.0.get(&(day, *root)).and_then(|l| l.get(i as usize)).copied().ok_or(ExecError::Invariant("no entry"))
    }
    fn root_at(&self, day: u32, top: &B32) -> Result<Option<B32>, ExecError> {
        for ((d, root), l) in &self.0 {
            if *d == day && super::roster::top_of(l)? == *top {
                return Ok(Some(*root));
            }
        }
        Ok(None)
    }
}

/// The fixture's roster under the root of its records of N0 and N0 + 1.
pub fn store() -> Store {
    let mut s = Store::default();
    for day in [N0, N0 + 1] {
        s.0.insert((day, ROOT), roster().0);
    }
    s
}

pub fn roster() -> Day {
    Day((0..12u8)
        .map(|i| RosterEntry {
            key_id: [i + 1; 32],
            pubkey: [i; 48],
            account: [100 + i / 2; 32],
            weight: 10 + u64::from(i),
            first: false,
            active: true,
        })
        .collect())
}

/// The logs' clock from day N0: 6-hour slots, two to an epoch, so a
/// day holds epochs 2d and 2d + 1; committees of 3, k = 2 for 12 keys;
/// votes included for `inclusion` epochs.
pub fn sched(inclusion: u16) -> Schedule {
    let mut r = Rules::with_later_ops(NID);
    r.slot_ms = 21_600_000;
    r.slots_per_epoch = 2;
    r.committee_cap = 3;
    r.max_committees_per_slot = 4;
    r.vote_inclusion_epochs = inclusion;
    Schedule::new_l(vec![Entry::new(1, r.params(), 0, u64::from(N0) * DAY_MS)], NID)
}

/// The Roster records of days N0 and N0 + 1, one list for both, the
/// anchor's mix, the checkpoints of epochs 0 to 2, and each account's
/// ValidatorAuth, its lastVoteMs T0.
pub fn state() -> State {
    let mut s = State::new();
    typed::put(
        &mut s,
        &keys::randao_state(),
        &RandaoState { mix: [9; 32], last_epoch: 0, oldest_epoch: 0, genesis_mix: [9; 32] },
    )
    .unwrap();
    typed::put(&mut s, &keys::randao_mix(0), &RandaoMix { mix: [9; 32] }).unwrap();
    let w = (10..22).sum();
    let r = Roster { roster_root: ROOT, keys: 12, accounts: 6, w, x: w, ..Roster::default() };
    typed::put(&mut s, &keys::roster(N0), &r).unwrap();
    typed::put(&mut s, &keys::roster(N0 + 1), &r).unwrap();
    for e in 0..3u64 {
        typed::put(&mut s, &keys::checkpoint(e), &Checkpoint { root: [0xC0 + e as u8; 32] }).unwrap();
    }
    // The six accounts' authorizations, active at T0.
    for a in 0..6u8 {
        let va = ValidatorAuth { keys: 2, weight: 1, last_vote_ms: T0, ..ValidatorAuth::default() };
        typed::put(&mut s, &keys::validator_auth(&[100 + a; 32]), &va).unwrap();
    }
    s
}

/// Day N0's start, the logs' T0.
pub const T0: u64 = N0 as u64 * DAY_MS;

/// A stand-in BLS for the checks' order and what they pass: a
/// signature verifies when it holds the digest and the counts' sum, a
/// possession proof when it holds the digest and 1, and one ending in 0xFF
/// does not decode, nor a key of all 0xFF bytes. The vectors check real
/// BLS (tests/spec_consensus.rs). It decodes nothing, so it keeps no point
/// (keeping is a node's, `Bls`'s doc).
pub struct Marked;

pub fn mark(digest: &B32, total: u32) -> [u8; 96] {
    let mut s = [0u8; 96];
    s[..32].copy_from_slice(digest);
    s[32..36].copy_from_slice(&total.to_be_bytes());
    s
}

impl Bls for Marked {
    fn decodes_pubkey(&self, pubkey: &[u8; 48]) -> bool {
        *pubkey != [0xFF; 48]
    }
    fn decodes_signature(&self, sig: &[u8; 96]) -> bool {
        sig[95] != 0xFF
    }
    fn verify_pop(&self, digest: &B32, _: &[u8; 48], pop: &[u8; 96]) -> bool {
        *pop == mark(digest, 1)
    }
    fn verify_counted(&self, digest: &B32, keys: &[(&[u8; 48], u16)], sig: &[u8; 96]) -> Counted {
        if sig[95] == 0xFF {
            return Counted::Undecodable;
        }
        let total: u32 = keys.iter().map(|k| u32::from(k.1)).sum();
        if !keys.is_empty() && *sig == mark(digest, total) {
            Counted::Verifies
        } else {
            Counted::Fails
        }
    }
    /// The sum as the counts' total, its first four bytes; 0 the point at
    /// infinity.
    fn key_sum(&self, start: Option<[u8; 48]>, keys: &[(&[u8; 48], u16)]) -> Option<[u8; 48]> {
        let mut total = u32::from_be_bytes(start.unwrap_or([0; 48])[..4].try_into().unwrap());
        for (k, c) in keys {
            if !self.decodes_pubkey(k) {
                return None;
            }
            total += u32::from(*c);
        }
        let mut out = [0u8; 48];
        out[..4].copy_from_slice(&total.to_be_bytes());
        Some(out)
    }
    fn verify_sum(&self, digest: &B32, sum: &[u8; 48], sig: &[u8; 96]) -> Counted {
        if sig[95] == 0xFF {
            return Counted::Undecodable;
        }
        let total = u32::from_be_bytes(sum[..4].try_into().unwrap());
        if total > 0 && *sig == mark(digest, total) {
            Counted::Verifies
        } else {
            Counted::Fails
        }
    }
    fn keep_roster(&self, _: &[[u8; 48]]) {}
    fn keep_foreign(&self, _: &[[u8; 48]]) {}
}
