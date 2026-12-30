//! Forks, the fork schedule, and signing domains (consensus-specs phase0
//! `compute_fork_data_root`, `compute_domain`, `compute_signing_root`; each
//! fork's `compute_fork_version`).

use alloc::string::ToString;

use crate::error::{Error, Result};
use crate::ssz::{hash_pair, ZERO};
use crate::types::{Domain, DomainType, Epoch, Root, Slot, Version};

/// `SLOTS_PER_EPOCH`, mainnet preset.
pub const SLOTS_PER_EPOCH: u64 = 32;
/// `EPOCHS_PER_SYNC_COMMITTEE_PERIOD`, mainnet preset.
pub const EPOCHS_PER_SYNC_COMMITTEE_PERIOD: u64 = 256;
/// `GENESIS_SLOT`.
pub const GENESIS_SLOT: Slot = 0;
/// `FAR_FUTURE_EPOCH`.
pub const FAR_FUTURE_EPOCH: Epoch = u64::MAX;
/// `SECONDS_PER_SLOT`, mainnet.
pub const SECONDS_PER_SLOT: u64 = 12;
/// Mainnet `genesis_time`: 2020-12-01 12:00:23 UTC.
pub const MAINNET_GENESIS_TIME: u64 = 1_606_824_023;

/// The earliest reported mainnet date of the next fork, Glamsterdam (Gloas
/// on the beacon chain): 2027-01-15 00:00:00 UTC. Glamsterdam has no mainnet
/// date set: its Hoodi upgrade was postponed on 22 Oct 2026 with no new
/// date, and mid-January 2027 is the earliest date reported. (the network P27
/// section 2.5 still gives the December candidates until the spec is
/// updated.) This follows P52 TP11 and RG3 as amended for rc.25, which give
/// every proof program a horizon at the earliest reported date for the next
/// fork or, while none is announced, 180 days after registration. Move it
/// when the date is set, and to the following fork's date once Gloas is
/// implemented here. This is the one place the date is written: the eth
/// crate's `scan::MAINNET_HORIZON` names it, and a node reads by it only
/// where no rule set in force sets ethKnownUntil (the 6529 chain's key
/// 0x1203, which moves the horizon either way). Program B, which depends on
/// no crate, keeps its own copy, which a page test compares.
pub const MAINNET_NEXT_FORK_EARLIEST_TIME: u64 = 1_799_971_200;

/// The mainnet fail-closed horizon: epoch 502,988, the first epoch that
/// starts on or after [`MAINNET_NEXT_FORK_EARLIEST_TIME`] (2027-01-15
/// 00:03:35 UTC). See [`ForkSchedule::unknown_fork_epoch`].
pub const MAINNET_UNKNOWN_FORK_EPOCH: Epoch =
    epoch_at_or_after_time(MAINNET_GENESIS_TIME, MAINNET_NEXT_FORK_EARLIEST_TIME);

/// The mainnet weak-subjectivity period in epochs (P27 section 3.2 rule 5):
/// 3,532 epochs, about 15.7 days. consensus-specs Electra
/// `compute_weak_subjectivity_period` is
/// `MIN_VALIDATOR_WITHDRAWABILITY_DELAY + SAFETY_DECAY * t // (2 * delta * 100)`
/// with the balance churn limit `delta`, about `t // CHURN_LIMIT_QUOTIENT`:
/// 256 + 3,276 = 3,532 epochs at a total active balance `t` of 2^23 ETH, and
/// slightly more at any larger one (rounding `delta` down to whole ETH),
/// mainnet's included. The light client cannot read `t`, so it takes that
/// lower bound. A store whose finalized header is older than this must not
/// continue ([`Error::WeakSubjectivityExpired`]).
pub const MAINNET_WEAK_SUBJECTIVITY_PERIOD: Epoch = 3_532;
/// `DOMAIN_SYNC_COMMITTEE`.
pub const DOMAIN_SYNC_COMMITTEE: DomainType = [0x07, 0x00, 0x00, 0x00];
/// Mainnet `genesis_validators_root`.
pub const MAINNET_GENESIS_VALIDATORS_ROOT: Root = [
    0x4b, 0x36, 0x3d, 0xb9, 0x4e, 0x28, 0x61, 0x20, 0xd7, 0x6e, 0xb9, 0x05, 0x34, 0x0f, 0xdd, 0x4e, 0x54, 0xbf, 0xe9,
    0xf0, 0x6b, 0xf3, 0x3f, 0xf6, 0xcf, 0x5a, 0xd2, 0x7f, 0x51, 0x1b, 0xfe, 0x95,
];

/// `compute_epoch_at_slot`.
pub const fn compute_epoch_at_slot(slot: Slot) -> Epoch {
    slot / SLOTS_PER_EPOCH
}

/// The first epoch that starts at or after unix time `time` on a chain
/// whose genesis is `genesis_time` (12-second slots, 32-slot epochs): the
/// horizon for a fork that may activate from `time` on.
pub const fn epoch_at_or_after_time(genesis_time: u64, time: u64) -> Epoch {
    if time <= genesis_time {
        return 0;
    }
    (time - genesis_time).div_ceil(SECONDS_PER_SLOT * SLOTS_PER_EPOCH)
}

/// `compute_sync_committee_period(epoch)`.
pub const fn compute_sync_committee_period(epoch: Epoch) -> u64 {
    epoch / EPOCHS_PER_SYNC_COMMITTEE_PERIOD
}

/// `compute_sync_committee_period_at_slot`.
pub const fn compute_sync_committee_period_at_slot(slot: Slot) -> u64 {
    compute_sync_committee_period(compute_epoch_at_slot(slot))
}

/// The consensus forks this build implements. Gloas (EIP-7732, ePBS)
/// changes `LightClientHeader` and the generalized indices; it is not
/// scheduled on mainnet as of 2026-10-14 and is not implemented, so its data
/// fails as an unknown fork, and so does every slot from
/// [`MAINNET_UNKNOWN_FORK_EPOCH`] on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Fork {
    /// Phase 0: no sync committees and no light-client data. The schedule
    /// keeps its entry, but every lookup before Altair is
    /// [`Error::UnknownFork`].
    Phase0,
    /// Altair: sync committees and the light-client protocol.
    Altair,
    /// Bellatrix: no light-client change.
    Bellatrix,
    /// Capella: the execution payload header in `LightClientHeader`.
    Capella,
    /// Deneb: blob gas fields in the execution payload header.
    Deneb,
    /// Electra: new `BeaconState` generalized indices.
    Electra,
    /// Fulu: no light-client change.
    Fulu,
}

impl Fork {
    /// All forks, oldest first.
    pub const ALL: [Fork; 7] =
        [Fork::Phase0, Fork::Altair, Fork::Bellatrix, Fork::Capella, Fork::Deneb, Fork::Electra, Fork::Fulu];

    /// The lower-case name the beacon API uses in `version`.
    pub const fn name(self) -> &'static str {
        match self {
            Fork::Phase0 => "phase0",
            Fork::Altair => "altair",
            Fork::Bellatrix => "bellatrix",
            Fork::Capella => "capella",
            Fork::Deneb => "deneb",
            Fork::Electra => "electra",
            Fork::Fulu => "fulu",
        }
    }

    /// Parses a beacon API `version` name. Unknown names are an error.
    pub fn from_name(name: &str) -> Result<Fork> {
        Fork::ALL.iter().copied().find(|f| f.name() == name).ok_or_else(|| Error::UnknownForkName(name.to_string()))
    }
}

/// One scheduled fork.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForkEntry {
    /// The fork.
    pub fork: Fork,
    /// Its fork version.
    pub version: Version,
    /// Its activation epoch, or [`FAR_FUTURE_EPOCH`] when unscheduled.
    pub epoch: Epoch,
}

/// A network's fork schedule as this build knows it, plus two fail-closed
/// limits: the epoch from which a fork it does not know may be active, and
/// how old a store may grow before it must be bootstrapped again.
///
/// `unknown_fork_epoch` is the horizon (P27 sections 2.5 and 3.2,
/// P52 TP11): every header, signature slot or fork-version lookup at or
/// after it is [`Error::UnknownFork`], whatever the data's shape, and so is
/// every lookup before Altair. On mainnet it is
/// [`MAINNET_UNKNOWN_FORK_EPOCH`], the first epoch of the earliest
/// reported Glamsterdam date, so a build released before the fork's date
/// was set still stops before the fork. Once the date is known, set it with
/// [`ForkSchedule::with_unknown_fork_epoch`] and [`epoch_at_or_after_time`],
/// or ship a release.
///
/// `weak_subjectivity_period` bounds a store's age (P27 section 3.2
/// rule 5): see [`MAINNET_WEAK_SUBJECTIVITY_PERIOD`] and
/// [`ForkSchedule::with_weak_subjectivity_period`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForkSchedule {
    forks: [ForkEntry; 7],
    unknown_fork_epoch: Epoch,
    weak_subjectivity_period: Epoch,
}

impl ForkSchedule {
    /// Ethereum mainnet, from consensus-specs `configs/mainnet.yaml`
    /// (master 12c8b24, 2026-10-13): Fulu active since epoch 411392,
    /// Gloas unscheduled. The horizon is [`MAINNET_UNKNOWN_FORK_EPOCH`] and
    /// the weak-subjectivity period [`MAINNET_WEAK_SUBJECTIVITY_PERIOD`].
    pub const fn mainnet() -> Self {
        ForkSchedule {
            forks: [
                ForkEntry { fork: Fork::Phase0, version: [0x00, 0, 0, 0], epoch: 0 },
                ForkEntry { fork: Fork::Altair, version: [0x01, 0, 0, 0], epoch: 74_240 },
                ForkEntry { fork: Fork::Bellatrix, version: [0x02, 0, 0, 0], epoch: 144_896 },
                ForkEntry { fork: Fork::Capella, version: [0x03, 0, 0, 0], epoch: 194_048 },
                ForkEntry { fork: Fork::Deneb, version: [0x04, 0, 0, 0], epoch: 269_568 },
                ForkEntry { fork: Fork::Electra, version: [0x05, 0, 0, 0], epoch: 364_032 },
                ForkEntry { fork: Fork::Fulu, version: [0x06, 0, 0, 0], epoch: 411_392 },
            ],
            unknown_fork_epoch: MAINNET_UNKNOWN_FORK_EPOCH,
            weak_subjectivity_period: MAINNET_WEAK_SUBJECTIVITY_PERIOD,
        }
    }

    /// Builds a schedule. Epochs must not decrease, and phase 0 starts at
    /// epoch 0. The weak-subjectivity period is mainnet's; change it with
    /// [`ForkSchedule::with_weak_subjectivity_period`].
    pub fn new(forks: [ForkEntry; 7], unknown_fork_epoch: Epoch) -> Result<Self> {
        for (i, entry) in forks.iter().enumerate() {
            if entry.fork != Fork::ALL[i] {
                return Err(Error::Decode("fork schedule entries out of order".to_string()));
            }
            if i == 0 && entry.epoch != 0 {
                return Err(Error::Decode("phase0 must start at epoch 0".to_string()));
            }
            if i > 0 && entry.epoch < forks[i - 1].epoch {
                return Err(Error::Decode("fork epochs decrease".to_string()));
            }
        }
        Ok(ForkSchedule { forks, unknown_fork_epoch, weak_subjectivity_period: MAINNET_WEAK_SUBJECTIVITY_PERIOD })
    }

    /// The same schedule with a different horizon for unknown forks.
    /// [`FAR_FUTURE_EPOCH`] removes it: only for data whose forks are all
    /// known, never for a live client.
    pub const fn with_unknown_fork_epoch(mut self, epoch: Epoch) -> Self {
        self.unknown_fork_epoch = epoch;
        self
    }

    /// The same schedule with a different weak-subjectivity period, in
    /// epochs.
    pub const fn with_weak_subjectivity_period(mut self, epochs: Epoch) -> Self {
        self.weak_subjectivity_period = epochs;
        self
    }

    /// The same schedule with `fork`'s version replaced (for test networks
    /// and tests).
    pub fn with_fork_version(mut self, fork: Fork, version: Version) -> Self {
        for entry in self.forks.iter_mut() {
            if entry.fork == fork {
                entry.version = version;
            }
        }
        self
    }

    /// The scheduled forks, oldest first.
    pub fn forks(&self) -> &[ForkEntry; 7] {
        &self.forks
    }

    /// The fail-closed horizon: the first epoch at which an unknown fork may
    /// be active.
    pub fn unknown_fork_epoch(&self) -> Epoch {
        self.unknown_fork_epoch
    }

    /// The weak-subjectivity period in epochs: how far the current epoch may
    /// run ahead of a store's finalized header before the store must be
    /// bootstrapped again.
    pub fn weak_subjectivity_period(&self) -> Epoch {
        self.weak_subjectivity_period
    }

    /// The fork active at `epoch`, or [`Error::UnknownFork`] before Altair
    /// (no light-client protocol) and at or after the horizon.
    pub fn fork_at_epoch(&self, epoch: Epoch) -> Result<Fork> {
        Ok(self.entry_at_epoch(epoch)?.fork)
    }

    /// The fork active at `slot`.
    pub fn fork_at_slot(&self, slot: Slot) -> Result<Fork> {
        self.fork_at_epoch(compute_epoch_at_slot(slot))
    }

    /// `compute_fork_version(epoch)`.
    pub fn compute_fork_version(&self, epoch: Epoch) -> Result<Version> {
        Ok(self.entry_at_epoch(epoch)?.version)
    }

    /// The activation epoch of `fork`.
    pub fn fork_epoch(&self, fork: Fork) -> Epoch {
        self.forks[fork as usize].epoch
    }

    fn entry_at_epoch(&self, epoch: Epoch) -> Result<&ForkEntry> {
        if epoch >= self.unknown_fork_epoch {
            return Err(Error::UnknownFork { epoch });
        }
        match self.forks.iter().rev().find(|e| epoch >= e.epoch) {
            Some(entry) if entry.fork >= Fork::Altair => Ok(entry),
            // Phase 0 has no sync committees: nothing to verify against.
            _ => Err(Error::UnknownFork { epoch }),
        }
    }
}

/// `compute_fork_data_root(current_version, genesis_validators_root)`:
/// `hash_tree_root(ForkData)`.
pub fn compute_fork_data_root(current_version: Version, genesis_validators_root: &Root) -> Root {
    let mut version = ZERO;
    version[..4].copy_from_slice(&current_version);
    hash_pair(&version, genesis_validators_root)
}

/// `compute_domain(domain_type, fork_version, genesis_validators_root)`.
pub fn compute_domain(domain_type: DomainType, fork_version: Version, genesis_validators_root: &Root) -> Domain {
    let fork_data_root = compute_fork_data_root(fork_version, genesis_validators_root);
    let mut domain = ZERO;
    domain[..4].copy_from_slice(&domain_type);
    domain[4..].copy_from_slice(&fork_data_root[..28]);
    domain
}

/// `compute_signing_root(object, domain)` given the object's root:
/// `hash_tree_root(SigningData(object_root, domain))`.
pub fn compute_signing_root(object_root: &Root, domain: &Domain) -> Root {
    hash_pair(object_root, domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mainnet_fork_digests() {
        // compute_fork_digest before Fulu is the first four bytes of the
        // fork data root; these are the well-known mainnet digests.
        let expect: [(Version, [u8; 4]); 6] = [
            ([0, 0, 0, 0], [0xb5, 0x30, 0x3f, 0x2a]),
            ([1, 0, 0, 0], [0xaf, 0xca, 0xab, 0xa0]),
            ([2, 0, 0, 0], [0x4a, 0x26, 0xc5, 0x8b]),
            ([3, 0, 0, 0], [0xbb, 0xa4, 0xda, 0x96]),
            ([4, 0, 0, 0], [0x6a, 0x95, 0xa1, 0xa9]),
            ([5, 0, 0, 0], [0xad, 0x53, 0x2c, 0xeb]),
        ];
        for (version, digest) in expect {
            let root = compute_fork_data_root(version, &MAINNET_GENESIS_VALIDATORS_ROOT);
            assert_eq!(&root[..4], &digest, "version {version:?}");
        }
    }

    #[test]
    fn sync_committee_domain_layout() {
        let d = compute_domain(DOMAIN_SYNC_COMMITTEE, [6, 0, 0, 0], &MAINNET_GENESIS_VALIDATORS_ROOT);
        assert_eq!(&d[..4], &DOMAIN_SYNC_COMMITTEE);
        assert_eq!(&d[4..8], &[0x82, 0xfa, 0xe5, 0x41]);
    }

    #[test]
    fn schedule_lookup() {
        let s = ForkSchedule::mainnet();
        assert_eq!(s.fork_at_epoch(74_240).unwrap(), Fork::Altair);
        assert_eq!(s.fork_at_epoch(364_031).unwrap(), Fork::Deneb);
        assert_eq!(s.fork_at_epoch(364_032).unwrap(), Fork::Electra);
        assert_eq!(s.fork_at_epoch(411_391).unwrap(), Fork::Electra);
        assert_eq!(s.fork_at_epoch(411_392).unwrap(), Fork::Fulu);
        assert_eq!(s.compute_fork_version(411_392).unwrap(), [6, 0, 0, 0]);
        assert_eq!(s.fork_at_epoch(FAR_FUTURE_EPOCH), Err(Error::UnknownFork { epoch: FAR_FUTURE_EPOCH }));
        let h = s.with_unknown_fork_epoch(450_000);
        assert_eq!(h.fork_at_epoch(449_999).unwrap(), Fork::Fulu);
        assert_eq!(h.compute_fork_version(450_000), Err(Error::UnknownFork { epoch: 450_000 }));
        assert_eq!(s.fork_at_slot(15_432_642).unwrap(), Fork::Fulu);
        let open = s.with_unknown_fork_epoch(FAR_FUTURE_EPOCH);
        assert_eq!(open.fork_at_epoch(u64::MAX - 1).unwrap(), Fork::Fulu);
    }

    #[test]
    fn pre_altair_is_an_unknown_fork() {
        // No sync committees before Altair: every lookup fails closed.
        let s = ForkSchedule::mainnet();
        for epoch in [0, 1, 74_239] {
            assert_eq!(s.fork_at_epoch(epoch), Err(Error::UnknownFork { epoch }));
            assert_eq!(s.compute_fork_version(epoch), Err(Error::UnknownFork { epoch }));
        }
        assert_eq!(s.fork_at_slot(74_240 * 32 - 1), Err(Error::UnknownFork { epoch: 74_239 }));
        assert_eq!(s.fork_at_slot(74_240 * 32).unwrap(), Fork::Altair);
        // With Altair at genesis, as on some test networks, epoch 0 is Altair.
        let mut forks = *s.forks();
        forks[Fork::Altair as usize].epoch = 0;
        let altair_at_genesis = ForkSchedule::new(forks, FAR_FUTURE_EPOCH).unwrap();
        assert_eq!(altair_at_genesis.fork_at_epoch(0).unwrap(), Fork::Altair);
    }

    #[test]
    fn mainnet_horizon_is_the_earliest_reported_glamsterdam_date() {
        // 2027-01-15 00:00:00 UTC, day 20,833.
        assert_eq!(MAINNET_NEXT_FORK_EARLIEST_TIME, 1_799_971_200);
        assert_eq!(MAINNET_NEXT_FORK_EARLIEST_TIME, 20_833 * 86_400);
        assert_eq!(MAINNET_UNKNOWN_FORK_EPOCH, 502_988);
        let start = |epoch: u64| MAINNET_GENESIS_TIME + epoch * SLOTS_PER_EPOCH * SECONDS_PER_SLOT;
        // The first epoch that starts that day, at 00:03:35; the one before
        // starts on 14 January at 23:57:11.
        assert_eq!(start(MAINNET_UNKNOWN_FORK_EPOCH), 1_799_971_415);
        assert_eq!(start(MAINNET_UNKNOWN_FORK_EPOCH - 1), 1_799_971_031);
        assert!(start(MAINNET_UNKNOWN_FORK_EPOCH - 1) < MAINNET_NEXT_FORK_EARLIEST_TIME);
        // Fulu's activation, 2025-12-03 21:49:11 UTC, round-trips.
        assert_eq!(epoch_at_or_after_time(MAINNET_GENESIS_TIME, 1_764_798_551), 411_392);
        assert_eq!(epoch_at_or_after_time(MAINNET_GENESIS_TIME, 1_764_798_552), 411_393);
        assert_eq!(epoch_at_or_after_time(MAINNET_GENESIS_TIME, 0), 0);

        // The default schedule stops there: a build that does not know the
        // next fork refuses every slot from its earliest date.
        let s = ForkSchedule::mainnet();
        assert_eq!(s.unknown_fork_epoch(), MAINNET_UNKNOWN_FORK_EPOCH);
        assert_eq!(s.fork_at_epoch(502_987).unwrap(), Fork::Fulu);
        assert_eq!(s.fork_at_epoch(502_988), Err(Error::UnknownFork { epoch: 502_988 }));
        assert_eq!(s.fork_at_slot(502_988 * 32 - 1).unwrap(), Fork::Fulu);
        assert_eq!(s.fork_at_slot(502_988 * 32), Err(Error::UnknownFork { epoch: 502_988 }));
        assert_eq!(s.compute_fork_version(502_988), Err(Error::UnknownFork { epoch: 502_988 }));
        // Configurable: for example a later date once one is set.
        let later = epoch_at_or_after_time(MAINNET_GENESIS_TIME, 1_801_440_000); // 2027-02-01
        assert_eq!(s.with_unknown_fork_epoch(later).fork_at_epoch(502_988).unwrap(), Fork::Fulu);
        assert!(s.with_unknown_fork_epoch(later).fork_at_epoch(later).is_err());
    }

    #[test]
    fn weak_subjectivity_period() {
        let s = ForkSchedule::mainnet();
        assert_eq!(s.weak_subjectivity_period(), 3_532);
        // Electra compute_weak_subjectivity_period, in Gwei, with
        // delta = max(128 ETH, t / CHURN_LIMIT_QUOTIENT) rounded down to a
        // whole ETH: 3,532 epochs at 2^23 ETH, and never less above it.
        let ws = |eth: u64| {
            let t = eth * 1_000_000_000;
            let delta = (t / 65_536).max(128 * 1_000_000_000) / 1_000_000_000 * 1_000_000_000;
            256 + 10 * t / (2 * delta * 100)
        };
        assert_eq!(ws(1 << 23), MAINNET_WEAK_SUBJECTIVITY_PERIOD);
        assert_eq!(ws(1 << 26), MAINNET_WEAK_SUBJECTIVITY_PERIOD);
        assert_eq!(ws(34_000_000), 3_537);
        assert!(ws(1 << 22) < MAINNET_WEAK_SUBJECTIVITY_PERIOD);
        for eth in (1u64 << 23..1 << 27).step_by(999_983) {
            assert!(ws(eth) >= MAINNET_WEAK_SUBJECTIVITY_PERIOD, "{eth} ETH");
        }
        assert_eq!(s.with_weak_subjectivity_period(100).weak_subjectivity_period(), 100);
        let forks = *s.forks();
        assert_eq!(ForkSchedule::new(forks, FAR_FUTURE_EPOCH).unwrap().weak_subjectivity_period(), 3_532);
    }

    #[test]
    fn fork_names() {
        for f in Fork::ALL {
            assert_eq!(Fork::from_name(f.name()).unwrap(), f);
        }
        assert_eq!(Fork::from_name("gloas"), Err(Error::UnknownForkName("gloas".to_string())));
        assert!(Fork::from_name("Fulu").is_err());
    }

    #[test]
    fn schedule_validation() {
        let mut forks = *ForkSchedule::mainnet().forks();
        assert!(ForkSchedule::new(forks, FAR_FUTURE_EPOCH).is_ok());
        forks[5].epoch = 1;
        assert!(ForkSchedule::new(forks, FAR_FUTURE_EPOCH).is_err());
        let mut forks = *ForkSchedule::mainnet().forks();
        forks.swap(1, 2);
        assert!(ForkSchedule::new(forks, FAR_FUTURE_EPOCH).is_err());
    }

    #[test]
    fn periods() {
        assert_eq!(compute_sync_committee_period_at_slot(15_409_152), 1881);
        assert_eq!(compute_sync_committee_period_at_slot(15_409_151), 1880);
        assert_eq!(compute_epoch_at_slot(31), 0);
        assert_eq!(compute_epoch_at_slot(32), 1);
    }
}
