//! The parameters of P53 §18's owner items VA1-VA4, VA6, VA17 and VA18 that
//! the code implements, in one module.
//!
//! The owner adopted P53's recommended answer to each on 2026-10-31 (D144),
//! and each item below says so with the line "decided: VAx (D144)". The
//! module keeps its name so that a later change, should the owner make one,
//! stays a one-line edit here (or, for VA1, VA4 and VA6, a new enum variant
//! and its arm). `protocol` re-exports this module as `protocol::provisional`.
//!
//! Other decided items live with the code that applies them: D113's
//! exclusion ladder and D114's incidents, VA8's bar on an excluded grant's
//! keys (D144), D115's group wallets and D148's exempt network-held
//! accounts, D117 and D118's source classes, and D125's dual run.

use crate::B32;
use commit::tdh::CycleHeader;

// ---------------------------------------------------------------- VA1 ----

/// What validators sign.
///
/// decided: VA1 (D144).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignedRoot {
    /// The cycle root of P53 §4.2: `walletRoot`, `tokenRoot`, the counts, the
    /// total, the cutoff and the rule, under v1's NETWORK_ID, as
    /// `commit::tdh::CycleHeader::root` builds it. `accountingRoot` and the
    /// input commitments stay unsigned diagnostics (P53 §4.3, §4.4).
    CycleRootP53,
}

/// decided: VA1 (D144).
pub const SIGNED_ROOT: SignedRoot = SignedRoot::CycleRootP53;

/// The root a vote signs for `header` (P53 §4.2).
///
/// decided: VA1 (D144).
pub fn signed_root(header: &CycleHeader, network_id: &B32) -> B32 {
    match SIGNED_ROOT {
        SignedRoot::CycleRootP53 => header.root(network_id),
    }
}

// ---------------------------------------------------------------- VA2 ----

/// v1's chain ID (P53 §3.1). A restart under `6529-validator-2` keeps grants
/// (they bind `registryDomain`) and drops votes (they bind NETWORK_ID).
///
/// decided: VA2 (D144).
pub const CHAIN_ID: &str = "6529-validator-1";

/// The network family, which `registryDomain` binds (P53 §3.1).
///
/// decided: VA2 (D144).
pub const NETWORK_FAMILY: &str = "6529-validator";

/// v1 has no genesis: `keccak256(CHAIN_ID || " no genesis")`.
///
/// decided: VA2 (D144).
pub fn genesis_commitment() -> B32 {
    crate::keccak256(format!("{} no genesis", CHAIN_ID).as_bytes())
}

/// `NETWORK_ID = H("6529.Network.v1", keccak256(chainId), genesisCommitment)`.
///
/// decided: VA2 (D144).
pub fn network_id() -> B32 {
    commit::network::network_id(CHAIN_ID, &genesis_commitment())
}

/// `registryDomain = H("6529.RegistryDomain.v1", keccak256(networkFamily))`.
///
/// decided: VA2 (D144).
pub fn registry_domain() -> B32 {
    commit::network::registry_domain(NETWORK_FAMILY)
}

// --------------------------------------------------------------- D168 ----

/// The chain signed TDH starts on, Sunday 2026-11-08 (the network D168): the
/// restart under `6529-validator-2` that VA2 foresaw. Its export keeps the
/// burn addresses (`commit::tdh::Sinks::Kept`). Every day of chain 1 goes
/// away, as unsigned prior TDH.
///
/// decided: D168.
pub const CHAIN_ID_2: &str = commit::network::V2_CHAIN_ID;

/// When the 6529 chain starts taking in TDH days, Unix ms (the network D184):
/// the first epoch start at least 6 h after the release that carries it is
/// published, outside 23:00-01:30 UTC and at least 2 h clear of a
/// rule-version switch. Set at the release's cut from the expected publish
/// time; chain-node's `tdh_from` places it on the chain's slots and
/// releases' CHAIN_FLOORS takes its day, and their tests check the rules.
/// Ready swaps: Tue 17 Nov 2026 20:00 UTC 1_794_945_600_000 (slot 12480),
/// 21:00 1_794_949_200_000 (12600), 22:00 1_794_952_800_000 (12720); Wed
/// 18 Nov 21:00 1_795_035_600_000 (15480); Thu 19 Nov 21:00
/// 1_795_122_000_000 (18360). A call-off is a later release with a later
/// time, or `u64::MAX` for never.
///
/// decided: D184 (the rule); the time is the cut's.
pub const TDH_DAYS_FROM_MS: u64 = 1_794_945_600_000;

/// Chain 2's first signed day: cycle 20765, 2026-11-08 00:00 UTC. Chain 1's
/// last cycle is the one before it.
///
/// decided: D168.
pub const FIRST_SIGNED_DAY_2: u32 = 20_765;

/// The Ethereum history chain 2 starts from: cycle 20762's, as the network
/// agreed it on chain 1 (validator 0.1.0-rc.8's history checkpoint,
/// `crates/node-api/history-checkpoint.txt` at the release/0.1.0-rc.8 tag):
/// `(cycle, cutoff number, historyRoot, historyCount)`. Ethereum's history is
/// the same on any chain; only the summaries signed from it change.
///
/// decided: D168.
pub const GENESIS_PIN_2: (u32, u64, B32, u64) = (
    20_762,
    26_344_898,
    [
        0x48, 0x66, 0xd8, 0x4a, 0xc6, 0xff, 0xfa, 0x87, 0xc4, 0x1b, 0x0a, 0x83, 0x61, 0xfb, 0x7d, 0x87, 0x18, 0x33,
        0x3d, 0xd9, 0x9f, 0x48, 0xca, 0x37, 0xce, 0xf7, 0x2e, 0x83, 0xe5, 0x1e, 0x48, 0xd9,
    ],
    417_475,
);

/// The TDH rule chain 2 computes: `tdhRuleId` of `tdh-v1.4` and registry
/// v1.0 (P28 §4.5, P26 §10), pinned by `commit`'s `rule_id_of_tdh_v1_4`.
///
/// decided: D168.
pub const TDH_RULE_ID_2: B32 = [
    0x77, 0x2d, 0x61, 0xed, 0x46, 0x5c, 0x80, 0xed, 0x3a, 0x80, 0x19, 0x27, 0xd8, 0x11, 0x83, 0x89, 0x5e, 0x4d, 0x1f,
    0x37, 0xb0, 0x69, 0xbb, 0x9c, 0xea, 0xef, 0x95, 0x9a, 0x74, 0x18, 0xab, 0x3f,
];

/// Chain 2's genesis commitment: its first signed day, its TDH rule and the
/// history it starts from (`commit::network::genesis_commitment`).
///
/// decided: D168.
pub fn genesis_commitment_2() -> B32 {
    let (day, cutoff, root, count) = GENESIS_PIN_2;
    let pin = commit::network::history_pin_hash(day, cutoff, &root, count);
    commit::network::genesis_commitment(CHAIN_ID_2, FIRST_SIGNED_DAY_2, &TDH_RULE_ID_2, &pin)
}

/// Chain 2's NETWORK_ID, which its votes, roots, reports, topics and peers
/// bind.
///
/// decided: D168.
pub fn network_id_2() -> B32 {
    commit::network::network_id(CHAIN_ID_2, &genesis_commitment_2())
}

// ---------------------------------------------------------------- VA3 ----

/// The grant's EIP-712 domain name (P53 §5.2). The domain has name, version
/// and salt only (P28 §7.6); the salt is `registryDomain`.
///
/// decided: VA3 (D144).
pub const GRANT_DOMAIN_NAME: &str = "6529 Validator";

/// The grant's EIP-712 domain version (P53 §5.2).
///
/// decided: VA3 (D144).
pub const GRANT_DOMAIN_VERSION: &str = "1";

/// The fixed `purpose` field of every grant (P53 §5.2). It is not sent on the
/// wire; verifiers insert it, and wallets display it.
///
/// decided: VA3 (D144).
pub const GRANT_PURPOSE: &str =
    "These keys may sign daily TDH roots for this account and nothing else. They cannot move NFTs or funds.";

// ---------------------------------------------------------------- VA4 ----

/// How an identity's member wallets' grants resolve to one (P53 §5.3).
///
/// decided: VA4 (D144).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// P30 §3.1's Default: any member wallet decides. Each wallet's latest
    /// grant is its greatest valid `authVersion` effective at B_N (a voided
    /// version gives NONE); across wallets the greatest
    /// `(refBlockNumber, authVersion)` wins, and a tie between two wallets
    /// gives NONE. No wait after a consolidation change.
    AnyMemberLatest,
}

/// decided: VA4 (D144).
pub const RESOLUTION: Resolution = Resolution::AnyMemberLatest;

// ---------------------------------------------------------------- VA6 ----

/// The cap in basis points of counted weight: 19.99% (D96).
///
/// decided: VA6 (D144).
pub const CAP_BPS: u64 = 1999;

/// The basis-point denominator.
pub const BPS: u64 = 10_000;

/// The fewest parties for which the cap can hold: the least `n` with
/// `n * CAP_BPS >= BPS`, which is 6 for 19.99%.
///
/// decided: VA6 (D144).
pub const CAP_MIN_PARTIES: usize = BPS.div_ceil(CAP_BPS) as usize;

/// What counts below [`CAP_MIN_PARTIES`] parties.
///
/// decided: VA6 (D144).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BelowMinParties {
    /// Every party counts its raw weight and the certificate carries
    /// `CAP_INACTIVE` (P53 §6.3's recommendation).
    RawCapInactive,
}

/// decided: VA6 (D144).
pub const BELOW_MIN_PARTIES: BelowMinParties = BelowMinParties::RawCapInactive;

// --------------------------------------------------------------- VA17 ----

/// The window closes at `close_N = t_N + 19 h`, 19:00 UTC (P53 §10.1).
///
/// decided: VA17 (D144).
pub const WINDOW_CLOSE_SECS: u64 = 19 * 3600;

/// Votes received up to 5 minutes after `close_N` still count (P53 §10.1).
///
/// decided: VA17 (D144).
pub const WINDOW_TOLERANCE_SECS: u64 = 5 * 60;

/// Certificates are final at `close_N + 30 min` (P53 §9.3, §10.1).
///
/// decided: VA17 (D144).
pub const FINAL_AFTER_CLOSE_SECS: u64 = 30 * 60;

/// A cycle whose B_N + 1 is not final by `t_N + 18 h` signs late (P53 §10.2).
///
/// decided: VA17 (D144).
pub const LATE_IF_NOT_FINAL_BY_SECS: u64 = 18 * 3600;

/// A late cycle signs in the first window with at least this much time left
/// after B_N + 1 finalizes (P53 §10.2).
///
/// decided: VA17 (D144).
pub const LATE_MIN_REMAINING_SECS: u64 = 3600;

/// Certificates of cycle N freeze at `t_N + 7 days` (P53 §9.3).
///
/// decided: VA17 (D144).
pub const FROZEN_AFTER_SECS: u64 = 7 * 86_400;

// --------------------------------------------------------------- VA18 ----

/// The lease: an account is live for cycle N if it cast a valid in-window
/// vote in a cycle from `N - LEASE_CYCLES` to N (P53 §6.2, P30 §3.5's L).
///
/// decided: VA18 (D144).
pub const LEASE_CYCLES: u32 = 7;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn va2_values_equal_commit_and_p53_section_3_1() {
        assert_eq!(network_id(), commit::network::v1_network_id());
        assert_eq!(registry_domain(), commit::network::v1_registry_domain());
        assert_eq!(
            crate::hex::encode0x(&network_id()),
            "0x305a60a8768fcb3908a775373e58a0f8c60642dba778d8158c8cbd75284cd102"
        );
        assert_eq!(
            crate::hex::encode0x(&registry_domain()),
            "0xa4d41ae1171d32737944fb118f91b8dba1d7084559658d457310a4bf12e52bf0"
        );
    }

    #[test]
    fn va6_minimum_parties() {
        assert_eq!(CAP_MIN_PARTIES, 6);
        const { assert!(5 * CAP_BPS < BPS) };
    }
}
